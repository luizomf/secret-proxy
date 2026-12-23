package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/relay"
	"github.com/luizomf/secret-proxy/internal/store"
)

// What the mail relays share: a mail secret (its smtp, imap and pop3
// blocks), how a relay gets the account's password or access token and
// trusts its server, the token engine that renews an oauth account's
// access token for smtp-relay, imap-relay and pop3-relay, and the two
// reading relays: a sandbox signs in to imap-relay or pop3-relay with an
// account's name and any password, the relay signs in to the server
// (mailrelay_imap.go, mailrelay_pop3.go) and then passes the session on.

// Mailbox is a secret's imap or pop3 block: the mailbox imap-relay or
// pop3-relay signs in to for the sandboxes that list the secret.
type Mailbox struct {
	Server string `json:"server"`       // host:port; 993 (IMAP) and 995 (POP3) implicit TLS, any other port STARTTLS
	User   string `json:"user"`         // the login
	TLS    string `json:"tls,omitzero"` // "implicit" or "starttls": overrides the port's default; "off" (dangerously_allow_plaintext only): none
}

// mailTLSMode checks a mail block's tls: "", "implicit" or "starttls",
// or "off" for a secret with dangerously_allow_plaintext (plain). The
// refusal names only TLS.
func mailTLSMode(kind, mode string, plain bool) error {
	switch {
	case mode == "", mode == "implicit", mode == "starttls", mode == "off" && plain:
		return nil
	}
	return fmt.Errorf(`%s.tls: "implicit" or "starttls" (a server with a private CA: give its CA in extra_roots)`, kind)
}

// mailMode is how a relay reaches a mail block's server: "implicit"
// (TLS first), "starttls" or "off" (tls says, else implicit on the
// protocol's implicit port).
func mailMode(tls, server, implicitPort string) string {
	if tls != "" {
		return tls
	}
	if _, port, _ := net.SplitHostPort(server); port == implicitPort {
		return "implicit"
	}
	return "starttls"
}

// validateMail checks a mail secret: one or more of smtp, imap and pop3,
// an optional oauth block, and nothing a proxied secret has. It is
// sandbox-only: the relays serve sandboxes, and host programs could read
// the store anyway. One secret holds all three so an account's rotating
// refresh token lives in one place (two copies would retire each other).
func (s *Secret) validateMail() error {
	if s.Placeholder != "" || len(s.Hosts) > 0 || s.located() || len(s.Seal) > 0 || s.IssuedBy != nil || s.JWT != nil ||
		len(s.Rotate)+len(s.Scope) > 0 || s.CheckURL != "" || s.ServerCA != "" || s.ExplicitOnly || s.Database != nil {
		return errors.New("a mail secret has only a name, its smtp, imap and pop3 blocks and, to sign in with XOAUTH2, an oauth block")
	}
	if s.OAuth != nil {
		if err := s.validateToken(); err != nil {
			return err
		}
	}
	if s.SMTP != nil {
		if err := s.SMTP.validate(s.DangerouslyAllowPlaintext); err != nil {
			return err
		}
	}
	for _, b := range []struct {
		kind string
		m    *Mailbox
	}{{"imap", s.IMAP}, {"pop3", s.POP3}} {
		if b.m == nil {
			continue
		}
		server, err := mailServer(b.kind, b.m.Server)
		if err != nil {
			return err
		}
		b.m.Server = server
		if !mailUser(b.m.User) {
			return fmt.Errorf("%s.user: the login, without control characters", b.kind)
		}
		if err := mailTLSMode(b.kind, b.m.TLS, s.DangerouslyAllowPlaintext); err != nil {
			return err
		}
	}
	s.SandboxOnly = true
	return nil
}

// mailServer checks a mail block's server, host:port, and normalizes it.
func mailServer(kind, v string) (string, error) {
	host, port, err := net.SplitHostPort(v)
	if err != nil || !validPort(port) || !hostname.IsName(hostname.Norm(host)) && net.ParseIP(host) == nil {
		return "", fmt.Errorf("%s.server %q: host:port", kind, v)
	}
	return net.JoinHostPort(hostname.Norm(host), port), nil
}

// mailUser: a login the relays can send on any of the protocols' lines.
func mailUser(u string) bool {
	return u != "" && len(u) <= 256 && !strings.ContainsFunc(u, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// isMail: a mail account's secret, for the mail relays only.
func (s *Secret) isMail() bool { return s.SMTP != nil || s.IMAP != nil || s.POP3 != nil }

// mailRelayHosts is "relay server" for each of a mail secret's blocks.
func (s *Secret) mailRelayHosts() []string {
	servers, relays := s.mailServers()
	out := make([]string, len(servers))
	for i := range servers {
		out[i] = relays[i] + " " + servers[i]
	}
	return out
}

// mailServers is where a mail secret signs in, and which relays use it,
// for list and doctor.
func (s *Secret) mailServers() (servers, relays []string) {
	if s.SMTP != nil {
		servers, relays = append(servers, s.SMTP.Server), append(relays, "smtp-relay")
	}
	if s.IMAP != nil {
		servers, relays = append(servers, s.IMAP.Server), append(relays, "imap-relay")
	}
	if s.POP3 != nil {
		servers, relays = append(servers, s.POP3.Server), append(relays, "pop3-relay")
	}
	return servers, relays
}

// mailTokens renews an oauth account's access token as the proxy does
// (tokens.go): one renewal per account at a time, in this relay (acctMu)
// and across relays (the account's lock file in the state directory).
// held keeps an account's lock while this relay has a rotated refresh
// token the store didn't take yet: the lock's holder has the current one.
type mailTokens struct {
	state    string     // the proxy's state directory: its CA, the token locks
	mu       sync.Mutex // tokens, acctMu, held
	tokens   *Proxy
	acctMu   map[string]*sync.Mutex
	held     map[string]func()
	renewing sync.WaitGroup // sign-ins past the lock file
	stopping atomic.Bool
	stopped  chan struct{} // closed at stop: ends lock waits
	logW     io.Writer     // the relay's log, for the token code's lines
	// Tests: how the token endpoint is reached and trusted.
	tokenDial  func(ctx context.Context, network, addr string) (net.Conn, error)
	tokenRoots *x509.CertPool
}

// credential is what acct signs in with: its stored password, or an
// oauth account's access token. When it fails, tell is what the client
// hears (the protocol adds its code); "" means the store didn't open.
func (r *mailTokens) credential(cfgPath string, cfg *Config, acct *Secret) (pass, token, tell string, err error) {
	if acct.OAuth != nil {
		if token, err = r.accessToken(cfgPath, acct); err != nil {
			return "", "", "The relay couldn't get the account's access token (its log says why)", fmt.Errorf("access token: %w", err)
		}
		if strings.ContainsAny(token, "\x00\x01\r\n") {
			return "", "", "The account's access token can't be sent", errors.New("the access token holds a control character")
		}
		return "", token, "", nil
	}
	st, err := store.New(cfg.Store)
	if err != nil {
		return "", "", "", err
	}
	pass, err = acct.plain(st.Get(acct.Name))
	if _, seed := errors.AsType[*refusal](err); seed {
		return "", "", "The stored value is a TOTP seed, which the relay never sends as a password", err
	}
	if err != nil || pass == "" {
		return "", "", "No password stored for the account", errors.New("no value stored")
	}
	if strings.ContainsAny(pass, "\x00\r\n") {
		return "", "", "The stored password can't be sent", errors.New("the stored value holds NUL, CR or LF")
	}
	if looksLikeOAuthCredential(pass) {
		return "", "", "The stored password can't be sent", errors.New("the stored value is an oauth credential (refresh token, client secret or key), not a password: the account needs its oauth block")
	}
	return pass, "", "", nil
}

// mailTLS is how a relay checks a mail server: its certificate verified
// for the server's name against roots (nil: the system's plus the
// config's extra_roots).
func mailTLS(cfg *Config, server string, roots *x509.CertPool) (*tls.Config, error) {
	if roots == nil {
		var err error
		if roots, err = x509.SystemCertPool(); err != nil {
			roots = x509.NewCertPool()
		}
		extra, err := readExtraRoots(cfg.ExtraRoots)
		if err != nil {
			return nil, err
		}
		roots.AppendCertsFromPEM(extra)
	}
	host, _, _ := net.SplitHostPort(server)
	return &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}, nil
}

// stop starts no more renewals and ends the waits for lock files, lets
// a renewal under way finish (its rotated refresh token stored), up to
// wait, then tries once more to store what the store refused, and
// releases the account locks.
func (r *mailTokens) stop(wait time.Duration) {
	r.mu.Lock()
	r.initStop()
	if !r.stopping.Swap(true) {
		close(r.stopped)
	}
	r.mu.Unlock()
	done := make(chan struct{})
	go func() { r.renewing.Wait(); close(done) }()
	finished := true
	select {
	case <-done:
	case <-time.After(wait):
		finished = false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tokens == nil {
		return
	}
	if !finished {
		r.tokens.log.Error("mail relay stopping during a token renewal: a refresh token it rotates may be lost")
	}
	r.tokens.closeMu.Lock()
	r.tokens.closing = true // its retry loop ends; no renewal starts
	r.tokens.closeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !r.tokens.flushRotations(ctx) {
		r.tokens.log.Error("mail relay stopping with a rotated refresh token the store didn't take: that account's login is lost; sign it in again and set the new credential")
	}
	for name, unlock := range r.held {
		unlock()
		delete(r.held, name)
	}
}

// initStop makes the channel stop closes. Called with mu held.
func (r *mailTokens) initStop() {
	if r.stopped == nil {
		r.stopped = make(chan struct{})
	}
}

// accessToken is acct's access token: held, or renewed from its stored
// credential (a refresh token, a client secret, a service account key)
// as the proxy renews its oauth secrets. Relays for several sandboxes
// may share an account: a lock file in the state directory makes their
// renewals take turns, each reading the credential as the last one
// stored it, so a rotating refresh token is never sent twice.
func (r *mailTokens) accessToken(cfgPath string, acct *Secret) (string, error) {
	if r.stopping.Load() {
		return "", errors.New("the relay is stopping")
	}
	p, err := r.tokenHelper(cfgPath)
	if err != nil {
		return "", err
	}
	cfg, secrets := p.snapshot()
	if cfg == nil || secrets == nil {
		p.mu.Lock()
		msg := p.reloadErr
		p.mu.Unlock()
		return "", fmt.Errorf("the config doesn't load for the token: %s", msg)
	}
	s := cfg.secret(acct.Name)
	if s == nil || s.OAuth == nil {
		return "", errors.New("no longer an oauth account in the config")
	}
	// A token held and fresh sends no refresh token: no lock needed.
	if tok, ok := p.heldAccessToken(secrets, s); ok {
		return tok, nil
	}
	am := r.accountMu(acct.Name)
	am.Lock()
	defer am.Unlock()
	r.mu.Lock()
	unlock := r.held[acct.Name]
	r.initStop()
	stopped := r.stopped
	r.mu.Unlock()
	if unlock == nil {
		if err := os.MkdirAll(r.state, 0o700); err != nil {
			return "", err
		}
		lock := filepath.Join(r.state, "token-"+acct.Name+".lock")
		ctx, cancel := context.WithTimeout(context.Background(), tokenLockWait)
		go func() {
			select {
			case <-stopped:
				cancel()
			case <-ctx.Done():
			}
		}()
		unlock, err = lockFile(ctx, lock)
		cancel()
		if errors.Is(err, errLockBusy) {
			return "", fmt.Errorf("another relay held %s for %v (renewing, or holding a refresh token its store refused: its log says)", lock, tokenLockWait)
		} else if err != nil {
			return "", err
		}
	}
	defer r.release(p, acct.Name, unlock)
	r.mu.Lock() // stop sets stopping under it, before it waits
	if r.stopping.Load() {
		r.mu.Unlock()
		return "", errors.New("the relay is stopping")
	}
	r.renewing.Add(1)
	r.mu.Unlock()
	defer r.renewing.Done()
	// Not cut short by stop: a renewal under way ends with its rotated
	// refresh token stored.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	return p.accessToken(ctx, secrets, s)
}

// tokenLockWait is how long a sign-in waits for another relay renewing
// the same account.
var tokenLockWait = time.Minute

// accountMu is the lock for name's renewals in this relay.
func (r *mailTokens) accountMu(name string) *sync.Mutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.acctMu == nil {
		r.acctMu = map[string]*sync.Mutex{}
	}
	if r.acctMu[name] == nil {
		r.acctMu[name] = &sync.Mutex{}
	}
	return r.acctMu[name]
}

// tokenHelper is the token code's Proxy: one for the relay's life (its
// rotations and held tokens live in it). The proxy's CA, which it refuses
// on the token endpoint, is read again while the proxy hasn't made it.
func (r *mailTokens) tokenHelper(cfgPath string) (*Proxy, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tokens != nil {
		return r.tokens, nil
	}
	w := r.logW
	if w == nil {
		w = os.Stderr
	}
	p := &Proxy{cfgPath: cfgPath, log: slog.New(slog.NewJSONHandler(w, nil)), Resolve: defaultResolve, RootCAs: r.tokenRoots}
	var found atomic.Pointer[ca.CA]
	p.ownCA = func() (*ca.CA, error) {
		if ca := found.Load(); ca != nil {
			return ca, nil
		}
		ca, err := ca.LoadCert(r.state)
		if ca != nil {
			found.Store(ca)
		}
		return ca, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: p.markOwn}
	p.Dial = d.DialContext
	if r.tokenDial != nil {
		p.Dial = r.tokenDial
	}
	r.tokens = p
	return p, nil
}

// dropToken forgets a token the server refused: the next sign-in renews.
func (r *mailTokens) dropToken(name, token string) {
	r.mu.Lock()
	p := r.tokens
	r.mu.Unlock()
	if p != nil {
		p.tokens.drop(name, token, time.Now())
	}
}

// release unlocks name's lock file, unless a rotated refresh token for it
// waits to be stored: then the relay holds the lock until it is (the
// token code retries), so no other relay renews with the retired one.
func (r *mailTokens) release(p *Proxy, name string, unlock func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, pending := p.rot.get(name); !pending {
		delete(r.held, name)
		unlock()
		return
	}
	if r.held == nil {
		r.held = map[string]func(){}
	}
	if len(r.held) == 0 {
		go r.releaseStored(p)
	}
	r.held[name] = unlock
}

// releaseStored lets go of each held lock once its rotation is stored.
func (r *mailTokens) releaseStored(p *Proxy) {
	for {
		time.Sleep(retryEvery())
		r.mu.Lock()
		for name, unlock := range r.held {
			if _, pending := p.rot.get(name); !pending {
				delete(r.held, name)
				unlock()
			}
		}
		done := len(r.held) == 0
		r.mu.Unlock()
		if done {
			return
		}
	}
}

// The reading relays: imap-relay and pop3-relay.

const (
	mailLoginsMin = 30      // sign-ins a minute, per relay
	mailMaxCmd    = 8 << 10 // a line from the client before it signs in
	mailMaxErrors = 10      // refused commands before it signs in
	mailMaxConns  = 32      // a mail program opens several per account
	mailUpLine    = 64 << 10
)

// mailRecheck is how often a session's grant is read again.
const mailRecheck = 5 * time.Second

// readProto is what tells IMAP and POP3 apart.
type readProto struct {
	cmd          string // the command: imap-relay, pop3-relay
	block        func(*Secret) *Mailbox
	implicitPort string
	// client speaks to the client until it signs in: the server session,
	// or nil when the client went away.
	client func(r *readRelay, c net.Conn, br *bufio.Reader) *mailSession
	// up signs in on conn (mailMode: in TLS already when "implicit",
	// STARTTLS first when "starttls", none when "off"); a *refusedError
	// is the server turning the sign-in down.
	up func(conn net.Conn, tc *tls.Config, mode string, m *Mailbox, pass, token string) (*upSession, error)
}

// upSession is a server connection past its sign-in: what the server
// sent beyond the answer is in br; caps are its capabilities for the
// client.
type upSession struct {
	conn net.Conn
	br   *bufio.Reader
	caps []string
}

// refusedError is a server's refusal of the sign-in, as the log keeps
// it: the step and the response code, never the server's text.
type refusedError struct{ msg string }

func (e *refusedError) Error() string { return e.msg }

// respCode is a server's response code as the log keeps it: its first
// word, " [AUTHENTICATIONFAILED]", if known lists it; " [another code]"
// for any other (a server can put anything in the brackets, a password
// included); "" for none.
func respCode(code string, known map[string]bool) string {
	w, _, _ := strings.Cut(code, " ")
	switch w = strings.ToUpper(w); {
	case code == "":
		return ""
	case known[w]:
		return " [" + w + "]"
	}
	return " [another code]"
}

type readRelay struct {
	mailTokens
	proto            *readProto
	cfgPath, sandbox string
	log              *relay.Log
	now              func() time.Time
	// Tests route and trust: nil dial is a plain dial; nil roots, the
	// system's plus the config's extra_roots.
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	roots *x509.CertPool
	// recheck is how often a session's grant is read again (0:
	// mailRecheck; tests shorten it).
	recheck time.Duration
	warned  relayWarned
}

// mailSession is a client's signed-in server connection.
type mailSession struct {
	acct *Secret
	key  string // the account's name and block: a change ends the session
	conn net.Conn
	br   *bufio.Reader // what the server sent past the sign-in
	caps []string      // the server's capabilities after it, for the client
}

func mailKey(name string, m *Mailbox) string {
	return strings.Join([]string{name, m.Server, m.User, m.TLS}, "\x00")
}

// runReadRelay runs imap-relay or pop3-relay.
func runReadRelay(proto *readProto, usage, state, cfgPath string, args []string) error {
	fs := flag.NewFlagSet(proto.cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "")
	sandbox := fs.String("sandbox", "", "")
	logPath := fs.String("log", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(usage)
		return nil
	} else if err != nil || *listen == "" || *sandbox == "" || fs.NArg() > 0 {
		return cli.UsageError{Cmd: proto.cmd, Msg: proto.cmd + ": bad arguments"}
	}
	r := &readRelay{proto: proto, cfgPath: cfgPath, sandbox: *sandbox, now: time.Now}
	r.state = state
	cfg, accts, err := r.accounts()
	if err != nil {
		return err
	}
	w, closeLog, err := relay.OpenLog(*logPath)
	if err != nil {
		return err
	}
	defer closeLog()
	r.warned.warn(w, cfg, strings.TrimSuffix(proto.cmd, "-relay"), accts)
	r.log = &relay.Log{Name: *sandbox, W: w, Now: time.Now, PerMin: mailLoginsMin}
	r.logW = w
	ln, err := relay.ListenPrivateUnix(*listen)
	if err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() { <-sig; ln.Close() }()
	err = r.serve(ln)
	r.stop(tokenTimeout + 5*time.Second) // a renewal under way, and its store write
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// configRefusal is what a mail relay's client hears when accounts fails:
// a closed sandbox's fixed refusal, else that the config can't be read
// (the relay's log has the error).
func configRefusal(err error) string {
	if b, ok := errors.AsType[*blocked](err); ok {
		return "Refused: " + b.reason
	}
	return "The relay can't read its config"
}

// accounts reads the config: the secrets with this relay's block that
// the sandbox lists, in its order.
func (r *readRelay) accounts() (*Config, []*Secret, error) {
	cfg, err := loadConfig(r.cfgPath)
	if err != nil {
		return nil, nil, err
	}
	sb := cfg.sandbox(r.sandbox)
	if sb == nil && cfg.sandboxEntry(r.sandbox) != nil {
		return nil, nil, fmt.Errorf("%s: %w", r.proto.cmd, policyBroken(r.sandbox))
	} else if sb == nil {
		return nil, nil, fmt.Errorf("%s: sandbox %s is not in the config", r.proto.cmd, r.sandbox)
	}
	var out []*Secret
	for _, g := range sb.Secrets {
		_, name := grantParts(g)
		if s := cfg.secret(name); s != nil && r.proto.block(s) != nil {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("%s: sandbox %s lists no secret with a %s block", r.proto.cmd, r.sandbox, strings.TrimSuffix(r.proto.cmd, "-relay"))
	}
	r.warned.warn(r.logW, cfg, strings.TrimSuffix(r.proto.cmd, "-relay"), out)
	return cfg, out, nil
}

func (r *readRelay) serve(ln net.Listener) error {
	slots := make(chan struct{}, mailMaxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				r.handle(c)
			}()
		default:
			r.log.Refusal(relay.Event{Reason: "connection limit"})
			c.Close()
		}
	}
}

func (r *readRelay) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, mailMaxCmd+2)
	s := r.proto.client(r, c, br)
	if s == nil {
		return
	}
	r.pipe(c, br, s)
}

// pipe passes the signed-in session on, both ways, until either side
// ends it or the grant goes. No idle limit: IMAP IDLE sits quiet for
// most of half an hour.
func (r *readRelay) pipe(c net.Conn, br *bufio.Reader, s *mailSession) {
	_ = c.SetDeadline(time.Time{}) // fails only on a closed one
	_ = s.conn.SetDeadline(time.Time{})
	stop := make(chan struct{})
	var gone atomic.Bool
	go func() {
		every := r.recheck
		if every == 0 {
			every = mailRecheck
		}
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if !r.granted(s) {
					gone.Store(true)
					c.Close()
					s.conn.Close()
					return
				}
			}
		}
	}()
	_, n, _ := dbPipe(c, br, s.conn, s.br, copyAll)
	close(stop)
	ev := relay.Event{Event: "closed", Secret: s.acct.Name, Server: r.proto.block(s.acct).Server, Bytes: n}
	if gone.Load() {
		ev.Reason = "the grant was taken away, or the account changed in the config"
	}
	_ = r.log.Note(ev) // the session is over either way
}

// granted: the sandbox still lists the session's account, unchanged.
func (r *readRelay) granted(s *mailSession) bool {
	_, accts, err := r.accounts()
	if err != nil {
		return false
	}
	for _, a := range accts {
		if a.Name == s.acct.Name && mailKey(a.Name, r.proto.block(a)) == s.key {
			return true
		}
	}
	return false
}

// signInFail is why a sign-in failed: kind is "auth" (no such account,
// or the server refused it), "limit" or "temp"; tell is what the client
// hears.
type signInFail struct{ kind, tell string }

// signIn picks the account the client named (the secret's name, or its
// login) and signs in to its server. The client's password is never
// read: the client never had the account's.
func (r *readRelay) signIn(name string) (*mailSession, *signInFail) {
	unavailable := &signInFail{"temp", "The relay couldn't reach or sign in to the server (its log says why)"}
	cfg, accts, err := r.accounts()
	if err != nil {
		r.log.Refusal(relay.Event{Reason: err.Error()})
		return nil, &signInFail{"temp", configRefusal(err)}
	}
	// A secret's name first, then a login: one account's login can't
	// take another's name.
	var acct, byUser *Secret
	var names []string
	for _, a := range accts {
		m := r.proto.block(a)
		if acct == nil && a.Name == name {
			acct = a
		}
		if byUser == nil && strings.EqualFold(m.User, name) {
			byUser = a
		}
		names = append(names, a.Name+" ("+m.User+")")
	}
	if acct == nil {
		acct = byUser
	}
	if acct == nil {
		shown := mailShow(name)
		r.log.Refusal(relay.Event{Reason: "no account " + shown + " for this sandbox"})
		return nil, &signInFail{"auth", fmt.Sprintf("No account %s for sandbox %s: log in as one of %s, with any password", shown, r.sandbox, strings.Join(names, ", "))}
	}
	m := r.proto.block(acct)
	ev := relay.Event{Secret: acct.Name, Server: m.Server}
	if !r.log.Slot() {
		ev.Reason = fmt.Sprintf("more than %d sign-ins a minute", mailLoginsMin)
		r.log.Refusal(ev)
		return nil, &signInFail{"limit", "Too many sign-ins: try again in a minute"}
	}
	// The line first: a session that can't be logged doesn't start.
	ev.Event = "login"
	if r.log.Note(ev) != nil {
		return nil, &signInFail{"temp", "The relay can't write its log"}
	}
	failed := func(err error) {
		// Its "login" line is written already: this one adds why.
		_ = r.log.Note(relay.Event{Event: "login-failed", Secret: acct.Name, Server: m.Server, Reason: err.Error()})
	}
	pass, token, tell, err := r.credential(r.cfgPath, cfg, acct)
	if err != nil {
		failed(err)
		if tell == "" {
			return nil, unavailable
		}
		return nil, &signInFail{"temp", tell}
	}
	tc, err := mailTLS(cfg, m.Server, r.roots)
	if err != nil {
		failed(err)
		return nil, unavailable
	}
	mode := mailMode(m.TLS, m.Server, r.proto.implicitPort)
	if mode == "off" && !acct.DangerouslyAllowPlaintext { // validateMail refused it: never plain without the opt-in
		failed(errors.New("tls off without the opt-in: refused"))
		return nil, unavailable
	}
	dial := r.dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 30 * time.Second}).DialContext
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := dial(ctx, "tcp", m.Server)
	if err != nil {
		failed(fmt.Errorf("dial: %w", err))
		return nil, unavailable
	}
	_ = raw.SetDeadline(r.now().Add(smtpUpWait)) // a step past it fails
	conn := raw
	if mode == "implicit" {
		t := tls.Client(raw, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			raw.Close()
			failed(fmt.Errorf("tls: %w", err))
			return nil, unavailable
		}
		conn = t
	}
	up, err := r.proto.up(conn, tc, mode, m, pass, token)
	if err != nil {
		raw.Close()
		failed(err)
		if _, refused := errors.AsType[*refusedError](err); !refused {
			return nil, unavailable
		}
		if token != "" {
			// Revoked before its time, maybe: the next sign-in renews it.
			r.dropToken(acct.Name, token)
		}
		return nil, &signInFail{"auth", "The server refused the account's sign-in (the relay's log says more)"}
	}
	return &mailSession{acct: acct, key: mailKey(acct.Name, m), conn: up.conn, br: up.br, caps: up.caps}, nil
}

// mailShow is a client's text for a log line or an answer: quoted,
// control characters escaped, cut short.
func mailShow(s string) string {
	if len(s) > 64 {
		s = s[:64] + "..."
	}
	return fmt.Sprintf("%+q", s)
}

// readCRLF reads one line from a client, of at most mailMaxCmd bytes,
// without its CRLF; a bare CR or LF, or a NUL, is errSMTPLine.
func readCRLF(br *bufio.Reader) (string, error) {
	b, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(b) > mailMaxCmd+2 {
		return "", errSMTPLine
	}
	if err != nil {
		return "", err
	}
	if len(b) < 2 || b[len(b)-2] != '\r' || bytes.ContainsAny(b[:len(b)-2], "\r\x00") {
		return "", errSMTPLine
	}
	return string(b[:len(b)-2]), nil
}

// upLine reads one line from a server, CRLF or LF, without it.
func upLine(br *bufio.Reader) (string, error) {
	var line []byte
	for {
		b, err := br.ReadSlice('\n')
		line = append(line, b...)
		if len(line) > mailUpLine {
			return "", errors.New("a line over 64 KiB from the server")
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(line), "\r\n"), nil
	}
}

// sayer writes the relay's lines to a client.
func (r *readRelay) sayer(c net.Conn) func(string) bool {
	return func(s string) bool {
		_ = c.SetWriteDeadline(r.now().Add(smtpUpWait)) // the write fails instead
		_, err := io.WriteString(c, s+"\r\n")
		return err == nil
	}
}

// clientPlain reads a client's AUTHENTICATE PLAIN or AUTH PLAIN: the
// initial response ir, else the one it sends after "+ ". why says what
// is wrong with it ("": nothing); err is the client gone.
func clientPlain(ir string, br *bufio.Reader, say func(string) bool) (user, why string, err error) {
	if ir == "" {
		if !say("+ ") {
			return "", "", io.ErrClosedPipe
		}
		if ir, err = readCRLF(br); err != nil {
			return "", "", err
		}
	}
	if ir == "*" {
		return "", "Authentication canceled", nil
	}
	user, ok := saslPlainUser(ir)
	if !ok {
		return "", "Not a SASL PLAIN response: base64 of NUL, the account's name, NUL, any password", nil
	}
	return user, "", nil
}

// saslPlainUser reads a client's SASL PLAIN response: the account it
// names (the password in it is ignored).
func saslPlainUser(b64 string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", false
	}
	parts := strings.Split(string(b), "\x00")
	if len(parts) != 3 || parts[1] == "" || parts[0] != "" && parts[0] != parts[1] {
		return "", false
	}
	return parts[1], true
}

// saslResponse is the relay's own SASL response for a server sign-in:
// XOAUTH2 with an access token, else PLAIN with the password.
func saslResponse(user, pass, token string) (mech, b64 string) {
	enc := base64.StdEncoding.EncodeToString
	if token != "" {
		return "XOAUTH2", enc([]byte("user=" + user + "\x01auth=Bearer " + token + "\x01\x01"))
	}
	return "PLAIN", enc([]byte("\x00" + user + "\x00" + pass))
}

// startTLS starts TLS on conn after a STARTTLS or STLS the server took;
// what it sent before TLS (br's buffer) would be trusted after it.
func startTLS(conn net.Conn, br *bufio.Reader, tc *tls.Config) (net.Conn, *bufio.Reader, error) {
	if br.Buffered() > 0 {
		return nil, nil, errors.New("the server sent more before TLS began")
	}
	ctx, cancel := context.WithTimeout(context.Background(), smtpUpWait)
	defer cancel()
	t := tls.Client(conn, tc)
	if err := t.HandshakeContext(ctx); err != nil {
		return nil, nil, fmt.Errorf("tls: %w", err)
	}
	return t, bufio.NewReader(t), nil
}
