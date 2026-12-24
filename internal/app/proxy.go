package app

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/capture"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/store"
	"github.com/luizomf/secret-proxy/internal/tunnel"
)

// Proxy is an HTTP proxy that tunnels every CONNECT untouched, except to
// hosts bound to a secret: those it decrypts with its own CA, so it can
// swap placeholders in request headers for real values.
type Proxy struct {
	myHolds myHolds  // the MySQL relay's parsec breaker
	spool   *spooler // request bodies past bodyMax (spool.go)
	cfgPath string
	ca      *ca.CA
	ownCA   func() (*ca.CA, error) // smtp-relay: its CA to refuse, read while missing (nil: ca)
	log     *slog.Logger

	// Upstream dialing and trust. Tests override them; nil RootCAs means
	// the system roots. The config's extra_roots are trusted on top.
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	RootCAs *x509.CertPool

	access    *accessLog
	listeners *sandboxListeners
	dbs       *dbRelays // database relay sockets (dbrelay.go)

	mu         sync.Mutex
	cfg        *Config
	cfgMod     time.Time
	listStamps fileStamps // the config's list files, watched with it
	reloadErr  string
	secrets    *store.Cache
	extraPEM   []byte                     // the config's extra_roots, read at load
	upstream   *http.Transport            // the host's
	sbUpstream map[string]*http.Transport // each sandbox's
	// Pools that present a client certificate, one per client (the
	// host, a sandbox) and secret, with the fingerprint of the chain and
	// key they present: a connection that authenticated with one never
	// carries another client's request, nor one that shouldn't present.
	certUpstream map[certPool]*certTransport
	logLimits    sync.Map // key -> *limiter, see logLimited

	// Tokens (tokens.go, respond.go, tokens_rotate.go): held access tokens,
	// minted placeholders, one lock per rotating secret, and rotated
	// values the store hasn't taken yet. They outlive config reloads.
	tokens tokenSources
	minted mintedTokens
	locks  keyedLocks
	rot    rotations
	totp   totpSteps // the last period each TOTP seed sent a code for (totp.go)

	storeMu      sync.Mutex // one store socket request at a time (storesock.go)
	storeOutside string     // why this proxy can't write the Keychain ("": it can)

	// The local addresses of the proxy's own outbound connections, and
	// when a catcher last asked for the capture list (capture_proxy.go).
	ownMu       sync.Mutex
	own         map[netip.AddrPort]int
	catcherSeen atomic.Int64 // unix nanos

	// Shutdown (Close): every handler running, hijacked ones included,
	// and the hijacked client connections Close ends. closeMu guards
	// closing, hijacked and every work.Add, so none races Close's Wait.
	work     sync.WaitGroup
	closeMu  sync.Mutex
	hijacked map[net.Conn]bool
	closing  bool
}

func newProxy(cfgPath string, ca *ca.CA, log *slog.Logger) (*Proxy, error) {
	p := &Proxy{cfgPath: cfgPath, ca: ca, log: log, Resolve: defaultResolve}
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: p.markOwn}
	p.Dial = d.DialContext
	p.access = newAccessLog(ca.Dir, log)
	p.spool = newSpooler(ca.Dir, log)
	if err := p.reload(); err != nil {
		return nil, err
	}
	return p, nil
}

// config returns the current config, reloading it when the file changed,
// so a new binding needs no restart. A bad edit keeps the old config and
// is reported once, until the file changes again.
func (p *Proxy) config() *Config {
	cfg, _ := p.snapshot()
	return cfg
}

// snapshot returns the config together with the secret cache built for
// it, so a reload between two reads can't pair one config's bindings with
// another's store.
func (p *Proxy) snapshot() (*Config, *store.Cache) {
	err := p.reload()
	p.mu.Lock()
	defer p.mu.Unlock()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != p.reloadErr { // once per problem, not per request
		p.log.Error("config reload failed; keeping the previous one", "err", msg)
	}
	p.reloadErr = msg
	return p.cfg, p.secrets
}

func (p *Proxy) reload() error {
	fi, err := os.Stat(p.cfgPath)
	if err != nil {
		return err
	}
	p.mu.Lock()
	known, stamps := p.cfg != nil, p.listStamps
	same := known && fi.ModTime().Equal(p.cfgMod)
	p.mu.Unlock()
	if same && !stamps.changed() {
		return nil
	}
	cfg, st, extra, read, err := p.load()
	p.mu.Lock()
	first := p.cfg == nil
	if err != nil {
		if !first {
			// Not again until the config or a list file changes. The
			// previous config stays, so a deny never lapses, and its files
			// stay watched with those this load read (or tried to): an
			// edit to any of them tries again. One this load didn't get to
			// is stamped as it is now, so it can't start a load per poll.
			merged := fileStamps{}
			for path := range p.listStamps {
				merged[path] = fileStamp(os.Stat(path))
			}
			maps.Copy(merged, read)
			p.cfgMod, p.listStamps = fi.ModTime(), merged
		}
		p.mu.Unlock()
		return err
	}
	cfg.carryPolicies(p.cfg)
	p.cfg, p.cfgMod, p.secrets = cfg, fi.ModTime(), store.NewCache(st, time.Minute)
	p.access.setConfig(cfg)
	p.listStamps = read
	if !bytes.Equal(extra, p.extraPEM) { // new upstream trust: a new transport
		p.extraPEM = extra
		if p.upstream != nil {
			p.upstream.CloseIdleConnections()
			p.upstream = nil
		}
	}
	// Sandbox policies may have changed: no pooled connection outlives
	// the rules it was dialed under. Nor a client certificate the grants
	// it was presented under.
	for _, t := range p.sbUpstream {
		t.CloseIdleConnections()
	}
	p.sbUpstream = nil
	for _, t := range p.certUpstream {
		t.t.CloseIdleConnections()
	}
	p.certUpstream = nil
	p.mu.Unlock()
	if !first {
		p.log.Info("config reloaded", "secrets", len(cfg.Secrets))
	}
	p.logBrokenLists(cfg)
	return nil
}

// logBrokenLists says, once per load, which sandboxes have a broken list
// file and what that does to them, and which unused profiles have one. The
// error names the file and line, never the line.
func (p *Proxy) logBrokenLists(cfg *Config) {
	for _, sb := range cfg.Sandboxes {
		switch {
		case sb.listErr == nil:
		case sb.closed:
			p.log.Error("sandbox policy didn't load; refusing all its traffic until the list file is fixed", "sandbox", sb.Name, "err", sb.listErr.Error())
		default:
			p.log.Error("sandbox list file broken; keeping its last good policy until the file is fixed", "sandbox", sb.Name, "err", sb.listErr.Error())
		}
	}
	for _, pr := range cfg.Profiles {
		if pr.listErr != nil && !cfg.profileUsed(pr.Name) { // a used one: its sandboxes' lines say it
			p.log.Warn("list file of an unused profile broken; a sandbox that starts using it is refused", "profile", pr.Name, "err", pr.listErr.Error())
		}
	}
}

// forceReload makes the next config read load the files again, changed
// or not (SIGHUP).
func (p *Proxy) forceReload() {
	p.mu.Lock()
	p.cfgMod = time.Time{}
	p.mu.Unlock()
}

// load reads the config and its extra_roots, and narrows the CA to the
// hosts it binds, writing the new certificate into bundle.pem for clients
// started from now on.
func (p *Proxy) load() (*Config, store.Store, []byte, fileStamps, error) {
	b, err := os.ReadFile(p.cfgPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cfg, files, err := parseConfigFiles(b, p.cfgPath)
	if err != nil {
		return nil, nil, nil, files, err
	}
	st, err := store.New(cfg.Store)
	if err != nil {
		return nil, nil, nil, files, err
	}
	extra, err := readExtraRoots(cfg.ExtraRoots)
	if err != nil {
		return nil, nil, nil, files, err
	}
	// The CA is the proxy's to keep: smtp-relay's token source holds its
	// certificate alone (or none), and leaves it and the bundle be.
	keeper := p.ca != nil && p.ca.PrivateKey() != nil
	changed := false
	if keeper {
		if changed, err = p.ca.LimitTo(cfg.boundHosts()); err != nil {
			return nil, nil, nil, files, err
		}
	}
	p.mu.Lock()
	prev := p.cfg
	rootsChanged := prev != nil && !bytes.Equal(extra, p.extraPEM)
	p.mu.Unlock()
	// A host the host's clients are now intercepted on (newly bound, or
	// a sandbox-only secret's made host-usable) fails TLS for a program
	// whose CA predates the host. Sandbox-only hosts don't count: the
	// host's clients tunnel them.
	if prev != nil && gainsHost(prev.hostBoundHosts(), cfg.hostBoundHosts()) {
		p.log.Warn("the host's clients are now intercepted on a new host; programs whose CA predates that host fail TLS to it until they restart (secret-proxy doctor lists them)")
	}
	if keeper && (changed || rootsChanged) {
		if _, err := ca.WriteBundle(p.ca.Dir, cfg.ExtraRoots); err != nil {
			return nil, nil, nil, files, err
		}
	}
	if keeper { // the proxy itself: a mail relay's token helper says nothing
		warnPlaintext(p.log, cfg.plaintextCrossings())
		warnPlainTokens(p.log, cfg.plainTokenRisks())
	}
	return cfg, st, extra, files, nil
}

// readExtraRoots reads the extra_roots PEM files; each must hold at least
// one certificate.
func readExtraRoots(paths []string) ([]byte, error) {
	var out []byte
	for _, f := range paths {
		b, err := os.ReadFile(files.ExpandHome(f))
		if err != nil {
			return nil, fmt.Errorf("extra_roots: %w", err)
		}
		if !x509.NewCertPool().AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("extra_roots: no PEM certificate in %s", f)
		}
		out = append(append(out, b...), '\n')
	}
	return out, nil
}

// transportFor is the upstream transport for a client: one for the host,
// and one per sandbox, whose dials go through resolveFor. A connection
// pooled for one sandbox (perhaps to an internal address it alone may
// reach) is never reused for another client. A request that presents a
// client certificate (cc) gets a pool of its own for that client and
// certificate.
func (p *Proxy) transportFor(sb *Sandbox, cc *presented) *http.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cc != nil {
		return p.certTransportFor(sb, cc)
	}
	if sb == nil {
		if p.upstream == nil {
			p.upstream = p.newTransport(p.dialerFor(nil))
		}
		return p.upstream
	}
	if t := p.sbUpstream[sb.Name]; t != nil {
		return t
	}
	t := p.newTransport(p.dialerFor(sb))
	if p.sbUpstream == nil {
		p.sbUpstream = map[string]*http.Transport{}
	}
	p.sbUpstream[sb.Name] = t
	return t
}

// dialerFor is a client's upstream dial: the host's, or a sandbox's
// through its policy as of each dial.
func (p *Proxy) dialerFor(sb *Sandbox) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if sb == nil {
		return p.tracked(p.dial)
	}
	name := sb.Name
	return p.tracked(func(ctx context.Context, _, addr string) (net.Conn, error) {
		cfg := p.config()
		cur := cfg.sandbox(name) // the policy as of this dial
		if cur == nil {
			return nil, cfg.sandboxRefusal(name)
		}
		h, pt := splitTarget(addr, "443")
		return p.dialFor(ctx, cur, h, pt)
	})
}

type certPool struct{ sandbox, secret string }

type certTransport struct {
	t  *http.Transport
	fp string
}

// certTransportFor is called with p.mu held. A pool whose certificate or
// key changed (renewed file, new value) is replaced: its connections
// still speak as the old one.
func (p *Proxy) certTransportFor(sb *Sandbox, cc *presented) *http.Transport {
	k := certPool{secret: cc.secret}
	if sb != nil {
		k.sandbox = sb.Name
	}
	if ct := p.certUpstream[k]; ct != nil {
		if ct.fp == cc.fp {
			return ct.t
		}
		ct.t.CloseIdleConnections()
	}
	t := p.newTransport(p.dialerFor(sb))
	cert := cc.cert
	// Only when the server asks, and only after its certificate for the
	// CONNECT host verified (Go checks the server's before it sends this).
	t.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
	if cc.roots != nil {
		// The secret's own server CA (a cluster's) alone vouches for its
		// hosts here, and nowhere else.
		t.TLSClientConfig.RootCAs = cc.roots
	}
	if p.certUpstream == nil {
		p.certUpstream = map[certPool]*certTransport{}
	}
	p.certUpstream[k] = &certTransport{t, cc.fp}
	return t
}

// newTransport is called with p.mu held.
func (p *Proxy) newTransport(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Transport {
	roots := p.RootCAs // nil: the system's verifier
	if len(p.extraPEM) > 0 {
		if roots == nil {
			var err error
			if roots, err = x509.SystemCertPool(); err != nil {
				roots = x509.NewCertPool()
			}
		}
		roots = roots.Clone()
		roots.AppendCertsFromPEM(p.extraPEM)
	}
	tuned := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err == nil {
			tuneUpstream(c)
		}
		return c, err
	}
	t := &http.Transport{
		Proxy: nil, // never through ourselves or another proxy
		// Both keep an HTTP/1 response's header names as sent (headcase.go).
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := tuned(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return newHeadConn(c), nil
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots, VerifyConnection: p.refuseOwnCA},
		ForceAttemptHTTP2: true,
		// Never asks for gzip on its own, nor decodes it and drops every
		// Content-Encoding line: what the server compressed stays
		// labeled for decodeResponse.
		DisableCompression:    true,
		TLSHandshakeTimeout:   upstreamTLSTimeout,
		ResponseHeaderTimeout: upstreamHeaderTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
		// An HTTP/2 connection that reads nothing for upstreamPingAfter
		// is pinged, and closed if the ping isn't answered in
		// upstreamPingTimeout. A pooled connection whose route went away
		// (VPN down, Wi-Fi roam) drops no packet back, so without this a
		// request on it waits out the header timeout. A live server
		// answers pings however long it thinks, so a quiet stream or a
		// slow response is cut only by a path down longer than the ping
		// timeout (Go's default 15 s, kept for that reason), and every
		// stream on that connection with it. HTTP/1 has no ping: its
		// connections get kernel timers instead (tuneUpstream).
		HTTP2: &http.HTTP2Config{SendPingTimeout: upstreamPingAfter, PingTimeout: upstreamPingTimeout},
	}
	// The TLS config as it is at each dial: certTransportFor adds a
	// client certificate after this returns.
	t.DialTLSContext = keepingHeadDial(t)
	return t
}

// The upstream transports' timeouts (tests shorten them). A request on a
// dead pooled HTTP/2 connection fails within upstreamPingAfter +
// upstreamPingTimeout, and an idle one is out of the pool by then.
var (
	upstreamTLSTimeout    = 15 * time.Second
	upstreamHeaderTimeout = 5 * time.Minute
	upstreamPingAfter     = 5 * time.Second
	upstreamPingTimeout   = 15 * time.Second
)

// retryLost sends a request upstream again, once, when a reused
// connection was lost under it before any response (connection_terminated:
// a reset, an EOF, an unanswered HTTP/2 ping), and Go's own rule for a
// reused HTTP/1 connection calls it safe to replay: no body, and an
// idempotent method or an Idempotency-Key. That is a GET landing on a
// pooled HTTP/2 connection the ping check then found dead; Go retries no
// such error over HTTP/2. A timeout or a stream error is not resent (the
// upstream is there, maybe working on it), and a request with a body
// never is: the upstream may have acted on it, and it answers 502
// instead. The lost connection has left the pool; the resend takes
// another pooled one or dials.
type retryLost struct {
	t      http.RoundTripper
	resent func(err error) // told before each resend
}

func (rt retryLost) RoundTrip(req *http.Request) (*http.Response, error) {
	var reused atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused.Store(i.Reused) }}
	resp, err := rt.t.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err == nil || !reused.Load() || classify(err, false) != failTerminated || !replayable(req) || req.Context().Err() != nil {
		return resp, err
	}
	rt.resent(err)
	return rt.t.RoundTrip(req)
}

func replayable(req *http.Request) bool {
	if req.Body != nil && req.Body != http.NoBody {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	}
	_, key := req.Header["Idempotency-Key"]
	_, xkey := req.Header["X-Idempotency-Key"]
	return key || xkey
}

// sandboxKey carries, in a connection's context, the name of the sandbox
// whose socket accepted it. The host's listener sets none.
type sandboxKey struct{}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.enter() {
		setProxyStatus(w.Header(), "proxy_internal_response", "shutting down")
		http.Error(w, "secret-proxy: shutting down", http.StatusServiceUnavailable)
		return
	}
	defer p.work.Done()
	name, _ := r.Context().Value(sandboxKey{}).(string)
	// The host's listener: only its owner may spend its secrets (peer.go).
	if name == "" && (r.Method == http.MethodConnect || r.URL.IsAbs()) && !p.peerAllowed(w, r) {
		return
	}
	switch {
	case r.Method == http.MethodConnect:
		p.connect(w, r, name)
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		p.plainHTTP(w, r, name)
	default:
		// Only to a local name: a page that rebinds its own DNS name to
		// 127.0.0.1 doesn't get to fingerprint this install.
		if name == "" && r.Method == http.MethodGet && r.URL.Path == capture.HostsPath && loopbackHost(r.Host) {
			p.serveCaptureHosts(w)
			return
		}
		if h, _ := splitTarget(r.Host, ""); loopbackHost(r.Host) || r.Host == p.config().Listen || h == "localhost" {
			w.Header().Set(ca.IDHeader, ca.ID(&p.ca.PrivateKey().PublicKey))
		}
		setProxyStatus(w.Header(), "http_request_error", "only CONNECT and absolute http:// requests")
		http.Error(w, "secret-proxy: only CONNECT and absolute http:// requests", http.StatusBadRequest)
	}
}

// scope is the config, its secret cache and the sandbox a request comes
// from (nil for the host). A sandbox gone from the config, or closed by
// a broken list file, gets nothing: a named client is never the host.
func (p *Proxy) scope(name string) (*Config, *store.Cache, *Sandbox, error) {
	cfg, secrets := p.snapshot()
	if name == "" {
		return cfg, secrets, nil, nil
	}
	sb := cfg.sandbox(name)
	if sb == nil {
		return cfg, secrets, nil, cfg.sandboxRefusal(name)
	}
	return cfg, secrets, sb, nil
}

// splitTarget splits "host:port", "[v6]:port", "host" or "[v6]" (port
// defPort when absent) into a normalized host and its port. A bracketed
// IPv6 literal without a port loses its brackets too, as SplitHostPort
// strips them when there is one.
func splitTarget(hostport, defPort string) (host, port string) {
	h, pt, err := net.SplitHostPort(hostport)
	if err != nil {
		h, pt = hostport, defPort
		if inner, ok := strings.CutPrefix(h, "["); ok && strings.HasSuffix(inner, "]") {
			if _, err := netip.ParseAddr(inner[:len(inner)-1]); err == nil {
				h = inner[:len(inner)-1]
			}
		}
	}
	return hostname.Norm(h), pt
}

func (p *Proxy) connect(w http.ResponseWriter, r *http.Request, name string) {
	host, port := splitTarget(r.Host, "443")
	ent := p.entry(r.Context(), name, r.Method, host, port)
	if !p.checkTarget(r.Context(), w, ent, host, port) {
		return
	}
	cfg, _, sb, err := p.scope(name)
	if err == nil && sb != nil {
		err = sb.check(cfg, host, port)
	}
	intercept := err == nil && cfg.interceptsFor(sb, host, port)
	// A connection the catcher captured (capture_proxy.go): intercepted,
	// or handed back to go to the address its client dialed. Only the
	// host's listener hears the catcher; a sandbox can't claim to be it.
	_, captured := r.Header[capture.Header]
	captured = captured && name == ""
	if captured && (err != nil || !intercept || p.capturePasses(cfg, r.Header.Get(capture.Header), host, port)) {
		answerCapturePass(w)
		return
	}

	var upstream net.Conn
	switch {
	case err != nil:
	case intercept && sb != nil:
		// Refuse now with a clear 403; the sandbox's transport checks
		// again on every dial.
		_, err = p.resolveFor(r.Context(), sb, host, port)
	case sb != nil:
		upstream, err = p.dialFor(r.Context(), sb, host, port)
	case !intercept:
		upstream, err = p.dial(r.Context(), "tcp", net.JoinHostPort(host, port))
	}
	if err != nil {
		p.fail(r.Context(), w, ent, err)
		return
	}
	if upstream != nil {
		defer p.untrackOwn(upstream)
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		setProxyStatus(w.Header(), "proxy_internal_error", "no hijack")
		http.Error(w, "secret-proxy: no hijack", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err == nil && !p.trackHijacked(conn) {
		conn.Close()
		err = net.ErrClosed
	}
	if err != nil {
		if upstream != nil {
			upstream.Close()
		}
		return
	}
	defer p.untrackHijacked(conn)
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		conn.Close()
		if upstream != nil {
			upstream.Close()
		}
		return
	}
	if intercept {
		// Bytes the client sent right after CONNECT may sit in brw already.
		client := conn
		if brw.Reader.Buffered() > 0 {
			client = &bufferedConn{Conn: conn, r: brw.Reader}
		}
		slots, _ := conn.(*capConn) // a sandbox's: its connection cap
		p.mitm(r.Context(), client, host, port, name, captured, slots)
		return
	}

	p.passthrough(r.Context(), conn, brw.Reader, upstream, sb, host, port, ent)
}

// passthrough tunnels a CONNECT the proxy doesn't intercept: it hands
// over the bytes the client sent right after CONNECT (br holds them),
// then uses the raw conn: io.Copy between two sockets needs no
// userspace buffer layer (splice on Linux).
func (p *Proxy) passthrough(ctx context.Context, conn net.Conn, br *bufio.Reader, upstream net.Conn, sb *Sandbox, host, port string, ent *access) {
	var first []byte
	if sb != nil && !sb.raw(host, port) {
		// A sandbox's tunnel must be TLS naming the CONNECT host, so a
		// shared front end can't carry it to another name (fronting).
		sni, hello, err := readClientHello(&bufferedConn{Conn: conn, r: br}, conn)
		if err == nil {
			err = sniMatches(sni, host)
		}
		if err != nil {
			p.logLimitedCtx(ctx, slog.LevelWarn, "refuse", ent.Sandbox, "sandbox", ent.Sandbox, "host", ent.Host, "reason", err.Error(), "sni", p.safeSNI(sni))
			conn.Close()
			upstream.Close()
			p.access.write(ent.done(verdictBlocked, http.StatusForbidden, err.Error()))
			return
		}
		first = hello
	}
	if n := br.Buffered(); n > 0 {
		rest, _ := br.Peek(n)
		first = append(first, rest...)
	}
	if len(first) > 0 {
		if _, err := upstream.Write(first); err != nil {
			conn.Close()
			upstream.Close()
			p.access.write(ent.done(verdictFailed, http.StatusBadGateway, "upstream write failed"))
			return
		}
	}
	opened := *ent
	opened.Event = "open"
	p.access.write(opened.done(verdictPassthrough, http.StatusOK, ""))
	idle := time.Duration(0) // the host's tunnels: as long as both ends want
	if sb != nil {
		idle = sb.idle()
	}
	up, down := tunnel.Copy(conn, upstream, idle)
	ent.Up, ent.Down, ent.Event = up+int64(len(first)), down, "close"
	p.access.write(ent.done(verdictPassthrough, http.StatusOK, ""))
}

// enter counts a handler in, for Close to wait for (work.Done when it
// returns); false once Close has started.
func (p *Proxy) enter() bool {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closing {
		return false
	}
	p.work.Add(1)
	return true
}

// trackHijacked notes a hijacked client connection for Close to end; false
// once Close has started (the caller closes it).
func (p *Proxy) trackHijacked(c net.Conn) bool {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closing {
		return false
	}
	if p.hijacked == nil {
		p.hijacked = map[net.Conn]bool{}
	}
	p.hijacked[c] = true
	return true
}

func (p *Proxy) untrackHijacked(c net.Conn) {
	p.closeMu.Lock()
	delete(p.hijacked, c)
	p.closeMu.Unlock()
}

// flushWait is how long Close waits for the locks of the rotated values
// still to store. The store's own time limits come on top.
const flushWait = 5 * time.Second

// Close stops the sandbox listeners, ends every tunnel and intercepted
// connection, waits up to timeout for every handler to return, and closes
// the access log: nothing writes into the state dir after it returns true.
// Close the host's listener first (its server is the caller's). False:
// a handler outlived timeout (the access log stays closed; a late line is
// dropped), or a rotated value is still unstored.
func (p *Proxy) Close(timeout time.Duration) bool {
	p.closeDBRelays()
	p.closeSandboxes()
	p.closeMu.Lock()
	p.closing = true
	for c := range p.hijacked {
		c.Close()
	}
	p.closeMu.Unlock()
	done := make(chan struct{})
	go func() {
		p.work.Wait()
		close(done)
	}()
	ok := true
	select {
	case <-done:
	case <-time.After(timeout):
		ok = false
	}
	// A handler past timeout may still hold a lock: wait for it briefly.
	fctx, cancel := context.WithTimeout(context.Background(), flushWait)
	defer cancel()
	if !p.flushRotations(fctx) {
		ok = false
		p.log.Error("rotated values the store didn't take: these logins are lost (sign in again and set them)", "secrets", strings.Join(p.unsaved(), ","))
	}
	p.access.stop()
	return ok
}

// sandboxIdle closes a sandbox's tunnel after this long with no byte
// either way, so dead connections don't pile up toward its cap; its
// idle_minutes overrides it.
var sandboxIdle = 10 * time.Minute

// unreachable is the body a sandbox hears whenever its host can't be
// reached; the status and Proxy-Status say what failed, an internal
// address exactly as a name that doesn't resolve (answerFailure), so
// "*" can't map which internal names exist. The access log says which
// it was.
const unreachable = "secret-proxy: can't reach that host from this sandbox (secret-proxy log -sandbox NAME on the host says why)"

// fail answers a refused or failed CONNECT or request and logs it (see
// answerFailure; status.go): 403 for a policy refusal, 502 or 504 by
// what failed otherwise. The cause stays in the proxy's own log; the
// access log gets a fixed reason.
func (p *Proxy) fail(ctx context.Context, w http.ResponseWriter, ent *access, err error) {
	sandboxed := ent.Sandbox != "host"
	f := answerFailure(w, nil, sandboxed, err, true, "secret-proxy: "+err.Error())
	if b, ok := errors.AsType[*blocked](err); ok {
		p.access.write(ent.done(verdictBlocked, f.status, b.reason))
		return
	}
	p.logLimitedCtx(ctx, slog.LevelError, "upstream error", ent.Sandbox, "sandbox", ent.Sandbox, "host", ent.Host, "method", ent.Method, "err", clip(err.Error()))
	p.access.write(ent.done(verdictFailed, f.status, f.reason))
}

// upstreamError answers a request whose upstream round trip failed, the
// way fail answers a CONNECT, and returns the status sent. detail is the
// error's text for the host's clients, scrubbed of any value swapped in.
func upstreamError(w http.ResponseWriter, r *http.Request, sandboxed bool, err error, detail string) int {
	return answerFailure(w, r, sandboxed, err, false, "secret-proxy: upstream: "+detail).status
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// mitm terminates the client's TLS with a leaf for the CONNECT host and
// serves HTTP/1.1 on it. The SNI must name the CONNECT host; every request
// goes to the CONNECT host, whatever its Host header says. captured: the
// client never asked for a proxy; a catcher brought the connection. ctx
// is the CONNECT's, for the handshake's log line; the requests inside get
// their own.
func (p *Proxy) mitm(ctx context.Context, client net.Conn, host, port, name string, captured bool, slots *capConn) {
	var sniErr error
	tconn := tls.Server(client, &tls.Config{
		// HTTP/1.1 first: a client that speaks both keeps it (WebSocket
		// upgrades, the swap's fine print); an h2-only one (gRPC) gets h2.
		NextProtos: []string{"http/1.1", "h2"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if sni := hostname.Norm(hello.ServerName); sni != "" && sni != host {
				sniErr = sniMatches(sni, host)
				p.logLimitedCtx(ctx, slog.LevelWarn, "refuse", sandboxLabel(name), "sandbox", sandboxLabel(name), "reason", "SNI differs from CONNECT target", "host", host, "sni", p.safeSNI(sni))
				return nil, sniErr
			}
			return p.ca.Leaf(host)
		},
	})
	tconn.SetDeadline(time.Now().Add(15 * time.Second)) //nolint:errcheck // fails only on a closed connection, whose handshake fails next
	// Bounded by the deadline above, never by ctx: as Handshake was.
	if err := tconn.HandshakeContext(context.WithoutCancel(ctx)); err != nil {
		tconn.Close()
		ent := p.entry(ctx, name, "CONNECT", host, port)
		if sniErr != nil {
			p.access.write(ent.done(verdictBlocked, http.StatusForbidden, sniErr.Error()))
		} else {
			ent.wantPID = true
			p.access.write(ent.done(verdictFailed, 0, staleOrUntrusted))
		}
		return
	}
	tconn.SetDeadline(time.Time{}) //nolint:errcheck // fails only on a closed connection, which ends Serve below at once
	l := newOneConnListener(tconn)
	h := p.bound(host, port, name, captured, hostname.Norm(tconn.ConnectionState().ServerName), true)
	var hijacked atomic.Bool
	// NTLM logs a connection in: one that starts a login gets an
	// upstream connection of its own (ntlm.go).
	nc, ntlmDone := newNTLMConn()
	defer ntlmDone()
	who := callerOf(ctx)
	srv := &http.Server{
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(context.WithValue(ctx, ntlmConnKey{}, nc), callerKey{}, who)
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if slots != nil && r.ProtoMajor == 2 {
				// Each stream counts against the sandbox's connection cap,
				// as its own HTTP/1.1 connection would.
				if !slots.l.take() {
					slots.l.full()
					setProxyStatus(w.Header(), "proxy_internal_response", "too many open connections")
					proxyError(w, r, "secret-proxy: this sandbox has too many open connections and requests", http.StatusServiceUnavailable)
					return
				}
				defer slots.l.give()
			}
			defer func() {
				if hijacked.Load() {
					// The upgrade's stream ran in this handler: only now
					// is the connection done (Close found it tracked until
					// then), even if the handler panicked.
					l.Close()
				}
			}()
			h.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slogDiscard(),
		// An h2 connection carries many requests at once, each of which
		// may hold a body of up to bodyCap to inspect (past it, bodies
		// wait for one of bigBodies' slots): a few at a time.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: h2Streams},
		// The connection's end ends Serve: closed (either protocol), or
		// hijacked for an upgrade once its handler returns (above).
		ConnState: func(_ net.Conn, st http.ConnState) {
			switch st {
			case http.StateClosed:
				l.Close()
			case http.StateHijacked:
				hijacked.Store(true)
			default: // new, active, idle: the connection goes on
			}
		},
	}
	srv.Serve(l) //nolint:errcheck // returns once l closes (ConnState), with net.ErrClosed: the connection ended, nothing to report
}

// h2Streams caps the requests one intercepted HTTP/2 connection runs at
// once (the client queues the rest).
var h2Streams = 16

// bound handles requests inside an intercepted connection to host:port,
// whose client named sni in its TLS handshake ("" for none). Without
// tls, plain http:// requests to host:port that a secret with
// dangerously_allow_plaintext is bound to (plainHTTP): the same swaps,
// signers and scrub, with only such secrets (swapsOn), and sni is the
// request's own host (no handshake to disagree with it).
//
// Its complexity stays in the lint baseline, not behind a nolint: the
// baseline is a ceiling, so the request path can only get simpler.
func (p *Proxy) bound(host, port, name string, captured bool, sni string, tls bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.enter() {
			setProxyStatus(w.Header(), "proxy_internal_response", "shutting down")
			proxyError(w, r, "secret-proxy: shutting down", http.StatusServiceUnavailable)
			return
		}
		defer p.work.Done()
		path := p.safePath(r.URL.Path)
		ent := p.entry(r.Context(), name, r.Method, host, port)
		ent.Check, ent.CheckKeyless = takeCheckID(r.Header)
		if c := r.Header.Values("Cookie"); r.ProtoMajor == 2 && len(c) > 1 {
			// HTTP/2 may split the cookie line into fields; they join
			// with "; " (RFC 9113 8.2.3), as one line for every check.
			r.Header["Cookie"] = []string{strings.Join(c, "; ")}
		}
		if r.Method == http.MethodConnect {
			// A tunnel inside the intercepted connection (HTTP/2's
			// extended CONNECT, a WebSocket over h2, included) would
			// carry bytes no swap or scrub reads.
			setProxyStatus(w.Header(), "http_request_denied", "CONNECT inside an intercepted connection")
			http.Error(w, "secret-proxy: no CONNECT inside an intercepted connection; a WebSocket goes over HTTP/1.1", http.StatusMethodNotAllowed)
			p.access.write(ent.done(verdictBlocked, http.StatusMethodNotAllowed, "CONNECT inside an intercepted connection"))
			return
		}
		// r.Host is the Host header (or the absolute-form URL's host). On a
		// shared CDN a different name would route the real token elsewhere.
		rh, rp := splitTarget(r.Host, port)
		if rh != host || rp != port {
			p.refuse(w, r, ent, &blocked{reason: "Host header differs from CONNECT target"})
			return
		}
		// The policy as of this request: the connection may outlive an edit.
		cfg, secrets, sb, err := p.scope(name)
		if err == nil && sb != nil {
			err = sb.check(cfg, host, port)
		}
		if err != nil {
			p.refuse(w, r, ent, err)
			return
		}
		var upBytes atomic.Int64
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &countReader{ReadCloser: r.Body, n: &upBytes}
		}
		// Placeholders minted for this client's tokens are swapped like
		// any other (respond.go).
		view, mintedVals := p.minted.view(cfg, name, host, port, time.Now())
		pinNTLM(r) // before anything goes upstream on this connection
		swaps, body, job, rj, err := p.planRequest(w, view, sb, host, port, tls, captured, sni, r, ent, path)
		gj := view.grpcRequest(sb, host, port, tls, captured, sni, r) // a gRPC request's messages (grpc.go)
		err = cmp.Or(err, gj.unsigned(job, rj))
		if errors.Is(err, errBodyRead) {
			setProxyStatus(w.Header(), "http_request_error", errBodyRead.Error())
			proxyError(w, r, "secret-proxy: "+errBodyRead.Error(), http.StatusBadRequest)
			p.access.write(ent.done(verdictFailed, http.StatusBadRequest, errBodyRead.Error()))
			return
		}
		if err == nil {
			err = refreshGrant(swaps, body, r)
		}
		var sj *sealJob  // a PUT that sets a GitHub secret, sealed here (seal.go)
		var sealKey bool // a GET of the public key, the proxy's own answered (seal.go)
		if err == nil {
			sj, sealKey, err = planSealing(cfg, sb, host, port, tls, captured, r, body)
		}
		if err == nil {
			err = cfg.storeEndpoint(r.Method, host, port, r.URL, r.Header)
		}
		if err != nil {
			p.refuse(w, r, ent, err)
			return
		}
		if stillOurs := cfg.interceptsFor(sb, host, port) && (!captured || cfg.capturable(host, port)); tls && !stillOurs && r.Header.Get("Upgrade") == "" {
			// Decrypted under an older config: serve this request, then
			// close, so the client's next connection is tunneled. (An
			// upgrade keeps the connection as its stream.)
			w.Header().Set("Connection", "close")
		}

		// A rotating secret is used by one request at a time, from reading
		// its value until its next one is stored (tokens_rotate.go; also a
		// stored key's endpoints, lockedBy); the token endpoint gets a
		// short deadline, as the others wait.
		rotating := cfg.lockedBy(swaps, r.Method, host, port, r.URL.EscapedPath())
		if len(rotating) > 0 {
			p.closeMu.Lock()
			stopping := p.closing
			p.closeMu.Unlock()
			unlock, err := func(ctx context.Context) (func(), error) {
				if stopping {
					// A refresh started now could outlive the stop's wait.
					return nil, errors.New("stopping")
				}
				return p.locks.lock(ctx, rotating...)
			}(r.Context())
			if err == nil {
				// Checked again under the lock: a request queued behind
				// another doesn't start a refresh once the stop began.
				p.closeMu.Lock()
				if p.closing {
					unlock()
					err = errors.New("stopping")
				}
				p.closeMu.Unlock()
			}
			if err != nil {
				setProxyStatus(w.Header(), "proxy_internal_response", "secret busy")
				proxyError(w, r, "secret-proxy: "+err.Error(), http.StatusServiceUnavailable)
				p.access.write(ent.done(verdictFailed, http.StatusServiceUnavailable, "secret busy"))
				return
			}
			defer unlock()
			// Not cut short by the client leaving either: the response
			// holds the only copy of the next value.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), tokenTimeout)
			defer cancel()
			r = r.WithContext(ctx)
		}

		vals := map[*Secret]string{}
		var pairs []pair
		// A binding that assumes a role signs with one STS session, read
		// once: its key id, secret and token never straddle a renewal.
		var sess *managedToken
		value := func(ctx context.Context, s *Secret) (string, error) {
			if job == nil || job.key.SigV4.AssumeRole == nil || s != job.key && s != job.signer {
				return p.valueOf(ctx, secrets, mintedVals, s)
			}
			if sess == nil {
				t, err := p.stsSession(ctx, secrets, job.key, job.signer)
				if err != nil {
					return "", err
				}
				sess, job.token = t, t.aws.token
				for _, f := range echoForms(t.aws.token) {
					pairs = append(pairs, pair{f, stsTokenMark}, pair{hexDump(f), hexDump(stsTokenMark)})
				}
			}
			if s == job.key {
				return sess.aws.keyID, nil
			}
			return sess.aws.secret, nil
		}
		// A gRPC request's values are read here too, swapped later in
		// its messages (grpc.go).
		for _, sw := range slices.Concat(totpLast(swaps), gj.prefetch()) {
			actual, ok := vals[sw.secret]
			if !ok {
				var err error
				if actual, err = value(r.Context(), sw.secret); err != nil {
					if _, ok := errors.AsType[*refusal](err); ok {
						p.refuse(w, r, ent, err)
						return
					}
					if _, ok := errors.AsType[*tokenEndpointError](err); ok {
						p.logLimitedCtx(r.Context(), slog.LevelError, "unavailable", ent.Sandbox, "secret", sw.secret.Name, "host", host, "method", ent.Method, "path", path, "err", err.Error(), "sandbox", ent.Sandbox)
						setProxyStatus(w.Header(), "proxy_internal_response", sw.secret.Name+" token renewal failed")
						msg := err.Error()
						if sb != nil {
							// A sandbox doesn't learn the endpoint's network
							// from a dial error; the log has it.
							msg = sw.secret.Name + ": token renewal failed (the proxy's log says why)"
						}
						proxyError(w, r, "secret-proxy: "+msg, http.StatusServiceUnavailable)
						p.access.write(ent.done(verdictFailed, http.StatusServiceUnavailable, sw.secret.Name+" token renewal failed"))
						return
					}
					// Fail closed: the request never leaves, not even with the
					// placeholder.
					p.logLimitedCtx(r.Context(), slog.LevelError, "unavailable", ent.Sandbox, "secret", sw.secret.Name, "host", host, "method", ent.Method, "path", path, "err", err.Error(), "sandbox", ent.Sandbox)
					setProxyStatus(w.Header(), "proxy_internal_response", sw.secret.Name+" unavailable (store empty or locked)")
					proxyError(w, r, fmt.Sprintf("secret-proxy: %s unavailable (store empty or locked); run `secret-proxy check %s`", sw.secret.Name, sw.secret.Name), http.StatusServiceUnavailable)
					p.access.write(ent.done(verdictFailed, http.StatusServiceUnavailable, sw.secret.Name+" unavailable"))
					return
				}
				vals[sw.secret] = actual
			}
			if why := sw.misfit(actual); why != "" {
				p.refuse(w, r, ent, &blocked{reason: why})
				return
			}
			pairs = append(pairs, sw.scrubPairs(actual)...)
			ent.Secrets = sw.record(ent.Secrets)
		}
		p.wireGRPC(gj, vals, ent, host, path)
		cc, err := p.presentFor(w, r, ent, secrets, cfg, sb, host, port, tls, captured, sni, path)
		if err != nil {
			return // answered
		}
		// What the server's 401 or 403 may be about: the swapped values
		// and the certificate, not a seal's (the client's own token
		// carries that PUT).
		credentials := slices.Clone(ent.Secrets)
		// A WebSocket whose client messages may carry a secret: its value
		// read now (fail closed before the upgrade) and scrubbed from the
		// stream from the start.
		var ws []*Secret
		if isWebSocket(r.Header) {
			ws = plainWS(cfg.wsSecretsFor(sb, host, port, captured, sni, r.URL), tls)
		}
		more, unread, err := p.answerValues(cfg, secrets, ws, host, port, vals)
		if err != nil {
			p.logLimitedCtx(r.Context(), slog.LevelError, "unavailable", ent.Sandbox, "secret", unread.Name, "host", host, "method", ent.Method, "path", path, "err", err.Error(), "sandbox", ent.Sandbox)
			setProxyStatus(w.Header(), "proxy_internal_response", unread.Name+" unavailable (store empty or locked)")
			proxyError(w, r, fmt.Sprintf("secret-proxy: %s unavailable (store empty or locked), and the answer's scrub needs it, so nothing was sent; run `secret-proxy check %s`", unread.Name, unread.Name), http.StatusServiceUnavailable)
			p.access.write(ent.done(verdictFailed, http.StatusServiceUnavailable, unread.Name+" unavailable"))
			return
		}
		pairs = append(pairs, more...)
		if job != nil {
			// S3's SignatureDoesNotMatch also dumps the canonical request
			// and the string to sign as hex bytes.
			// Every form a value takes (a presigned URL's token is
			// percent-encoded in it).
			for _, sw := range swaps {
				for _, pr := range sw.scrubPairs(vals[sw.secret]) {
					pairs = append(pairs, pair{hexDump(pr.old), hexDump(pr.new)})
				}
			}
		}
		// A key an API created (issued_by store) reads as its
		// placeholder in every answer from its hosts: shown again on any
		// path, to any client.
		for i := range cfg.Secrets {
			s := &cfg.Secrets[i]
			if s.IssuedBy == nil || s.minting() || vals[s] != "" {
				continue
			}
			if !s.boundTo(host, port) && !s.issuesOn(host, port) {
				continue
			}
			if actual, err := p.current(secrets, s.Name, false); err == nil && actual != "" { //nolint:contextcheck // a rotated value the store didn't take is retried past this request on purpose (retryRotations)
				pairs = append(pairs, swap{secret: s}.scrubPairs(actual)...)
			}
		}
		rules := rulesFor(cfg, swaps, vals, pairs, cc != nil, tls, name, r.Method, host, port, r.URL.EscapedPath())
		rules.held = rotating
		rules.actions, rules.actionUnknown = requestActions(r, body)
		for _, s := range rules.issued {
			if !s.minting() && !sb.mayUse(s) {
				// A stored key serves every client that may use it: one
				// that may not doesn't get to replace it.
				msg := s.Name + " isn't granted to this sandbox, so it may not create the key stored as " + s.Name + ": grant it in the sandbox's \"secrets\""
				if sb == nil {
					msg = s.Name + " is sandbox_only, so a host client may not create the key stored as " + s.Name + ": create it from a sandbox granted " + s.Name
				}
				p.refuse(w, r, ent, &refusal{msg, s.Name + " created by a client that may not use it"})
				return
			}
		}
		out, err := applySwaps(swaps, vals, r, body)
		if err != nil {
			p.refuse(w, r, ent, &blocked{reason: "proxy error: " + err.Error()})
			return
		}
		out.header.Del(certHeader) // the proxy's own: read by presentFor
		// Answers the scrub can read (kubeproto.go).
		cfg.kubeJSONAnswers(out.header, host, port)
		if sj != nil {
			err := p.seal(r.Context(), cfg, secrets, p.transportFor(sb, cc), sj, body, out)
			if !sj.keyStart.IsZero() {
				// The proxy's own GET of public-key, with the client's
				// credentials: on record like any request, and a
				// refused token is renewed next time, as below.
				kent := p.entry(r.Context(), name, http.MethodGet, host, port)
				kent.start = sj.keyStart
				kent.Secrets = slices.Clone(credentials)
				verdict, status := verdictPassthrough, sj.keyStatus
				switch {
				case status == 0: // sent, no answer
					verdict, status = verdictFailed, http.StatusBadGateway
				case len(kent.Secrets) > 0:
					verdict = verdictSwapped
				}
				p.access.write(kent.done(verdict, status, "seal: the proxy's own GET of "+sealKeyPath))
				if sj.keyStatus == http.StatusUnauthorized {
					for _, sw := range swaps {
						if sw.secret.OAuth != nil || sw.secret.JWT != nil {
							p.tokens.drop(sw.secret.Name, vals[sw.secret], time.Now())
						}
					}
				}
			}
			if err != nil {
				if _, ok := errors.AsType[*refusal](err); ok {
					p.refuse(w, r, ent, err)
					return
				}
				p.logLimitedCtx(r.Context(), slog.LevelError, "seal failed", ent.Sandbox, "host", host, "method", ent.Method, "path", path, "err", err.Error(), "sandbox", ent.Sandbox)
				setProxyStatus(w.Header(), "proxy_internal_response", "seal failed")
				msg := "secret-proxy: " + err.Error() + "; nothing sent"
				if !errors.As(err, new(*sealError)) {
					msg = "secret-proxy: seal failed; nothing sent"
				}
				proxyError(w, r, msg, http.StatusBadGateway)
				p.access.write(ent.done(verdictFailed, http.StatusBadGateway, "seal failed"))
				return
			}
			if sj.used != nil && !slices.Contains(ent.Secrets, sj.used.Name) {
				ent.Secrets = append(ent.Secrets, sj.used.Name)
			}
		}
		if isWebSocket(r.Header) && len(pairs) > 0 {
			// No permessage-deflate: the first message and the scrub
			// need plain frames.
			out.header.Del("Sec-WebSocket-Extensions")
		}
		var wss *wsStream
		cw := &countWriter{ResponseWriter: w}
		w = cw
		var sw *scrubWriter
		readsBody := len(pairs) > 0 || !rules.none() || sealKey
		accept := "" // the Accept-Encoding sent when readsBody; "" for none
		if readsBody {
			// The proxy asks for gzip itself and decodes the answer
			// (decodeResponse), whatever coding the server picks, so the
			// response scrub (and token rewrite) sees plain bytes. Set
			// in Rewrite, past the client's Connection header, which
			// could otherwise drop it. identity (signed again under a
			// signature over it) where asking for gzip changes nothing
			// or can't be decoded: S3, which serves an object as stored,
			// and a Range, whose slice of a compressed body has no start
			// to decode from. HEAD asks for nothing (nginx ticket 358). gzip
			// only, not br or zstd: every server speaks it and it is the
			// cheapest to decode; br and zstd sent unasked decode too.
			switch {
			case job != nil && (isS3(job.auth.service) || job.signsHeader("Accept-Encoding")), out.header.Get("Range") != "", storedAsIs(rj):
				accept = "identity"
			case r.Method != http.MethodHead:
				accept = "gzip"
			}
			// gRPC compresses a reply only in an encoding the client
			// accepts: none, so the scrub reads it (a server may still
			// answer a compressed request in kind).
			out.header.Del("Grpc-Accept-Encoding")
		}
		// The upstream's header names, written under the scrub:
		// scrubWriter drops a name holding a real value before they are.
		w, r = keepSpelling(w, r, &pairs)
		if len(pairs) > 0 {
			sw = &scrubWriter{ResponseWriter: w, pairs: pairs}
			w = sw
		}
		r.Header = out.header
		logCtx := r.Context() // for the log lines the callbacks below write

		scheme, target := upstreamURL(host, port, tls)
		status := 0
		var upErr error
		rp2 := &httputil.ReverseProxy{
			Transport: retryLost{spellingTransport{upstreamFor(r, p.transportFor(sb, cc))}, func(err error) {
				p.logLimitedCtx(logCtx, slog.LevelWarn, "upstream connection lost; request sent again", ent.Sandbox+" bound", "sandbox", ent.Sandbox, "host", host, "method", ent.Method, "path", path, "err", p.safePath(scrubString(err.Error(), totpLogPairs(pairs, swaps, vals))))
			}},
			Rewrite: func(pr *httputil.ProxyRequest) { //nolint:contextcheck // ReverseProxy's signature; it derives only from the outgoing request's own context (pr.Out)
				pr.Out.URL.Scheme = scheme
				pr.Out.URL.Host = target
				pr.Out.Host = "" // from URL: always the CONNECT host
				out.rewrite(pr.Out)
				gj.rewrite(pr.Out)
				if readsBody {
					pr.Out.Header.Del("Accept-Encoding")
					if accept != "" {
						pr.Out.Header.Set("Accept-Encoding", accept)
					}
				}
				echo, err := signOut(pr.Out, job, rj, vals, out)
				if err != nil {
					// Never sent unsigned or half signed: the transport
					// fails a request whose context is done.
					ctx, cancel := context.WithCancelCause(pr.Out.Context())
					cancel(err)
					pr.Out = pr.Out.WithContext(ctx)
					return
				}
				if len(echo) > 0 {
					// A server may echo the signature (S3's
					// SignatureDoesNotMatch does): the client sees its own.
					pairs = append(pairs, echo...)
					sw.pairs = pairs
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				status = resp.StatusCode
				ntlmAnswer(rj, r, resp)     // a CHALLENGE, or a login's verdict
				resp.Header.Del(hintHeader) // only the proxy's own
				noteBodySkip(resp, ent)
				creds := gj.credentials(resp, ent, credentials)
				if readsBody {
					decodeResponse(resp, r.Method, func(reason string) {
						p.logLimitedCtx(logCtx, slog.LevelWarn, "response body cut", ent.Sandbox, "host", host, "path", path, "reason", reason, "sandbox", ent.Sandbox)
					})
				}
				if (status == http.StatusUnauthorized || status == http.StatusForbidden) && len(creds) > 0 {
					// The API refused what the proxy sent: an agent reading
					// this answer learns where to look.
					p.refusedHint(logCtx, resp, ent, creds, swaps, host, path, tls)
				}
				if sealKey {
					// GitHub's public key becomes the proxy's own: what the
					// client seals to it, the proxy opens (seal.go).
					if err := p.sealKeyResponse(resp); err != nil {
						return err
					}
				}
				if resp.StatusCode == http.StatusUnauthorized {
					// An access token the proxy holds, refused: renew it next time.
					for _, sw := range swaps {
						if sw.secret.OAuth != nil || sw.secret.JWT != nil {
							p.tokens.drop(sw.secret.Name, vals[sw.secret], time.Now())
						}
					}
				}
				if sess != nil && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest) {
					// Dead credentials: the next request renews (a session
					// 30 s old). A denial renews only an old one (revoked
					// sessions answer that way); else it keeps the session.
					name, at := job.key.Name, sess.at
					awsErrorCode(resp, func(code string) {
						switch {
						case slices.Contains(sessionCodes, code):
							p.tokens.drop(name, at, time.Now())
						case code == "AccessDenied" || code == "AccessDeniedException":
							p.tokens.dropOlder(name, at, time.Now(), sessionDenyAge)
						}
					})
				}
				if !rules.none() {
					// Fails closed: the error reaches ErrorHandler (502).
					more, err := p.rewriteTokens(resp, rules, cfg, secrets) //nolint:contextcheck // a rotated value the store didn't take is retried past this request on purpose (retryRotations)
					if err != nil {
						return err
					}
					// The values it rewrote are scrubbed from the rest too
					// (headers, trailers, a body it passed on).
					if pairs = append(pairs, more...); sw != nil {
						sw.pairs = pairs
					}
				}
				scrubHeader(resp.Header, pairs) // first: the error below quotes a header
				if err := unscrubbable(resp.Header); err != nil && (len(pairs) > 0 || rules.guard) && hasBody(resp, r.Method) {
					// Unread, it may echo a real value or carry a token: 502.
					return err
				}
				if len(pairs) > 0 {
					scrubHeader(resp.Header, pairs)
					switch {
					case resp.StatusCode == http.StatusSwitchingProtocols:
						// The body is the upgraded connection itself.
						rwc, ok := resp.Body.(io.ReadWriteCloser)
						switch {
						case ok && isWebSocket(r.Header) && len(resp.Header.Values("Sec-WebSocket-Extensions")) > 0:
							// Offered none, agreed anyway: its frames may be
							// compressed, past what the scrub can read.
							return errors.New("the server agreed to a WebSocket extension the proxy didn't offer")
						case ok && isWebSocket(r.Header):
							wss = newWSStream(rwc, ws, vals, pairs, func(reason string) {
								p.logLimitedCtx(logCtx, slog.LevelWarn, "websocket not inspected", ent.Sandbox, "host", host, "path", path, "reason", reason, "sandbox", ent.Sandbox)
							}, func() map[string]armedWS {
								// The policy as of the message to swap.
								cfg, secrets, sb, err := p.scope(name)
								if err == nil && sb != nil {
									err = sb.check(cfg, host, port)
								}
								out := map[string]armedWS{}
								if err != nil {
									return out
								}
								for _, s := range plainWS(cfg.wsSecretsFor(sb, host, port, captured, sni, r.URL), tls) {
									if v, err := s.plain(secrets.Get(s.Name)); err == nil {
										out[s.Name] = armedWS{s, v}
									}
								}
								return out
							})
							resp.Body = wss
						case ok:
							resp.Body = &scrubStream{newScrubReader(rwc, pairs), rwc}
						}
					case resp.Body != nil && resp.Body != http.NoBody && isGRPC(resp.Header.Get("Content-Type")):
						// Message by message: nothing held back between
						// them (a two-way stream never stalls on a tail),
						// and each length rewritten.
						resp.Body = &grpcScrubReader{src: resp.Body, pairs: pairs, enc: resp.Header.Get("Grpc-Encoding"), warn: func(reason string) {
							p.logLimitedCtx(logCtx, slog.LevelWarn, "grpc response not fully scrubbed", ent.Sandbox, "host", host, "path", path, "reason", reason, "sandbox", ent.Sandbox)
						}}
						resp.ContentLength = -1
						resp.Header.Del("Content-Length")
					case resp.Body != nil && resp.Body != http.NoBody:
						resp.Body = newScrubReader(resp.Body, pairs)
						resp.ContentLength = -1
						resp.Header.Del("Content-Length")
					}
				}
				return nil
			},
			ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
				upErr = err
				msg := scrubString(err.Error(), totpLogPairs(pairs, swaps, vals))
				// Its own bucket: failing CONNECTs elsewhere don't hide a
				// bound host's error.
				p.logLimitedCtx(r.Context(), slog.LevelError, "upstream error", ent.Sandbox+" bound", "sandbox", ent.Sandbox, "host", host, "method", ent.Method, "path", path, "err", p.safePath(msg))
				status = upstreamError(w, r, sb != nil, err, msg)
			},
			ErrorLog: slogDiscard(),
		}
		rp2.ErrorHandler = gj.errorHandler(rp2.ErrorHandler, &upErr, &status)
		rp2.ModifyResponse = gj.modifyResponse(rp2.ModifyResponse) //nolint:bodyclose // ReverseProxy owns the answer's body and closes it
		forward(rp2, w, r, func(stop string) {
			// Trailers were copied into the header map after the body; they
			// go out when this handler returns.
			scrubHeader(w.Header(), pairs)
			if wss != nil {
				for _, name := range wss.Swapped() {
					if !slices.Contains(ent.Secrets, name) {
						ent.Secrets = append(ent.Secrets, name)
					}
				}
			}
			ent.Secrets, upErr = gj.settle(ent.Secrets, upErr)
			for _, name := range ent.Secrets {
				// Per client and secret, so `list`'s last use (read from
				// these lines) stays within a minute for every secret. path
				// is the request's as the client sent it, before any swap.
				p.logLimitedCtx(logCtx, slog.LevelInfo, "inject", ent.Sandbox+" "+name, "secret", name, "host", host, "method", ent.Method, "path", path, "status", status, "sandbox", ent.Sandbox)
			}
			ent.Up, ent.Down = upBytes.Load(), cw.n
			p.access.write(ent.result(status, upErr).stopped(stop))
		})
	})
}

// hintHeader goes on an upstream's 401 or 403 to a request the proxy
// swapped a secret into, naming the secrets and the command that tests
// them.
const hintHeader = "Secret-Proxy-Hint"

// presentFor is the client certificate a request presents upstream (nil:
// none), or an error once the request is answered: refused (two apply, no
// SNI), or 503 when its key can't be read or doesn't fit (fail closed:
// the request never leaves without it).
func (p *Proxy) presentFor(w http.ResponseWriter, r *http.Request, ent *access, secrets *store.Cache, cfg *Config, sb *Sandbox, host, port string, tls, captured bool, sni, path string) (*presented, error) {
	var s *Secret
	var err error
	if tls { // a client certificate needs TLS: none over plain http
		s, err = cfg.clientCertFor(sb, host, port, captured, sni, r.URL, r.Header.Values(certHeader))
	}
	if err != nil {
		p.refuse(w, r, ent, err)
		return nil, err
	}
	if s == nil {
		return nil, nil //nolint:nilnil // no client certificate applies: nothing to present, and nothing wrong
	}
	stored, err := secrets.Get(s.Name)
	var cc *presented
	if err == nil {
		if cc, err = newPresented(s, stored); err != nil {
			// A new key stored after the certificate file changed: read
			// the store again next time rather than for the cache's life.
			secrets.Forget(s.Name)
		}
	}
	if err != nil {
		p.logLimitedCtx(r.Context(), slog.LevelError, "unavailable", ent.Sandbox, "secret", s.Name, "host", host, "method", ent.Method, "path", path, "err", err.Error(), "sandbox", ent.Sandbox)
		setProxyStatus(w.Header(), "proxy_internal_response", s.Name+" unavailable (key not stored, store locked, or not the certificate's)")
		proxyError(w, r, fmt.Sprintf("secret-proxy: %s unavailable (key not stored, store locked, or not client_cert's); run `secret-proxy doctor`", s.Name), http.StatusServiceUnavailable)
		p.access.write(ent.done(verdictFailed, http.StatusServiceUnavailable, s.Name+" unavailable"))
		return nil, err
	}
	if !slices.Contains(ent.Secrets, s.Name) {
		ent.Secrets = append(ent.Secrets, s.Name)
	}
	return cc, nil
}

// refusedHint tells a client whose request the server refused (401 or
// 403) which secrets went and what to run, or, when a TOTP code went
// and the server's clock is off from this host's, that.
func (p *Proxy) refusedHint(ctx context.Context, resp *http.Response, ent *access, credentials []string, swaps []swap, host, path string, tls bool) {
	status := strconv.Itoa(resp.StatusCode)
	if skew := totpSkew(swaps, resp.Header.Get("Date"), time.Now()); skew != "" {
		resp.Header.Set(hintHeader, "secret-proxy: the server answered "+status+" to a TOTP code, and "+skew)
		p.logLimitedCtx(ctx, slog.LevelWarn, "totp clock skew", ent.Sandbox, "host", host, "path", path, "reason", skew, "sandbox", ent.Sandbox)
		return
	}
	if !tls { // check requests https only: nothing to run for a plain host
		resp.Header.Set(hintHeader, "secret-proxy used "+strings.Join(credentials, ", ")+" and the server answered "+status+": a wrong or expired stored value, or a key without that permission (`secret-proxy log -n 5` shows what went)")
		return
	}
	resp.Header.Set(hintHeader, "secret-proxy used "+strings.Join(credentials, ", ")+" and the server answered "+status+": run `secret-proxy check "+credentials[0]+"` (a wrong or expired stored value, or a key without that permission)")
}

// noteBodySkip tells, on the answer, why a body the request's bindings
// declare a field in wasn't inspected: a placeholder in it went out as it
// came, and the client (often an agent seeing only a 401) learns why.
func noteBodySkip(resp *http.Response, ent *access) {
	if ent.bodySkip != "" {
		resp.Header.Add("Proxy-Status", proxyNote("request body not inspected: "+ent.bodySkip))
	}
}

// valueOf is the real value a swap of s writes: a minted token's, an
// oauth secret's access token, a rotating secret's current value, or
// the stored one.
func (p *Proxy) valueOf(ctx context.Context, secrets *store.Cache, minted map[*Secret]string, s *Secret) (string, error) {
	return s.plain(p.valueOfKind(ctx, secrets, minted, s))
}

// valueOfKind is valueOf by the secret's kind, before plain.
func (p *Proxy) valueOfKind(ctx context.Context, secrets *store.Cache, minted map[*Secret]string, s *Secret) (string, error) {
	if v, ok := minted[s]; ok {
		return v, nil
	}
	switch {
	case s.OAuth != nil:
		return p.accessToken(ctx, secrets, s)
	case s.JWT != nil:
		return p.signedJWT(ctx, secrets, s)
	case s.TOTP != nil:
		return p.totpCode(ctx, secrets, s)
	case s.IssuedBy != nil && s.IssuedBy.Store:
		return p.current(secrets, s.Name, false) //nolint:contextcheck // a rotated value the store didn't take is retried past this request on purpose (retryRotations)
	case s.IssuedBy != nil:
		return "", &refusal{s.Name + "'s own placeholder stands for no token: send the one its token endpoint answered with", s.Name + " placeholder that stands for no token"}
	case len(s.Rotate) > 0:
		return p.current(secrets, s.Name, true) //nolint:contextcheck // a rotated value the store didn't take is retried past this request on purpose (retryRotations)
	case s.SigV4 != nil && s.SigV4.AssumeRole != nil:
		// Its stored key id is the long-term one, for STS only; a signed
		// request takes the session's (bound).
		return "", &refusal{s.Name + " is a long-term key: it goes to STS only", s.Name + " long-term key refused"}
	}
	return secrets.Get(s.Name)
}

// Classes of skipBody's reasons, each with its own log limit: ordinary
// uploads of a media type no location is read in can't push the lines
// of a limit or a malformed body out of the log.
const (
	skipLimit = ""       // size, spool, coding (with a config key that raises it)
	skipMedia = " media" // a Content-Type or charset no location is read in
	skipParse = " parse" // malformed, or a duplicate at a declared spot
)

// skipBody notes why the request's body wasn't inspected (a placeholder
// in it went out as it came), on the log and, by noteBodySkip, on the
// answer; the first reason stands. "" notes nothing.
func (p *Proxy) skipBody(ctx context.Context, ent *access, host, path, class, why string) {
	if why == "" || ent.bodySkip != "" {
		return
	}
	p.logLimitedCtx(ctx, slog.LevelWarn, "request body not inspected", ent.Sandbox+class, "host", host, "method", ent.Method, "path", path, "reason", why, "sandbox", ent.Sandbox)
	ent.bodySkip = why
}

// reasonNoSNI refuses a swap toward a name the client's TLS handshake
// didn't name: the fix is the client's (fixed text, the access log's too).
const reasonNoSNI = "TLS handshake did not name the bound host (no SNI): connect to the host name, not an IP address, and send it as the TLS server name"

// planRequest is every swap a request inside an intercepted connection
// gets, or why it is refused: the headers and URL (plan), then the body
// when a binding here declares a location in a body of its media type.
// body is the read body (nil when it wasn't read); r.Body still yields
// every byte the client sent. A swap needs a TLS handshake that named
// host (an address literal is never named), so the client and the
// proxy agree on the server; Host matching host is checked before, and
// the upstream's certificate for host is verified on the dial.
func (p *Proxy) planRequest(w http.ResponseWriter, cfg *Config, sb *Sandbox, host, port string, tls, captured bool, sni string, r *http.Request, ent *access, path string) ([]swap, *reqBody, *sigJob, resignJob, error) {
	swaps, err := plan(cfg, sb, host, port, tls, r.Header, r.URL)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ds, err := planDigest(cfg, sb, host, port, tls, captured, r.Header, r.Method, r.URL)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	swaps = append(swaps, ds...)
	var body *reqBody
	media := bodyMedia(r.Header.Values("Content-Type"))
	hasBody := r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
	sealBody := hasBody && cfg.wantsSealBody(sb, r.Method, host, port, r.URL.EscapedPath(), captured)
	if hasBody && (media == "" || media == mediaGRPC && !cfg.declaresGRPC(sb, host, port, r.URL)) && !sealBody {
		// A body of a kind no location is read in goes out as it came (a
		// gRPC one is read by grpcSwapReader, for a method a grpc
		// location names: grpc.go).
		p.skipBody(r.Context(), ent, host, path, skipMedia, cfg.unreadMediaNote(sb, host, port, tls, r.URL, r.Header.Values("Content-Type")))
	}
	if hasBody && (media != "" && cfg.wantsBody(sb, host, port, tls, media) || sealBody) {
		// The whole body is read before any dial: a client trickling it
		// in gets bodyReadTimeout, not the connection's lifetime.
		rc := http.NewResponseController(w)
		rc.SetReadDeadline(time.Now().Add(bodyReadTimeout)) //nolint:errcheck // net/http's own writers (w is one) support it; on a closed connection readBody fails next
		var skip string
		body, skip, err = readBody(r, rc, p.spool, cfg.spoolLimits())
		if err != nil {
			// The deadline stays: the server's drain of the rest of the
			// body ends with it, and the connection closes. (A TLS read
			// that timed out breaks the connection's writes too, so the
			// client may see the close instead of the 400.)
			return nil, nil, nil, nil, err
		}
		rc.SetReadDeadline(time.Time{}) //nolint:errcheck // set just above on the same writer; a closed connection fails the writes after
		p.skipBody(r.Context(), ent, host, path, skipLimit, skip)
		if body != nil && media != "" {
			at, size := body.view()
			p.skipBody(r.Context(), ent, host, path, skipLimit, spooledSkip(cfg, sb, host, port, tls, r.URL, media, at))
			bs, unread, err := planBodyAt(cfg, sb, host, port, tls, r.URL, media, multipartBoundary(r.Header.Values("Content-Type")), at, size)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			p.skipBody(r.Context(), ent, host, path, skipParse, unread)
			swaps = append(swaps, bs...)
		}
	}
	if captured {
		if err := explicitOnlyUsed(swaps); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	if len(swaps) > 0 && sni != host && net.ParseIP(host) == nil {
		return nil, nil, nil, nil, &blocked{reason: reasonNoSNI}
	}
	// Last: it may read the body (to hash it), so only for a request the
	// proxy will otherwise send.
	job, err := planSigV4(w, swaps, r, body, cfg.signCap())
	if err != nil {
		return nil, nil, nil, nil, err
	}
	// The other signers (signers.go), held to the same checks.
	rj, more, err := planResign(w, cfg, sb, host, port, tls, captured, swaps, body, r)
	switch {
	case err != nil:
		return nil, nil, nil, nil, err
	case rj != nil && sni != host && net.ParseIP(host) == nil:
		return nil, nil, nil, nil, &blocked{reason: reasonNoSNI}
	case captured:
		if err := explicitOnlyUsed(more); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	swaps = append(swaps, more...)
	if err := plainOnly(swaps, tls); err != nil {
		return nil, nil, nil, nil, err
	}
	return swaps, body, job, rj, plainTokens(cfg, swaps, tls, r.Method, host, port, r.URL.EscapedPath())
}

// forward runs rp, then done, also when rp panics: the request still
// went out, maybe with a swapped secret, so it's logged all the same.
// done gets "" for a normal end, reasonCutOff for http.ErrAbortHandler
// (a response cut off mid-stream, by the client, the upstream or the
// proxy itself) and reasonPanic for any other panic. The panic goes on
// to net/http, which drops the connection (and logs any but
// ErrAbortHandler).
func forward(rp *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request, done func(reason string)) {
	defer func() {
		v := recover()
		switch v {
		case nil:
			done("")
		case http.ErrAbortHandler: // the panic value itself, as net/http compares it
			done(reasonCutOff)
		default:
			done(reasonPanic)
		}
		if v != nil {
			panic(v)
		}
	}()
	rp.ServeHTTP(w, r)
}

// refuse answers 403 (a gRPC client: PERMISSION_DENIED, proxyError).
// The client's body and the proxy's log get the whole reason;
// Proxy-Status and the access log get fixed text (see fixedReason).
func (p *Proxy) refuse(w http.ResponseWriter, r *http.Request, ent *access, err error) {
	p.logLimitedCtx(r.Context(), slog.LevelWarn, "refuse", ent.Sandbox, "sandbox", ent.Sandbox, "host", ent.Host, "method", ent.Method, "path", p.safePath(r.URL.Path), "reason", clip(err.Error()))
	setProxyStatus(w.Header(), "http_request_denied", fixedReason(err))
	proxyError(w, r, "secret-proxy: refused: "+err.Error(), http.StatusForbidden)
	ent.Secrets = nil
	p.access.write(ent.done(verdictBlocked, http.StatusForbidden, fixedReason(err)))
}

// fixedReason is an error's text for the access log: nothing in it comes
// from the client.
func fixedReason(err error) string {
	var rf *refusal
	var b *blocked
	switch {
	case errors.As(err, &rf):
		return rf.fixed
	case errors.As(err, &b):
		return b.reason
	}
	return "refused"
}

// plainHTTP forwards absolute-form http:// requests. Nothing is
// swapped over cleartext, and a placeholder there is refused, but for a
// host:port a secret with dangerously_allow_plaintext is bound to: there
// the request takes bound's path, swaps and scrub, for those secrets only.
func (p *Proxy) plainHTTP(w http.ResponseWriter, r *http.Request, name string) {
	host, port := splitTarget(r.URL.Host, "80")
	ent := p.entry(r.Context(), name, r.Method, host, port)
	ent.Check, ent.CheckKeyless = takeCheckID(r.Header.Clone()) // bound takes its own
	if !p.checkTarget(r.Context(), w, ent, host, port) {
		return
	}
	cfg, _, sb, err := p.scope(name)
	if err == nil && cfg.swapsPlain(sb, host, port) {
		p.bound(host, port, name, false, host, false).ServeHTTP(w, r)
		return
	}
	r.Header.Del(checkIDHeader)
	if err == nil && sb != nil {
		err = sb.check(cfg, host, port)
	}
	if err == nil {
		_, err = plan(cfg, sb, host, port, false, r.Header, r.URL)
	}
	if err == nil {
		_, err = planDigest(cfg, sb, host, port, false, false, r.Header, r.Method, r.URL)
	}
	if err != nil {
		p.refuse(w, r, ent, err)
		return
	}
	r.Header.Del(certHeader) // the proxy's own header (a cert's placeholder in it was refused above)
	cw := &countWriter{ResponseWriter: w}
	var upBytes atomic.Int64
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &countReader{ReadCloser: r.Body, n: &upBytes}
	}
	status := 0
	var upErr error
	rp := &httputil.ReverseProxy{
		Transport: spellingTransport{upstreamFor(r, p.transportFor(sb, nil))}, // a login on a connection of its own
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Host = "" // from the absolute URL
		},
		ModifyResponse: func(resp *http.Response) error {
			status = resp.StatusCode
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			upErr = err
			status = upstreamError(w, r, sb != nil, err, "upstream error")
		},
		ErrorLog: slogDiscard(),
	}
	sw, r := keepSpelling(cw, r, nil)
	forward(rp, sw, r, func(stop string) {
		ent.Up, ent.Down = upBytes.Load(), cw.n
		p.access.write(ent.result(status, upErr).stopped(stop))
	})
}

// oneConnListener hands out one connection, then blocks until Close
// (http.Server's ConnState calls it when the connection ends), so
// http.Server can serve a single hijacked TLS connection. The connection
// goes as it is: net/http serves h2 only on a *tls.Conn.
type oneConnListener struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
	ch   chan net.Conn
}

func newOneConnListener(c net.Conn) *oneConnListener {
	l := &oneConnListener{conn: c, done: make(chan struct{}), ch: make(chan net.Conn, 1)}
	l.ch <- c
	return l
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func slogDiscard() *log.Logger { return log.New(io.Discard, "", 0) }

// safePath is a request path fit for the proxy's log: no placeholder
// (one in a path is refused, and the log says which secret), at most 200
// bytes.
func (p *Proxy) safePath(path string) string {
	for _, s := range p.config().Secrets {
		if s.Placeholder != "" {
			path = strings.ReplaceAll(path, s.Placeholder, "<"+s.Name+" placeholder>")
		}
	}
	return clip(path)
}

// checkTarget is the one gate every target host passes before any policy,
// log line or dial: a host name or address literal of at most 253 bytes,
// with no placeholder in it, and a port in canonical decimal (validPort:
// "0443" would dial 443 past a deny on it). Anything else is answered
// 400 here and logged as "(invalid)", so no client-chosen text of any
// length reaches either log.
func (p *Proxy) checkTarget(ctx context.Context, w http.ResponseWriter, ent *access, host, port string) bool {
	reason := ""
	// The placeholder scan comes first: a placeholder can be longer than
	// a DNS label (63 bytes), and the reason should still name its
	// secret (a secret in a host name is the DNS-exfiltration shape).
	for _, s := range p.config().Secrets {
		if s.Placeholder != "" && strings.Contains(host, strings.ToLower(s.Placeholder)) {
			reason = s.Name + " placeholder in the target host"
			break
		}
	}
	if reason == "" && (!hostname.Valid(host) || !validPort(port)) {
		reason = "invalid target host"
	}
	if reason == "" {
		return true
	}
	ent.Host = "(invalid):" + ent.Host[strings.LastIndexByte(ent.Host, ':')+1:]
	p.logLimitedCtx(ctx, slog.LevelWarn, "refuse", ent.Sandbox, "sandbox", ent.Sandbox, "method", ent.Method, "reason", reason)
	setProxyStatus(w.Header(), "http_request_error", reason)
	http.Error(w, "secret-proxy: refused: "+reason, http.StatusBadRequest)
	p.access.write(ent.done(verdictBlocked, http.StatusBadRequest, reason))
	return false
}

// logLimited writes a per-request line (refuse, upstream error,
// unavailable, response body cut, inject) to the proxy's log at
// most logMax times a minute per message and key (the sandbox, "host" for
// the host's clients; inject adds the secret), then once how many it left
// out. A sandbox looping
// on refused or failing targets, or an offline laptop retrying every
// host, can't grow the log (unrotated under launchd) without end, and
// one client's flood never hides another's lines.
func (p *Proxy) logLimited(level slog.Level, msg, key string, args ...any) {
	p.logLimitedCtx(context.Background(), level, msg, key, args...)
}

// logLimitedCtx is logLimited for a caller that holds the request's
// context.
func (p *Proxy) logLimitedCtx(ctx context.Context, level slog.Level, msg, key string, args ...any) {
	v, _ := p.logLimits.LoadOrStore(msg+"\x00"+key, &limiter{})
	ok, dropped := v.(*limiter).allowN(time.Now(), logMax, time.Minute) //nolint:forcetypeassert // logLimits holds only *limiter (the LoadOrStore above)
	if dropped > 0 {
		p.log.Log(ctx, level, msg+" lines not logged (more than the limit a minute)", "key", key, "count", dropped)
	}
	if ok {
		p.log.Log(ctx, level, msg, args...)
	}
}

// logMax is logLimited's per-minute allowance.
var logMax = 30

// clip cuts text a client shaped (a refusal naming its header) to 200
// bytes for the proxy's log.
func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// safeSNI is an SNI fit for the proxy's log: a host name or "(invalid)",
// and never a placeholder.
func (p *Proxy) safeSNI(sni string) string {
	// Placeholders first, as in checkTarget: one longer than a label
	// still names its secret.
	for _, s := range p.config().Secrets {
		if s.Placeholder != "" && strings.Contains(hostname.Norm(sni), strings.ToLower(s.Placeholder)) {
			return "(" + s.Name + " placeholder)"
		}
	}
	if sni != "" && !hostname.Valid(hostname.Norm(sni)) {
		return "(invalid)"
	}
	return sni
}
