// Package relay holds agent-relay (a filtered ssh-agent) and gpg-relay (a
// filtered gpg-agent): commands of their own that run beside a sandbox,
// never inside the proxy. It also holds what every relay shares, smtp-relay
// included: the relay log (relaylog.go) and the private Unix socket setup.
package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"

	"golang.org/x/crypto/ssh"
)

// agent-relay: an ssh-agent socket for a sandbox that passes on only
// what logging in with a key needs (list, sign a userauth request,
// session-bind) to a dedicated agent on the host. The sandbox can sign
// with the agent's keys but can't read, add, remove or lock them, and
// every signature is logged with its key's fingerprint. Where ssh may
// connect is the proxy's business (a raw host:22 entry), not the relay's.

const agentRelayUsage = `usage: secret-proxy agent-relay -listen PATH -agent PATH [-name NAME] [-log FILE]
         [-key FINGERPRINT]... [-sign-git] [-any-data] [-allow-own-agent]

Serves PATH (a Unix socket, mode 600) as a filtered ssh-agent in front
of the agent at -agent. Passed on: listing keys, session-bind@openssh.com,
and signing an SSH login (userauth) request with a key the agent holds.
Refused: adding, removing or locking keys, other extensions, and signing
anything else (git commit or ssh-keygen -Y signatures, or a login that
names another key than the one asked to sign).
Give it a dedicated agent holding only the keys the sandbox may use.
Forward PATH into the sandbox (ssh -R, a mount).

-key FINGERPRINT narrows it to that key (SHA256:..., as ssh-add -l or
ssh-keygen -l prints it; repeat it or give a comma list): the sandbox
lists and signs with no other. A key's fingerprint grants its
certificates too (each logged once); a certificate's own (its whole
blob's) grants that certificate, whose logins name it, not the key.
-sign-git also signs git commits and tags (ssh-keygen -Y signatures in
namespace "git"). -any-data signs any data. -allow-own-agent
takes this shell's SSH_AUTH_SOCK as -agent, so every key you loaded
signs logins for the sandbox. Each of the last three logs a warning line
at start, since nothing else shows how a relay runs.

One JSON line per signature (at most 60 a minute), written before the
agent signs (no line, no signature), and per refusal (at most 30 lines
a minute) goes to -log (default stderr): time, NAME, the key's SHA256
fingerprint, an ssh-keygen -Y signature's namespace, never the data signed.`

// The agent protocol (draft-miller-ssh-agent): uint32 length, then the
// message, whose first byte is its type.
const (
	agentFailure            = 5
	agentcRequestIdentities = 11
	agentIdentitiesAnswer   = 12
	agentcSignRequest       = 13
	agentSignResponse       = 14
	agentcExtension         = 27

	sshMsgUserauthRequest = 50 // what a login signature covers, after the session id

	agentSessionBind = "session-bind@openssh.com"
	maxAgentMsg      = 256 << 10 // OpenSSH's own cap
	maxRelayConns    = 16
	relayIdle        = 10 * time.Minute // a client connection with no request
	relayAgentWait   = time.Minute      // the agent's answer to one request
	signsPerMin      = 60               // a login needs one or two

	sshsigMagic = "SSHSIG"
	gitSigNS    = "git" // the namespace git signs commits and tags in
)

var (
	// fingerprintRe is ssh-keygen -l's SHA256 form: 32 bytes, unpadded base64.
	fingerprintRe = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	// namespaceRe is an SSHSIG namespace a sign line may name; others
	// stay out.
	namespaceRe = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,64}$`)
	// refusalNamespaces are the ones a refusal line names: a refused
	// request comes from anyone who reaches the socket, and any other
	// text it chose would reach a log agents read.
	refusalNamespaces = map[string]bool{gitSigNS: true, "file": true, "email": true}
)

type agentRelay struct {
	name     string
	upstream string          // the dedicated agent's socket
	anyData  bool            // sign any data, not only userauth requests
	signGit  bool            // also sign SSHSIG blobs in namespace "git"
	keys     map[string]bool // -key fingerprints; nil: every key the agent holds
	log      io.Writer
	now      func() time.Time

	mu         sync.Mutex
	window     time.Time // start of the current minute of refusal lines
	refusals   int       // refusal lines written in it
	suppressed int       // refusal lines dropped since the last one written
	signWindow time.Time // start of the current minute of signatures
	signs      int       // signatures passed on in it

	grantMissNoted bool            // the line saying -key matches no held key is written
	certsNoted     map[string]bool // certificates granted through their key's -key, logged
}

// agentRelayConfig is a parsed agent-relay command line.
type agentRelayConfig struct {
	listen, logPath string
	relay           *agentRelay
	warnings        []string // one per loosening flag, logged at start
}

// RunAgent runs `secret-proxy agent-relay`.
func RunAgent(args []string) error {
	cfg, err := parseAgentRelay(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Println(agentRelayUsage)
		return nil
	} else if err != nil {
		return err
	}
	ln, closeLog, err := cfg.start(os.Stderr)
	if err != nil {
		return err
	}
	defer closeLog()
	defer ln.Close()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() { <-sig; ln.Close() }()
	err = cfg.relay.serve(ln)
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// start does what comes before serving: opens the log, listens, and
// logs a warning per loosening flag (to stderr as well when the log is
// a file).
func (cfg agentRelayConfig) start(stderr io.Writer) (net.Listener, func(), error) {
	r := cfg.relay
	w, closeLog, err := OpenLog(cfg.logPath)
	if err != nil {
		return nil, nil, err
	}
	r.log, r.now = w, time.Now
	ln, err := ListenPrivateUnix(cfg.listen)
	if err != nil {
		closeLog()
		return nil, nil, err
	}
	if cfg.logPath == "" {
		stderr = nil // the log is stderr already
	}
	note := func(warning string) error { return r.note(agentEvent{Event: "warning", Reason: warning}) }
	if err := warnStart("agent-relay", cfg.warnings, note, stderr); err != nil {
		ln.Close()
		closeLog()
		return nil, nil, err
	}
	return ln, closeLog, nil
}

// parseAgentRelay reads agent-relay's flags and checks them, all but the
// sockets themselves. flag.ErrHelp for -h.
func parseAgentRelay(args []string) (agentRelayConfig, error) {
	fs := flag.NewFlagSet("agent-relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "")
	upstream := fs.String("agent", "", "")
	name := fs.String("name", "", "")
	logPath := fs.String("log", "", "")
	anyData := fs.Bool("any-data", false, "")
	signGit := fs.Bool("sign-git", false, "")
	allowOwn := fs.Bool("allow-own-agent", false, "")
	var keys map[string]bool
	badKey := false // the flag package's own error quotes the value
	fs.Func("key", "", func(s string) error {
		list := cli.SplitList(s)
		if keys == nil {
			keys = map[string]bool{}
		}
		for _, k := range list {
			keys[k] = true
			badKey = badKey || !fingerprintRe.MatchString(k)
		}
		if len(list) == 0 || badKey {
			badKey = true
			return errors.New("bad -key")
		}
		return nil
	})
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return agentRelayConfig{}, err
	} else if badKey {
		// Not the flag package's message, which quotes the value: a
		// value pasted into the wrong flag might be a secret.
		return agentRelayConfig{}, errors.New("agent-relay: -key takes a key's SHA256 fingerprint, as ssh-keygen -l prints it (SHA256: and 43 characters); repeat it or give a comma list")
	} else if err != nil || *listen == "" || *upstream == "" || fs.NArg() > 0 {
		return agentRelayConfig{}, cli.UsageError{Cmd: "agent-relay", Msg: "agent-relay: bad arguments"}
	}
	if *name != "" && !cli.IsSandboxName(*name) {
		return agentRelayConfig{}, errors.New("agent-relay: -name: lowercase letters, digits, '-' and '_'")
	}
	if sock := os.Getenv("SSH_AUTH_SOCK"); !*allowOwn && sock != "" && sameFile(sock, *upstream) {
		return agentRelayConfig{}, errors.New("agent-relay: -agent is this shell's SSH_AUTH_SOCK; give the sandbox a dedicated agent (ssh-agent -a PATH) holding only its keys")
	}
	cfg := agentRelayConfig{
		listen: *listen, logPath: *logPath,
		relay: &agentRelay{name: *name, upstream: *upstream, anyData: *anyData, signGit: *signGit, keys: keys},
	}
	if *allowOwn {
		if keys == nil {
			cfg.warnings = append(cfg.warnings, "-allow-own-agent: every key in this agent can sign logins for any host the sandbox reaches; narrow it with -key")
		} else {
			cfg.warnings = append(cfg.warnings, "-allow-own-agent: the keys -key names can sign logins for any host the sandbox reaches")
		}
	}
	if *signGit {
		cfg.warnings = append(cfg.warnings, "-sign-git: the sandbox can sign git commits and tags with the agent's keys")
	}
	if *anyData {
		cfg.warnings = append(cfg.warnings, "-any-data: the sandbox can sign any data with the agent's keys (git and other ssh-keygen -Y signatures, certificates if a key is a CA)")
	}
	return cfg, nil
}

// sameFile: a and b are the same socket (paths may differ).
func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

func (r *agentRelay) serve(ln net.Listener) error {
	slots := make(chan struct{}, maxRelayConns)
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
			r.refusal(agentEvent{Reason: "connection limit"})
			c.Close()
		}
	}
}

// handle relays one client connection: each request is checked, then
// sent to its own upstream connection and the answer copied back.
func (r *agentRelay) handle(c net.Conn) {
	defer c.Close()
	s := &agentSession{r: r}
	defer s.close()
	for {
		_ = c.SetDeadline(r.now().Add(relayIdle))
		msg, err := readAgentMsg(c)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
				r.refusal(agentEvent{Reason: err.Error()})
			}
			return
		}
		reply, keep := s.answer(msg)
		if !keep || writeAgentMsg(c, reply) != nil {
			return
		}
	}
}

// agentSession is one client connection's link to the agent, dialed at
// its first request that passes.
type agentSession struct {
	r  *agentRelay
	up net.Conn
}

func (s *agentSession) close() {
	if s.up != nil {
		s.up.Close()
	}
}

// agentFail is SSH_AGENT_FAILURE, the answer to whatever is refused.
var agentFail = []byte{agentFailure}

// answer checks one request and, if it may pass, gets the agent's
// answer to it. keep false closes the client's connection.
func (s *agentSession) answer(msg []byte) (reply []byte, keep bool) {
	r := s.r
	req, ok := r.check(msg)
	if !ok {
		ev := agentEvent{Reason: req.what}
		if refusalNamespaces[req.namespace] {
			ev.Namespace = req.namespace
		}
		r.refusal(ev)
		return agentFail, true
	}
	if s.up == nil {
		up, err := net.DialTimeout("unix", r.upstream, 5*time.Second) //nolint:noctx // a client's session has no context: a local socket, bounded by its timeout
		if err != nil {
			r.refusal(agentEvent{Reason: "agent: " + err.Error()})
			return agentFail, true
		}
		s.up = up
	}
	_ = s.up.SetDeadline(r.now().Add(relayAgentWait))
	signFailed := func(reason string) {
		if req.what == "sign" {
			_ = r.note(agentEvent{Event: "sign-failed", Key: req.key, Reason: reason})
		}
	}
	if req.what == "sign" {
		if ok, keep := s.admitSign(req); !ok {
			return agentFail, keep
		}
	}
	if err := writeAgentMsg(s.up, msg); err != nil {
		signFailed("agent: " + err.Error())
		return nil, false
	}
	reply, err := readAgentMsg(s.up)
	if err != nil {
		signFailed("agent: " + err.Error())
		return nil, false
	}
	switch {
	case req.what == "sign" && reply[0] != agentSignResponse:
		signFailed("the agent refused")
	case req.what == "list" && r.keys != nil:
		if reply, err = r.granted(reply); err != nil {
			r.refusal(agentEvent{Reason: "agent: " + err.Error()})
			return nil, false
		}
	}
	return reply, true
}

// admitSign decides a sign request against the agent's own keys, -key
// and the rate cap, then logs the signature: no line, no signature.
func (s *agentSession) admitSign(req agentRequest) (ok, keep bool) {
	r := s.r
	held, err := agentKeys(s.up)
	if err != nil {
		r.refusal(agentEvent{Reason: "agent: " + err.Error()})
		return false, false
	}
	if r.keys != nil && !r.holdsGranted(held) {
		r.noGrantedKey()
	}
	var refused agentEvent
	switch {
	case !held[string(req.blob)]:
		// Checked first, so the lines below name only real keys,
		// never one the client made up.
		refused = agentEvent{Reason: "sign with a key the agent doesn't hold"}
	case r.keys != nil && !r.grants(req.blob):
		refused = agentEvent{Key: req.key, Reason: "sign with a key -key doesn't grant"}
	case r.keys != nil && !r.noteCert(req.blob):
		return false, true // its line couldn't be written: no signature either
	case !r.signSlot():
		refused = agentEvent{Key: req.key, Reason: "more than 60 signatures a minute"}
	default:
		return r.note(agentEvent{Event: "sign", Key: req.key, Namespace: req.namespace}) == nil, true
	}
	r.refusal(refused)
	return false, true
}

// holdsGranted: one of the held keys (public blobs) is one -key names.
func (r *agentRelay) holdsGranted(held map[string]bool) bool {
	for blob := range held {
		if r.grants([]byte(blob)) {
			return true
		}
	}
	return false
}

// noGrantedKey logs, once, that the agent holds none of the keys -key
// names, so a mistyped fingerprint doesn't fail in silence.
func (r *agentRelay) noGrantedKey() {
	r.mu.Lock()
	done := r.grantMissNoted
	r.grantMissNoted = true
	r.mu.Unlock()
	if !done {
		_ = r.note(agentEvent{Event: "warning", Reason: "the agent holds none of the keys -key names: check the fingerprints against ssh-add -l on the agent (a refused signature's key names one the sandbox asked for, any key the agent holds), or load the key"})
	}
}

// agentRequest is what a client message asks for.
type agentRequest struct {
	what      string // "list", "sign", "session-bind", or why it's refused
	blob      []byte // sign: the key's public blob
	key       string // sign: its fingerprint
	namespace string // sign: an SSHSIG blob's namespace, when the log may name it
}

// check says what msg asks for and whether it may pass.
func (r *agentRelay) check(msg []byte) (agentRequest, bool) {
	switch msg[0] {
	case agentcRequestIdentities:
		if len(msg) != 1 {
			return agentRequest{what: "malformed list request"}, false
		}
		return agentRequest{what: "list"}, true
	case agentcSignRequest:
		blob, rest, ok := sshString(msg[1:])
		if !ok || len(blob) == 0 {
			return agentRequest{what: "malformed sign request"}, false
		}
		data, rest, ok := sshString(rest)
		if !ok || len(rest) != 4 {
			return agentRequest{what: "malformed sign request"}, false
		}
		req := agentRequest{what: "sign", blob: blob, key: fingerprint(blob)}
		ns, sshsig := sshsigNamespace(data)
		if sshsig && namespaceRe.MatchString(ns) {
			req.namespace = ns
		}
		key, login := loginKey(data)
		switch {
		case r.anyData, login && signsLogin(blob, key), r.signGit && sshsig && ns == gitSigNS:
			return req, true
		case login:
			// The login would prove a key other than the one signing it:
			// only a client getting around -key, or around a certificate's
			// limits with its plain key, sends it.
			req.what = "sign a login that names another key than the one asked to sign"
		case sshsig && ns == gitSigNS:
			req.what = "sign a git signature (start the relay with -sign-git to allow it)"
		case sshsig:
			req.what = "sign an ssh-keygen -Y signature"
		default:
			req.what = "sign data that isn't an SSH login request"
		}
		return req, false
	case agentcExtension:
		name, _, ok := sshString(msg[1:])
		if ok && string(name) == agentSessionBind {
			return agentRequest{what: "session-bind"}, true
		}
		return agentRequest{what: "extension not allowed"}, false
	}
	return agentRequest{what: fmt.Sprintf("request type %d not allowed", msg[0])}, false
}

// signsLogin: the key blob may sign a login that names key. That is key
// itself or, for a plain key, a certificate of it: OpenSSH asks for that
// when the certificate is a file (CertificateFile, KEY-cert.pub) and the
// agent holds only the key, and the login still proves the key that signs
// it. Never the reverse: a certificate signing for its plain key would
// skip its principals, expiry and options.
func signsLogin(blob, key []byte) bool {
	return bytes.Equal(key, blob) || bytes.Equal(certKey(key), blob)
}

// loginKey is the public key blob in what a client signs to log in
// (RFC 4252 section 7), the key the server checks the signature with:
// string session id, byte SSH_MSG_USERAUTH_REQUEST, strings user,
// service and method ("publickey", or OpenSSH's hostbound variant,
// which adds the server's host key after the key), boolean TRUE,
// strings algorithm and key, and nothing after. ok only when every
// field is there. An SSHSIG blob (git, ssh-keygen -Y) starts with
// "SSHSIG" and fails at the first check.
func loginKey(data []byte) ([]byte, bool) {
	id, rest, ok := sshString(data)
	if !ok || len(id) == 0 || len(rest) == 0 || rest[0] != sshMsgUserauthRequest {
		return nil, false
	}
	rest = rest[1:]
	var method []byte
	for range 3 { // user, service, method
		if method, rest, ok = sshString(rest); !ok {
			return nil, false
		}
	}
	hostbound := string(method) == "publickey-hostbound-v00@openssh.com"
	if string(method) != "publickey" && !hostbound || len(rest) == 0 || rest[0] != 1 {
		return nil, false
	}
	if _, rest, ok = sshString(rest[1:]); !ok { // algorithm
		return nil, false
	}
	key, rest, ok := sshString(rest)
	if !ok || len(key) == 0 {
		return nil, false
	}
	if hostbound {
		if _, rest, ok = sshString(rest); !ok {
			return nil, false
		}
	}
	return key, len(rest) == 0
}

// sshsigNamespace: data is what ssh-keygen -Y sign, and git through it,
// hands the agent (PROTOCOL.sshsig, "Signed Data"): "SSHSIG", then the
// strings namespace, reserved (empty), hash algorithm and the message's
// hash, and nothing after. ok only when every field is well formed.
func sshsigNamespace(data []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(data, []byte(sshsigMagic))
	if !ok {
		return "", false
	}
	ns, rest, ok := sshString(rest)
	if !ok || len(ns) == 0 {
		return "", false
	}
	reserved, rest, ok := sshString(rest)
	if !ok || len(reserved) != 0 {
		return "", false
	}
	alg, rest, ok := sshString(rest)
	if !ok {
		return "", false
	}
	hash, rest, ok := sshString(rest)
	if !ok || len(rest) != 0 {
		return "", false
	}
	if want := map[string]int{"sha256": 32, "sha512": 64}[string(alg)]; want == 0 || len(hash) != want {
		return "", false
	}
	return string(ns), true
}

// identity is one key in an identities answer.
type identity struct{ blob, comment []byte }

// identities reads the keys in an identities answer. Bytes after the
// last key are ignored, as the relay always did: they can't change
// which keys parse, and granted's rebuilt answer leaves them out.
func identities(reply []byte) ([]identity, error) {
	if len(reply) < 5 || reply[0] != agentIdentitiesAnswer {
		return nil, errors.New("unexpected identities answer")
	}
	n := binary.BigEndian.Uint32(reply[1:])
	rest := reply[5:]
	var keys []identity
	for range n {
		var k identity
		var ok bool
		if k.blob, rest, ok = sshString(rest); !ok {
			return nil, errors.New("malformed identities answer")
		}
		if k.comment, rest, ok = sshString(rest); !ok {
			return nil, errors.New("malformed identities answer")
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// granted rewrites an identities answer to hold only the keys -key
// names; any other answer (a failure) passes as it is.
func (r *agentRelay) granted(reply []byte) ([]byte, error) {
	if reply[0] != agentIdentitiesAnswer {
		return reply, nil
	}
	keys, err := identities(reply)
	if err != nil {
		return nil, err
	}
	var out []byte
	n := uint32(0)
	for _, k := range keys {
		if r.grants(k.blob) && r.noteCert(k.blob) {
			out = append(out, sshStringBytes(k.blob)...)
			out = append(out, sshStringBytes(k.comment)...)
			n++
		}
	}
	if n == 0 {
		r.noGrantedKey()
	}
	return append(binary.BigEndian.AppendUint32([]byte{agentIdentitiesAnswer}, n), out...), nil
}

// sshStringBytes is b as an SSH wire string.
func sshStringBytes(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...) //nolint:gosec // G115: b came out of an agent message, under maxAgentMsg
}

// agentKeys asks the agent on up for its keys, by public blob.
func agentKeys(up net.Conn) (map[string]bool, error) {
	if err := writeAgentMsg(up, []byte{agentcRequestIdentities}); err != nil {
		return nil, err
	}
	reply, err := readAgentMsg(up)
	if err != nil {
		return nil, err
	}
	ids, err := identities(reply)
	if err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	for _, k := range ids {
		keys[string(k.blob)] = true
	}
	return keys, nil
}

// sshString splits an SSH wire string (uint32 length, bytes) off b.
func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) { //nolint:gosec // G115: len(b) >= 4 above, so not negative
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// grants: -key names blob, by its own fingerprint or, for an OpenSSH
// certificate, by its key's, which is what ssh-add -l and ssh-keygen -l
// print for one. So a key's fingerprint grants its certificates too,
// and a certificate's own (the whole blob's, as the log names it)
// grants that certificate alone.
func (r *agentRelay) grants(blob []byte) bool {
	if r.keys[fingerprint(blob)] {
		return true
	}
	k := certKey(blob)
	return k != nil && r.keys[fingerprint(k)]
}

// noteCert logs, once per certificate, one granted through its key's
// -key fingerprint rather than its own, so a relay started before
// certificates were matched that way shows what it now lets through.
// false: the line couldn't be written, and the certificate is withheld.
func (r *agentRelay) noteCert(blob []byte) bool {
	fp := fingerprint(blob)
	if r.keys[fp] {
		return true
	}
	r.mu.Lock()
	done := r.certsNoted[fp]
	r.mu.Unlock()
	if done {
		return true
	}
	if r.note(agentEvent{Event: "warning", Key: fp, Reason: "a certificate granted through its key's -key fingerprint"}) != nil {
		return false
	}
	r.mu.Lock()
	if r.certsNoted == nil {
		r.certsNoted = map[string]bool{}
	}
	r.certsNoted[fp] = true
	r.mu.Unlock()
	return true
}

// certKey is the plain public key blob inside an OpenSSH certificate
// (a *-cert-v01@openssh.com blob), nil for any other blob or one that
// doesn't parse.
func certKey(blob []byte) []byte {
	typ, _, ok := sshString(blob)
	if !ok || !bytes.HasSuffix(typ, []byte("-cert-v01@openssh.com")) {
		return nil
	}
	pk, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil
	}
	c, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil
	}
	return c.Key.Marshal()
}

// fingerprint is OpenSSH's SHA256 fingerprint of a public key blob.
func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func readAgentMsg(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxAgentMsg {
		return nil, fmt.Errorf("message of %d bytes (1-%d)", n, maxAgentMsg)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return msg, nil
}

func writeAgentMsg(w io.Writer, msg []byte) error {
	b := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint32(b, uint32(len(msg))) //nolint:gosec // G115: a message read under maxAgentMsg, or rebuilt smaller from one
	copy(b[4:], msg)
	_, err := w.Write(b)
	return err
}

// signSlot takes one of the minute's signatures, if any are left.
func (r *agentRelay) signSlot() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if now.Sub(r.signWindow) >= time.Minute {
		r.signWindow, r.signs = now, 0
	}
	if r.signs >= signsPerMin {
		return false
	}
	r.signs++
	return true
}

// refusal logs a refused request, at most RefusalsPerMin lines a minute
// so a sandbox can't fill the disk; the next line written says how many
// were dropped.
func (r *agentRelay) refusal(ev agentEvent) {
	r.mu.Lock()
	now := r.now()
	if now.Sub(r.window) >= time.Minute {
		r.window, r.refusals = now, 0
	}
	if r.refusals >= RefusalsPerMin {
		r.suppressed++
		r.mu.Unlock()
		return
	}
	r.refusals++
	r.mu.Unlock()
	ev.Event = "refused"
	_ = r.note(ev) // a refusal that can't be logged is still refused
}

// agentEvent is what a log line says beyond its time and relay.
type agentEvent struct {
	Event     string `json:"event"`
	Key       string `json:"key,omitempty"`       // the key's fingerprint
	Namespace string `json:"namespace,omitempty"` // an ssh-keygen -Y signature's
	Reason    string `json:"reason,omitempty"`
}

// note writes one log line: a signature (event "sign", with the key),
// a refusal, a failure or a start warning (with the reason). Never the
// data signed.
func (r *agentRelay) note(ev agentEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	line, err := json.Marshal(struct {
		Time  string `json:"time"`
		Relay string `json:"relay,omitempty"`
		agentEvent
		Suppressed int `json:"suppressed,omitempty"`
	}{r.now().UTC().Format(time.RFC3339Nano), r.name, ev, r.suppressed})
	if err != nil {
		return err
	}
	if _, err := r.log.Write(append(line, '\n')); err != nil {
		return err
	}
	r.suppressed = 0
	return nil
}
