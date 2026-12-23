package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/store"
)

// DefaultState is the state dir when -state is not given.
func DefaultState() string {
	h, _ := os.UserHomeDir()
	if runtime.GOOS == "darwin" {
		return filepath.Join(h, "Library", "Application Support", "secret-proxy")
	}
	if x := os.Getenv("XDG_STATE_HOME"); x != "" {
		return filepath.Join(x, "secret-proxy")
	}
	return filepath.Join(h, ".local", "state", "secret-proxy")
}

// MayCreateConfig reports whether `add` may create the config: it creates a
// missing config only at the real default path, however it was named (no
// flags, or -config spelling it out). Anywhere else a missing file is a
// typo, and a fresh config would store into the Keychain.
func MayCreateConfig(cfgPath string) bool {
	return filepath.Clean(cfgPath) == filepath.Clean(defaultConfig())
}

func defaultConfig() string { return filepath.Join(DefaultState(), "config.json") }

const serveUsage = `usage: secret-proxy serve [-log FILE]

Runs the proxy; launchd or systemd runs it for you (see setup). Its own
log goes to stderr, or with -log to FILE, rotated at 10 MiB with one
older file (FILE.1); stdout and stderr then go to FILE too. The macOS
LaunchAgent uses -log, since launchd never rotates its log files.`

// Serve runs `secret-proxy serve`, the proxy itself (launchd or systemd
// starts it).
func Serve(state, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	logPath := fs.String("log", "", "")
	if pos, err := cli.ParseArgs(fs, args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(serveUsage)
		return nil
	} else if err != nil || len(pos) > 0 {
		return cli.UsageError{Cmd: "serve", Msg: "serve takes only -log FILE"}
	}
	if *logPath == "" {
		return serveWith(state, cfgPath, slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	}
	l, err := openServeLog(*logPath)
	if err != nil {
		// A log that can't be opened mustn't take the proxy (and every
		// opted-in client's egress) down: stderr, as without -log.
		log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
		log.Error("can't open the log file; logging to stderr", "path", *logPath, "err", err.Error())
		return serveWith(state, cfgPath, log)
	}
	log := slog.New(slog.NewJSONHandler(l, nil))
	// Through the log, so it rotates even while launchd restarts a
	// proxy that fails at start every few seconds.
	if err := serveWith(state, cfgPath, log); err != nil {
		log.Error("serve stopped", "err", err.Error())
		return err
	}
	return nil
}

func serveWith(state, cfgPath string, log *slog.Logger) error {
	// The proxy limits the CA to its config's hosts and rewrites ca.pem:
	// never for a config the state doesn't serve.
	if err := checkOwner(state, cfgPath); err != nil {
		return err
	}
	if _, err := loadConfig(cfgPath); err != nil {
		return err
	}
	authority, err := ca.LoadOrCreate(state)
	if err != nil {
		return err
	}
	p, err := newProxy(cfgPath, authority, log)
	if err != nil {
		return err
	}
	// The store socket (storesock.go): add and set from a shell outside
	// the GUI session, where the Keychain takes no writes, hand values to
	// this proxy. Without it they only can't do that. Opened before any
	// listener: ListenPrivateUnix sets the process umask for a moment.
	if runtime.GOOS == "darwin" {
		sock := filepath.Join(state, storeSocket)
		outside := outsideGUI()
		if _, err := p.listenStore(sock, outside); err != nil {
			log.Error("store socket: add and set from an SSH session can't hand values to this proxy", "socket", sock, "err", err.Error())
		} else if outside != "" {
			log.Warn("store socket: refusing values, since this proxy can't write the Keychain either; run it as the LaunchAgent, in the GUI session", "why", outside)
		} else {
			log.Info("store socket listening", "socket", sock)
		}
	}
	cfg := p.config()
	if _, err := ca.WriteBundle(state, cfg.ExtraRoots); err != nil {
		return err
	}
	if h, _, err := net.SplitHostPort(cfg.Listen); err != nil || !net.ParseIP(h).IsLoopback() {
		log.Warn("listening off loopback: anyone who reaches this port can use the bound secrets", "listen", cfg.Listen)
	}
	ln, err := net.Listen("tcp", cfg.Listen) //nolint:noctx // serve has no context: a listen doesn't block, and shutdown closes ln
	if err != nil {
		return err
	}
	// The host's listener serves its owner alone (peer.go): prove the
	// lookup that decides it works here before anyone needs it.
	if err := peerSelfTest(ln.Addr()); err != nil {
		log.Error("can't tell which user a connection comes from, so every request on this port will be refused", "err", err.Error(),
			"fix", "report this line (secret-proxy issue): the socket owner lookup failed on this host")
	}
	names := []string{}
	for _, s := range cfg.Secrets {
		names = append(names, s.Name)
	}
	log.Info("listening", "addr", cfg.Listen, "store", cfg.Store, "secrets", names)
	// Sandboxes: one Unix socket each, kept in step with the config.
	lastErr := ""
	syncSandboxes := func() {
		msg := ""
		// The database relays first: their folders sit in the sandboxes'.
		if err := errors.Join(p.syncDBRelays(), p.syncSandboxes()); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != lastErr { // once per problem
			log.Error("sandbox listeners", "err", msg)
		}
		lastErr = msg
	}
	syncSandboxes()
	// Notice config edits without waiting for traffic: the first request
	// to a newly bound host should already find its CA in bundle.pem.
	go func() {
		for range time.Tick(2 * time.Second) {
			p.config()
			syncSandboxes()
		}
	}()
	// SIGHUP reads the config and its list files again even if their
	// times didn't change; sockets follow within 2 s, as for any edit.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			p.forceReload()
			p.config()
			log.Info("SIGHUP: config read again")
		}
	}()
	// A stop (launchd, systemd, Ctrl-C) waits for the requests in flight:
	// a token renewal among them stores the rotated refresh token it got,
	// which a plain exit would lose with the login (tokens.go).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-stop
		// Long enough for a token renewal in flight to end and be stored
		// (tokenTimeout); the service units allow it (ExitTimeOut,
		// TimeoutStopSec).
		log.Info("stopping: waiting for requests in flight", "up_to", stopWait.String())
		if !p.Close(stopWait) {
			log.Warn("stopped with requests still running or a rotated value unstored")
			os.Exit(1)
		}
		os.Exit(0)
	}()
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 30 * time.Second, ErrorLog: slogDiscard(), ConnContext: peerConnContext}
	return srv.Serve(ln)
}

// stopWait is how long a stop waits for requests in flight: past
// tokenTimeout, so a renewal's answer is stored. The units' stop timeouts
// (45 s) cover it and Close's last write.
var stopWait = tokenTimeout + 5*time.Second

const initUsage = `usage: secret-proxy init

Creates the state dir, the local CA and bundle.pem (the CA bundle that
opted-in clients trust), then prints their paths and the config's. It
writes no config and starts no service: setup does all of that, init
included.`

// InitState runs `secret-proxy init`: the state dir, the CA and
// bundle.pem, with their paths printed.
func InitState(state, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	if pos, err := cli.ParseArgs(fs, args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(initUsage)
		return nil
	} else if err != nil || len(pos) > 0 {
		return cli.UsageError{Cmd: "init", Msg: "init takes no arguments"}
	}
	bundle, err := ensureCA(state, cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("state:  %s\nCA:     %s\nbundle: %s\nconfig: %s\n", state, filepath.Join(state, ca.CertFile), bundle, cfgPath)
	return nil
}

// ownerFile records which config a state dir's CA serves.
const ownerFile = "config-path"

// stateOwner is the config whose hosts state's CA is limited to: the one
// recorded there, else state/config.json if it exists, else the default
// config for the default state; "" when the state is unclaimed.
func stateOwner(state string) string {
	if b, err := os.ReadFile(filepath.Join(state, ownerFile)); err == nil { //nolint:gosec // G304: a file in the proxy's state dir
		return strings.TrimSpace(string(b))
	}
	if own := filepath.Join(state, "config.json"); files.Exists(own) {
		return own
	}
	if samePath(state, DefaultState()) {
		return defaultConfig()
	}
	return ""
}

// checkOwner refuses a config that isn't the one state's CA serves: the
// CA is limited to one config's hosts, and another config's would cut
// the running proxy's clients off its bound hosts.
func checkOwner(state, cfgPath string) error {
	if own := stateOwner(state); own != "" && !samePath(own, cfgPath) {
		return fmt.Errorf("the state dir %s serves the config %s, not %s: one CA can't serve two configs. Give this config its own -state", state, own, cfgPath)
	}
	return nil
}

func samePath(a, b string) bool {
	abs := func(p string) string {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		if r, err := filepath.Abs(p); err == nil {
			p = r
		}
		return filepath.Clean(p)
	}
	return abs(a) == abs(b)
}

// ensureCA creates the state dir and CA if missing, limits the CA to the
// config's hosts and writes bundle.pem. It returns the bundle's path. It
// refuses a config the state doesn't serve (checkOwner) and records the
// owner the first time.
func ensureCA(state, cfgPath string) (string, error) {
	if err := checkOwner(state, cfgPath); err != nil {
		return "", err
	}
	authority, err := ca.LoadOrCreate(state)
	if err != nil {
		return "", err
	}
	var extra []string
	if c, err := loadConfig(cfgPath); err == nil {
		extra = c.ExtraRoots
		if _, err := authority.LimitTo(c.boundHosts()); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if !files.Exists(filepath.Join(state, ownerFile)) {
		abs, err := filepath.Abs(cfgPath)
		if err != nil {
			return "", err
		}
		if err := files.WriteAtomic(filepath.Join(state, ownerFile), []byte(abs+"\n"), 0o600); err != nil {
			return "", err
		}
	}
	return ca.WriteBundle(state, extra)
}

// refreshCA reissues ca.pem and bundle.pem for the config as just saved,
// so a client started right away trusts a newly bound host (the running
// proxy does the same within 2 s, with the same key and constraints).
// Only for an existing CA that serves this config; a failure is a note.
func refreshCA(w io.Writer, state, cfgPath string) {
	if state == "" || !files.Exists(filepath.Join(state, ca.CertFile)) || checkOwner(state, cfgPath) != nil {
		return
	}
	if _, err := ensureCA(state, cfgPath); err != nil {
		fmt.Fprintf(w, "note: ca.pem not refreshed (%v); the running proxy does it within 2 seconds\n", err)
	}
}

// readSecret reads one line without echo from a terminal, or all of stdin
// otherwise. The value never touches argv or shell history.
func readSecret(name string) (string, error) {
	return readValue(name, bufio.NewReader(os.Stdin), isTerminal(os.Stdin), sttyEcho)
}

// sttyEcho switches the terminal between the secret prompt's mode (no
// echo, no line editing) and back, by absolute path: PATH doesn't get to
// choose what runs around a secret prompt. Off canonical mode, the kernel's
// line cap goes too: it cut a typed value at 4095 bytes on Linux and hung
// the prompt past 1024 on macOS.
func sttyEcho(on bool) error {
	sttyMu.Lock()
	defer sttyMu.Unlock()
	if on {
		args := []string{"echo", "icanon"}
		if sttySaved != "" {
			args = []string{sttySaved} // the settings as they were, exactly
		}
		return stty(args...)
	}
	sttySaved = ""
	c := exec.Command("/bin/stty", "-g")
	c.Stdin = os.Stdin
	if out, err := c.Output(); err == nil {
		sttySaved = strings.TrimSpace(string(out))
	}
	return stty("-echo", "-icanon", "min", "1", "time", "0")
}

var (
	sttyMu    sync.Mutex
	sttySaved string // stty -g before the prompt
)

func stty(args ...string) error {
	c := exec.Command("/bin/stty", args...) //nolint:gosec // G204: fixed binary, our own flags
	c.Stdin = os.Stdin
	return c.Run()
}

// maxValue is the longest value add and set take: a private key in PEM is
// a few KiB, so more is the wrong input, never something to cut and store.
const maxValue = 64 << 10

var errValueTooLong = fmt.Errorf("that value is over %d KiB, the most add and set take: it isn't a key (the wrong file?); nothing stored", maxValue>>10)

func readSecretTTY(name string, in io.Reader, echo func(on bool) error) (string, error) {
	// The handler first: a signal right after the switch still finds the
	// terminal put back.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP)
	go func() {
		if _, ok := <-sig; ok {
			_ = echo(true) // exiting anyway; the call worked a moment ago
			fmt.Fprintln(os.Stderr)
			os.Exit(130)
		}
	}()
	defer func() { signal.Stop(sig); close(sig) }()
	// No prompt unless the echo is really off: the value would show.
	if err := echo(false); err != nil {
		return "", fmt.Errorf("cannot turn off terminal echo (%w); pipe the value on stdin instead", err)
	}
	fmt.Fprintf(os.Stderr, "%s value (not shown): ", name)
	line, err := readPromptLine(in)
	_ = echo(true) // the same call turned it off a moment ago
	fmt.Fprintln(os.Stderr)
	return line, err
}

// errMoreLines: a paste of several lines at a prompt that takes one. Only
// the first would be stored, the rest left for the shell.
var errMoreLines = errors.New("more than one line came in at the prompt; nothing stored. A value that spans lines goes on stdin: secret-proxy ... < FILE")

// leftoverInput refuses input typed or pasted past the last prompt's line
// (what is already read in; blank lines aside, as a CRLF paste leaves
// one), and discards it so it never reaches the shell.
func leftoverInput(in io.Reader) error {
	br, ok := in.(*bufio.Reader)
	if !ok || br.Buffered() == 0 {
		return nil
	}
	rest, _ := br.Peek(br.Buffered())
	extra := strings.Trim(string(rest), "\r\n") != ""
	_, _ = br.Discard(len(rest)) // what Peek just returned: it can't fail
	if extra {
		return errMoreLines
	}
	return nil
}

// readPromptLine reads one line typed or pasted at the prompt, the
// terminal off canonical mode: it does the erase keys itself. A line over
// maxValue is read to its end, so nothing of it spills into the shell, and
// refused.
func readPromptLine(in io.Reader) (string, error) {
	br, ok := in.(io.ByteReader)
	if !ok {
		br = bufio.NewReader(in)
	}
	var b []byte
	long := false
	for {
		c, err := br.ReadByte()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return "", err
			}
			c = '\n'
		}
		switch c {
		case '\n', '\r', 0x04: // Enter, or ^D (end of input)
			if long {
				return "", errValueTooLong
			}
			return string(b), nil
		case 0x7f, 0x08: // erase the last character
			if len(b) > 0 {
				_, n := utf8.DecodeLastRune(b)
				b = b[:len(b)-n]
			}
		case 0x15: // ^U: erase the line
			b = b[:0]
		default:
			if len(b) < maxValue {
				b = append(b, c)
			} else {
				long = true
			}
		}
	}
}

const setUsage = `usage: secret-proxy set NAME

Replaces the stored value of NAME, a secret already in the config (a
new one starts with secret-proxy add NAME). The value comes from stdin,
never from an argument: on a terminal, a prompt reads it without echo;
otherwise pipe it in, all of stdin (a trailing newline is dropped):
  secret-proxy set NAME < FILE
  your-password-manager read ITEM | secret-proxy set NAME
A private key in PEM (client certificate, JWT or OCI signing key) spans
lines: pipe it. A secret whose tokens come from an issuer has no stored
value to set. Never prints the value; the running proxy uses the new
one within a minute (values are cached 60 s). On macOS, with a Keychain
store, it hands the value to the running proxy, which stores it from the
GUI session (so it works over SSH) and uses it at once.`

// Set stores the value for the configured secret NAME, read without
// echo from a terminal or from stdin (setUsage). It never prints the
// value.
func Set(state, cfgPath string, args []string) error {
	name, err := nameArg("set", setUsage, args, os.Stdout)
	if name == "" { // -h, or a usage error
		return err
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	s := cfg.secret(name)
	if s == nil {
		return notConfigured(cfgPath)
	}
	if (s.ClientCert != "" || s.JWT != nil || s.OCI != nil) && isTerminal(os.Stdin) {
		return fmt.Errorf("a private key spans lines, which a prompt can't take without spilling the rest into the shell: pipe it, `secret-proxy set %s < KEY_FILE`; nothing stored", name)
	}
	if s.minting() {
		return fmt.Errorf("%s has no stored value: its tokens come from %s", name, s.IssuedBy.URL)
	}
	v, err := readSecret(name)
	if err != nil {
		return err
	}
	if s.ClientCert != "" { // the private key, PEM: stored as one line
		if v, err = s.clientKeyValue(v); err != nil {
			return fmt.Errorf("%w; nothing stored", err)
		}
	}
	if s.JWT != nil { // the signing key, PEM (or a key file's JSON): stored as one line
		if v, err = jwtKeyValue(v); err != nil {
			return fmt.Errorf("%s: %w; nothing stored", name, err)
		}
	}
	if s.TOTP != nil { // the seed, or an otpauth:// URI: stored as base32
		if v, err = s.totpValue(v, cfgPath); err != nil {
			return fmt.Errorf("%s: %w; nothing stored", name, err)
		}
	}
	if s.OCI != nil { // the API key, PEM: stored as one line
		if v, err = ociKeyValue(v); err != nil {
			return fmt.Errorf("%s: %w; nothing stored", name, err)
		}
	}
	if err := checkValue(v, cfg); err != nil {
		return err
	}
	if s.OAuth != nil {
		if err := s.OAuth.checkCredential(v); err != nil {
			return fmt.Errorf("%s: %w; nothing stored", name, err)
		}
	}
	st, err := writeStore(state, cfg.Store, store.New, os.Stderr)
	if err != nil {
		return err
	}
	if err := st.Set(name, v); err != nil {
		return err
	}
	if s.Database != nil && s.Database.Protocol == dbMySQL {
		// Releases a MariaDB parsec binding the relay holds.
		if err := writeSetStamp(cfgPath, name); err != nil {
			fmt.Fprintf(os.Stderr, "secret-proxy: couldn't tell the running proxy about this set (%v); a parsec binding it holds stays held until it restarts\n", err)
		}
	}
	fmt.Println(storedLine(st, name, cfg.Store))
	return nil
}

// storedLine is set's last line: who stored the value, and when the
// running proxy uses it.
func storedLine(st store.Store, name, spec string) string {
	if _, ok := st.(proxyStore); ok {
		return fmt.Sprintf("stored %s (%s, by the running proxy, which uses it from its next request)", name, spec)
	}
	return fmt.Sprintf("stored %s (%s); the running proxy uses it within a minute (values are cached 60 s)", name, spec)
}

// nameArg reads the one NAME set and check take. With no NAME back, the
// command is done: after -h or --help, usage went to out (nil error);
// otherwise the error is a usage error.
func nameArg(cmd, usage string, args []string, out io.Writer) (string, error) {
	pos, err := cli.ParseArgs(flag.NewFlagSet(cmd, flag.ContinueOnError), args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprintln(out, usage)
		return "", nil
	case err != nil:
		return "", cli.UsageError{Cmd: cmd, Msg: cmd + ": " + err.Error()}
	case len(pos) != 1 || pos[0] == "":
		return "", cli.UsageError{Cmd: cmd, Msg: cmd + " takes exactly one NAME (secret-proxy list shows them; a value is never an argument)"}
	}
	return pos[0], nil
}

// notConfigured explains the two ways forward for a NAME the config
// lacks. It never quotes the argument: that may be a key typed in the
// wrong place.
func notConfigured(cfgPath string) error {
	where := "read it from there"
	if runtime.GOOS == "darwin" {
		where += ` (security add-generic-password -a "$USER" -s NAME -U -w)`
	}
	return fmt.Errorf(`that name is not in %s (names are case-sensitive;
  secret-proxy list shows them)
  An API key sent in a header, query parameter, path, JSON or form body,
  or cookie: add it with
    secret-proxy add NAME   ('add -h' for where it may go)
  An AWS SigV4 key (S3, R2, Bedrock): secret-proxy add -sigv4
  (docs/sigv4.md). A database password (Postgres, MySQL, Redis, MongoDB):
  a database binding (docs/databases.md). SSH, GPG and mail from a
  sandbox: a relay (docs/relays.md). Anything else outside HTTP (Wi-Fi,
  local crypto) can't go through the proxy. Keep it in the OS store and
  have your script
  %s`, cfgPath, where)
}

const checkUsage = `usage: secret-proxy check NAME

Sends one request to NAME's check_url through the running proxy, with
NAME's placeholder where its binding says, and prints the status and
whether the proxy swapped the real value in. 2xx: the proxy and the key
work. 401 or 403 from the API: the stored value is wrong or revoked
(secret-proxy set NAME). A refusal from the proxy itself comes with
its fix. Needs the proxy running and a "check_url" in NAME's config
entry: a cheap request that answers 2xx only with the key (a GET, or
"check_method": "POST" with "check_body"). A TOTP secret has no
check_url: check confirms its seed is stored and, on a terminal,
compares a code with your authenticator app. Exit status 0 only when
the check passes. Never prints the value.`

// Check runs `secret-proxy check NAME`: one request to NAME's check_url
// through the running proxy (checkUsage).
func Check(state, cfgPath string, args []string) error {
	return runCheck(state, cfgPath, args, RealSys())
}

// runCheck sends one request to NAME's check_url through the proxy and
// says what came back and what the proxy did: swapped the value in or
// not, or why it answered itself, with the fix.
func runCheck(state, cfgPath string, args []string, e SysEnv) error {
	name, err := nameArg("check", checkUsage, args, e.out)
	if name == "" { // -h, or a usage error
		return err
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	s := cfg.secret(name)
	if s == nil {
		return notConfigured(cfgPath)
	}
	self := selfCmd(state, cfgPath)
	if k := cfg.signsFor(s.Name); k != nil {
		// A secret access key never travels: its pair's check signs with it.
		fmt.Fprintf(e.out, "%s signs for %s: checking the pair\n", s.Name, k.Name)
		s = k
	}
	if s.minting() {
		return fmt.Errorf("%s: its tokens come from %s; check the secret the client sends there", s.Name, s.IssuedBy.URL)
	}
	if s.TOTP != nil {
		return totpCheck(cfg, s, self, e)
	}
	if s.CheckURL == "" && len(s.Hosts) == 0 && len(s.Seal) > 0 {
		return fmt.Errorf("%s is only sealed into GitHub secrets (%s), never sent itself, so check has nothing to request; %s log -n 5 shows the PUTs that sealed it", s.Name, s.Seal[0], self)
	}
	if s.CheckURL == "" && s.plainHTTPOnly() {
		return fmt.Errorf("%s is bound to plain-http hosts only (%s, port 80), and check requests https only, so it has nothing to request; %s log -n 5 shows whether real requests were swapped",
			s.Name, strings.Join(s.Hosts, ", "), self)
	}
	if s.CheckURL == "" {
		return fmt.Errorf("%s has no check_url, so check has nothing to request. Give it one: a cheap https GET on %s that answers 2xx only with the key, "+
			"as \"check_url\" in %s's entry in %s (the proxy reloads it within 2 seconds; \"check_method\": \"POST\" with \"check_body\" and \"check_content_type\" for an API no GET reaches). "+
			"Meanwhile %s log -n 5 shows whether real requests were swapped",
			s.Name, strings.Join(s.Hosts, ", "), s.Name, shellQuote(cfgPath), self)
	}
	if err := signerUncheckable(s, cfgPath); err != nil {
		return err
	}
	r, err := probe(state, cfg, s, 30*time.Second)
	switch {
	case errors.Is(err, errNoSandbox):
		return fmt.Errorf("%s: %w: list it in a sandbox's \"secrets\" to check it", s.Name, err)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%s: the proxy isn't running (nothing answers; %s). Start it: %s", s.Name, probeVia(state, cfg, s), startFix(state, cfgPath, e))
	case err != nil:
		return fmt.Errorf("%s: %w (is the proxy running? %s)", s.Name, err, probeVia(state, cfg, s))
	}
	status := s.Name + ": " + r.describe()
	if r.id == "" {
		fmt.Fprintf(e.out, "%s, after a redirect to another host\n", status)
		return fmt.Errorf("%s: check failed: check_url redirected to another host, so check can't tell what the proxy did there; point \"check_url\" of %s in %s at the final URL",
			s.Name, s.Name, shellQuote(cfgPath))
	}
	line := probeLine(state, cfg, s, r.id)
	logFile := accessFile(state, probeClient(cfg, s))
	if r.fromProxy {
		// The body says it's the proxy's; only its access line can say so.
		if a := proxyAnswer(line); a != nil {
			fmt.Fprintf(e.out, "%s, the proxy answered it itself: %s\n", status, a.Reason)
			return fmt.Errorf("%s: check failed; fix: %s", s.Name, proxyFix(a, s, self, cfgPath))
		} else if line == nil {
			fmt.Fprintf(e.out, "%s, apparently from the proxy, with no line in its access log (%s)\n", status, logFile)
			return fmt.Errorf("%s: check failed; %s", s.Name, noLineHint(state, cfgPath, e))
		}
	}
	fmt.Fprintf(e.out, "%s, %s\n", status, swapVerdict(line, s.Name, logFile))
	if line == nil {
		fmt.Fprintf(e.out, "  %s\n", noLineHint(state, cfgPath, e))
	}
	if line != nil && !slices.Contains(line.Secrets, s.Name) {
		return fmt.Errorf("%s: the placeholder went out as-is: check sends it where %s's binding says (%s), so the proxy didn't take that request for %s; %s log -n 5 shows the line",
			s.Name, s.Name, strings.Join(s.locations(), ", "), s.Name, self)
	}
	if !r.ok() {
		return fmt.Errorf("%s: check failed: %s", s.Name, r.meaning(s))
	}
	// An endpoint that answers 2xx with no key at all proves nothing
	// about the key: ask it once more without one.
	if line != nil && !cfg.presentsCert(s.CheckURL) {
		if bare, err := probeBare(state, cfg, s); err == nil && bare.ok() && !bare.fromProxy {
			fmt.Fprintf(e.out, "warning: check_url answers %d without any key too, so this proves the swap, not that the key works. "+
				"Point \"check_url\" of %s in %s at a cheap GET that needs the key\n", bare.status, s.Name, shellQuote(cfgPath))
		}
	}
	return nil
}

// probeResult is what one check_url request learned: the status, and
// whether the body looks like the proxy's own ("secret-proxy: ...";
// the access log confirms it).
type probeResult struct {
	status    int
	fromProxy bool
	id        string // the request's check id: its access line has it
	grpc      string // a gRPC answer's grpc-status ("": none; grpcUnread), which HTTP 200 carries
}

// ok: a 2xx, and no gRPC error in it.
func (r probeResult) ok() bool { return r.status/100 == 2 && (r.grpc == "" || r.grpc == "0") }

// denied: the API refused the credentials, in HTTP or gRPC terms.
func (r probeResult) denied() bool {
	return r.status == http.StatusUnauthorized || r.status == http.StatusForbidden || r.grpc == "16" || r.grpc == "7"
}

// describe is the status as check prints it: "200 OK", and a gRPC
// error's code when there is one.
func (r probeResult) describe() string {
	return fmt.Sprintf("%d %s", r.status, http.StatusText(r.status)) + r.grpcError()
}

// grpcError is ", grpc-status N NAME" for a gRPC error, else "".
func (r probeResult) grpcError() string {
	d := ""
	switch {
	case r.grpc == grpcUnread:
		d += ", grpc-status unread"
	case r.grpc != "" && r.grpc != "0":
		d += ", grpc-status " + r.grpc
		if n := grpcCodes[r.grpc]; n != "" {
			d += " " + n
		}
	}
	return d
}

// setFix is the command that stores s's value again; for a SigV4 pair,
// either half may be the wrong one.
func setFix(self string, s *Secret) string {
	fix := self + " set " + s.Name
	if s.SigV4 != nil {
		fix += " (and, if that was right, " + self + " set " + s.SigV4.SecretKey + ")"
	}
	return fix
}

// grpcCodes names the gRPC codes check meets most.
var grpcCodes = map[string]string{"3": "INVALID_ARGUMENT", "5": "NOT_FOUND", "7": "PERMISSION_DENIED", "12": "UNIMPLEMENTED", "13": "INTERNAL", "14": "UNAVAILABLE", "16": "UNAUTHENTICATED"}

// meaning explains a failed status the API gave, in one line.
func (r probeResult) meaning(s *Secret) string {
	if r.denied() {
		return "the API rejected the stored value (wrong or revoked); store the right one: " + setFix("secret-proxy", s)
	}
	return "the API answered with an error"
}

// startFix is the command that gets the proxy answering here: doctor's
// fix when it doesn't, and check's.
func startFix(state, cfgPath string, e SysEnv) string {
	self := selfCmd(state, cfgPath)
	svc := e.service()
	installed, noSystemd := svc.installed(), e.noSystemd()
	switch {
	case noSystemd && installed:
		return "from a login session: " + svc.restartCmd()
	case noSystemd:
		return withoutSystemd(self)
	case installed && e.goos == "darwin" && !svc.running(): // kickstart needs a loaded LaunchAgent
		return svc.startCmd()
	case installed:
		return svc.restartCmd() + "  (log: " + svc.logHint() + ")"
	}
	return installCmd(self)
}

// probeSocket is where a probe of s goes: "" for the host's listener,
// else the socket of the first sandbox that lists a sandbox-only s (the
// host's clients can't use it). errNoSandbox when none does.
func probeSocket(state string, cfg *Config, s *Secret) (string, error) {
	if !s.SandboxOnly {
		return "", nil
	}
	sb := cfg.granting(s.Name)
	if sb == nil {
		return "", errNoSandbox
	}
	return filepath.Join(sandboxRoot(cfg, state), sb.Name, sandboxSocket), nil
}

var errNoSandbox = errors.New("sandbox-only, and no sandbox lists it")

// probeVia names where probe sends its request, for error messages.
func probeVia(state string, cfg *Config, s *Secret) string {
	if sock, err := probeSocket(state, cfg, s); err == nil && sock != "" {
		return "it went through the sandbox socket " + sock
	}
	return "it went through " + cfg.Listen
}

// probe sends one GET to s.CheckURL through the proxy with the
// placeholder in s's first header; the proxy swaps in the value. It goes
// through cfg.Listen, or for a sandbox-only s through the socket of a
// sandbox that lists it, as that sandbox's request. The start of the body
// is read only to tell the proxy's answers from the API's, and never
// printed.
func probe(state string, cfg *Config, s *Secret, timeout time.Duration) (probeResult, error) {
	return probeWith(state, cfg, s, timeout, true)
}

// probeBare is probe without the placeholder: what check_url answers to
// a request with no key at all.
func probeBare(state string, cfg *Config, s *Secret) (probeResult, error) {
	if s.ClientCert != "" {
		return probeResult{}, errors.New("a client certificate goes with every request")
	}
	return probeWith(state, cfg, s, 10*time.Second, false)
}

func probeWith(state string, cfg *Config, s *Secret, timeout time.Duration, withKey bool) (probeResult, error) {
	sock, err := probeSocket(state, cfg, s)
	if err != nil {
		return probeResult{}, err
	}
	caPEM, err := os.ReadFile(filepath.Join(state, ca.CertFile)) //nolint:gosec // G304: the CA certificate in the state dir
	if err != nil {
		return probeResult{}, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(caPEM)
	proxyURL := &url.URL{Scheme: "http", Host: cfg.Listen}
	tr := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{RootCAs: pool},
	}
	if sock != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}
	}
	// Each hop of a redirect gets its own check id, so the line found is
	// the final answer's; one to another host gets none.
	// The request without the key says so: its 401 is expected, and the
	// access line marks it (check_keyless) for whoever watches the log
	// for failures.
	mark := ""
	if !withKey {
		mark = checkKeyless
	}
	id := newCheckID()
	client := &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		id = ""
		req.Header.Del(checkIDHeader)
		if req.URL.Host == via[0].URL.Host {
			id = newCheckID()
			req.Header.Set(checkIDHeader, id+mark)
		}
		return nil
	}}
	req, err := checkRequest(s, s.CheckURL)
	if err != nil {
		return probeResult{}, err
	}
	req.Header.Set(checkIDHeader, id+mark)
	switch {
	case !withKey:
	case s.Digest != nil:
		// The client's half of Digest: ask, then answer the challenge
		// with the placeholder as the password; the proxy answers again
		// with the real one. The asking request carries no key: its 401
		// is marked like the keyless probe's.
		mark = checkKeyless
		req.Header.Set(checkIDHeader, id+mark)
		resp, err := client.Do(req)
		mark = ""
		if err != nil {
			return probeResult{}, err
		}
		head := make([]byte, len("secret-proxy:"))
		n, _ := io.ReadFull(resp.Body, head)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)) // a failed drain only costs the reuse
		resp.Body.Close()
		switch {
		case string(head[:n]) == "secret-proxy:": // the proxy's own answer: check explains it
			return probeResult{resp.StatusCode, true, id, ""}, nil
		case id == "":
			// Redirected to another host: check can't tell what the proxy
			// did there, so it doesn't answer for it.
			return probeResult{resp.StatusCode, false, id, ""}, nil
		case resp.StatusCode != http.StatusUnauthorized:
			return probeResult{}, fmt.Errorf("check_url answered %d without asking for a Digest login; point check_url at a path that needs it", resp.StatusCode)
		}
		auth, err := digestAuthorization(resp.Header.Values("WWW-Authenticate"), resp.Request.Method, resp.Request.URL.RequestURI(), s.Digest.Username, s.Placeholder)
		if err != nil {
			return probeResult{}, fmt.Errorf("check_url answered 401 without a Digest challenge it can answer: %w", err)
		}
		if req, err = checkRequest(s, resp.Request.URL.String()); err != nil {
			return probeResult{}, err
		}
		id = newCheckID()
		req.Header.Set(checkIDHeader, id)
		req.Header.Set("Authorization", auth)
	case s.signer():
		return probeSigner(client, tr, req, cfg, s, &id)
	case len(s.Headers) > 0:
		v := s.Placeholder
		if s.Headers[0] == "Authorization" {
			v = "Bearer " + v
		}
		req.Header.Set(s.Headers[0], v)
	case len(s.Query) > 0:
		if req.URL.RawQuery != "" {
			req.URL.RawQuery += "&"
		}
		req.URL.RawQuery += url.QueryEscape(s.Query[0]) + "=" + s.Placeholder
	case len(s.Cookie) > 0:
		req.Header.Set("Cookie", s.Cookie[0]+"="+s.Placeholder)
	case s.ClientCert != "":
		// The proxy presents the certificate; its placeholder names it,
		// so check tests this one when several apply.
		if s.Placeholder != "" {
			req.Header.Set(certHeader, s.Placeholder)
		}
	case s.SigV4 != nil:
		// Signed with the placeholders, as a client would; a redirect
		// would need signing again, so it isn't followed.
		if err := signCheck(cfg, s, req); err != nil {
			return probeResult{}, err
		}
		client.CheckRedirect = noRedirect
	default:
		return probeResult{}, fmt.Errorf("check sends a request with the placeholder in a header, query parameter, cookie or SigV4 signature; %s declares none", s.Name)
	}
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{}, err
	}
	defer resp.Body.Close()
	own, grpc := readProbe(resp)
	return probeResult{resp.StatusCode, own, id, grpc}, nil
}

// optInEnv is what a process needs to go through the proxy: proxy and
// CA-trust variables, and the placeholder of each secret the host may use.
func optInEnv(state, cfgPath string) ([][2]string, error) {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return nil, err
	}
	proxy := "http://" + cfg.Listen
	bundle := filepath.Join(state, "bundle.pem")
	noProxy := strings.Join(noProxyFor(cfg), ",") // bound hosts stay on the proxy path (noproxy.go)
	env := [][2]string{
		{"HTTPS_PROXY", proxy},
		{"https_proxy", proxy},
		{"HTTP_PROXY", proxy},
		{"http_proxy", proxy},
		{"NO_PROXY", noProxy},
		{"no_proxy", noProxy},
		{"SSL_CERT_FILE", bundle},                    // OpenSSL, Python ssl/httpx, uv, Go 1.27+ (gh); never LibreSSL (macOS /usr/bin/python3: doctor warns)
		{"REQUESTS_CA_BUNDLE", bundle},               // Python requests
		{"CURL_CA_BUNDLE", bundle},                   // curl
		{"GIT_SSL_CAINFO", bundle},                   // git
		{"NODE_EXTRA_CA_CERTS", bundle},              // Node adds these to its own roots (extra_roots too)
		{"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", bundle}, // grpcio (Python, Ruby, PHP, C++): its own roots otherwise, not SSL_CERT_FILE
		{"NODE_USE_ENV_PROXY", "1"},                  // Node 22.21+, 24+: fetch honors HTTPS_PROXY
	}
	for _, s := range cfg.Secrets {
		// Not sandbox-only (the host's clients can't use it), nor issued
		// (its placeholders come from its token endpoint); a client cert
		// may have none.
		if !s.SandboxOnly && s.Placeholder != "" && !s.minting() {
			env = append(env, [2]string{s.Name, s.Placeholder})
		}
	}
	return env, nil
}

const envUsage = `usage: secret-proxy env [-sandbox NAME]

Prints the export lines that opt a shell in: HTTPS_PROXY and friends,
the CA bundle for curl, Python, Node and git, and the placeholder of
each secret the host's clients send, under its NAME (and PATH, when
secret-proxy isn't on it yet):
  eval "$(secret-proxy env)"
Placeholders only, never a real value. -sandbox NAME prints a docker
--env-file for that sandbox's container instead, after comments saying
what to mount.`

// Env runs `secret-proxy env`: the export lines that opt a shell (or,
// with -sandbox, a container) in (envUsage).
func Env(state, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	sandbox := fs.String("sandbox", "", "")
	switch pos, err := cli.ParseArgs(fs, args); {
	case errors.Is(err, flag.ErrHelp):
		fmt.Println(envUsage)
		return nil
	case err != nil || len(pos) > 0:
		return cli.UsageError{Cmd: "env", Msg: "env takes only -sandbox NAME"}
	}
	if *sandbox != "" {
		return sandboxEnvFile(os.Stdout, os.Stderr, state, cfgPath, *sandbox)
	}
	env, err := optInEnv(state, cfgPath)
	if err != nil {
		return err
	}
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	_, lookErr := exec.LookPath("secret-proxy")
	if l := envPathLine(exe, home, lookErr == nil); l != "" {
		fmt.Println(l)
	}
	for _, kv := range env {
		fmt.Printf("export %s='%s'\n", kv[0], strings.ReplaceAll(kv[1], "'", `'\''`))
	}
	return nil
}

// envPathLine puts the installed binary's folder on PATH when no
// secret-proxy is there yet: a shell with no terminal (an agent over SSH)
// may never read the rc file's PATH line, and after eval "$(~/.local/bin/
// secret-proxy env)" alone, `secret-proxy add` should work. Any other
// binary (a build in a checkout) leaves PATH alone.
func envPathLine(exe, home string, onPath bool) string {
	if onPath || exe == "" || home == "" {
		return ""
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	installed := filepath.Join(home, ".local", "bin", "secret-proxy")
	target := installed
	if r, err := filepath.EvalSymlinks(target); err == nil {
		target = r
	}
	if exe != target {
		return ""
	}
	return "export PATH=" + shellQuote(filepath.Dir(installed)) + `:"$PATH"`
}

const runUsage = `usage: secret-proxy run [--] CMD [ARGS...]

Runs CMD opted in: with the variables secret-proxy env prints (the
proxy, the CA bundle, each secret's placeholder) over the current
environment, so CMD holds placeholders, never a real value. Everything
after CMD is CMD's own; -- before CMD runs a CMD that starts with '-'.`

// Run runs `secret-proxy run CMD...`: CMD, opted in (runUsage). Only
// its first argument may be -h: flags after CMD are CMD's.
func Run(state, cfgPath string, args []string) error {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Println(runUsage)
		return nil
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return cli.UsageError{Cmd: "run", Msg: "run needs a CMD to run"}
	}
	env, err := optInEnv(state, cfgPath)
	if err != nil {
		return err
	}
	set := map[string]bool{}
	var out []string
	for _, kv := range env {
		set[kv[0]] = true
		out = append(out, kv[0]+"="+kv[1])
	}
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		if !set[k] {
			out = append(out, e)
		}
	}
	path, err := exec.LookPath(args[0])
	if err != nil {
		// Never quoted back: it may be a key typed where CMD goes.
		return errors.New("run: CMD not found on PATH, or not executable")
	}
	slices.Sort(out)
	return syscall.Exec(path, args, out) //nolint:gosec // G204: run's whole job is to exec the user's CMD
}
