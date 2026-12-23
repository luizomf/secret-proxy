package relay

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
)

// gpg-relay: a gpg-agent socket for a sandbox that passes on only what
// signing and decrypting with granted keys needs to a dedicated agent on
// the host. The sandbox's gpg holds public keys only; the private keys
// stay in the agent, which the relay talks to over the Assuan protocol.
// Each client line is parsed, checked against the grants and sent on as
// the relay's own canonical line, never as the client's bytes.

const gpgRelayUsage = `usage: secret-proxy gpg-relay -listen PATH -agent PATH [-sign KEYGRIP]... [-decrypt KEYGRIP]... [-name NAME] [-log FILE]
         [-allow-own-agent]

Serves PATH (a Unix socket, mode 600) as a filtered gpg-agent in front of
the agent at -agent. Give it a dedicated agent (its own GNUPGHOME) holding
only keys the sandbox may use, and point -agent at its extra socket
(gpgconf --list-dirs agent-extra-socket), which the agent itself
restricts too. Grants are keygrips (gpg -K --with-keygrip):
-sign KEYGRIP lets the sandbox sign with that key (commits, tags,
detached signatures), -decrypt KEYGRIP decrypt with it; both may repeat.
The sandbox sees no other key, and can't add, export, delete or change
one, nor reach the agent's smartcard daemon or passphrase prompts.
Put the socket where the sandbox's gpg looks (gpgconf --list-dirs
agent-socket in it) and run gpg there with --no-autostart.
-allow-own-agent takes your own gpg-agent as -agent: the grants still
filter, but granted keys then sign, and decrypt anything encrypted to
them, without a prompt while your passphrase is cached. It logs a
warning line at start.
One JSON line per signature or decryption (at most 60 a minute), written
before the agent acts (no line, no signature), and per refusal (at most 30
lines a minute) goes to -log (default stderr): time, NAME, event, the
keygrip, never the data.`

// Assuan errors the relay answers with (gpg-error codes, source
// gpg-agent): what the agent itself would say.
const (
	assuanForbidden = "ERR 67109115 Forbidden <secret-proxy gpg-relay>"
	assuanNoSecKey  = "ERR 67108881 No secret key <secret-proxy gpg-relay>"
	assuanGeneral   = "ERR 67108865 General error <secret-proxy gpg-relay>"

	assuanMaxLine    = 1000     // libassuan's own line limit, LF included
	gpgMaxInquire    = 64 << 10 // ciphertext a client may send on one inquiry
	gpgOpsPerMin     = 60
	gpgRelayMaxConns = 16
)

var (
	keygripRe    = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)
	gpgTokenRe   = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)
	gpgCommandRe = regexp.MustCompile(`^[A-Za-z_]{1,24}$`)
)

type gpgRelay struct {
	upstream      string
	sign, decrypt map[string]bool // keygrips, uppercase
	log           *Log
	now           func() time.Time
}

// gpgRelayConfig is a parsed gpg-relay command line.
type gpgRelayConfig struct {
	listen, name, logPath string
	relay                 *gpgRelay
	warnings              []string // one per loosening flag, logged at start
}

// RunGPG runs `secret-proxy gpg-relay`.
func RunGPG(args []string) error {
	cfg, err := parseGPGRelay(args, ownGPGAgent)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Println(gpgRelayUsage)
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
func (cfg gpgRelayConfig) start(stderr io.Writer) (net.Listener, func(), error) {
	r := cfg.relay
	w, closeLog, err := OpenLog(cfg.logPath)
	if err != nil {
		return nil, nil, err
	}
	r.log = &Log{Name: cfg.name, W: w, Now: time.Now, PerMin: gpgOpsPerMin}
	ln, err := ListenPrivateUnix(cfg.listen)
	if err != nil {
		closeLog()
		return nil, nil, err
	}
	if cfg.logPath == "" {
		stderr = nil // the log is stderr already
	}
	note := func(warning string) error { return r.log.Note(Event{Event: "warning", Reason: warning}) }
	if err := warnStart("gpg-relay", cfg.warnings, note, stderr); err != nil {
		ln.Close()
		closeLog()
		return nil, nil, err
	}
	return ln, closeLog, nil
}

// parseGPGRelay reads gpg-relay's flags and checks them, all but the
// sockets themselves; own says whether a path is the user's own agent.
// flag.ErrHelp for -h.
func parseGPGRelay(args []string, own func(path string) bool) (gpgRelayConfig, error) {
	fs := flag.NewFlagSet("gpg-relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "")
	upstream := fs.String("agent", "", "")
	name := fs.String("name", "", "")
	logPath := fs.String("log", "", "")
	allowOwn := fs.Bool("allow-own-agent", false, "")
	var sign, decrypt []string
	fs.Func("sign", "", func(s string) error { sign = append(sign, s); return nil })
	fs.Func("decrypt", "", func(s string) error { decrypt = append(decrypt, s); return nil })
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return gpgRelayConfig{}, err
	} else if err != nil || *listen == "" || *upstream == "" || fs.NArg() > 0 {
		return gpgRelayConfig{}, cli.UsageError{Cmd: "gpg-relay", Msg: "gpg-relay: bad arguments"}
	}
	if len(sign)+len(decrypt) == 0 {
		return gpgRelayConfig{}, errors.New("gpg-relay: grant at least one key: -sign KEYGRIP or -decrypt KEYGRIP (gpg -K --with-keygrip)")
	}
	if *name != "" && !cli.IsSandboxName(*name) {
		return gpgRelayConfig{}, errors.New("gpg-relay: -name: lowercase letters, digits, '-' and '_'")
	}
	r := &gpgRelay{upstream: *upstream, sign: map[string]bool{}, decrypt: map[string]bool{}, now: time.Now}
	for _, g := range [][]string{sign, decrypt} {
		for _, k := range g {
			if !keygripRe.MatchString(k) {
				return gpgRelayConfig{}, errors.New("gpg-relay: a keygrip is 40 hex digits (gpg -K --with-keygrip shows them)")
			}
		}
	}
	for _, k := range sign {
		r.sign[strings.ToUpper(k)] = true
	}
	for _, k := range decrypt {
		r.decrypt[strings.ToUpper(k)] = true
	}
	if !*allowOwn && own(*upstream) {
		return gpgRelayConfig{}, errors.New("gpg-relay: -agent is your own gpg-agent; give the sandbox a dedicated one (its own GNUPGHOME) holding only its keys")
	}
	cfg := gpgRelayConfig{listen: *listen, name: *name, logPath: *logPath, relay: r}
	if *allowOwn {
		cfg.warnings = append(cfg.warnings, "-allow-own-agent: granted keys sign, and decrypt anything encrypted to them, without a prompt while your passphrase is cached; grant subkeys, not the primary key")
	}
	return cfg, nil
}

// ownGPGAgent: path is a socket of this user's default gpg-agent (the
// one GNUPGHOME unset names), when gpgconf is there to say.
func ownGPGAgent(path string) bool {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GNUPGHOME=") {
			env = append(env, kv)
		}
	}
	for _, dir := range []string{"agent-socket", "agent-extra-socket"} {
		cmd := exec.Command("gpgconf", "--list-dirs", dir) //nolint:gosec // G204: gpgconf with one of two fixed names
		cmd.Env = env
		out, err := cmd.Output()
		if err == nil && sameFile(strings.TrimSpace(string(out)), path) {
			return true
		}
	}
	return false
}

func (r *gpgRelay) serve(ln net.Listener) error {
	slots := make(chan struct{}, gpgRelayMaxConns)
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
			r.log.Refusal(Event{Reason: "connection limit"})
			c.Close()
		}
	}
}

// gpgStep is what the relay does with one client command: answer it
// itself (reply), or send line to the agent.
type gpgStep struct {
	reply   string // the relay's own answer ("OK" or an ERR line)
	refuse  string // why it's refused, for the log ("" with reply: a quiet local answer)
	line    string // the canonical line for the agent
	op      string // "sign" or "decrypt": logged and counted first
	setKey  string // SIGKEY/SETKEY: the grip the session holds once the agent says OK
	reset   bool   // the session's key is forgotten before the agent sees it
	inquire string // the one INQUIRE keyword the client may answer
	listing bool   // HAVEKEY --list: the answer's grips are filtered
	bye     bool
}

// gpgSession is what one client connection has set in the agent.
type gpgSession struct {
	grip string // the key SIGKEY/SETKEY set, as the agent acknowledged
}

func (r *gpgRelay) handle(c net.Conn) { //nolint:gocognit // one session in wire order: greeting, then per line check, rate limit, log line before the agent acts, exchange; split up, the log-first rule loses its place
	defer c.Close()
	cw := bufio.NewWriter(c)
	send := func(line string) bool {
		_, _ = cw.WriteString(line + "\n") // bufio keeps the error for Flush
		return cw.Flush() == nil
	}
	up, err := net.DialTimeout("unix", r.upstream, 5*time.Second) //nolint:noctx // a client's session has no context: a local socket, bounded by its timeout
	if err != nil {
		r.log.Refusal(Event{Reason: "agent: " + err.Error()})
		send(assuanGeneral)
		return
	}
	defer up.Close()
	ar := bufio.NewReaderSize(up, 4096)
	// A deadline fails only on a closed connection, whose next read fails.
	_ = up.SetDeadline(r.now().Add(relayAgentWait))
	if greet, err := readAgentGreeting(ar); err != nil {
		r.log.Refusal(Event{Reason: "agent: " + err.Error()})
		send(assuanGeneral)
		return
	} else if !strings.HasPrefix(greet, "OK") {
		r.log.Refusal(Event{Reason: "agent: no greeting"})
		send(assuanGeneral)
		return
	}
	if !send("OK secret-proxy gpg-relay") {
		return
	}
	cr := bufio.NewReaderSize(c, 4096)
	s := &gpgSession{}
	for {
		_ = c.SetDeadline(r.now().Add(relayIdle))
		line, err := readAssuanLine(cr)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, os.ErrDeadlineExceeded) {
				r.log.Refusal(Event{Reason: err.Error()})
			}
			return
		}
		if strings.ContainsAny(line, "\r\x00") {
			r.log.Refusal(Event{Reason: "malformed line"})
			return
		}
		st := r.check(s, line)
		if st.reply != "" {
			if st.refuse != "" {
				r.log.Refusal(Event{Reason: st.refuse})
			}
			if !send(st.reply) || st.bye {
				return
			}
			continue
		}
		if ar.Buffered() > 0 {
			// A tripwire (only what was read ahead): the agent said more
			// than its last answer, so answers and commands are out of step.
			r.log.Refusal(Event{Reason: "agent: unexpected answer"})
			return
		}
		if st.reset {
			s.grip = ""
		}
		if st.setKey != "" {
			s.grip = "" // until the agent agrees
		}
		if st.op != "" {
			if !r.log.Slot() {
				r.log.Refusal(Event{Reason: fmt.Sprintf("more than %d signatures or decryptions a minute", gpgOpsPerMin)})
				if !send(assuanForbidden) {
					return
				}
				continue
			}
			// The line first: an operation that can't be logged isn't done.
			if r.log.Note(Event{Event: st.op, Key: s.grip}) != nil {
				if !send(assuanGeneral) {
					return
				}
				continue
			}
		}
		_ = up.SetDeadline(r.now().Add(relayAgentWait))
		ok, err := r.exchange(st, cw, c, cr, up, ar)
		if err != nil {
			if st.op != "" {
				// The operation's own line is written: this one only adds
				// how it ended, so losing it loses no record of the use.
				_ = r.log.Note(Event{Event: st.op + "-failed", Key: s.grip, Reason: err.Error()})
			} else {
				r.log.Refusal(Event{Reason: err.Error()})
			}
			return
		}
		if ok && st.setKey != "" {
			s.grip = st.setKey
		}
		if !ok && st.op != "" {
			_ = r.log.Note(Event{Event: st.op + "-failed", Key: s.grip, Reason: "the agent refused"})
		}
	}
}

// check decides what one client line becomes.
func (r *gpgRelay) check(s *gpgSession, line string) gpgStep { //nolint:gocognit // the relay's whole Assuan allow-list, one case per command, kept in one table to audit
	cmd, args := line, ""
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		cmd, args = line[:i], strings.TrimLeft(line[i+1:], " \t")
	}
	refuse := func(why string) gpgStep { return gpgStep{reply: assuanForbidden, refuse: why} }
	switch strings.ToUpper(cmd) {
	case "NOP":
		return gpgStep{reply: "OK"}
	case "BYE":
		return gpgStep{reply: "OK closing connection", bye: true}
	case "RESET":
		return gpgStep{line: "RESET", reset: true}
	case "GETINFO":
		f := strings.Fields(args)
		switch {
		case len(f) == 1 && f[0] == "version":
			return gpgStep{line: "GETINFO version"}
		case len(f) == 3 && f[0] == "cmd_has_option" && gpgCommandRe.MatchString(f[1]) && gpgTokenRe.MatchString(f[2]):
			return gpgStep{line: "GETINFO cmd_has_option " + strings.ToUpper(f[1]) + " " + f[2]}
		}
		return refuse("GETINFO: only version and cmd_has_option")
	case "OPTION":
		return r.option(args)
	case "HAVEKEY":
		if args == "--list" || strings.HasPrefix(args, "--list=") {
			n := strings.TrimPrefix(strings.TrimPrefix(args, "--list"), "=")
			if n != "" && (len(n) > 5 || strings.Trim(n, "0123456789") != "") {
				return refuse("malformed HAVEKEY")
			}
			if n != "" {
				n = "=" + n
			}
			return gpgStep{line: "HAVEKEY --list" + n, listing: true}
		}
		var held []string
		for g := range strings.FieldsSeq(args) {
			if !keygripRe.MatchString(g) {
				return refuse("malformed HAVEKEY")
			}
			if g = strings.ToUpper(g); r.granted(g) {
				held = append(held, g)
			}
		}
		if len(held) == 0 {
			return gpgStep{reply: assuanNoSecKey}
		}
		return gpgStep{line: "HAVEKEY " + strings.Join(held, " ")}
	case "KEYINFO":
		if !keygripRe.MatchString(args) {
			return refuse("KEYINFO: one keygrip, no options")
		}
		if g := strings.ToUpper(args); r.granted(g) {
			return gpgStep{line: "KEYINFO " + g}
		}
		return gpgStep{reply: assuanNoSecKey}
	case "SIGKEY", "SETKEY":
		if !keygripRe.MatchString(args) {
			return refuse("malformed " + strings.ToUpper(cmd))
		}
		g := strings.ToUpper(args)
		if !r.granted(g) {
			s.grip = ""
			return gpgStep{reply: assuanNoSecKey, refuse: "a key not granted: " + g}
		}
		return gpgStep{line: strings.ToUpper(cmd) + " " + g, setKey: g}
	case "SETKEYDESC":
		// The prompt text the agent would show on the host's pinentry:
		// never the sandbox's words.
		return gpgStep{reply: "OK"}
	case "SETHASH":
		f := strings.Fields(args)
		if len(f) != 2 || len(f[1]) < 2 || len(f[1]) > 256 || len(f[1])%2 != 0 {
			return refuse("malformed SETHASH")
		}
		if _, err := hex.DecodeString(f[1]); err != nil {
			return refuse("malformed SETHASH")
		}
		algo := f[0]
		switch {
		case len(algo) <= 3 && algo != "" && strings.Trim(algo, "0123456789") == "":
		case strings.HasPrefix(algo, "--hash=") && gpgTokenRe.MatchString(algo[7:]):
		default:
			return refuse("SETHASH: an algorithm and a digest only")
		}
		return gpgStep{line: "SETHASH " + algo + " " + strings.ToUpper(f[1])}
	case "PKSIGN":
		line := "PKSIGN"
		if args != "" {
			nonce, ok := strings.CutPrefix(args, "-- ")
			if !ok || !gpgTokenRe.MatchString(nonce) {
				return refuse("PKSIGN: no options")
			}
			line += " -- " + nonce
		}
		if !r.sign[s.grip] {
			return refuse("sign with a key not granted for signing")
		}
		return gpgStep{line: line, op: "sign"}
	case "PKDECRYPT":
		line := "PKDECRYPT"
		switch {
		case args == "":
		case args == "--kem":
			line += " --kem"
		case strings.HasPrefix(args, "--kem=") && gpgTokenRe.MatchString(args[6:]):
			line += " " + args
		default:
			return refuse("PKDECRYPT: no options but --kem")
		}
		if !r.decrypt[s.grip] {
			return refuse("decrypt with a key not granted for decrypting")
		}
		return gpgStep{line: line, op: "decrypt", inquire: "CIPHERTEXT"}
	}
	name := "(invalid)"
	if gpgCommandRe.MatchString(cmd) {
		name = strings.ToUpper(cmd)
	}
	return refuse("command not allowed: " + name)
}

// option answers OPTION: the agent hears only agent-awareness. The
// pinentry's environment (display, tty, locale) is the sandbox's, which
// means nothing on the host, and loopback would hand the passphrase
// prompt to the sandbox.
func (r *gpgRelay) option(args string) gpgStep {
	args = strings.TrimPrefix(args, "--")
	name, value := args, ""
	if i := strings.IndexAny(args, "= "); i >= 0 {
		name, value = args[:i], args[i:]
	}
	// "name=value", "name value", "name = value"
	value = strings.TrimLeft(strings.TrimSpace(value), "= ")
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "agent-awareness":
		if value == "" || len(value) > 16 || strings.Trim(value, "0123456789.") != "" {
			return gpgStep{reply: assuanForbidden, refuse: "malformed OPTION"}
		}
		return gpgStep{line: "OPTION agent-awareness=" + value}
	case "display", "ttyname", "ttytype", "lc-ctype", "lc-messages", "xauthority", "putenv",
		"pinentry-user-data", "allow-pinentry-notify":
		return gpgStep{reply: "OK"}
	case "pinentry-mode":
		if strings.EqualFold(value, "loopback") {
			return gpgStep{reply: assuanForbidden, refuse: "pinentry-mode loopback"}
		}
		return gpgStep{reply: "OK"}
	}
	return gpgStep{reply: assuanForbidden, refuse: "OPTION not allowed"}
}

func (r *gpgRelay) granted(grip string) bool { return r.sign[grip] || r.decrypt[grip] }

// exchange sends st.line to the agent and copies its answer back until
// OK (true) or ERR (false). An inquiry the step allows goes to the
// client, whose data lines go back; any other the relay cancels. Writes
// to cw go unchecked: bufio keeps the first error, and the Flush that
// ends each answer (or the session ending first) returns it.
func (r *gpgRelay) exchange(st gpgStep, cw *bufio.Writer, c net.Conn, cr *bufio.Reader, up net.Conn, ar *bufio.Reader) (bool, error) { //nolint:gocognit // one case per Assuan answer line (OK, ERR, S, D, comment, INQUIRE), as the protocol lists them
	if err := agentLine(up, st.line); err != nil {
		return false, fmt.Errorf("agent: %w", err)
	}
	var listed []byte // HAVEKEY --list: the grips, decoded
	inquired := false
	for {
		l, err := readAssuanLine(ar)
		if err != nil {
			return false, fmt.Errorf("agent: %w", err)
		}
		switch {
		case l == "OK" || strings.HasPrefix(l, "OK "):
			if st.listing {
				if d := r.filterGrips(listed); d != "" {
					_, _ = cw.WriteString(d + "\n")
				}
			}
			_, _ = cw.WriteString(l + "\n")
			return true, cw.Flush()
		case strings.HasPrefix(l, "ERR "):
			_, _ = cw.WriteString(l + "\n")
			if err := cw.Flush(); err != nil || !inquired {
				return false, err
			}
			// After an inquiry an error may leave the agent reading on
			// where the relay doesn't: the session ends here.
			return false, errors.New("the agent failed an inquiry")
		case strings.HasPrefix(l, "S "):
			_, _ = cw.WriteString(l + "\n")
		case strings.HasPrefix(l, "D "):
			if !st.listing {
				_, _ = cw.WriteString(l + "\n")
				break
			}
			b, err := assuanUnescape(l[2:])
			if err != nil {
				return false, fmt.Errorf("agent: %w", err)
			}
			listed = append(listed, b...)
		case strings.HasPrefix(l, "#"):
		case l == "INQUIRE" || strings.HasPrefix(l, "INQUIRE "):
			kw, _, _ := strings.Cut(strings.TrimPrefix(l, "INQUIRE "), " ")
			if st.inquire == "" || kw != st.inquire {
				r.log.Refusal(Event{Reason: "the agent inquired something the relay doesn't pass on"})
				if err := agentLine(up, "CAN"); err != nil {
					return false, fmt.Errorf("agent: %w", err)
				}
				break
			}
			_, _ = cw.WriteString("INQUIRE " + kw + "\n")
			if err := cw.Flush(); err != nil {
				return false, err
			}
			inquired = true
			if err := r.inquiry(c, cr, up); err != nil {
				return false, err
			}
			_ = up.SetDeadline(r.now().Add(relayAgentWait))
		default:
			return false, errors.New("agent: unexpected answer")
		}
	}
}

// inquiry copies the client's answer to an inquiry to the agent: data
// lines, then END or CAN. Data may hold raw NULs (libassuan sends them
// unescaped): they are decoded and escaped again, never passed as is.
func (r *gpgRelay) inquiry(c net.Conn, cr *bufio.Reader, up net.Conn) error {
	total := 0
	for {
		_ = c.SetDeadline(r.now().Add(relayAgentWait))
		l, err := readAssuanLine(cr)
		if err != nil {
			return err
		}
		switch {
		case l == "END" || l == "CAN":
			return agentLine(up, l)
		case strings.HasPrefix(l, "D "):
			b, err := assuanUnescape(l[2:])
			if err != nil {
				return errors.New("malformed inquiry data")
			}
			if total += len(b); total > gpgMaxInquire {
				return errors.New("inquiry data too long")
			}
			// Decoded and escaped again (no client bytes go through as
			// they came), in lines within the agent's limit.
			for _, d := range assuanDataLines(b) {
				if err := agentLine(up, d); err != nil {
					return err
				}
			}
		default:
			return errors.New("expected inquiry data")
		}
	}
}

// filterGrips keeps the granted 20-byte grips of a HAVEKEY --list
// answer, as D lines; "" for none.
func (r *gpgRelay) filterGrips(b []byte) string {
	var keep []byte
	for i := 0; i+20 <= len(b); i += 20 {
		if r.granted(strings.ToUpper(hex.EncodeToString(b[i : i+20]))) {
			keep = append(keep, b[i:i+20]...)
		}
	}
	return strings.Join(assuanDataLines(keep), "\n")
}

// assuanDataLines writes b as D lines, each within libassuan's line
// limit however many of its bytes need escaping.
func assuanDataLines(b []byte) []string {
	var out []string
	for len(b) > 0 {
		n := min(len(b), (assuanMaxLine-3)/3) // "D ", LF, every byte escaped
		out = append(out, "D "+assuanEscape(b[:n]))
		b = b[n:]
	}
	return out
}

// agentLine is the one way a line reaches the agent: one relay line is
// one agent line. Longer than libassuan's limit, the agent would fail it
// and read its tail as a command of its own (inside an inquiry it keeps
// the connection), so such a line, or one with a line break, is never
// written.
func agentLine(up io.Writer, line string) error {
	if len(line)+1 > assuanMaxLine || strings.ContainsAny(line, "\r\n") {
		return errors.New("a line for the agent too long or broken")
	}
	_, err := io.WriteString(up, line+"\n")
	return err
}

// readAgentGreeting reads the agent's first line, past comments.
func readAgentGreeting(r *bufio.Reader) (string, error) {
	for {
		l, err := readAssuanLine(r)
		if err != nil || !strings.HasPrefix(l, "#") {
			return l, err
		}
	}
}

// readAssuanLine reads one line (LF-terminated, at most assuanMaxLine
// bytes with it), without the LF. A data line may hold any other byte
// (libassuan leaves NUL unescaped).
func readAssuanLine(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(b) > assuanMaxLine {
		return "", errors.New("line too long")
	}
	if err != nil {
		if errors.Is(err, io.EOF) && len(b) > 0 {
			err = io.ErrUnexpectedEOF
		}
		return "", err
	}
	return string(b[:len(b)-1]), nil
}

// assuanUnescape decodes a data line's %XX escapes.
func assuanUnescape(s string) ([]byte, error) {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			return nil, errors.New("bad escape")
		}
		v, err := hex.DecodeString(s[i+1 : i+3])
		if err != nil {
			return nil, errors.New("bad escape")
		}
		out = append(out, v[0])
		i += 2
	}
	return out, nil
}

// assuanEscape encodes data for a D line: %, CR and LF escaped (what
// libassuan escapes), and NUL too.
func assuanEscape(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch c {
		case '%', '\r', '\n', 0:
			fmt.Fprintf(&sb, "%%%02X", c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}
