package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/relay"
)

// smtp-relay: a mail submission socket for a sandbox. The sandbox speaks
// SMTP to it without credentials; the relay signs in to the account's
// server with the stored password (submission over STARTTLS or implicit
// TLS, AUTH PLAIN or LOGIN) and passes the message on, only from the
// envelope and header senders the account allows, only for accounts
// granted to the sandbox.

const smtpRelayUsage = `usage: secret-proxy smtp-relay -sandbox NAME -listen PATH [-log FILE]

Serves PATH (a Unix socket, mode 600) as an SMTP submission server for
sandbox NAME, which sends without signing in. Each message goes to the
server of the account its envelope sender belongs to: a secret with an
"smtp" block (server, user, the senders it may use) that the sandbox
lists in its "secrets". The relay signs in there with the stored password
over verified TLS (port 465 implicit, any other STARTTLS; plain only for
a secret with dangerously_allow_plaintext and smtp.tls "off", which
crosses in clear), and refuses a sender, or a From or Sender header, the account doesn't
allow. The config is read again for each message, so a grant taken away
applies to the next one. Inside a container, serve the mounted socket on
loopback with: secret-proxy bridge -listen 127.0.0.1:2525 -socket PATH.
One JSON line per message (at most 30 a minute), written before the
relay signs in (no line, no message), and per refusal (at most 30 lines
a minute) goes to -log (default stderr): time, NAME, the account, server,
envelope sender, recipient addresses, size and the server's answer;
never the message.`

const (
	smtpMaxMessage = 25 << 20 // a message's bytes, as sent (dot-stuffed)
	smtpMaxHeader  = 64 << 10 // its header, read whole before anything goes on
	smtpMaxLine    = 64 << 10 // one line of the message
	smtpMaxCmd     = 2048     // one command
	smtpMaxRcpts   = 100
	smtpMaxHdrLine = 998 // RFC 5322: longer, servers re-wrap and may split the header differently
	smtpMaxErrors  = 25  // refused or failed commands a session may have
	smtpSendsMin   = 30  // messages a minute
	smtpIdle       = 5 * time.Minute
	smtpUpWait     = 2 * time.Minute  // the server's answer to one step
	smtpDataWait   = 10 * time.Minute // a whole message, DATA to the final dot
	smtpMaxConns   = 16
)

// SMTP is a secret that is a mail account's password, which only
// smtp-relay uses (smtprelay.go).
type SMTP struct {
	Server string   `json:"server"`       // host:port; 465 implicit TLS, any other port STARTTLS
	User   string   `json:"user"`         // the login
	From   []string `json:"from"`         // senders allowed: "bot@example.com", "*@example.com"
	TLS    string   `json:"tls,omitzero"` // "implicit" or "starttls": overrides the port's default; "off" (dangerously_allow_plaintext only): none
}

// validate checks an smtp block: a server, a login and senders; tls
// "off" only for a secret with dangerously_allow_plaintext (plain).
func (m *SMTP) validate(plain bool) error {
	server, err := mailServer("smtp", m.Server)
	if err != nil {
		return err
	}
	m.Server = server
	if !mailUser(m.User) {
		return errors.New("smtp.user: the login, without control characters")
	}
	if err := mailTLSMode("smtp", m.TLS, plain); err != nil {
		return err
	}
	if len(m.From) == 0 {
		return errors.New(`smtp.from: the senders it may use ("bot@example.com", "*@example.com")`)
	}
	for i, f := range m.From {
		local, domain, ok := strings.Cut(strings.ToLower(f), "@")
		if !ok || !hostname.IsName(domain) || !strings.Contains(domain, ".") || local != "*" && !mailLocal(local) {
			return fmt.Errorf("smtp.from %q: an address, or *@domain", f)
		}
		m.From[i] = local + "@" + domain
	}
	return nil
}

// implicitTLS: the server expects TLS from the first byte.
// key names a sign-in: the connection is kept only while none of it
// changes in the config.
func (m *SMTP) key(name string) string {
	return strings.Join([]string{name, m.Server, m.User, m.TLS}, "\x00")
}

func (m *SMTP) implicitTLS() bool { return m.mode() == "implicit" }

// mode is how the relay reaches the server (mailMode).
func (m *SMTP) mode() string { return mailMode(m.TLS, m.Server, "465") }

// allows reports whether addr (already checked by mailAddr) may send
// through m.
func (m *SMTP) allows(addr string) bool {
	addr = strings.ToLower(addr)
	_, domain, _ := strings.Cut(addr, "@")
	for _, f := range m.From {
		if f == addr || f == "*@"+domain {
			return true
		}
	}
	return false
}

// mailLocal: a plain local part (dot-atom), no quoting.
func mailLocal(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-/=?^_`{|}~.", r)) {
			return false
		}
	}
	return true
}

// mailAddr: a plain address the relay passes on: local@domain, ASCII.
func mailAddr(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	return ok && len(s) <= 254 && mailLocal(local) && hostname.IsName(strings.ToLower(domain)) && strings.Contains(domain, ".")
}

type smtpRelay struct {
	cfgPath, sandbox string
	log              *relay.Log
	now              func() time.Time
	// Tests route and trust: nil dial is a plain dial; nil roots, the
	// system's plus the config's extra_roots.
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	roots *x509.CertPool

	mailTokens // an oauth account's access token
	warned     relayWarned
}

// SMTPRelay runs `secret-proxy smtp-relay`: an SMTP socket for a sandbox
// that sends as its granted accounts.
func SMTPRelay(state, cfgPath string, args []string) error {
	fs := flag.NewFlagSet("smtp-relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "")
	sandbox := fs.String("sandbox", "", "")
	logPath := fs.String("log", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(smtpRelayUsage)
		return nil
	} else if err != nil || *listen == "" || *sandbox == "" || fs.NArg() > 0 {
		return cli.UsageError{Cmd: "smtp-relay", Msg: "smtp-relay: bad arguments"}
	}
	r := &smtpRelay{cfgPath: cfgPath, sandbox: *sandbox, now: time.Now}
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
	r.warned.warn(w, cfg, "smtp", accts)
	r.log = &relay.Log{Name: *sandbox, W: w, Now: time.Now, PerMin: smtpSendsMin}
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

// accounts reads the config: the smtp secrets the sandbox lists.
func (r *smtpRelay) accounts() (*Config, []*Secret, error) {
	cfg, err := loadConfig(r.cfgPath)
	if err != nil {
		return nil, nil, err
	}
	sb := cfg.sandbox(r.sandbox)
	if sb == nil && cfg.sandboxEntry(r.sandbox) != nil {
		return nil, nil, fmt.Errorf("smtp-relay: %w", policyBroken(r.sandbox))
	} else if sb == nil {
		return nil, nil, fmt.Errorf("smtp-relay: sandbox %s is not in the config", r.sandbox)
	}
	var out []*Secret
	for _, g := range sb.Secrets {
		_, name := grantParts(g)
		if s := cfg.secret(name); s != nil && s.SMTP != nil {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("smtp-relay: sandbox %s lists no smtp secret", r.sandbox)
	}
	r.warned.warn(r.logW, cfg, "smtp", out)
	return cfg, out, nil
}

func (r *smtpRelay) serve(ln net.Listener) error {
	slots := make(chan struct{}, smtpMaxConns)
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

// smtpSession is one client connection: its transaction, and the
// signed-in server connection it reuses while the account stays the same.
type smtpSession struct {
	r    *smtpRelay
	c    net.Conn
	br   *bufio.Reader
	helo bool
	up   *smtpUpstream
	errs int // refused or failed commands so far
	// the transaction
	acct *Secret
	from string
	to   []string
}

type smtpUpstream struct {
	key   string // the account: its name, server, login and TLS mode
	cl    *smtp.Client
	conn  net.Conn
	scrub []string // the password's forms, out of any answer passed on
}

// close says QUIT, waiting at most 5 seconds, and closes. Best effort:
// the connection goes either way, and a deadline fails only on a
// connection already closed, where QUIT fails at once.
func (u *smtpUpstream) close() {
	_ = u.conn.SetDeadline(time.Now().Add(5 * time.Second))
	_ = u.cl.Quit()
	u.conn.Close()
}

func (r *smtpRelay) handle(c net.Conn) {
	s := &smtpSession{r: r, c: c, br: bufio.NewReaderSize(c, smtpMaxLine+2)}
	defer func() {
		if s.up != nil {
			s.up.close()
		}
		c.Close()
	}()
	if !s.reply("220 secret-proxy smtp-relay ESMTP (no AUTH: it signs in for you)") {
		return
	}
	for {
		if s.errs >= smtpMaxErrors {
			s.reply("421 4.7.0 Too many errors; closing")
			return
		}
		_ = c.SetDeadline(r.now().Add(smtpIdle)) // fails only on a closed one, where the read fails too
		line, err := s.readLine(smtpMaxCmd)
		if err != nil {
			if errors.Is(err, errSMTPLine) {
				s.reply("500 5.5.2 " + err.Error() + "; closing")
			}
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			s.reset()
			s.helo = true
			s.reply(fmt.Sprintf("250-secret-proxy\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250 SIZE %d", smtpMaxMessage))
		case "HELO":
			s.reset()
			s.helo = true
			s.reply("250 secret-proxy")
		case "MAIL":
			s.mail(arg)
		case "RCPT":
			s.rcpt(arg)
		case "DATA":
			if !s.data(arg) {
				return
			}
		case "RSET":
			s.reset()
			s.reply("250 2.0.0 OK")
		case "NOOP":
			s.reply("250 2.0.0 OK")
		case "QUIT":
			s.reply("221 2.0.0 Bye")
			return
		case "AUTH":
			s.reply("503 5.5.1 No AUTH here: the relay signs in to the server for you")
		case "STARTTLS":
			s.reply("502 5.5.1 No STARTTLS here: this is a local socket; the relay uses TLS to the server")
		case "VRFY", "EXPN", "HELP", "BDAT", "ETRN", "TURN":
			s.reply("502 5.5.1 Not here")
		default:
			s.reply("500 5.5.2 Unknown command")
		}
	}
}

var errSMTPLine = errors.New("line too long, not ending in CRLF, or holding a NUL")

// readLine reads one CRLF-terminated line of at most limit bytes, without
// the CRLF. A bare CR or LF anywhere is an error: the relay and the
// server must agree on where lines (and the message) end. So is a NUL,
// which a server might drop before it looks for the end ("\x00.").
func (s *smtpSession) readLine(limit int) (string, error) {
	b, err := s.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(b) > limit+2 {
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

func (s *smtpSession) reply(text string) bool {
	if text[0] == '4' || text[0] == '5' {
		s.errs++
	}
	_ = s.c.SetWriteDeadline(s.r.now().Add(time.Minute)) // fails only on a closed one, where the write fails too
	_, err := io.WriteString(s.c, text+"\r\n")
	return err == nil
}

func (s *smtpSession) refuse(code, why string, ev relay.Event) {
	if ev.Reason == "" {
		ev.Reason = why
	}
	s.r.log.Refusal(ev)
	s.reply(code + " " + why)
}

// upWait gives the server smtpUpWait for the next step. Unchecked: a
// deadline fails only on a closed connection, where that step fails at
// once instead of waiting.
func (s *smtpSession) upWait() { _ = s.up.conn.SetDeadline(s.r.now().Add(smtpUpWait)) }

// outcome logs how a transaction ended, after mail wrote (and checked)
// its "send" line, so no message goes out unlogged. Unchecked: a failure
// stands whether or not its line is written, and a message the server
// took can't be taken back (a refusal now would only make the client
// send it twice).
func (s *smtpSession) outcome(ev relay.Event) { _ = s.r.log.Note(ev) }

// reset ends the transaction: the server forgets it too.
func (s *smtpSession) reset() {
	if s.acct != nil && s.up != nil {
		s.upWait()
		if s.up.cl.Reset() != nil {
			s.drop()
		}
	}
	s.acct, s.from, s.to = nil, "", nil
}

// drop closes the server connection, and with it the transaction.
func (s *smtpSession) drop() {
	if s.up != nil {
		s.up.conn.Close()
		s.up = nil
	}
	s.acct, s.from, s.to = nil, "", nil
}

// pathArg parses "FROM:<addr> params" (or TO:): the address and params.
func pathArg(arg, kw string) (addr string, params []string, ok bool) {
	if len(arg) < len(kw)+1 || !strings.EqualFold(arg[:len(kw)+1], kw+":") {
		return "", nil, false
	}
	rest := strings.TrimLeft(arg[len(kw)+1:], " ")
	if !strings.HasPrefix(rest, "<") {
		return "", nil, false
	}
	end := strings.IndexByte(rest, '>')
	if end < 0 {
		return "", nil, false
	}
	return rest[1:end], strings.Fields(rest[end+1:]), true
}

func (s *smtpSession) mail(arg string) {
	if !s.helo {
		s.reply("503 5.5.1 EHLO first")
		return
	}
	if s.acct != nil {
		s.reply("503 5.5.1 A transaction is open: RSET first")
		return
	}
	from, params, ok := pathArg(arg, "FROM")
	if !ok {
		s.reply("501 5.5.4 Syntax: MAIL FROM:<address>")
		return
	}
	eight := false
	for _, p := range params {
		k, v, _ := strings.Cut(strings.ToUpper(p), "=")
		switch {
		case k == "BODY" && (v == "7BIT" || v == "8BITMIME"):
			eight = v == "8BITMIME"
		case k == "SIZE" && v != "" && len(v) <= 12 && strings.Trim(v, "0123456789") == "":
			if n, _ := strconv.ParseInt(v, 10, 64); n > smtpMaxMessage {
				s.reply("552 5.3.4 Message too big")
				return
			}
		default:
			s.reply("555 5.5.4 Parameter not supported")
			return
		}
	}
	if from == "" {
		s.refuse("550 5.7.1", "No null sender here", relay.Event{})
		return
	}
	if !mailAddr(from) {
		s.refuse("553 5.1.7", "Not a plain address", relay.Event{})
		return
	}
	cfg, accts, err := s.r.accounts()
	if err != nil {
		s.refuse("451 4.3.0", configRefusal(err), relay.Event{Reason: err.Error()})
		return
	}
	var acct *Secret
	for _, a := range accts {
		if a.SMTP.allows(from) {
			acct = a
			break
		}
	}
	if acct == nil {
		// The fix is the dev's: a sender listed in a granted secret's
		// smtp.from, which never holds a value.
		s.refuse("550 5.7.1", "Sender not allowed for this sandbox: the host lists senders in a granted secret's smtp.from (an address, or *@domain)", relay.Event{From: from})
		return
	}
	ev := relay.Event{Secret: acct.Name, Server: acct.SMTP.Server, From: from}
	if !s.r.log.Slot() {
		ev.Reason = fmt.Sprintf("more than %d messages a minute", smtpSendsMin)
		s.refuse("452 4.7.0", "Too many messages: try again in a minute", ev)
		return
	}
	// The line first: a message that can't be logged isn't sent.
	ev.Event = "send"
	if s.r.log.Note(ev) != nil {
		s.reply("451 4.3.0 The relay can't write its log")
		return
	}
	if s.up != nil && s.up.key != acct.SMTP.key(acct.Name) {
		s.up.close()
		s.up = nil
	}
	if s.up == nil {
		up, code, err := s.r.connect(cfg, acct)
		if err != nil {
			s.outcome(relay.Event{Event: "send-failed", Secret: acct.Name, Server: acct.SMTP.Server, From: from, Reason: err.Error()})
			s.reply(code)
			return
		}
		s.up = up
	}
	if ok, _ := s.up.cl.Extension("8BITMIME"); eight && !ok {
		s.outcome(relay.Event{Event: "send-failed", Secret: acct.Name, Server: acct.SMTP.Server, From: from, Reason: "8BITMIME: the server doesn't take it"})
		s.reply("554 5.6.3 The server takes 7-bit messages only")
		return
	}
	s.upWait()
	if err := s.up.cl.Mail(from); err != nil {
		s.outcome(relay.Event{Event: "send-failed", Secret: acct.Name, Server: acct.SMTP.Server, From: from, Reason: "MAIL: " + errCode(err)})
		s.upstreamError(err)
		return
	}
	s.acct, s.from, s.to = acct, from, nil
	s.reply("250 2.1.0 OK")
}

func (s *smtpSession) rcpt(arg string) {
	if s.acct == nil {
		s.reply("503 5.5.1 MAIL first")
		return
	}
	to, params, ok := pathArg(arg, "TO")
	if !ok || len(params) > 0 {
		s.reply("501 5.5.4 Syntax: RCPT TO:<address>, no parameters")
		return
	}
	if !mailAddr(to) {
		s.reply("553 5.1.3 Not a plain address")
		return
	}
	if len(s.to) >= smtpMaxRcpts {
		s.reply("452 4.5.3 Too many recipients")
		return
	}
	s.upWait()
	if err := s.up.cl.Rcpt(to); err != nil {
		s.upstreamError(err)
		return
	}
	s.to = append(s.to, to)
	s.reply("250 2.1.5 OK")
}

// data takes the message: the header read whole and its From and Sender
// checked before anything goes to the server, then the rest streamed, a
// line at a time, unstuffed for net/smtp to stuff again. false: the
// connection must close.
func (s *smtpSession) data(arg string) bool { //nolint:gocognit // one loop in wire order, its state shared by every line: the header held whole and checked before a byte goes on, and after a refusal the rest read to the dot and nothing sent
	if arg != "" {
		s.reply("501 5.5.4 DATA takes no argument")
		return true
	}
	if s.acct == nil || len(s.to) == 0 {
		s.reply("503 5.5.1 MAIL and RCPT first")
		return true
	}
	acct, from, to := s.acct, s.from, s.to
	ev := relay.Event{Secret: acct.Name, Server: acct.SMTP.Server, From: from, Rcpts: len(to), To: to}
	s.upWait()
	w, err := s.up.cl.Data()
	if err != nil {
		ev.Event, ev.Reason = "send-failed", "DATA: "+errCode(err)
		s.outcome(ev)
		s.upstreamError(err)
		s.reset()
		return true
	}
	if !s.reply("354 3.0.0 End data with <CR><LF>.<CR><LF>") {
		return false
	}
	var header []byte
	var size int64
	inHeader, why := true, ""
	end := s.r.now().Add(smtpDataWait) // a trickle can't hold the sign-in open
	for {
		d := s.r.now().Add(smtpUpWait)
		if end.Before(d) {
			d = end
		}
		_ = s.c.SetDeadline(d) // fails only on a closed one, where the read fails too
		line, err := s.readLine(smtpMaxLine)
		if err != nil {
			// A bare CR or LF, an endless line or a hang-up: where the
			// message ends is no longer certain, so nothing goes out.
			s.drop()
			ev.Event, ev.Reason = "send-failed", "message: "+err.Error()
			s.outcome(ev)
			if errors.Is(err, errSMTPLine) {
				s.reply("554 5.6.0 Message refused: a bare CR or LF, a NUL, or a line over 64 KiB; closing")
			}
			return false
		}
		if line == "." {
			break
		}
		if size += int64(len(line)) + 2; size > smtpMaxMessage && why == "" {
			why = "552 5.3.4 Message too big"
		}
		line = strings.TrimPrefix(line, ".") // net/smtp stuffs it again
		if why != "" {
			continue // read to the end, send nothing
		}
		if inHeader {
			if len(line) > smtpMaxHdrLine {
				why = "552 5.6.0 A header line over 998 bytes"
				continue
			}
			header = append(header, line+"\r\n"...)
			if len(header) > smtpMaxHeader {
				why = "552 5.3.4 Header over 64 KiB"
				continue
			}
			if line != "" {
				continue
			}
			inHeader = false
			if bad := acct.SMTP.headerSenders(header); bad != "" {
				why = "550 5.7.1 " + bad
				continue
			}
			s.upWait()
			if _, err := w.Write(header); err != nil {
				why = "451 4.4.2 The server stopped answering"
			}
			continue
		}
		s.upWait()
		if _, err := io.WriteString(w, line+"\r\n"); err != nil {
			why = "451 4.4.2 The server stopped answering"
		}
	}
	if why == "" && inHeader {
		why = "550 5.6.0 No message body: a header and a blank line, then the text"
	}
	ev.Bytes = size
	s.acct, s.from, s.to = nil, "", nil
	if why != "" {
		// The server gets no final dot: closing aborts the message.
		s.drop()
		ev.Event, ev.Reason = "send-failed", why
		s.outcome(ev)
		s.reply(why)
		return true
	}
	s.upWait()
	if err := w.Close(); err != nil {
		ev.Event, ev.Reason = "send-failed", "end of data: "+errCode(err)
		s.outcome(ev)
		s.upstreamError(err)
		return true
	}
	ev.Event, ev.Status = "sent", 250
	s.outcome(ev)
	return s.reply("250 2.0.0 Message accepted by the server")
}

// headerSenders checks the header's From and Sender against the
// account's senders; "" if they pass, else why not.
func (m *SMTP) headerSenders(header []byte) string {
	if !strictFieldNames(header) {
		return "Message refused: its header doesn't parse"
	}
	msg, err := mail.ReadMessage(bytes.NewReader(header))
	if err != nil {
		return "Message refused: its header doesn't parse"
	}
	h := msg.Header
	if len(h["From"]) != 1 || len(h["Sender"]) > 1 {
		return "Message refused: it needs one From header (and at most one Sender)"
	}
	// Names in a charset where a <, > or @ shows only as its ASCII byte,
	// read as raw bytes: enough to see one (a multibyte charset may give
	// a false one, refused). Others (UTF-7, UTF-16, EBCDIC) could hide it.
	p := &mail.AddressParser{WordDecoder: &mime.WordDecoder{CharsetReader: func(cs string, r io.Reader) (io.Reader, error) {
		cs = strings.ToLower(cs)
		for _, pre := range []string{"iso-8859-", "windows-125", "koi8-"} {
			if strings.HasPrefix(cs, pre) {
				return r, nil
			}
		}
		switch cs {
		case "utf-8", "us-ascii", "gb2312", "gbk", "gb18030", "big5", "euc-jp", "euc-kr", "shift_jis", "iso-2022-jp":
			return r, nil
		}
		return nil, fmt.Errorf("charset %q", cs)
	}}}
	for _, name := range []string{"From", "Sender"} {
		v := h.Get(name)
		if name == "Sender" && v == "" {
			continue
		}
		addr, ok := plainSender(v, p.WordDecoder)
		if !ok {
			return "Message refused: its " + name + " header must be an address, or a name and <address>"
		}
		// Go's parser must read the same single address.
		list, err := p.ParseList(v)
		if err != nil || len(list) != 1 || !strings.EqualFold(list[0].Address, addr) {
			return "Message refused: its " + name + " header doesn't parse"
		}
		if !m.allows(addr) {
			return "Message refused: its " + name + " header names a sender this account doesn't allow"
		}
	}
	return ""
}

// strictFieldNames: every field name strictly as RFC 5322 has them, and
// no fold before the first field. A parser that reads "From :" as From
// must never see one the sender check missed.
func strictFieldNames(header []byte) bool {
	for i, l := range strings.Split(strings.TrimSuffix(string(header), "\r\n\r\n"), "\r\n") {
		if strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t") {
			if i == 0 {
				return false
			}
			continue
		}
		name, _, ok := strings.Cut(l, ":")
		if !ok || name == "" || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return false
		}
	}
	return true
}

// plainSender reads a From or Sender value in the two plain forms only,
// "addr" and "name <addr>", so what a mail program shows as the sender
// is the address checked: no comments, groups, escapes, lists or quoted
// local parts, and no <, > or @ in the name, even encoded.
func plainSender(v string, dec *mime.WordDecoder) (string, bool) {
	v = strings.Trim(v, " \t")
	if mailAddr(v) {
		return v, !strings.Contains(v, "=?")
	}
	i := strings.LastIndexByte(v, '<')
	if i < 0 || !strings.HasSuffix(v, ">") {
		return "", false
	}
	addr, name := v[i+1:len(v)-1], strings.Trim(v[:i], " \t")
	if !mailAddr(addr) || strings.Contains(addr, "=?") {
		return "", false
	}
	if len(name) >= 2 && name[0] == '"' && name[len(name)-1] == '"' {
		name = name[1 : len(name)-1]
		if strings.ContainsAny(name, "\"\\") {
			return "", false
		}
	} else if strings.ContainsAny(name, "\"\\()<>[]:;@,") {
		return "", false
	}
	// What Go can't decode stays "=?...": a laxer reader might decode it.
	shown, err := dec.DecodeHeader(name)
	if err != nil || strings.ContainsAny(shown, "<>@\"") || strings.Contains(shown, "=?") {
		return "", false
	}
	return addr, true
}

// upstreamError passes a server's refusal on: its code and text, with
// the password taken out of the text. Anything else is a 451.
func (s *smtpSession) upstreamError(err error) {
	var te *textproto.Error
	if !errors.As(err, &te) || te.Code < 400 || te.Code > 599 {
		s.drop()
		s.reply("451 4.4.2 The server stopped answering")
		return
	}
	msgs := strings.Split(te.Msg, "\n")
	if len(msgs) > 20 {
		msgs = msgs[:20]
	}
	lines := make([]string, len(msgs))
	for i, l := range msgs {
		if s.up != nil {
			for _, v := range s.up.scrub {
				l = strings.ReplaceAll(l, v, "[secret]")
			}
		}
		l = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, l)
		sep := "-"
		if i == len(msgs)-1 {
			sep = " "
		}
		lines[i] = strconv.Itoa(te.Code) + sep + l
	}
	s.reply(strings.Join(lines, "\r\n"))
}

// errCode is a server error as its code only: what the log keeps.
func errCode(err error) string {
	if te, ok := errors.AsType[*textproto.Error](err); ok {
		return strconv.Itoa(te.Code)
	}
	return "connection failed"
}

// tlsErr is a STARTTLS failure as the log keeps it: a server's refusal
// by its code, never its text; the TLS handshake's own error as is.
func tlsErr(err error) string {
	if _, ok := errors.AsType[*textproto.Error](err); ok {
		return errCode(err)
	}
	return err.Error()
}

// connect signs in to acct's server: verified TLS (implicit, or
// STARTTLS the server must offer), then AUTH PLAIN or LOGIN. code is
// what the client hears when it fails.
func (r *smtpRelay) connect(cfg *Config, acct *Secret) (up *smtpUpstream, code string, err error) {
	m := acct.SMTP
	const unavailable = "451 4.4.1 The relay couldn't reach or sign in to the server (its log says why)"
	pass, token, tell, err := r.credential(r.cfgPath, cfg, acct)
	if err != nil {
		if tell == "" {
			return nil, unavailable, err
		}
		return nil, "451 4.7.0 " + tell, err
	}
	tc, err := mailTLS(cfg, m.Server, r.roots)
	if err != nil {
		return nil, unavailable, err
	}
	host := tc.ServerName
	dial := r.dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 30 * time.Second}).DialContext
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := dial(ctx, "tcp", m.Server)
	if err != nil {
		return nil, unavailable, fmt.Errorf("dial: %w", err)
	}
	conn := raw
	fail := func(e error) (*smtpUpstream, string, error) {
		raw.Close()
		return nil, unavailable, e
	}
	// The only bound on the greeting, EHLO, STARTTLS and AUTH (ctx covers
	// the dial and the implicit handshake): no sign-in without it.
	if err := raw.SetDeadline(r.now().Add(smtpUpWait)); err != nil {
		return fail(fmt.Errorf("deadline: %w", err))
	}
	if m.implicitTLS() {
		t := tls.Client(raw, tc)
		if err := t.HandshakeContext(ctx); err != nil {
			return fail(fmt.Errorf("tls: %w", err))
		}
		conn = t
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return fail(fmt.Errorf("greeting: %v", errCode(err)))
	}
	if err := cl.Hello("localhost"); err != nil {
		return fail(fmt.Errorf("EHLO: %v", errCode(err)))
	}
	plain := m.mode() == "off"
	if plain && !acct.DangerouslyAllowPlaintext { // validate refused it: never plain without the opt-in
		return fail(errors.New("tls off without the opt-in: refused"))
	}
	if m.mode() == "starttls" {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return fail(errors.New("the server offers no STARTTLS; the relay signs in only over TLS"))
		}
		if err := cl.StartTLS(tc); err != nil {
			return fail(fmt.Errorf("STARTTLS: %v", tlsErr(err)))
		}
	}
	if cs, ok := cl.TLSConnectionState(); !plain && (!ok || !cs.HandshakeComplete) {
		return fail(errors.New("no TLS"))
	}
	_, mechs := cl.Extension("AUTH")
	var auth smtp.Auth
	switch f := strings.Fields(strings.ToUpper(mechs)); {
	case token != "" && slices.Contains(f, "XOAUTH2"):
		auth = xoauth2Auth{m.User, token}
	case token != "":
		return fail(errors.New("the server doesn't offer AUTH XOAUTH2, which an oauth account signs in with"))
	case slices.Contains(f, "PLAIN") && plain:
		auth = plainAuth{m.User, pass} // smtp.PlainAuth won't go plain but to localhost
	case slices.Contains(f, "PLAIN"):
		auth = smtp.PlainAuth("", m.User, pass, host)
	case slices.Contains(f, "LOGIN"):
		auth = loginAuth{m.User, pass}
	default:
		return fail(errors.New("the server offers neither AUTH PLAIN nor LOGIN"))
	}
	if err := cl.Auth(auth); err != nil {
		raw.Close()
		if te, ok := errors.AsType[*textproto.Error](err); ok && te.Code >= 500 && token != "" {
			// Revoked before its time, maybe: the next sign-in renews it.
			// A 4xx is the server's trouble: the token stays.
			r.dropToken(acct.Name, token)
		}
		return nil, "454 4.7.0 The server refused the account's sign-in (its log says more)", fmt.Errorf("AUTH: %v", errCode(err))
	}
	b64 := base64.StdEncoding.EncodeToString
	scrub := []string{pass, b64([]byte(pass)), b64([]byte("\x00" + m.User + "\x00" + pass))}
	if token != "" {
		_, ir, _ := auth.Start(nil)
		scrub = []string{token, b64(ir)}
	}
	return &smtpUpstream{key: m.key(acct.Name), cl: cl, conn: raw, scrub: scrub}, "", nil
}

// xoauth2Auth is AUTH XOAUTH2 (Gmail, Microsoft 365): the login and an
// OAuth access token in one initial response. A refusal comes as a 334
// with an error document; the empty answer ends it with the failure.
type xoauth2Auth struct{ user, token string }

func (a xoauth2Auth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}

func (a xoauth2Auth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return []byte{}, nil
	}
	return nil, nil
}

// looksLikeOAuthCredential: a JSON object with a refresh token, client
// secret or private key, which no mail server should get as a password.
func looksLikeOAuthCredential(v string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(v), &m) != nil {
		return false
	}
	for _, k := range []string{"refresh_token", "client_secret", "private_key"} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// plainAuth is AUTH PLAIN for a tls off account: net/smtp's sends only
// over TLS or to localhost.
type plainAuth struct{ user, pass string }

func (a plainAuth) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "PLAIN", []byte("\x00" + a.user + "\x00" + a.pass), nil
}

func (a plainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected AUTH PLAIN challenge")
	}
	return nil, nil
}

// loginAuth is AUTH LOGIN, which net/smtp lacks: the username, then the
// password, each when the server asks (over TLS, or plain for a secret
// with tls off and dangerously_allow_plaintext: connect checks).
type loginAuth struct{ user, pass string }

func (a loginAuth) Start(*smtp.ServerInfo) (string, []byte, error) { return "LOGIN", nil, nil }

func (a loginAuth) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch strings.ToLower(strings.TrimSpace(string(from))) {
	case "username:", "user name", "username":
		return []byte(a.user), nil
	case "password:", "password":
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected AUTH LOGIN prompt")
}
