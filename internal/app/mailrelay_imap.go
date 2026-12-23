package app

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// imap-relay: an IMAP socket for a sandbox. The client logs in with an
// account's name and any password; the relay signs in to the account's
// server (STARTTLS or implicit TLS, then AUTHENTICATE XOAUTH2 or PLAIN,
// or LOGIN) and passes the session on.

const imapRelayUsage = `usage: secret-proxy imap-relay -sandbox NAME -listen PATH [-log FILE]

Serves PATH (a Unix socket, mode 600) as an IMAP server for sandbox
NAME, which reads mail without the account's password: a client logs in
with the account's name (the secret's, or its imap.user) and any
password, and the relay signs in to that account's server (a secret
with an "imap" block that the sandbox lists in its "secrets") with the
stored password, or an oauth account's access token, over verified TLS
(port 993 implicit, any other STARTTLS; plain only for a secret with
dangerously_allow_plaintext and imap.tls "off", which crosses in
clear), then passes the session on. The grant is read again every few seconds: one taken away
ends its sessions. Inside a container, serve the mounted socket on
loopback with: secret-proxy bridge -listen 127.0.0.1:1143 -socket PATH.
One JSON line per sign-in (at most 30 a minute), written before the
relay signs in (no line, no session), one when a session ends, and one
per refusal (at most 30 a minute) go to -log (default stderr): time,
NAME, the account, server and why; never a password or the mail.`

// IMAPRelay runs `secret-proxy imap-relay`.
func IMAPRelay(state, cfgPath string, args []string) error {
	return runReadRelay(imapProto, imapRelayUsage, state, cfgPath, args)
}

var imapProto = &readProto{
	cmd:          "imap-relay",
	block:        func(s *Secret) *Mailbox { return s.IMAP },
	implicitPort: "993",
	client:       (*readRelay).imapClient,
	up:           imapUp,
}

// imapCaps is what the relay offers before the client logs in.
const imapCaps = "IMAP4rev1 SASL-IR AUTH=PLAIN ID"

const imapHowTo = "LOGIN account password (the account's name; any password)"

var errIMAPArgs = errors.New("bad arguments")

// imapClient is the relay's side of the IMAP session until the client
// logs in.
func (r *readRelay) imapClient(c net.Conn, br *bufio.Reader) *mailSession {
	say := r.sayer(c)
	if !say("* OK [CAPABILITY " + imapCaps + "] secret-proxy imap-relay: log in as the account's name, with any password") {
		return nil
	}
	for errs := 0; errs < mailMaxErrors; {
		_ = c.SetReadDeadline(r.now().Add(smtpIdle)) // the read fails instead
		line, err := readCRLF(br)
		if err != nil {
			if errors.Is(err, errSMTPLine) {
				say("* BYE " + err.Error())
			}
			return nil
		}
		s, next := r.imapCommand(line, br, say)
		switch next {
		case mailSignedIn:
			return s
		case mailEnd:
			return nil
		case mailError:
			errs++
		case mailMore:
		}
	}
	say("* BYE Too many errors; closing")
	return nil
}

// mailNext is what a client's command before the login leads to.
type mailNext int

const (
	mailMore     mailNext = iota // the next command
	mailError                    // the next command, one error more
	mailSignedIn                 // the session
	mailEnd                      // the client logged out or went away
)

// imapCommand answers one command before the login.
func (r *readRelay) imapCommand(line string, br *bufio.Reader, say func(string) bool) (*mailSession, mailNext) {
	tag, rest, _ := strings.Cut(line, " ")
	if !imapTag(tag) {
		say("* BAD Not a command: a tag, then the command")
		return nil, mailError
	}
	verb, args, _ := strings.Cut(rest, " ")
	bad := func(status, text string) (*mailSession, mailNext) {
		say(tag + " " + status + " " + text)
		return nil, mailError
	}
	switch strings.ToUpper(verb) {
	case "CAPABILITY":
		say("* CAPABILITY " + imapCaps)
		say(tag + " OK CAPABILITY completed")
	case "NOOP":
		say(tag + " OK NOOP completed")
	case "ID":
		say("* ID NIL")
		say(tag + " OK ID completed")
	case "LOGOUT":
		say("* BYE secret-proxy imap-relay logging out")
		say(tag + " OK LOGOUT completed")
		return nil, mailEnd
	case "STARTTLS":
		return bad("NO", "No STARTTLS here: this is a local socket; the relay uses TLS to the server")
	case "LOGIN":
		a, err := imapArgs(args, br, say)
		switch {
		case errors.Is(err, errIMAPArgs) || err == nil && len(a) != 2:
			return bad("BAD", "Syntax: "+imapHowTo)
		case err != nil:
			return nil, mailEnd
		}
		return r.imapSignIn(tag, a[0], say)
	case "AUTHENTICATE":
		mech, ir, _ := strings.Cut(args, " ")
		if !strings.EqualFold(mech, "PLAIN") {
			return bad("NO", "Only AUTHENTICATE PLAIN here, or "+imapHowTo)
		}
		user, why, err := clientPlain(ir, br, say)
		switch {
		case err != nil:
			return nil, mailEnd
		case why != "":
			return bad("BAD", why)
		}
		return r.imapSignIn(tag, user, say)
	default:
		return bad("BAD", "Log in first: "+imapHowTo)
	}
	return nil, mailMore
}

// imapSignIn signs in for the client and answers its command.
func (r *readRelay) imapSignIn(tag, name string, say func(string) bool) (*mailSession, mailNext) {
	s, fail := r.signIn(name)
	if fail != nil {
		code := map[string]string{"auth": "AUTHENTICATIONFAILED", "limit": "LIMIT", "temp": "UNAVAILABLE"}[fail.kind]
		say(tag + " NO [" + code + "] " + fail.tell)
		return nil, mailError
	}
	ok := tag + " OK "
	if len(s.caps) > 0 {
		ok += "[CAPABILITY " + strings.Join(s.caps, " ") + "] "
	}
	if !say(ok + "Logged in as " + s.acct.Name + " through secret-proxy") {
		s.conn.Close()
		return nil, mailEnd
	}
	return s, mailSignedIn
}

// imapTag: a tag as RFC 9051 has it (an atom, no "+").
func imapTag(t string) bool {
	return t != "" && len(t) <= 64 && !strings.ContainsFunc(t, func(r rune) bool { return !imapAtomChar(r) || r == '+' })
}

func imapAtomChar(r rune) bool {
	return r > ' ' && r < 0x7f && !strings.ContainsRune(`(){%*"\]`, r)
}

// imapArgs reads a command's arguments, astrings (atoms, quoted strings,
// literals), asking for a synchronizing literal's bytes as a server
// does. At most 4, and literals of at most 1 KiB: enough for LOGIN.
func imapArgs(rest string, br *bufio.Reader, say func(string) bool) ([]string, error) {
	var out []string
	for rest != "" {
		if len(out) == 4 {
			return nil, errIMAPArgs
		}
		if len(out) > 0 {
			var ok bool
			if rest, ok = strings.CutPrefix(rest, " "); !ok || rest == "" {
				return nil, errIMAPArgs
			}
		}
		var arg string
		var err error
		switch rest[0] {
		case '"':
			arg, rest, err = imapQuoted(rest)
		case '{':
			arg, rest, err = imapLiteral(rest, br, say)
		default:
			end := strings.IndexByte(rest, ' ')
			if end < 0 {
				end = len(rest)
			}
			arg, rest = rest[:end], rest[end:]
			if strings.ContainsFunc(arg, func(r rune) bool { return !imapAtomChar(r) && r != ']' }) {
				err = errIMAPArgs
			}
		}
		if err != nil {
			return nil, err
		}
		out = append(out, arg)
	}
	return out, nil
}

// imapQuoted reads a quoted string at the start of s: it and what follows.
func imapQuoted(s string) (arg, rest string, err error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return b.String(), s[i+1:], nil
		case '\\':
			if i++; i == len(s) || s[i] != '"' && s[i] != '\\' {
				return "", "", errIMAPArgs
			}
		}
		b.WriteByte(s[i])
	}
	return "", "", errIMAPArgs
}

// imapLiteral reads a literal, {n} or {n+}, that ends the line s: its
// bytes, and the line that goes on after them.
func imapLiteral(s string, br *bufio.Reader, say func(string) bool) (arg, rest string, err error) {
	spec, ok := strings.CutSuffix(s[1:], "}")
	if !ok {
		return "", "", errIMAPArgs
	}
	spec, nonSync := strings.CutSuffix(spec, "+")
	n, ok := literalLen(spec)
	if !ok || n > 1024 {
		return "", "", errIMAPArgs
	}
	if !nonSync && !say("+ Ready for literal data") {
		return "", "", io.ErrClosedPipe
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(br, b); err != nil {
		return "", "", err
	}
	if rest, err = readCRLF(br); err != nil {
		return "", "", err
	}
	return string(b), rest, nil
}

// literalLen reads a literal's length: digits only.
func literalLen(s string) (int, bool) {
	if s == "" || len(s) > 10 || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// imapUp signs in to an IMAP server on conn (in TLS already when
// implicit, else STARTTLS first), then AUTHENTICATE XOAUTH2 (an oauth
// account) or PLAIN, or LOGIN. Nothing the server says reaches the
// client: the relay reads every answer up to the sign-in's own.
func imapUp(conn net.Conn, tc *tls.Config, mode string, m *Mailbox, pass, token string) (*upSession, error) {
	u := &imapUpConn{conn: conn, br: bufio.NewReader(conn)}
	greet, err := imapLine(u.br)
	switch {
	case err != nil:
		return nil, fmt.Errorf("greeting: %w", err)
	case imapIs(greet, "* PREAUTH"):
		return nil, errors.New("the server greeted PREAUTH (signed in before TLS or a login): refused")
	case !imapIs(greet, "* OK"):
		return nil, errors.New("the server's greeting isn't * OK")
	}
	switch mode {
	case "starttls":
		if err := u.startTLS(tc); err != nil {
			return nil, err
		}
	case "implicit", "off": // TLS from the first byte; off: readRelay checked the opt-in
	default:
		return nil, fmt.Errorf("imap.tls %q: unknown", mode)
	}
	caps, err := u.capabilities()
	if err != nil {
		return nil, err
	}
	var a imapAnswer
	switch {
	case token != "" && !caps["AUTH=XOAUTH2"]:
		return nil, errors.New("the server doesn't offer AUTH=XOAUTH2, which an oauth account signs in with")
	case token != "" || caps["AUTH=PLAIN"]:
		mech, resp := saslResponse(m.User, pass, token)
		a, err = u.authenticate(mech, resp, caps["SASL-IR"])
	case caps["LOGINDISABLED"]:
		return nil, errors.New("the server offers neither AUTH=PLAIN nor LOGIN (LOGINDISABLED)")
	default:
		a, err = u.login(m.User, pass)
	}
	if err != nil {
		return nil, err
	}
	switch why := "sign-in: " + statusWord(a.status) + respCode(a.code, imapCodes); {
	case a.status == "NO" && !imapTemporary(a.code):
		return nil, &refusedError{why}
	case a.status != "OK":
		return nil, errors.New(why) // not the credential: the token stays
	}
	return &upSession{conn: u.conn, br: u.br, caps: imapClientCaps(a.caps)}, nil
}

// imapUpConn is the relay's connection to an IMAP server.
type imapUpConn struct {
	conn net.Conn
	br   *bufio.Reader
}

func (u *imapUpConn) send(s string) error {
	_, err := io.WriteString(u.conn, s+"\r\n")
	return err
}

// ask sends a command and waits for its answer, or a continuation.
func (u *imapUpConn) ask(tag, s string) (imapAnswer, error) {
	if err := u.send(s); err != nil {
		return imapAnswer{}, err
	}
	return imapWait(u.br, tag)
}

func (u *imapUpConn) startTLS(tc *tls.Config) error {
	a, err := u.ask("s1", "s1 STARTTLS")
	if err != nil {
		return fmt.Errorf("STARTTLS: %w", err)
	}
	if a.cont || a.status != "OK" {
		return fmt.Errorf("the server offers no STARTTLS (it answered %s); the relay signs in only over TLS", statusWord(a.status))
	}
	u.conn, u.br, err = startTLS(u.conn, u.br, tc)
	return err
}

func (u *imapUpConn) capabilities() (map[string]bool, error) {
	a, err := u.ask("s2", "s2 CAPABILITY")
	if err != nil {
		return nil, fmt.Errorf("CAPABILITY: %w", err)
	}
	if a.cont || a.status != "OK" {
		return nil, fmt.Errorf("CAPABILITY: the server answered %s", statusWord(a.status))
	}
	caps := map[string]bool{}
	for _, c := range a.caps {
		caps[strings.ToUpper(c)] = true
	}
	return caps, nil
}

// authenticate is AUTHENTICATE with the relay's SASL response: on the
// command line with SASL-IR, else after the server's empty challenge. A
// challenge after it is XOAUTH2's error document, which the empty answer
// ends (PLAIN: cancelled).
func (u *imapUpConn) authenticate(mech, resp string, saslIR bool) (imapAnswer, error) {
	cmd, sent := "s3 AUTHENTICATE "+mech, saslIR
	if sent {
		cmd += " " + resp
	}
	a, err := u.ask("s3", cmd)
	for conts := 0; err == nil && a.cont; conts++ {
		next := resp
		switch {
		case conts == 3:
			return a, errors.New("AUTHENTICATE: the server keeps asking")
		case !sent:
			sent = true
		case mech == "XOAUTH2":
			next = ""
		default:
			next = "*"
		}
		a, err = u.ask("s3", next)
	}
	switch {
	case err != nil:
		return a, fmt.Errorf("AUTHENTICATE: %w", err)
	case !sent:
		// Refused before the credential went: nothing says it's wrong.
		return a, errors.New("AUTHENTICATE: " + statusWord(a.status) + respCode(a.code, imapCodes) + " before the credential went")
	}
	return a, nil
}

// login is LOGIN with both as literals: no quoting for the server to
// read differently.
func (u *imapUpConn) login(user, pass string) (imapAnswer, error) {
	steps := []string{fmt.Sprintf("s3 LOGIN {%d}", len(user)), fmt.Sprintf("%s {%d}", user, len(pass)), pass}
	var a imapAnswer
	for i, step := range steps {
		var err error
		if a, err = u.ask("s3", step); err != nil {
			return a, fmt.Errorf("LOGIN: %w", err)
		}
		if !a.cont {
			return a, nil // the answer, maybe before the last literal
		}
		if i == len(steps)-1 {
			break
		}
	}
	return a, errors.New("LOGIN: the server keeps asking")
}

// imapClientCaps is the server's capabilities as the login's answer
// gives them: no STARTTLS or AUTH (signed in already), no UNAUTHENTICATE
// (not offered, though not blocked: a later CAPABILITY passes through
// with the server's full list), atoms only.
func imapClientCaps(caps []string) []string {
	var out []string
	for _, c := range caps {
		u := strings.ToUpper(c)
		if u == "STARTTLS" || u == "LOGINDISABLED" || u == "UNAUTHENTICATE" || strings.HasPrefix(u, "AUTH=") || len(c) > 64 ||
			strings.ContainsFunc(c, func(r rune) bool { return !imapAtomChar(r) }) || len(out) == 200 {
			continue
		}
		out = append(out, c)
	}
	return out
}

// imapAnswer is an answer the relay waited for: a continuation, or the
// tagged status and its response code (inside the brackets), with the capabilities heard on
// the way (an untagged CAPABILITY, or the code).
type imapAnswer struct {
	cont         bool
	status, code string
	caps         []string
}

// imapWait reads the server's lines until a continuation or the answer
// tagged tag.
func imapWait(br *bufio.Reader, tag string) (imapAnswer, error) {
	var a imapAnswer
	for range 1000 {
		l, err := imapLine(br)
		if err != nil {
			return a, err
		}
		switch {
		case strings.HasPrefix(l, "+"):
			a.cont = true
			return a, nil
		case imapIs(l, "* BYE"):
			return a, errors.New("the server said BYE")
		case imapIs(l, "* CAPABILITY"):
			a.caps = strings.Fields(l[len("* CAPABILITY"):])
		case strings.HasPrefix(l, "* "):
		case strings.HasPrefix(l, tag+" "):
			a.status, a.code = imapStatus(l[len(tag)+1:])
			if strings.HasPrefix(strings.ToUpper(a.code), "CAPABILITY ") {
				a.caps = strings.Fields(a.code[len("CAPABILITY "):])
			}
			return a, nil
		default:
			return a, errors.New("an answer that isn't IMAP")
		}
	}
	return a, errors.New("too many lines before the answer")
}

// imapStatus splits a tagged answer: its status (OK, NO, BAD, or "" for
// anything else, which may be text the server echoes), and what its
// response code's brackets hold, if any.
func imapStatus(s string) (status, code string) {
	status, rest, _ := strings.Cut(s, " ")
	switch status = strings.ToUpper(status); status {
	case "OK", "NO", "BAD":
	default:
		status = ""
	}
	if c, ok := strings.CutPrefix(rest, "["); ok {
		code, _, _ = strings.Cut(c, "]")
	}
	return status, code
}

// statusWord is a status for the log: a server's own word never goes
// there.
func statusWord(s string) string {
	if s == "" {
		return "an unexpected status"
	}
	return s
}

// imapCodes are the response codes the log names (RFC 3501, 5530).
var imapCodes = map[string]bool{
	"ALERT": true, "PARSE": true, "CAPABILITY": true,
	"UNAVAILABLE": true, "AUTHENTICATIONFAILED": true, "AUTHORIZATIONFAILED": true,
	"EXPIRED": true, "PRIVACYREQUIRED": true, "CONTACTADMIN": true, "NOPERM": true,
	"INUSE": true, "SERVERBUG": true, "CLIENTBUG": true, "CANNOT": true,
	"LIMIT": true, "OVERQUOTA": true,
}

// imapTemporary: a NO whose response code says try later (RFC 5530; an
// ALERT is Gmail's "too many connections"), not that the credential is
// wrong.
func imapTemporary(code string) bool {
	w, _, _ := strings.Cut(strings.ToUpper(code), " ")
	switch w {
	case "UNAVAILABLE", "INUSE", "LIMIT", "SERVERBUG", "OVERQUOTA", "ALERT":
		return true
	}
	return false
}

// imapIs: line starts with the words p, case aside.
func imapIs(line, p string) bool {
	return len(line) >= len(p) && strings.EqualFold(line[:len(p)], p) && (len(line) == len(p) || line[len(p)] == ' ')
}

// imapLine reads one server line; a literal it ends in is skipped (up to
// 1 MiB), so the line goes on after it.
func imapLine(br *bufio.Reader) (string, error) {
	var out strings.Builder
	for {
		l, err := upLine(br)
		if err != nil {
			return "", err
		}
		out.WriteString(l)
		if out.Len() > mailUpLine {
			return "", errors.New("a line over 64 KiB from the server")
		}
		i := strings.LastIndexByte(l, '{')
		n, ok := 0, false
		if i >= 0 && strings.HasSuffix(l, "}") {
			n, ok = literalLen(l[i+1 : len(l)-1])
		}
		if !ok {
			return out.String(), nil
		}
		if n > 1<<20 {
			return "", errors.New("a literal over 1 MiB before the sign-in")
		}
		if _, err := br.Discard(n); err != nil {
			return "", err
		}
	}
}
