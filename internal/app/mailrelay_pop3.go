package app

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// pop3-relay: a POP3 socket for a sandbox. The client signs in with an
// account's name and any password; the relay signs in to the account's
// server (STLS or implicit TLS, then AUTH XOAUTH2 or PLAIN, or USER and
// PASS) and passes the session on.

const pop3RelayUsage = `usage: secret-proxy pop3-relay -sandbox NAME -listen PATH [-log FILE]

Serves PATH (a Unix socket, mode 600) as a POP3 server for sandbox NAME,
which reads mail without the account's password: a client signs in with
the account's name (the secret's, or its pop3.user) and any password,
and the relay signs in to that account's server (a secret with a "pop3"
block that the sandbox lists in its "secrets") with the stored password,
or an oauth account's access token, over verified TLS (port 995
implicit, any other STLS; plain only for a secret with
dangerously_allow_plaintext and pop3.tls "off", which crosses in
clear), then passes the session on. The
grant is read again every few seconds: one taken away ends its
sessions. Inside a container, serve the mounted socket on loopback
with: secret-proxy bridge -listen 127.0.0.1:1110 -socket PATH. One JSON
line per sign-in (at most 30 a minute), written before the relay signs
in (no line, no session), one when a session ends, and one per refusal
(at most 30 a minute) go to -log (default stderr): time, NAME, the
account, server and why; never a password or the mail.`

// POP3Relay runs `secret-proxy pop3-relay`.
func POP3Relay(state, cfgPath string, args []string) error {
	return runReadRelay(pop3Proto, pop3RelayUsage, state, cfgPath, args)
}

var pop3Proto = &readProto{
	cmd:          "pop3-relay",
	block:        func(s *Secret) *Mailbox { return s.POP3 },
	implicitPort: "995",
	client:       (*readRelay).pop3Client,
	up:           pop3Up,
}

const pop3HowTo = "USER the account's name, then PASS anything"

// pop3Client is the relay's side of the POP3 session until the client
// signs in.
func (r *readRelay) pop3Client(c net.Conn, br *bufio.Reader) *mailSession {
	say := r.sayer(c)
	if !say("+OK secret-proxy pop3-relay: " + pop3HowTo) {
		return nil
	}
	user := ""
	for errs := 0; errs < mailMaxErrors; {
		_ = c.SetReadDeadline(r.now().Add(smtpIdle)) // the read fails instead
		line, err := readCRLF(br)
		if err != nil {
			if errors.Is(err, errSMTPLine) {
				say("-ERR " + err.Error())
			}
			return nil
		}
		s, next := r.pop3Command(line, &user, br, say)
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
	say("-ERR Too many errors; closing")
	return nil
}

// pop3Command answers one command before the sign-in; user is the
// name a USER gave.
func (r *readRelay) pop3Command(line string, user *string, br *bufio.Reader, say func(string) bool) (*mailSession, mailNext) {
	verb, arg, _ := strings.Cut(line, " ")
	bad := func(text string) (*mailSession, mailNext) {
		say("-ERR " + text)
		return nil, mailError
	}
	switch strings.ToUpper(verb) {
	case "CAPA":
		say("+OK Capability list follows\r\nUSER\r\nSASL PLAIN\r\nRESP-CODES\r\nAUTH-RESP-CODE\r\nTOP\r\nUIDL\r\n.")
	case "USER":
		if arg == "" {
			return bad("Syntax: USER name")
		}
		*user = arg
		say("+OK Now PASS: any password")
	case "PASS":
		if *user == "" {
			return bad("USER first: " + pop3HowTo)
		}
		return r.pop3SignIn(*user, say)
	case "AUTH":
		if arg == "" {
			say("+OK\r\nPLAIN\r\n.")
			return nil, mailMore
		}
		mech, ir, _ := strings.Cut(arg, " ")
		if !strings.EqualFold(mech, "PLAIN") {
			return bad("Only AUTH PLAIN here, or " + pop3HowTo)
		}
		name, why, err := clientPlain(ir, br, say)
		switch {
		case err != nil:
			return nil, mailEnd
		case why != "":
			return bad(why)
		}
		return r.pop3SignIn(name, say)
	case "STLS":
		return bad("No STLS here: this is a local socket; the relay uses TLS to the server")
	case "APOP":
		return bad("No APOP here: " + pop3HowTo)
	case "QUIT":
		say("+OK Bye")
		return nil, mailEnd
	default:
		return bad("Sign in first: " + pop3HowTo)
	}
	return nil, mailMore
}

// pop3SignIn signs in for the client and answers it.
func (r *readRelay) pop3SignIn(name string, say func(string) bool) (*mailSession, mailNext) {
	s, fail := r.signIn(name)
	if fail != nil {
		code := map[string]string{"auth": "AUTH", "limit": "SYS/TEMP", "temp": "SYS/TEMP"}[fail.kind]
		say("-ERR [" + code + "] " + fail.tell)
		return nil, mailError
	}
	if !say("+OK Logged in as " + s.acct.Name + " through secret-proxy") {
		s.conn.Close()
		return nil, mailEnd
	}
	return s, mailSignedIn
}

// pop3Up signs in to a POP3 server on conn (in TLS already when
// implicit, else STLS first), then AUTH XOAUTH2 (an oauth account) or
// PLAIN, or USER and PASS. Nothing the server says reaches the client.
func pop3Up(conn net.Conn, tc *tls.Config, mode string, m *Mailbox, pass, token string) (*upSession, error) {
	u := &pop3UpConn{conn: conn, br: bufio.NewReader(conn)}
	if greet, err := upLine(u.br); err != nil {
		return nil, fmt.Errorf("greeting: %w", err)
	} else if !strings.HasPrefix(greet, "+OK") {
		return nil, errors.New("the server's greeting isn't +OK")
	}
	switch mode {
	case "starttls":
		l, err := u.ask("STLS")
		if err != nil {
			return nil, fmt.Errorf("STLS: %w", err)
		}
		if !strings.HasPrefix(l, "+OK") {
			return nil, errors.New("the server offers no STLS; the relay signs in only over TLS")
		}
		if u.conn, u.br, err = startTLS(u.conn, u.br, tc); err != nil {
			return nil, err
		}
	case "implicit", "off": // TLS from the first byte; off: readRelay checked the opt-in
	default:
		return nil, fmt.Errorf("pop3.tls %q: unknown", mode)
	}
	sasl, err := u.saslMechs()
	if err != nil {
		return nil, err
	}
	switch {
	case token != "" && !sasl["XOAUTH2"]:
		return nil, errors.New("the server doesn't offer SASL XOAUTH2, which an oauth account signs in with")
	case token != "" || sasl["PLAIN"]:
		err = u.auth(saslResponse(m.User, pass, token))
	case strings.Contains(m.User, " "):
		return nil, errors.New("the login holds a space, which USER can't carry, and the server offers no SASL PLAIN")
	default:
		err = u.userPass(m.User, pass)
	}
	if err != nil {
		return nil, err
	}
	return &upSession{conn: u.conn, br: u.br}, nil
}

// pop3UpConn is the relay's connection to a POP3 server.
type pop3UpConn struct {
	conn net.Conn
	br   *bufio.Reader
}

// ask sends a line and reads the answer's first line.
func (u *pop3UpConn) ask(cmd string) (string, error) {
	if _, err := io.WriteString(u.conn, cmd+"\r\n"); err != nil {
		return "", err
	}
	return upLine(u.br)
}

// saslMechs asks CAPA for the SASL mechanisms (none if it fails).
func (u *pop3UpConn) saslMechs() (map[string]bool, error) {
	sasl := map[string]bool{}
	l, err := u.ask("CAPA")
	if err != nil {
		return nil, fmt.Errorf("CAPA: %w", err)
	}
	if !strings.HasPrefix(l, "+OK") {
		return sasl, nil
	}
	for range 1000 {
		if l, err = upLine(u.br); err != nil {
			return nil, fmt.Errorf("CAPA: %w", err)
		}
		if l == "." {
			return sasl, nil
		}
		if f := strings.Fields(strings.ToUpper(l)); len(f) > 0 && f[0] == "SASL" {
			for _, m := range f[1:] {
				sasl[m] = true
			}
		}
	}
	return nil, errors.New("CAPA: an endless list")
}

// auth is AUTH with the relay's SASL response on a line of its own (on
// the AUTH line it may outgrow POP3's 255 bytes, RFC 5034). A challenge
// after it is XOAUTH2's error document, which the empty answer ends
// (PLAIN: cancelled).
func (u *pop3UpConn) auth(mech, resp string) error {
	l, err := u.ask("AUTH " + mech)
	if err == nil && pop3Cont(l) {
		l, err = u.ask(resp)
	} else if err == nil {
		// Refused before the credential went: nothing says it's wrong.
		return errors.New(pop3Refused("AUTH", l).Error() + " before the credential went")
	}
	if err == nil && pop3Cont(l) {
		end := ""
		if mech == "PLAIN" {
			end = "*"
		}
		l, err = u.ask(end)
	}
	if err != nil {
		return fmt.Errorf("AUTH: %w", err)
	}
	if !strings.HasPrefix(l, "+OK") {
		return pop3Refused("AUTH", l)
	}
	return nil
}

func (u *pop3UpConn) userPass(user, pass string) error {
	for _, step := range []struct{ name, line string }{{"USER", "USER " + user}, {"PASS", "PASS " + pass}} {
		l, err := u.ask(step.line)
		if err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
		if !strings.HasPrefix(l, "+OK") {
			return pop3Refused(step.name, l)
		}
	}
	return nil
}

func pop3Cont(l string) bool { return l == "+" || strings.HasPrefix(l, "+ ") }

// pop3Codes are the response codes the log names (RFC 2449, 3206).
var pop3Codes = map[string]bool{"IN-USE": true, "LOGIN-DELAY": true, "SYS/TEMP": true, "SYS/PERM": true, "AUTH": true}

// pop3Refused is a server's -ERR as the log keeps it: the step and the
// response code, never the text (it might quote what was sent); a
// *refusedError unless the code says try later.
func pop3Refused(step, l string) error {
	if !strings.HasPrefix(l, "-ERR") {
		return fmt.Errorf("%s: an answer that isn't POP3", step)
	}
	code := ""
	if rest, ok := strings.CutPrefix(l, "-ERR ["); ok {
		code, _, _ = strings.Cut(rest, "]")
	}
	why := step + ": -ERR" + respCode(code, pop3Codes)
	// Try later (RFC 2449, 3206), not a wrong credential: the token stays.
	if c := strings.ToUpper(code); c == "SYS/TEMP" || c == "IN-USE" || c == "LOGIN-DELAY" {
		return errors.New(why)
	}
	return &refusedError{why}
}
