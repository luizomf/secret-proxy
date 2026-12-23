package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/relay"
	"github.com/luizomf/secret-proxy/internal/store"
)

// fakeMailbox is an IMAP or POP3 server: STARTTLS/STLS or implicit TLS,
// a sign-in against one account (SASL PLAIN, XOAUTH2, LOGIN or USER and
// PASS), then a mailbox of one message. A refused sign-in quotes what
// was sent, as a careless server might.
type fakeMailbox struct {
	pop3     bool
	cert     tls.Certificate
	implicit bool
	starttls bool // offered on a plain connection
	plain    bool // caps (AUTH, SASL) offered on a plain connection too
	preauth  bool // IMAP: greets signed in
	inject   bool // sends a line after its STARTTLS/STLS answer, before TLS
	early    bool // refuses a bare AUTHENTICATE/AUTH before asking for the response
	// failWith answers a refused sign-in instead of a NO (or -ERR [AUTH])
	// quoting it: "echo" puts the client's response where the status
	// goes; anything else is the answer's text after the tag.
	failWith string
	caps     []string // offered over TLS: "AUTH=PLAIN", "SASL-IR", ... (POP3: SASL mechanisms)
	user     string
	pass     string
	tokenOK  func(string) bool

	mu     sync.Mutex
	logins []string // "user:secret" tried
	after  []string // lines received once signed in
	addr   string
}

const fakeMessage = "Subject: hi\r\n\r\nhello from the fake\r\n"

func (f *fakeMailbox) start(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if f.pop3 {
					f.pop3Session(c)
				} else {
					f.imapSession(c)
				}
			}()
		}
	}()
}

func (f *fakeMailbox) got() (logins, after []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.logins...), append([]string(nil), f.after...)
}

// check records a sign-in and says whether it holds.
func (f *fakeMailbox) check(mech, resp string) bool {
	b, _ := base64.StdEncoding.DecodeString(resp)
	var user, secret string
	ok := false
	switch mech {
	case "PLAIN":
		p := strings.Split(string(b), "\x00")
		if len(p) == 3 {
			user, secret = p[1], p[2]
			ok = user == f.user && secret == f.pass
		}
	case "XOAUTH2":
		for kv := range strings.SplitSeq(string(b), "\x01") {
			if v, found := strings.CutPrefix(kv, "user="); found {
				user = v
			}
			if v, found := strings.CutPrefix(kv, "auth=Bearer "); found {
				secret = v
			}
		}
		ok = user == f.user && f.tokenOK != nil && f.tokenOK(secret)
	}
	f.mu.Lock()
	f.logins = append(f.logins, user+":"+secret)
	f.mu.Unlock()
	return ok
}

// fakeConn is one fake server session: its connection, which STARTTLS
// replaces, and whether it is in TLS and signed in.
type fakeConn struct {
	c      net.Conn
	br     *bufio.Reader
	tlsOn  bool
	authed bool
}

func (f *fakeMailbox) conn(c net.Conn) *fakeConn {
	fc := &fakeConn{c: c, tlsOn: f.implicit}
	if fc.tlsOn {
		fc.c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
	}
	fc.br = bufio.NewReader(fc.c)
	return fc
}

func (fc *fakeConn) say(s string) { _, _ = fc.c.Write([]byte(s + "\r\n")) }

func (fc *fakeConn) read() (string, error) {
	l, err := fc.br.ReadString('\n')
	return strings.TrimRight(l, "\r\n"), err
}

func (fc *fakeConn) startTLS(cert tls.Certificate) {
	fc.c = tls.Server(fc.c, &tls.Config{Certificates: []tls.Certificate{cert}})
	fc.br = bufio.NewReader(fc.c)
	fc.tlsOn = true
}

// offersCaps: the session is in TLS, or the fake offers its caps in
// plain too.
func (f *fakeMailbox) offersCaps(fc *fakeConn) bool { return fc.tlsOn || f.plain }

func (f *fakeMailbox) record(l string) {
	f.mu.Lock()
	f.after = append(f.after, l)
	f.mu.Unlock()
}

func (f *fakeMailbox) imapSession(c net.Conn) {
	fc := f.conn(c)
	fc.authed = f.preauth
	if f.preauth {
		fc.say("* PREAUTH fake signed you in")
	} else {
		fc.say("* OK fake IMAP ready")
	}
	for {
		l, err := fc.read()
		if err != nil {
			return
		}
		tag, rest, _ := strings.Cut(l, " ")
		verb, args, _ := strings.Cut(rest, " ")
		if !fc.authed {
			f.imapLogin(fc, tag, strings.ToUpper(verb), args, l)
			continue
		}
		f.record(l)
		switch strings.ToUpper(verb) {
		case "SELECT":
			fc.say("* 1 EXISTS")
			fc.say(tag + " OK [READ-WRITE] SELECT completed")
		case "FETCH":
			fc.say("* 1 FETCH (BODY[] {" + strconv.Itoa(len(fakeMessage)) + "}\r\n" + fakeMessage + ")")
			fc.say(tag + " OK FETCH completed")
		case "LOGOUT":
			fc.say("* BYE fake logging out")
			fc.say(tag + " OK LOGOUT completed")
			return
		default:
			fc.say(tag + " OK done")
		}
	}
}

// imapLogin answers a command before the sign-in.
// imapAuthenticate answers AUTHENTICATE: SASL-IR or a continuation, an
// XOAUTH2 error challenge, then OK or a refusal quoting the response.
func (f *fakeMailbox) imapAuthenticate(fc *fakeConn, tag, args string) {
	mech, ir, _ := strings.Cut(args, " ")
	if ir == "" && f.early {
		fc.say(tag + " NO [AUTHENTICATIONFAILED] not now")
		return
	}
	if ir == "" {
		fc.say("+ ")
		ir, _ = fc.read()
	}
	if !f.check(strings.ToUpper(mech), ir) {
		if strings.EqualFold(mech, "XOAUTH2") {
			fc.say("+ eyJzdGF0dXMiOiI0MDEifQ==")
			_, _ = fc.read()
		}
		switch f.failWith {
		case "":
			fc.say(tag + " NO [AUTHENTICATIONFAILED] Authentication failed: " + ir)
		case "echo":
			fc.say(tag + " " + ir + " is not right")
		default:
			fc.say(tag + " " + f.failWith)
		}
		return
	}
	fc.authed = true
	fc.say(tag + " OK [CAPABILITY IMAP4rev1 IDLE MOVE AUTH=PLAIN STARTTLS UNAUTHENTICATE LITERAL+] Logged in")
}

func (f *fakeMailbox) imapLogin(fc *fakeConn, tag, verb, args, l string) {
	switch verb {
	case "CAPABILITY":
		caps := "IMAP4rev1"
		if f.starttls && !fc.tlsOn {
			caps += " STARTTLS LOGINDISABLED"
		}
		if f.offersCaps(fc) {
			caps += " " + strings.Join(f.caps, " ")
		}
		fc.say("* CAPABILITY " + caps)
		fc.say(tag + " OK CAPABILITY completed")
	case "STARTTLS":
		if !f.starttls || fc.tlsOn {
			fc.say(tag + " BAD no STARTTLS here")
			return
		}
		if f.inject {
			fc.say(tag + " OK begin TLS\r\n* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] injected")
		} else {
			fc.say(tag + " OK begin TLS")
		}
		fc.startTLS(f.cert)
	case "AUTHENTICATE":
		f.imapAuthenticate(fc, tag, args)
	case "LOGIN":
		// Both as literals, as the relay sends them.
		var got []string
		for arg := args; strings.HasSuffix(arg, "}"); {
			n, _ := strconv.Atoi(arg[strings.LastIndexByte(arg, '{')+1 : len(arg)-1])
			fc.say("+ go on")
			b := make([]byte, n)
			if _, err := io.ReadFull(fc.br, b); err != nil {
				return
			}
			got = append(got, string(b))
			arg, _ = fc.read()
		}
		f.mu.Lock()
		f.logins = append(f.logins, strings.Join(got, ":"))
		f.mu.Unlock()
		if len(got) != 2 || got[0] != f.user || got[1] != f.pass {
			fc.say(tag + " NO [AUTHENTICATIONFAILED] wrong password " + strings.Join(got, " "))
			return
		}
		fc.authed = true
		fc.say(tag + " OK Logged in")
	default:
		fc.say(tag + " BAD " + l) // echoes what it got
	}
}

func (f *fakeMailbox) pop3Session(c net.Conn) {
	fc := f.conn(c)
	fc.say("+OK fake POP3 ready")
	user := ""
	for {
		l, err := fc.read()
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(l, " ")
		if !fc.authed {
			f.pop3Login(fc, strings.ToUpper(verb), arg, &user, l)
			continue
		}
		f.record(l)
		switch strings.ToUpper(verb) {
		case "STAT":
			fc.say("+OK 1 " + strconv.Itoa(len(fakeMessage)))
		case "RETR":
			fc.say("+OK message follows\r\n" + strings.TrimSuffix(fakeMessage, "\r\n") + "\r\n.")
		case "QUIT":
			fc.say("+OK bye")
			return
		default:
			fc.say("+OK")
		}
	}
}

// pop3Login answers a command before the sign-in.
func (f *fakeMailbox) pop3Login(fc *fakeConn, verb, arg string, user *string, l string) {
	switch verb {
	case "CAPA":
		lines := []string{"+OK", "USER", "UIDL"}
		if f.starttls && !fc.tlsOn {
			lines = append(lines, "STLS")
		}
		if f.offersCaps(fc) && len(f.caps) > 0 {
			lines = append(lines, "SASL "+strings.Join(f.caps, " "))
		}
		fc.say(strings.Join(append(lines, "."), "\r\n"))
	case "STLS":
		if !f.starttls || fc.tlsOn {
			fc.say("-ERR no STLS")
			return
		}
		if f.inject {
			fc.say("+OK begin TLS\r\n+OK injected")
		} else {
			fc.say("+OK begin TLS")
		}
		fc.startTLS(f.cert)
	case "AUTH":
		mech, ir, _ := strings.Cut(arg, " ")
		if ir == "" && f.early {
			fc.say("-ERR [AUTH] not now")
			return
		}
		if ir == "" {
			fc.say("+ ")
			ir, _ = fc.read()
		}
		if !f.check(strings.ToUpper(mech), ir) {
			if strings.EqualFold(mech, "XOAUTH2") {
				fc.say("+ eyJzdGF0dXMiOiI0MDEifQ==")
				_, _ = fc.read()
			}
			if f.failWith != "" {
				fc.say(f.failWith)
			} else {
				fc.say("-ERR [AUTH] Authentication failed: " + ir)
			}
			return
		}
		fc.authed = true
		fc.say("+OK Logged in")
	case "USER":
		*user = arg
		fc.say("+OK")
	case "PASS":
		f.mu.Lock()
		f.logins = append(f.logins, *user+":"+arg)
		f.mu.Unlock()
		if *user != f.user || arg != f.pass {
			fc.say("-ERR [AUTH] wrong password " + arg)
			return
		}
		fc.authed = true
		fc.say("+OK Logged in")
	default:
		fc.say("-ERR unknown command " + l)
	}
}

type readRig struct {
	ca    *ca.CA
	relay *readRelay
	sock  string
	log   *syncBuffer
	cfg   string
	store string
}

// startReadRelay serves sandbox "bot" with proto's relay, each server
// routed to its fake.
func startReadRelay(t *testing.T, proto *readProto, secrets []Secret, grants []string, routes map[string]*fakeMailbox) *readRig {
	t.Helper()
	dir := shortDir(t)
	authority, err := ca.LoadOrCreate(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.LimitTo([]string{"proxytest.invalid"}); err != nil {
		t.Fatal(err)
	}
	cert := multiLeaf(t, authority, []string{mailHost, "tls." + mailHost})
	for _, f := range routes {
		if f.cert.Certificate == nil {
			f.cert = cert
		}
		f.start(t)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate())
	rg := &readRig{ca: authority, log: &syncBuffer{}, cfg: filepath.Join(dir, "config.json"), store: filepath.Join(dir, "store")}
	for name, v := range map[string]string{"MAIL_PASS": smtpPass, "OTHER_PASS": smtpPass2} {
		if err := (store.DirStore{Dir: rg.store}).Set(name, v); err != nil {
			t.Fatal(err)
		}
	}
	rg.writeConfig(t, secrets, grants)
	rg.relay = &readRelay{
		proto: proto, cfgPath: rg.cfg, sandbox: "bot", now: time.Now, roots: roots, recheck: 50 * time.Millisecond,
		log: &relay.Log{Name: "bot", W: rg.log, Now: time.Now, PerMin: mailLoginsMin},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			f := routes[addr]
			if f == nil {
				t.Errorf("relay dialed %s", addr)
				return nil, os.ErrNotExist
			}
			return (&net.Dialer{}).DialContext(ctx, network, f.addr)
		},
	}
	rg.sock = filepath.Join(dir, "mail.sock")
	ln, err := relay.ListenPrivateUnix(rg.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = rg.relay.serve(ln) }() // ends when the test closes ln
	return rg
}

func (rg *readRig) writeConfig(t *testing.T, secrets []Secret, grants []string) {
	t.Helper()
	cfg := Config{Store: "dir:" + rg.store, Secrets: secrets, Sandboxes: []Sandbox{{Name: "bot", Secrets: grants}}}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rg.cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// events is the relay log's lines, by event.
func (rg *readRig) events(t *testing.T) map[string][]map[string]any {
	t.Helper()
	out := map[string][]map[string]any{}
	for l := range strings.SplitSeq(strings.TrimSpace(rg.log.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		ev, _ := m["event"].(string)
		out[ev] = append(out[ev], m)
	}
	return out
}

func imapAccount(name, server string) Secret {
	return Secret{Name: name, IMAP: &Mailbox{Server: server, User: "bot@rig.invalid"}}
}

func pop3Account(name, server string) Secret {
	return Secret{Name: name, POP3: &Mailbox{Server: server, User: "bot@rig.invalid"}}
}

// mailClient is a client session to a reading relay.
type mailClient struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

func (rg *readRig) dial(t *testing.T) (*mailClient, string) {
	t.Helper()
	c := dialRelay(t, rg.sock)
	m := &mailClient{t, c, bufio.NewReader(c)}
	return m, m.line()
}

func (m *mailClient) line() string {
	m.t.Helper()
	if err := m.c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return "EOF"
	}
	l, err := m.br.ReadString('\n')
	if err != nil {
		return "EOF"
	}
	return strings.TrimRight(l, "\r\n")
}

func (m *mailClient) write(raw string) {
	m.t.Helper()
	if err := m.c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		m.t.Fatal(err)
	}
	if _, err := m.c.Write([]byte(raw)); err != nil {
		m.t.Fatal(err)
	}
}

// imap sends a tagged command and returns the lines up to its answer,
// joined with "|".
func (m *mailClient) imap(tag, cmd string) string {
	m.t.Helper()
	m.write(tag + " " + cmd + "\r\n")
	return m.until(tag + " ")
}

func (m *mailClient) until(prefix string) string {
	m.t.Helper()
	var out []string
	for {
		l := m.line()
		out = append(out, l)
		if strings.HasPrefix(l, prefix) || l == "EOF" || strings.HasPrefix(l, "+") && prefix != "+" {
			return strings.Join(out, "|")
		}
	}
}

// pop3 sends a command and returns its first answer line.
// login signs in as name (IMAP LOGIN tagged a1, or POP3 USER and PASS)
// and returns the answer.
func (m *mailClient) login(proto *readProto, name string) string {
	if proto == imapProto {
		return m.imap("a1", "LOGIN "+name+" x")
	}
	m.pop3("USER " + name)
	return m.pop3("PASS x")
}

func (m *mailClient) pop3(cmd string) string {
	m.t.Helper()
	m.write(cmd + "\r\n")
	return m.line()
}

func (rg *readRig) noSecretLeak(t *testing.T, heard ...string) {
	t.Helper()
	for _, v := range []string{smtpPass, smtpPass2, base64.StdEncoding.EncodeToString([]byte(smtpPass))} {
		for _, h := range append(heard, rg.log.String()) {
			if strings.Contains(h, v) {
				t.Errorf("a password reached the client or the log: %q", h)
			}
		}
	}
}

// IMAP over STARTTLS with AUTHENTICATE PLAIN: the client logs in with the
// account's name and a password of its own, which never reaches the
// server; the session is passed on, a literal included.
func TestIMAPRelayLogin(t *testing.T) {
	up := &fakeMailbox{starttls: true, caps: []string{"AUTH=PLAIN", "SASL-IR"}, user: "bot@rig.invalid", pass: smtpPass}
	rg := startReadRelay(t, imapProto, []Secret{imapAccount("MAIL_PASS", mailHost+":143")}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":143": up})
	c, greet := rg.dial(t)
	if !strings.HasPrefix(greet, "* OK [CAPABILITY IMAP4rev1") {
		t.Fatalf("greeting %q", greet)
	}
	if r := c.imap("a1", "STARTTLS"); !strings.HasPrefix(r, "a1 NO") {
		t.Errorf("STARTTLS: %s", r)
	}
	if r := c.imap("a2", "SELECT INBOX"); !strings.HasPrefix(r, "a2 BAD Log in first") {
		t.Errorf("SELECT before LOGIN: %s", r)
	}
	r := c.imap("a3", `LOGIN MAIL_PASS "my own password"`)
	if !strings.HasPrefix(r, "a3 OK [CAPABILITY IMAP4rev1 IDLE MOVE LITERAL+] Logged in as MAIL_PASS") {
		t.Fatalf("LOGIN: %s\n%s", r, rg.log)
	}
	sel := c.imap("a4", "SELECT INBOX")
	fetch := c.imap("a5", "FETCH 1 BODY[]")
	if !strings.Contains(sel, "* 1 EXISTS") || !strings.Contains(fetch, "hello from the fake") || !strings.HasSuffix(fetch, "a5 OK FETCH completed") {
		t.Errorf("through the relay: %s / %s", sel, fetch)
	}
	c.imap("a6", "LOGOUT")
	logins, after := up.got()
	if len(logins) != 1 || logins[0] != "bot@rig.invalid:"+smtpPass {
		t.Errorf("the server saw sign-ins %q", logins)
	}
	if len(after) < 2 || after[0] != "a4 SELECT INBOX" {
		t.Errorf("the server got %q after the sign-in", after)
	}
	time.Sleep(50 * time.Millisecond) // the closed line follows the hang-up
	ev := rg.events(t)
	if len(ev["login"]) != 1 || ev["login"][0]["secret"] != "MAIL_PASS" || len(ev["closed"]) != 1 {
		t.Errorf("log: %s", rg.log)
	}
	rg.noSecretLeak(t, r, sel, fetch)
}

// The account's login names it too, and AUTHENTICATE PLAIN without an
// initial response works; a client's password never matters.
func TestIMAPRelayAuthenticate(t *testing.T) {
	up := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	rg := startReadRelay(t, imapProto, []Secret{imapAccount("MAIL_PASS", mailHost+":993")}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":993": up})
	c, _ := rg.dial(t)
	if r := c.imap("a1", "AUTHENTICATE PLAIN"); r != "+ " {
		t.Fatalf("AUTHENTICATE: %q", r)
	}
	c.write(base64.StdEncoding.EncodeToString([]byte("\x00BOT@rig.invalid\x00whatever")) + "\r\n")
	if r := c.until("a1 "); !strings.HasPrefix(r, "a1 OK") {
		t.Fatalf("AUTHENTICATE: %s\n%s", r, rg.log)
	}
	if logins, _ := up.got(); len(logins) != 1 || logins[0] != "bot@rig.invalid:"+smtpPass {
		t.Errorf("the server saw %q", logins)
	}
}

// A server without AUTH=PLAIN gets LOGIN, with both as literals (the
// password holds a quote and a backslash-free mix of specials).
func TestIMAPRelayLoginLiterals(t *testing.T) {
	up := &fakeMailbox{implicit: true, user: "bot@rig.invalid", pass: smtpPass}
	rg := startReadRelay(t, imapProto, []Secret{imapAccount("MAIL_PASS", mailHost+":993")}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":993": up})
	c, _ := rg.dial(t)
	c.write("a1 LOGIN {9}\r\n")
	if l := c.line(); !strings.HasPrefix(l, "+ ") {
		t.Fatalf("literal: %q", l)
	}
	c.write("MAIL_PASS {3}\r\n")
	c.line()
	c.write("x y\r\n")
	if r := c.until("a1 "); !strings.HasPrefix(r, "a1 OK Logged in as MAIL_PASS") {
		t.Fatalf("LOGIN: %s\n%s", r, rg.log)
	}
	if logins, _ := up.got(); len(logins) != 1 || logins[0] != "bot@rig.invalid:"+smtpPass {
		t.Errorf("the server saw %q", logins)
	}
}

// What the relay refuses before anything reaches a server, and what it
// refuses about the server: no STARTTLS, PREAUTH, a certificate for
// another name, a refused sign-in (whose text, quoting the password,
// never reaches the client).
func TestIMAPRelayRefusals(t *testing.T) {
	noTLS := &fakeMailbox{caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	preauth := &fakeMailbox{implicit: true, preauth: true}
	wrong := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: "not it"}
	badName := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	secrets := []Secret{
		imapAccount("NOTLS", "plain."+mailHost+":143"), imapAccount("GREETED", mailHost+":994"),
		imapAccount("WRONG", "tls."+mailHost+":993"), imapAccount("BADNAME", "other.proxytest.invalid:993"),
		imapAccount("UNGRANTED", mailHost+":993"),
	}
	secrets[1].IMAP.TLS = "implicit"
	rg := startReadRelay(t, imapProto, secrets, []string{"NOTLS", "GREETED", "WRONG", "BADNAME"}, map[string]*fakeMailbox{
		"plain." + mailHost + ":143": noTLS, mailHost + ":994": preauth, "tls." + mailHost + ":993": wrong,
		"other.proxytest.invalid:993": badName,
	})
	for _, s := range []string{"NOTLS", "GREETED", "WRONG", "BADNAME", "UNGRANTED"} {
		if err := (store.DirStore{Dir: rg.store}).Set(s, smtpPass); err != nil {
			t.Fatal(err)
		}
	}
	c, _ := rg.dial(t)
	var heard []string
	for acct, want := range map[string]string{
		"NOTLS": "NO [UNAVAILABLE]", "GREETED": "NO [UNAVAILABLE]", "WRONG": "NO [AUTHENTICATIONFAILED] The server refused",
		"BADNAME": "NO [UNAVAILABLE]", "UNGRANTED": `NO [AUTHENTICATIONFAILED] No account "UNGRANTED"`,
	} {
		r := c.imap("t", "LOGIN "+acct+" x")
		heard = append(heard, r)
		if !strings.HasPrefix(r, "t "+want) {
			t.Errorf("%s: %s", acct, r)
		}
	}
	if logins, _ := noTLS.got(); len(logins) != 0 {
		t.Errorf("signed in without TLS: %q", logins)
	}
	log := rg.log.String()
	for _, w := range []string{"offers no STARTTLS", "greeted PREAUTH", "sign-in: NO [AUTHENTICATIONFAILED]", "failed to verify", `no account \"UNGRANTED\"`} {
		if !strings.Contains(log, w) {
			t.Errorf("no %q in the log:\n%s", w, log)
		}
	}
	rg.noSecretLeak(t, heard...)

	// Lines that aren't IMAP, and too many errors, close the session.
	c2, _ := rg.dial(t)
	c2.write("a1 LOGIN x\ny\r\n")
	if l := c2.line(); !strings.HasPrefix(l, "* BYE") {
		t.Errorf("bare LF: %q", l)
	}
	c3, _ := rg.dial(t)
	for range mailMaxErrors {
		c3.imap("a", "SELECT INBOX")
	}
	if l := c3.line(); !strings.HasPrefix(l, "* BYE Too many errors") {
		t.Errorf("after %d errors: %q", mailMaxErrors, l)
	}
}

// An oauth account signs in with AUTHENTICATE XOAUTH2 and an access
// token renewed from its stored refresh token; a server refusing it gets
// the empty answer and the client a fixed refusal.
func TestIMAPRelayXOAUTH2(t *testing.T) {
	defer func(d time.Duration) { dropAfter = d }(dropAfter)
	dropAfter = 0 // a token refused at once is dropped too
	up := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN", "AUTH=XOAUTH2"}, user: "bot@rig.invalid"}
	acct := imapAccount("MAIL_OAUTH", mailHost+":993")
	acct.OAuth = &OAuth{TokenURL: "https://oauth.proxytest.invalid/token", Grant: grantRefresh, Scope: "https://mail.google.com/"}
	rg := startReadRelay(t, imapProto, []Secret{acct}, []string{"MAIL_OAUTH"}, map[string]*fakeMailbox{mailHost + ":993": up})
	f := startFakeOAuth(t, rg.ca)
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	rg.relay.state, rg.relay.tokenRoots = t.TempDir(), rg.relay.roots
	rg.relay.tokenDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.srv.Listener.Addr().String())
	}
	up.tokenOK = func(string) bool { return false }
	c, _ := rg.dial(t)
	if r := c.imap("a1", "LOGIN MAIL_OAUTH x"); !strings.HasPrefix(r, "a1 NO [AUTHENTICATIONFAILED] The server refused") {
		t.Fatalf("refused token: %s\n%s", r, rg.log)
	}
	up.mu.Lock()
	up.tokenOK = f.ok
	up.mu.Unlock()
	if r := c.imap("a2", "LOGIN MAIL_OAUTH x"); !strings.HasPrefix(r, "a2 OK") {
		t.Fatalf("XOAUTH2: %s\n%s", r, rg.log)
	}
	if f.n != 2 {
		t.Errorf("%d renewals, want 2 (the refused token is dropped)", f.n)
	}
	if v, _ := (store.DirStore{Dir: rg.store}).Get("MAIL_OAUTH"); !strings.Contains(v, `"rt-3"`) {
		t.Errorf("the rotated refresh token wasn't stored: %s", v)
	}
	if logins, _ := up.got(); len(logins) != 2 || logins[1] != "bot@rig.invalid:at-2" {
		t.Errorf("the server saw %q", logins)
	}
	if strings.Contains(rg.log.String(), "at-2") || strings.Contains(rg.log.String(), "rt-") {
		t.Errorf("a token reached the log:\n%s", rg.log)
	}
}

// A grant taken away ends the sessions on it.
func TestIMAPRelayGrantRevoked(t *testing.T) {
	up := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	secrets := []Secret{imapAccount("MAIL_PASS", mailHost+":993")}
	rg := startReadRelay(t, imapProto, secrets, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":993": up})
	c, _ := rg.dial(t)
	if r := c.imap("a1", "LOGIN MAIL_PASS x"); !strings.HasPrefix(r, "a1 OK") {
		t.Fatalf("LOGIN: %s", r)
	}
	if r := c.imap("a2", "NOOP"); !strings.HasPrefix(r, "a2 OK") {
		t.Fatalf("NOOP: %s", r)
	}
	rg.writeConfig(t, []Secret{imapAccount("MAIL_PASS", mailHost+":993"), imapAccount("OTHER_PASS", mailHost+":993")}, []string{"OTHER_PASS"})
	time.Sleep(300 * time.Millisecond)
	if l := c.line(); l != "EOF" {
		t.Errorf("the session went on: %q", l)
	}
	if !strings.Contains(rg.log.String(), "grant was taken away") {
		t.Errorf("log:\n%s", rg.log)
	}
}

// POP3 over STLS with AUTH PLAIN, and over implicit TLS with USER and
// PASS; the mailbox is passed on.
func TestPOP3RelayLogin(t *testing.T) {
	stls := &fakeMailbox{pop3: true, starttls: true, caps: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	implicit := &fakeMailbox{pop3: true, implicit: true, user: "bot@rig.invalid", pass: smtpPass2}
	secrets := []Secret{pop3Account("MAIL_PASS", mailHost+":110"), pop3Account("OTHER_PASS", "tls."+mailHost+":995")}
	secrets[1].POP3.User = "other@rig.invalid"
	implicit.user = "other@rig.invalid"
	rg := startReadRelay(t, pop3Proto, secrets, []string{"MAIL_PASS", "OTHER_PASS"}, map[string]*fakeMailbox{mailHost + ":110": stls, "tls." + mailHost + ":995": implicit})

	c, greet := rg.dial(t)
	if !strings.HasPrefix(greet, "+OK secret-proxy pop3-relay") {
		t.Fatalf("greeting %q", greet)
	}
	if r := c.pop3("STAT"); !strings.HasPrefix(r, "-ERR Sign in first") {
		t.Errorf("STAT before signing in: %s", r)
	}
	if r := c.pop3("STLS"); !strings.HasPrefix(r, "-ERR") {
		t.Errorf("STLS: %s", r)
	}
	c.pop3("USER MAIL_PASS")
	r := c.pop3("PASS mine")
	if !strings.HasPrefix(r, "+OK Logged in as MAIL_PASS") {
		t.Fatalf("PASS: %s\n%s", r, rg.log)
	}
	stat := c.pop3("STAT")
	retr := c.pop3("RETR 1")
	for l := ""; l != "." && l != "EOF"; {
		l = c.line()
		retr += "|" + l
	}
	if stat != "+OK 1 "+strconv.Itoa(len(fakeMessage)) || !strings.Contains(retr, "hello from the fake") {
		t.Errorf("through the relay: %q / %q", stat, retr)
	}
	c.pop3("QUIT")

	c2, _ := rg.dial(t)
	if r := c2.pop3("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00other@rig.invalid\x00x"))); !strings.HasPrefix(r, "+OK Logged in as OTHER_PASS") {
		t.Fatalf("AUTH PLAIN: %s\n%s", r, rg.log)
	}
	c2.pop3("QUIT")
	if l, _ := stls.got(); len(l) != 1 || l[0] != "bot@rig.invalid:"+smtpPass {
		t.Errorf("STLS server saw %q", l)
	}
	if l, _ := implicit.got(); len(l) != 1 || l[0] != "other@rig.invalid:"+smtpPass2 {
		t.Errorf("implicit server saw %q", l)
	}
	rg.noSecretLeak(t, r, stat, retr)
}

// POP3 refusals: no STLS, a refused sign-in (its text quoting the
// password stays out), an unknown account, and XOAUTH2 on a server that
// doesn't offer it.
func TestPOP3RelayRefusals(t *testing.T) {
	noTLS := &fakeMailbox{pop3: true, user: "bot@rig.invalid", pass: smtpPass}
	wrong := &fakeMailbox{pop3: true, implicit: true, user: "bot@rig.invalid", pass: "not it"}
	oauth := pop3Account("MAIL_OAUTH", mailHost+":995")
	oauth.OAuth = &OAuth{TokenURL: "https://oauth.proxytest.invalid/token", Grant: grantRefresh}
	noXO := &fakeMailbox{pop3: true, implicit: true, caps: []string{"PLAIN"}, user: "bot@rig.invalid"}
	rg := startReadRelay(t, pop3Proto, []Secret{pop3Account("MAIL_PASS", mailHost+":110"), pop3Account("OTHER_PASS", "tls."+mailHost+":995"), oauth},
		[]string{"MAIL_PASS", "OTHER_PASS", "MAIL_OAUTH"},
		map[string]*fakeMailbox{mailHost + ":110": noTLS, "tls." + mailHost + ":995": wrong, mailHost + ":995": noXO})
	f := startFakeOAuth(t, rg.ca)
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	rg.relay.state, rg.relay.tokenRoots = t.TempDir(), rg.relay.roots
	rg.relay.tokenDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.srv.Listener.Addr().String())
	}
	c, _ := rg.dial(t)
	var heard []string
	for user, want := range map[string]string{
		"MAIL_PASS": "-ERR [SYS/TEMP]", "OTHER_PASS": "-ERR [AUTH] The server refused", "nobody": `-ERR [AUTH] No account "nobody"`,
		"MAIL_OAUTH": "-ERR [SYS/TEMP]",
	} {
		c.pop3("USER " + user)
		r := c.pop3("PASS x")
		heard = append(heard, r)
		if !strings.HasPrefix(r, want) {
			t.Errorf("%s: %s", user, r)
		}
	}
	if l, _ := noTLS.got(); len(l) != 0 {
		t.Errorf("signed in without TLS: %q", l)
	}
	log := rg.log.String()
	for _, w := range []string{"offers no STLS", "PASS: -ERR [AUTH]", "doesn't offer SASL XOAUTH2"} {
		if !strings.Contains(log, w) {
			t.Errorf("no %q in the log:\n%s", w, log)
		}
	}
	rg.noSecretLeak(t, heard...)
}

// A secret may carry smtp, imap and pop3 blocks at once (one account,
// one refresh token); a mail block beside a proxied secret's fields is
// refused.
func TestMailSecretConfig(t *testing.T) {
	ok := Secret{
		Name: "BOT_MAIL",
		SMTP: &SMTP{Server: "smtp.example.com:587", User: "bot@example.com", From: []string{"bot@example.com"}},
		IMAP: &Mailbox{Server: "IMAP.example.com:993", User: "bot@example.com"},
		POP3: &Mailbox{Server: "pop.example.com:995", User: "bot@example.com", TLS: "implicit"},
	}
	if err := ok.validateMail(); err != nil || !ok.SandboxOnly || ok.IMAP.Server != "imap.example.com:993" {
		t.Errorf("smtp+imap+pop3: %v", err)
	}
	for name, s := range map[string]Secret{
		"hosts":    {Name: "X", Hosts: []string{"api.example.com"}, IMAP: &Mailbox{Server: "imap.example.com:993", User: "u"}},
		"server":   {Name: "X", IMAP: &Mailbox{Server: "imap.example.com", User: "u"}},
		"user":     {Name: "X", POP3: &Mailbox{Server: "pop.example.com:995", User: "a\r\nb"}},
		"tls":      {Name: "X", POP3: &Mailbox{Server: "pop.example.com:110", User: "u", TLS: "off"}},
		"database": {Name: "X", IMAP: &Mailbox{Server: "imap.example.com:993", User: "u"}, Database: &Database{}},
	} {
		if err := s.validateMail(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// What a server sends right after agreeing to STARTTLS (or STLS) would
// be read as if it came over TLS: the relay refuses such a server.
func TestMailRelayDataBeforeTLS(t *testing.T) {
	for _, proto := range []*readProto{imapProto, pop3Proto} {
		t.Run(proto.cmd, func(t *testing.T) {
			up := &fakeMailbox{pop3: proto == pop3Proto, starttls: true, inject: true, caps: []string{"AUTH=PLAIN", "PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
			acct := Secret{Name: "MAIL_PASS"}
			acct.IMAP, acct.POP3 = &Mailbox{Server: mailHost + ":143", User: "bot@rig.invalid"}, &Mailbox{Server: mailHost + ":143", User: "bot@rig.invalid"}
			rg := startReadRelay(t, proto, []Secret{acct}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":143": up})
			c, _ := rg.dial(t)
			if proto == imapProto {
				c.imap("a1", "LOGIN MAIL_PASS x")
			} else {
				c.pop3("USER MAIL_PASS")
				c.pop3("PASS x")
			}
			if logins, _ := up.got(); len(logins) != 0 || !strings.Contains(rg.log.String(), "sent more before TLS") {
				t.Errorf("signed in %q\n%s", logins, rg.log)
			}
		})
	}
}

// A POP3 server whose certificate is for another name is refused.
func TestPOP3RelayBadCert(t *testing.T) {
	up := &fakeMailbox{pop3: true, implicit: true, caps: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	rg := startReadRelay(t, pop3Proto, []Secret{pop3Account("MAIL_PASS", "other.proxytest.invalid:995")}, []string{"MAIL_PASS"},
		map[string]*fakeMailbox{"other.proxytest.invalid:995": up})
	c, _ := rg.dial(t)
	c.pop3("USER MAIL_PASS")
	if r := c.pop3("PASS x"); !strings.HasPrefix(r, "-ERR [SYS/TEMP]") || !strings.Contains(rg.log.String(), "failed to verify") {
		t.Errorf("PASS: %s\n%s", r, rg.log)
	}
	if logins, _ := up.got(); len(logins) != 0 {
		t.Errorf("signed in: %q", logins)
	}
}

// A server's tagged answer is logged as OK, NO or BAD only: one that
// echoes the SASL response where its status goes leaves nothing of it
// in the log.
func TestIMAPRelayLogsNoServerText(t *testing.T) {
	up := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN", "SASL-IR"}, user: "bot@rig.invalid", pass: "not it", failWith: "echo"}
	rg := startReadRelay(t, imapProto, []Secret{imapAccount("MAIL_PASS", mailHost+":993")}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":993": up})
	c, _ := rg.dial(t)
	r := c.imap("a1", "LOGIN MAIL_PASS x")
	if !strings.HasPrefix(r, "a1 NO [UNAVAILABLE]") || !strings.Contains(rg.log.String(), "an unexpected status") {
		t.Errorf("LOGIN: %s\n%s", r, rg.log)
	}
	rg.noSecretLeak(t, r)
	if b64 := base64.StdEncoding.EncodeToString([]byte("\x00bot@rig.invalid\x00" + smtpPass)); strings.Contains(rg.log.String(), b64) {
		t.Errorf("the SASL response reached the log:\n%s", rg.log)
	}
}

// Only a sign-in turned down for the credential drops an access token
// (the next login renews it, so two logins renew twice); a try-later
// code, a BAD, or a refusal before the token went keeps it (one
// renewal), so a client retrying can't make the relay rotate refresh
// tokens.
func TestMailRelayTokenDrop(t *testing.T) {
	defer func(d time.Duration) { dropAfter = d }(dropAfter)
	dropAfter = 0
	type drop struct {
		name     string
		proto    *readProto
		failWith string
		early    bool
		renewals int
	}
	cases := []drop{
		{"imap NO", imapProto, "", false, 2},
		{"pop3 -ERR AUTH", pop3Proto, "", false, 2},
		{"imap BAD", imapProto, "BAD what", false, 1},
		{"imap refused before the token", imapProto, "", true, 1},
		{"pop3 refused before the token", pop3Proto, "", true, 1},
	}
	for _, c := range []string{"UNAVAILABLE", "INUSE", "LIMIT", "SERVERBUG", "OVERQUOTA", "ALERT"} {
		cases = append(cases, drop{"imap " + c, imapProto, "NO [" + c + "] try later", false, 1})
	}
	for _, c := range []string{"SYS/TEMP", "IN-USE", "LOGIN-DELAY"} {
		cases = append(cases, drop{"pop3 " + c, pop3Proto, "-ERR [" + c + "] try later", false, 1})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := &fakeMailbox{pop3: tc.proto == pop3Proto, implicit: true, caps: []string{"AUTH=XOAUTH2", "XOAUTH2"}, user: "bot@rig.invalid", failWith: tc.failWith, early: tc.early}
			up.tokenOK = func(string) bool { return false }
			acct := Secret{Name: "MAIL_OAUTH", OAuth: &OAuth{TokenURL: "https://oauth.proxytest.invalid/token", Grant: grantRefresh}}
			box := &Mailbox{Server: mailHost + ":993", User: "bot@rig.invalid", TLS: "implicit"}
			acct.IMAP, acct.POP3 = box, box
			rg := startReadRelay(t, tc.proto, []Secret{acct}, []string{"MAIL_OAUTH"}, map[string]*fakeMailbox{mailHost + ":993": up})
			f := startFakeOAuth(t, rg.ca)
			if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
				t.Fatal(err)
			}
			rg.relay.state, rg.relay.tokenRoots = t.TempDir(), rg.relay.roots
			rg.relay.tokenDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, f.srv.Listener.Addr().String())
			}
			c, _ := rg.dial(t)
			for i := range 2 {
				var r string
				if tc.proto == imapProto {
					r = c.imap("a", "LOGIN MAIL_OAUTH x")
				} else {
					c.pop3("USER MAIL_OAUTH")
					r = c.pop3("PASS x")
				}
				if !strings.HasPrefix(r, "a NO") && !strings.HasPrefix(r, "-ERR") {
					t.Errorf("try %d: %s\n%s", i, r, rg.log)
				}
			}
			if f.n != tc.renewals {
				t.Errorf("%d renewals, want %d\n%s", f.n, tc.renewals, rg.log)
			}
		})
	}
}

// A response code the relay doesn't know is logged as "another code":
// a server can put anything in the brackets, a password included.
func TestMailRelayLogsKnownCodesOnly(t *testing.T) {
	const odd = "Pa55-w0rd.x"
	for _, proto := range []*readProto{imapProto, pop3Proto} {
		t.Run(proto.cmd, func(t *testing.T) {
			fail := "NO [" + odd + "] no"
			if proto == pop3Proto {
				fail = "-ERR [" + odd + "] no"
			}
			up := &fakeMailbox{pop3: proto == pop3Proto, implicit: true, caps: []string{"AUTH=PLAIN", "SASL-IR", "PLAIN"}, user: "bot@rig.invalid", pass: "not it", failWith: fail}
			box := &Mailbox{Server: mailHost + ":993", User: "bot@rig.invalid", TLS: "implicit"}
			acct := Secret{Name: "MAIL_PASS", IMAP: box, POP3: box}
			rg := startReadRelay(t, proto, []Secret{acct}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":993": up})
			c, _ := rg.dial(t)
			if proto == imapProto {
				c.imap("a1", "LOGIN MAIL_PASS x")
			} else {
				c.pop3("USER MAIL_PASS")
				c.pop3("PASS x")
			}
			if l := rg.log.String(); strings.Contains(l, odd) || !strings.Contains(l, "[another code]") {
				t.Errorf("log:\n%s", l)
			}
		})
	}
}

// A login names a secret first, a login second: an account whose user
// is another secret's name doesn't take that secret's logins.
func TestMailRelayPicksNameFirst(t *testing.T) {
	first := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN"}, user: "SECOND", pass: smtpPass}
	second := &fakeMailbox{implicit: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass2}
	a, b := imapAccount("MAIL_PASS", mailHost+":993"), imapAccount("SECOND", "tls."+mailHost+":993")
	a.IMAP.User = "SECOND"
	rg := startReadRelay(t, imapProto, []Secret{a, b}, []string{"MAIL_PASS", "SECOND"},
		map[string]*fakeMailbox{mailHost + ":993": first, "tls." + mailHost + ":993": second})
	if err := (store.DirStore{Dir: rg.store}).Set("SECOND", smtpPass2); err != nil {
		t.Fatal(err)
	}
	c, _ := rg.dial(t)
	if r := c.imap("a1", "LOGIN SECOND x"); !strings.HasPrefix(r, "a1 OK [CAPABILITY") || !strings.Contains(r, "as SECOND") {
		t.Errorf("LOGIN: %s\n%s", r, rg.log)
	}
	if l, _ := first.got(); len(l) != 0 {
		t.Errorf("MAIL_PASS's server got %q", l)
	}
}

// A stored TOTP seed ("totp:", for a binding with a totp block) is never
// sent as a password, nor read as an oauth credential: the login fails
// and the server and the token endpoint hear nothing.
func TestMailRelayTOTPSeedRefused(t *testing.T) {
	const seed = totpStoredPrefix + "JBSWY3DPEHPK3PXP"
	for _, proto := range []*readProto{imapProto, pop3Proto} {
		for _, oauth := range []bool{false, true} {
			t.Run(proto.cmd+map[bool]string{false: " password", true: " oauth"}[oauth], func(t *testing.T) {
				up := &fakeMailbox{pop3: proto == pop3Proto, implicit: true, caps: []string{"AUTH=PLAIN", "SASL-IR", "PLAIN", "AUTH=XOAUTH2", "XOAUTH2"}, user: "bot@rig.invalid", pass: seed}
				up.tokenOK = func(string) bool { return true }
				box := &Mailbox{Server: mailHost + ":993", User: "bot@rig.invalid", TLS: "implicit"}
				acct := Secret{Name: "MAIL_SEED", IMAP: box, POP3: box}
				if oauth {
					acct.OAuth = &OAuth{TokenURL: "https://oauth.proxytest.invalid/token", Grant: grantRefresh}
				}
				rg := startReadRelay(t, proto, []Secret{acct}, []string{"MAIL_SEED"}, map[string]*fakeMailbox{mailHost + ":993": up})
				if err := (store.DirStore{Dir: rg.store}).Set("MAIL_SEED", seed); err != nil {
					t.Fatal(err)
				}
				f := startFakeOAuth(t, rg.ca)
				rg.relay.state, rg.relay.tokenRoots = t.TempDir(), rg.relay.roots
				rg.relay.tokenDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, f.srv.Listener.Addr().String())
				}
				c, _ := rg.dial(t)
				r := c.login(proto, "MAIL_SEED")
				if !strings.HasPrefix(r, "a1 NO") && !strings.HasPrefix(r, "-ERR") {
					t.Errorf("login: %s", r)
				}
				if logins, _ := up.got(); len(logins) != 0 || f.n != 0 {
					t.Errorf("the server got %q, the token endpoint %d requests", logins, f.n)
				}
				if l := rg.log.String(); strings.Contains(l, "JBSWY3DPEHPK3PXP") || strings.Contains(r, "JBSWY3DPEHPK3PXP") || !strings.Contains(l, "login-failed") {
					t.Errorf("login: %s\nlog:\n%s", r, l)
				}
			})
		}
	}
}
