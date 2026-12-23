package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/relay"
	"github.com/luizomf/secret-proxy/internal/store"
)

const (
	smtpPass  = "real-mail-pass\"%+:,é"
	smtpPass2 = "real-other-pass-0000"
	mailHost  = "mail.proxytest.invalid"
)

// fakeSMTP is a submission server: STARTTLS or implicit TLS, AUTH
// PLAIN/LOGIN against one account, and it records what it accepts. A
// recipient named "echo@..." gets a refusal quoting the password, as a
// careless server might.
type fakeSMTP struct {
	cert     tls.Certificate
	implicit bool
	starttls bool     // offered on a plain connection
	plain    bool     // AUTH on a plain connection too (a server that allows it)
	mechs    []string // AUTH mechanisms offered over TLS
	no8bit   bool     // no 8BITMIME
	user     string
	pass     string
	tokenOK  func(string) bool // XOAUTH2's access token check
	failWith string            // a refused AUTH's answer, if not 535
	tlsReply string            // STARTTLS's answer, if not 220

	mu    sync.Mutex
	auths []string // "user:pass" tried
	msgs  []fakeMail
	addr  string
}

type fakeMail struct {
	from  string
	rcpts []string
	data  string // unstuffed, CRLF lines, no final dot
}

func (f *fakeSMTP) start(t *testing.T) {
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
			go f.session(c)
		}
	}()
}

func (f *fakeSMTP) session(c net.Conn) {
	defer c.Close()
	tlsOn, canAuth := false, f.plain // canAuth: AUTH offered and taken
	if f.implicit {
		c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
		tlsOn, canAuth = true, true
	}
	br := bufio.NewReader(c)
	say := func(s string) { c.Write([]byte(s + "\r\n")) }
	say("220 fake ESMTP")
	authed := false
	var cur *fakeMail
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimRight(l, "\r\n")
		verb, arg, _ := strings.Cut(l, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			cur = nil
			lines := []string{"250-fake"}
			if !f.no8bit {
				lines = append(lines, "250-8BITMIME")
			}
			if f.starttls && !tlsOn {
				lines = append(lines, "250-STARTTLS")
			}
			if canAuth && len(f.mechs) > 0 {
				lines = append(lines, "250-AUTH "+strings.Join(f.mechs, " "))
			}
			lines = append(lines, "250 SIZE 1000000")
			say(strings.Join(lines, "\r\n"))
		case "STARTTLS":
			say(f.startTLSReply())
			c = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			br = bufio.NewReader(c)
			tlsOn, canAuth = true, true
		case "AUTH":
			mech, rest, _ := strings.Cut(arg, " ")
			var user, pass string
			switch mech {
			case "PLAIN":
				b, _ := base64.StdEncoding.DecodeString(rest)
				parts := strings.Split(string(b), "\x00")
				if len(parts) == 3 {
					user, pass = parts[1], parts[2]
				}
			case "XOAUTH2":
				b, _ := base64.StdEncoding.DecodeString(rest)
				var tok string
				for f := range strings.SplitSeq(strings.TrimSuffix(string(b), "\x01\x01"), "\x01") {
					if v, ok := strings.CutPrefix(f, "user="); ok {
						user = v
					} else if v, ok := strings.CutPrefix(f, "auth=Bearer "); ok {
						tok = v
					}
				}
				if f.tokenOK == nil || !f.tokenOK(tok) {
					say("334 " + base64.StdEncoding.EncodeToString([]byte(`{"status":"401"}`)))
					_, _ = br.ReadString('\n') // fake server: the client's abort line
					pass = "\x00refused"
				} else {
					pass = f.pass
				}
			case "LOGIN":
				say("334 VXNlcm5hbWU6")
				u, _ := br.ReadString('\n')
				say("334 UGFzc3dvcmQ6")
				p, _ := br.ReadString('\n')
				ub, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(u))
				pb, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(p))
				user, pass = string(ub), string(pb)
			}
			f.mu.Lock()
			f.auths = append(f.auths, user+":"+pass)
			f.mu.Unlock()
			if canAuth && user == f.user && pass == f.pass {
				authed = true
				say("235 2.7.0 ok")
			} else {
				say(f.refusal())
			}
		case "MAIL":
			if !authed {
				say("530 5.7.0 auth first")
				continue
			}
			if cur != nil {
				say("503 5.5.1 nested MAIL")
				continue
			}
			from, _, _ := pathArg(arg, "FROM")
			cur = &fakeMail{from: from}
			say("250 ok")
		case "RCPT":
			to, _, _ := pathArg(arg, "TO")
			if strings.HasPrefix(to, "echo@") {
				say("550-5.1.1 no such user\r\n550 5.1.1 (you signed in with " + f.pass + ")")
				continue
			}
			cur.rcpts = append(cur.rcpts, to)
			say("250 ok")
		case "DATA":
			say("354 go")
			var data []string
			for {
				d, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if d == ".\r\n" {
					break
				}
				data = append(data, strings.TrimPrefix(d, "."))
			}
			cur.data = strings.Join(data, "")
			f.mu.Lock()
			f.msgs = append(f.msgs, *cur)
			f.mu.Unlock()
			cur = nil
			say("250 queued as 1")
		case "RSET":
			cur = nil
			say("250 ok")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("500 what")
		}
	}
}

func (f *fakeSMTP) got() ([]string, []fakeMail) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auths...), append([]fakeMail(nil), f.msgs...)
}

type smtpRig struct {
	ca    *ca.CA
	relay *smtpRelay
	sock  string
	log   *syncBuffer
	cfg   string
	store string
}

// startSMTPRelay serves sandbox "bot" with the accounts in secrets, each
// server routed to its fake.
func startSMTPRelay(t *testing.T, secrets []Secret, grants []string, routes map[string]*fakeSMTP) *smtpRig {
	t.Helper()
	dir := shortDir(t)
	ca, err := ca.LoadOrCreate(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.LimitTo([]string{"proxytest.invalid"}); err != nil {
		t.Fatal(err)
	}
	cert := multiLeaf(t, ca, []string{mailHost, "tls." + mailHost})
	for _, f := range routes {
		if f.cert.Certificate == nil {
			f.cert = cert
		}
		f.start(t)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	rg := &smtpRig{ca: ca, log: &syncBuffer{}, cfg: filepath.Join(dir, "config.json"), store: filepath.Join(dir, "store")}
	for name, v := range map[string]string{"MAIL_PASS": smtpPass, "OTHER_PASS": smtpPass2, "TLS_PASS": smtpPass} {
		if err := (store.DirStore{Dir: rg.store}).Set(name, v); err != nil {
			t.Fatal(err)
		}
	}
	rg.writeConfig(t, secrets, grants)
	rg.relay = &smtpRelay{
		cfgPath: rg.cfg, sandbox: "bot", now: time.Now, roots: roots,
		log: &relay.Log{Name: "bot", W: rg.log, Now: time.Now, PerMin: smtpSendsMin},
		dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			f := routes[addr]
			if f == nil {
				t.Errorf("relay dialed %s", addr)
				return nil, os.ErrNotExist
			}
			return (&net.Dialer{}).DialContext(ctx, network, f.addr)
		},
	}
	rg.sock = filepath.Join(dir, "smtp.sock")
	ln, err := relay.ListenPrivateUnix(rg.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = rg.relay.serve(ln) }() // ends when ln closes
	return rg
}

func (rg *smtpRig) writeConfig(t *testing.T, secrets []Secret, grants []string) {
	t.Helper()
	cfg := Config{Store: "dir:" + rg.store, Secrets: secrets, Sandboxes: []Sandbox{{Name: "bot", Secrets: grants}}}
	b := mustJSON(t, cfg)
	if err := os.WriteFile(rg.cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mailAccount(name, server string, from ...string) Secret {
	return Secret{Name: name, SMTP: &SMTP{Server: server, User: "bot@rig.invalid", From: from}}
}

// smtpDial is a client session to the relay: send writes raw lines and
// returns the reply's last line.
type smtpConn struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

func (rg *smtpRig) dial(t *testing.T) *smtpConn {
	t.Helper()
	c := dialRelay(t, rg.sock)
	s := &smtpConn{t, c, bufio.NewReader(c)}
	if r := s.read(); !strings.HasPrefix(r, "220 ") {
		t.Fatalf("greeting %q", r)
	}
	return s
}

func (s *smtpConn) read() string {
	s.t.Helper()
	s.c.SetDeadline(time.Now().Add(10 * time.Second))
	var out []string
	for {
		l, err := s.br.ReadString('\n')
		if err != nil {
			return strings.Join(out, "|") + "|EOF"
		}
		out = append(out, strings.TrimRight(l, "\r\n"))
		if len(l) < 4 || l[3] != '-' {
			return strings.Join(out, "|")
		}
	}
}

func (s *smtpConn) send(raw string) string {
	s.t.Helper()
	s.c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.c.Write([]byte(raw)); err != nil {
		return "write: " + err.Error()
	}
	return s.read()
}

const okMsg = "From: Bot <bot@rig.invalid>\r\nTo: you@example.org\r\nSubject: hi\r\n\r\nline one\r\n..dot line\r\n"

func TestSMTPRelaySends(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN", "LOGIN"}, user: "bot@rig.invalid", pass: smtpPass}
	up2 := &fakeSMTP{implicit: true, mechs: []string{"LOGIN"}, user: "bot@rig.invalid", pass: smtpPass}
	rg := startSMTPRelay(t, []Secret{
		mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid", "*@bots.rig.invalid"),
		mailAccount("TLS_PASS", "tls."+mailHost+":465", "alerts@rig.invalid"),
	}, []string{"MAIL_PASS", "TLS_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up, "tls." + mailHost + ":465": up2})

	// net/smtp as the sandbox's client, over the socket.
	c, err := net.Dial("unix", rg.sock)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := smtp.NewClient(c, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := cl.Extension("AUTH"); ok {
		t.Error("the relay offers AUTH")
	}
	for _, m := range []struct{ from, to, body string }{
		{"bot@rig.invalid", "you@example.org", okMsg},
		{"x@bots.rig.invalid", "two@example.org", strings.ReplaceAll(okMsg, "bot@rig.invalid", "x@bots.rig.invalid")},
		{"alerts@rig.invalid", "ops@example.org", strings.ReplaceAll(okMsg, "Bot <bot@rig.invalid>", "=?koi8-r?B?8NLJ18XU?= <alerts@rig.invalid>")},
	} {
		if err := cl.Mail(m.from); err != nil {
			t.Fatalf("MAIL %s: %v", m.from, err)
		}
		if err := cl.Rcpt(m.to); err != nil {
			t.Fatal(err)
		}
		w, err := cl.Data()
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(strings.ReplaceAll(m.body, "\r\n..", "\r\n."))) // net/smtp stuffs
		if err := w.Close(); err != nil {
			t.Fatalf("%s: %v", m.from, err)
		}
	}
	_ = cl.Quit() // the messages were checked above
	auths, msgs := up.got()
	if len(auths) != 1 || auths[0] != "bot@rig.invalid:"+smtpPass {
		t.Errorf("STARTTLS server's sign-ins: %q (one, reused for both messages)", auths)
	}
	if len(msgs) != 2 || msgs[0].from != "bot@rig.invalid" || msgs[0].rcpts[0] != "you@example.org" ||
		msgs[0].data != strings.ReplaceAll(okMsg, "\r\n..", "\r\n.") || msgs[1].from != "x@bots.rig.invalid" {
		t.Errorf("STARTTLS server got %+v", msgs)
	}
	auths2, msgs2 := up2.got()
	if len(auths2) != 1 || len(msgs2) != 1 || msgs2[0].from != "alerts@rig.invalid" {
		t.Errorf("implicit TLS server (LOGIN): %q %+v", auths2, msgs2)
	}
	out := rg.log.String()
	if strings.Count(out, `"event":"send"`) != 3 || strings.Count(out, `"event":"sent"`) != 3 ||
		!strings.Contains(out, `"relay":"bot","event":"sent","secret":"TLS_PASS","server":"tls.`+mailHost+`:465","from":"alerts@rig.invalid","rcpts":1`) {
		t.Errorf("log:\n%s", out)
	}
	if strings.Contains(out, smtpPass) || strings.Contains(out, "line one") {
		t.Errorf("the log holds the password or the message:\n%s", out)
	}
}

func TestSMTPRelayRefuses(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	other := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass2}
	rg := startSMTPRelay(t, []Secret{
		mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid"),
		mailAccount("OTHER_PASS", "tls."+mailHost+":587", "other@rig.invalid"), // not granted
	}, []string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up, "tls." + mailHost + ":587": other})
	s := rg.dial(t)
	steps := []struct{ send, want string }{
		{"MAIL FROM:<bot@rig.invalid>\r\n", "503 "}, // EHLO first
		{"EHLO me\r\n", "250 SIZE"},
		{"AUTH PLAIN AGJvdABwYXNz\r\n", "503 5.5.1 No AUTH"},
		{"STARTTLS\r\n", "502 "},
		{"MAIL FROM:<other@rig.invalid>\r\n", "550 5.7.1"}, // an account not granted
		{"MAIL FROM:<evil@rig.invalid>\r\n", "550 5.7.1"},  // no account
		{"MAIL FROM:<>\r\n", "550 5.7.1"},
		{"MAIL FROM:<\"bot\"@rig.invalid>\r\n", "553 "},
		{"MAIL FROM:<@a,@b:bot@rig.invalid>\r\n", "553 "},
		{"MAIL FROM:<bot@rig.invalid> SMTPUTF8\r\n", "555 "},
		{"MAIL FROM:<bot@rig.invalid> AUTH=<>\r\n", "555 "},
		{"MAIL FROM:<bot@rig.invalid> SIZE=99999999999\r\n", "552 "},
		{"RCPT TO:<a@example.org>\r\n", "503 "},
		{"MAIL FROM:<BOT@RIG.INVALID> BODY=8BITMIME\r\n", "250 "},
		{"MAIL FROM:<bot@rig.invalid>\r\n", "503 "}, // one at a time
		{"RCPT TO:<a@example.org> NOTIFY=NEVER\r\n", "501 "},
		{"RCPT TO:<echo@example.org>\r\n", "550 5.1.1 (you signed in with [secret])"},
		{"DATA\r\n", "503 "}, // no recipient yet
		{"RCPT TO:<a@example.org>\r\n", "250 "},
		{"DATA\r\n", "354 "},
		// The header names another sender: nothing is delivered.
		{"From: ceo@rig.invalid\r\nSubject: x\r\n\r\nbody\r\n.\r\n", "550 5.7.1 Message refused: its From header"},
		{"MAIL FROM:<bot@rig.invalid>\r\n", "250 "},
		{"RCPT TO:<a@example.org>\r\n", "250 "},
		{"DATA\r\n", "354 "},
		{"From: bot@rig.invalid\r\nSender: ceo@rig.invalid\r\n\r\nbody\r\n.\r\n", "550 5.7.1 Message refused: its Sender"},
		{"MAIL FROM:<bot@rig.invalid>\r\n", "250 "},
		{"RCPT TO:<a@example.org>\r\n", "250 "},
		{"DATA\r\n", "354 "},
		{"From: bot@rig.invalid\r\nFrom: ceo@rig.invalid\r\n\r\nbody\r\n.\r\n", "550 5.7.1 Message refused: it needs one From"},
		{"MAIL FROM:<bot@rig.invalid>\r\n", "250 "},
		{"RCPT TO:<a@example.org>\r\n", "250 "},
		{"DATA\r\n", "354 "},
		{"From : ceo@rig.invalid\r\nFrom: bot@rig.invalid\r\n\r\nbody\r\n.\r\n", "550 5.7.1 Message refused"},
		{"MAIL FROM:<bot@rig.invalid>\r\n", "250 "},
		{"RCPT TO:<a@example.org>\r\n", "250 "},
		{"DATA\r\n", "354 "},
		{"From: bot@rig.invalid,\r\n ceo@rig.invalid\r\n\r\nbody\r\n.\r\n", "550 5.7.1 Message refused: its From header"},
		{"MAIL FROM:<bot@rig.invalid>\r\n", "250 "},
		{"RCPT TO:<a@example.org>\r\n", "250 "},
		{"DATA\r\n", "354 "},
		{"Subject: no from\r\n\r\nbody\r\n.\r\n", "550 5.7.1 Message refused: it needs one From"},
	}
	for _, st := range steps {
		if got := s.send(st.send); !strings.HasPrefix(got, st.want) && !strings.Contains(got, st.want) {
			t.Errorf("%q: %q, want %q", st.send, got, st.want)
		}
	}
	// Smuggling: a bare LF before a dot ends nothing here; the message is
	// refused and the connection closed, and the server gets nothing.
	for _, body := range []string{
		"From: bot@rig.invalid\r\n\r\nx\n.\nMAIL FROM:<evil@rig.invalid>\r\n.\r\n",
		"From: bot@rig.invalid\r\n\r\nx\r\n.\rMAIL FROM:<evil@rig.invalid>\r\n.\r\n",
		"From: bot@rig.invalid\r\n\r\nx\r.\r\n.\r\n",
	} {
		s := rg.dial(t)
		for _, l := range []string{"EHLO me\r\n", "MAIL FROM:<bot@rig.invalid>\r\n", "RCPT TO:<a@example.org>\r\n", "DATA\r\n"} {
			s.send(l)
		}
		if got := s.send(body); !strings.HasPrefix(got, "554 5.6.0") {
			t.Errorf("%q: %q, want 554", body, got)
		}
		if got := s.read(); got != "|EOF" {
			t.Errorf("%q: then %q, want the connection closed", body, got)
		}
	}
	if s := rg.dial(t); !strings.HasPrefix(s.send("EHLO "+strings.Repeat("x", 3000)+"\r\n"), "500 ") {
		t.Error("an overlong command wasn't refused")
	}
	time.Sleep(100 * time.Millisecond)
	if auths, msgs := other.got(); len(auths)+len(msgs) > 0 {
		t.Errorf("the ungranted account's server saw %q %+v", auths, msgs)
	}
	if _, msgs := up.got(); len(msgs) > 0 {
		t.Errorf("delivered: %+v", msgs)
	}
	if out := rg.log.String(); strings.Contains(out, smtpPass) || strings.Contains(out, `"event":"sent"`) {
		t.Errorf("log:\n%s", out)
	}
}

// TestSMTPRelayServerTrust: no sign-in without verified TLS: a server
// that offers no STARTTLS (but would take AUTH in the clear), one whose
// certificate doesn't verify, and a wrong password (fixed text back).
func TestSMTPRelayServerTrust(t *testing.T) {
	plain := &fakeSMTP{mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	badCert := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	wrong := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: "something else"}
	// badCert presents a certificate from a CA the relay doesn't trust.
	otherCA, err := ca.LoadOrCreate(filepath.Join(shortDir(t), "other"))
	if err != nil {
		t.Fatal(err)
	}
	badCert.cert = multiLeaf(t, otherCA, []string{mailHost})
	rg := startSMTPRelay(t, []Secret{
		mailAccount("MAIL_PASS", mailHost+":587", "plain@rig.invalid"),
		mailAccount("OTHER_PASS", mailHost+":2587", "badcert@rig.invalid"),
		mailAccount("TLS_PASS", mailHost+":3587", "wrong@rig.invalid"),
	}, []string{"MAIL_PASS", "OTHER_PASS", "TLS_PASS"}, map[string]*fakeSMTP{mailHost + ":587": plain, mailHost + ":2587": badCert, mailHost + ":3587": wrong})
	s := rg.dial(t)
	s.send("EHLO me\r\n")
	for from, want := range map[string]string{"plain": "451 4.4.1", "badcert": "451 4.4.1", "wrong": "454 4.7.0"} {
		if got := s.send("MAIL FROM:<" + from + "@rig.invalid>\r\n"); !strings.HasPrefix(got, want) || strings.Contains(got, smtpPass) {
			t.Errorf("%s: %q, want %s", from, got, want)
		}
	}
	for name, f := range map[string]*fakeSMTP{"plain": plain, "badcert": badCert} {
		if auths, _ := f.got(); len(auths) > 0 {
			t.Errorf("%s: the password went out: %q", name, auths)
		}
	}
	out := rg.log.String()
	for _, want := range []string{"offers no STARTTLS", "tls: failed to verify", `"reason":"AUTH: 535"`} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q:\n%s", want, out)
		}
	}
}

// TestSMTPRelayGrantsLive: the config is read for each message, and a
// message that can't be logged isn't sent.
// TestSMTPRelayHeaderSenders: From and Sender in their two plain forms
// only, so what a mail program shows is the address checked.
func TestSMTPRelayHeaderSenders(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	rg := startSMTPRelay(t, []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid", "*@bots.rig.invalid")},
		[]string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up})
	send := func(from string) string {
		s := rg.dial(t)
		for _, l := range []string{"EHLO me\r\n", "MAIL FROM:<bot@rig.invalid>\r\n", "RCPT TO:<a@example.org>\r\n", "DATA\r\n"} {
			s.send(l)
		}
		defer s.c.Close()
		return s.send("From: " + from + "\r\nSubject: x\r\n\r\nbody\r\n.\r\n")
	}
	for _, from := range []string{
		"bot@rig.invalid", "Bot <bot@rig.invalid>", `"Bot, the" <bot@rig.invalid>`,
		"=?utf-8?q?R=C3=B4bot?= <bot@rig.invalid>", "x@bots.rig.invalid", "<bot@rig.invalid>",
		"=?iso-8859-1?q?Andr=E9?= <bot@rig.invalid>",
	} {
		if got := send(from); !strings.HasPrefix(got, "250 ") {
			t.Errorf("%s: %q, want it sent", from, got)
		}
	}
	for _, from := range []string{
		`"<ceo@evil.com>" <bot@rig.invalid>`,
		"bot@rig.invalid (<ceo@evil.com>)",
		`"a\" <ceo@evil.com> \"b" <bot@rig.invalid>`,
		`"ceo@evil.com": bot@rig.invalid;`,
		"=?utf-8?q?=3Cevil=40evil.com=3E?=@bots.rig.invalid",
		"=?utf-8?q?=3Cceo=40evil.com=3E?= <bot@rig.invalid>",
		"ceo@evil.com <bot@rig.invalid>",
		"bot@rig.invalid, bot@rig.invalid",
		`"bot"@rig.invalid`,
		"Bot <bot@rig.invalid> x",
		// Names Go can't decode, or that hide <, > or @ in their charset.
		"=?utf-8?b?ZXZpbEBldmlsLmNvbQ?= <bot@rig.invalid>",
		`"=?utf-8?b?ZXZpbEBldmlsLmNvbQ=?=" <bot@rig.invalid>`,
		"=?utf-7?q?+ADw-evil+AEA-evil.com+AD4-?= <bot@rig.invalid>",
		"=?cp037?q?=4C=85=A5=89=93=7C=85=A5=89=93=4B=83=96=94=6E?= <bot@rig.invalid>",
		"=?utf-8?x?evil=40evil.com?= <bot@rig.invalid>",
		"=?utf-8?Q?evil=40evil.com <bot@rig.invalid>",
	} {
		if got := send(from); !strings.HasPrefix(got, "550 5.7.1") {
			t.Errorf("%s: %q, want it refused", from, got)
		}
	}
	if _, msgs := up.got(); len(msgs) != 7 {
		t.Errorf("delivered %d, want 7", len(msgs))
	}
}

// TestSMTPRelaySessionLimits: a session's edges. A NUL in a message
// closes it (a server might drop it before looking for the end), a long
// header line is refused, EHLO ends an open transaction on the server
// too, a 7-bit server gets no 8BITMIME message, an account's server
// changed in the config gets the next message, and too many errors end
// the session.
func TestSMTPRelaySessionLimits(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	moved := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass, no8bit: true}
	routes := map[string]*fakeSMTP{mailHost + ":587": up, "tls." + mailHost + ":587": moved}
	rg := startSMTPRelay(t, []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")}, []string{"MAIL_PASS"}, routes)
	open := func() *smtpConn {
		s := rg.dial(t)
		for _, l := range []string{"EHLO me\r\n", "MAIL FROM:<bot@rig.invalid>\r\n", "RCPT TO:<a@example.org>\r\n", "DATA\r\n"} {
			s.send(l)
		}
		return s
	}
	s := open()
	if got := s.send("From: bot@rig.invalid\r\n\r\nx\r\n\x00.\r\nMAIL FROM:<x@evil.com>\r\n.\r\n"); !strings.HasPrefix(got, "554 5.6.0") {
		t.Errorf("NUL: %q", got)
	}
	if got := s.read(); got != "|EOF" {
		t.Errorf("NUL: then %q, want the connection closed", got)
	}
	s = open()
	if got := s.send("From: bot@rig.invalid\r\nX-Long: " + strings.Repeat("a", 1000) + "\r\n\r\nx\r\n.\r\n"); !strings.HasPrefix(got, "552 5.6.0") {
		t.Errorf("a long header line: %q", got)
	}

	s = rg.dial(t)
	s.send("EHLO me\r\n")
	s.send("MAIL FROM:<bot@rig.invalid>\r\n")
	s.send("EHLO again\r\n")
	if got := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(got, "250 ") {
		t.Errorf("MAIL after EHLO: %q (the server's transaction left open)", got)
	}
	s.send("RCPT TO:<a@example.org>\r\n")
	s.send("DATA\r\n")
	if got := s.send(okMsg + ".\r\n"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("send: %q", got)
	}
	// The account now names another server: the next message goes there,
	// on the same session, and the log says so.
	rg.writeConfig(t, []Secret{mailAccount("MAIL_PASS", "tls."+mailHost+":587", "bot@rig.invalid")}, []string{"MAIL_PASS"})
	if got := s.send("MAIL FROM:<bot@rig.invalid> BODY=8BITMIME\r\n"); !strings.HasPrefix(got, "554 5.6.3") {
		t.Errorf("8BITMIME to a 7-bit server: %q", got)
	}
	for _, l := range []string{"MAIL FROM:<bot@rig.invalid>\r\n", "RCPT TO:<a@example.org>\r\n", "RCPT TO:<b@example.org>\r\n", "DATA\r\n"} {
		s.send(l)
	}
	if got := s.send(okMsg + ".\r\n"); !strings.HasPrefix(got, "250 ") {
		t.Fatalf("send after the move: %q", got)
	}
	if _, msgs := moved.got(); len(msgs) != 1 {
		t.Errorf("the new server got %d messages, want 1", len(msgs))
	}
	if _, msgs := up.got(); len(msgs) != 1 {
		t.Errorf("the old server got %d messages, want 1", len(msgs))
	}
	if out := rg.log.String(); !strings.Contains(out, `"server":"tls.`+mailHost+`:587","from":"bot@rig.invalid","rcpts":2,"to":["a@example.org","b@example.org"]`) {
		t.Errorf("log:\n%s", out)
	}

	s = rg.dial(t)
	s.send("EHLO me\r\n")
	var got string
	for range smtpMaxErrors {
		got = s.send("MAIL FROM:<evil@rig.invalid>\r\n")
	}
	if !strings.HasPrefix(got, "550") {
		t.Fatalf("got %q", got)
	}
	if got := s.read(); !strings.HasPrefix(got, "421 ") || !strings.HasSuffix(got, "|EOF") && s.read() != "|EOF" {
		t.Errorf("after %d errors: %q, want 421 and the connection closed", smtpMaxErrors, got)
	}
}

func TestSMTPRelayGrantsLive(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	secrets := []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")}
	rg := startSMTPRelay(t, secrets, []string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up})
	s := rg.dial(t)
	s.send("EHLO me\r\n")
	if got := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(got, "250") {
		t.Fatal(got)
	}
	s.send("RSET\r\n")
	rg.writeConfig(t, []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")}, []string{})
	if got := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(got, "451") && !strings.HasPrefix(got, "550") {
		t.Errorf("after the grant was taken away: %q", got)
	}
	rg.writeConfig(t, []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")}, []string{"MAIL_PASS"})
	rg.relay.log.W = failWriter{}
	if got := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(got, "451 4.3.0") {
		t.Errorf("with the log failing: %q", got)
	}
}

func TestSMTPConfig(t *testing.T) {
	ok := `{"name":"M","smtp":{"server":"Smtp.Example.com:587","user":"u","from":["Bot@Example.com","*@bots.example.com"]}}`
	c, err := parseConfig([]byte(`{"store":"dir:/x","secrets":[`+ok+`]}`), "c")
	if err != nil {
		t.Fatal(err)
	}
	m := c.Secrets[0]
	if !m.SandboxOnly || m.SMTP.Server != "smtp.example.com:587" || m.SMTP.From[0] != "bot@example.com" || m.SMTP.implicitTLS() {
		t.Errorf("normalized: %+v %+v", m, m.SMTP)
	}
	if c.intercepts("smtp.example.com", "587") {
		t.Error("an smtp server is intercepted")
	}
	env, err := optInEnvFrom(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(env, "M=") {
		t.Errorf("env exports it: %s", env)
	}
	for _, bad := range []string{
		`{"name":"M","placeholder":"proxymanaged-0000000","smtp":{"server":"s.x.com:587","user":"u","from":["a@x.com"]}}`,
		`{"name":"M","hosts":["s.x.com"],"smtp":{"server":"s.x.com:587","user":"u","from":["a@x.com"]}}`,
		`{"name":"M","database":{"protocol":"redis","address":"s.x.com:6379"},"smtp":{"server":"s.x.com:587","user":"u","from":["a@x.com"]}}`,
		`{"name":"M","headers":["X"],"smtp":{"server":"s.x.com:587","user":"u","from":["a@x.com"]}}`,
		`{"name":"M","smtp":{"server":"s.x.com","user":"u","from":["a@x.com"]}}`,
		`{"name":"M","smtp":{"server":"s.x.com:587","user":"","from":["a@x.com"]}}`,
		`{"name":"M","smtp":{"server":"s.x.com:587","user":"u\r\nRSET","from":["a@x.com"]}}`,
		`{"name":"M","smtp":{"server":"s.x.com:587","user":"u","from":[]}}`,
		`{"name":"M","smtp":{"server":"s.x.com:587","user":"u","from":["*"]}}`,
		`{"name":"M","smtp":{"server":"s.x.com:587","user":"u","from":["a@*.x.com"]}}`,
		`{"name":"M","smtp":{"server":"s.x.com:587","user":"u","from":["\"a\"@x.com"]}}`,
		`{"name":"M","smtp":{"server":"s.x.com:587","user":"u","from":["a@x.com"],"tls":"none"}}`,
	} {
		if _, err := parseConfig([]byte(`{"store":"dir:/x","secrets":[`+bad+`]}`), "c"); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if !(&SMTP{Server: "a.b:465"}).implicitTLS() || (&SMTP{Server: "a.b:465", TLS: "starttls"}).implicitTLS() || !(&SMTP{Server: "a.b:2465", TLS: "implicit"}).implicitTLS() {
		t.Error("implicitTLS")
	}
}

// optInEnvFrom is the host's env lines for a parsed config.
func optInEnvFrom(c *Config) (string, error) {
	dir, _ := os.MkdirTemp("", "sp-env")
	defer os.RemoveAll(dir)
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return "", err
	}
	env, err := optInEnv(dir, p)
	var sb strings.Builder
	for _, kv := range env {
		sb.WriteString(kv[0] + "=" + kv[1] + "\n")
	}
	return sb.String(), err
}

// failWriter is a log on a full disk.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func dialRelay(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// startTLSReply is the fake's answer to STARTTLS (refused, the client
// goes on in plain text and the TLS read fails, which ends the session).
func (f *fakeSMTP) startTLSReply() string {
	if f.tlsReply != "" {
		return f.tlsReply
	}
	return "220 go ahead"
}

// refusal is the fake's answer to a refused AUTH.
func (f *fakeSMTP) refusal() string {
	if f.failWith != "" {
		return f.failWith
	}
	return "535 5.7.8 no"
}

// A refused STARTTLS is logged by its code, not its text (a server could
// say anything there).
func TestSMTPRelayStartTLSRefusedLogsCode(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass, tlsReply: "454 4.7.0 not now, " + smtpPass2}
	rg := startSMTPRelay(t, []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")}, []string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up})
	s := rg.dial(t)
	s.send("EHLO me\r\n")
	if r := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(r, "451 ") {
		t.Errorf("MAIL: %s", r)
	}
	if l := rg.log.String(); !strings.Contains(l, "STARTTLS: 454") || strings.Contains(l, smtpPass2) {
		t.Errorf("log:\n%s", l)
	}
}

// noDeadlineConn is a server connection whose deadline can't be set: it
// counts what the relay writes and whether it closed it.
type noDeadlineConn struct {
	net.Conn
	wrote  atomic.Int64
	closed atomic.Bool
}

func (c *noDeadlineConn) SetDeadline(time.Time) error { return errors.New("no deadline") }

func (c *noDeadlineConn) Write(b []byte) (int, error) {
	c.wrote.Add(int64(len(b)))
	return c.Conn.Write(b)
}

func (c *noDeadlineConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// Without its deadline nothing bounds the greeting, EHLO, STARTTLS and
// AUTH: the relay refuses to sign in, and the password never leaves.
func TestSMTPRelayNoSignInWithoutDeadline(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	rg := startSMTPRelay(t, []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")}, []string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up})
	var got atomic.Pointer[noDeadlineConn] // set on the relay's goroutine
	rg.relay.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, up.addr)
		if err != nil {
			return nil, err
		}
		nc := &noDeadlineConn{Conn: c}
		got.Store(nc)
		return nc, nil
	}
	s := rg.dial(t)
	s.send("EHLO me\r\n")
	if r := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(r, "451 ") {
		t.Errorf("MAIL: %s", r)
	}
	nc := got.Load()
	if nc == nil {
		t.Fatal("the relay never dialed")
	}
	if n := nc.wrote.Load(); n != 0 || !nc.closed.Load() {
		t.Errorf("server connection: %d bytes written, closed %v; want 0 and closed", n, nc.closed.Load())
	}
	if auths, _ := up.got(); len(auths) != 0 {
		t.Errorf("the server saw AUTH: %d", len(auths))
	}
	if l := rg.log.String(); !strings.Contains(l, `"event":"send-failed"`) || !strings.Contains(l, "deadline: no deadline") || strings.Contains(l, smtpPass) {
		t.Errorf("log:\n%s", l)
	}
}
