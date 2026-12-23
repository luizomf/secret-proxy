package app

import (
	"strings"
	"testing"
)

// Mail blocks with tls off (the secret opts in) sign in over a plain
// connection, to a server name that isn't local (net/smtp's PlainAuth
// would refuse that).
func TestPlaintextSMTPSends(t *testing.T) {
	up := &fakeSMTP{plain: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	acct := mailAccount("MAIL_PASS", mailHost+":25", "bot@rig.invalid")
	acct.SMTP.TLS, acct.DangerouslyAllowPlaintext = "off", true
	rg := startSMTPRelay(t, []Secret{acct}, []string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":25": up})
	s := rg.dial(t)
	for _, step := range []struct{ send, want string }{
		{"EHLO me\r\n", "250"},
		{"MAIL FROM:<bot@rig.invalid>\r\n", "250"},
		{"RCPT TO:<you@example.org>\r\n", "250"},
		{"DATA\r\n", "354"},
		{okMsg + ".\r\n", "250"},
	} {
		if r := s.send(step.send); !strings.HasPrefix(r, step.want) {
			t.Fatalf("%q: %s\n%s", step.send, r, rg.log)
		}
	}
	auths, msgs := up.got()
	if len(auths) != 1 || auths[0] != "bot@rig.invalid:"+smtpPass || len(msgs) != 1 {
		t.Errorf("the server got sign-ins %q and %d message(s)", auths, len(msgs))
	}
}

func TestPlaintextIMAPLogin(t *testing.T) {
	for _, up := range []*fakeMailbox{
		{plain: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}, // AUTHENTICATE PLAIN
		{user: "bot@rig.invalid", pass: smtpPass},                                            // LOGIN
	} {
		acct := imapAccount("MAIL_PASS", mailHost+":143")
		acct.IMAP.TLS, acct.DangerouslyAllowPlaintext = "off", true
		rg := startReadRelay(t, imapProto, []Secret{acct}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":143": up})
		c, _ := rg.dial(t)
		if r := c.imap("a1", `LOGIN MAIL_PASS "x"`); !strings.HasPrefix(r, "a1 OK") {
			t.Fatalf("LOGIN over a plain connection: %s\n%s", r, rg.log)
		}
		if logins, _ := up.got(); len(logins) != 1 || logins[0] != "bot@rig.invalid:"+smtpPass {
			t.Errorf("the server saw sign-ins %q", logins)
		}
	}
}

func TestPlaintextPOP3Login(t *testing.T) {
	up := &fakeMailbox{pop3: true, user: "bot@rig.invalid", pass: smtpPass}
	acct := pop3Account("MAIL_PASS", mailHost+":110")
	acct.POP3.TLS, acct.DangerouslyAllowPlaintext = "off", true
	rg := startReadRelay(t, pop3Proto, []Secret{acct}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":110": up})
	c, _ := rg.dial(t)
	c.pop3("USER MAIL_PASS")
	if r := c.pop3("PASS x"); !strings.HasPrefix(r, "+OK Logged in") {
		t.Fatalf("PASS over a plain connection: %s\n%s", r, rg.log)
	}
	if logins, _ := up.got(); len(logins) != 1 || logins[0] != "bot@rig.invalid:"+smtpPass {
		t.Errorf("the server saw sign-ins %q", logins)
	}
}

// The key opts into tls "off" only: with tls starttls, a server that
// doesn't offer STARTTLS (stripped on the path, say) gets no sign-in,
// even from a secret that has the key.
func TestPlaintextKeyKeepsSTARTTLS(t *testing.T) {
	t.Run("smtp", func(t *testing.T) {
		up := &fakeSMTP{plain: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
		acct := mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")
		acct.SMTP.TLS, acct.DangerouslyAllowPlaintext = "starttls", true
		rg := startSMTPRelay(t, []Secret{acct}, []string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up})
		s := rg.dial(t)
		s.send("EHLO me\r\n")
		if got := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(got, "451") {
			t.Errorf("MAIL FROM: %q, want 451", got)
		}
		if auths, _ := up.got(); len(auths) != 0 {
			t.Errorf("signed in without STARTTLS: %q", auths)
		}
	})
	t.Run("imap", func(t *testing.T) {
		up := &fakeMailbox{plain: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
		acct := imapAccount("MAIL_PASS", mailHost+":143")
		acct.IMAP.TLS, acct.DangerouslyAllowPlaintext = "starttls", true
		rg := startReadRelay(t, imapProto, []Secret{acct}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{mailHost + ":143": up})
		c, _ := rg.dial(t)
		if r := c.imap("a1", `LOGIN MAIL_PASS "x"`); !strings.HasPrefix(r, "a1 NO [UNAVAILABLE]") {
			t.Errorf("LOGIN: %s", r)
		}
		if logins, _ := up.got(); len(logins) != 0 {
			t.Errorf("signed in without STARTTLS: %q", logins)
		}
	})
}
