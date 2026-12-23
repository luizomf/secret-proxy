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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mailReadSandboxChecks is how many checks mail-read/sandbox.sh makes.
const mailReadSandboxChecks = 17

// TestRigMailReadRelays: Python's imaplib and poplib and curl, in a
// sandbox with no network, read a Dovecot mailbox through `secret-proxy
// imap-relay` and `pop3-relay` without a password: STARTTLS and implicit
// TLS, a password and XOAUTH2 (one rotating refresh token shared by both
// relays), APPEND, FETCH, IDLE and RETR through the relay. A certificate
// for another name, a wrong password and an account not granted are
// refused, and the password appears nowhere.
func TestRigMailReadRelays(t *testing.T) {
	r := needRig(t)
	r.binary(t)
	pass := "rig-read-" + randHex(12) + `"%+,é`
	dir := filepath.Join(r.dir, "mailread")
	for _, d := range []string{filepath.Join(dir, "store"), filepath.Join(r.dir, "mailread-out")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	rt := "rig-rt-" + randHex(12)
	for name, v := range map[string]string{
		"MAIL_BOT": pass, "MAIL_TLS": pass, "MAIL_NOCERT": pass, "MAIL_OTHER": pass, "MAIL_PLAIN": pass, "MAIL_WRONG": "rig-wrong-" + randHex(8),
		"MAIL_OAUTH": `{"refresh_token":"` + rt + `","client_id":"rig-client"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "store", name), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{"passwd": "bot@rig.invalid:{PLAIN}" + pass + "\n", "oauth-rt": rt}
	for name, v := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	box := func(server string) *Mailbox { return &Mailbox{Server: server, User: "bot@rig.invalid"} }
	const host = "imap.rig.proxytest.invalid"
	oauth := Secret{
		Name: "MAIL_OAUTH", IMAP: box(host + ":993"), POP3: box(host + ":995"),
		OAuth: &OAuth{TokenURL: "https://read-oauth.rig.proxytest.invalid:8443/token", Grant: grantRefresh},
	}
	cfg := Config{
		Store: "dir:/mailread/store", ExtraRoots: []string{"/certs/ca.crt"},
		Secrets: []Secret{
			{Name: "MAIL_BOT", IMAP: box(host + ":143"), POP3: box(host + ":110")},
			{Name: "MAIL_TLS", IMAP: box(host + ":993"), POP3: box(host + ":995")},
			oauth,
			{Name: "MAIL_NOCERT", IMAP: box("nocert-imap.rig.proxytest.invalid:993")},
			{Name: "MAIL_WRONG", IMAP: box(host + ":993"), POP3: box(host + ":995")},
			{Name: "MAIL_OTHER", IMAP: box(host + ":993")},
			{Name: "MAIL_PLAIN", IMAP: box("plain-imap.rig.proxytest.invalid:143"), POP3: box("plain-imap.rig.proxytest.invalid:110")},
		},
		Sandboxes: []Sandbox{
			{Name: "rig-read", Secrets: []string{"MAIL_BOT", "MAIL_TLS", "MAIL_OAUTH", "MAIL_NOCERT", "MAIL_WRONG", "MAIL_PLAIN"}},
			{Name: "rig-other", Secrets: []string{"MAIL_OTHER"}},
		},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := r.docker(ctx, "up", "-d", "--build", "--quiet-pull", "mail-read", "mail-read-plain", "read-idp"); err != nil {
		t.Fatal(err)
	}
	r.service(t, "mailread-host", "mailread-ready")
	out := r.run(t, "mailread-sandbox")
	r.readable(t, "mailread-host", "/out", "/mailread/store")
	n, fails := checks(out)
	for _, f := range fails {
		t.Error(f)
	}
	if n != mailReadSandboxChecks {
		t.Errorf("%d checks passed, want %d:\n%s", n, mailReadSandboxChecks, out)
	}

	// Both relays renewed once each, in turn: imap-relay first, then
	// pop3-relay with the refresh token imap-relay's renewal rotated in.
	idp, _ := os.ReadFile(filepath.Join(r.dir, "mailread-out", "oauth-idp.log"))
	if c := strings.Count(string(idp), `"ok": true`); c != 2 || strings.Contains(string(idp), `"ok": false`) {
		t.Errorf("token endpoint: %d renewals, want 2 and no refusal:\n%s", c, idp)
	}
	if !strings.Contains(string(idp), `"active": true`) || strings.Contains(string(idp), `"active": false`) {
		t.Errorf("Dovecot's introspection:\n%s", idp)
	}
	if v, _ := os.ReadFile(filepath.Join(dir, "store", "MAIL_OAUTH")); strings.Contains(string(v), rt) || !strings.Contains(string(v), "rig-rt-") {
		t.Errorf("the rotated refresh token wasn't stored")
	}

	logs := checkReadRelayLogs(t, r)
	if plain, _ := r.docker(context.Background(), "logs", "mail-read-plain"); strings.Contains(string(plain), "Logged in") || strings.Contains(string(plain), "user=<bot") {
		t.Errorf("the plain-text server saw a sign-in:\n%s", plain)
	}
	t.Run("LOGIN and USER-PASS", func(t *testing.T) { checkDovecotLogin(t, r, pass) })
	// The password and its base64 forms (SASL PLAIN, AUTH LOGIN), the
	// refresh token, and any access token read-idp issued (rig-at-...).
	b64 := base64.StdEncoding.EncodeToString
	for _, v := range []string{pass, rt, b64([]byte(pass)), b64([]byte("\x00bot@rig.invalid\x00" + pass)), "rig-at-", "rig-rt-"} {
		if strings.Contains(out, v) || strings.Contains(string(logs), v) {
			t.Error("a password or token reached the sandbox's output or a relay's log")
		}
	}
}

// checkReadRelayLogs checks the relays' log lines and returns them.
func checkReadRelayLogs(t *testing.T, r *dockerRig) []byte {
	t.Helper()
	var logs []byte
	events := map[string]int{}
	var reasons []string
	for _, name := range []string{"imap-relay.log", "pop3-relay.log"} {
		path := filepath.Join(r.dir, "out", name)
		b, _ := os.ReadFile(path)
		logs = append(logs, b...)
		for _, l := range relayLines(t, path) {
			ev, _ := l["event"].(string)
			events[strings.TrimSuffix(name, "-relay.log")+" "+ev]++
			if why, ok := l["reason"].(string); ok {
				reasons = append(reasons, why)
			}
		}
	}
	// IMAP: imaplib 9 sign-ins, 3 failed; curl 1. POP3: poplib 5 (2
	// failed), curl 1.
	if events["imap login"] != 10 || events["imap login-failed"] != 3 || events["pop3 login"] != 6 || events["pop3 login-failed"] != 2 {
		t.Errorf("relay events %v\n%s", events, logs)
	}
	all := strings.Join(reasons, "\n")
	for _, w := range []string{"failed to verify", "sign-in: NO", "AUTH: -ERR", "offers no STARTTLS", "offers no STLS", `no account \"MAIL_OTHER\"`, `no account \"nobody\"`} {
		if !strings.Contains(all, w) && !strings.Contains(string(logs), w) {
			t.Errorf("no %q in the relays' logs:\n%s", w, all)
		}
	}
	return logs
}

// checkDovecotLogin runs the relay's IMAP LOGIN (both as literals) and
// POP3 USER/PASS against Dovecot itself: the relay takes them on a
// server without SASL PLAIN, which Dovecot always offers, so they don't
// run through the relays above. The password holds a quote and non-ASCII.
func checkDovecotLogin(t *testing.T, r *dockerRig, pass string) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(r.ca)
	tc := &tls.Config{ServerName: "imap.rig.proxytest.invalid", RootCAs: roots, MinVersion: tls.VersionTLS12}
	dial := func(port string) (net.Conn, *bufio.Reader) {
		out, err := r.docker(context.Background(), "port", "mail-read", port)
		if err != nil {
			t.Fatal(err)
		}
		c, err := tls.Dial("tcp", strings.TrimSpace(string(out)), tc)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		br := bufio.NewReader(c)
		if _, err := upLine(br); err != nil { // the greeting
			t.Fatal(err)
		}
		return c, br
	}
	for _, try := range []struct {
		pass string
		ok   bool
	}{{pass, true}, {"rig-wrong", false}} {
		c, br := dial("993")
		a, err := (&imapUpConn{conn: c, br: br}).login("bot@rig.invalid", try.pass)
		if err != nil || (a.status == "OK") != try.ok {
			t.Errorf("IMAP LOGIN (right password: %v): %v %+v", try.ok, err, a)
		}
		c, br = dial("995")
		err = (&pop3UpConn{conn: c, br: br}).userPass("bot@rig.invalid", try.pass)
		if _, refused := errors.AsType[*refusedError](err); try.ok && err != nil || !try.ok && !refused {
			t.Errorf("POP3 USER/PASS (right password: %v): %v", try.ok, err)
		}
	}
}
