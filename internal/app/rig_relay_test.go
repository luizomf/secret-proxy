package app

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The relays in the rig: they run as the Linux build of this checkout
// inside containers (Docker Desktop can't hand a Mac's Unix socket to a
// container), next to real clients and servers.

// binary builds secret-proxy for Docker's Linux into $RIG_DIR/bin, once.
func (r *dockerRig) binary(t *testing.T) {
	t.Helper()
	rigMu.Lock()
	defer rigMu.Unlock()
	out := filepath.Join(r.dir, "bin", "secret-proxy")
	if _, err := os.Stat(out); err == nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatal(err)
	}
	arch, err := exec.Command("docker", "info", "-f", "{{.Architecture}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	goarch := "amd64"
	if a := strings.TrimSpace(string(arch)); a == "aarch64" || a == "arm64" {
		goarch = "arm64"
	}
	cmd := exec.Command("go", "build", "-o", out, "github.com/luizomf/secret-proxy/cmd/secret-proxy")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+goarch)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
}

// service starts a long-running service and waits for it to write
// $RIG_DIR/out/ready.
func (r *dockerRig) service(t *testing.T, service, ready string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := r.docker(ctx, "up", "-d", "--build", "--quiet-pull", service); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(200 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(r.dir, "out", ready)); err == nil {
			return
		}
		if time.Now().After(deadline) {
			logs, _ := r.docker(context.Background(), "logs", "--tail", "40", service)
			t.Fatalf("%s not ready after 2 minutes\n%s", service, logs)
		}
	}
}

// run runs a one-shot service and returns its output.
func (r *dockerRig) run(t *testing.T, service string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := r.docker(ctx, "build", "--quiet", service); err != nil {
		t.Fatal(err)
	}
	out, err := r.docker(ctx, "run", "--rm", "-T", service)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// readable lets the test read what a service wrote as root with mode 600
// in dirs: on Linux the files keep that owner, while Docker on a Mac
// hands them to the user.
func (r *dockerRig) readable(t *testing.T, service string, dirs ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := r.docker(ctx, append([]string{"exec", "-T", service, "chmod", "-R", "a+rX"}, dirs...)...); err != nil {
		t.Fatal(err)
	}
}

// checks reads a script's PASS/FAIL lines: the passes, and the failures
// with the lines that follow them.
func checks(out string) (pass int, fails []string) {
	for l := range strings.SplitSeq(out, "\n") {
		switch {
		case strings.HasPrefix(l, "PASS "):
			pass++
		case strings.HasPrefix(l, "FAIL "):
			fails = append(fails, l)
		case strings.HasPrefix(l, "    ") && len(fails) > 0:
			fails[len(fails)-1] += "\n" + l
		}
	}
	return pass, fails
}

// relayLines reads a relay's JSON log.
func relayLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatalf("%s: %q: %v", path, sc.Text(), err)
		}
		out = append(out, m)
	}
	return out
}

// gpgSandboxChecks is how many checks gpg/sandbox.sh makes: all must
// pass, none may be skipped.
const gpgSandboxChecks = 26

// TestRigGPGRelay: real gpg (2.5 and 2.4) and git in sandboxes with no
// network sign commits, tags and files, and decrypt, through
// `secret-proxy gpg-relay` in front of a dedicated gpg-agent (its
// standard socket, and its extra one); keys not granted, and everything
// else the agent can do, are refused.
func TestRigGPGRelay(t *testing.T) {
	r := needRig(t)
	r.binary(t)
	r.service(t, "gpg-host", "gpg-ready")
	if b, _ := os.ReadFile(filepath.Join(r.dir, "out", "gpg-host.txt")); !strings.HasPrefix(string(b), "PASS") {
		t.Errorf("gpg-host: %s", b)
	}
	keys := map[string]string{}
	b, err := os.ReadFile(filepath.Join(r.dir, "out", "gpg-keys"))
	if err != nil {
		t.Fatal(err)
	}
	for l := range strings.SplitSeq(strings.TrimSpace(string(b)), "\n") {
		k, v, _ := strings.Cut(l, "=")
		keys[k] = v
	}
	for _, sb := range []string{"gpg-alpine", "gpg-ubuntu"} {
		t.Run(sb, func(t *testing.T) {
			out := r.run(t, sb)
			pass, fails := checks(out)
			for _, f := range fails {
				t.Error(f)
			}
			if pass != gpgSandboxChecks {
				t.Errorf("%d checks passed, want %d:\n%s", pass, gpgSandboxChecks, out)
			}
		})
	}
	r.readable(t, "gpg-host", "/out")
	for _, kind := range []string{"main", "extra"} {
		events := map[string]int{}
		for _, l := range relayLines(t, filepath.Join(r.dir, "out", "gpg-relay-"+kind+".log")) {
			ev, _ := l["event"].(string)
			key, _ := l["key"].(string)
			events[ev]++
			switch ev {
			case "sign", "sign-failed":
				if key != keys["SIGN_GRIP"] {
					t.Errorf("%s: %s with %s", kind, ev, key)
				}
			case "decrypt", "decrypt-failed":
				if key != keys["ENC_GRIP"] && key != keys["RSA_GRIP"] {
					t.Errorf("%s: %s with %s", kind, ev, key)
				}
			}
			if l["relay"] != "rig-"+kind {
				t.Errorf("%s: line names relay %v", kind, l["relay"])
			}
		}
		// git commit, tag, a detached signature and a clearsign: 4; two decryptions.
		if events["sign"] != 4 || events["decrypt"] != 2 || events["refused"] < 10 {
			t.Errorf("%s relay's events: %v", kind, events)
		}
	}
	t.Logf("keys %s (sign), %s and %s (decrypt) granted", keys["SIGN_GRIP"], keys["ENC_GRIP"], keys["RSA_GRIP"])
}

// smtpSandboxChecks is how many checks smtp/sandbox.sh makes.
const smtpSandboxChecks = 17

// mailpitMessages lists what a Mailpit instance received: subject,
// envelope sender, the account that signed in.
func (r *dockerRig) mailpitMessages(t *testing.T, service string) []map[string]any {
	t.Helper()
	addr := r.port(t, service, "8025")
	var list struct {
		Messages []struct {
			ID string `json:"ID"`
		} `json:"Messages"`
	}
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
		resp, err := http.Get("http://" + addr + "/api/v1/messages")
		if err == nil {
			err = json.NewDecoder(resp.Body).Decode(&list)
			resp.Body.Close()
			if err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %v", service, err)
		}
	}
	var out []map[string]any
	for _, m := range list.Messages {
		resp, err := http.Get("http://" + addr + "/api/v1/message/" + m.ID)
		if err != nil {
			t.Fatal(err)
		}
		var msg map[string]any
		must(t, json.NewDecoder(resp.Body).Decode(&msg))
		resp.Body.Close()
		out = append(out, msg)
	}
	return out
}

// TestRigSMTPRelay: Python's smtplib, curl and git send-email in a
// sandbox with no network send mail through `secret-proxy smtp-relay`
// without a password; Mailpit, requiring a sign-in over STARTTLS or
// implicit TLS, receives it from the account the sender belongs to.
// Senders and header senders outside the grants, a server without
// STARTTLS or with a certificate that doesn't verify, client AUTH and
// SMTP smuggling are refused, and the passwords appear nowhere.
func TestRigSMTPRelay(t *testing.T) {
	r := needRig(t)
	r.binary(t)
	pass := map[string]string{"MAIL_BOT": "rig-bot-" + randHex(12), "MAIL_ALERTS": "rig-alerts-" + randHex(12)}
	dir := filepath.Join(r.dir, "smtp")
	if err := os.MkdirAll(filepath.Join(dir, "store"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{
		"MAIL_BOT": pass["MAIL_BOT"], "MAIL_ALERTS": pass["MAIL_ALERTS"],
		"MAIL_PLAIN": pass["MAIL_BOT"], "MAIL_NOCERT": pass["MAIL_BOT"], "MAIL_OTHER": pass["MAIL_BOT"],
	} {
		if err := os.WriteFile(filepath.Join(dir, "store", name), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// MAIL_OAUTH's credential: a refresh token oauth-idp takes once.
	rt := "rig-rt-" + randHex(12)
	cred := `{"refresh_token":"` + rt + `","client_id":"rig-client"}`
	if err := os.WriteFile(filepath.Join(dir, "store", "MAIL_OAUTH"), []byte(cred), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "oauth-rt"), []byte(rt), 0o644); err != nil {
		t.Fatal(err)
	}
	auth := "bot@rig.invalid:" + pass["MAIL_BOT"] + "\ntls-bot:" + pass["MAIL_ALERTS"] + "\n"
	if err := os.WriteFile(filepath.Join(dir, "auth"), []byte(auth), 0o644); err != nil {
		t.Fatal(err)
	}
	acct := func(name, server, user string, from ...string) Secret {
		return Secret{Name: name, SMTP: &SMTP{Server: server, User: user, From: from}}
	}
	oauthAcct := acct("MAIL_OAUTH", "oauth.mail.rig.proxytest.invalid:587", "bot@rig.invalid", "oauth@rig.invalid")
	oauthAcct.OAuth = &OAuth{TokenURL: "https://oauth.rig.proxytest.invalid:8443/token", Grant: grantRefresh}
	cfg := Config{
		Store: "dir:/smtp/store", ExtraRoots: []string{"/certs/ca.crt"},
		Secrets: []Secret{
			acct("MAIL_BOT", "starttls.mail.rig.proxytest.invalid:587", "bot@rig.invalid", "bot@rig.invalid", "*@bots.rig.invalid"),
			acct("MAIL_ALERTS", "tls.mail.rig.proxytest.invalid:465", "tls-bot", "alerts@rig.invalid"),
			acct("MAIL_PLAIN", "plain.mail.rig.proxytest.invalid:587", "bot@rig.invalid", "plain@rig.invalid"),
			acct("MAIL_NOCERT", "nocert.mail.rig.proxytest.invalid:587", "bot@rig.invalid", "nocert@rig.invalid"),
			acct("MAIL_OTHER", "starttls.mail.rig.proxytest.invalid:587", "bot@rig.invalid", "other@rig.invalid"),
			oauthAcct,
		},
		Sandboxes: []Sandbox{
			{Name: "rig-mail", Secrets: []string{"MAIL_BOT", "MAIL_ALERTS", "MAIL_PLAIN", "MAIL_NOCERT", "MAIL_OAUTH"}},
			{Name: "rig-other", Secrets: []string{"MAIL_OTHER"}},
		},
	}
	b := mustJSON(t, cfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if _, err := r.docker(ctx, "up", "-d", "--build", "--quiet-pull", "mail-starttls", "mail-tls", "mail-plain", "mail-sink", "mail-oauth", "oauth-idp"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"mail-starttls", "mail-tls", "mail-plain", "mail-sink"} {
		r.mailpitMessages(t, s) // up and answering
	}
	r.service(t, "smtp-host", "smtp-ready")
	out := r.run(t, "smtp-sandbox")
	r.readable(t, "smtp-host", "/out", "/smtp/store")
	pass2, fails := checks(out)
	for _, f := range fails {
		t.Error(f)
	}
	if pass2 != smtpSandboxChecks {
		t.Errorf("%d checks passed, want %d:\n%s", pass2, smtpSandboxChecks, out)
	}

	// XOAUTH2: Dovecot took both messages on one renewed token, the
	// refresh token rotated and was stored, and none was sent twice.
	var sink []string
	for _, m := range r.mailpitMessages(t, "mail-sink") {
		s, _ := m["Subject"].(string)
		sink = append(sink, s)
	}
	slices.Sort(sink)
	if !slices.Equal(sink, []string{"rig python xoauth2", "rig python xoauth2 again"}) {
		dove, _ := r.docker(context.Background(), "logs", "--tail", "30", "mail-oauth")
		relay, _ := os.ReadFile(filepath.Join(r.dir, "out", "smtp-relay.log"))
		t.Errorf("mail-sink got %q\nDovecot:\n%s\nrelay:\n%s", sink, dove, relay)
	}
	idp, _ := os.ReadFile(filepath.Join(r.dir, "out", "oauth-idp.log"))
	if n := strings.Count(string(idp), `"ok": true`); n != 1 || strings.Contains(string(idp), `"ok": false`) {
		t.Errorf("token endpoint: %d renewals, want 1 and no refusal:\n%s", n, idp)
	}
	if !strings.Contains(string(idp), `"active": true`) || strings.Contains(string(idp), `"active": false`) {
		t.Errorf("Dovecot's introspection:\n%s", idp)
	}
	if v, _ := os.ReadFile(filepath.Join(dir, "store", "MAIL_OAUTH")); strings.Contains(string(v), rt) || !strings.Contains(string(v), "rig-rt-") {
		t.Errorf("the rotated refresh token wasn't stored")
	}

	subjects := func(service string) map[string]map[string]any {
		got := map[string]map[string]any{}
		for _, m := range r.mailpitMessages(t, service) {
			s, _ := m["Subject"].(string)
			got[s] = m
		}
		return got
	}
	want := map[string]string{
		"rig python starttls": "bot@rig.invalid", "rig python dots": "bot@rig.invalid",
		"rig curl wildcard": "x@bots.rig.invalid", "[PATCH] rig git send-email": "bot@rig.invalid",
	}
	got := subjects("mail-starttls")
	for subj, from := range want {
		m := got[subj]
		if m == nil {
			t.Errorf("mail-starttls didn't get %q (got %v)", subj, keys(got))
			continue
		}
		if m["ReturnPath"] != from || m["Username"] != "bot@rig.invalid" {
			t.Errorf("%q: envelope sender %v, signed in as %v", subj, m["ReturnPath"], m["Username"])
		}
	}
	if m := got["rig python dots"]; m != nil && m["Text"] != ".leading dot\r\n..two dots\r\n.\r\n" && m["Text"] != ".leading dot\n..two dots\n.\n" {
		t.Errorf("dots arrived as %q", m["Text"])
	}
	if len(got) != len(want) {
		t.Errorf("mail-starttls got %v, want only %v", keys(got), want)
	}
	tlsGot := subjects("mail-tls")
	if m := tlsGot["rig python implicit"]; m == nil || m["Username"] != "tls-bot" || m["ReturnPath"] != "alerts@rig.invalid" || len(tlsGot) != 1 {
		t.Errorf("mail-tls got %v", keys(tlsGot))
	}
	if plain := subjects("mail-plain"); len(plain) != 0 {
		t.Errorf("mail-plain got %v", keys(plain))
	}

	events := map[string]int{}
	var reasons []string
	for _, l := range relayLines(t, filepath.Join(r.dir, "out", "smtp-relay.log")) {
		ev, _ := l["event"].(string)
		events[ev]++
		if why, ok := l["reason"].(string); ok {
			reasons = append(reasons, why)
		}
	}
	if events["sent"] != 7 { // 5, and 2 through Dovecot with XOAUTH2
		t.Errorf("relay events %v", events)
	}
	all := strings.Join(reasons, "\n")
	for _, w := range []string{"offers no STARTTLS", "failed to verify", "Sender not allowed", "From header"} {
		if !strings.Contains(all, w) {
			t.Errorf("no refusal for %q in the relay's log:\n%s", w, all)
		}
	}
	logs, _ := os.ReadFile(filepath.Join(r.dir, "out", "smtp-relay.log"))
	for _, v := range pass {
		if strings.Contains(out, v) || strings.Contains(string(logs), v) {
			t.Error("a password reached the sandbox's output or the relay's log")
		}
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
