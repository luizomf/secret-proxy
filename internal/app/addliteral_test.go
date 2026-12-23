package app

import (
	"net"
	"os"
	"strings"
	"testing"
)

// r2Host is an R2 account endpoint: its first label, the 32-hex account
// id, is shaped like a key. Made up.
const r2Account = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"

const r2Host = r2Account + ".r2.cloudflarestorage.com"

// pastedKeys are made-up dotted keys a user might paste as a host: a
// Discord bot token, a SendGrid key and a JWT, by shape only (built so no
// scanner takes them for real ones).
var pastedKeys = []string{
	"MTIzNDU2Nzg5MDEy" + "MzQ1Njc4OTA." + "GaBcDe." + strings.Repeat("Xy7Zq", 7),
	"SG." + strings.Repeat("aB3", 7) + "x." + strings.Repeat("Qw9Er", 9),
	"eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiJ4In0." + strings.Repeat("Sf1Kx", 8),
}

// -host refuses an R2 account endpoint as key-shaped, without quoting
// it, and names -host-literal; -host-literal takes it, and add's output
// still never quotes it back.
func TestAddHostLiteral(t *testing.T) {
	const id, secret = "0123456789abcdef0123456789abcdef", "Zq9Wv8Xu7Ts6Rp5On4Ml3Kj2Ih1Gf0EdCbA9xYwVuTsRqPo"
	f := newAddFixture(t)
	_, stderr, _, err := f.run(t, id+"\n"+secret+"\n", false, "-host", r2Host, "-sigv4", "R2_SECRET", "R2_KEY_ID")
	if err == nil || !strings.Contains(err.Error(), "-host-literal") || strings.Contains(err.Error()+stderr, r2Account) {
		t.Fatalf("-host: err = %v", err)
	}
	f.unchanged(t)

	f = newAddFixture(t)
	var looked []string
	f.resolve = func(h string) error {
		looked = append(looked, h)
		return &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
	}
	stdout, stderr, _, err := f.run(t, id+"\n"+secret+"\n", false, "-host-literal", r2Host, "-sigv4", "R2_SECRET",
		"-check", "https://"+r2Host+"/bucket", "R2_KEY_ID")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout+stderr, r2Account) || strings.Contains(stderr, "WARNING") {
		t.Errorf("add quotes the literal host back, or warns about an id host:\n%s%s", stdout, stderr)
	}
	if len(looked) != 0 || strings.Contains(stderr, "doesn't resolve") {
		t.Errorf("a -host-literal host went to DNS: %d lookups\n%s", len(looked), stderr)
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	k := cfg.secret("R2_KEY_ID")
	if k == nil || len(k.Hosts) != 1 || k.Hosts[0] != r2Host+":443" || k.CheckURL != "https://"+r2Host+"/bucket" {
		t.Fatalf("entry: %+v", k)
	}

	// -host names -host-literal for none of the pasted keys (made-up
	// Discord, SendGrid and JWT shapes), and never quotes them.
	for _, key := range pastedKeys {
		f := newAddFixture(t)
		_, stderr, _, err := f.run(t, realVal, false, "-host", key, "SOME_KEY")
		if err == nil || strings.Contains(err.Error(), "-host-literal") || strings.Contains(err.Error()+stderr, key) {
			t.Errorf("-host with a pasted key: %v", err)
		}
		f.unchanged(t)
	}

	// -host-literal is the dev's opt-in: a host shaped like a key is
	// taken as given (never looked up or quoted back) with a loud
	// warning that sandboxes can read it.
	keyShaped := []string{
		r2Account + ".r2.cloudflarestorage." + r2Account,
		r2Account + "." + r2Account + ".cloudflarestorage.com",
		r2Account + ".r2_x.cloudflarestorage.com",
		r2Account,
		r2Account + "." + r2Account + ".localhost", // loopback: add's no_proxy note doesn't quote it either
		"AbCdEfGhIjKlMn", "Ab.CdEf.example.com", // short, and only mixed case tells
	}
	for _, h := range append(keyShaped, pastedKeys...) {
		literalKeyTaken(t, h, r2Account)
	}
	// A check URL on a key-shaped literal host, spelled another way (case,
	// :443), is taken too, and never quoted.
	f2 := newAddFixture(t)
	kh := r2Account + "." + r2Account + ".cloudflarestorage.com"
	stdout, stderr, _, err = f2.run(t, realVal, false, "-host-literal", kh, "-check", "https://"+strings.ToUpper(kh)+":443/bucket", "SOME_KEY")
	if err != nil || strings.Contains(strings.ToLower(stdout+stderr), r2Account) || !strings.Contains(stderr, "WARNING") {
		t.Errorf("check URL on a key-shaped literal host: %v\n%s%s", err, stdout, stderr)
	}
	// A SigV4 pair on a key-shaped literal host: taken with the warning.
	f2 = newAddFixture(t)
	stdout, stderr, _, err = f2.run(t, id+"\n"+secret+"\n", false, "-host-literal", kh, "-sigv4", "R2_SECRET", "R2_KEY_ID")
	if err != nil || strings.Contains(strings.ToLower(stdout+stderr), r2Account) || !strings.Contains(stderr, "WARNING") {
		t.Errorf("sigv4 on a key-shaped literal host: %v\n%s%s", err, stdout, stderr)
	}
	// Case alone, an IP, localhost or a trailing dot isn't key-shaped:
	// no warning.
	for _, h := range []string{strings.ToUpper(r2Account) + ".R2.cloudflarestorage.com", "Gitea", "GITEA:8443", "192.168.1.10", "localhost:8080", "nas.lan."} {
		f := newAddFixture(t)
		f.resolve = func(string) error { return nil }
		_, stderr, _, err := f.run(t, realVal, false, "-host-literal", h, "SOME_KEY")
		if err != nil || strings.Contains(stderr, "WARNING") {
			t.Errorf("-host-literal %s: %v, want it taken with no warning:\n%s", h, err, stderr)
		}
	}

	// What isn't a host's form at all stays refused, never quoted: a
	// URL, a bad port, a bad character, a key in the check URL's path.
	for _, args := range [][]string{
		{"-host-literal", "https://" + r2Host + "/"},
		{"-host-literal", r2Host + ":99999"},
		{"-host-literal", r2Account + ".r2!cloudflarestorage.com"},
		{"-host-literal", r2Host, "-header", "X-Key", "-check", "https://" + r2Host + "/" + r2Account},
	} {
		f := newAddFixture(t)
		stdout, stderr, _, err := f.run(t, realVal, false, append(args, "SOME_KEY")...)
		all := stdout + stderr
		if err != nil {
			all += err.Error()
		}
		if err == nil || strings.Contains(all, r2Account) || strings.Contains(all, args[1]) {
			t.Errorf("%v: err %v, output:\n%s", args, err, all)
		}
		f.unchanged(t)
	}
	b, _ := os.ReadFile(f.cfgPath)
	if !strings.Contains(string(b), r2Host) {
		t.Error("config lacks the literal host")
	}
}

// literalKeyTaken runs add -host-literal h and fails unless h is bound
// as given (normalized), with no DNS lookup, a loud warning naming the
// CA's name constraints, and neither h nor secret in the output.
func literalKeyTaken(t *testing.T, h, secret string) {
	t.Helper()
	f := newAddFixture(t)
	looked := 0
	f.resolve = func(string) error { looked++; return nil }
	stdout, stderr, _, err := f.run(t, realVal, false, "-host-literal", h, "SOME_KEY")
	if err != nil {
		t.Errorf("-host-literal with a key-shaped host: %v", err)
		return
	}
	all := strings.ToLower(stdout + stderr)
	if strings.Contains(all, strings.ToLower(h)) || secret != "" && strings.Contains(all, secret) {
		t.Errorf("add quotes a key-shaped literal host back:\n%s", all)
	}
	if !strings.Contains(stderr, "WARNING") || !strings.Contains(stderr, "name constraints") {
		t.Errorf("no warning for a key-shaped literal host:\n%s", stderr)
	}
	if looked != 0 {
		t.Error("a -host-literal host went to DNS")
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := parseHostPattern(h)
	if s := cfg.secret("SOME_KEY"); s == nil || len(s.Hosts) != 1 || s.Hosts[0] != want {
		t.Error("the key-shaped literal host isn't bound as given")
	}
}

// lanNames are dotless hosts -host-literal takes (LAN names, device
// names with model numbers, up to the 32-character cap); hinted: obvious
// enough that -host points to -host-literal.
var lanNames = []struct {
	host   string
	hinted bool
}{
	{"gitea", true},
	{"nas-01:8443", true},
	{"homeassistant", true},
	{"node-10-0-0-5", true},
	{"s3gw", false},
	{"k8snode", false},
	{"nas2024", false},
	{"srv-1234", false},
	{"esp8266", false},
	{"vm1001", false},
	{"k3s01", false},
	{"pi4b", false},
	{"esp32cam", false},
	{"ds1821plus", false},
	{"kubernetes-control-plane-01", false},
	{"kubernetes-control-plane-node-ab", false},
}

// dotlessSecrets are dotless strings shaped like a key, a PIN or a
// number (made up), or just past the limits (33 characters, three digit
// runs): -host refuses them and doesn't point to -host-literal, which
// takes them with a loud warning; neither quotes them back.
var dotlessSecrets = []string{
	"abcdefghijklmnop", "abcd-efgh-ijkl-mnop", "ab12-cd34-ef56-gh78", "abc123-def456-ghi789",
	"123e4567-e89b-12d3-a456-426614174000", "pin-123456", "gitea-", r2Account,
	"a1b2c3d4e5f6g7h", "my_host", "sk-abc123def456ghi789jkl",
	"4111111111111111", "1234-5678-9012-3456", "2130706433",
	"kubernetes-control-plane-node-abc", "a1b2c3",
	"sk-proj", "pk-live", "rk-test", "ghp-abc", "gho-abc", "ghs-abc", "xoxb-abc", "xoxp-abc", "glpat-abc",
}

// A LAN host has no dot: -host refuses it, since a key pasted alone has
// none either, and points to -host-literal for an obvious name.
// -host-literal takes it as given (port included) without a lookup, with
// a note on stderr that sandboxes can read it (never quoting it).
func TestAddHostLiteralDotless(t *testing.T) {
	for _, n := range lanNames {
		h := n.host
		bare, _, err := net.SplitHostPort(h)
		if err != nil {
			bare = h
		}
		f := newAddFixture(t)
		_, _, _, err = f.run(t, realVal, false, "-host", h, "SOME_KEY")
		if err == nil || strings.Contains(err.Error(), "-host-literal") != n.hinted {
			t.Errorf("-host %s: err = %v", h, err)
		}
		f.unchanged(t)

		f = newAddFixture(t)
		looked := 0
		f.resolve = func(string) error { looked++; return nil }
		stdout, stderr, _, err := f.run(t, realVal, false, "-host-literal", h, "-check", "https://"+h+"/api", "SOME_KEY")
		if err != nil {
			t.Fatalf("-host-literal %s: %v\n%s", h, err, stderr)
		}
		if looked != 0 {
			t.Errorf("-host-literal %s went to DNS", h)
		}
		if !strings.Contains(stderr, "sandboxes can read it") || strings.Contains(stderr, "WARNING") || strings.Contains(stdout+stderr, bare) {
			t.Errorf("-host-literal %s: no note, or the host quoted back:\n%s%s", h, stdout, stderr)
		}
		cfg, err := loadConfig(f.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		want := h
		if !strings.Contains(h, ":") {
			want += ":443"
		}
		if s := cfg.secret("SOME_KEY"); s == nil || len(s.Hosts) != 1 || s.Hosts[0] != want {
			t.Errorf("-host-literal %s: entry %+v", h, s)
		}
	}
}

// Dotless strings shaped like a key, a PIN or a number: -host refuses
// them and never points to -host-literal for them; -host-literal, the
// dev's opt-in, takes them with a loud warning. Nothing quotes them.
func TestAddHostLiteralDotlessKeyShaped(t *testing.T) {
	for _, key := range dotlessSecrets {
		f := newAddFixture(t)
		stdout, stderr, _, err := f.run(t, realVal, false, "-host", key, "SOME_KEY")
		all := stdout + stderr
		if err != nil {
			all += err.Error()
		}
		if err == nil || strings.Contains(all, key) || strings.Contains(all, "-host-literal") {
			t.Errorf("-host %s: err %v, output:\n%s", key, err, all)
		}
		f.unchanged(t)
		literalKeyTaken(t, key, "")
	}
}

// The signer path and the interactive prompt share the check: a signer
// takes a dotless -host-literal host and never prints it back (its curl
// line included), a key-shaped one with a warning; the prompt refuses a
// dotless host, asks again, and says to run add again with
// -host-literal for an obvious name only.
func TestDotlessHostSignerAndPrompt(t *testing.T) {
	f := newAddFixture(t)
	stdout, stderr, _, err := f.run(t, "Winter2026!", false, "-ntlm", `CORP\svc-agent`, "-host-literal", "intranet", "WIN_PW")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout+stderr, "intranet") || !strings.Contains(stderr, "sandboxes can read it") {
		t.Errorf("signer add quotes the literal host back, or no note:\n%s%s", stdout, stderr)
	}
	f = newAddFixture(t)
	stdout, stderr, _, err = f.run(t, "Winter2026!", false, "-ntlm", "u", "-host-literal", "abcd-efgh-ijkl-mnop", "WIN_PW")
	if err != nil || strings.Contains(stdout+stderr, "abcd-efgh-ijkl-mnop") || !strings.Contains(stderr, "WARNING") {
		t.Errorf("signer add with a key-shaped literal host: %v, want it taken with a warning, unquoted:\n%s%s", err, stdout, stderr)
	}

	for host, hinted := range map[string]bool{"gitea": true, "abcd-efgh-ijkl-mnop": false} {
		f := newAddFixture(t)
		input := host + "\napi.example.com\n\n\n" + realVal + "\n\n"
		_, stderr, _, err := f.run(t, input, true, "SOME_KEY")
		if err != nil {
			t.Fatalf("%s: %v\n%s", host, err, stderr)
		}
		if strings.Contains(stderr, "again with -host-literal") != hinted {
			t.Errorf("prompt, %s:\n%s", host, stderr)
		}
	}
}
