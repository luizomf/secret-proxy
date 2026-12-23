package app

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNoProxyCoveredBy(t *testing.T) {
	bound := []string{"api.anthropic.com:443", "lab.home.arpa:8443", "*.wild.example:443", "10.0.0.5:443", "[::1]:8080", "localhost:9000", "api.notanthropic.com:443", "[2001:db8::5]:443"}
	cases := []struct {
		entry string
		want  []string
	}{
		{"anthropic.com", []string{"api.anthropic.com:443", "api.notanthropic.com:443"}}, // bare: any suffix (requests)
		{".anthropic.com", []string{"api.anthropic.com:443"}},                            // dotted: whole labels
		{"*.anthropic.com", []string{"api.anthropic.com:443"}},
		{" API.Anthropic.COM ", []string{"api.anthropic.com:443"}},
		{"api.anthropic.com:443", []string{"api.anthropic.com:443"}},
		{"claude.ai", nil},
		{".home.arpa", []string{"lab.home.arpa:8443"}},
		{"wild.example", []string{"*.wild.example:443"}},
		{"a.wild.example", []string{"*.wild.example:443"}}, // inside the wildcard
		{"example", []string{"*.wild.example:443"}},
		{"other.example", nil},
		{"10.0.0.0/8", []string{"10.0.0.5:443"}},
		{"10.0.0.5", []string{"10.0.0.5:443"}},
		{"192.168.0.0/16", nil},
		{"::1", []string{"[::1]:8080"}},
		{"0:0:0:0:0:0:0:1", []string{"[::1]:8080"}},
		{"2001:DB8:0::5", []string{"[2001:db8::5]:443"}},
		{"2001:db8::/32", []string{"[2001:db8::5]:443"}},
		{"127.0.0.1", nil},
		{"localhost", []string{"localhost:9000"}},
		{"*", bound},
		{"", nil},
	}
	for _, c := range cases {
		if got := coveredBy(c.entry, bound); !slices.Equal(got, c.want) {
			t.Errorf("coveredBy(%q) = %q, want %q", c.entry, got, c.want)
		}
	}
}

// writeConfigT writes c as the config at path, as JSON.
func writeConfigT(t *testing.T, path string, c Config) {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// agentNoProxy is a no_proxy that keeps an agent's own API and a home
// network direct.
var agentNoProxy = []string{
	"localhost", "127.0.0.1", "::1", ".home.arpa",
	"anthropic.com", ".anthropic.com", "claude.ai", ".claude.ai",
}

// Without a no_proxy in the config only loopback goes direct: which other
// hosts skip the proxy is the user's choice.
func TestEnvNoProxyDefaultIsLoopback(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	writeConfigT(t, cfgPath, Config{Store: "dir:" + dir})
	env, err := optInEnv(dir, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, kv := range env {
		if kv[0] != "NO_PROXY" && kv[0] != "no_proxy" {
			continue
		}
		seen++
		if kv[1] != "localhost,127.0.0.1,::1" {
			t.Errorf("%s = %q, want loopback only", kv[0], kv[1])
		}
	}
	if seen != 2 {
		t.Errorf("env printed %d of NO_PROXY and no_proxy", seen)
	}
}

// A secret bound to a host no_proxy keeps direct is swapped: env leaves
// the entries that cover it out, and only those.
func TestEnvNoProxyLeavesBoundHostsOut(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	writeConfigT(t, cfgPath, Config{Store: "dir:" + dir, NoProxy: agentNoProxy, Secrets: []Secret{
		{Name: "ANTHROPIC_API_KEY", Placeholder: "sk-ant-api03-proxymanagedANTHROPICAPIKEY0", Hosts: []string{"api.anthropic.com"}, Headers: []string{"X-Api-Key"}},
		{Name: "LAB_TOKEN", Placeholder: "proxymanagedLABTOKEN0000", Hosts: []string{"lab.home.arpa:8443"}, Headers: []string{"Authorization"}},
		// Sandbox-only: host shells never send it, so claude.ai stays direct.
		{Name: "SB_KEY", Placeholder: "proxymanagedSBKEY0000000", Hosts: []string{"claude.ai"}, Headers: []string{"Authorization"}, SandboxOnly: true},
	}})
	env, err := optInEnv(dir, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, kv := range env {
		got[kv[0]] = kv[1]
	}
	want := "localhost,127.0.0.1,::1,claude.ai,.claude.ai"
	if got["NO_PROXY"] != want || got["no_proxy"] != want {
		t.Errorf("NO_PROXY = %q, no_proxy = %q; want %q", got["NO_PROXY"], got["no_proxy"], want)
	}

	// Loopback stays direct: clients go there directly whatever
	// NO_PROXY says (Go always does), so dropping it would only put every
	// local call on the proxy.
	writeConfigT(t, cfgPath, Config{Store: "dir:" + dir, NoProxy: []string{"localhost", "127.0.0.1"}, Secrets: []Secret{
		{Name: "LOCAL_KEY", Placeholder: "proxymanagedLOCALKEY0000", Hosts: []string{"localhost:9000", "127.0.0.1:9001"}, Headers: []string{"Authorization"}},
	}})
	env, _ = optInEnv(dir, cfgPath)
	for _, kv := range env {
		if kv[0] == "NO_PROXY" && kv[1] != "localhost,127.0.0.1" {
			t.Errorf("loopback: NO_PROXY = %q", kv[1])
		}
	}

	// No secret bound there: the default stays whole.
	writeConfigT(t, cfgPath, Config{Store: "dir:" + dir, Secrets: []Secret{
		{Name: "EXAMPLE_KEY", Placeholder: "proxymanagedEXAMPLEKEY00", Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"}},
	}})
	env, _ = optInEnv(dir, cfgPath)
	for _, kv := range env {
		if kv[0] == "NO_PROXY" && kv[1] != strings.Join(defaultNoProxy, ",") {
			t.Errorf("NO_PROXY = %q, want the default", kv[1])
		}
	}
}

// Real clients, configured only by what env prints, reach a bound host
// that a no_proxy entry would have sent direct: through the proxy, with
// the value swapped in. Direct, the test host doesn't even resolve.
func TestEndToEndNoProxyBoundHost(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	e := newTestEnv(t)
	raw, err := decodeConfig(mustRead(t, e.cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	raw.NoProxy = []string{"localhost", "proxytest.invalid", ".proxytest.invalid", "unrelated.example"}
	writeConfigT(t, e.cfgPath, *raw)
	optIn := e.optIn(t)
	if !slices.Contains(optIn, "NO_PROXY=localhost,unrelated.example") {
		t.Fatalf("env: %q", optIn)
	}
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, optIn...)
	url := "https://" + apiHost + "/echo"
	for _, cmd := range [][]string{
		{"/usr/bin/curl", "-sS", "--max-time", "10", "-H", "Authorization: Bearer " + ph, url},
		{"python3", "-I", "-c", `import os,urllib.request as u;r=u.urlopen(u.Request("` + url + `",headers={"Authorization":"Bearer "+os.environ["TEST_KEY"]}),timeout=10);print(r.read().decode())`},
	} {
		t.Run(filepath.Base(cmd[0]), func(t *testing.T) {
			if _, err := exec.LookPath(cmd[0]); err != nil {
				t.Skipf("%s not installed", cmd[0])
			}
			if cmd[0] == "python3" {
				skipLibreSSLPython(t)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
			c.Env = env
			out, err := c.CombinedOutput()
			if strings.Contains(string(out), realVal) {
				t.Fatal("client output holds the real value")
			}
			if err != nil || !strings.Contains(string(out), "real=yes") {
				t.Fatalf("err=%v\n%s", err, out)
			}
		})
	}
}

// add says which no_proxy entries env leaves out for the new key, at the
// end of its output, where an agent reading the tail sees it.
func TestAddNoProxyNote(t *testing.T) {
	f := newAddFixture(t)
	must(t, os.WriteFile(f.cfgPath, []byte(`{"store": "dir:`+f.storeDir+`", "no_proxy": ["localhost", "anthropic.com", ".anthropic.com"], "secrets": []}`), 0o600))
	out, _, _, err := f.run(t, "sk-ant-api03-"+"abcdefghijklmnopqrstuvwxyz", false, "-host", "api.anthropic.com", "-header", "x-api-key", "ANTHROPIC_API_KEY")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "note: no_proxy") || !strings.Contains(last, "anthropic.com, .anthropic.com") ||
		!strings.Contains(last, "secret-proxy env leaves them out") {
		t.Errorf("no note at the end:\n%s", out)
	}

	out, _, _, err = f.run(t, "abcdefghijklmnopqrstuvwxyz0123", false, "-host", "api.example.com", "EXAMPLE_KEY")
	if err != nil || strings.Contains(out, "no_proxy") {
		t.Errorf("note for an unlisted host (err %v):\n%s", err, out)
	}
	// A second key on the host: env already left those entries out.
	out, _, _, err = f.run(t, "sk-ant-admin01-"+"abcdefghijklmnopqrstuvwxyz", false, "-host", "api.anthropic.com", "-header", "x-api-key", "ANTHROPIC_ADMIN_KEY")
	if err != nil || strings.Contains(out, "no_proxy") {
		t.Errorf("note again for a host env already proxies (err %v):\n%s", err, out)
	}
	// Loopback: no entry dropped; how such a key works instead.
	out, _, _, err = f.run(t, "abcdefghijklmnopqrstuvwxyz0123", false, "-host", "localhost:9000", "LOCAL_KEY")
	if err != nil || strings.Contains(out, "no_proxy") || !strings.Contains(out, "note: localhost:9000 is loopback") {
		t.Errorf("loopback (err %v):\n%s", err, out)
	}
}

// doctor fails a shell whose NO_PROXY still sends a bound host direct:
// one opted in before the binding, or set by something else.
func TestDoctorNoProxyBoundHost(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	var env []string
	for _, kv := range optedIn(t, state, e.cfgPath, "PATH=/usr/bin") {
		if !strings.HasPrefix(kv, "NO_PROXY=") {
			env = append(env, kv)
		}
	}
	env = append(env, "NO_PROXY=localhost,.proxytest.invalid")
	f := newFakeSys(t, "darwin", env...)
	f.probeProxy = proxyAnswers
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	out := f.out.String()
	// Host capture, if on, would still catch TEST_KEY's host: a warning.
	for _, want := range []string{
		"⚠️ this shell's NO_PROXY lists .proxytest.invalid, so " + apiHost + " goes around the proxy",
		"(unless host capture is on, which catches it)", `eval "$(`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "no_proxy lists") {
		t.Errorf("flags no_proxy, which env set right:\n%s", out)
	}

	// Where doctor can tell: capture off fails, on warns.
	for on, want := range map[bool]string{false: "❌ this shell's NO_PROXY lists", true: "host capture is on and catches it"} {
		f = newFakeSys(t, "darwin", env...)
		f.probeProxy = proxyAnswers
		f.hostCaptured = func(uid int) (bool, bool) { return on && uid == f.uid, true }
		_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
		if out := f.out.String(); !strings.Contains(out, want) {
			t.Errorf("capture on=%v: missing %q:\n%s", on, want, out)
		}
	}

	// explicit_only: capture leaves it alone, so nothing swaps it.
	e.editConfig(t, func(c *Config) {
		c.secret("TEST_KEY").ExplicitOnly = true
		c.NoProxy = []string{"localhost", ".proxytest.invalid"}
	})
	f = newFakeSys(t, "darwin", env...)
	f.probeProxy = proxyAnswers
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	out = f.out.String()
	for _, want := range []string{
		"❌ this shell's NO_PROXY lists .proxytest.invalid, so " + apiHost + " goes around the proxy",
		"✅ no_proxy: env leaves out .proxytest.invalid (for TEST_KEY, OTHER_KEY)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("explicit_only: missing %q:\n%s", want, out)
		}
	}
}
