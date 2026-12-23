package app

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// sandboxOnly marks TEST_KEY sandbox-only and grants it to sandbox s1.
// It returns s1's client.
func sandboxOnly(t *testing.T, e *testEnv) *http.Client {
	t.Helper()
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	e.editConfig(t, func(c *Config) { c.Secrets[0].SandboxOnly = true })
	return c
}

// upstreamOnly is a host client that trusts the upstream's CA and not
// the proxy's: it gets through only if the proxy tunnels untouched.
func (e *testEnv) upstreamOnly() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(e.proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true,
	}}
}

// A sandbox-only secret's hosts are tunneled, never decrypted, for the
// host's clients (a host program holding an older CA, or no CA variables
// at all, still reaches them), while the sandbox that lists it still
// gets it swapped.
func TestSandboxOnlyHostTunnels(t *testing.T) {
	e := newTestEnv(t)
	sbc := sandboxOnly(t, e)

	for _, host := range []string{apiHost, "a.wild.proxytest.invalid"} {
		st, body, err := sdo(t, e.upstreamOnly(), "GET", "https://"+host+"/echo", map[string]string{"Authorization": "Bearer " + ph})
		if err != nil || st != 200 || !strings.Contains(body, "real=no") || !strings.Contains(body, "auth=Bearer "+ph) {
			t.Fatalf("host client toward %s: %d %v %q (want an untouched tunnel)", host, st, err, body)
		}
		e.expectAccess(t, func(a access) bool {
			return a.Sandbox == "host" && a.Host == host+":443" && a.Method == http.MethodConnect && a.Verdict == verdictPassthrough
		})
	}

	st, body, err := sdo(t, sbc, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph})
	if err != nil || st != 200 || !strings.Contains(body, "real=yes") || strings.Contains(body, realVal) {
		t.Fatalf("sandbox: %d %v %q (want swapped)", st, err, body)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "s1" && a.Verdict == verdictSwapped && slices.Equal(a.Secrets, []string{"TEST_KEY"})
	})

	// The host's own secrets still swap (the echo comes back scrubbed).
	st, _, err = sdo(t, e.client(), "GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph2})
	if err != nil || st != 200 {
		t.Fatalf("host secret: %d %v", st, err)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "host" && a.Verdict == verdictSwapped && slices.Equal(a.Secrets, []string{"OTHER_KEY"})
	})
	if !slices.ContainsFunc(e.allSeen(), func(s seenReq) bool { return s.auth == "Bearer "+real2 }) {
		t.Error("OTHER_KEY's real value never reached its host")
	}
}

// When a secret the host may use shares a host with a sandbox-only one,
// the host's connection is intercepted for the former, and the
// sandbox-only placeholder is refused, not swapped.
func TestSandboxOnlyPlaceholderRefusedForHost(t *testing.T) {
	e := newTestEnv(t)
	sandboxOnly(t, e)
	e.editConfig(t, func(c *Config) { c.Secrets[1].Hosts = append(c.Secrets[1].Hosts, apiHost) })
	resp, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "sandbox-only") {
		t.Fatalf("host sent a sandbox-only placeholder: %d %q", resp.StatusCode, body)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "host" && a.Verdict == verdictBlocked && a.Reason == "TEST_KEY is sandbox-only"
	})
}

// env leaves a sandbox-only placeholder out of host shells; the
// sandbox's env file still has it.
func TestSandboxOnlyEnv(t *testing.T) {
	e := newTestEnv(t)
	sandboxOnly(t, e)
	env, err := optInEnv(e.proxyCA.Dir, e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range env {
		if kv[0] == "TEST_KEY" || kv[1] == ph {
			t.Errorf("host env has the sandbox-only secret: %s", kv[0])
		}
	}
	if !slices.Contains(env, [2]string{"OTHER_KEY", ph2}) {
		t.Errorf("host env lost OTHER_KEY: %v", env)
	}
	var out bytes.Buffer
	if err := sandboxEnvFile(&out, io.Discard, e.proxyCA.Dir, e.cfgPath, "s1"); err != nil || !strings.Contains(out.String(), "TEST_KEY="+ph+"\n") {
		t.Errorf("sandbox env file: %v\n%s", err, out.String())
	}
}

// check and doctor test a sandbox-only secret through a sandbox's socket
// (the host's listener would tunnel the placeholder as-is); with no
// sandbox listing it, doctor warns and doesn't fail.
func TestSandboxOnlyCheckAndDoctor(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	sandboxOnly(t, e)
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	r, err := probe(state, cfg, cfg.secret("TEST_KEY"), 10*time.Second)
	if err != nil || r.status != 200 || r.fromProxy {
		t.Fatalf("probe: %+v %v", r, err)
	}
	e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Verdict == verdictSwapped })

	f := newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath, "PATH=/usr/bin")...)
	f.probeProxy = proxyAnswers
	must(t, os.MkdirAll(filepath.Join(f.home, "Library", "LaunchAgents"), 0o755))
	must(t, os.WriteFile(f.service().path, []byte("plist"), 0o644))
	err = Doctor(state, e.cfgPath, nil, f.SysEnv)
	out := f.out.String()
	if err != nil || strings.Contains(out, "❌") {
		t.Fatalf("doctor: %v\n%s", err, out)
	}
	for _, want := range []string{"TEST_KEY: sandbox-only (s1)", "TEST_KEY: check_url answered 2xx through sandbox s1's socket", "OTHER_KEY: this shell holds its placeholder"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor lacks %q:\n%s", want, out)
		}
	}

	// A shell opened before the flag still holds the placeholder.
	f = newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath, "PATH=/usr/bin", "TEST_KEY="+ph)...)
	f.probeProxy = proxyAnswers
	must(t, os.MkdirAll(filepath.Join(f.home, "Library", "LaunchAgents"), 0o755))
	must(t, os.WriteFile(f.service().path, []byte("plist"), 0o644))
	if err := Doctor(state, e.cfgPath, nil, f.SysEnv); err != nil || !strings.Contains(f.out.String(), "⚠️ TEST_KEY: sandbox-only, but this shell still holds its placeholder") {
		t.Errorf("doctor, old shell: %v\n%s", err, f.out)
	}

	e.editConfig(t, func(c *Config) { c.Sandboxes = nil })
	cfg, _ = loadConfig(e.cfgPath)
	if _, err := probe(state, cfg, cfg.secret("TEST_KEY"), time.Second); !errors.Is(err, errNoSandbox) {
		t.Errorf("probe with no sandbox: %v", err)
	}
	f = newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath, "PATH=/usr/bin")...)
	f.probeProxy = proxyAnswers
	must(t, os.MkdirAll(filepath.Join(f.home, "Library", "LaunchAgents"), 0o755))
	must(t, os.WriteFile(f.service().path, []byte("plist"), 0o644))
	err = Doctor(state, e.cfgPath, nil, f.SysEnv)
	out = f.out.String()
	if err != nil || strings.Contains(out, "❌") || !strings.Contains(out, "⚠️ TEST_KEY: sandbox-only, but no sandbox lists it") {
		t.Fatalf("doctor, no sandbox: %v\n%s", err, out)
	}
	noValue(t, "doctor output", out+f.errOut.String())
}

// Binding a new host to a sandbox-only secret issues the CA again (the
// sandboxes need it) but doesn't warn that host programs must restart:
// they tunnel that host. A host secret's new host still warns.
func TestSandboxOnlyBindDoesNotWarnHost(t *testing.T) {
	e := newTestEnv(t)
	sandboxOnly(t, e)
	before := e.proxyCA.Certificate()
	e.editConfig(t, func(c *Config) { c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, lateHost) })
	if e.proxyCA.Certificate().Equal(before) {
		t.Fatal("CA not issued again for the sandbox-only host")
	}
	const warning = "intercepted on a new host"
	if strings.Contains(e.logBuf.String(), warning) {
		t.Error("warned host programs about a sandbox-only host")
	}
	// The CA doesn't change, but the host's clients now get intercepted
	// on lateHost: one host-usable secret bound there, then the flag off.
	for i, edit := range []func(c *Config){
		func(c *Config) { c.Secrets[1].Hosts = append(c.Secrets[1].Hosts, lateHost) },
		func(c *Config) { c.Secrets[1].Hosts = c.Secrets[1].Hosts[:1]; c.Secrets[0].SandboxOnly = false },
	} {
		n := strings.Count(e.logBuf.String(), warning)
		ca := e.proxyCA.Certificate()
		e.editConfig(t, edit)
		if !e.proxyCA.Certificate().Equal(ca) {
			t.Errorf("edit %d: CA issued again", i)
		}
		if strings.Count(e.logBuf.String(), warning) != n+1 {
			t.Errorf("edit %d: no warning for a host the host's clients now get intercepted on", i)
		}
	}
	// add says the same.
	cfg, _ := loadConfig(e.cfgPath)
	if !newHost(cfg.hostBoundHosts(), []string{"brand-new.proxytest.invalid"}) || newHost(cfg.hostBoundHosts(), []string{lateHost}) {
		t.Error("newHost")
	}
}

// A connection decrypted under an older config, whose host the client
// may no longer be intercepted on, serves its request and closes: the
// next one is a tunnel.
func TestSandboxOnlyFlipClosesInterceptedConnection(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	c := e.client()
	c.Transport.(*http.Transport).DisableKeepAlives = false
	get := func() closedResp {
		t.Helper()
		resp, err := c.Get("https://" + apiHost + "/echo")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return closedResp{resp}
	}
	if resp := get(); resp.Close {
		t.Fatal("intercepted connection closed before the flip")
	}
	e.editConfig(t, func(c *Config) { c.Secrets[0].SandboxOnly = true })
	if resp := get(); !resp.Close {
		t.Error("intercepted connection kept open after the flip")
	}
	get()
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "host" && a.Method == http.MethodConnect && a.Host == apiHost+":443" && a.Event == "open"
	})
}

// list says who may use each secret.
func TestListUsedBy(t *testing.T) {
	e := newTestEnv(t)
	sandboxOnly(t, e)
	s := newFakeSys(t, "darwin")
	if err := List(e.proxyCA.Dir, e.cfgPath, nil, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(s.out.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "USED BY") {
		t.Fatalf("list:\n%s", s.out)
	}
	if f := strings.Fields(lines[1]); f[0] != "TEST_KEY" || f[len(f)-1] != "s1" {
		t.Errorf("TEST_KEY row: %s", lines[1])
	}
	if f := strings.Fields(lines[2]); f[0] != "OTHER_KEY" || f[len(f)-1] != "host" {
		t.Errorf("OTHER_KEY row: %s", lines[2])
	}
}

// Removing the last host warns nobody (it used to: the "invalid"
// stand-in in an empty CA counted as a new name).
func TestRemoveLastHostDoesNotWarn(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) { c.Secrets = nil })
	if strings.Contains(e.logBuf.String(), "intercepted on a new host") {
		t.Error("removing every host warned about a new one")
	}
}

// add -sandbox-only writes the flag, and its next steps are a sandbox's:
// no new terminal, no host restarts.
func TestAddSandboxOnly(t *testing.T) {
	f := newAddFixture(t)
	out, _, _, err := f.run(t, realVal, false, "-sandbox-only", "-host", "api.example.com", "SB_KEY")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil || !cfg.secret("SB_KEY").SandboxOnly || cfg.secret("OLD_KEY").SandboxOnly {
		t.Fatalf("config: %v %+v", err, cfg)
	}
	if !strings.Contains(out, `"secrets" of each sandbox`) || strings.Contains(out, "new terminal") || !strings.Contains(out, "Restart sandboxes") {
		t.Errorf("next steps:\n%s", out)
	}
}

// add's restart step counts the hosts the host's clients are intercepted
// on: a host-usable key on a host only a sandbox-only one had is new to
// them.
func TestAddOnSandboxOnlyHostSaysRestart(t *testing.T) {
	f := newAddFixture(t)
	if _, _, _, err := f.run(t, realVal, false, "-sandbox-only", "-host", "shared.example.com", "SB_KEY"); err != nil {
		t.Fatal(err)
	}
	out, _, _, err := f.run(t, real2, false, "-host", "shared.example.com", "HOST_KEY")
	if err != nil || !strings.Contains(out, "Restart programs") {
		t.Errorf("add on a sandbox-only host: %v\n%s", err, out)
	}
}
