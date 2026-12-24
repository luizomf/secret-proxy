package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
)

// lateHost is bound only after a client started (see bindLate).
const lateHost = "other.proxytest.invalid"

// bindLate binds lateHost to TEST_KEY and lets the proxy reload, which
// issues the CA again. It returns the CA certificate from before.
func bindLate(t *testing.T, e *testEnv) *x509.Certificate {
	t.Helper()
	before := e.proxyCA.Certificate()
	cfg, _ := loadConfig(e.cfgPath)
	cfg.Secrets[0].Hosts = append(cfg.Secrets[0].Hosts, lateHost)
	e.bound[lateHost] = true
	b, _ := jsonMarshal(cfg)
	must(t, os.WriteFile(e.cfgPath, b, 0o644))
	future := e.proxy.cfgMod.Add(time.Second)
	must(t, os.Chtimes(e.cfgPath, future, future))
	e.proxy.config()
	if e.proxyCA.Certificate().Equal(before) {
		t.Fatal("CA not issued again for the new host")
	}
	return before
}

func lastFailed(t *testing.T, e *testEnv, host string) access {
	t.Helper()
	return e.expectAccess(t, func(a access) bool { return a.Host == host+":443" && a.Verdict == verdictFailed })
}

// TestStaleCAClientIsNamed is the 2026-12-10 outage: a client that loaded
// the CA before a host was bound rejects the proxy's leaf for it. The
// access log must point at the restart, not only at bundle.pem.
func TestStaleCAClientIsNamed(t *testing.T) {
	e := newTestEnv(t)
	old := bindLate(t, e)
	if !strings.Contains(e.logBuf.String(), "intercepted on a new host") {
		t.Error("the proxy's log doesn't warn about the new host")
	}

	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	pool.AddCert(old)
	stale := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(e.proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true,
	}}
	resp, err := stale.Get("https://" + lateHost + "/echo")
	if err == nil {
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "not authorized to sign for this name") {
		t.Fatalf("stale client: want a name-constraint error, got %v", err)
	}
	line := lastFailed(t, e, lateHost)
	if r := line.Reason; !strings.Contains(r, "started before this host was bound") || !strings.Contains(r, "doctor") {
		t.Errorf("access reason %q doesn't name the stale CA", r)
	}
	// Which program, and which of the ones of that name.
	if line.Program != me(t) || line.PID != os.Getpid() {
		t.Errorf("the failed handshake's program is %q, pid %d; want %q, %d", line.Program, line.PID, me(t), os.Getpid())
	}

	// A client started now trusts the new certificate.
	_, body := e.do("GET", "https://"+lateHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if !strings.Contains(body, "real=yes") {
		t.Errorf("fresh client: %q", body)
	}
}

// TestEndToEndStaleCANode: Node (OpenSSL) holding the old CA fails with
// the outage's error and the access log names the cause; Node started
// after the reissue works.
func TestEndToEndStaleCANode(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	skipNodeWithoutEnvProxy(t)
	e := newTestEnv(t)
	staleEnv := e.optIn(t) // bundle.pem with the CA as issued before bindLate
	bindLate(t, e)
	var pems []byte
	for _, c := range []*x509.Certificate{e.upCA.Certificate(), e.proxyCA.Certificate()} {
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	must(t, os.WriteFile(e.bundle, pems, 0o644))
	freshEnv := e.optIn(t)

	script := `fetch("https://` + lateHost + `/echo").then(async r=>console.log(r.status)).catch(e=>{console.log("ERR", (e.cause||e).message);process.exit(1)})`
	run := func(env []string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "node", "-e", script)
		c.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, env...)
		out, err := c.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	out, err := run(staleEnv)
	if err == nil || !strings.Contains(out, "permitted subtree violation") {
		t.Fatalf("stale node: want permitted subtree violation, got %v %q", err, out)
	}
	if r := lastFailed(t, e, lateHost).Reason; !strings.Contains(r, "started before this host was bound") {
		t.Errorf("access reason %q doesn't name the stale CA", r)
	}
	if out, err := run(freshEnv); err != nil || out != "200" {
		t.Fatalf("fresh node: %v %q", err, out)
	}
}

func TestDoctorListsStaleClients(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	issued := time.Date(2026, 12, 10, 15, 18, 0, 0, time.Local)
	must(t, os.Chtimes(filepath.Join(state, ca.CertFile), issued, issued))
	clients := []caClient{
		{pid: 101, name: "node", start: issued.Add(-3 * time.Hour)},
		{pid: 102, name: "zsh", start: issued.Add(-3 * time.Hour)},
		{pid: 103, name: "python3", start: issued.Add(time.Hour)},
		{pid: 104, name: "tmux", start: issued.Add(-time.Hour)},
		{pid: 105, name: "node", start: issued},                         // same second as the issue
		{pid: 106, name: "", start: issued.Add(-time.Hour)},             // gone before ps named it
		{pid: 107, name: "secret-proxy", start: issued.Add(-time.Hour)}, // serve, from an opted-in shell
	}
	issued = issued.Add(400 * time.Millisecond) // mtime has nanoseconds, start times don't
	must(t, os.Chtimes(filepath.Join(state, ca.CertFile), issued, issued))
	f := newFakeSys(t, "linux", optedIn(t, state, e.cfgPath)...)
	var asked string
	f.caClients = func(bundle string) ([]caClient, error) { asked = bundle; return clients, nil }
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	out := f.out.String()
	if asked != filepath.Join(state, "bundle.pem") {
		t.Errorf("asked for clients of %q", asked)
	}
	line := ""
	for l := range strings.SplitSeq(out, "\n") {
		if strings.Contains(l, "started before the CA") {
			line = l
		}
	}
	if !strings.HasPrefix(line, "⚠️ 1 program(s)") || !strings.Contains(line, "node (pid 101, since 12-10 12:18)") ||
		!strings.Contains(line, "fix: restart those that do") {
		t.Fatalf("no stale line for node:\n%s", out)
	}
	for _, not := range []string{"pid 102", "pid 103", "pid 104", "pid 105", "pid 106", "pid 107"} {
		if strings.Contains(line, not) {
			t.Errorf("listed %s:\n%s", not, line)
		}
	}
	noValue(t, "doctor output", out)

	f = newFakeSys(t, "linux", optedIn(t, state, e.cfgPath)...)
	f.caClients = func(string) ([]caClient, error) { return []caClient{clients[2], clients[6]}, nil }
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	if !strings.Contains(f.out.String(), "holds a CA older than ca.pem") {
		t.Errorf("want the all-clear line:\n%s", f.out.String())
	}
}

func TestProcClients(t *testing.T) {
	root, bundle := t.TempDir(), "/home/u/.local/state/secret-proxy/bundle.pem"
	must(t, os.WriteFile(filepath.Join(root, "stat"), []byte("cpu  1 2 3\nbtime 1765360000\nprocesses 9\n"), 0o644))
	proc := func(pid, comm string, startTicks int, env ...string) {
		d := filepath.Join(root, pid)
		must(t, os.MkdirAll(d, 0o755))
		must(t, os.WriteFile(filepath.Join(d, "environ"), []byte(strings.Join(env, "\x00")+"\x00"), 0o600))
		// 19 fields after the name, then the start time (field 22).
		stat := fmt.Sprintf("%s (%s) S %s %d 0 0", pid, comm, strings.Repeat("0 ", 18), startTicks)
		must(t, os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644))
		must(t, os.WriteFile(filepath.Join(d, "comm"), []byte(comm+"\n"), 0o644))
	}
	proc("10", "Main) Thread", 4500, "PATH=/bin", "NODE_EXTRA_CA_CERTS="+bundle)
	must(t, os.Symlink("/usr/bin/node", filepath.Join(root, "10", "exe")))
	proc("11", "python3", 100, "SSL_CERT_FILE="+bundle+".old")                   // another file
	proc("12", "curl", 100, "NOT_A_CA_VAR="+bundle)                              // not a CA variable
	proc("13", "uv", 200, "REQUESTS_CA_BUNDLE="+bundle, "X=NODE_EXTRA_CA_CERTS") // comm fallback
	must(t, os.MkdirAll(filepath.Join(root, "self"), 0o755))

	got, err := procClients(root, bundle)
	if err != nil {
		t.Fatal(err)
	}
	boot := time.Unix(1765360000, 0)
	want := map[int]caClient{
		10: {pid: 10, name: "node", start: boot.Add(45 * time.Second)},
		13: {pid: 13, name: "uv", start: boot.Add(2 * time.Second)},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for _, c := range got {
		if w := want[c.pid]; c.name != w.name || !c.start.Equal(w.start) {
			t.Errorf("pid %d: got %+v, want %+v", c.pid, c, w)
		}
	}
}

func TestParsePS(t *testing.T) {
	bundle := "/Users/u/Library/Application Support/secret-proxy/bundle.pem"
	withEnv := strings.Join([]string{
		"  501 Thu Dec 10 12:44:02 2026     node /x/wiki.js app PATH=/bin NODE_EXTRA_CA_CERTS=" + bundle + " HOME=/Users/u",
		"  502 Thu Dec  3 08:01:09 2026     /bin/zsh -l SSL_CERT_FILE=" + bundle,
		"  503 Thu Dec 10 12:44:02 2026     python3 x.py SSL_CERT_FILE=" + bundle + ".bak",
		"  504 Thu Dec 10 12:44:02 2026     python3 y.py OTHER_SSL_CERT_FILE=" + bundle,
		"  505 Thu Dec  3 08:01:09 2026     -zsh SSL_CERT_FILE=" + bundle,
		"garbage",
	}, "\n")
	names := "  501 /opt/homebrew/bin/node\n  502 /bin/zsh\n  503 python3\n  504 python3\n  505 -zsh\n"
	got := parsePS([]byte(withEnv), []byte(names), bundle, time.UTC)
	if len(got) != 3 || got[2].name != "zsh" {
		t.Fatalf("got %+v", got)
	}
	if got[0].pid != 501 || got[0].name != "node" || !got[0].start.Equal(time.Date(2026, 12, 10, 12, 44, 2, 0, time.UTC)) {
		t.Errorf("node: %+v", got[0])
	}
	if got[1].pid != 502 || got[1].name != "zsh" || got[1].start.Day() != 3 {
		t.Errorf("zsh: %+v", got[1])
	}
}

// TestCAIssueKeepsTime: add issues the CA in its own process; the running
// proxy then takes that certificate instead of issuing another, so
// ca.pem's time stays the time of the change. Narrowing logs no warning.
func TestCAIssueKeepsTime(t *testing.T) {
	e := newTestEnv(t)
	cfg, _ := loadConfig(e.cfgPath)
	cfg.Secrets[0].Hosts = append(cfg.Secrets[0].Hosts, lateHost)
	cli, err := ca.LoadOrCreate(e.proxyCA.Dir) // what add's refreshCA does
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := cli.LimitTo(cfg.boundHosts()); err != nil || !changed {
		t.Fatalf("cli limitTo: %v %v", changed, err)
	}
	caPath := filepath.Join(e.proxyCA.Dir, ca.CertFile)
	past := time.Now().Add(-time.Hour)
	must(t, os.Chtimes(caPath, past, past))
	b, _ := jsonMarshal(cfg)
	must(t, os.WriteFile(e.cfgPath, b, 0o644))
	future := e.proxy.cfgMod.Add(time.Second)
	must(t, os.Chtimes(e.cfgPath, future, future))
	e.proxy.config()
	if fi, _ := os.Stat(caPath); !fi.ModTime().Equal(past) {
		t.Error("the proxy wrote ca.pem again for limits add already issued")
	}
	if !e.proxyCA.Certificate().Equal(cli.Certificate()) {
		t.Error("the proxy didn't take the certificate add issued")
	}
	if !strings.Contains(e.logBuf.String(), "intercepted on a new host") {
		t.Error("no warning for a wider CA")
	}

	// Narrowing: old programs hold a wider CA, nothing breaks.
	n := strings.Count(e.logBuf.String(), "intercepted on a new host")
	cfg.Secrets[0].Hosts = cfg.Secrets[0].Hosts[:len(cfg.Secrets[0].Hosts)-1]
	b, _ = jsonMarshal(cfg)
	must(t, os.WriteFile(e.cfgPath, b, 0o644))
	future = future.Add(time.Second)
	must(t, os.Chtimes(e.cfgPath, future, future))
	e.proxy.config()
	if strings.Count(e.logBuf.String(), "intercepted on a new host") != n {
		t.Error("warned on a narrower CA")
	}
}
