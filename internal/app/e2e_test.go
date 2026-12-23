package app

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
)

// TestEndToEndClients runs real clients through the proxy, configured only
// by the documented environment variables, against the local fake
// upstream. Each must get the real value to the bound host, and see only
// the placeholder in the echo. Missing tools are skipped, not failed.
func TestEndToEndClients(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	e := newTestEnv(t)
	home := t.TempDir()
	url := "https://" + apiHost + "/echo"

	// A clean environment: nothing from the parent shell (which may hold
	// real keys) except PATH, plus exactly what `secret-proxy env` prints.
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + os.TempDir()}, e.optIn(t)...)

	goclient := filepath.Join(t.TempDir(), "goclient")
	if out, err := exec.Command("go", "build", "-o", goclient, "./testdata/goclient").CombinedOutput(); err != nil {
		t.Fatalf("build goclient: %v %s", err, out)
	}

	// uv needs requests in its cache before going offline, resolved for
	// the Python it finds under the test's HOME (the system one, not a
	// uv-managed one from the real HOME), or the offline run can't
	// resolve it.
	uvOK := false
	if _, err := exec.LookPath("uv"); err == nil {
		warm := exec.Command("uv", "run", "--no-project", "--with", "requests", "python", "-c", "import requests")
		warm.Env = append(filterEnv(os.Environ(), "PROXY", "CERT", "BUNDLE"), "HOME="+home, "UV_CACHE_DIR="+uvCacheDir())
		uvOK = warm.Run() == nil
	}

	// macOS's own python3 (LibreSSL) never reads SSL_CERT_FILE: its
	// urllib needs the bundle passed as cafile, and requests reads
	// REQUESTS_CA_BUNDLE (doctor warns about that Python).
	stock := stockPython()
	uvStockOK := false
	if _, err := exec.LookPath("uv"); err == nil && stock != "" {
		warm := exec.Command("uv", "run", "--no-project", "--python", stock, "--with", "requests", "python", "-c", "import requests")
		warm.Env = append(filterEnv(os.Environ(), "PROXY", "CERT", "BUNDLE"), "HOME="+home, "UV_CACHE_DIR="+uvCacheDir())
		uvStockOK = warm.Run() == nil
	}
	urllibGet := `import os,urllib.request as u;r=u.urlopen(u.Request("` + url + `",headers={"Authorization":"Bearer "+os.environ["TEST_KEY"]}),timeout=10);print(r.read().decode())`
	requestsGet := `import os,requests;r=requests.get("` + url + `",headers={"Authorization":"Bearer "+os.environ["TEST_KEY"]},timeout=10);print(r.status_code);print(r.text)`

	gitArgs := []string{"git", "-c", "credential.helper=", "ls-remote", "https://x-access-token:" + ph + "@" + apiHost + "/repo.git"}

	cases := []struct {
		name string
		cmd  []string
		env  []string
		want []string
		skip bool
		// wantErr: the client must fail, with this in its output.
		wantErr string
	}{
		{name: "curl (system)", cmd: []string{"/usr/bin/curl", "-sS", "--max-time", "10", "-H", "Authorization: Bearer " + ph, url}},
		{name: "curl (Homebrew)", cmd: []string{brewCurl(), "-sS", "--max-time", "10", "-H", "Authorization: Bearer " + ph, url}},
		{name: "python urllib (ssl + SSL_CERT_FILE)", cmd: []string{"python3", "-I", "-c", urllibGet}},
		{
			name: "python requests (uv)", skip: !uvOK, env: []string{"UV_OFFLINE=1", "UV_CACHE_DIR=" + uvCacheDir()},
			cmd: []string{"uv", "run", "--no-project", "--with", "requests", "python", "-c", requestsGet},
		},
		{name: "python urllib (macOS stock, cafile from SSL_CERT_FILE)", skip: stock == "", cmd: []string{
			stock, "-I", "-c",
			`import os,ssl,urllib.request as u;c=ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"]);r=u.urlopen(u.Request("` + url + `",headers={"Authorization":"Bearer "+os.environ["TEST_KEY"]}),timeout=10,context=c);print(r.read().decode())`,
		}},
		{
			name: "python urllib (macOS stock ignores SSL_CERT_FILE)", skip: stock == "", wantErr: "CERTIFICATE_VERIFY_FAILED",
			cmd: []string{stock, "-I", "-c", urllibGet},
		},
		{
			name: "python requests (macOS stock, uv)", skip: !uvStockOK, env: []string{"UV_OFFLINE=1", "UV_CACHE_DIR=" + uvCacheDir()},
			cmd: []string{"uv", "run", "--no-project", "--python", stock, "--with", "requests", "python", "-c", requestsGet},
		},
		{name: "node fetch", cmd: []string{
			"node", "-e",
			`fetch("` + url + `",{headers:{Authorization:"Bearer "+process.env.TEST_KEY}}).then(async r=>{console.log(r.status);console.log(await r.text())}).catch(e=>{console.error(e);process.exit(1)})`,
		}},
		{
			name: "git ls-remote (Basic after 401)", cmd: gitArgs, want: []string{"refs/heads/main"},
			env: []string{"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"},
		},
		{name: "go client (gh-style)", cmd: []string{goclient, url}},
		{
			name: "gh api (token scheme)", cmd: []string{"gh", "api", "/user"},
			env: []string{"GH_HOST=" + apiHost, "GH_ENTERPRISE_TOKEN=" + ph, "GH_CONFIG_DIR=" + t.TempDir(), "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skip {
				t.Skip("tool not ready")
			}
			if _, err := exec.LookPath(tc.cmd[0]); err != nil {
				t.Skipf("%s not installed", tc.cmd[0])
			}
			skipClientQuirks(t, tc.cmd[0])
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tc.cmd[0], tc.cmd[1:]...)
			cmd.Env = append(append([]string(nil), env...), tc.env...)
			// Outside the checkout: git there would read this repo (a
			// worktree's .git names a path a container doesn't have).
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			got := string(out)
			if strings.Contains(got, realVal) {
				t.Fatal("client output contains the real value")
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("it worked: this Python now reads SSL_CERT_FILE, so drop doctor's LibreSSL warning (pythonCheck) and its docs/limits.md entry\n%s", got)
				}
				if !strings.Contains(got, tc.wantErr) {
					t.Fatalf("%v, without %q:\n%s", err, tc.wantErr, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			want := tc.want
			if want == nil {
				want = []string{"real=yes", ph}
			}
			for _, w := range want {
				if !strings.Contains(got, w) {
					t.Errorf("output lacks %q:\n%s", w, got)
				}
			}
		})
	}
}

// optIn is what `secret-proxy env` prints for this test's proxy: the
// state dir holds the test bundle (fake upstream CA + proxy CA) as
// bundle.pem, and the config listens where the test proxy does.
func (e *testEnv) optIn(t *testing.T) []string {
	t.Helper()
	state := filepath.Join(t.TempDir(), "state")
	must(t, os.MkdirAll(state, 0o700))
	b, _ := os.ReadFile(e.bundle)
	must(t, os.WriteFile(filepath.Join(state, "bundle.pem"), b, 0o644))
	must(t, os.WriteFile(filepath.Join(state, ca.CertFile), b, 0o644))
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = e.proxyURL.Host
	j, _ := jsonMarshal(cfg)
	cfgPath := filepath.Join(state, "config.json")
	must(t, os.WriteFile(cfgPath, j, 0o600))
	kv, err := optInEnv(state, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range kv {
		out = append(out, p[0]+"="+p[1])
	}
	return out
}

// brewCurl is Homebrew's curl on macOS or Linux (skipped when absent).
func brewCurl() string {
	if runtime.GOOS == "darwin" {
		return "/opt/homebrew/opt/curl/bin/curl"
	}
	return "/home/linuxbrew/.linuxbrew/opt/curl/bin/curl"
}

// stockPython is macOS's own /usr/bin/python3 when it is there and linked
// to LibreSSL (the Command Line Tools' Python every Mac can run), else "".
func stockPython() string {
	if runtime.GOOS != "darwin" || !strings.HasPrefix(pythonSSLOf("/usr/bin/python3"), "LibreSSL") {
		return ""
	}
	return "/usr/bin/python3"
}

// skipLibreSSLPython skips a case that needs Python to read SSL_CERT_FILE
// when the python3 on PATH is linked to LibreSSL, which never reads it
// (doctor warns about such a Python). TestEndToEndClients' "macOS stock"
// cases pin what does and doesn't work there.
func skipLibreSSLPython(t *testing.T) {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		return
	}
	if lib := pythonSSLOf(py); strings.HasPrefix(lib, "LibreSSL") {
		t.Skipf("%s uses %s, which ignores SSL_CERT_FILE; the macOS stock cases cover it", py, lib)
	}
}

func filterEnv(env []string, drop ...string) []string {
	var out []string
outer:
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		for _, d := range drop {
			if strings.Contains(strings.ToUpper(k), d) {
				continue outer
			}
		}
		out = append(out, kv)
	}
	return out
}

func uvCacheDir() string {
	if d := os.Getenv("UV_CACHE_DIR"); d != "" {
		return d
	}
	out, err := exec.Command("uv", "cache", "dir").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// TestEndToEndClientsEnforceCALimits is the stolen-key case: a server
// holding a certificate signed by the proxy CA for a host that is not
// bound. Clients trusting bundle.pem must refuse it, because the CA
// certificate is name-constrained to the bound hosts.
func TestEndToEndClientsEnforceCALimits(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	e := newTestEnv(t)
	var hits atomic.Int32
	e.altUpstream(t, evilHost, multiLeaf(t, e.proxyCA, []string{evilHost}), false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		io.WriteString(w, "reached\n")
	}))
	url := "https://" + evilHost + "/echo"
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "TMPDIR=" + os.TempDir()}, e.optIn(t)...)
	goclient := filepath.Join(t.TempDir(), "goclient")
	if out, err := exec.Command("go", "build", "-o", goclient, "./testdata/goclient").CombinedOutput(); err != nil {
		t.Fatalf("build goclient: %v %s", err, out)
	}
	stock := stockPython()
	for name, cmd := range map[string][]string{
		"curl (system)":   {"/usr/bin/curl", "-sS", "--max-time", "10", url},
		"curl (Homebrew)": {brewCurl(), "-sS", "--max-time", "10", url},
		"python urllib":   {"python3", "-I", "-c", `import urllib.request as u;print(u.urlopen("` + url + `",timeout=10).read().decode())`},
		// It trusts the proxy CA only when handed the bundle (see
		// TestEndToEndClients), so it must refuse for the CA's limits.
		"python urllib (macOS stock, cafile)": {stock, "-I", "-c", `import os,ssl,urllib.request as u;print(u.urlopen("` + url + `",timeout=10,context=ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])).read().decode())`},
		"node fetch":                          {"node", "-e", `fetch("` + url + `").then(async r=>console.log(await r.text())).catch(e=>{console.error(e.cause||e);process.exit(1)})`},
		"go client":                           {goclient, url},
	} {
		t.Run(name, func(t *testing.T) {
			if cmd[0] == "" {
				t.Skip("no macOS stock python3")
			}
			if _, err := exec.LookPath(cmd[0]); err != nil {
				t.Skipf("%s not installed", cmd[0])
			}
			skipClientQuirks(t, cmd[0]) // a LibreSSL python3 would refuse for not trusting the CA at all
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			c := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
			c.Env = env
			out, err := c.CombinedOutput()
			if err == nil || strings.Contains(string(out), "reached") || hits.Load() != 0 {
				t.Fatalf("client accepted a proxy-CA certificate for an unbound host:\n%s", out)
			}
			// Refused for the CA's name constraints, not for any reason.
			if !strings.Contains(string(out), "permitted subtree violation") && !strings.Contains(string(out), "not permitted by any constraint") {
				t.Fatalf("refused, but not for the CA's name constraints:\n%s", out)
			}
			t.Logf("refused: %s", strings.TrimSpace(string(out)))
		})
	}
}

// TestGitPushThroughProxy is the sandbox's git flow for real: clone and
// push over HTTPS through the proxy with only the placeholder, handed to
// git by a credential helper (as `gh auth git-credential` does with
// GH_TOKEN) or written as the URL's username. The fake host runs the
// real git http-backend and accepts only the real value.
func TestGitPushThroughProxy(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	if gitPath() == "" {
		t.Skip("git not installed")
	}
	e := newTestEnv(t)
	e.gitRoot = t.TempDir()
	run := func(dir string, env []string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), realVal) {
			t.Fatal("git output contains the real value")
		}
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	base := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
	}
	run(e.gitRoot, base, "init", "-q", "--bare", "-b", "main", "site.git")
	env := slices.Concat(base, e.optIn(t))

	helper := `!f() { test "$1" = get && echo username=x-access-token && echo "password=$TEST_KEY"; }; f`
	for name, url := range map[string]string{
		"helper, password":   "https://" + apiHost + "/git/site.git",
		"URL, username only": "https://" + ph + "@" + apiHost + "/git/site.git",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			run(dir, env, "-c", "credential.helper="+helper, "clone", "-q", url, "w")
			w := filepath.Join(dir, "w")
			must(t, os.WriteFile(filepath.Join(w, "f"), []byte(name), 0o644))
			run(w, env, "add", "f")
			run(w, env, "commit", "-q", "-m", name)
			run(w, env, "-c", "credential.helper="+helper, "push", "-q", "origin", "HEAD:main")
			head := strings.TrimSpace(run(w, env, "rev-parse", "HEAD"))
			if got := strings.TrimSpace(run(e.gitRoot, base, "--git-dir", "site.git", "rev-parse", "main")); got != head {
				t.Errorf("remote main = %s, want the pushed %s", got, head)
			}
		})
	}
}

// TestEndToEndLocations: real clients put LOC_KEY's placeholder (from
// the environment `env` prints) in a query, a path, a JSON or form body
// and a cookie; the server reads the real value there, and the client's
// output holds only the placeholder.
func TestEndToEndLocations(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	e := newTestEnv(t)
	e.withLocations(t)
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "TMPDIR=" + os.TempDir()}, e.optIn(t)...)
	base := "https://" + apiHost
	curl := `curl -sS --max-time 10 `
	cases := []struct {
		name, script string
		want         string // where the server must have read the real value
	}{
		{"curl query", curl + `"` + base + `/v1?key=$LOC_KEY"`, "query"},
		{"curl path", curl + `"` + base + `/bot$LOC_KEY/sendMessage"`, "path"},
		{"curl json", curl + `-H 'Content-Type: application/json' -d '{"client_secret":"'"$LOC_KEY"'","note":"'"$LOC_KEY"'"}' ` + base + `/oauth/token`, "body"},
		{"curl form", curl + `-d "client_secret=$LOC_KEY" ` + base + `/oauth/token`, "body"},
		{"curl cookie", curl + `-b "session=$LOC_KEY" ` + base + `/me`, "cookie"},
		{"python urllib json", `python3 -I -c 'import json,os,urllib.request as u
b=json.dumps({"client_secret":os.environ["LOC_KEY"]}).encode()
print(u.urlopen(u.Request("` + base + `/oauth/token",data=b,headers={"Content-Type":"application/json"}),timeout=10).read().decode())'`, "body"},
		{"node fetch form", `node -e 'fetch("` + base + `/oauth/token",{method:"POST",body:new URLSearchParams({client_secret:process.env.LOC_KEY})}).then(async r=>console.log(await r.text())).catch(e=>{console.error(e);process.exit(1)})'`, "body"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exec.LookPath(strings.Fields(tc.script)[0]); err != nil {
				t.Skipf("%s not installed", strings.Fields(tc.script)[0])
			}
			skipClientQuirks(t, strings.Fields(tc.script)[0])
			n := e.seenCount()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", tc.script)
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			got := string(out)
			if strings.Contains(got, realLoc) {
				t.Fatal("client output contains the real value")
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			if !strings.Contains(got, phLoc) {
				t.Errorf("the echo lacks the placeholder:\n%s", got)
			}
			seen := e.allSeen()
			if len(seen) != n+1 {
				t.Fatalf("upstream hits %d", len(seen)-n)
			}
			s := seen[n]
			at := map[string]string{"query": s.query, "path": s.path, "body": s.body, "cookie": s.header.Get("Cookie")}[tc.want]
			if !strings.Contains(at, realLoc) {
				t.Errorf("server's %s lacks the real value: %q", tc.want, at)
			}
			if strings.Contains(s.body, `"note"`) && !strings.Contains(s.body, `"note":"`+phLoc+`"`) {
				t.Errorf("an undeclared body field was swapped: %s", s.body)
			}
		})
	}
}
