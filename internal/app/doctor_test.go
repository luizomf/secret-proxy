package app

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

// noValue fails if out holds a real test value or a distinctive piece
// of one.
func noValue(t *testing.T, where, out string) {
	t.Helper()
	for _, v := range []string{realVal, real2, "REALSECRET", "REALOTHER", "9999999999"} {
		if strings.Contains(out, v) {
			t.Errorf("%s holds a real value (%q):\n%s", where, v, out)
		}
	}
}

// fakeSys is a SysEnv for tests: a temp HOME, a given environment, and a
// service manager that only records. Nothing reaches launchd, systemd,
// the real home or the network unless a test says so.
type fakeSys struct {
	SysEnv
	calls       *[]string
	out, errOut *bytes.Buffer
}

func newFakeSys(t *testing.T, goos string, environ ...string) *fakeSys {
	t.Helper()
	f := &fakeSys{calls: &[]string{}, out: &bytes.Buffer{}, errOut: &bytes.Buffer{}}
	f.SysEnv = SysEnv{
		goos: goos, home: t.TempDir(), uid: 4242, environ: environ,
		in: bufio.NewReader(strings.NewReader("")), out: f.out, err: f.errOut,
		newStore:   store.New,
		probeProxy: func(string, string) error { return errors.New("nothing answers") },
	}
	// launchd: after a bootout the job is gone until the next bootstrap.
	gone := false
	f.svc = func(name string, args ...string) error {
		*f.calls = append(*f.calls, name+" "+strings.Join(args, " "))
		switch {
		case name == "launchctl" && args[0] == "bootout":
			gone = true
		case name == "launchctl" && args[0] == "bootstrap":
			gone = false
		case name == "launchctl" && args[0] == "print" && gone:
			return errors.New("could not find service")
		}
		return nil
	}
	return f
}

// doctorEnv is a testEnv whose config has a listen address (its own
// proxy, never the real one on 3128) and a check_url, with the CA files
// doctor expects in the state dir.
func doctorEnv(t *testing.T, checkPath string) (e *testEnv, state string) {
	t.Helper()
	e = newTestEnv(t)
	state = filepath.Join(e.dir, "state")
	if _, err := ca.WriteBundle(state, nil); err != nil {
		t.Fatal(err)
	}
	var c Config
	b, err := os.ReadFile(e.cfgPath)
	must(t, err)
	must(t, json.Unmarshal(b, &c))
	c.Listen = e.proxyURL.Host
	c.Secrets[0].CheckURL = "https://" + apiHost + checkPath
	b, err = json.Marshal(c)
	must(t, err)
	must(t, os.WriteFile(e.cfgPath, b, 0o600))
	later := time.Now().Add(time.Second)
	must(t, os.Chtimes(e.cfgPath, later, later)) // the proxy reloads on a new mtime
	return e, state
}

// optedIn is the environment `env` would give a shell.
func optedIn(t *testing.T, state, cfgPath string, extra ...string) []string {
	t.Helper()
	env, err := optInEnv(state, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, kv := range env {
		out = append(out, kv[0]+"="+kv[1])
	}
	return append(out, extra...)
}

func TestDoctorAllGood(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	f := newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath, "PATH=/usr/bin")...)
	f.probeProxy = proxyAnswers // the test proxy, for real
	must(t, os.MkdirAll(filepath.Join(f.home, "Library", "LaunchAgents"), 0o755))
	must(t, os.WriteFile(f.service().path, []byte(plistFor("/bin/sp", f.service().log, []string{"-state", state, "-config", e.cfgPath})), 0o644))

	err := Doctor(state, e.cfgPath, nil, f.SysEnv)
	out := f.out.String()
	if err != nil || strings.Contains(out, "❌") || strings.Contains(out, "⚠️") || !strings.Contains(out, "All good.") {
		t.Fatalf("err=%v\n%s", err, out)
	}
	for _, want := range []string{
		"proxy answers on", "TEST_KEY: value stored", "TEST_KEY: this shell holds its placeholder",
		"TEST_KEY: check_url answered 2xx", "no real value in this shell's environment", "LaunchAgent local.secret-proxy loaded",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	noValue(t, "doctor output", out+f.errOut.String())
	if got := strings.Join(*f.calls, "\n"); got != "launchctl print gui/4242/local.secret-proxy" {
		t.Errorf("service calls:\n%s", got)
	}
}

func TestDoctorFindsProblems(t *testing.T) {
	e, state := doctorEnv(t, "/repo.git/info/refs") // 401 unless Basic with the value
	// The real values exported by mistake: under its own name, and
	// inside another variable. The shell is otherwise not opted in.
	f := newFakeSys(t, "darwin", "TEST_KEY="+realVal, "SOME_HEADER=Bearer "+real2, "PATH=/usr/bin")
	f.probeProxy = proxyAnswers
	err := Doctor(state, e.cfgPath, nil, f.SysEnv)
	out := f.out.String()
	if !errors.Is(err, ErrDoctorFailed) {
		t.Fatalf("err=%v\n%s", err, out)
	}
	for _, want := range []string{
		"❌ LaunchAgent local.secret-proxy not installed; fix: secret-proxy -state",
		"setup -service\n",
		"this shell isn't opted in: HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy",
		`fix: eval "$(secret-proxy -state`,
		"TEST_KEY: this shell holds the REAL value",
		"OTHER_KEY: not set in this shell",
		"TEST_KEY: check_url got 401 from the API: the stored value is wrong or revoked; fix: secret-proxy -state",
		"set TEST_KEY",
		"TEST_KEY (holds TEST_KEY), SOME_HEADER (holds OTHER_KEY)",
		"grep -Hn -e TEST_KEY -e SOME_HEADER ~/.zshrc ~/.bashrc ~/.profile 2>/dev/null | cut -d: -f1,2)",
		"(grep -Hn -e TEST_KEY ~/.zshrc ~/.bashrc ~/.profile 2>/dev/null | cut -d: -f1,2)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, "❌") && !strings.Contains(l, "; fix: ") {
			t.Errorf("no fix on: %s", l)
		}
	}
	noValue(t, "doctor output", out+f.errOut.String())

	// A missing value; a store that can't be read (locked Keychain).
	os.Remove(filepath.Join(e.storeDir, "OTHER_KEY"))
	f = newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath)...)
	f.probeProxy = proxyAnswers
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	if out := f.out.String(); !strings.Contains(out, "❌ OTHER_KEY: no value stored; fix: secret-proxy -state") {
		t.Errorf("missing value not reported:\n%s", out)
	}
	f = newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath)...)
	f.newStore = func(string) (store.Store, error) { return lockedStore{}, nil }
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	if out := f.out.String(); !strings.Contains(out, "TEST_KEY: can't read the store: locked") || strings.Contains(out, "✅ TEST_KEY: value stored") ||
		!strings.Contains(out, "proxy on "+e.proxyURL.Host+": nothing answers") || !strings.Contains(out, "check_url not tried") {
		t.Errorf("locked store or dead proxy not reported:\n%s", out)
	}
}

func TestDoctorNoConfig(t *testing.T) {
	f := newFakeSys(t, "darwin")
	dir := t.TempDir()
	err := Doctor(dir, filepath.Join(dir, "config.json"), nil, f.SysEnv)
	if !errors.Is(err, ErrDoctorFailed) || !strings.Contains(f.out.String(), "no config at") || !strings.Contains(f.out.String(), "setup") {
		t.Errorf("err=%v\n%s", err, f.out)
	}
	if len(*f.calls) != 0 {
		t.Errorf("service calls without a config: %v", *f.calls)
	}
}

// systemd-creds: doctor decrypts each file under the name the proxy
// will ask for (here a fake systemd-creds that accepts files whose content
// is "enc:" + that name) and compares as with any other store.
func TestDoctorSystemdCreds(t *testing.T) {
	f := newFakeSys(t, "linux")
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	must(t, os.WriteFile(cfgPath, []byte(`{"listen": "127.0.0.1:1", "store": "systemd-creds", "secrets": [
  {"name": "A_KEY", "placeholder": "proxymanagedAKEY0000", "hosts": ["a.example"], "headers": ["Authorization"]},
  {"name": "B_KEY", "placeholder": "proxymanagedBKEY0000", "hosts": ["b.example"], "headers": ["Authorization"]},
  {"name": "C_KEY", "placeholder": "proxymanagedCKEY0000", "hosts": ["c.example"], "headers": ["Authorization"]}]}`), 0o600))
	cs := store.SystemdCredsStore{Dir: filepath.Join(f.home, "creds"), Decrypt: func(file, id string) (string, error) {
		b, _ := os.ReadFile(file)
		if string(b) != "enc:"+id {
			return "", errors.New("Name in credential doesn't match expectations.") //nolint:revive // error-strings: systemd-creds' own message, verbatim
		}
		return realVal, nil
	}}
	f.newStore = func(string) (store.Store, error) { return cs, nil }
	must(t, os.MkdirAll(cs.Dir, 0o700))
	must(t, os.WriteFile(cs.File("A_KEY"), []byte("enc:secret-proxy_A_KEY"), 0o600))
	must(t, os.WriteFile(cs.File("C_KEY"), []byte("enc:secret-proxy_B_KEY"), 0o600)) // B's file under C's name
	_ = Doctor(dir, cfgPath, nil, f.SysEnv)                                          // the output is what's checked
	out := f.out.String()
	noValue(t, "doctor", out)
	for _, w := range []string{
		"✅ A_KEY: value stored (systemd-creds)", "❌ B_KEY: no value stored; fix: secret-proxy",
		"❌ C_KEY: can't decrypt its credential file", "systemd user unit secret-proxy",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q:\n%s", w, out)
		}
	}
}

// The command doctor prints to find exports must show where, never what:
// run it on rc files that hold the key with and without an '='.
func TestFindLinesShowsNoValue(t *testing.T) {
	home := t.TempDir()
	must(t, os.WriteFile(filepath.Join(home, ".zshrc"), []byte("export PATH=/bin\nexport TEST_KEY="+realVal+"\n# "+realVal+" is TEST_KEY\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(home, ".profile"), []byte("TEST_KEY "+realVal+"\n"), 0o600))
	cmd := exec.Command("/bin/sh", "-c", findLines("TEST_KEY", "ODD'NAME"))
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	out, _ := cmd.CombinedOutput()
	noValue(t, "findLines", string(out))
	if got := strings.ReplaceAll(strings.TrimSpace(string(out)), home, "~"); got != "~/.zshrc:2\n~/.zshrc:3\n~/.profile:1" {
		t.Errorf("output:\n%s", out)
	}
}

// lockedStore fails every read the way a locked Keychain does: not "not
// found", so nothing may treat it as empty.
type lockedStore struct{}

func (lockedStore) Get(string) (string, error) { return "", errors.New("locked") }
func (lockedStore) Set(string, string) error   { return errors.New("locked") }
func (lockedStore) Delete(string) error        { return errors.New("locked") }

// setup and doctor must not take another state's proxy on the same port
// for this one: the proxy names its CA key, and the probe compares it.
func TestProxyAnswersIsOurs(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	if err := proxyAnswers(e.proxyURL.Host, state); err != nil {
		t.Errorf("own proxy: %v", err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if _, err := ca.LoadOrCreate(other); err != nil {
		t.Fatal(err)
	}
	if err := proxyAnswers(e.proxyURL.Host, other); err == nil || !strings.Contains(err.Error(), "another secret-proxy") {
		t.Errorf("another state's proxy: %v", err)
	}
	// A rebound DNS name (a web page's) gets no fingerprint.
	req, _ := http.NewRequest(http.MethodGet, e.proxyURL.String()+"/", nil)
	req.Host = "rebind.example"
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get(ca.IDHeader) != "" {
		t.Error("CA fingerprint sent to a non-local Host")
	}
}

// unitSvc installs unit (plus systemd drop-ins) as goos's service in a
// fresh home and returns that service.
func unitSvc(t *testing.T, goos, unit string, dropins ...string) service {
	t.Helper()
	svc := newFakeSys(t, goos).service()
	must(t, os.MkdirAll(filepath.Dir(svc.path), 0o755))
	must(t, os.WriteFile(svc.path, []byte(unit), 0o644))
	for i, d := range dropins {
		must(t, os.MkdirAll(svc.path+".d", 0o755))
		must(t, os.WriteFile(filepath.Join(svc.path+".d", fmt.Sprintf("%02d.conf", i)), []byte(d), 0o644))
	}
	return svc
}

// The units setup writes give a stop long enough for a renewal and its
// write; an older install's doesn't, and doctor says so. A later change
// to stopWait that outgrows the templates fails here.
func TestStopTimeout(t *testing.T) {
	for _, c := range []struct{ goos, unit string }{
		{"darwin", plistTemplate},
		{"darwin", plistFor("/bin/sp", "/tmp/l", []string{"-state", "/s"})},
		{"linux", unitTemplate},
		{"linux", unitFor("/bin/sp", nil)},
	} {
		d, set, _, err := stopTimeout(unitSvc(t, c.goos, c.unit))
		if err != nil || !set || d < minStopTimeout {
			t.Errorf("%s template gives a stop %v (set %v, err %v), under %v", c.goos, d, set, err, minStopTimeout)
		}
	}
	for v, want := range map[string]time.Duration{
		"45": 45 * time.Second, "45s": 45 * time.Second, "1min 30s": 90 * time.Second,
		"1min30s": 90 * time.Second, "2m": 2 * time.Minute, "1.5min": 90 * time.Second, "500ms": 500 * time.Millisecond,
		"1d": 24 * time.Hour, "2w": 14 * 24 * time.Hour, "100us": 100 * time.Microsecond, "infinity": noLimit, "0": noLimit,
	} {
		if d, ok := systemdSpan(v); !ok || d != want {
			t.Errorf("systemdSpan(%q) = %v, %v; want %v", v, d, ok, want)
		}
	}
	for _, v := range []string{"", "soon", "45 parsecs", "-5", "45s x"} {
		if d, ok := systemdSpan(v); ok {
			t.Errorf("systemdSpan(%q) = %v, want unreadable", v, d)
		}
	}
	for _, c := range []struct {
		unit    string
		dropins []string
		d       time.Duration
		set     bool
	}{
		{"[Service]\nTimeoutSec=10\n", nil, 10 * time.Second, true},
		{"[Service]\nTimeoutStopSec=60\nTimeoutSec=10\n", nil, 10 * time.Second, true}, // the last one wins
		{"[Service]\nTimeoutStopSec = 45\n", nil, 45 * time.Second, true},
		{"[Service]\nTimeoutStopSec=0\n", nil, noLimit, true},
		{"[Service]\nTimeoutStopSec=45\n", []string{"[Service]\nTimeoutStopSec=5\n"}, 5 * time.Second, true},
		{"[Service]\nTimeoutStopSec=5\n", []string{"[Service]\nTimeoutStopSec=\n"}, 5 * time.Second, true}, // an empty one is skipped
		{"[Service]\nRestart=always\n", nil, 0, false},
	} {
		d, set, _, err := stopTimeout(unitSvc(t, "linux", c.unit, c.dropins...))
		if err != nil || d != c.d || set != c.set {
			t.Errorf("%q + %q: %v set %v err %v; want %v set %v", c.unit, c.dropins, d, set, err, c.d, c.set)
		}
	}
	if _, _, _, err := stopTimeout(unitSvc(t, "linux", "[Service]\nTimeoutStopSec=soon\n")); err == nil {
		t.Error("an unreadable value reads as no timeout")
	}
	if d, _, _, err := stopTimeout(unitSvc(t, "darwin", strings.Replace(plistTemplate, "<integer>45</integer>", "<integer>0</integer>", 1))); err != nil || d != noLimit {
		t.Errorf("ExitTimeOut 0: %v %v, want no limit", d, err)
	}

	noTimeout := strings.Replace(plistFor("/bin/sp", "/tmp/l", nil), "\t<key>ExitTimeOut</key>\n\t<integer>45</integer>\n", "", 1)
	if _, set, _, _ := stopTimeout(unitSvc(t, "darwin", noTimeout)); set {
		t.Fatal("the plist without ExitTimeOut still has it")
	}
	doctorOn := func(goos, unit string, dropins ...string) string {
		e, state := doctorEnv(t, "/me")
		f := newFakeSys(t, goos, optedIn(t, state, e.cfgPath)...)
		if goos == "linux" {
			f.systemdDown = func() bool { return false }
		}
		path := f.service().path
		must(t, os.MkdirAll(path+".d", 0o755))
		// The unit of the state doctor checks (doctorEnv's is not the default).
		unit = strings.ReplaceAll(unit, "@STATE@", state)
		must(t, os.WriteFile(path, []byte(unit), 0o644))
		for i, d := range dropins {
			must(t, os.WriteFile(filepath.Join(path+".d", fmt.Sprintf("%02d.conf", i)), []byte(d), 0o644))
		}
		_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
		return f.out.String()
	}
	const warned = "or a stop may kill the proxy while it stores a rotated token"
	plist := func(timeout string) string {
		u := plistFor("/bin/sp", "/tmp/l", []string{"-state", "@STATE@"})
		if timeout == "" {
			return strings.Replace(u, "\t<key>ExitTimeOut</key>\n\t<integer>45</integer>\n", "", 1)
		}
		return strings.Replace(u, "<integer>45</integer>", "<integer>"+timeout+"</integer>", 1)
	}
	unit := func(timeout string) string {
		return strings.Replace(unitFor("/bin/sp", []string{"-state", "@STATE@"}), "TimeoutStopSec=45", timeout, 1)
	}
	for _, c := range []struct {
		goos, unit string
		warn       bool
	}{
		{"darwin", plist(""), true},
		{"darwin", plist("20"), true},
		{"darwin", plist("40"), true}, // half a second short: the held log lines
		{"darwin", plist("45"), false},
		{"linux", unit("TimeoutStopSec=20s"), true},
		{"linux", unit("TimeoutStopSec=40"), true},
		{"linux", unit("TimeoutStopSec=45"), false},
		{"linux", unit(""), false}, // systemd's own default is long enough
		// Another state's unit is that state's business.
		{"darwin", strings.ReplaceAll(plist("20"), "@STATE@", "/elsewhere"), false},
		{"linux", strings.ReplaceAll(unit("TimeoutStopSec=5"), "@STATE@", "/elsewhere"), false},
	} {
		out := doctorOn(c.goos, c.unit)
		if got := strings.Contains(out, warned); got != c.warn {
			t.Errorf("%s: warned %v, want %v:\n%s", c.goos, got, c.warn, out)
		} else if got && (!strings.Contains(out, "⚠️") || !strings.Contains(out, "setup -service")) {
			t.Errorf("%s: the warning lacks its fix:\n%s", c.goos, out)
		} else if got && !strings.Contains(out, "it needs 41 s") { // whole seconds, never fewer than it takes
			t.Errorf("%s: the warning asks for the wrong time:\n%s", c.goos, out)
		}
	}
	// A drop-in that shortens it: setup wouldn't help; the fix names it.
	out := doctorOn("linux", unit("TimeoutStopSec=45"), "[Service]\nTimeoutStopSec=5\n")
	if !strings.Contains(out, warned) || !strings.Contains(out, "fix: edit ~/.config/systemd/user/secret-proxy.service.d/00.conf (TimeoutStopSec=45), then systemctl --user daemon-reload") {
		t.Errorf("a short drop-in:\n%s", out)
	}
}

// serves tells this state's unit from another's, on both managers.
func TestServiceServes(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		write := func(extra []string) service {
			if goos == "darwin" {
				return unitSvc(t, goos, plistFor("/bin/sp", "/tmp/l", extra))
			}
			return unitSvc(t, goos, unitFor("/bin/sp", extra))
		}
		def, other := DefaultState(), "/x/my state"
		if !write(nil).serves(def, defaultConfig()) || write(nil).serves(other, "/x/c.json") {
			t.Errorf("%s: the default unit", goos)
		}
		svc := write([]string{"-state", other, "-config", "/x/c.json"})
		if !svc.serves(other, "/x/c.json") || svc.serves(def, defaultConfig()) || svc.serves("/x/my", "/x/c.json") {
			t.Errorf("%s: a -state unit", goos)
		}
	}
	if !unitSvc(t, "linux", "[Service]\nExecStart=%h/.local/bin/secret-proxy serve\n").serves(DefaultState(), defaultConfig()) {
		t.Error("the hand-installed unit runs the default state")
	}
	// setup spells the default state out when XDG_STATE_HOME is set.
	if !unitSvc(t, "linux", unitFor("/bin/sp", []string{"-state", DefaultState()})).serves(DefaultState(), defaultConfig()) {
		t.Error("the default state's unit with -state spelled out")
	}
	// Hand-written forms of the flag.
	for _, exec := range []string{"/bin/sp -state=/x serve", "/bin/sp --state /x serve", "/bin/sp --state=/x serve", "/bin/sp -state '/x' serve", `/bin/sp "-state" "/x" serve`} {
		svc := unitSvc(t, "linux", "[Service]\nExecStart="+exec+"\n")
		if !svc.serves("/x", "/x/config.json") || svc.serves(DefaultState(), defaultConfig()) {
			t.Errorf("ExecStart=%s: read as another state", exec)
		}
	}
	if got := unitArgs(`"/a b/sp" "-state" "/s \"q\" 100%%" serve`); strings.Join(got, "|") != `/a b/sp|-state|/s "q" 100%|serve` {
		t.Errorf("unitArgs: %q", got)
	}
	// Across a line continuation; %h; the last -state; -statefile isn't it.
	for exec, want := range map[string]string{
		"/bin/sp \\\n  -state /x serve": "/x", "/bin/sp -state %h/st serve": "", "/bin/sp -state /a -state /x serve": "/x",
	} {
		svc := unitSvc(t, "linux", "[Service]\nExecStart="+exec+"\n")
		if want == "" {
			want = filepath.Join(svc.e.home, "st")
		}
		if !svc.serves(want, "/x/config.json") {
			t.Errorf("ExecStart=%q: not read as %s", exec, want)
		}
	}
	if unitSvc(t, "linux", "[Service]\nExecStart=/bin/sp -statefile /x serve\n").serves("/x", "/x/config.json") {
		t.Error("-statefile read as -state")
	}
	// A hand-written plist's forms.
	for _, a := range []string{"<string>-state=/x</string>", "<string>--state</string><string>/x</string>"} {
		svc := unitSvc(t, "darwin", strings.Replace(plistFor("/bin/sp", "/tmp/l", nil), "<string>serve</string>", a+"<string>serve</string>", 1))
		if !svc.serves("/x", "/x/config.json") || svc.serves(DefaultState(), defaultConfig()) {
			t.Errorf("plist %s: read as another state", a)
		}
	}
}

// Commands that wait for a stop outlast the units' stop timeouts;
// queries keep a short bound.
func TestServiceTimeoutCoversStop(t *testing.T) {
	for _, args := range [][]string{
		{"bootout", "gui/1/x"},
		{"bootstrap", "gui/1", "p"},
		{"--user", "restart", "secret-proxy"},
		{"--user", "enable", "--now", "secret-proxy"},
		{"--user", "daemon-reload"},
	} {
		if timeoutFor(args) != serviceTimeout {
			t.Errorf("%v gets the short timeout: a slow stop would cut it off", args)
		}
	}
	for _, args := range [][]string{{"print", "gui/1/x"}, {"--user", "is-active", "secret-proxy"}, {"--user", "show-environment"}} {
		if timeoutFor(args) != queryTimeout {
			t.Errorf("%v gets the long timeout", args)
		}
	}
	for _, c := range []struct{ goos, unit string }{{"darwin", plistTemplate}, {"linux", unitTemplate}} {
		d, _, _, err := stopTimeout(unitSvc(t, c.goos, c.unit))
		if err != nil || serviceTimeout <= d {
			t.Errorf("%s: serviceTimeout %v doesn't outlast the unit's stop %v (%v)", c.goos, serviceTimeout, d, err)
		}
	}
}

// A real value in git's credential helpers for a bound host fails doctor,
// by host and secret name, never the value; a placeholder there
// (gh's helper answering from the environment) passes.
func TestDoctorGitCredential(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	tests := []struct {
		name       string
		user, pass string
		want       string
	}{
		{"nothing stored", "", "", "✅ git's credential helpers answer nothing but placeholders for 2 bound host(s)"},
		{"placeholder", "x-access-token", ph, "✅ git's credential helpers answer nothing but placeholders"},
		{"minted placeholder", "x-access-token", "minted-proxymanagedX-1", "✅ git's credential helpers answer nothing but placeholders"},
		{"real value as password", "x-access-token", realVal, "❌ git's credential helpers hand out the REAL value of TEST_KEY for https://" + apiHost + "; fix: printf"},
		{"real value as username", real2, "x-oauth-basic", "❌ git's credential helpers hand out the REAL value of OTHER_KEY for https://" + apiHost},
		{"something else", "x-access-token", "ghp_" + "someOtherLiveToken", "❌ git's credential helpers hand out a credential for https://" + apiHost + " that isn't a placeholder"},
		{"placeholder username, other password", ph, "ghp_" + "someOtherLiveToken", "❌ git's credential helpers hand out a credential for https://" + apiHost + " that isn't a placeholder"},
		{"real value as a username alone", realVal, "", "❌ git's credential helpers hand out the REAL value of TEST_KEY"},
		{"a plain username alone", "luizomf", "", "✅ git's credential helpers answer nothing but placeholders"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath)...)
			var asked []string
			f.gitCredential = func(h string) (string, string, error) {
				asked = append(asked, h)
				if h == apiHost {
					return tt.user, tt.pass, nil
				}
				return "", "", nil
			}
			_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
			out := f.out.String()
			if !strings.Contains(out, tt.want) {
				t.Errorf("missing %q:\n%s", tt.want, out)
			}
			noValue(t, "doctor output", out)
			// Each host once; the wildcard isn't asked (git has no host for it).
			if got := strings.Join(asked, " "); got != apiHost+" other-bound.proxytest.invalid" {
				t.Errorf("asked %q", got)
			}
		})
	}
	// No git; a helper that hangs: skipped, never green, asked once.
	for _, tc := range []struct {
		err  error
		want string
	}{{exec.ErrNotFound, "➖ git's credential helpers: not asked (no git here)"}, {errors.New("no answer in 5s"), "➖ git's credential helpers: not asked past " + apiHost + " (no answer in 5s)"}} {
		f := newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath)...)
		calls := 0
		f.gitCredential = func(string) (string, string, error) { calls++; return "", "", tc.err }
		_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
		if out := f.out.String(); !strings.Contains(out, tc.want) || strings.Contains(out, "✅ git's") || calls != 1 {
			t.Errorf("%v: asked %d times:\n%s", tc.err, calls, out)
		}
	}

	// Over SSH a Mac's Keychain may be locked: nothing found isn't green.
	f := newFakeSys(t, "darwin", append(optedIn(t, state, e.cfgPath), "SSH_CONNECTION=192.0.2.1 50000 192.0.2.2 22")...)
	f.gitCredential = func(string) (string, string, error) { return "", "", nil }
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	if out := f.out.String(); !strings.Contains(out, "➖ git's credential helpers: nothing but placeholders for 2 bound host(s), but over SSH") {
		t.Errorf("over SSH:\n%s", out)
	}
}

// gitCredentialFill reads git's real helpers (here `store`) and never
// prompts: a host with nothing stored answers "" at once.
func TestGitCredentialFill(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	home := t.TempDir()
	store := filepath.Join(home, "creds")
	must(t, os.WriteFile(store, []byte("https://x-access-token:"+realVal+"@git.proxytest.invalid\n"), 0o600))
	cfg := filepath.Join(home, "gitconfig")
	must(t, os.WriteFile(cfg, []byte("[credential]\n\thelper = store --file="+store+"\n"), 0o600))
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	user, pass, err := gitCredentialFill("git.proxytest.invalid")
	if err != nil || user != "x-access-token" || pass != realVal {
		t.Errorf("stored host: user %q, err %v, password matches: %v", user, err, pass == realVal)
	}
	start := time.Now()
	user, pass, err = gitCredentialFill("none.proxytest.invalid")
	if err != nil || user != "" || pass != "" {
		t.Errorf("empty host: user %q, password set: %v, err %v", user, pass != "", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v: a prompt waited?", d)
	}
}

// doctor's fix for a shell that isn't opted in names setup -rc only for
// the default install: for a state elsewhere, setup -rc leaves the rc
// file alone, so it says to add the line instead.
func TestDoctorEvalFixNamesSetupRcOnlyForDefault(t *testing.T) {
	_, state := doctorEnv(t, "/ok")
	cfgPath := filepath.Join(filepath.Dir(state), "config.json")
	e := newFakeSys(t, "linux")
	for self, want := range map[string]string{
		"secret-proxy":                   "secret-proxy setup -rc adds it to your rc file",
		"secret-proxy -state /elsewhere": "new shells: add that line to your rc file",
	} {
		var b bytes.Buffer
		shellChecks(&report{w: &b}, self, state, cfgPath, &Config{}, e.SysEnv)
		if out := b.String(); !strings.Contains(out, want) {
			t.Errorf("%s:\n%s", self, out)
		}
	}
}

// A python3 linked to LibreSSL (macOS's /usr/bin/python3) never reads
// SSL_CERT_FILE, so its urllib refuses the proxy's certificate in a shell
// that is otherwise opted in: doctor warns, names that python3 and says
// what works instead. One on OpenSSL gets no line.
func TestDoctorWarnsLibreSSLPython(t *testing.T) {
	_, state := doctorEnv(t, "/ok")
	cfgPath := filepath.Join(filepath.Dir(state), "config.json")
	for lib, want := range map[string]string{
		"LibreSSL 2.8.3":           "⚠️ /usr/bin/python3 uses LibreSSL 2.8.3, which ignores SSL_CERT_FILE",
		"OpenSSL 3.5.1 1 Jul 2025": "",
		"":                         "", // couldn't tell (no python3, or a stub)
	} {
		f := newFakeSys(t, "darwin", optedIn(t, state, cfgPath)...)
		f.pythonSSL = func() (string, string) { return "/usr/bin/python3", lib }
		var b bytes.Buffer
		shellChecks(&report{w: &b}, "secret-proxy", state, cfgPath, &Config{}, f.SysEnv)
		out := b.String()
		if want == "" {
			if strings.Contains(out, "python3") {
				t.Errorf("%q: a python3 line:\n%s", lib, out)
			}
			continue
		}
		for _, w := range []string{want, "fix: ", "REQUESTS_CA_BUNDLE", `cafile=os.environ["SSL_CERT_FILE"]`} {
			if !strings.Contains(out, w) {
				t.Errorf("%q: missing %q:\n%s", lib, w, out)
			}
		}
		if strings.Contains(out, "❌") {
			t.Errorf("%q: a warning, not a failure:\n%s", lib, out)
		}
	}
}

// pythonSSLOf takes only a library name and version from python3: never
// a forged line, a value from the environment or terminal escapes (doctor
// prints it), and it gives up on one that hangs, even with a child
// holding its output open.
func TestPythonSSLOf(t *testing.T) {
	t.Setenv("TEST_KEY", realVal)
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		must(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
		return p
	}
	for py, want := range map[string]string{
		script("libressl", `echo "LibreSSL 2.8.3"`):                                   "LibreSSL 2.8.3",
		script("openssl", `echo "OpenSSL 3.5.1 1 Jul 2025"`):                          "OpenSSL 3.5.1 1 Jul 2025",
		script("forged", `printf 'LibreSSL 9.9\n✅ forged TEST_KEY=%s\n' "$TEST_KEY"`): "LibreSSL 9.9",
		script("value", `echo "LibreSSL 9 $TEST_KEY"`):                                "LibreSSL 9", // TEST_KEY never reaches it
		script("escape", `printf 'LibreSSL 9\033[2J\n'`):                              "",
		script("trailer", `echo "LibreSSL 2.8.3 sk-abc123"`):                          "",
		script("junk", `echo "Python 3.9.6"`):                                         "",
		script("fails", `exit 1`):                                                     "",
		script("missing-is-fine", `exec /nonexistent`):                                "",
	} {
		if got := pythonSSLOf(py); got != want {
			t.Errorf("%s: %q, want %q", filepath.Base(py), got, want)
		}
	}
	// Only the hang gets a short deadline: a busy host can take longer
	// than that to run a shell script that only echoes.
	hang := script("hang", `sleep 30 & wait`) // the child keeps stdout open
	old := pythonTimeout
	t.Cleanup(func() { pythonTimeout = old })
	pythonTimeout = 500 * time.Millisecond
	start := time.Now()
	got := pythonSSLOf(hang)
	pythonTimeout = old // the real python3 below gets the default
	if got != "" || time.Since(start) > 5*time.Second {
		t.Errorf("hang: %q after %v", got, time.Since(start))
	}

	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	if got := pythonSSLOf(py); got == "" {
		t.Skipf("%s doesn't say (a stub or an unset shim)", py)
	} else if !tlsVersion.MatchString(got) {
		t.Errorf("%s: %q", py, got)
	}
}

// A node whose fetch ignores HTTPS_PROXY (before 22.21, 23.x) gets a
// warning that names it, says why and gives the fix; 22.21+ and 24+, or no
// node, get no line.
func TestDoctorWarnsOldNode(t *testing.T) {
	_, state := doctorEnv(t, "/ok")
	cfgPath := filepath.Join(filepath.Dir(state), "config.json")
	for v, warn := range map[string]bool{
		"v18.19.1": true, "v22.20.0": true, "v23.11.0": true,
		"v22.21.0": false, "v24.1.0": false, "": false,
	} {
		f := newFakeSys(t, "linux", optedIn(t, state, cfgPath)...)
		f.nodeVersion = func() (string, string) { return "/usr/bin/node", v }
		var b bytes.Buffer
		shellChecks(&report{w: &b}, "secret-proxy", state, cfgPath, &Config{}, f.SysEnv)
		out := b.String()
		if !warn {
			if strings.Contains(out, "node") {
				t.Errorf("%q: a node line:\n%s", v, out)
			}
			continue
		}
		for _, w := range []string{"⚠️ /usr/bin/node is Node " + strings.TrimPrefix(v, "v"), "ignores HTTPS_PROXY", "fix: ", "nvm install 24 && nvm alias default 24", "capture on"} {
			if !strings.Contains(out, w) {
				t.Errorf("%q: missing %q:\n%s", v, w, out)
			}
		}
		if strings.Contains(out, "❌") {
			t.Errorf("%q: a warning, not a failure:\n%s", v, out)
		}
	}
}

// nodeVersionOf takes only a plain version from node: never a forged line,
// a value from the environment or terminal escapes (doctor prints it).
func TestNodeVersionOf(t *testing.T) {
	t.Setenv("TEST_KEY", realVal)
	dir := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for n, want := range map[string]string{
		script("ok", `echo v22.21.0`):                                   "v22.21.0",
		script("forged", `printf 'v18.1.2\n✅ forged %s\n' "$TEST_KEY"`): "v18.1.2",
		script("value", `echo "v18.1.2 $TEST_KEY"`):                     "v18.1.2", // TEST_KEY never reaches it
		script("escape", `printf 'v18.1.2\033[2J\n'`):                   "",
		script("junk", `echo "not node"`):                               "",
		script("fails", `exit 1`):                                       "",
	} {
		if got := nodeVersionOf(n); got != want {
			t.Errorf("%s: %q, want %q", filepath.Base(n), got, want)
		}
	}
}

// With host capture on (Linux), an old node's direct requests are caught,
// so doctor stays quiet; on macOS there is no capture to suggest.
func TestDoctorOldNodeCapture(t *testing.T) {
	_, state := doctorEnv(t, "/ok")
	cfgPath := filepath.Join(filepath.Dir(state), "config.json")
	for _, tc := range []struct {
		goos           string
		on, known      bool
		warn, mentions bool
	}{
		{"linux", true, true, false, false},
		{"linux", false, true, true, true},
		{"linux", false, false, true, true},
		{"darwin", false, false, true, false},
	} {
		f := newFakeSys(t, tc.goos, optedIn(t, state, cfgPath)...)
		f.nodeVersion = func() (string, string) { return "/usr/bin/node", "v18.19.1" }
		f.hostCaptured = func(int) (bool, bool) { return tc.on, tc.known }
		var b bytes.Buffer
		shellChecks(&report{w: &b}, "secret-proxy", state, cfgPath, &Config{}, f.SysEnv)
		out := b.String()
		if got := strings.Contains(out, "Node 18.19.1"); got != tc.warn {
			t.Errorf("%+v: warned %v:\n%s", tc, got, out)
		}
		if got := strings.Contains(out, "capture on"); got != tc.mentions {
			t.Errorf("%+v: mentions capture %v:\n%s", tc, got, out)
		}
	}
}

// The real doctor runs the node check (fakeSys leaves it out).
func TestRealSysChecksNode(t *testing.T) {
	if RealSys().nodeVersion == nil {
		t.Error("realSys has no nodeVersion: doctor never warns about an old node")
	}
}

// The real doctor runs the python3 check (fakeSys leaves it out).
func TestRealSysChecksPython(t *testing.T) {
	if RealSys().pythonSSL == nil {
		t.Error("realSys has no pythonSSL: doctor never warns about a LibreSSL python3")
	}
}

// A shell that skips the proxy on purpose (it holds none of env's
// exports: no proxy variable naming the proxy, no placeholder, no CA
// variable naming the bundle) gets warnings, not failures, so a healthy
// install still passes doctor there, a corporate proxy of its own
// included. One opted in halfway, or holding a placeholder or the
// bundle without the proxy (unset, a stale port, another proxy), still
// fails, as does a real value in a shell that skips it.
func TestDoctorShellNotOptedInWarns(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	run := func(env ...string) (string, error) {
		f := newFakeSys(t, "darwin", env...)
		f.probeProxy = proxyAnswers
		if err := os.MkdirAll(filepath.Join(f.home, "Library", "LaunchAgents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.service().path, []byte(plistFor("/bin/sp", f.service().log, []string{"-state", state, "-config", e.cfgPath})), 0o644); err != nil {
			t.Fatal(err)
		}
		err := Doctor(state, e.cfgPath, nil, f.SysEnv)
		return f.out.String(), err
	}
	// A CI shell may hold env's NO_PROXY and NODE_USE_ENV_PROXY values
	// without the proxy: they don't count.
	ci := []string{"PATH=/usr/bin", "CI=1", "NODE_USE_ENV_PROXY=1"}
	for _, kv := range optedIn(t, state, e.cfgPath) {
		if strings.HasPrefix(kv, "NO_PROXY=") || strings.HasPrefix(kv, "no_proxy=") {
			ci = append(ci, kv)
		}
	}
	for _, env := range [][]string{{"PATH=/usr/bin"}, {"PATH=/usr/bin", "HTTPS_PROXY=http://proxy.corp.example:8080"}, ci} {
		out, err := run(env...)
		if err != nil || strings.Contains(out, "❌") || !strings.Contains(out, "⚠️") {
			t.Errorf("a shell that skips the proxy %v: err=%v\n%s", env, err, out)
		}
		// It passes, but doesn't say all is good: this shell skips it.
		if strings.Contains(out, "All good.") || !strings.Contains(out, "No failures; this shell skips the proxy (") {
			t.Errorf("a shell that skips the proxy %v: last line:\n%s", env, out)
		}
	}
	bundle := filepath.Join(state, "bundle.pem")
	link := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.Symlink(bundle, link); err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(e.proxyURL.Host)
	for _, env := range [][]string{
		// The proxy, written another way: by name, a trailing slash, no scheme.
		{"HTTPS_PROXY=http://localhost:" + port + "/"},
		{"https_proxy=127.0.0.1:" + port},
		// Spellings a client still reads as loopback, or as this machine.
		{"HTTPS_PROXY=http://127.1:" + port},
		{"HTTPS_PROXY=0.0.0.0:" + port},
		{"HTTPS_PROXY=http://0:" + port},
		{"HTTPS_PROXY=http://2130706433:" + port},
		{"HTTPS_PROXY=http://[::1]:" + port},
		{"HTTPS_PROXY=  http://127.0.0.1:" + port},
		// A placeholder in a Basic header's base64, at every alignment.
		{"AUTH_HEADER=Basic " + base64.StdEncoding.EncodeToString([]byte(":"+ph))},
		{"AUTH_HEADER=Basic " + base64.StdEncoding.EncodeToString([]byte("b:"+ph))},
		{"AUTH_HEADER=Basic " + base64.StdEncoding.EncodeToString([]byte("bo:"+ph))},
		// A placeholder inside a value, the bundle through another path.
		{"AUTH_HEADER=Bearer " + ph},
		{"GIT_URL=https://bot:" + ph + "@git.example/r.git"},
		{"CURL_CA_BUNDLE=" + link},
		{"TEST_KEY=" + ph},
		{"TEST_KEY=" + ph, "HTTPS_PROXY=http://127.0.0.1:1", "https_proxy=http://127.0.0.1:1"},
		{"OTHER_NAME=" + ph, "HTTPS_PROXY=http://proxy.corp.example:8080"},
		{"SSL_CERT_FILE=" + bundle},
		{"TEST_KEY=" + realVal},
	} {
		if out, err := run(append(env, "PATH=/usr/bin")...); !errors.Is(err, ErrDoctorFailed) {
			t.Errorf("%v: err=%v\n%s", env, err, out)
		}
	}
	var half []string
	for _, kv := range optedIn(t, state, e.cfgPath, "PATH=/usr/bin") {
		if !strings.HasPrefix(strings.ToLower(kv), "http_proxy=") {
			half = append(half, kv)
		}
	}
	if out, err := run(half...); !errors.Is(err, ErrDoctorFailed) {
		t.Errorf("a shell opted in halfway: err=%v\n%s", err, out)
	}
}

// sameProxy reads a proxy variable as clients do: any spelling of a
// loopback or unspecified host on the listen port is this proxy, and
// surrounding spaces don't count; another host or port is not.
func TestSameProxy(t *testing.T) {
	oldIf, oldHost := interfaceAddrs, osHostname
	t.Cleanup(func() { interfaceAddrs, osHostname = oldIf, oldHost })
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.1.20"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	osHostname = func() (string, error) { return "Box.Example", nil }
	for _, tt := range []struct {
		v, listen string
		want      bool
	}{
		{"http://127.0.0.1:3128", "127.0.0.1:3128", true},
		{"localhost:3128/", "127.0.0.1:3128", true},
		{"http://127.1:3128", "127.0.0.1:3128", true},
		{"http://127.0.0.2:3128", "127.0.0.1:3128", true},
		{"http://0177.0.0.1:3128", "127.0.0.1:3128", true},
		{"http://0x7f000001:3128", "127.0.0.1:3128", true},
		{"http://2130706433:3128", "127.0.0.1:3128", true},
		{"http://0:3128", "127.0.0.1:3128", true},
		{"0.0.0.0:3128", "127.0.0.1:3128", true},
		{"http://[::]:3128", "127.0.0.1:3128", true},
		{"http://[::1]:3128", "127.0.0.1:3128", true},
		{" http://127.0.0.1:3128\t", "127.0.0.1:3128", true},
		{"http://127.0.0.1:3128", ":3128", true},
		{"http://127.0.0.1:3128", "[::1]:3128", true},
		{"http://127.0.0.1:3129", "127.0.0.1:3128", false},
		{"http://proxy.corp.example:3128", "127.0.0.1:3128", false},
		{"http://10.0.0.1:3128", "127.0.0.1:3128", false},
		{"http://167772161:3128", "127.0.0.1:3128", false}, // 10.0.0.1
		{"http://1.2.3.4.5:3128", "127.0.0.1:3128", false},
		{"http://127.0.0.1:3128", "192.168.1.5:3128", false},
		{"http://192.168.1.5:3128", "192.168.1.5:3128", true},
		{"", "127.0.0.1:3128", false},
		{"http://dev.localhost:3128", "127.0.0.1:3128", true},
		// Listening on every interface: this machine's addresses and name
		// reach it too, a neighbour's don't.
		{"http://192.168.1.20:3128", "0.0.0.0:3128", true},
		{"http://192.168.1.20:3128", ":3128", true},
		{"http://box.example:3128", "[::]:3128", true},
		{"http://192.168.1.30:3128", "0.0.0.0:3128", false},
		{"http://other.example:3128", "0.0.0.0:3128", false},
		{"http://192.168.1.20:3128", "127.0.0.1:3128", false},
		{"http://box.example:3128", "127.0.0.1:3128", false},
	} {
		if got := sameProxy(tt.v, tt.listen); got != tt.want {
			t.Errorf("sameProxy(%q, %q) = %v, want %v", tt.v, tt.listen, got, tt.want)
		}
	}
}
