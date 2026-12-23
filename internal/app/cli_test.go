package app

import (
	"bytes"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The real binary's top level: help goes to stdout with exit 0; a bad
// flag or command gets a fixed message and the usage, never the
// argument back (it may be a key typed in the wrong place).
func TestCLIBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "secret-proxy")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/luizomf/secret-proxy/cmd/secret-proxy").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	run := func(args ...string) (stdout, stderr string, code int) {
		var o, e bytes.Buffer
		cmd := exec.Command(bin, args...)
		cmd.Stdout, cmd.Stderr = &o, &e
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
		err := cmd.Run()
		if ee, ok := errors.AsType[*exec.ExitError](err); ok {
			code = ee.ExitCode()
		}
		return o.String(), e.String(), code
	}
	for _, args := range [][]string{{"-h"}, {"--help"}, {"help"}, {"-state", dir, "--help"}} {
		out, errOut, code := run(args...)
		if code != 0 || !strings.Contains(out, "doctor") || errOut != "" {
			t.Errorf("%v: exit %d, stdout:\n%s\nstderr:\n%s", args, code, out, errOut)
		}
	}
	// bridge as an entrypoint wrapper: listening before CMD starts, then
	// CMD's own exit status.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	_, port, _ := net.SplitHostPort(addr)
	// CMD is this test binary (TestBridgeHelperProbe), not nc: a fresh
	// Linux may have no nc.
	self, _ := os.Executable() // a failure shows below, as CMD's exit status
	_, errOut, code := run("bridge", "-listen", addr, "-socket", filepath.Join(dir, "none.sock"),
		"env", "BRIDGE_PROBE=127.0.0.1:"+port, self, "-test.run=^TestBridgeHelperProbe$")
	if runtime.GOOS == "darwin" {
		// No child of this binary on macOS: the keychain-acl helper
		// answers its parent when that is a signed secret-proxy.
		if code != 1 || !strings.Contains(errOut, "Linux sandboxes") {
			t.Errorf("bridge CMD on macOS: exit %d, want a refusal\n%s", code, errOut)
		}
	} else if code != 7 {
		t.Errorf("bridge CMD: exit %d, want CMD's 7 (listening first)\n%s", code, errOut)
	}
	if _, _, code := run("bridge", "-listen", "0.0.0.0:0", "true"); code == 0 {
		t.Error("bridge listened off loopback")
	}
	// Every command's -h: TestEveryCommandHelp in cmd/secret-proxy, over
	// its command table.

	// A usage error is one line and where the usage is, exit 2: never
	// the usage itself burying the error.
	for _, args := range [][]string{{"add", "NAME_A", "NAME_B"}, {"list", "extra"}, {"doctor", "extra"}, {"log", "-bogus"}} {
		_, errOut, code := run(args...)
		if code != 2 || strings.Count(errOut, "\n") != 2 || !strings.Contains(errOut, "(all flags: secret-proxy "+args[0]+" -h)") {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}

	const key = "sk-proj-" + "Ab3_Cd4-Ef5Gh6Ij7Kl8Mn9Op0Qr"
	for _, args := range [][]string{{"-" + key}, {"--" + key, "env"}, {key}, {"-state"}} {
		out, errOut, code := run(args...)
		if code != 2 || !strings.Contains(errOut, "secret-proxy help") || strings.Count(errOut, "\n") > 2 || out != "" {
			t.Errorf("%v: exit %d\n%s%s", args, code, out, errOut)
		}
		noLeak(t, "stderr", errOut, key, "sk-proj-")
	}
	// A key where a command's argument goes: refused before anything
	// runs, never echoed.
	for _, args := range [][]string{
		{"list", key},
		{"doctor", key},
		{"setup", key},
		{"remove", key},
		{"setup", "-" + key},
		{"doctor", "--" + key},
		{"set", key},
		{"check", key},
		{"set", "NAME", key},
		{"set", "-" + key},
		{"check", "NAME", key},
		{"env", "-sandbox", key},
	} {
		out, errOut, code := run(args...)
		if code == 0 {
			t.Errorf("%v: exit 0", args)
		}
		noLeak(t, "output", out+errOut, key, "sk-proj-")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("refused commands wrote into HOME: %v", entries)
	}
	if _, errOut, _ := run("-" + key); !strings.Contains(errOut, "unknown flag") {
		t.Errorf("no fixed message:\n%s", errOut)
	}

	// N4: the 401/403 steps lead with doctor and put each status where it
	// comes from.
	out, _, _ := run("help")
	for _, want := range []string{
		"Run: secret-proxy doctor", "A 401 from check itself", "secret-proxy set NAME",
		"A key in the URL to a bound host ends here, not in\n     a 401 from the API",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("help lacks %q", want)
		}
	}
	if i := strings.Index(out, "4. 401 from the API"); i < 0 || strings.Contains(out[i:i+200], "URL") {
		t.Errorf("the 401 step still blames the URL:\n%s", out)
	}

	// Relative -state/-config become absolute: fix commands work from any
	// directory.
	must(t, os.MkdirAll(filepath.Join(dir, "rel"), 0o700))
	must(t, os.WriteFile(filepath.Join(dir, "rel", "config.json"), []byte(`{"listen": "127.0.0.1:1", "store": "dir:/nonexistent", "secrets": []}`), 0o600))
	doc := exec.Command(bin, "-state", "rel", "doctor")
	doc.Dir, doc.Env = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
	if out, _ := doc.CombinedOutput(); !strings.Contains(string(out), "-state /") || strings.Contains(string(out), "-state rel") {
		t.Errorf("relative -state in doctor's fixes:\n%s", out)
	}

	// docs/demo.sh shows $NAME on a recording: it refuses to start unless
	// that is exactly the placeholder.
	state := filepath.Join(dir, "state")
	cfgPath := filepath.Join(state, "config.json")
	must(t, os.MkdirAll(state, 0o700))
	must(t, os.WriteFile(cfgPath, []byte(`{"listen": "127.0.0.1:1", "store": "dir:`+filepath.Join(state, "store")+`", "secrets": [
  {"name": "TEST_KEY", "placeholder": "`+ph+`", "hosts": ["api.example.com"], "headers": ["Authorization"]}]}`), 0o600))
	for _, val := range []string{realVal, "", ph + "x"} {
		cmd := exec.Command("/bin/sh", "../../docs/demo.sh", "TEST_KEY", "https://api.example.com/me")
		cmd.Env = []string{
			"PATH=/usr/bin:/bin", "HOME=" + dir, "TEST_KEY=" + val,
			"SECRET_PROXY=" + bin + " -state " + state + " -config " + cfgPath,
		}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "is not its placeholder") {
			t.Errorf("demo with TEST_KEY=%.6s...: %v\n%s", val, err, out)
		}
		noValue(t, "demo", string(out))
	}

	runArgs(t, run, []string{"-state", state, "-config", cfgPath, "run"}, key)
}

// TestBridgeHelperProbe is TestCLIBinary's CMD for bridge: it exits 7
// once the address in BRIDGE_PROBE takes a connection.
// runArgs checks run's command line through the real binary (sp: the
// arguments up to "run", with a config): -h is run's own only as its
// first argument, and a key typed where CMD goes is never quoted back.
func runArgs(t *testing.T, run func(...string) (string, string, int), sp []string, key string) {
	t.Helper()
	if out, errOut, code := run(append(sp, "/bin/echo", "-h")...); code != 0 || out != "-h\n" {
		t.Errorf("run /bin/echo -h: exit %d, stdout %q\n%s", code, out, errOut)
	}
	if out, _, code := run(append(sp, "--", "-h")...); code == 0 || strings.Contains(out, "usage:") {
		t.Errorf("run -- -h printed run's usage instead of running -h: exit %d\n%s", code, out)
	}
	out, errOut, code := run(append(sp, key)...)
	if code == 0 {
		t.Errorf("run KEY: exit 0")
	}
	noLeak(t, "run KEY", out+errOut, key, "sk-proj-")
}

func TestBridgeHelperProbe(t *testing.T) {
	addr := os.Getenv("BRIDGE_PROBE")
	if addr == "" {
		t.Skip("a helper process for TestCLIBinary")
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	os.Exit(7)
}
