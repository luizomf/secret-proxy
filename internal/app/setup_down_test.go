package app

import (
	"bufio"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// proxyDown is setupSys with a proxy that never answers, and no waiting.
func proxyDown(t *testing.T, goos string) (s *fakeSys, state, cfgPath string) {
	t.Helper()
	s, state, cfgPath = setupSys(t, goos)
	s.probeProxy = func(string, string) error { return errors.New("nothing answers") }
	old := setupWait
	setupWait = 0
	t.Cleanup(func() { setupWait = old })
	return s, state, cfgPath
}

// With the proxy down, the rc line would leave every new terminal without
// HTTPS: setup writes none, not even with -rc or a "y" ready on the
// terminal, sends nobody to a new terminal, and names the start command.
func TestSetupProxyDownLeavesShellsAlone(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		for _, args := range [][]string{nil, {"-rc"}} {
			t.Run(goos+strings.Join(args, ""), func(t *testing.T) {
				s, state, cfgPath := proxyDown(t, goos)
				s.tty, s.in = true, bufio.NewReader(strings.NewReader("y\n"))
				args := append([]string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets")}, args...)
				if err := Setup(state, cfgPath, args, s.SysEnv); err != nil {
					t.Fatalf("%v\n%s", err, s.out)
				}
				if b, err := os.ReadFile(filepath.Join(s.home, ".zshrc")); err == nil {
					t.Errorf(".zshrc written with the proxy down:\n%s", b)
				}
				out := s.out.String()
				if strings.Contains(out+s.errOut.String(), "[y/N]") || strings.Contains(out, "Open a new terminal") {
					t.Errorf("offers a shell with the proxy down:\n%s%s", out, s.errOut)
				}
				if !strings.Contains(out, "\n❌ ") || !strings.Contains(out, s.service().restartCmd()) {
					t.Errorf("no ❌ or no start command:\n%s", out)
				}
				if again := strings.Contains(out, " setup -rc -service\n"); again != (len(args) == 4) {
					t.Errorf("the command to run again: -rc in it %v, args %v:\n%s", again, args, out)
				}
			})
		}
	}
}

// The log is named only when there is one: launchd may never have started
// the proxy.
func TestSetupProxyDownNamesOnlyAnExistingLog(t *testing.T) {
	s, state, cfgPath := proxyDown(t, "darwin")
	args := []string{"-service", "-store", "keychain"}
	must(t, Setup(state, cfgPath, args, s.SysEnv))
	if out := s.out.String(); strings.Contains(out, "secret-proxy.log") {
		t.Errorf("points at a log that doesn't exist:\n%s", out)
	}
	must(t, os.WriteFile(s.service().log, []byte("x\n"), 0o600))
	s.out.Reset()
	must(t, Setup(state, cfgPath, args, s.SysEnv))
	if out := s.out.String(); !strings.Contains(out, s.service().logHint()) {
		t.Errorf("no log hint:\n%s", out)
	}
}

// launchd can load the agent and hold its first start back (a login
// session still settling): setup starts it, never with -k, which would
// kill a proxy that is only slow, and then goes on as usual.
func TestSetupStartsAHeldBackAgent(t *testing.T) {
	s, state, cfgPath := proxyDown(t, "darwin")
	started, svc := false, s.svc
	s.svc = func(name string, args ...string) error {
		if args[0] == "kickstart" {
			started = true
		}
		return svc(name, args...)
	}
	s.probeProxy = func(string, string) error {
		if !started {
			return errors.New("nothing answers")
		}
		return nil
	}
	must(t, Setup(state, cfgPath, []string{"-service", "-store", "keychain", "-rc"}, s.SysEnv))
	calls := strings.Join(*s.calls, "\n")
	if !strings.HasSuffix(calls, "\nlaunchctl kickstart gui/4242/local.secret-proxy") {
		t.Errorf("calls:\n%s", calls)
	}
	if b, _ := os.ReadFile(filepath.Join(s.home, ".zshrc")); !hasEnvLine(b) || strings.Contains(s.out.String(), "\n❌") {
		t.Errorf(".zshrc %q\n%s", b, s.out)
	}
}

// An rc file that already opts shells in stays as it is, and setup says
// what that means while the proxy is down.
func TestSetupProxyDownShellsAlreadyIn(t *testing.T) {
	s, state, cfgPath := proxyDown(t, "linux")
	rc := filepath.Join(s.home, ".zshrc")
	line := `eval "$(secret-proxy env)"` + "\n"
	must(t, os.WriteFile(rc, []byte(line), 0o600))
	must(t, Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv))
	if got := string(mustRead(t, rc)); got != line {
		t.Errorf("rc changed: %q", got)
	}
	if out := s.out.String(); !strings.Contains(out, "\n⚠️ ~/.zshrc ") {
		t.Errorf("no warning:\n%s", out)
	}
}

// Where nothing runs a service, the proxy is the user's to start: setup
// says so first, and offers the shell line on the run after it answers.
func TestSetupNoServiceOffersShellOnceUp(t *testing.T) {
	s, state, cfgPath := proxyDown(t, "linux")
	s.systemdDown = func() bool { return true }
	args := []string{"-service", "-rc", "-store", "dir:" + filepath.Join(s.home, "secrets")}
	must(t, Setup(state, cfgPath, args, s.SysEnv))
	out := s.out.String()
	if files, _ := filepath.Glob(filepath.Join(s.home, ".zshrc")); files != nil || strings.Contains(out, "❌") || !strings.Contains(out, "~/.local/bin/secret-proxy -state") || !strings.Contains(out, " serve &") {
		t.Errorf("rc %v\n%s", files, out)
	}
	s.probeProxy = func(string, string) error { return nil }
	must(t, Setup(state, cfgPath, args, s.SysEnv))
	if !hasEnvLine(mustRead(t, filepath.Join(s.home, ".zshrc"))) {
		t.Errorf("no line once it answers:\n%s", s.out)
	}
}

// Another program on the proxy's port: the start command alone can't
// help, so setup first says how to find what holds it.
func TestSetupPortTaken(t *testing.T) {
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	s, state, cfgPath := proxyDown(t, "linux")
	s.probeProxy = func(string, string) error { return proxyAnswers(other.Listener.Addr().String(), state) }
	must(t, Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv))
	if out := s.out.String(); !strings.Contains(out, "\n  1. Free 127.0.0.1:3128 (ss -ltnp 'sport = :3128' ") || !strings.Contains(out, "\n  2. Start the proxy: ") {
		t.Errorf("setup:\n%s", out)
	}
}

// A unit systemd refuses to start (it kept failing) ends the same way,
// and as an error.
func TestSetupUnitWontStart(t *testing.T) {
	s, state, cfgPath := proxyDown(t, "linux")
	s.svc = func(_ string, args ...string) error {
		if slices.Contains(args, "enable") {
			return errors.New("systemctl --user enable --now secret-proxy: exit status 1")
		}
		return nil
	}
	err := Setup(state, cfgPath, []string{"-service", "-rc", "-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv)
	if out := s.out.String(); err == nil || !strings.Contains(out, "Start the proxy: "+s.service().restartCmd()) {
		t.Errorf("err %v\n%s", err, out)
	}
	// Any other failure of that step says only its own error.
	s.out.Reset()
	s.svc = func(string, ...string) error { return errors.New("daemon-reload: exit status 1") }
	if err := Setup(state, cfgPath, []string{"-service"}, s.SysEnv); err == nil || strings.Contains(s.out.String(), "Start the proxy") {
		t.Errorf("daemon-reload: err %v\n%s", err, s.out)
	}
}

// The start command for a LaunchAgent that was booted out loads it again:
// kickstart only finds a loaded one.
func TestStartFixLoadsAnUnloadedAgent(t *testing.T) {
	s, state, cfgPath := setupSys(t, "darwin")
	must(t, os.MkdirAll(filepath.Dir(s.service().path), 0o700))
	must(t, os.WriteFile(s.service().path, nil, 0o600))
	if got := startFix(state, cfgPath, s.SysEnv); !strings.HasPrefix(got, s.service().restartCmd()) {
		t.Errorf("loaded: %s", got)
	}
	must(t, s.svc("launchctl", "bootout"))
	if got := startFix(state, cfgPath, s.SysEnv); got != s.service().startCmd() {
		t.Errorf("booted out: %s", got)
	}
	// systemd: a crash-looping unit isn't active either, and its log says why.
	s, state, cfgPath = setupSys(t, "linux")
	must(t, os.MkdirAll(filepath.Dir(s.service().path), 0o700))
	must(t, os.WriteFile(s.service().path, nil, 0o600))
	s.svc = func(_ string, args ...string) error {
		if slices.Contains(args, "is-active") {
			return errors.New("activating")
		}
		return nil
	}
	if got := startFix(state, cfgPath, s.SysEnv); !strings.Contains(got, s.service().logHint()) {
		t.Errorf("crash loop: %s", got)
	}
}

// remove promises a reload only to a proxy that answers.
func TestRemoveSaysWhetherAProxyRuns(t *testing.T) {
	for _, up := range []bool{true, false} {
		s, state, cfgPath := setupSys(t, "darwin")
		must(t, os.MkdirAll(state, 0o700))
		must(t, os.WriteFile(cfgPath, []byte(`{"store": "dir:`+filepath.Join(s.home, "secrets")+`", "secrets": [{"name": "A", "placeholder": "a-proxymanaged-0000000", "hosts": ["a.example"], "headers": ["Authorization"]}]}`), 0o600))
		if !up {
			s.probeProxy = func(string, string) error { return errors.New("nothing answers") }
		}
		must(t, Remove(state, cfgPath, []string{"A"}, s.SysEnv))
		if out := s.out.String(); strings.Contains(out, "within 2 seconds") != up || strings.Contains(out, " setup -service") == up {
			t.Errorf("proxy up %v:\n%s", up, out)
		}
	}
}
