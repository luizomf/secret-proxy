package app

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/store"
)

// A missing config says how to start, and is still "not exist" for the
// callers that handle that case themselves.
func TestMissingConfigSaysSetup(t *testing.T) {
	_, err := loadConfig(filepath.Join(t.TempDir(), "config.json"))
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "start with: secret-proxy setup") {
		t.Errorf("err = %v", err)
	}
	if err := Set("", filepath.Join(t.TempDir(), "config.json"), []string{"A"}); err == nil || !strings.Contains(err.Error(), "secret-proxy setup") {
		t.Errorf("set: %v", err)
	}
}

// A config without "store" uses this OS's store: the Keychain exists on
// macOS only.
func TestDefaultStoreFollowsOS(t *testing.T) {
	c, err := parseConfig([]byte(`{"secrets": []}`), "c.json")
	if err != nil {
		t.Fatal(err)
	}
	if want := store.Default(runtime.GOOS); c.Store != want {
		t.Errorf("store %q, want %q", c.Store, want)
	}
	if store.Default("linux") != "systemd-creds" || store.Default("darwin") != "keychain" {
		t.Error("defaultStore")
	}
}

// -store switches a config that has no secrets yet (nothing is left
// behind in the old store).
func TestSetupSwitchesStoreWithoutSecrets(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	must(t, os.MkdirAll(state, 0o700))
	must(t, os.WriteFile(cfgPath, []byte(`{"store": "systemd-creds", "listen": "127.0.0.1:3999", "secrets": []}`), 0o600))
	dir := "dir:" + filepath.Join(s.home, "secrets")
	if err := Setup(state, cfgPath, []string{"-store", dir}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil || cfg.Store != dir || cfg.Listen != "127.0.0.1:3999" {
		t.Errorf("config after the switch: %+v %v", cfg, err)
	}
	if !strings.Contains(s.out.String(), "from store systemd-creds to "+dir) {
		t.Errorf("output:\n%s", s.out)
	}
}

// Without systemd (a container, WSL), setup does everything else and
// says to run the proxy by hand; doctor says the same instead of a
// systemctl fix.
func TestSetupAndDoctorWithoutSystemd(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	s.svc = func(name string, _ ...string) error { return toolMissingError{name} }
	s.probeProxy = func(string, string) error { return errors.New("nothing answers") }
	old := setupWait
	setupWait = 0
	t.Cleanup(func() { setupWait = old })
	if err := Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv); err != nil {
		t.Fatalf("setup: %v\n%s", err, s.out)
	}
	out := s.out.String()
	for _, want := range []string{"➖ no background service: systemctl isn't installed", "serve &", "Next:", " setup -service\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("setup output lacks %q:\n%s", want, out)
		}
	}
	s.out.Reset()
	_ = Doctor(state, cfgPath, nil, s.SysEnv) // the output is what's checked
	out = s.out.String()
	if !strings.Contains(out, "➖ no systemd here") || strings.Contains(out, "systemctl --user") || !strings.Contains(out, "serve &") {
		t.Errorf("doctor:\n%s", out)
	}
}

// check with the proxy down says so, and how to start it.
func TestCheckProxyDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	state := t.TempDir()
	cfgPath := filepath.Join(state, "config.json")
	must(t, os.WriteFile(cfgPath, []byte(`{"listen": "`+addr+`", "store": "dir:`+filepath.Join(state, "s")+`", "secrets": [{"name": "A", "placeholder": "a-proxymanaged-0000000", "hosts": ["a.example"], "headers": ["Authorization"], "check_url": "https://a.example/me"}]}`), 0o600))
	if _, err := ensureCA(state, cfgPath); err != nil {
		t.Fatal(err)
	}
	// It names the command that starts it, as doctor would (no service
	// installed here: setup installs one).
	err = runCheck(state, cfgPath, []string{"A"}, newFakeSys(t, "darwin").SysEnv)
	if err == nil || !strings.Contains(err.Error(), "the proxy isn't running") || !strings.Contains(err.Error(), "Start it: secret-proxy -state") ||
		!strings.HasSuffix(err.Error(), " setup -service") {
		t.Errorf("err = %v", err)
	}
}

// systemd not running at all (no /run/systemd/system): setup knows from
// the files alone, dry run included, picks the dir: store for a new
// config, and never calls systemctl.
func TestSetupSystemdNotRunning(t *testing.T) {
	s, _, _ := setupSys(t, "linux")
	// The default state (under the fake home): only there does setup pick
	// a store itself.
	t.Setenv("HOME", s.home)
	t.Setenv("XDG_STATE_HOME", "")
	state := DefaultState()
	cfgPath := filepath.Join(state, "config.json")
	s.systemdDown = func() bool { return true }
	s.svc = func(name string, args ...string) error {
		t.Errorf("called %s %v", name, args)
		return nil
	}
	s.probeProxy = func(string, string) error { return errors.New("nothing answers") }
	old := setupWait
	setupWait = 0
	t.Cleanup(func() { setupWait = old })
	if err := Setup(state, cfgPath, []string{"--dry-run"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.out.String(), "skip   background service: none, systemd isn't running") {
		t.Errorf("dry run:\n%s", s.out)
	}
	s.out.Reset()
	if err := Setup(state, cfgPath, nil, s.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, s.out)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil || cfg.Store != "dir:~/.config/secret-proxy/secrets" {
		t.Errorf("store: %+v %v", cfg, err)
	}
	if out := s.out.String(); !strings.Contains(out, "serve &") || !strings.Contains(out, "Next:") || strings.Contains("\n"+out, "\n❌") {
		t.Errorf("setup:\n%s", out)
	}
	s.out.Reset()
	_ = Doctor(state, cfgPath, nil, s.SysEnv) // the output is what's checked
	if out := s.out.String(); !strings.Contains(out, "➖ no systemd here") || strings.Contains(out, "systemctl") {
		t.Errorf("doctor:\n%s", out)
	}
}

// systemd runs but is older than 256 (Ubuntu 24.04's 255), whose
// systemd-creds has no --user: a new config in the default state gets the
// dir: store, like a machine without systemd. A newer systemd, or one that
// can't tell its version, keeps systemd-creds. Asked for by name on the
// old one, systemd-creds is kept with a warning (never a refusal), and so
// is a config that already uses it.
func TestSetupOldSystemd(t *testing.T) {
	for _, tc := range []struct {
		name      string
		version   func() (int, error)
		flag      string
		wantStore string
		wantWarn  bool
	}{
		{"255", func() (int, error) { return 255, nil }, "", dirStoreDefault, false},
		{"259", func() (int, error) { return 259, nil }, "", "systemd-creds", false},
		{"256", func() (int, error) { return 256, nil }, "", "systemd-creds", false},
		{"unknown", func() (int, error) { return 0, errors.New("no answer") }, "", "systemd-creds", false},
		{"255 asked by name", func() (int, error) { return 255, nil }, "systemd-creds", "systemd-creds", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := setupSys(t, "linux")
			t.Setenv("HOME", s.home)
			t.Setenv("XDG_STATE_HOME", "")
			state := DefaultState()
			cfgPath := filepath.Join(state, "config.json")
			s.systemdVersion = tc.version
			old := setupWait
			setupWait = 0
			t.Cleanup(func() { setupWait = old })
			args := []string{}
			if tc.flag != "" {
				args = append(args, "-store", tc.flag)
			}
			if err := Setup(state, cfgPath, append([]string{"--dry-run"}, args...), s.SysEnv); err != nil {
				t.Fatal(err)
			}
			if warned := strings.Contains(s.out.String(), "\n  warn   "); warned != tc.wantWarn {
				t.Errorf("dry run warned %v:\n%s", warned, s.out)
			}
			s.out.Reset()
			if err := Setup(state, cfgPath, args, s.SysEnv); err != nil {
				t.Fatalf("%v\n%s", err, s.out)
			}
			cfg, err := loadConfig(cfgPath)
			if err != nil || cfg.Store != tc.wantStore {
				t.Errorf("store: %+v %v", cfg, err)
			}
			if warned := strings.Contains("\n"+s.out.String(), "\n⚠️ "); warned != tc.wantWarn {
				t.Errorf("setup warned %v:\n%s", warned, s.out)
			}
			// A second run keeps the config, and the warning with it.
			s.out.Reset()
			if err := Setup(state, cfgPath, nil, s.SysEnv); err != nil {
				t.Fatalf("%v\n%s", err, s.out)
			}
			if warned := strings.Contains("\n"+s.out.String(), "\n⚠️ "); warned != tc.wantWarn {
				t.Errorf("second setup warned %v:\n%s", warned, s.out)
			}
		})
	}
}

// Switching an empty config to systemd-creds on systemd 255 goes ahead,
// with the warning.
func TestSetupOldSystemdSwitch(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	s.systemdVersion = func() (int, error) { return 255, nil }
	old := setupWait
	setupWait = 0
	t.Cleanup(func() { setupWait = old })
	if err := Setup(state, cfgPath, []string{"-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, s.out)
	}
	if strings.Contains("\n"+s.out.String(), "\n⚠️ ") {
		t.Errorf("warned for a dir: store:\n%s", s.out)
	}
	s.out.Reset()
	if err := Setup(state, cfgPath, []string{"-store", "systemd-creds"}, s.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, s.out)
	}
	if cfg, err := loadConfig(cfgPath); err != nil || cfg.Store != "systemd-creds" {
		t.Errorf("store: %+v %v", cfg, err)
	}
	if !strings.Contains("\n"+s.out.String(), "\n⚠️ ") {
		t.Errorf("no warning:\n%s", s.out)
	}
}

// systemd runs but this session has no user manager (su, sudo -u, docker
// exec): setup goes on, says how to get one, and leaves no unit behind.
func TestSetupNoUserManager(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	s.svc = func(_ string, _ ...string) error {
		return errors.New("systemctl --user daemon-reload: exit status 1: Failed to connect to user scope bus via local transport")
	}
	s.probeProxy = func(string, string) error { return errors.New("nothing answers") }
	old := setupWait
	setupWait = 0
	t.Cleanup(func() { setupWait = old })
	if err := Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, s.out)
	}
	out := s.out.String()
	for _, want := range []string{"can't reach a user manager", "loginctl enable-linger", "serve &", "Next:"} {
		if !strings.Contains(out, want) {
			t.Errorf("setup output lacks %q:\n%s", want, out)
		}
	}
	if files.Exists(s.service().path) {
		t.Error("a unit nothing will load was left behind")
	}
	s.out.Reset()
	_ = Doctor(state, cfgPath, nil, s.SysEnv) // the output is what's checked
	if out := s.out.String(); !strings.Contains(out, "➖ no systemd here") || strings.Contains(out, "systemctl --user enable") {
		t.Errorf("doctor:\n%s", out)
	}
}

// The same, from a session without the user manager on a machine where
// the unit is already installed (su, sudo -u, a job): the unit stays.
func TestSetupNoUserManagerKeepsUnit(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	unit := s.service().path
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Unit]\nDescription=an older install\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.svc = func(_ string, _ ...string) error {
		return errors.New("systemctl --user daemon-reload: exit status 1: Failed to connect to user scope bus via local transport")
	}
	s.probeProxy = func(string, string) error { return errors.New("nothing answers") }
	old := setupWait
	setupWait = 0
	t.Cleanup(func() { setupWait = old })
	err := Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv)
	// The binary may be new, the service still runs the old one: an
	// update must not look done.
	if err == nil || !strings.Contains(err.Error(), "not restarted") || !strings.Contains(err.Error(), "systemctl --user restart secret-proxy") {
		t.Errorf("err = %v\n%s", err, s.out)
	}
	if out := s.out.String(); !strings.Contains("\n"+out, "\n❌ ") || strings.Contains(out, "run it yourself") || strings.Contains(out, "✅ the proxy answers") {
		t.Errorf("setup output:\n%s", out)
	}
	if !files.Exists(unit) {
		t.Error("setup removed a unit that was installed before it ran")
	}
	s.out.Reset()
	_ = Doctor(state, cfgPath, nil, s.SysEnv) // the output is what's checked
	if out := s.out.String(); !strings.Contains(out, "is installed") || !strings.Contains(out, "from a login session") || strings.Contains(out, "serve &") {
		t.Errorf("doctor:\n%s", out)
	}
}

// onMac: the tests run where the Keychain is.
var onMac = runtime.GOOS == "darwin"
