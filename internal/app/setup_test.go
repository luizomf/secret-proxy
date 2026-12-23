package app

import (
	"bufio"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/store"
)

// setupSys is a fake machine for setup: a temp HOME holding the state
// dir, a fake "binary" to install, zsh, and a recording service manager.
func setupSys(t *testing.T, goos string) (s *fakeSys, state, cfgPath string) {
	t.Helper()
	s = newFakeSys(t, goos, "SHELL=/bin/zsh", "PATH=/usr/bin:/bin")
	s.exe = filepath.Join(t.TempDir(), "secret-proxy")
	must(t, os.WriteFile(s.exe, []byte("#!/bin/sh\n# fake binary\n"), 0o755))
	s.probeProxy = func(string, string) error { return nil }
	state = filepath.Join(s.home, "state")
	return s, state, filepath.Join(state, "config.json")
}

func TestSetupDryRunChangesNothing(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		s, state, cfgPath := setupSys(t, goos)
		s.svc = func(name string, args ...string) error {
			t.Errorf("%s: dry run called %s %v", goos, name, args)
			return nil
		}
		s.probeProxy = func(string, string) error { t.Errorf("%s: dry run probed the proxy", goos); return nil }
		store := map[string]string{"darwin": "keychain", "linux": "systemd-creds"}[goos]
		if err := Setup(state, cfgPath, []string{"--dry-run", "-service", "-store", store}, s.SysEnv); err != nil {
			t.Fatal(err)
		}
		must(t, filepath.WalkDir(s.home, func(p string, _ fs.DirEntry, err error) error {
			if p != s.home {
				t.Errorf("%s: dry run created %s", goos, p)
			}
			return err
		}))
		out := s.out.String()
		for _, want := range []string{"would  create the state dir", "would  write", "would  copy this binary", "would  ask to append export PATH=\"$HOME/.local/bin:$PATH\" and eval"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: missing %q:\n%s", goos, want, out)
			}
		}
	}
}

func TestSetupMac(t *testing.T) {
	s, state, cfgPath := setupSys(t, "darwin")
	s.tty, s.in = true, bufio.NewReader(strings.NewReader("y\n"))
	if err := Setup(state, cfgPath, []string{"-service", "-store", "keychain"}, s.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, s.out)
	}
	if fi, err := os.Stat(state); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir: %v %v", fi, err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil || cfg.Store != "keychain" || len(cfg.Secrets) != 0 {
		t.Errorf("config: %+v %v", cfg, err)
	}
	if fi, _ := os.Stat(cfgPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("config mode %v", fi.Mode().Perm())
	}
	for _, f := range []string{ca.CertFile, ca.KeyFile, "bundle.pem"} {
		if !files.Exists(filepath.Join(state, f)) {
			t.Errorf("no %s", f)
		}
	}
	bin := filepath.Join(s.home, ".local", "bin", "secret-proxy")
	if b, _ := os.ReadFile(bin); !strings.Contains(string(b), "fake binary") {
		t.Error("binary not copied")
	}
	plist := string(mustRead(t, s.service().path))
	for _, want := range []string{
		"<string>" + bin + "</string>", "<string>-state</string>\n\t\t<string>" + state + "</string>",
		"<string>" + filepath.Join(s.home, "Library", "Logs", "secret-proxy.log") + "</string>", "<string>serve</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Errorf("plist lacks %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "<string>@") {
		t.Errorf("plist placeholders left:\n%s", plist)
	}
	if got := strings.Join(*s.calls, "\n"); got != "launchctl bootout gui/4242/local.secret-proxy\nlaunchctl print gui/4242/local.secret-proxy\nlaunchctl bootstrap gui/4242 "+s.service().path {
		t.Errorf("service calls:\n%s", got)
	}
	rc := string(mustRead(t, filepath.Join(s.home, ".zshrc")))
	if !strings.Contains(rc, `eval "$("$HOME/.local/bin/secret-proxy" -state `) || !strings.HasSuffix(rc, " env)\"\n") ||
		!strings.Contains(rc, "\nexport PATH=\"$HOME/.local/bin:$PATH\"\neval ") {
		t.Errorf(".zshrc:\n%s", rc)
	}
	if !strings.Contains(s.out.String(), "  2. secret-proxy -state ") {
		t.Errorf("next steps:\n%s", s.out)
	}

	// Again: nothing rewritten, the rc line not doubled, the service only
	// asked whether it runs.
	*s.calls = nil
	s.out.Reset()
	s.in = bufio.NewReader(strings.NewReader("y\n"))
	if err := Setup(state, cfgPath, []string{"-service"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if got := string(mustRead(t, filepath.Join(s.home, ".zshrc"))); got != rc {
		t.Errorf(".zshrc changed:\n%s", got)
	}
	if got := strings.Join(*s.calls, "\n"); got != "launchctl print gui/4242/local.secret-proxy" {
		t.Errorf("second run service calls:\n%s", got)
	}
	if !strings.Contains(s.out.String(), "already runs secret-proxy env") {
		t.Errorf("second run:\n%s", s.out)
	}
}

// At the default state dir the rc line and the service need no flags.
func TestSetupDefaultPaths(t *testing.T) {
	s, _, _ := setupSys(t, "darwin")
	t.Setenv("HOME", s.home)
	state := DefaultState()
	if !strings.HasPrefix(state, s.home) {
		t.Fatal("HOME not faked")
	}
	if err := Setup(state, defaultConfig(), nil, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if plist := string(mustRead(t, s.service().path)); strings.Contains(plist, "-state") {
		t.Errorf("plist has flags:\n%s", plist)
	}
	if !strings.Contains(s.out.String(), `eval "$("$HOME/.local/bin/secret-proxy" env)"`) {
		t.Errorf("rc line:\n%s", s.out)
	}
}

// Only an explicit yes touches the rc file: not a pipe, not Enter, not
// EOF (stdin from /dev/null looks like a terminal).
func TestSetupRcNeedsYes(t *testing.T) {
	for _, tc := range []struct {
		tty   bool
		input string
	}{{false, "y\n"}, {true, "\n"}, {true, ""}, {true, "n\n"}} {
		s, state, cfgPath := setupSys(t, "darwin")
		s.tty, s.in = tc.tty, bufio.NewReader(strings.NewReader(tc.input))
		if err := Setup(state, cfgPath, []string{"-service", "-store", "keychain"}, s.SysEnv); err != nil {
			t.Fatal(err)
		}
		if files.Exists(filepath.Join(s.home, ".zshrc")) {
			t.Errorf("tty=%v input %q: .zshrc written", tc.tty, tc.input)
		}
		out := s.out.String()
		// The way out for an agent or a script: the command that appends
		// without asking (the README walk-through: no terminal over SSH).
		if !strings.Contains(out, "is unchanged. To opt every new shell in, run: \"$HOME/.local/bin/secret-proxy\" -state ") ||
			!strings.Contains(out, " setup -rc -service\n") {
			t.Errorf("tty=%v input %q: no setup -rc command:\n%s", tc.tty, tc.input, out)
		}
		if !strings.Contains(out, "(or add at its end:") || !strings.Contains(out, " env)\"") ||
			!strings.Contains(out, `export PATH="$HOME/.local/bin:$PATH"`) {
			t.Errorf("tty=%v input %q:\n%s", tc.tty, tc.input, out)
		}
		// ~/.local/bin isn't on PATH yet: next steps call it by path.
		if !strings.Contains(out, "  2. ~/.local/bin/secret-proxy -state ") {
			t.Errorf("next steps don't use the full path:\n%s", out)
		}
	}
	// /dev/null is a character device, but no terminal (an agent's
	// stdin was taken for one, and add asked it for the value).
	if isTerminal(mustOpen(t, os.DevNull)) {
		t.Error("/dev/null taken for a terminal")
	}
}

// setup -rc appends without a terminal or a question, once; its dry run
// says it would.
func TestSetupRcFlag(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	s.environ = []string{"SHELL=/bin/bash", "PATH=/usr/bin:/bin"}
	rcFile := filepath.Join(s.home, ".bashrc")
	must(t, os.WriteFile(rcFile, []byte("alias ll='ls -l'"), 0o644)) // no newline at its end
	if err := Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets"), "-rc", "-dry-run"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if out := s.out.String(); !strings.Contains(out, "would  append ") || strings.Contains(out, "ask to append") {
		t.Errorf("dry run:\n%s", out)
	}
	for range 2 {
		s.out.Reset()
		if err := Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets"), "-rc"}, s.SysEnv); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(rcFile)
	rc := string(b)
	if !strings.HasPrefix(rc, "alias ll='ls -l'\n") || strings.Count(rc, " env)\"") != 1 ||
		!strings.Contains(rc, `export PATH="$HOME/.local/bin:$PATH"`) || !hasEnvLine(b) {
		t.Errorf(".bashrc:\n%s", rc)
	}
	if out := s.out.String(); !strings.Contains(out, "already runs secret-proxy env") {
		t.Errorf("second run:\n%s", out)
	}
	// Once set up, a dry run finds the state dir and config as they are.
	s.out.Reset()
	if err := Setup(state, cfgPath, []string{"-service", "-dry-run"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if out := s.out.String(); !strings.Contains(out, "  ok     state dir ") || !strings.Contains(out, "  ok     config ") {
		t.Errorf("dry run after setup:\n%s", out)
	}
}

// With no terminal (an agent's tool, ssh HOST 'CMD'), setup says such
// shells usually don't read the rc file, and the next steps keep the
// binary's full path and the eval to run first, whatever the shell and its
// rc file (README walk-through). On a terminal, no note.
func TestSetupNoTTYRcNote(t *testing.T) {
	for _, tc := range []struct{ goos, shell, file string }{
		{"linux", "/bin/bash", ".bashrc"},
		{"linux", "/bin/zsh", ".zshrc"},
		{"darwin", "/bin/bash", ".bash_profile"},
	} {
		s, state, cfgPath := setupSys(t, tc.goos)
		s.environ = []string{"SHELL=" + tc.shell, "PATH=/usr/bin:/bin"}
		store := "dir:" + filepath.Join(s.home, "secrets")
		if err := Setup(state, cfgPath, []string{"-service", "-store", store, "-rc"}, s.SysEnv); err != nil {
			t.Fatal(err)
		}
		out := s.out.String()
		if !strings.Contains(out, "✅ appended to ~/"+tc.file) || !strings.Contains(out, "usually doesn't read ~/"+tc.file) ||
			!strings.Contains(out, "1. Run first, in every shell with no terminal (it also puts secret-proxy on PATH): eval \"$(\"$HOME/.local/bin/secret-proxy\" -state ") ||
			!strings.Contains(out, "  2. ~/.local/bin/secret-proxy -state ") || strings.Contains(out, "Open a new terminal") {
			t.Errorf("%s %s:\n%s", tc.goos, tc.file, out)
		}
	}
	s, state, cfgPath := setupSys(t, "linux")
	s.environ = []string{"SHELL=/bin/bash", "PATH=/usr/bin:/bin"}
	s.tty, s.in = true, bufio.NewReader(strings.NewReader("y\n"))
	if err := Setup(state, cfgPath, []string{"-service", "-store", "dir:" + filepath.Join(s.home, "secrets")}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if out := s.out.String(); strings.Contains(out, "no terminal") || !strings.Contains(out, "1. Open a new terminal") {
		t.Errorf("on a terminal:\n%s", out)
	}
}

func mustOpen(t *testing.T, p string) *os.File {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestSetupLinux(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	s.environ[0] = "SHELL=/bin/bash"
	if err := Setup(state, cfgPath, []string{"-service", "-store", "systemd-creds"}, s.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, s.out)
	}
	if cfg, err := loadConfig(cfgPath); err != nil || cfg.Store != "systemd-creds" {
		t.Errorf("config: %+v %v", cfg, err)
	}
	unit := string(mustRead(t, s.service().path))
	bin := filepath.Join(s.home, ".local", "bin", "secret-proxy")
	for _, want := range []string{
		`ExecStart="` + bin + `" "-state" "` + state + `"`, `" serve` + "\n",
		"Restart=always",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	// The proxy decrypts on demand: no credential lines that could keep
	// the unit from starting.
	if strings.Contains(unit, "\nLoadCredential") {
		t.Errorf("unit loads credentials:\n%s", unit)
	}
	if got := strings.Join(*s.calls, "\n"); got != "systemctl --user daemon-reload\nsystemctl --user enable --now secret-proxy\nsystemctl --user restart secret-proxy" {
		t.Errorf("service calls:\n%s", got)
	}
	if !strings.Contains(s.out.String(), "~/.bashrc") {
		t.Errorf("bash rc file:\n%s", s.out)
	}
}

// XDG_STATE_HOME set in the shell may be unset for the user manager:
// the unit names the state dir explicitly.
func TestSetupLinuxXDGState(t *testing.T) {
	s, _, _ := setupSys(t, "linux")
	xdg := filepath.Join(s.home, "xdg")
	t.Setenv("HOME", s.home)
	t.Setenv("XDG_STATE_HOME", xdg)
	s.environ = append(s.environ, "XDG_STATE_HOME="+xdg)
	if err := Setup(DefaultState(), defaultConfig(), []string{"-store", "dir:" + filepath.Join(xdg, "s")}, s.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, s.out)
	}
	if unit := string(mustRead(t, s.service().path)); !strings.Contains(unit, `"-state" "`+DefaultState()+`"`) {
		t.Errorf("unit doesn't name the XDG state dir:\n%s", unit)
	}
}

// Review blocker: setup with another -state took over the real install
// (service, ~/.local/bin, rc file) and created a config on the login
// Keychain. Without -service it touches none of those, and a new config
// there needs an explicit -store.
func TestSetupOtherStateLeavesInstallAlone(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		s, state, cfgPath := setupSys(t, goos)
		s.tty, s.in = true, bufio.NewReader(strings.NewReader("y\n"))
		if err := Setup(state, cfgPath, nil, s.SysEnv); err == nil || !strings.Contains(err.Error(), "needs -store") {
			t.Errorf("%s: new config without -store: %v", goos, err)
		}
		if files.Exists(cfgPath) {
			t.Errorf("%s: config written without -store", goos)
		}
		if err := Setup(state, cfgPath, []string{"-store", "dir:" + filepath.Join(state, "secrets")}, s.SysEnv); err != nil {
			t.Fatalf("%s: %v\n%s", goos, err, s.out)
		}
		if len(*s.calls) != 0 {
			t.Errorf("%s: service calls: %v", goos, *s.calls)
		}
		for _, p := range []string{s.service().path, filepath.Join(s.home, ".local", "bin", "secret-proxy"), filepath.Join(s.home, ".zshrc")} {
			if files.Exists(p) {
				t.Errorf("%s: wrote %s", goos, p)
			}
		}
		if !files.Exists(cfgPath) || !files.Exists(filepath.Join(state, "bundle.pem")) {
			t.Errorf("%s: config or CA missing", goos)
		}
		if out := s.out.String(); !strings.Contains(out, "➖ background service left alone") || !strings.Contains(out, "setup -service") {
			t.Errorf("%s: output:\n%s", goos, out)
		}
	}
}

// launchd may still hold the job right after bootout: reloadAgent waits
// for it to go, retries the bootstrap, and on giving up says how to load
// it by hand.
func TestReloadAgentRetries(t *testing.T) {
	defer func(p time.Duration) { svcPoll = p }(svcPoll)
	svcPoll = time.Millisecond
	s, _, _ := setupSys(t, "darwin")
	var calls []string
	prints, fails := 50, 2 // launchd holds the job past svcPolls: a slow stop
	s.svc = func(_ string, args ...string) error {
		calls = append(calls, args[0])
		switch args[0] {
		case "print":
			if prints--; prints >= 0 {
				return nil // still there
			}
			return errors.New("gone")
		case "bootstrap":
			if fails--; fails >= 0 {
				return errors.New("Bootstrap failed: 5: Input/output error")
			}
		}
		return nil
	}
	if err := s.reloadAgent(s.service()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, " "); got != "bootout "+strings.Repeat("print ", 51)+strings.TrimSpace(strings.Repeat("bootstrap ", 3)) {
		t.Errorf("calls: %s", got)
	}
	fails = 1000
	err := s.reloadAgent(s.service())
	if err == nil || !strings.Contains(err.Error(), "Input/output error") || !strings.Contains(err.Error(), "launchctl bootstrap gui/4242 ~/Library/LaunchAgents/local.secret-proxy.plist") {
		t.Errorf("err = %v", err)
	}
}

func TestSetupRefusals(t *testing.T) {
	s, state, cfgPath := setupSys(t, "darwin")
	must(t, os.MkdirAll(state, 0o700))
	must(t, os.WriteFile(cfgPath, []byte(`{"secrets": [`), 0o600))
	if err := Setup(state, cfgPath, nil, s.SysEnv); err == nil || !strings.Contains(err.Error(), "fix it") {
		t.Errorf("broken config: %v", err)
	}
	must(t, os.WriteFile(cfgPath, []byte(`{"store": "keychain", "secrets": [{"name": "A", "placeholder": "a-proxymanaged-0000000", "hosts": ["a.example"], "headers": ["Authorization"]}]}`), 0o600))
	if err := Setup(state, cfgPath, []string{"-store", "dir:/tmp/x"}, s.SysEnv); err == nil || !strings.Contains(err.Error(), "already uses store keychain for 1 secret") {
		t.Errorf("-store on an existing config: %v", err)
	}
	s.goos = "windows"
	if err := Setup(state, cfgPath, nil, s.SysEnv); err == nil {
		t.Error("setup ran on windows")
	}
	if len(*s.calls) != 0 {
		t.Errorf("service calls: %v", *s.calls)
	}
}

// An existing config with stored values: setup prints none of them.
func TestSetupPrintsNoValue(t *testing.T) {
	s, state, cfgPath := setupSys(t, "darwin")
	must(t, os.MkdirAll(state, 0o700))
	st := filepath.Join(state, "store")
	must(t, (store.DirStore{Dir: st}).Set("TEST_KEY", realVal))
	must(t, os.WriteFile(cfgPath, []byte(`{"store": "dir:`+st+`", "secrets": [{"name": "TEST_KEY", "placeholder": "`+ph+`", "hosts": ["api.example.com"], "headers": ["Authorization"]}]}`), 0o600))
	if err := Setup(state, cfgPath, nil, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	noValue(t, "setup", s.out.String()+s.errOut.String())
	if !strings.Contains(s.out.String(), "1 secret(s), store dir:") {
		t.Errorf("output:\n%s", s.out)
	}
}

// A path with "--" can't sit in an XML comment: the filled plist must
// still parse.
func TestPlistFor(t *testing.T) {
	// launchd must run serve with -log on the LaunchAgent's log path
	// (serve rotates it; without -log it grows unbounded).
	dec := xml.NewDecoder(strings.NewReader(plistFor("/tmp/a--b/secret-proxy", "/tmp/x--y.log", []string{"-state", "/s--t & <u>"})))
	var args []string
	inArgs, inString, lastKey := false, false, ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("plist with -- in a path: %v", err)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			inString = v.Name.Local == "string" || v.Name.Local == "key"
			if v.Name.Local == "array" && lastKey == "ProgramArguments" {
				inArgs = true
			}
		case xml.EndElement:
			inString = false
			if v.Name.Local == "array" {
				inArgs = false
			}
		case xml.CharData:
			if !inString {
				continue
			}
			if inArgs {
				args = append(args, string(v))
			} else {
				lastKey = string(v)
			}
		}
	}
	if want := []string{"/tmp/a--b/secret-proxy", "-state", "/s--t & <u>", "serve", "-log", "/tmp/x--y.log"}; strings.Join(args, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("ProgramArguments = %q, want %q", args, want)
	}
}

// The real binary's setup only with --dry-run, a fake HOME, and a PATH
// whose launchctl and systemctl only leave a mark: nothing reaches the
// real service manager.
func TestSetupBinaryDryRun(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "secret-proxy")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/luizomf/secret-proxy/cmd/secret-proxy").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	stubs, home, mark := filepath.Join(dir, "stubs"), filepath.Join(dir, "home"), filepath.Join(dir, "called")
	must(t, os.MkdirAll(stubs, 0o755))
	must(t, os.MkdirAll(home, 0o700))
	for _, n := range []string{"launchctl", "systemctl"} {
		must(t, os.WriteFile(filepath.Join(stubs, n), []byte("#!/bin/sh\necho \"$0 $*\" >> '"+mark+"'\nexit 1\n"), 0o755))
	}
	state := filepath.Join(home, "state")
	cmd := exec.Command(bin, "-state", state, "-config", filepath.Join(state, "config.json"), "setup", "--dry-run", "-service", "-store", "dir:"+filepath.Join(state, "secrets"))
	cmd.Env = []string{"HOME=" + home, "PATH=" + stubs, "SHELL=/bin/zsh"}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "dry run: nothing changes") || !strings.Contains(string(out), "would  write") {
		t.Fatalf("%v\n%s", err, out)
	}
	if b, err := os.ReadFile(mark); err == nil {
		t.Errorf("dry run called the service manager:\n%s", b)
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("dry run wrote into HOME: %v", entries)
	}
}

// The rc check wants a real eval line, not a mention in a comment or
// another command's env.
func TestHasEnvLine(t *testing.T) {
	for rc, want := range map[string]bool{
		"eval \"$(secret-proxy env)\"\n":                                  true,
		"  eval \"$(\"$HOME/.local/bin/secret-proxy\" -state /x env)\"\n": true,
		"# secret-proxy: see eval \"$(secret-proxy env)\"\n":              false,
		"alias sp=secret-proxy\neval \"$(direnv hook zsh env)\"\n":        false,
		"": false,
	} {
		if got := hasEnvLine([]byte(rc)); got != want {
			t.Errorf("%q: %v, want %v", rc, got, want)
		}
	}
}

// A state dir others can read (it holds the CA key) is tightened.
func TestSetupTightensStateDir(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	must(t, os.MkdirAll(state, 0o755))
	must(t, os.Chmod(state, 0o755))
	if err := Setup(state, cfgPath, []string{"-store", "dir:" + filepath.Join(state, "s")}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(state); fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode %o", fi.Mode().Perm())
	}
}

// With $SHELL unset (ssh, docker exec) setup can't pick an rc file: it
// gives the lines to add, the PATH line included when the binary's
// folder isn't on PATH.
func TestRcStepNoShell(t *testing.T) {
	f := newFakeSys(t, "linux", "PATH=/usr/bin:/bin")
	bin := filepath.Join(f.home, ".local", "bin", "secret-proxy")
	got := f.SysEnv.rcStep(bin, filepath.Join(f.home, "state"), "").describe(f.SysEnv, false)
	for _, want := range []string{"$SHELL is unset", `export PATH="$HOME/.local/bin:$PATH"`, `eval "$(`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

// env puts ~/.local/bin on PATH when it runs from there and no
// secret-proxy is on PATH yet, so eval "$(~/.local/bin/secret-proxy env)"
// alone makes `secret-proxy add` work in a shell that never read the rc
// file (README walk-through: an agent over SSH).
func TestEnvPathLine(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin", "secret-proxy")
	must(t, os.MkdirAll(filepath.Dir(bin), 0o755))
	must(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755))
	if got, want := envPathLine(bin, home, false), "export PATH="+shellQuote(filepath.Dir(bin))+`:"$PATH"`; got != want {
		t.Errorf("installed, not on PATH: %q, want %q", got, want)
	}
	if got := envPathLine(bin, home, true); got != "" {
		t.Errorf("already on PATH: %q", got)
	}
	if got := envPathLine(filepath.Join(home, "src", "secret-proxy"), home, false); got != "" {
		t.Errorf("a build in a checkout: %q", got)
	}
}

// macOS over SSH: setup says up front that add and set store into the
// Keychain through the running proxy from this session (README
// walk-through: all ✅, then add failed with the Keychain locked). Not on
// Linux, not outside SSH.
func TestSetupKeychainOverSSH(t *testing.T) {
	ssh := "SSH_CONNECTION=10.0.0.2 50000 10.0.0.3 22"
	for _, tc := range []struct {
		goos, env, store, want, not string
	}{
		{"darwin", ssh, "keychain", "hand the value to the running proxy", "-store dir"},
		{"darwin", ssh, "keychain-acl", "hand the value to the running proxy", "-store dir"},
		{"darwin", "", "keychain", "", "over SSH"},
		{"linux", ssh, "dir:", "", "over SSH"},
	} {
		if tc.store == "keychain-acl" && runtime.GOOS != "darwin" {
			continue // store.New refuses it off a real Mac, whatever the fake goos
		}
		s, state, cfgPath := setupSys(t, tc.goos)
		s.environ = append(s.environ, tc.env)
		store := tc.store
		if store == "dir:" {
			store += filepath.Join(s.home, "secrets")
		}
		if err := Setup(state, cfgPath, []string{"-service", "-store", store}, s.SysEnv); err != nil {
			t.Fatal(err)
		}
		out := s.out.String()
		if tc.want != "" && !strings.Contains(out, tc.want) || tc.not != "" && strings.Contains(out, tc.not) {
			t.Errorf("%s %s %q:\n%s", tc.goos, tc.store, tc.env, out)
		}
		if strings.Contains(out, "unlock-keychain") && (!strings.Contains(out, "never pass it with -p, never give it to an agent") || strings.Contains(out, "unlock-keychain -p")) {
			t.Errorf("%s: the unlock advice must keep the password away from an agent:\n%s", tc.store, out)
		}
	}
}

// setup -rc for a state elsewhere, without -service, can't touch the rc
// file (it opts shells into the default install): it says so and prints
// the line instead of doing nothing silently. doctor's fix for that state
// doesn't send it there.
func TestSetupRcOtherState(t *testing.T) {
	s, state, cfgPath := setupSys(t, "linux")
	if err := Setup(state, cfgPath, []string{"-store", "dir:" + filepath.Join(s.home, "secrets"), "-rc"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	out := s.out.String()
	if files.Exists(filepath.Join(s.home, ".zshrc")) || !strings.Contains(out, "-rc left your rc file alone") || !strings.Contains(out, "env)\"") {
		t.Errorf("setup -rc, other state:\n%s", out)
	}
}
