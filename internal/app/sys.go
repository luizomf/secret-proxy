package app

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/store"
)

// SysEnv is the machine around setup, doctor, list and remove: the OS, home,
// environment, terminal and the service manager. main builds the real one
// with RealSys; tests build fakes, so no test reaches launchd, systemd, the
// real home or the real environment.
type SysEnv struct {
	goos     string
	home     string
	uid      int
	environ  []string
	exe      string // this binary, symlinks resolved
	in       *bufio.Reader
	tty      bool
	out, err io.Writer
	newStore func(spec string) (store.Store, error)
	// svc runs launchctl or systemctl (by name, through PATH) and is the
	// only way these commands reach the service manager.
	svc func(name string, args ...string) error
	// probeProxy tells whether secret-proxy answers on addr
	// (proxyAnswers); tests replace it unless they run a proxy.
	probeProxy func(addr, state string) error
	// caClients lists running processes that use bundle (stale.go); nil
	// where doctor can't look, and in tests unless they set it.
	caClients func(bundle string) ([]caClient, error)
	// systemdDown reports that systemd isn't running here (Linux: no
	// /run/systemd/system, as sd_booted checks); nil means it is (tests).
	systemdDown func() bool
	// systemdVersion is the systemd release systemd-creds reports
	// (store.SystemdVersion); nil means it can't tell (tests, unless set).
	systemdVersion func() (int, error)
	// gitCredential asks git's credential helpers for https://host
	// (gitCredentialFill); nil skips doctor's check (tests, unless set).
	gitCredential func(host string) (user, pass string, err error)
	// hostCaptured tells whether host capture is on for uid: known is
	// false where it can't tell (nil: tests, unless set).
	hostCaptured func(uid int) (on, known bool)
	// captureCoverage reads host capture's installed config, and
	// lookupHost resolves a bound host (doctor_capture.go); nil for
	// either: doctor can't tell (tests, unless set).
	captureCoverage func() (captureView, error)
	lookupHost      func(ctx context.Context, host string) ([]netip.Addr, error)
	// pythonSSL is the python3 on PATH and the TLS library its ssl module
	// names (pythonSSL in doctor.go); nil skips doctor's check (tests,
	// unless set).
	pythonSSL func() (py, lib string)
	// nodeVersion is the node on PATH and its version (nodeVersion in
	// doctor.go); nil skips doctor's check (tests, unless set).
	nodeVersion func() (path, version string)
	// outsideGUI says where this process runs when that surely isn't the
	// Mac's GUI session (store.SurelyOutsideGUI); nil goes by the SSH
	// variables alone (tests, unless set).
	outsideGUI func() string
}

// RealSys is the environment the commands act on: this user, this
// machine, the real service manager.
func RealSys() SysEnv {
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	home, _ := os.UserHomeDir()
	return SysEnv{
		goos: runtime.GOOS, home: home, uid: os.Getuid(), environ: os.Environ(), exe: exe,
		in: bufio.NewReader(os.Stdin), tty: isTerminal(os.Stdin), out: os.Stdout, err: os.Stderr,
		newStore: store.New, svc: runService, probeProxy: proxyAnswers, caClients: realCAClients(runtime.GOOS),
		systemdDown:    func() bool { return runtime.GOOS == "linux" && !files.Exists("/run/systemd/system") },
		systemdVersion: store.SystemdVersion,
		gitCredential:  gitCredentialFill, hostCaptured: capture.On, pythonSSL: pythonSSL, nodeVersion: nodeVersion,
		captureCoverage: installedCapture, lookupHost: resolveHost,
		outsideGUI: store.SurelyOutsideGUI,
	}
}

// serviceTimeout bounds a service-manager command that waits for the
// proxy to stop (a restart, a bootout), which may take the units' whole
// stop timeout (45 s) while a token renewal finishes (serve: stopWait).
// queryTimeout bounds the rest (print, is-active).
var serviceTimeout, queryTimeout = 60 * time.Second, 10 * time.Second

// stopping are the service-manager verbs that may wait for a stop.
var stopping = []string{"bootout", "bootstrap", "kickstart", "restart", "stop", "enable", "disable", "daemon-reload"}

// timeoutFor is how long a service-manager command with args may run.
func timeoutFor(args []string) time.Duration {
	if slices.ContainsFunc(args, func(a string) bool { return slices.Contains(stopping, a) }) {
		return serviceTimeout
	}
	return queryTimeout
}

// runService runs a service-manager command with a timeout. A failure
// carries the last line of its output (launchctl and systemctl print no
// secrets).
func runService(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeoutFor(args))
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: launchctl or systemctl, with our own arguments
	cmd.WaitDelay = 2 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		if store.MissingTool(err) {
			return toolMissingError{name}
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, lines[len(lines)-1])
	}
	return nil
}

// svcPoll is how often reloadAgent asks launchd again; svcPolls bounds it.
var svcPoll, svcPolls = 250 * time.Millisecond, 20

// reloadAgent boots the LaunchAgent out and in again. bootout returns
// before launchd has let go of the job, and a bootstrap then fails
// ("Bootstrap failed: 5: Input/output error"), so it waits for the job to
// be gone (as long as a stop may take: serviceTimeout) and retries the
// bootstrap for a few seconds.
func (e SysEnv) reloadAgent(s service) error {
	job := s.domain() + "/" + launchdLabel
	_ = e.svc("launchctl", "bootout", job) // not loaded is fine
	for end := time.Now().Add(serviceTimeout); time.Now().Before(end) && e.svc("launchctl", "print", job) == nil; {
		time.Sleep(svcPoll)
	}
	var err error
	for range svcPolls {
		if err = e.svc("launchctl", "bootstrap", s.domain(), s.path); err == nil {
			return nil
		}
		time.Sleep(svcPoll)
	}
	return fmt.Errorf("%w; the proxy is not loaded now. Try again: launchctl bootstrap %s %s", err, s.domain(), shellQuote(s.e.tilde(s.path)))
}

func (e SysEnv) getenv(k string) string {
	for _, kv := range e.environ {
		if n, v, ok := strings.Cut(kv, "="); ok && n == k {
			return v
		}
	}
	return ""
}

// overSSH reports a shell that came in over SSH, by store's rule.
func (e SysEnv) overSSH() bool { return store.OverSSH(e.getenv) }

// whereOutsideGUI is where this process runs when that surely isn't the
// Mac's GUI session, where the login Keychain hands out values, or "".
func (e SysEnv) whereOutsideGUI() string {
	switch {
	case e.outsideGUI != nil:
		return e.outsideGUI()
	case e.overSSH():
		return "in an SSH session"
	}
	return ""
}

// tilde shortens a path under home to ~/... for display.
func (e SysEnv) tilde(p string) string {
	if e.home != "" {
		if rest, ok := strings.CutPrefix(p, e.home+string(filepath.Separator)); ok {
			return "~/" + rest
		}
	}
	return p
}

const launchdLabel = "local.secret-proxy"

//go:embed units/local.secret-proxy.plist
var plistTemplate string

//go:embed units/secret-proxy.service
var unitTemplate string

// service describes the background service on this OS: where its file
// goes and the commands that load, restart and query it.
type service struct {
	e    SysEnv
	path string // LaunchAgent plist or systemd user unit
	log  string // macOS log file; "" on Linux (journald)
}

func (e SysEnv) service() service {
	if e.goos == "darwin" {
		return service{
			e, filepath.Join(e.home, "Library", "LaunchAgents", launchdLabel+".plist"),
			filepath.Join(e.home, "Library", "Logs", "secret-proxy.log"),
		}
	}
	return service{e, filepath.Join(e.home, ".config", "systemd", "user", "secret-proxy.service"), ""}
}

func (s service) domain() string { return fmt.Sprintf("gui/%d", s.e.uid) }

func (s service) installed() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

// running asks the service manager whether the service is loaded/active.
func (s service) running() bool {
	if s.e.goos == "darwin" {
		return s.e.svc("launchctl", "print", s.domain()+"/"+launchdLabel) == nil
	}
	return s.e.svc("systemctl", "--user", "is-active", "--quiet", "secret-proxy") == nil
}

// toolMissingError: the service manager's command isn't on this machine.
type toolMissingError struct{ name string }

func (t toolMissingError) Error() string { return t.name + ": not found on this machine" }

// isToolMissing: err is name failing to start for not being installed.
func isToolMissing(err error, name string) bool {
	var t toolMissingError
	return errors.As(err, &t) && t.name == name
}

// systemdNotRunning: on Linux, systemd isn't PID 1 (a container, WSL
// without systemd, a minimal server). Files only: setupPlan and dry runs
// may ask it.
func (e SysEnv) systemdNotRunning() bool {
	return e.goos == "linux" && e.systemdDown != nil && e.systemdDown()
}

// oldSystemd: on Linux, systemd-creds reports a release older than 256,
// whose systemd-creds has no --user, so the systemd-creds store can't
// work here. Can't tell (no answer, nil in tests) is not old: then the
// store's own error names the fix at the first add.
func (e SysEnv) oldSystemd() (int, bool) {
	if e.goos != "linux" || e.systemdVersion == nil {
		return 0, false
	}
	v, err := e.systemdVersion()
	return v, err == nil && v < store.MinSystemd
}

// noUserManager: err is systemctl --user failing because this session
// has no user manager to talk to (su, sudo -u, docker exec: no login).
func noUserManager(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Failed to connect to")
}

// noSystemd: on Linux, nothing can run a background service for this
// user: systemd isn't running, systemctl isn't installed, or it can't
// reach a user manager. The proxy then runs by hand. Asks the service
// manager: never call it where nothing may reach it (setupPlan, dry runs).
func (e SysEnv) noSystemd() bool {
	if e.goos != "linux" {
		return false
	}
	if e.systemdNotRunning() {
		return true
	}
	err := e.svc("systemctl", "--user", "show-environment")
	return isToolMissing(err, "systemctl") || noUserManager(err)
}

// withoutSystemd is the fix when there's no service manager: run the
// proxy yourself.
func withoutSystemd(self string) string {
	return "run it yourself and keep it running: " + self + " serve &  (or under your own supervisor; docs/install.md, Without systemd)"
}

// lingerHint: systemd runs, but this session has no user manager.
const lingerHint = "To use systemd instead: sudo loginctl enable-linger $USER, then log in again (a real login, not su or sudo -u)"

// noServiceLine is setup's and doctor's line for a machine where nothing
// runs the background service.
func noServiceLine(why, self string) string {
	return "no background service: " + why + "; " + withoutSystemd(self)
}

// startCmd, restartCmd: what a person types; doctor prints them as fixes.
func (s service) startCmd() string {
	if s.e.goos == "darwin" {
		return "launchctl bootstrap " + s.domain() + " " + shellQuote(s.e.tilde(s.path))
	}
	return "systemctl --user enable --now secret-proxy"
}

func (s service) restartCmd() string {
	if s.e.goos == "darwin" {
		return "launchctl kickstart -k " + s.domain() + "/" + launchdLabel
	}
	return "systemctl --user restart secret-proxy"
}

// portHolderCmd is a command that shows what listens on addr's port.
func (e SysEnv) portHolderCmd(addr string) string {
	_, port, _ := net.SplitHostPort(addr) // the config's listen address, validated
	if e.goos == "darwin" {
		return "lsof -nP -iTCP:" + port + " -sTCP:LISTEN"
	}
	return "ss -ltnp 'sport = :" + port + "'"
}

// logHint is where the proxy's log is read.
func (s service) logHint() string {
	if s.log != "" {
		return "tail " + shellQuote(s.e.tilde(s.log))
	}
	return "journalctl --user -u secret-proxy -n 20"
}

// shellQuote quotes s for sh when it needs it. ~/ stays unquoted so the
// shell still expands it.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:=,@+%", r))
	}) {
		return s
	}
	if rest, ok := strings.CutPrefix(s, "~/"); ok {
		return "~/" + shellQuote(rest)
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// selfCmd is how fixes and the rc line call this binary: plain
// "secret-proxy" for the default state, else with both flags spelled out.
func selfCmd(state, cfgPath string) string {
	if filepath.Clean(state) == filepath.Clean(DefaultState()) && MayCreateConfig(cfgPath) {
		return "secret-proxy"
	}
	return "secret-proxy -state " + shellQuote(state) + " -config " + shellQuote(cfgPath)
}

// yes asks a [y/N] question on a terminal. Anything but y/yes, and EOF,
// is no.
func (e SysEnv) yes(prompt string) bool {
	fmt.Fprint(e.err, prompt)
	line, _ := e.in.ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}
