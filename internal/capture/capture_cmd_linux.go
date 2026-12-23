package capture

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
)

// `secret-proxy capture ...`: one command on, one off, and a try that
// reverts itself. Everything it installs is generated here; nobody writes
// a firewall rule or a unit by hand.

const captureUsage = `usage: sudo secret-proxy capture <on|try|confirm|off|status>

Host capture (Linux): every program of your user reaches the proxy without
HTTPS_PROXY. A firewall rule sends your TCP 443 connections to non-local
addresses through a small catcher; a host you bound a key to goes to your
proxy, every other connection goes on untouched.

  try [5m]   turn it on for a while: it turns itself off again unless you
             run 'capture confirm' (a reboot also leaves it off)
  confirm    keep what 'try' turned on, also across reboots
  on         turn it on and keep it (try + confirm in one step)
  off        turn it off: new connections are direct at once
             (-purge also removes the unit files, config, binary and user)
  status     on or off, a pending revert, the catcher's counters

Flags for on and try:
  -alert CMD          run CMD (sh -c) as you when capture stops protecting:
                      SECRET_PROXY_EVENT is proxy-down, proxy-up, stopped
                      or gave-up
  -on-proxy-down M    direct (default): while your proxy is unreachable,
                      connections to bound hosts go out untouched, with the
                      placeholder: a 401 and no leak. refuse: reset them
  -exclude CIDR       never capture this range (repeat); loopback and
                      multicast never are, private ones only with -include
  -include CIDR       capture this private, CGNAT or ULA range too (repeat):
                      a LAN or tailnet server; never loopback, multicast or
                      IPv6 link-local, and -exclude wins where both match
  -proxy ADDR         your proxy, when it isn't the config's 'listen'

It fails open: if the catcher stops for any reason, its rules vanish with
it and traffic is direct. Programs reaching a bound host get the proxy's
certificate, so they must trust its CA (secret-proxy env sets that up for
shells); mark a binding explicit_only to keep capture away from its hosts.`

// What capture installs. The binary is a root-owned copy: a system unit
// must never run a file the captured user can write. User is the
// catcher's system user.
const (
	User             = "secret-proxy-capture"
	captureBin       = "/usr/local/sbin/secret-proxy-capture"
	captureUnit      = "secret-proxy-capture.service"
	captureAlertPath = "secret-proxy-capture-alert.path"
	captureAlertUnit = "secret-proxy-capture-alert.service"
	captureGaveUp    = "secret-proxy-capture-gave-up.service"
	captureRevert    = "secret-proxy-capture-revert"
	unitDir          = "/etc/systemd/system"
)

func captureUnits() map[string]string {
	return map[string]string{
		captureUnit: `[Unit]
Description=secret-proxy host capture: the catcher
Documentation=https://github.com/luizomf/secret-proxy
After=network.target
# A catcher that keeps crashing gives up: failed means no rules, so
# traffic is direct, and one gave-up alert. Two minutes, so a start that
# hangs every time (15 s each before it exits) also gets there.
StartLimitIntervalSec=120
StartLimitBurst=5
OnFailure=` + captureGaveUp + `

[Service]
Type=notify
NotifyAccess=main
User=` + User + `
ExecStart=` + captureBin + ` capture serve
# The redirect lives in a table the catcher's nft child owns: the kernel
# removes it when the catcher exits, however it exits. This hook only
# reports a stop that wasn't asked for.
ExecStopPost=+` + captureBin + ` capture stop-event
Restart=always
RestartSec=1
WatchdogSec=10
# SIGKILL, not the default SIGABRT: a process dumping core keeps what it
# holds until the dump is written, and the nft child holds the table. For
# that long the redirect would point at a port nobody listens on.
WatchdogSignal=SIGKILL
# And no core dump at all, whoever sends the signal (systemctl kill -s ABRT
# takes the catcher and its nft child together). 1, not 0: a core piped to
# a handler such as systemd-coredump ignores the limit, except that the
# kernel skips the dump when it is exactly 1 (core(5)). Not covered: a
# core_pattern that is a socket (@..., Linux 6.16+), which has no limit.
LimitCORE=1
# A start that hangs: the catcher gives up by itself after 15 s and says
# where it was; this is the backstop, and the only bound when the hang
# stops the Go scheduler itself. 20 s, so that such a start, repeated,
# still makes five in the start limit's two minutes and gives up.
TimeoutStartSec=20
# Only to load its own table; dropped once that is done.
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
LimitNOFILE=524288
TasksMax=512
RuntimeDirectory=secret-proxy-capture-alert
RuntimeDirectoryPreserve=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
`,
		captureAlertPath: `[Unit]
Description=secret-proxy host capture: alert events

[Path]
DirectoryNotEmpty=` + captureSpool + `

[Install]
WantedBy=multi-user.target
`,
		captureAlertUnit: `[Unit]
Description=secret-proxy host capture: run the alert command
# A crash loop raises events in a burst: a start limit here would end
# the alerts exactly when they matter.
StartLimitIntervalSec=0

[Service]
Type=oneshot
# A hook that hangs must not hold back the alerts after it.
TimeoutStartSec=5min
ExecStart=` + captureBin + ` capture alert-drain
`,
		captureGaveUp: `[Unit]
Description=secret-proxy host capture: the catcher gave up
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=` + captureBin + ` capture stop-event gave-up
`,
	}
}

// Run runs `secret-proxy capture`: host capture on, off, or its status.
// proxyListen reads a user's proxy address from their config
// (app.ConfigListen).
func Run(args []string, proxyListen func(configPath string) (string, error)) error {
	if len(args) == 0 {
		return cli.UsageError{Cmd: "capture", Msg: "capture needs what to do: on, try, confirm, off or status"}
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Println(captureUsage)
		return nil
	case "serve":
		fs := flag.NewFlagSet("capture serve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", captureConfigPath, "")
		noRules := fs.Bool("no-rules", false, "")
		if err := fs.Parse(rest); err != nil || fs.NArg() > 0 {
			return errors.New("usage: secret-proxy capture serve [-config FILE] [-no-rules]  (systemd runs this; see 'secret-proxy capture help')")
		}
		return captureServe(*cfgPath, *noRules)
	case "probe":
		return captureProbe(os.Stdout)
	case "status":
		return captureStatusCmd(os.Stdout)
	}
	if !slices.Contains(captureRootCmds, cmd) {
		return errors.New(captureUnknownCmd)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("capture %s changes the firewall and installs a system service: run it with sudo (sudo %s capture %s)", cmd, os.Args[0], cmd)
	}
	switch cmd {
	case "on", "try":
		return captureOn(cmd == "try", rest, proxyListen)
	case "confirm":
		return captureConfirm()
	case "off":
		return captureOff(rest)
	case "stop-event":
		return captureStopEvent(rest)
	case "alert-drain":
		return captureAlertDrain(captureSpool, captureAlertConfigPath, runAlert)
	}
	return errors.New(captureUnknownCmd)
}

// captureRootCmds are the subcommands that need root, the ones the sudo
// hint may name. systemd and the stop hook run the last two.
var captureRootCmds = []string{"on", "try", "confirm", "off", "stop-event", "alert-drain"}

// sh runs a command and returns its combined output, trimmed.
func sh(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // G204: systemctl, useradd and the like, with our own arguments
	return strings.TrimSpace(string(out)), err
}

// systemctl runs systemctl; an error carries its output. A variable for
// the tests.
var systemctl = func(args ...string) error {
	if out, err := sh("systemctl", args...); err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), orElse(out, err.Error()))
	}
	return nil
}

func orElse(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// sudoUser is the person behind sudo: the one user capture takes.
func sudoUser() (*user.User, error) {
	id := os.Getenv("SUDO_UID")
	if id == "" {
		return nil, errors.New("capture takes the traffic of the user who runs it through sudo, and SUDO_UID isn't set: run `sudo secret-proxy capture ...` from your own account, not from a root shell")
	}
	u, err := user.LookupId(id)
	if err != nil {
		return nil, fmt.Errorf("user %s: %w", id, err)
	}
	return u, nil
}

// userProxy finds the user's proxy address: their config's listen.
func userProxy(u *user.User, proxyListen func(string) (string, error)) string {
	state := filepath.Join(u.HomeDir, ".local", "state", "secret-proxy")
	if listen, err := proxyListen(filepath.Join(state, "config.json")); err == nil {
		return listen
	}
	return "127.0.0.1:3128"
}

func captureOn(try bool, args []string, proxyListen func(string) (string, error)) error {
	a, err := parseOn(try, args)
	if err != nil {
		return err
	}
	cfg, wait := a.cfg, a.wait
	if !files.Exists("/run/systemd/system") {
		return errors.New("capture needs systemd: it is what guarantees the rules go away with the catcher's unit")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return errors.New("capture needs nftables: install it (dnf install nftables / apt install nftables)")
	}
	u, err := sudoUser()
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	cfg.UID = uid
	if a.alert != "" {
		cfg.Alert, cfg.AlertUser = []string{"/bin/sh", "-c", a.alert}, u.Username
	}
	// Running it again (to update the catcher) keeps what the last run
	// for this user set; a flag given now wins, and an empty one clears.
	if prev, err := loadConfig(captureAlertConfigPath); err == nil && prev.UID == uid {
		if kept := keepPrevious(cfg, prev, a.set); len(kept) > 0 {
			fmt.Printf("kept from the last run: %s\n", strings.Join(kept, "; "))
		}
	}
	if cfg.Proxy == "" {
		cfg.Proxy = userProxy(u, proxyListen)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if w := includeWarning(cfg); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	if _, err := FetchHosts(context.Background(), &http.Client{Timeout: 3 * time.Second}, cfg.Proxy); err != nil {
		return fmt.Errorf("%s's proxy doesn't answer on %s (%w). Capture hands bound hosts to it, so start it first (`secret-proxy setup`, then `secret-proxy doctor`); a proxy older than capture needs an update. -proxy ADDR names another address", u.Username, cfg.Proxy, err)
	}
	return captureStart(cfg, u, try, wait)
}

// captureStart turns capture on for u with cfg, checked and its proxy
// answering: a trial (try) arms its revert first, to fire wait from now.
// Whatever fails after that turns capture off.
func captureStart(cfg *Config, u *user.User, try bool, wait time.Duration) error {
	if try && systemctl("is-enabled", "--quiet", captureUnit) == nil {
		return errors.New("capture is already on and confirmed, so a trial couldn't revert to off across a reboot. Turn it off first (sudo secret-proxy capture off), or change it with `capture on`")
	}
	// The revert is armed before anything is on, and lives in systemd:
	// it fires whatever happens to this terminal.
	// A revert that fired a moment ago may still be loaded: a transient
	// unit of that name can't be created until it is gone. Both fail when
	// none is loaded, the usual case.
	armed := disarmRevert()
	_ = systemctl("stop", captureRevert+".service")
	_ = systemctl("reset-failed", captureRevert+".service")
	// A trial's timer that survived its stop would turn this `on` off
	// later. (A new trial fails to arm its own on it, and goes off now.)
	if armed != nil && !try {
		return armed
	}
	if try {
		if out, err := sh("systemd-run", "--quiet", "--unit", captureRevert, "--on-active="+wait.String(), "--timer-property=AccuracySec=1s",
			"--description=secret-proxy capture: revert unless confirmed",
			"systemctl", "stop", captureUnit, captureAlertPath); err != nil {
			captureStop() // a trial already running just lost its timer
			return fmt.Errorf("can't arm the revert timer, so capture is off: %s", orElse(out, err.Error()))
		}
	}
	if err := installCapture(cfg); err != nil {
		captureStop()
		return err
	}
	// A catcher that gave up is failed and at its start limit: asking
	// again starts the count again. Best effort: the restart below
	// reports a unit that still can't start.
	_ = systemctl("reset-failed", captureUnit, captureAlertPath, captureAlertUnit)
	// Events spooled while nothing delivered them (a failed start, a
	// revert) belong to a run that is over: delivered now, they would
	// raise a false alarm just as capture comes up. With the path
	// unit active, a running capture's events are being delivered: keep
	// them.
	dropped, err := captureDropStale(captureSpool, systemctl("is-active", "--quiet", captureAlertPath) == nil)
	if len(dropped) > 0 {
		fmt.Printf("dropped alert events from before this start, never delivered: %s\n", strings.Join(dropped, " "))
	}
	if err != nil {
		fmt.Printf("couldn't empty %s (%v): an alert from before may follow\n", captureSpool, err)
	}
	// restart: a catcher already running takes the new binary and config.
	if err := systemctl("restart", captureUnit); err != nil {
		captureStop()
		return fmt.Errorf("the catcher didn't start, so capture is off: %w\n  journalctl -u %s -n 20", err, captureUnit)
	}
	if w := startAlerts(cfg); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	if out, err := runAs(u, nil, captureBin, "capture", "probe"); err != nil {
		captureStop()
		return fmt.Errorf("capture turned on, but a test connection as %s didn't come through it, so it is off again:\n%s", u.Username, out)
	}
	if try {
		fmt.Printf("capture is on for %s, on trial: it turns itself off in %s.\n  keep it:      sudo secret-proxy capture confirm\n  turn it off:  sudo secret-proxy capture off\n", u.Username, wait)
		return nil
	}
	if err := systemctl("enable", captureUnit, captureAlertPath); err != nil {
		return err
	}
	fmt.Printf("capture is on for %s, and stays on across reboots.\n  turn it off:  sudo secret-proxy capture off\n  look at it:   secret-proxy capture status\n", u.Username)
	return nil
}

// startAlerts starts the unit that runs cfg's alert command, and returns
// a warning when it can't: capture works without alerts, so it isn't
// turned off, but whoever set a command would count on it.
func startAlerts(cfg *Config) string {
	err := systemctl("start", captureAlertPath)
	if err == nil || len(cfg.Alert) == 0 {
		return ""
	}
	return fmt.Sprintf("warning: the alert command won't run: %s didn't start (%v). Capture itself is not affected; see `systemctl status %s`, then run this again", captureAlertPath, err, captureAlertPath)
}

// captureStop turns capture off now, and keeps it off across a reboot.
// The rules go with the catcher. Best effort, each step whatever the
// last did (a unit not loaded fails its stop); capture off then checks
// the outcome, that the table is gone.
func captureStop() {
	_ = systemctl("stop", captureUnit, captureAlertPath)
	_ = systemctl("stop", captureRevert+".timer")
	if files.Exists(filepath.Join(unitDir, captureUnit)) {
		_ = systemctl("disable", captureUnit, captureAlertPath)
	}
}

// installCapture is captureInstall; a test that must not reach the
// system swaps it.
var installCapture = captureInstall

// captureInstall writes the user, binary, config and units.
func captureInstall(cfg *Config) error {
	if err := preCheckConfigDir(); err != nil { // before anything is installed
		return err
	}
	if _, err := user.Lookup(User); err != nil {
		if out, err := sh("useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", User); err != nil {
			return fmt.Errorf("useradd %s: %s", User, orElse(out, err.Error()))
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	bin, err := os.ReadFile(self) //nolint:gosec // G304: this binary, which capture installs
	if err != nil {
		return err
	}
	// Written fresh, never moved out of a home: root's own file, with the
	// label of the directory it is born in.
	if err := files.WriteAtomic(captureBin, bin, 0o755); err != nil {
		return err
	}
	if _, err := exec.LookPath("restorecon"); err == nil {
		_, _ = sh("restorecon", captureBin) // a wrong label shows as the restart's error
	}
	dir := filepath.Dir(captureConfigPath)
	if err := ensureDir755(dir); err != nil { // the catcher reads its config
		return err
	}
	if err := checkConfigDir(dir); err != nil {
		return err
	}
	if err := writeConfigs(cfg); err != nil {
		return err
	}
	for name, text := range captureUnits() {
		if err := files.WriteAtomic(filepath.Join(unitDir, name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	return systemctl("daemon-reload")
}

// errRevertArmed: a trial's revert timer outlived its stop.
var errRevertArmed = errors.New("the trial's revert timer is still armed (it didn't stop), so capture would still turn itself off: run the command again, or see `systemctl status " + captureRevert + ".timer`")

// disarmRevert stops a trial's revert timer. With no trial running none
// is loaded and the stop fails, so what counts is that no timer is left
// armed: one would turn capture off later, after `on` or `confirm` said
// it stays on.
func disarmRevert() error {
	_ = systemctl("stop", captureRevert+".timer")
	if systemctl("is-active", "--quiet", captureRevert+".timer") == nil {
		return errRevertArmed
	}
	return nil
}

func captureConfirm() error {
	// The timer first: it can't fire between the check and the enable.
	if err := disarmRevert(); err != nil {
		return err
	}
	// One that fired a moment ago stops with no error, and reads active
	// until then, but its service is stopping capture: the unit may still
	// read active below, and an enable would bring capture back at boot.
	if systemctl("is-active", "--quiet", captureRevert+".service") == nil {
		return errors.New("the trial's time ran out a moment ago and capture is turning itself off: run `sudo secret-proxy capture try` again")
	}
	if err := systemctl("is-active", "--quiet", captureUnit); err != nil {
		return errors.New("capture isn't on (a trial that wasn't confirmed in time turned itself off): run `sudo secret-proxy capture try` again")
	}
	if err := systemctl("enable", captureUnit, captureAlertPath); err != nil {
		return err
	}
	fmt.Println("capture confirmed: it stays on, also across reboots. Turn it off with: sudo secret-proxy capture off")
	return nil
}

func captureOff(args []string) error {
	fs := flag.NewFlagSet("capture off", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	purge := fs.Bool("purge", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return cli.UsageError{Cmd: "capture", Msg: "capture off takes only -purge"}
	}
	captureStop()
	// The table belongs to the catcher's nft child; with both gone the
	// kernel has removed it. Say so only if it is true.
	if _, err := sh(nftPath(), "list", "table", "inet", captureTable); err == nil {
		return fmt.Errorf("the capture table is still loaded: something else holds it. See `nft list table inet %s` and `systemctl status %s`", captureTable, captureUnit)
	}
	if *purge {
		for name := range captureUnits() {
			os.Remove(filepath.Join(unitDir, name))
		}
		_ = systemctl("daemon-reload") // uninstalling: best effort, as the removes are
		os.Remove(captureConfigPath)
		os.Remove(captureAlertConfigPath)
		os.Remove(filepath.Dir(captureConfigPath)) // only if empty
		os.Remove(captureBin)
		os.RemoveAll(captureSpool)
		if _, err := user.Lookup(User); err == nil {
			_, _ = sh("userdel", User)
		}
		fmt.Println("capture is off and uninstalled: traffic is direct.")
		return nil
	}
	fmt.Println("capture is off: traffic is direct. (sudo secret-proxy capture off -purge also removes what it installed.)")
	return nil
}

func captureStatusCmd(w io.Writer) error {
	active := systemctl("is-active", "--quiet", captureUnit) == nil
	if !active {
		fmt.Fprintln(w, "capture: off (traffic is direct)")
		if out, _ := sh("systemctl", "is-failed", captureUnit); out == "failed" {
			fmt.Fprintf(w, "  the catcher gave up after crashing repeatedly: journalctl -u %s -n 30\n", captureUnit)
		}
		return nil
	}
	port := captureDefaultPort
	cfg, cerr := loadConfig(captureConfigPath)
	if cerr == nil {
		port = cfg.Port
	}
	s, err := Status(port)
	if err != nil {
		fmt.Fprintf(w, "capture: the unit is active but the catcher doesn't answer on port %d (%v): journalctl -u %s -n 30\n", port, err, captureUnit)
		return nil
	}
	name := strconv.Itoa(s.UID)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}
	fmt.Fprintf(w, "capture: on for %s\n", name)
	if systemctl("is-active", "--quiet", captureRevert+".timer") == nil {
		fmt.Fprintln(w, "  on trial: it turns itself off unless you run `sudo secret-proxy capture confirm`")
	} else if systemctl("is-enabled", "--quiet", captureUnit) != nil {
		fmt.Fprintln(w, "  not confirmed: it stays off after a reboot (sudo secret-proxy capture confirm)")
	}
	if !s.V6 {
		fmt.Fprintln(w, "  IPv4 only: this host has no IPv6 loopback, so IPv6 connections are not captured")
	}
	if cerr == nil {
		for _, l := range includeStatus(cfg, "") {
			fmt.Fprintln(w, l)
		}
	}
	if s.ProxyUp {
		fmt.Fprintf(w, "  proxy: answering, %d bound host pattern(s)\n", s.Hosts)
	} else {
		fmt.Fprintln(w, "  proxy: NOT answering: connections to bound hosts leave untouched (placeholders, so 401s); check `secret-proxy doctor`")
	}
	fmt.Fprintf(w, "  connections: %d captured, %d open; %d passed through, %d to the proxy, %d fell back, %d refused, %d unreachable\n",
		s.Captured, s.Open, s.Passthrough, s.Intercepted, s.Fallback, s.Refused, s.Failed)
	return nil
}

// runAs runs a command as u, without a shell, in a minimal environment
// plus env.
func runAs(u *user.User, env []string, name string, args ...string) (string, error) {
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	var groups []uint32
	if ids, err := u.GroupIds(); err == nil {
		for _, g := range ids {
			if n, err := strconv.Atoi(g); err == nil {
				groups = append(groups, uint32(n)) //nolint:gosec // G115: a gid from the system's group list
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)                                                                              //nolint:gosec // G204: the probe (this binary) or the configured alert command, as alert_user
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}} //nolint:gosec // G115: a uid and gid from the system's user list
	cmd.Dir = "/"
	cmd.Env = append([]string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username,
	}, env...)
	// A child left in the background holding the output must not hold
	// this call past its end.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// captureStopEvent is the unit's ExecStopPost (and, with "gave-up", its
// OnFailure unit): it leaves an alert event when the catcher stopped
// without being asked to.
func captureStopEvent(args []string) error {
	event := eventStopped
	if len(args) == 1 && args[0] == eventGaveUp {
		// OnFailure= also fires for a crash systemd is about to restart
		// (the unit passes through failed). Gave up means it stayed there.
		time.Sleep(3 * time.Second)
		if systemctl("is-failed", "--quiet", captureUnit) != nil {
			return nil //nolint:nilerr // not failed: systemd started it again, so nothing gave up
		}
		event = eventGaveUp
	} else if r := os.Getenv("SERVICE_RESULT"); r == "" || r == "success" {
		return nil
	} else {
		// Where it was: a start that hung (or froze) to the unit's
		// timeout leaves its last STATUS= only here, before the restart
		// clears it.
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, _ := exec.CommandContext(ctx, "systemctl", "show", "-P", "StatusText", captureUnit).Output()
		cancel()
		status := strings.TrimSpace(string(out))
		fmt.Printf("the catcher stopped: %s (%s %s), its last status: %q\n", r, os.Getenv("EXIT_CODE"), os.Getenv("EXIT_STATUS"), status)
	}
	if err := os.MkdirAll(captureSpool, 0o755); err != nil { //nolint:gosec // G301: the spool's files are empty; a name says only the time and the event
		return err
	}
	return touchNew(filepath.Join(captureSpool, fmt.Sprintf("%d-%s", time.Now().UnixNano(), event)))
}

var spoolName = regexp.MustCompile(`^[0-9]{1,20}-(` + strings.Join(captureEvents, "|") + `)$`)

// captureAlertDrain runs the alert command once per event in the spool,
// oldest first, and empties it. The catcher's user owns that directory,
// so nothing in it is trusted: only names of the fixed form count, and
// only the event part of a name reaches the command.
func captureAlertDrain(spool, cfgPath string, run func(cfg *Config, event string) error) error {
	entries, err := os.ReadDir(spool)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	cfg, cfgErr := loadConfig(cfgPath)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var last error
	for _, n := range names {
		m := spoolName.FindStringSubmatch(n)
		// Removed first: an event is delivered at most once, and a file
		// that can't be removed mustn't alert forever.
		if err := os.RemoveAll(filepath.Join(spool, n)); err != nil {
			last = err
			continue
		}
		if m == nil {
			continue
		}
		fmt.Printf("capture event: %s\n", m[1])
		if cfgErr != nil || len(cfg.Alert) == 0 {
			continue
		}
		if err := run(cfg, m[1]); err != nil {
			fmt.Printf("alert command failed for %s: %v\n", m[1], err)
			last = err
		}
	}
	return last
}

// captureDropStale removes every event in the spool without delivering
// it, unless the path unit is delivering them (delivering), and returns
// the names it removed. Like the drain it trusts nothing there: each
// entry is removed as a name, a link never followed.
func captureDropStale(spool string, delivering bool) ([]string, error) {
	if delivering {
		return nil, nil
	}
	entries, err := os.ReadDir(spool)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var dropped []string
	var last error
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(spool, e.Name())); err != nil {
			last = err
			continue
		}
		dropped = append(dropped, strconv.Quote(e.Name()))
	}
	return dropped, last
}

// runAlert runs the configured command as alert_user, never as root.
func runAlert(cfg *Config, event string) error {
	u, err := user.Lookup(cfg.AlertUser)
	if err != nil {
		return err
	}
	if u.Uid == "0" {
		return errors.New("alert_user is root")
	}
	host, _ := os.Hostname()
	// The session bus and runtime directory, when the user has them:
	// what a desktop notification needs.
	run := "/run/user/" + u.Uid
	out, err := runAs(u, []string{
		"SECRET_PROXY_EVENT=" + event, "SECRET_PROXY_HOST=" + host,
		"XDG_RUNTIME_DIR=" + run, "DBUS_SESSION_BUS_ADDRESS=unix:path=" + run + "/bus",
	}, cfg.Alert[0], cfg.Alert[1:]...)
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// On reports a catcher answering on capture's port for uid. A port
// nobody listens on means off (capture fails open, its rules go with
// it); anything else it can't read, doctor can't tell.
func On(uid int) (on, known bool) {
	port := captureDefaultPort
	cfg, err := loadConfig(captureConfigPath)
	switch {
	case err == nil:
		port = cfg.Port
	case !errors.Is(err, fs.ErrNotExist):
		return false, false
	}
	s, err := Status(port)
	switch {
	case err == nil:
		return s.UID == uid, true
	case errors.Is(err, syscall.ECONNREFUSED):
		return false, true
	}
	return false, false
}
