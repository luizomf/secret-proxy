package capture

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/cli"
)

// The unit is where fail-open, least privilege and the circuit breaker
// are promised: pin the lines that carry them.
func TestCaptureUnitInvariants(t *testing.T) {
	units := captureUnits()
	u := units[captureUnit]
	unitSec, service, _ := strings.Cut(u, "[Service]")
	for _, want := range []string{"StartLimitIntervalSec=120", "StartLimitBurst=5", "OnFailure=" + captureGaveUp} {
		if !strings.Contains(unitSec, want) {
			t.Errorf("[Unit] lacks %s (in [Service] systemd ignores the start limit)", want)
		}
	}
	for _, want := range []string{
		"User=" + User, "Type=notify", "WatchdogSec=", "Restart=always", "TimeoutStartSec=", "WatchdogSignal=SIGKILL\n", "LimitCORE=1\n",
		"AmbientCapabilities=CAP_NET_ADMIN\n", "CapabilityBoundingSet=CAP_NET_ADMIN\n", "NoNewPrivileges=yes",
		"ExecStart=" + captureBin + " capture serve\n", "RuntimeDirectoryPreserve=yes",
	} {
		if !strings.Contains(service, want) {
			t.Errorf("[Service] lacks %q", want)
		}
	}
	// Every program a unit runs is the root-owned copy, never a path in a home.
	for name, text := range units {
		for l := range strings.SplitSeq(text, "\n") {
			if k, v, ok := strings.Cut(l, "="); ok && strings.HasPrefix(k, "Exec") && !strings.HasPrefix(strings.TrimLeft(v, "+-"), captureBin+" ") {
				t.Errorf("%s runs something else than %s: %s", name, captureBin, l)
			}
		}
	}
	if !strings.Contains(units[captureAlertPath], "DirectoryNotEmpty="+captureSpool) {
		t.Error("the alert path unit doesn't watch the spool")
	}
}

// The spool belongs to the catcher's user, so the root drain trusts
// nothing in it: only fixed names count, each is delivered once, and
// everything is removed.
func TestCaptureAlertDrain(t *testing.T) {
	spool := t.TempDir()
	fill := func() {
		for _, n := range []string{
			"200-proxy-up", "100-proxy-down", "300-stopped", "400-gave-up",
			"500-rm -rf", "proxy-down", "600-proxy-down\nX=1", "700-proxy-downx", "x-proxy-down",
		} {
			if err := os.WriteFile(filepath.Join(spool, n), []byte("ignored; $(reboot)"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		must(t, os.Symlink("/etc/passwd", filepath.Join(spool, "800-stopped"))) // a link with a valid name: removed, the target untouched
	}
	var got []string
	run := func(_ *Config, event string) error { got = append(got, event); return nil }
	// No config: nothing runs, but the spool is still emptied.
	fill()
	must(t, captureAlertDrain(spool, filepath.Join(t.TempDir(), "absent.json"), run))
	if left, _ := os.ReadDir(spool); len(left) != 0 {
		t.Fatalf("spool not emptied: %v", left)
	}
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Fatal("the link's target was removed")
	}
	if len(got) != 0 {
		t.Fatalf("ran %v without a config", got)
	}
	cfg := filepath.Join(t.TempDir(), "capture.json")
	must(t, os.WriteFile(cfg, []byte(`{"uid":1000,"proxy":"127.0.0.1:3128","alert":["/bin/true"],"alert_user":"ana"}`), 0o644))
	fill()
	must(t, captureAlertDrain(spool, cfg, run))
	if want := []string{EventProxyDown, EventProxyUp, eventStopped, eventGaveUp, eventStopped}; !slices.Equal(got, want) {
		t.Fatalf("ran %v, want %v (oldest first, only the fixed names)", got, want)
	}
	if left, _ := os.ReadDir(spool); len(left) != 0 {
		t.Fatalf("spool not emptied: %v", left)
	}
	for n, want := range map[string]bool{
		"100-proxy-down": true, "5-gave-up": true, "1-stopped": true, "1-proxy-up": true,
		"proxy-down": false, "1-proxy-down ": false, "1-reboot": false, "1-proxy-down;x": false, "-proxy-down": false, //nolint:gocritic // mapKey: the trailing space is the case
	} {
		if spoolName.MatchString(n) != want {
			t.Errorf("spool name %q: match=%v, want %v", n, !want, want)
		}
	}
	if !slices.Equal(captureEvents, []string{EventProxyDown, EventProxyUp, eventStopped, eventGaveUp}) {
		t.Error("an event was added: the hook's documentation and this test list them")
	}
}

// A start empties the spool of a run that is over: every entry,
// whatever its name, links removed and never followed. While the path
// unit delivers them, they are a live capture's events: kept.
func TestCaptureDropStale(t *testing.T) {
	spool := t.TempDir()
	outside := filepath.Join(t.TempDir(), "keep")
	must(t, os.WriteFile(outside, []byte("x"), 0o644))
	must(t, os.WriteFile(filepath.Join(spool, "100-stopped"), nil, 0o644))
	must(t, os.WriteFile(filepath.Join(spool, "junk"), nil, 0o644))
	must(t, os.Symlink(outside, filepath.Join(spool, "200-gave-up")))
	must(t, os.Symlink(filepath.Dir(outside), filepath.Join(spool, "300-proxy-down")))
	must(t, os.MkdirAll(filepath.Join(spool, "400-stopped", "deep"), 0o755))
	if dropped, err := captureDropStale(spool, true); err != nil || len(dropped) != 0 {
		t.Fatalf("delivering: dropped %v, %v", dropped, err)
	}
	if left, _ := os.ReadDir(spool); len(left) != 5 {
		t.Fatalf("delivering: the spool changed: %v", left)
	}
	dropped, err := captureDropStale(spool, false)
	if err != nil || len(dropped) != 5 {
		t.Fatalf("dropped %v, %v; want all 5", dropped, err)
	}
	if left, _ := os.ReadDir(spool); len(left) != 0 {
		t.Fatalf("spool not emptied: %v", left)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("a link's target was removed")
	}
	if dropped, err := captureDropStale(filepath.Join(t.TempDir(), "absent"), false); err != nil || dropped != nil {
		t.Fatalf("no spool yet: %v, %v", dropped, err)
	}
}

func TestCaptureNeedsRootAndSudoUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root")
	}
	for _, cmd := range []string{"on", "try", "confirm", "off"} {
		if err := Run([]string{cmd}, noConfig); err == nil || !strings.Contains(err.Error(), "sudo") {
			t.Errorf("capture %s without root: %v", cmd, err)
		}
	}
	if err := Run([]string{"nonsense"}, noConfig); err == nil {
		t.Error("unknown subcommand accepted")
	}
}

// check-linux runs only *_linux_test.go's tests.
func TestCheckConfigDirLinux(t *testing.T) { TestCheckConfigDir(t) }

// An unknown subcommand, or a key where try's duration goes, isn't quoted
// back: a key pasted after `capture` would land in an agent's transcript.
func TestCaptureQuotesNoArgumentLinux(t *testing.T) {
	const key = "sk-proj-" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr"
	err := Run([]string{key}, noConfig)
	if err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "unknown capture command") {
		t.Errorf("capture KEY: %v", err)
	}
	if err := captureOn(true, []string{"3f2a9c1e-7b4d"}, noConfig); err == nil || strings.Contains(err.Error(), "3f2a9c1e") {
		t.Errorf("capture try KEY: %v", err)
	}
}

// A bare capture gets one line saying what it takes, not the whole usage.
// The flag errors are the same UsageError, past the root check
// (not reachable from a test).
func TestCaptureUsageOneLine(t *testing.T) {
	err := Run(nil, noConfig)
	if err == nil || !errors.As(err, new(cli.UsageError)) || strings.Count(err.Error(), "\n") > 1 {
		t.Errorf("%v", err)
	}
}

// The catcher hands connections to the address in the user's config,
// read from their state directory, or to the default without one.
func TestUserProxy(t *testing.T) {
	u := &user.User{HomeDir: "/home/someone"}
	var asked string
	got := userProxy(u, func(p string) (string, error) { asked = p; return "127.0.0.1:3999", nil })
	if want := "/home/someone/.local/state/secret-proxy/config.json"; asked != want || got != "127.0.0.1:3999" {
		t.Errorf("asked %q, got %q", asked, got)
	}
	if got := userProxy(u, noConfig); got != "127.0.0.1:3128" {
		t.Errorf("without a config: %q", got)
	}
}

// confirm keeps a trial for good only once its revert timer is off: a
// timer still armed would turn capture off later, with nobody told.
func TestCaptureConfirmRevertTimer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		trial     bool // a revert timer is armed
		stopFails bool // even on an armed timer
		firing    bool // the revert's service runs: the timer fired a moment ago
		wantErr   bool
	}{
		{"no trial running: the stop fails, nothing is armed", false, true, false, false},
		{"a trial running: the stop disarms it", true, false, false, false},
		{"a trial running and the stop failed: still armed", true, true, false, true},
		{"the revert fired a moment ago: capture is going off", true, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			orig := systemctl
			t.Cleanup(func() { systemctl = orig })
			armed, enabled := tc.trial, false
			systemctl = func(args ...string) error {
				timer := strings.HasSuffix(args[len(args)-1], ".timer")
				switch {
				case args[0] == "stop" && timer:
					if !armed || tc.stopFails {
						return errors.New("systemctl stop: failed")
					}
					armed = false
				case args[0] == "is-active" && timer && !armed:
					return errors.New("inactive")
				case args[0] == "is-active" && args[len(args)-1] == captureRevert+".service" && !tc.firing:
					return errors.New("inactive")
				case args[0] == "enable":
					if armed {
						t.Error("enabled while the revert timer was armed")
					}
					enabled = true
				}
				return nil
			}
			err := captureConfirm()
			if (err != nil) != tc.wantErr || enabled == tc.wantErr {
				t.Errorf("err %v, enabled %v", err, enabled)
			}
		})
	}
}

// `on` refuses while a trial's revert timer outlives its stop, before it
// installs or starts anything: that timer would turn capture off after
// `on` said it stays on. The timer is stopped before the revert's
// service, the order confirm uses.
func TestCaptureOnRevertTimer(t *testing.T) {
	orig, origInstall := systemctl, installCapture
	t.Cleanup(func() { systemctl, installCapture = orig, origInstall })
	installCapture = func(*Config) error {
		t.Error("installed capture with the revert timer armed")
		return errors.New("not in tests")
	}
	var calls []string
	systemctl = func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		timer := strings.HasSuffix(args[len(args)-1], ".timer")
		switch {
		case args[0] == "stop" && timer:
			return errors.New("systemctl stop: refused") // RefuseManualStop, say
		case args[0] == "is-active" && timer:
			return nil // still armed
		case args[0] == "is-enabled":
			return errors.New("disabled")
		case args[0] == "daemon-reload", args[0] == "restart", args[0] == "enable":
			t.Errorf("ran systemctl %s with the revert timer armed", strings.Join(args, " "))
		}
		return nil
	}
	err := captureStart(&Config{}, &user.User{Username: "dev"}, false, 0)
	if !errors.Is(err, errRevertArmed) {
		t.Errorf("on with the revert timer armed: %v", err)
	}
	timer := slices.Index(calls, "stop "+captureRevert+".timer")
	service := slices.Index(calls, "stop "+captureRevert+".service")
	if timer < 0 || service < timer {
		t.Errorf("stops %q: want the timer stopped, then the revert's service", calls)
	}
}

// Alerts whose unit doesn't start are lost without a word, so whoever set
// an alert command hears it; without one there is nothing to lose.
func TestStartAlertsWarns(t *testing.T) {
	orig := systemctl
	t.Cleanup(func() { systemctl = orig })
	alert := &Config{Alert: []string{"/bin/sh", "-c", "notify-send x"}, AlertUser: "dev"}
	for _, tc := range []struct {
		name string
		cfg  *Config
		err  error
		warn bool
	}{
		{"started", alert, nil, false},
		{"failed, with an alert command", alert, errors.New("start-limit-hit"), true},
		{"failed, no alert command", &Config{}, errors.New("start-limit-hit"), false},
	} {
		var ran string
		systemctl = func(args ...string) error { ran = strings.Join(args, " "); return tc.err }
		got := startAlerts(tc.cfg)
		if ran != "start "+captureAlertPath || (got != "") != tc.warn || tc.warn && !strings.Contains(got, tc.err.Error()) {
			t.Errorf("%s: ran %q, warning %q", tc.name, ran, got)
		}
	}
}
