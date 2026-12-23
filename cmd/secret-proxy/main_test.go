package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMain lets a test run this binary's main: the test binary re-runs
// itself with runMainEnv set and the command line after it.
func TestMain(m *testing.M) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const runMainEnv = "SECRET_PROXY_TEST_RUN_MAIN"

// Every command in the table answers -h and --help with its usage on
// stdout, exit 0, before it reads or writes anything: -h is the first
// thing an agent tries, and a command that took it for a NAME (or ran)
// sent it the wrong way.
func TestEveryCommandHelp(t *testing.T) {
	t.Parallel()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name := range commands {
		for _, h := range []string{"-h", "--help"} {
			t.Run(name+" "+h, func(t *testing.T) {
				t.Parallel()
				helpOnly(t, self, name, h)
			})
		}
	}
}

// helpOnly runs `secret-proxy -state DIR name h` in a temp HOME and
// fails unless it only printed its usage.
func helpOnly(t *testing.T, self, name, h string) {
	t.Helper()
	dir := t.TempDir()
	home, state := filepath.Join(dir, "home"), filepath.Join(dir, "state")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	// A command that runs instead (log -f, a relay) would never return.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, self, "-state", state, name, h)
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = &out, &errOut, time.Second
	cmd.Env = []string{runMainEnv + "=1", "PATH=/usr/bin:/bin", "HOME=" + home, "XDG_STATE_HOME=" + filepath.Join(home, "state")}
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("still running after 15 s: it ran instead of printing its usage\n%s%s", out.String(), errOut.String())
	}
	code := 0
	if ee := (*exec.ExitError)(nil); errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	want := "secret-proxy " + name
	if name == "help" {
		want = "usage: secret-proxy"
	}
	if code != 0 || !strings.Contains(out.String(), "usage: ") || !strings.Contains(out.String(), want) || errOut.Len() > 0 {
		t.Errorf("exit %d, stdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the state dir exists after %s %s: it did more than print its usage", name, h)
	}
	if left, _ := os.ReadDir(home); len(left) > 0 {
		t.Errorf("%s %s wrote into HOME: %v", name, h, left)
	}
}

// A word from another tool names the command that does it here; anything
// else, which may be a key, is refused without being repeated.
func TestUnknownCommand(t *testing.T) {
	t.Parallel()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for word, want := range map[string]string{"status": "secret-proxy doctor", "ls": "secret-proxy list", "sk-typed-here": "secret-proxy help"} {
		t.Run(word, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), self, "-state", t.TempDir(), word)
			cmd.Env = []string{runMainEnv + "=1", "PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			if ee := (*exec.ExitError)(nil); !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Errorf("want exit 2, got %v", err)
			}
			if !strings.Contains(string(out), want) || strings.Contains(string(out), word+" ") || strings.Contains(string(out), "sk-typed") {
				t.Errorf("want %q and never the typed word, got:\n%s", want, out)
			}
		})
	}
	for word, command := range otherWords {
		if _, ok := commands[command]; !ok {
			t.Errorf("%s points at %s, which isn't a command", word, command)
		}
	}
}
