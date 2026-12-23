package app

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The proxy's own log rotates at serveLogMax into one older file, and
// every reopen points stdout and stderr at the new file (here: counted,
// not done, or the test's own output would go there).
func TestServeLogRotates(t *testing.T) {
	old := serveLogMax
	serveLogMax = 1000
	t.Cleanup(func() { serveLogMax = old })
	path := filepath.Join(t.TempDir(), "secret-proxy.log")
	opens := 0
	l := &serveLog{lf: logFile{path: path, opened: func(*os.File) { opens++ }}}
	line := []byte(`{"msg":"` + strings.Repeat("x", 90) + `"}` + "\n")
	for range 50 {
		if _, err := l.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{path, path + ".1"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Size() > serveLogMax || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %d bytes, mode %o", filepath.Base(p), fi.Size(), fi.Mode().Perm())
		}
	}
	if _, err := os.Stat(path + ".2"); err == nil {
		t.Error("more than one older file")
	}
	if opens < 4 { // 50 lines of ~100 bytes at 1000: a rotation every ~10
		t.Errorf("stdout/stderr followed %d opens, want one per rotation", opens)
	}
}

// The real binary with -log: its log lines and what the runtime writes
// to stderr (a SIGQUIT's goroutine dump) land in the file, not on the
// stderr launchd would have appended to.
func TestServeLogBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "secret-proxy")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/luizomf/secret-proxy/cmd/secret-proxy").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	state := filepath.Join(dir, "state")
	must(t, os.MkdirAll(state, 0o700))
	cfg := mustJSON(t, Config{Listen: "127.0.0.1:0", Store: "dir:" + filepath.Join(state, "store")})
	must(t, os.WriteFile(filepath.Join(state, "config.json"), cfg, 0o600))
	logPath := filepath.Join(dir, "logs", "secret-proxy.log")
	must(t, os.MkdirAll(filepath.Dir(logPath), 0o700))

	var stderr bytes.Buffer
	cmd := exec.Command(bin, "-state", state, "serve", "-log", logPath)
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	read := func() string { b, _ := os.ReadFile(logPath); return string(b) }
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(read(), `"msg":"listening"`); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no listening line in the log:\n%s\nstderr:\n%s", read(), stderr.String())
		}
	}
	must(t, cmd.Process.Signal(syscall.SIGQUIT)) // the runtime dumps its goroutines to stderr and exits
	_ = cmd.Wait()                               // exits 2 after the dump
	if !strings.Contains(read(), "goroutine ") {
		t.Errorf("the SIGQUIT dump isn't in the log:\n%s", read())
	}
	if stderr.Len() > 0 {
		t.Errorf("serve -log wrote to its original stderr:\n%s", stderr.String())
	}
	if fi, _ := os.Stat(logPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("log mode %o", fi.Mode().Perm())
	}
}

// A log file that can't be opened leaves the proxy running, logging to
// stderr.
func TestServeLogUnwritable(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "secret-proxy")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/luizomf/secret-proxy/cmd/secret-proxy").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	state := filepath.Join(dir, "state")
	must(t, os.MkdirAll(state, 0o700))
	cfg := mustJSON(t, Config{Listen: "127.0.0.1:0", Store: "dir:" + filepath.Join(state, "store")})
	must(t, os.WriteFile(filepath.Join(state, "config.json"), cfg, 0o600))
	var stderr syncBuffer
	cmd := exec.Command(bin, "-state", state, "serve", "-log", filepath.Join(dir, "no-such-dir", "x.log"))
	cmd.Env = []string{"HOME=" + dir, "PATH=/usr/bin:/bin"}
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(stderr.String(), `"msg":"listening"`); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not listening:\n%s", stderr.String())
		}
	}
	if !strings.Contains(stderr.String(), "can't open the log file") {
		t.Errorf("no warning on stderr:\n%s", stderr.String())
	}
}

// serve takes only -log.
func TestServeArgs(t *testing.T) {
	for _, args := range [][]string{{"extra"}, {"-log"}, {"-nope"}} {
		if err := Serve(t.TempDir(), filepath.Join(t.TempDir(), "c.json"), args); err == nil || !strings.Contains(err.Error(), "only -log") {
			t.Errorf("serve %q: %v", args, err)
		}
	}
}

// list's last use survives a rotation: it reads FILE.1 before FILE.
func TestLastUsesReadsRotatedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret-proxy.log")
	must(t, os.WriteFile(path+".1", []byte(`{"time":"2026-01-02T03:04:05Z","msg":"inject","secret":"A","method":"GET","status":200}`+"\n"+
		`{"time":"2026-01-02T03:04:05Z","msg":"inject","secret":"B","method":"GET","status":200}`+"\n"), 0o600))
	must(t, os.WriteFile(path, []byte(`{"time":"2026-02-03T04:05:06Z","msg":"inject","secret":"B","method":"POST","status":201}`+"\n"), 0o600))
	got := lastUses(path)
	if !strings.Contains(got["A"], "GET 200") || !strings.Contains(got["B"], "POST 201") {
		t.Errorf("lastUses = %v", got)
	}
}
