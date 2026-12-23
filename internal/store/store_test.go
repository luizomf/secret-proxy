package store

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// realVal stands for a real secret: no test output may show it.
const realVal = "tk-REALSECRET-0123456789abcdef-XYZ"

// Get decrypts the file on demand under the embedded name
// secret-proxy_NAME; a decrypt failure is not "not stored". It never
// reads $CREDENTIALS_DIRECTORY (no LoadCredential path anymore).
func TestSystemdCredsStoreGet(t *testing.T) {
	var asked []string
	cs := SystemdCredsStore{Dir: t.TempDir(), Decrypt: func(file, id string) (string, error) {
		asked = append(asked, filepath.Base(file)+" as "+id)
		if filepath.Base(file) == "BAD_KEY" {
			return "", errors.New("Name in credential doesn't match expectations.") //nolint:revive // systemd-creds' own message, verbatim
		}
		return realVal + "\n", nil
	}}
	run := t.TempDir()
	must(t, os.WriteFile(filepath.Join(run, "secret-proxy_TEST_KEY"), []byte("from systemd"), 0o400))
	t.Setenv("CREDENTIALS_DIRECTORY", run)
	if _, err := cs.Get("TEST_KEY"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no file: %v", err)
	}
	must(t, os.WriteFile(cs.File("TEST_KEY"), []byte("x"), 0o600))
	must(t, os.WriteFile(cs.File("BAD_KEY"), []byte("x"), 0o600))
	if v, err := cs.Get("TEST_KEY"); err != nil || v != realVal {
		t.Errorf("Get: matched=%v err=%v", v == realVal, err)
	}
	if _, err := cs.Get("BAD_KEY"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("undecryptable file: %v", err)
	}
	if got := strings.Join(asked, ", "); got != "TEST_KEY as secret-proxy_TEST_KEY, BAD_KEY as secret-proxy_BAD_KEY" {
		t.Errorf("decrypt calls: %s", got)
	}
}

// The real systemd-creds (Linux, systemd 256+): Set writes dir/NAME,
// mode 600, decryptable only as secret-proxy_NAME, and leaves no temp
// file behind; Get reads it back.
func TestSystemdCredsStoreReal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd-creds is Linux only")
	}
	if exec.Command(systemdCreds, "--user", "encrypt", "--name=x", "-", filepath.Join(t.TempDir(), "probe")).Run() != nil {
		t.Skip("systemd-creds --user encrypt unavailable (needs systemd 256+)")
	}
	cs := SystemdCredsStore{Dir: filepath.Join(t.TempDir(), "creds"), Decrypt: DecryptCred}
	if err := cs.Set("TEST_KEY", realVal); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(cs.File("TEST_KEY"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stat: %v %v", fi, err)
	}
	if entries, _ := os.ReadDir(cs.Dir); len(entries) != 1 {
		t.Errorf("creds dir holds %d entries, want 1", len(entries))
	}
	if v, err := cs.Get("TEST_KEY"); err != nil || v != realVal {
		t.Fatalf("Get: matched=%v err=%v", v == realVal, err)
	}
	if _, err := DecryptCred(cs.File("TEST_KEY"), "TEST_KEY"); err == nil {
		t.Error("decrypted under the bare name: the embedded name isn't checked")
	}
}

// keychainLine refuses what `security -i` or the Keychain would mangle,
// before anything runs. No test here may reach /usr/bin/security.
func TestKeychainLine(t *testing.T) {
	ok := "sk-" + strings.Repeat("a", 100)
	if line, err := keychainLine("me", "K", ok); err != nil || !strings.Contains(line, `-w "`+ok+`"`) {
		t.Fatalf("plain key: %q %v", line, err)
	}
	if line, err := keychainLine("me", "K", `a"b\c`); err != nil || !strings.Contains(line, `-w "a\"b\\c"`) {
		t.Errorf("quote and backslash: %q %v", line, err)
	}
	head := len(`add-generic-password -U -a "me" -s "K" -w ""` + "\n")
	fits := strings.Repeat("x", securityLineMax-head)
	if _, err := keychainLine("me", "K", fits); err != nil {
		t.Errorf("a line of exactly %d bytes: %v", securityLineMax, err)
	}
	for what, v := range map[string]string{
		"one byte too long":      fits + "x",
		"escapes count":          strings.Repeat(`"`, (securityLineMax-head)/2+1),
		"the issue's 4022 bytes": strings.Repeat("y", 4022),
		"newline":                "abc\ndef",
		"tab":                    "abc\tdef",
		"DEL":                    "abc\x7fdef",
		"non-ASCII":              "chave-é",
		"NUL":                    "a\x00b",
	} {
		_, err := keychainLine("me", "K", v)
		if err == nil || !strings.Contains(err.Error(), "nothing stored") {
			t.Errorf("%s: err %v, want a refusal", what, err)
		}
		if err != nil && len(v) > 3 && strings.Contains(err.Error(), v) {
			t.Errorf("%s: the error quotes the value", what)
		}
	}
}

// A locked login Keychain (over SSH) refuses a write with exit status 36:
// Set says so and how to store the value, never quoting it (README
// walk-through on macOS: "keychain set DEMO_KEY failed: exit status 36").
func TestKeychainSetLocked(t *testing.T) {
	old := securityPath
	securityPath = filepath.Join(t.TempDir(), "security")
	t.Cleanup(func() { securityPath = old })
	must(t, os.WriteFile(securityPath, []byte("#!/bin/sh\ncat >/dev/null\necho 'security: SecKeychainItemCreateFromContent (<default>): User interaction is not allowed.' >&2\nexit 36\n"), 0o755))
	err := (keychainStore{}).Set("K", "ok-value-123")
	if err == nil || !strings.Contains(err.Error(), "locked in this session") || !strings.Contains(err.Error(), "security unlock-keychain ~/Library/Keychains/login.keychain-db") ||
		!strings.Contains(err.Error(), "never give it to an agent") || strings.Contains(err.Error(), "unlock-keychain -p") {
		t.Errorf("locked: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "ok-value-123") {
		t.Error("the error quotes the value")
	}
}

// Over SSH the locked login Keychain refuses a read of the value (-w, exit
// 36) but still answers a lookup without it: Stored asks that way, so
// remove -delete-value can tell the item is there (macOS install walk:
// "can't tell whether the store holds one (keychain DEMO_KEY: exit status
// 36); left as is"). It never asks for the value.
func TestKeychainStoredOverSSH(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	old := securityPath
	securityPath = filepath.Join(dir, "security")
	t.Cleanup(func() { securityPath = old })
	script := "#!/bin/sh\necho \"$*\" >> '" + calls + "'\n" +
		"for a; do [ \"$a\" = -w ] && { echo 'security: User interaction is not allowed.' >&2; exit 36; }; done\n" +
		"for a; do case $a in HERE) echo 'keychain: \"login.keychain-db\"'; exit 0;; LOCKED) echo 'security: User interaction is not allowed.' >&2; exit 36;; esac; done\n" +
		"echo 'security: The specified item could not be found in the keychain.' >&2\nexit 44\n"
	if err := os.WriteFile(securityPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if has, err := Stored(keychainStore{}, "HERE"); err != nil || !has {
		t.Errorf("stored item: %v, %v; want true", has, err)
	}
	if has, err := Stored(keychainStore{}, "GONE"); err != nil || has {
		t.Errorf("missing item: %v, %v; want false", has, err)
	}
	if has, err := Stored(keychainStore{}, "LOCKED"); err == nil || has || errors.Is(err, ErrNotFound) {
		t.Errorf("a lookup the Keychain refuses: %v, %v; want an error that isn't not-found", has, err)
	}
	b, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "-w") {
		t.Errorf("Stored asked for the value:\n%s", b)
	}
}

// Set checks before it runs anything: with the tool pointed at a path that
// doesn't exist, a bad value gets the check's error and a good one gets
// as far as the (failing) run.
func TestKeychainSetChecksFirst(t *testing.T) {
	old := securityPath
	securityPath = filepath.Join(t.TempDir(), "no-such-security")
	t.Cleanup(func() { securityPath = old })
	if err := (keychainStore{}).Set("K", strings.Repeat("z", 5000)); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Errorf("long value: %v", err)
	}
	if err := (keychainStore{}).Set("K", "ok-value-123"); !errors.Is(err, errNoKeychain) {
		t.Errorf("good value: %v, want the run to fail for lack of the tool", err)
	}
}

// A store whose tool isn't installed says which store fits and how to
// switch.
func TestStoreToolMissing(t *testing.T) {
	old := systemdCreds
	systemdCreds = filepath.Join(t.TempDir(), "no-such-systemd-creds")
	t.Cleanup(func() { systemdCreds = old })
	st := SystemdCredsStore{Dir: t.TempDir(), Decrypt: DecryptCred}
	if err := st.Set("K", "v-123"); !errors.Is(err, ErrNoSystemdCreds) || !strings.Contains(err.Error(), "setup -store dir:") {
		t.Errorf("Set: %v", err)
	}
	if err := os.WriteFile(st.File("K"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get("K"); !errors.Is(err, ErrNoSystemdCreds) {
		t.Errorf("Get: %v", err)
	}
}

// systemd-creds older than 256 (Ubuntu 24.04's 255) has no --user: its
// version reads as such, and Set and Get name the dir: store as the fix.
func TestStoreOldSystemd(t *testing.T) {
	fake := filepath.Join(t.TempDir(), "systemd-creds")
	// It echoes what it reads, as a careless tool might: no error quotes it.
	script := "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'systemd 255 (255.4-1ubuntu8.19)'; echo '+PAM +AUDIT'; exit 0; fi\n" +
		"cat; echo \"systemd-creds: unrecognized option '--user'\" >&2; exit 1\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := systemdCreds
	systemdCreds = fake
	t.Cleanup(func() { systemdCreds = old })
	if v, err := SystemdVersion(); v != 255 || err != nil {
		t.Errorf("SystemdVersion: %d %v", v, err)
	}
	st := SystemdCredsStore{Dir: t.TempDir(), Decrypt: DecryptCred}
	if err := st.Set("K", "v-123"); !errors.Is(err, ErrOldSystemd) || strings.Contains(err.Error(), "v-123") {
		t.Errorf("Set: %v", err)
	}
	if err := os.WriteFile(st.File("K"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get("K"); !errors.Is(err, ErrOldSystemd) {
		t.Errorf("Get: %v", err)
	}
}

func TestParseSystemdVersion(t *testing.T) {
	for out, want := range map[string]int{
		"systemd 255 (255.4-1ubuntu8.19)\n+PAM": 255,
		"systemd 259 (259.1-1.fc44)\n":          259,
		"systemd 256\n":                         256,
		"":                                      0,
		"systemd-creds 1.0\n":                   0,
		"systemd x\n":                           0,
		"systemd 0\n":                           0,
		"systemd -5\n":                          0,
	} {
		if got, err := parseSystemdVersion(out); got != want || (want == 0) != (err != nil) {
			t.Errorf("%q: %d %v, want %d", out, got, err, want)
		}
	}
}

// OverSSH is the one rule for "this shell came in over SSH" (where the
// login Keychain doesn't answer): sshd sets SSH_CONNECTION, and SSH_TTY
// with a terminal.
func TestOverSSH(t *testing.T) {
	for env, want := range map[string]bool{
		"": false,
		"SSH_CONNECTION=192.0.2.1 50000 192.0.2.2 22": true,
		"SSH_TTY=/dev/ttys003":                        true,
		"TERM=xterm":                                  false,
	} {
		getenv := func(k string) string {
			if n, v, ok := strings.Cut(env, "="); ok && n == k {
				return v
			}
			return ""
		}
		if got := OverSSH(getenv); got != want {
			t.Errorf("%q: OverSSH = %v, want %v", env, got, want)
		}
	}
}

// blockingStore's Get waits for release, then answers with its value then.
type blockingStore struct {
	mu      sync.Mutex
	v       string
	started chan struct{}
	release chan struct{}
}

func (b *blockingStore) Get(string) (string, error) {
	b.mu.Lock()
	v := b.v
	b.mu.Unlock()
	close(b.started)
	<-b.release
	return v, nil
}
func (b *blockingStore) Set(string, string) error { return nil }
func (b *blockingStore) Delete(string) error      { return nil }

// A read that started before a new value was stored (and Forget called)
// isn't cached: the next Get reads the store again, not the old value
// for another minute.
func TestCacheForgetDuringLookup(t *testing.T) {
	b := &blockingStore{v: "old", started: make(chan struct{}), release: make(chan struct{})}
	c := NewCache(b, time.Minute)
	done := make(chan struct{})
	go func() { _, _ = c.Get("K"); close(done) }()
	<-b.started
	b.mu.Lock()
	b.v = "new"
	b.mu.Unlock()
	c.Forget("K")
	close(b.release)
	<-done
	b.started, b.release = make(chan struct{}), make(chan struct{})
	close(b.release)
	if v, err := c.Get("K"); err != nil || v != "new" {
		t.Errorf("Get after Forget = %q, %v; want the new value", v, err)
	}
}

func must(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}
