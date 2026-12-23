package app

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

// sshKeychain reads like the login Keychain over SSH: every read of a
// value is refused (exit 36), while a lookup without one still answers.
type sshKeychain struct{ items map[string]bool }

func (k sshKeychain) Get(name string) (string, error) {
	return "", errors.New("keychain " + name + ": exit status 36: security: User interaction is not allowed.")
}
func (k sshKeychain) Set(string, string) error      { return errors.New("exit status 36") }
func (k sshKeychain) Delete(string) error           { return errors.New("exit status 36") }
func (k sshKeychain) Has(name string) (bool, error) { return k.items[name], nil }

// Over SSH a healthy Keychain install isn't a doctor failure (macOS
// install walk: "❌ DEMO_KEY: can't read the store: keychain DEMO_KEY:
// exit status 36", on an install whose check_url answered): the value is
// there, doctor just can't read it from this session. A value that is
// truly missing still fails, and so does an unreadable store in the GUI
// session, where nothing excuses it.
func TestDoctorKeychainOutsideGUI(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	spec := "dir:" + e.storeDir
	was := storeViaProxy
	storeViaProxy = func(s string) bool { return s == spec } // as if it were a Keychain store
	t.Cleanup(func() { storeViaProxy = was })
	run := func(where string, items map[string]bool) (string, error) {
		f := newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath, "PATH=/usr/bin")...)
		f.probeProxy = proxyAnswers
		f.newStore = func(string) (store.Store, error) { return sshKeychain{items}, nil }
		f.outsideGUI = func() string { return where }
		if err := os.MkdirAll(filepath.Join(f.home, "Library", "LaunchAgents"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.service().path, []byte(plistFor("/bin/sp", f.service().log, []string{"-state", state, "-config", e.cfgPath})), 0o644); err != nil {
			t.Fatal(err)
		}
		err := Doctor(state, e.cfgPath, nil, f.SysEnv)
		out := f.out.String()
		noValue(t, "doctor output", out+f.errOut.String())
		return out, err
	}

	out, err := run("in an SSH session", map[string]bool{"TEST_KEY": true, "OTHER_KEY": true})
	if err != nil || strings.Contains(out, "❌") || !strings.Contains(out, "All good.") {
		t.Fatalf("over SSH, both stored: err=%v\n%s", err, out)
	}
	for _, want := range []string{
		"➖ TEST_KEY: value stored (" + spec + "), not read: this process runs in an SSH session",
		"its check_url line below tests it through the proxy",
		"✅ TEST_KEY: check_url answered 2xx",
		"➖ OTHER_KEY: value stored",
		"➖ real values in the environment: none readable here",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("over SSH, both stored: missing %q:\n%s", want, out)
		}
	}

	out, _ = run("in an SSH session", map[string]bool{"TEST_KEY": true})
	if !strings.Contains(out, "❌ OTHER_KEY: no value stored; fix: secret-proxy -state") || strings.Contains(out, "OTHER_KEY: value stored") {
		t.Errorf("over SSH, OTHER_KEY missing:\n%s", out)
	}

	out, err = run("", map[string]bool{"TEST_KEY": true, "OTHER_KEY": true})
	if !errors.Is(err, ErrDoctorFailed) || !strings.Contains(out, "❌ TEST_KEY: can't read the store") || strings.Contains(out, "TEST_KEY: value stored") {
		t.Errorf("GUI session, unreadable store: err=%v\n%s", err, out)
	}

	// A key the API issues has nothing stored until its first issue:
	// that is fine here too, as in the GUI session.
	var c Config
	b, err := os.ReadFile(e.cfgPath)
	if err != nil || json.Unmarshal(b, &c) != nil {
		t.Fatalf("config: %v", err)
	}
	c.Secrets[1].IssuedBy = &IssuedBy{URL: "https://" + apiHost + "/v1/keys", Method: "POST", JSON: []string{"/access_key_id"}, Store: true}
	if b, err = json.Marshal(c); err != nil || os.WriteFile(e.cfgPath, b, 0o600) != nil {
		t.Fatalf("config: %v", err)
	}
	out, _ = run("in an SSH session", map[string]bool{"TEST_KEY": true})
	if !strings.Contains(out, "✅ OTHER_KEY: nothing stored yet; the next POST") || strings.Contains(out, "OTHER_KEY: no value stored") {
		t.Errorf("over SSH, an issued key not issued yet:\n%s", out)
	}
}

// A proxy that runs outside the GUI session too can't read the value
// either: doctor doesn't vouch for the item on the store's word alone.
func TestDoctorKeychainProxyOutsideGUI(t *testing.T) {
	e := newTestEnv(t)
	state := shortDir(t)
	spec := "dir:" + e.storeDir
	was := storeViaProxy
	storeViaProxy = func(s string) bool { return s == spec }
	t.Cleanup(func() { storeViaProxy = was })
	ln, err := e.proxy.listenStore(filepath.Join(state, storeSocket), "this proxy runs in an SSH session")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := newFakeSys(t, "darwin")
	f.newStore = func(string) (store.Store, error) {
		return sshKeychain{map[string]bool{"TEST_KEY": true, "OTHER_KEY": true}}, nil
	}
	f.outsideGUI = func() string { return "in an SSH session" }
	err = Doctor(state, e.cfgPath, nil, f.SysEnv)
	out := f.out.String()
	if !errors.Is(err, ErrDoctorFailed) || !strings.Contains(out, "❌ TEST_KEY: can't read the store from here") || !strings.Contains(out, "won't vouch for it: the running proxy: this proxy runs in an SSH session") ||
		strings.Contains(out, "value stored") {
		t.Errorf("proxy outside the GUI session:\n%s", out)
	}
}

// keychain-acl's helper gets no answer outside the GUI session, so doctor
// asks the running proxy's store socket (the proxy runs in the GUI
// session): yes or no, no value. With nothing answering there either,
// the failure stands.
func TestDoctorKeychainOutsideGUIAsksProxy(t *testing.T) {
	e, state, _ := storeSockEnv(t)
	os.Remove(filepath.Join(e.storeDir, "OTHER_KEY"))
	run := func(state string) string {
		f := newFakeSys(t, "darwin")
		f.newStore = func(string) (store.Store, error) { return lockedStore{}, nil }
		f.outsideGUI = func() string { return "outside the GUI session (launchctl managername: Background)" }
		err := Doctor(state, e.cfgPath, nil, f.SysEnv)
		out := f.out.String()
		if !errors.Is(err, ErrDoctorFailed) { // OTHER_KEY is missing, or nothing can tell
			t.Errorf("err=%v", err)
		}
		noValue(t, "doctor output", out+f.errOut.String())
		return out
	}

	out := run(state)
	if !strings.Contains(out, "➖ TEST_KEY: value stored") || !strings.Contains(out, "runs outside the GUI session (launchctl managername: Background)") ||
		!strings.Contains(out, "❌ OTHER_KEY: no value stored") || strings.Contains(out, "can't read the store") {
		t.Errorf("through the proxy:\n%s", out)
	}

	out = run(shortDir(t)) // no proxy serves this state's socket
	if !strings.Contains(out, "❌ TEST_KEY: can't read the store: locked") || strings.Contains(out, "value stored") {
		t.Errorf("no proxy to ask:\n%s", out)
	}
}
