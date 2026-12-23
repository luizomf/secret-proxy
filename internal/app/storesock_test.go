package app

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// storeSockEnv is a test proxy (dir: store) serving the store socket in a
// short state dir (sun_path is ~100 bytes; t.TempDir can be longer), with
// the dir: store let through as if it were a Keychain one.
func storeSockEnv(t *testing.T) (e *testEnv, state, spec string) {
	t.Helper()
	e = newTestEnv(t)
	state = shortDir(t)
	spec = "dir:" + e.storeDir
	was := storeViaProxy
	storeViaProxy = func(s string) bool { return s == spec }
	t.Cleanup(func() { storeViaProxy = was })
	ln, err := e.proxy.listenStore(filepath.Join(state, storeSocket), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return e, state, spec
}

// rawStoreReq sends b on the store socket as is, past the command's own
// checks, and returns the proxy's answer.
func rawStoreReq(t *testing.T, sock string, b []byte) storeResp {
	t.Helper()
	nc, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	c, ok := nc.(*net.UnixConn)
	if !ok {
		t.Fatalf("%T", nc)
	}
	go func() { // the proxy may answer and close before it has read it all
		if _, err := c.Write(b); err == nil {
			_ = c.CloseWrite()
		}
	}()
	var r storeResp
	if err := json.NewDecoder(c).Decode(&r); err != nil {
		t.Fatalf("no answer: %v", err)
	}
	return r
}

func mustJSON(tb testing.TB, v any) []byte {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// add and set reach the store through the proxy: has answers yes or no,
// set stores any bytes, and the proxy's next request already uses the new
// value. Neither log holds it.
func TestStoreSocketHasAndSet(t *testing.T) {
	e, state, spec := storeSockEnv(t)
	var note bytes.Buffer
	st, err := writeStore(state, spec, store.New, &note)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.(proxyStore); !ok {
		t.Fatalf("writeStore = %T, want the proxy's store socket (note: %s)", st, note.String())
	}
	if has, err := store.Stored(st, "NEW_KEY"); err != nil || has {
		t.Fatalf("Stored(NEW_KEY) = %v, %v before any set", has, err)
	}
	odd := "nk-\xff\x00\xfe-not-utf8"
	if err := st.Set("NEW_KEY", odd); err != nil {
		t.Fatal(err)
	}
	if got, err := (store.DirStore{Dir: e.storeDir}).Get("NEW_KEY"); err != nil || got != odd {
		t.Fatalf("stored %q, %v; want the bytes sent", got, err)
	}
	if has, err := store.Stored(st, "NEW_KEY"); err != nil || !has {
		t.Fatalf("Stored(NEW_KEY) = %v, %v after set", has, err)
	}

	// TEST_KEY is cached by a first request; a set replaces it at once.
	e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	fresh := "tk-FRESHSECRET-0123456789abcdef-XY"
	if err := st.Set("TEST_KEY", fresh); err != nil {
		t.Fatal(err)
	}
	e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	seen := e.allSeen()
	if got := seen[len(seen)-1].header.Get("Authorization"); got != "Bearer "+fresh {
		t.Errorf("after set the proxy sent %q, want the new value", got)
	}
	for _, v := range []string{odd, fresh} {
		if strings.Contains(e.logBuf.String(), v) || strings.Contains(note.String(), v) {
			t.Errorf("a value reached the log or the command's output:\n%s\n%s", e.logBuf.String(), note.String())
		}
	}
	if !strings.Contains(e.logBuf.String(), `"secret":"TEST_KEY"`) {
		t.Errorf("no log line names the secret stored: %s", e.logBuf.String())
	}
	// Nothing reads a value back through the socket.
	if _, err := st.Get("TEST_KEY"); err == nil {
		t.Error("Get through the store socket returned no error")
	}
}

// The proxy stores only into its own store, and only when it is the one
// the command's config names: otherwise the command writes the store
// itself (and says why). No socket at all: the store itself, quietly.
func TestStoreSocketFallsBack(t *testing.T) {
	_, state, spec := storeSockEnv(t)
	other := "dir:" + t.TempDir()
	was := storeViaProxy
	storeViaProxy = func(s string) bool { return s == spec || s == other }
	defer func() { storeViaProxy = was }()
	var note bytes.Buffer
	st, err := writeStore(state, other, store.New, &note)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.(store.DirStore); !ok || !strings.Contains(note.String(), "names "+other) {
		t.Errorf("another store: writeStore = %T, note %q", st, note.String())
	}

	note.Reset()
	empty := shortDir(t)
	if st, err := writeStore(empty, spec, store.New, &note); err != nil || note.Len() > 0 {
		t.Errorf("no socket: %T, %v, note %q", st, err, note.String())
	} else if _, ok := st.(store.DirStore); !ok {
		t.Errorf("no socket: writeStore = %T, want the store itself", st)
	}
	if st, _ := writeStore("", spec, store.New, &note); st == nil {
		t.Error("no state dir: no store")
	} else if _, ok := st.(store.DirStore); !ok {
		t.Errorf("no state dir: writeStore = %T, want the store itself", st)
	}
}

// What the proxy refuses on the socket: a name that isn't one, an empty
// value, an unknown request, a request past the cap, a peer that isn't
// its user. None of them stores anything.
func TestStoreSocketRefuses(t *testing.T) {
	e, state, spec := storeSockEnv(t)
	sock := filepath.Join(state, storeSocket)
	ps := proxyStore{sock: sock, spec: spec}
	for _, req := range []storeReq{
		{Op: "set", Name: "../TEST_KEY", Value: []byte("x")},
		{Op: "set", Name: "", Value: []byte("x")},
		{Op: "set", Name: "TEST_KEY"},
		{Op: "get", Name: "TEST_KEY"},
		{Op: "delete", Name: "TEST_KEY"},
	} {
		if _, err := ps.call(req); err == nil {
			t.Errorf("%+v: no refusal", req)
		}
	}
	if got, _ := (store.DirStore{Dir: e.storeDir}).Get("TEST_KEY"); got != realVal {
		t.Error("a refused request changed TEST_KEY")
	}

	// Past the cap: refused, not read on and on.
	big := mustJSON(t, storeReq{Op: "set", Store: spec, Name: "BIG_KEY", Value: bytes.Repeat([]byte("a"), storeReqMax)})
	if r := rawStoreReq(t, sock, big); r.Err == "" {
		t.Errorf("oversized request: %+v", r)
	}
	if has, _ := store.Stored(store.DirStore{Dir: e.storeDir}, "BIG_KEY"); has {
		t.Error("an oversized request was stored")
	}

	// Another user, as the kernel tells it: the proxy refuses and the
	// command sends nothing.
	other := func() int { return os.Getuid() + 1 }
	ownerHook.Store(&other)
	defer ownerHook.Store(nil)
	if _, err := ps.call(storeReq{Op: "set", Name: "TEST_KEY", Value: []byte("x")}); err == nil || !strings.Contains(err.Error(), "nothing sent") {
		t.Errorf("the command sent to a socket not its user's: %v", err)
	}
	if r := rawStoreReq(t, sock, mustJSON(t, storeReq{Op: "set", Store: spec, Name: "TEST_KEY", Value: []byte("x")})); !strings.Contains(r.Err, "own user") {
		t.Errorf("the proxy served a peer not its user: %+v", r)
	}
	if got, _ := (store.DirStore{Dir: e.storeDir}).Get("TEST_KEY"); got != realVal {
		t.Error("another user's request changed TEST_KEY")
	}
}

// unixPeer is the kernel's word on the other end: this user and process.
func TestUnixPeerSelf(t *testing.T) {
	dir := shortDir(t)
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _ = io.Copy(io.Discard, c)
			c.Close()
		}
	}()
	c, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uid, pid, err := unixPeer(c)
	if err != nil || uid != os.Getuid() || pid != os.Getpid() {
		t.Errorf("unixPeer = %d, %d, %v; want %d, %d", uid, pid, err, os.Getuid(), os.Getpid())
	}
	if _, _, err := unixPeer(&net.TCPConn{}); err == nil {
		t.Error("unixPeer took a TCP connection")
	}
}

// A proxy that can't write the Keychain either (started over SSH, or
// outside the GUI session) refuses: the command writes the store itself
// and says why, instead of trusting a proxy that would fail or, with
// keychain-acl, lose the stored value.
func TestStoreSocketProxyOutsideGUI(t *testing.T) {
	e := newTestEnv(t)
	state := shortDir(t)
	spec := "dir:" + e.storeDir
	was := storeViaProxy
	storeViaProxy = func(s string) bool { return s == spec }
	defer func() { storeViaProxy = was }()
	ln, err := e.proxy.listenStore(filepath.Join(state, storeSocket), "this proxy runs in an SSH session")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var note bytes.Buffer
	st, err := writeStore(state, spec, store.New, &note)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.(store.DirStore); !ok || !strings.Contains(note.String(), "SSH session") {
		t.Errorf("writeStore = %T, note %q; want the store itself and the reason", st, note.String())
	}
	ps := proxyStore{sock: filepath.Join(state, storeSocket), spec: spec}
	if err := ps.Set("TEST_KEY", "x"); err == nil {
		t.Error("a proxy outside the GUI session stored a value")
	}
}

// A store that can't tell whether it holds the item is left alone: a
// replace there (keychain-acl's delete-then-add) could lose the value.
func TestStoreSocketUnsureStore(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a mode-000 file")
	}
	e, state, spec := storeSockEnv(t)
	f := filepath.Join(e.storeDir, "TEST_KEY")
	if err := os.Chmod(f, 0); err != nil {
		t.Fatal(err)
	}
	ps := proxyStore{sock: filepath.Join(state, storeSocket), spec: spec}
	err := ps.Set("TEST_KEY", "tk-REPLACED-0123456789abcdef-XYZW")
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	if err == nil || !strings.Contains(err.Error(), "nothing stored") {
		t.Errorf("set over an item the store can't read: %v", err)
	}
	if got, _ := (store.DirStore{Dir: e.storeDir}).Get("TEST_KEY"); got != realVal {
		t.Error("the unreadable item was replaced")
	}
}

// A request stuck behind another one gives up with nothing stored, rather
// than writing late over a newer value.
func TestStoreSocketBusy(t *testing.T) {
	e, state, spec := storeSockEnv(t)
	was := storeLockWait
	storeLockWait = 100 * time.Millisecond
	defer func() { storeLockWait = was }()
	e.proxy.storeMu.Lock()
	ps := proxyStore{sock: filepath.Join(state, storeSocket), spec: spec}
	err := ps.Set("TEST_KEY", "tk-LATE-0123456789abcdef-XYZWVUTSR")
	e.proxy.storeMu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "nothing stored") {
		t.Errorf("set behind a held lock: %v", err)
	}
	if got, _ := (store.DirStore{Dir: e.storeDir}).Get("TEST_KEY"); got != realVal {
		t.Error("a request that gave up still wrote")
	}
}
