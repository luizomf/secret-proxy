package relay

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// heldBlob is the one key the fake agent holds (any bytes: the relay
// only compares and fingerprints them).
var heldBlob = []byte("\x00\x00\x00\x0bssh-ed25519held-key")

// otherBlob is a second key, held only by a fakeAgent given keys.
var otherBlob = []byte("\x00\x00\x00\x0bssh-ed25519other-key")

// fakeAgent answers a list with its keys (heldBlob alone when unset), a
// sign with a signature, and anything else with type 6 (success); it
// records the types it saw.
type fakeAgent struct {
	keys    [][]byte
	badList bool // a list answer that claims a key it doesn't hold
	mu      sync.Mutex
	seen    []byte
}

func (f *fakeAgent) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			for {
				msg, err := readAgentMsg(c)
				if err != nil {
					return
				}
				f.mu.Lock()
				f.seen = append(f.seen, msg[0])
				f.mu.Unlock()
				reply := []byte{6}
				switch msg[0] {
				case agentcRequestIdentities:
					keys := f.keys
					if keys == nil {
						keys = [][]byte{heldBlob}
					}
					reply = binary.BigEndian.AppendUint32([]byte{agentIdentitiesAnswer}, uint32(len(keys)))
					for _, k := range keys {
						reply = append(append(reply, sshStr(string(k))...), sshStr("comment")...)
					}
					if f.badList {
						reply = append(reply, 0, 0, 0, 9, 'x')
						binary.BigEndian.PutUint32(reply[1:], uint32(len(keys)+1))
					}
				case agentcSignRequest:
					reply = []byte{agentSignResponse, 0, 0, 0, 0}
				}
				if writeAgentMsg(c, reply) != nil {
					return // the client hung up
				}
			}
		}()
	}
}

// signs is how many sign requests reached the agent.
func (f *fakeAgent) signs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return bytes.Count(f.seen, []byte{agentcSignRequest})
}

func (f *fakeAgent) types() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.seen...)
}

func sshStr(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

// signReq is a sign request for blob over data.
func signReq(blob, data []byte) []byte {
	m := append([]byte{agentcSignRequest}, sshStr(string(blob))...)
	return append(append(m, sshStr(string(data))...), 0, 0, 0, 0)
}

// login is what ssh signs to log in with key (RFC 4252 section 7):
// session id, byte 50, user, service, "publickey", TRUE, algorithm, key.
func login(key []byte) []byte {
	d := append(sshStr("session-id-32-bytes............."), sshMsgUserauthRequest)
	for _, f := range []string{"bot", "ssh-connection", "publickey"} {
		d = append(d, sshStr(f)...)
	}
	d = append(d, 1)
	return append(append(d, sshStr("ssh-ed25519")...), sshStr(string(key))...)
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func startRelay(t *testing.T, r *agentRelay, keys ...[]byte) (relaySock string, f *fakeAgent, log *syncBuffer) {
	t.Helper()
	dir := shortDir(t)
	upSock := filepath.Join(dir, "up")
	up, err := net.Listen("unix", upSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	f = &fakeAgent{keys: keys}
	go f.serve(up)
	relaySock = filepath.Join(dir, "relay")
	ln, err := ListenPrivateUnix(relaySock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	log = &syncBuffer{}
	r.name, r.upstream, r.now = "vm1", upSock, time.Now
	if r.log == nil {
		r.log = log
	}
	go func() { _ = r.serve(ln) }() // ends when the listener closes at cleanup
	return relaySock, f, log
}

func dialRelay(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func agentAsk(t *testing.T, c net.Conn, msg []byte) []byte {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeAgentMsg(c, msg); err != nil {
		t.Fatal(err)
	}
	reply, err := readAgentMsg(c)
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestAgentRelayFilters(t *testing.T) {
	sock, f, log := startRelay(t, &agentRelay{})
	fi, err := os.Stat(sock)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("relay socket mode: %v %v", fi.Mode(), err)
	}
	c := dialRelay(t, sock)
	passes := map[string][]byte{
		"list":         {agentcRequestIdentities},
		"sign a login": signReq(heldBlob, login(heldBlob)),
		"session-bind": append([]byte{agentcExtension}, sshStr(agentSessionBind)...),
	}
	for name, msg := range passes {
		if r := agentAsk(t, c, msg); r[0] == agentFailure {
			t.Errorf("%s: refused, want passed", name)
		}
	}
	full := signReq(heldBlob, login(heldBlob))
	refused := map[string][]byte{
		"add identity":          {17, 0, 0, 0, 0},
		"remove identity":       {18, 0, 0, 0, 0},
		"remove all":            {19},
		"add smartcard":         {20},
		"lock":                  {22, 0, 0, 0, 1, 'x'},
		"unlock":                {23, 0, 0, 0, 1, 'x'},
		"add constrained":       {25},
		"other extension":       append([]byte{agentcExtension}, sshStr("query")...),
		"truncated extension":   {agentcExtension, 0, 0, 0, 9, 'a'},
		"list with extra bytes": {agentcRequestIdentities, 0},
		"sign without a key":    {agentcSignRequest, 0, 0, 0, 0},
		"sign, no flags":        full[:len(full)-4],
		"sign an SSHSIG blob":   signReq(heldBlob, []byte("SSHSIG\x00\x00\x00\x04file")),
		"sign raw data":         signReq(heldBlob, []byte("hello")),
		"sign, empty session":   signReq(heldBlob, append(sshStr(""), sshMsgUserauthRequest)),
		"unknown type":          {200},
	}
	for name, msg := range refused {
		if r := agentAsk(t, c, msg); !bytes.Equal(r, []byte{agentFailure}) {
			t.Errorf("%s: got %v, want SSH_AGENT_FAILURE", name, r)
		}
	}
	// A key the agent doesn't hold: refused after the relay's own list.
	if r := agentAsk(t, c, signReq([]byte("made-up-key"), login([]byte("made-up-key")))); !bytes.Equal(r, []byte{agentFailure}) {
		t.Errorf("sign with a key the agent doesn't hold: got %v", r)
	}
	for _, b := range f.types() {
		if b != agentcRequestIdentities && b != agentcSignRequest && b != agentcExtension {
			t.Errorf("upstream saw type %d", b)
		}
	}
	if n := f.signs(); n != 1 {
		t.Errorf("upstream signed %d times, want 1", n)
	}
	out := log.String()
	if !strings.Contains(out, `"event":"sign","key":"`+fingerprint(heldBlob)+`"`) {
		t.Errorf("no sign line with the key's fingerprint in:\n%s", out)
	}
	if strings.Contains(out, "session-id") || strings.Contains(out, "made-up") {
		t.Errorf("the log holds request data:\n%s", out)
	}
	if n := strings.Count(out, `"event":"refused"`); n != len(refused)+1 {
		t.Errorf("%d refusal lines, want %d:\n%s", n, len(refused)+1, out)
	}
}

func TestAgentRelayAnyData(t *testing.T) {
	sock, _, _ := startRelay(t, &agentRelay{anyData: true})
	c := dialRelay(t, sock)
	if r := agentAsk(t, c, signReq(heldBlob, []byte("SSHSIG\x00\x00\x00\x04file"))); r[0] != agentSignResponse {
		t.Errorf("-any-data: SSHSIG sign got %v", r)
	}
	if r := agentAsk(t, c, signReq([]byte("made-up-key"), []byte("x"))); r[0] != agentFailure {
		t.Errorf("-any-data still needs a held key: got %v", r)
	}
}

// No log line, no signature.
func TestAgentRelayUnloggedSignRefused(t *testing.T) {
	sock, f, _ := startRelay(t, &agentRelay{log: failWriter{}})
	c := dialRelay(t, sock)
	if r := agentAsk(t, c, signReq(heldBlob, login(heldBlob))); r[0] != agentFailure {
		t.Errorf("sign with an unwritable log: got %v", r)
	}
	if f.signs() != 0 {
		t.Error("the agent signed with no log line written")
	}
}

func TestAgentRelayRefusalLinesCapped(t *testing.T) {
	sock, _, log := startRelay(t, &agentRelay{})
	c := dialRelay(t, sock)
	for range RefusalsPerMin + 20 {
		agentAsk(t, c, []byte{19})
	}
	if n := strings.Count(log.String(), `"event":"refused"`); n != RefusalsPerMin {
		t.Errorf("%d refusal lines in a minute, want %d", n, RefusalsPerMin)
	}
	// The next line written carries the count dropped.
	agentAsk(t, c, signReq(heldBlob, login(heldBlob)))
	if !strings.Contains(log.String(), `"suppressed":20`) {
		t.Errorf("no suppressed count:\n%s", log.String())
	}
}

func TestAgentRelaySignsCapped(t *testing.T) {
	sock, f, _ := startRelay(t, &agentRelay{})
	c := dialRelay(t, sock)
	for range signsPerMin + 5 {
		agentAsk(t, c, signReq(heldBlob, login(heldBlob)))
	}
	if n := f.signs(); n != signsPerMin {
		t.Errorf("%d signatures in a minute, want %d", n, signsPerMin)
	}
}

func TestAgentRelayOversizedClosesConnection(t *testing.T) {
	sock, f, _ := startRelay(t, &agentRelay{})
	c := dialRelay(t, sock)
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, maxAgentMsg+1)
	c.Write(hdr)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("connection stayed open after an oversized message")
	}
	if len(f.types()) != 0 {
		t.Error("an oversized message reached the agent")
	}
}

func TestAgentRelaySocketGuards(t *testing.T) {
	sock, _, _ := startRelay(t, &agentRelay{})
	if _, err := ListenPrivateUnix(sock); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("second listener on a live socket: %v", err)
	}
	open := shortDir(t)
	must(t, os.Chmod(open, 0o777))
	if _, err := ListenPrivateUnix(filepath.Join(open, "r")); err == nil || !strings.Contains(err.Error(), "writable by others") {
		t.Errorf("socket in a world-writable folder: %v", err)
	}
}

// With OpenSSH's own tools: ssh-add lists through the relay and can't
// delete or add; ssh-keygen -Y sign is refused, unless -any-data.
func TestAgentRelayOpenSSH(t *testing.T) {
	for _, tool := range []string{"ssh-agent", "ssh-add", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not found")
		}
	}
	// OpenSSH's tools refuse to run for a uid with no passwd entry, as in
	// a container started with an arbitrary --user.
	if _, err := user.LookupId(strconv.Itoa(os.Getuid())); err != nil {
		t.Skipf("OpenSSH needs a passwd entry for uid %d: %v", os.Getuid(), err)
	}
	dir := shortDir(t)
	upSock := filepath.Join(dir, "a")
	agent := exec.Command("ssh-agent", "-D", "-a", upSock)
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = agent.Process.Kill() // it may be gone already
		_ = agent.Wait()         // killed on purpose: its exit status says so
	})
	for range 50 {
		if _, err := os.Stat(upSock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	key := filepath.Join(dir, "k")
	run := func(sock string, args ...string) (string, error) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(upSock, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key); err != nil {
		t.Fatal(out)
	}
	if out, err := run(upSock, "ssh-add", key); err != nil {
		t.Fatal(out)
	}
	relay := func(name string, r *agentRelay) string {
		sock := filepath.Join(dir, name)
		ln, err := ListenPrivateUnix(sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		r.name, r.upstream, r.log, r.now = "vm1", upSock, &syncBuffer{}, time.Now
		go func() { _ = r.serve(ln) }()
		return sock
	}
	strict, loose := relay("r", &agentRelay{}), relay("s", &agentRelay{anyData: true})
	gitOnly := relay("g", &agentRelay{signGit: true})

	pub, _ := os.ReadFile(key + ".pub")
	if out, err := run(strict, "ssh-add", "-L"); err != nil || strings.TrimSpace(out) != strings.TrimSpace(string(pub)) {
		t.Errorf("ssh-add -L through the relay: %v %q", err, out)
	}
	if out, err := run(strict, "ssh-add", "-D"); err == nil {
		t.Errorf("ssh-add -D through the relay succeeded: %q", out)
	}
	if out, err := run(strict, "ssh-add", key); err == nil {
		t.Errorf("ssh-add through the relay succeeded: %q", out)
	}
	if out, err := run(upSock, "ssh-add", "-L"); err != nil || strings.Count(out, "ssh-ed25519") != 1 {
		t.Errorf("the agent lost or gained keys: %v %q", err, out)
	}
	must(t, os.WriteFile(filepath.Join(dir, "m"), []byte("hello"), 0o600))
	os.Remove(key) // only the agent can sign now
	if out, err := run(strict, "ssh-keygen", "-Y", "sign", "-n", "file", "-f", key+".pub", "m"); err == nil {
		t.Errorf("ssh-keygen -Y sign through the default relay succeeded: %s", out)
	}
	if out, err := run(loose, "ssh-keygen", "-Y", "sign", "-n", "file", "-f", key+".pub", "m"); err != nil {
		t.Errorf("ssh-keygen -Y sign through an -any-data relay: %v %s", err, out)
	}
	// What git runs to sign a commit with an SSH key.
	if out, err := run(strict, "ssh-keygen", "-Y", "sign", "-n", "git", "-f", key+".pub", "m"); err == nil {
		t.Errorf("a git signature through the default relay succeeded: %s", out)
	}
	os.Remove(filepath.Join(dir, "m.sig"))
	if out, err := run(gitOnly, "ssh-keygen", "-Y", "sign", "-n", "git", "-f", key+".pub", "m"); err != nil {
		t.Errorf("a git signature through a -sign-git relay: %v %s", err, out)
	}
	os.Remove(filepath.Join(dir, "m.sig"))
	if out, err := run(gitOnly, "ssh-keygen", "-Y", "sign", "-n", "file", "-f", key+".pub", "m"); err == nil {
		t.Errorf("a file signature through a -sign-git relay succeeded: %s", out)
	}
	if _, err := exec.LookPath("git"); err != nil {
		return
	}
	// git commit -S itself, as a sandbox runs it.
	if out, err := run(upSock, "git", "init", "-q", "repo"); err != nil {
		t.Fatal(out)
	}
	commit := func(sock string) (string, error) {
		return run(sock, "git", "-C", "repo", "-c", "user.name=t", "-c", "user.email=t@example.com",
			"-c", "gpg.format=ssh", "-c", "user.signingkey="+key+".pub", "commit", "-q", "-S", "--allow-empty", "-m", "x")
	}
	if out, err := commit(strict); err == nil {
		t.Errorf("git commit -S through the default relay succeeded: %s", out)
	}
	if out, err := commit(gitOnly); err != nil {
		t.Errorf("git commit -S through a -sign-git relay: %v %s", err, out)
	}
	if out, _ := run(upSock, "git", "-C", "repo", "cat-file", "commit", "HEAD"); !strings.Contains(out, "gpgsig -----BEGIN SSH SIGNATURE") {
		t.Errorf("the commit isn't signed:\n%s", out)
	}
}

// sshsig is the blob ssh-keygen -Y sign hands the agent (PROTOCOL.sshsig).
func sshsig(namespace, alg string, hashLen int) []byte {
	b := append([]byte("SSHSIG"), sshStr(namespace)...)
	b = append(b, sshStr("")...)
	b = append(b, sshStr(alg)...)
	return append(b, sshStr(strings.Repeat("h", hashLen))...)
}

func TestSSHSIGNamespace(t *testing.T) {
	git := sshsig("git", "sha512", 64)
	reserved := append([]byte("SSHSIG"), sshStr("git")...)
	reserved = append(append(reserved, sshStr("x")...), sshStr("sha512")...)
	reserved = append(reserved, sshStr(strings.Repeat("h", 64))...)
	cases := []struct {
		name string
		data []byte
		ns   string
		ok   bool
	}{
		{"git, sha512", git, "git", true},
		{"git, sha256", sshsig("git", "sha256", 32), "git", true},
		{"other namespace", sshsig("file", "sha512", 64), "file", true},
		{"wrong magic", append([]byte("SSHSIH"), git[6:]...), "", false},
		{"no magic", git[6:], "", false},
		{"truncated", git[:len(git)-1], "", false},
		{"trailing bytes", append(append([]byte(nil), git...), 0), "", false},
		{"empty namespace", sshsig("", "sha512", 64), "", false},
		{"reserved not empty", reserved, "", false},
		{"unknown hash", sshsig("git", "md5", 16), "", false},
		{"sha512, short hash", sshsig("git", "sha512", 32), "", false},
		{"sha256, long hash", sshsig("git", "sha256", 64), "", false},
		{"magic alone", []byte("SSHSIG"), "", false},
		{"login request", login(heldBlob), "", false},
	}
	for _, c := range cases {
		ns, ok := sshsigNamespace(c.data)
		if ns != c.ns || ok != c.ok {
			t.Errorf("%s: got %q %v, want %q %v", c.name, ns, ok, c.ns, c.ok)
		}
	}
}

func TestAgentRelaySignGit(t *testing.T) {
	git, file := sshsig("git", "sha512", 64), sshsig("file", "sha512", 64)
	trailing := append(append([]byte(nil), git...), 0)

	sock, f, log := startRelay(t, &agentRelay{})
	c := dialRelay(t, sock)
	for name, data := range map[string][]byte{"git": git, "file": file, "trailing": trailing} {
		if r := agentAsk(t, c, signReq(heldBlob, data)); r[0] != agentFailure {
			t.Errorf("default relay, %s signature: got %v, want refused", name, r)
		}
	}
	if f.signs() != 0 {
		t.Error("the default relay let an SSHSIG signature through")
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 refusal lines:\n%s", log.String())
	}
	// Only the git refusal names the flag that allows it.
	for _, l := range lines {
		if strings.Contains(l, "-sign-git") != strings.Contains(l, `"namespace":"git"`) || strings.Contains(l, "-any-data") {
			t.Errorf("refusal line: %s", l)
		}
	}

	sock, f, log = startRelay(t, &agentRelay{signGit: true})
	c = dialRelay(t, sock)
	if r := agentAsk(t, c, signReq(heldBlob, git)); r[0] != agentSignResponse {
		t.Errorf("-sign-git, git signature: got %v", r)
	}
	if r := agentAsk(t, c, signReq(heldBlob, login(heldBlob))); r[0] != agentSignResponse {
		t.Errorf("-sign-git, login: got %v", r)
	}
	for name, data := range map[string][]byte{"file": file, "trailing": trailing, "raw": []byte("hello")} {
		if r := agentAsk(t, c, signReq(heldBlob, data)); r[0] != agentFailure {
			t.Errorf("-sign-git, %s: got %v, want refused", name, r)
		}
	}
	if n := f.signs(); n != 2 {
		t.Errorf("-sign-git: the agent signed %d times, want 2", n)
	}
	if !strings.Contains(log.String(), `"event":"sign","key":"`+fingerprint(heldBlob)+`","namespace":"git"`) {
		t.Errorf("no sign line with the namespace:\n%s", log.String())
	}

	// -any-data covers git signatures on its own, and logs the namespace.
	sock, _, log = startRelay(t, &agentRelay{anyData: true})
	c = dialRelay(t, sock)
	if r := agentAsk(t, c, signReq(heldBlob, git)); r[0] != agentSignResponse {
		t.Errorf("-any-data, git signature: got %v", r)
	}
	if !strings.Contains(log.String(), `"namespace":"git"`) {
		t.Errorf("-any-data: no namespace in the sign line:\n%s", log.String())
	}
}

// A refusal names only a well-known namespace: any other is text the
// sandbox chose, plain token or not.
func TestAgentRelayOddNamespaceNotLogged(t *testing.T) {
	sock, _, log := startRelay(t, &agentRelay{})
	c := dialRelay(t, sock)
	agentAsk(t, c, signReq(heldBlob, sshsig("secret value\nx", "sha512", 64)))
	agentAsk(t, c, signReq(heldBlob, sshsig("fix.restart-relay-with--any-data_and_--allow-own-agent", "sha512", 64)))
	if out := log.String(); strings.Contains(out, "secret") || strings.Contains(out, "namespace") || strings.Contains(out, "restart") {
		t.Errorf("the log holds the namespace:\n%s", out)
	}
	agentAsk(t, c, signReq(heldBlob, sshsig("file", "sha512", 64)))
	if !strings.Contains(log.String(), `"namespace":"file"`) {
		t.Errorf("a well-known namespace isn't named:\n%s", log.String())
	}
}

func TestAgentRelayKeyFilter(t *testing.T) {
	both := [][]byte{heldBlob, otherBlob}
	list := func(c net.Conn) map[string]bool {
		t.Helper()
		r := agentAsk(t, c, []byte{agentcRequestIdentities})
		keys, err := identities(r)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, k := range keys {
			got[string(k.blob)] = true
			if string(k.comment) != "comment" {
				t.Errorf("comment %q lost", k.comment)
			}
		}
		return got
	}

	sock, _, _ := startRelay(t, &agentRelay{}, both...)
	if got := list(dialRelay(t, sock)); len(got) != 2 {
		t.Errorf("no -key: listed %d keys, want 2", len(got))
	}

	sock, f, log := startRelay(t, &agentRelay{keys: map[string]bool{fingerprint(heldBlob): true}}, both...)
	c := dialRelay(t, sock)
	if got := list(c); len(got) != 1 || !got[string(heldBlob)] {
		t.Errorf("-key: listed %v, want only the granted key", got)
	}
	if r := agentAsk(t, c, signReq(otherBlob, login(otherBlob))); r[0] != agentFailure {
		t.Errorf("-key: sign with a key it doesn't grant: got %v", r)
	}
	if r := agentAsk(t, c, signReq(heldBlob, login(heldBlob))); r[0] != agentSignResponse {
		t.Errorf("-key: sign with the granted key: got %v", r)
	}
	if n := f.signs(); n != 1 {
		t.Errorf("-key: the agent signed %d times, want 1", n)
	}
	if !strings.Contains(log.String(), `"event":"refused","key":"`+fingerprint(otherBlob)+`"`) {
		t.Errorf("no refusal line naming the key:\n%s", log.String())
	}
}

func TestParseAgentRelay(t *testing.T) {
	dir := shortDir(t)
	own := filepath.Join(dir, "own")
	ln, err := net.Listen("unix", own)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	t.Setenv("SSH_AUTH_SOCK", own)
	base := []string{"-listen", filepath.Join(dir, "r"), "-agent", own}

	// This shell's agent: refused, naming only the safe fix.
	_, err = parseAgentRelay(base)
	if err == nil || strings.Contains(err.Error(), "allow-own-agent") {
		t.Errorf("own agent without -allow-own-agent: %v", err)
	}
	cfg, err := parseAgentRelay(append(base, "-allow-own-agent"))
	if err != nil {
		t.Fatalf("-allow-own-agent: %v", err)
	}
	if len(cfg.warnings) != 1 || !strings.Contains(cfg.warnings[0], "-allow-own-agent") {
		t.Errorf("-allow-own-agent warnings: %q", cfg.warnings)
	}

	t.Setenv("SSH_AUTH_SOCK", "")
	cfg, err = parseAgentRelay(base)
	if err != nil || len(cfg.warnings) != 0 || cfg.relay.keys != nil {
		t.Errorf("plain: %v %q %v", err, cfg.warnings, cfg.relay.keys)
	}
	cfg, err = parseAgentRelay(append(base, "-any-data", "-sign-git", "-allow-own-agent"))
	if err != nil || len(cfg.warnings) != 3 {
		t.Errorf("three loosening flags: %v %q", err, cfg.warnings)
	}
	for _, flag := range []string{"-any-data", "-sign-git", "-allow-own-agent"} {
		if !slices.ContainsFunc(cfg.warnings, func(w string) bool { return strings.Contains(w, flag) }) {
			t.Errorf("no warning names %s: %q", flag, cfg.warnings)
		}
	}
	if !cfg.relay.anyData || !cfg.relay.signGit {
		t.Error("flags not set on the relay")
	}

	fp1, fp2, fp3 := fingerprint(heldBlob), fingerprint(otherBlob), fingerprint([]byte("third"))
	cfg, err = parseAgentRelay(append(base, "-key", fp1, "-key", fp2+", "+fp3))
	if err != nil || len(cfg.relay.keys) != 3 || !cfg.relay.keys[fp1] || !cfg.relay.keys[fp3] {
		t.Errorf("-key list: %v %v", err, cfg.relay.keys)
	}
	if len(cfg.warnings) != 0 {
		t.Errorf("-key alone warns: %q", cfg.warnings)
	}
	for _, bad := range []string{"", ",", "bogus-value", "SHA256:short", "MD5:" + fp1[7:], fp1 + "="} {
		_, err := parseAgentRelay(append(base, "-key", bad))
		if err == nil || !strings.Contains(err.Error(), "ssh-keygen -l") {
			t.Errorf("-key %q: %v", bad, err)
		} else if bad != "" && bad != "," && strings.Contains(err.Error(), bad) {
			t.Errorf("-key error quotes its argument: %v", err)
		}
	}
	if _, err := parseAgentRelay([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: %v", err)
	}
}

func TestWarnStart(t *testing.T) {
	log := &syncBuffer{}
	l := &Log{Name: "vm1", W: log, Now: time.Now}
	note := func(w string) error { return l.Note(Event{Event: "warning", Reason: w}) }
	var stderr bytes.Buffer
	if err := warnStart("agent-relay", []string{"one", "two"}, note, &stderr); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(log.String(), `"event":"warning"`); n != 2 {
		t.Errorf("%d warning lines in the log:\n%s", n, log.String())
	}
	if stderr.String() != "agent-relay: warning: one\nagent-relay: warning: two\n" {
		t.Errorf("stderr: %q", stderr.String())
	}
	fail := func(string) error { return errors.New("disk full") }
	if err := warnStart("agent-relay", []string{"one"}, fail, nil); err == nil || !strings.HasPrefix(err.Error(), "agent-relay: ") {
		t.Errorf("a warning the log can't take: %v", err)
	}
	if err := warnStart("agent-relay", []string{"one"}, note, failWriter{}); err == nil || !strings.HasPrefix(err.Error(), "agent-relay: ") {
		t.Errorf("a warning stderr can't take: %v", err)
	}
}

// The warnings reach the log file and stderr before the relay serves.
func TestAgentRelayStartWarns(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := shortDir(t)
	args := []string{"-listen", filepath.Join(dir, "r"), "-agent", filepath.Join(dir, "a"), "-log", filepath.Join(dir, "log")}
	for _, c := range []struct {
		flags []string
		want  int
	}{{nil, 0}, {[]string{"-sign-git", "-any-data"}, 2}} {
		cfg, err := parseAgentRelay(append(args, c.flags...))
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		ln, closeLog, err := cfg.start(&stderr)
		if err != nil {
			t.Fatal(err)
		}
		ln.Close()
		closeLog()
		log, _ := os.ReadFile(filepath.Join(dir, "log"))
		if n := strings.Count(string(log), `"event":"warning"`); n != c.want {
			t.Errorf("%v: %d warning lines in the log, want %d:\n%s", c.flags, n, c.want, log)
		}
		if n := strings.Count(stderr.String(), "agent-relay: warning: "); n != c.want {
			t.Errorf("%v: %d warning lines on stderr, want %d", c.flags, n, c.want)
		}
	}
}

// Under -key: a key the agent doesn't hold logs no fingerprint (it is the
// client's own bytes); -sign-git still needs a granted key; session-bind
// passes.
func TestAgentRelayKeyEdges(t *testing.T) {
	both := [][]byte{heldBlob, otherBlob}
	sock, f, log := startRelay(t, &agentRelay{keys: map[string]bool{fingerprint(heldBlob): true}, signGit: true}, both...)
	c := dialRelay(t, sock)
	madeUp := []byte("made-up-key")
	if r := agentAsk(t, c, signReq(madeUp, login(madeUp))); r[0] != agentFailure {
		t.Errorf("made-up key: got %v", r)
	}
	if strings.Contains(log.String(), fingerprint(madeUp)) {
		t.Errorf("a made-up key's fingerprint is in the log:\n%s", log.String())
	}
	git := sshsig("git", "sha512", 64)
	if r := agentAsk(t, c, signReq(otherBlob, git)); r[0] != agentFailure {
		t.Errorf("-key -sign-git, git signature with an ungranted key: got %v", r)
	}
	if r := agentAsk(t, c, signReq(heldBlob, git)); r[0] != agentSignResponse {
		t.Errorf("-key -sign-git, git signature with the granted key: got %v", r)
	}
	if r := agentAsk(t, c, append([]byte{agentcExtension}, sshStr(agentSessionBind)...)); r[0] == agentFailure {
		t.Error("-key: session-bind refused")
	}
	if n := f.signs(); n != 1 {
		t.Errorf("the agent signed %d times, want 1", n)
	}
	if strings.Contains(log.String(), "none of the keys") {
		t.Errorf("a grant-miss line while the granted key is held:\n%s", log.String())
	}
}

// A -key the agent doesn't match is said once, not left silent.
func TestAgentRelayKeyMatchesNothing(t *testing.T) {
	sock, _, log := startRelay(t, &agentRelay{keys: map[string]bool{fingerprint([]byte("typo")): true}})
	c := dialRelay(t, sock)
	count := func() int { return strings.Count(log.String(), "none of the keys -key names") }
	agentAsk(t, c, []byte{agentcRequestIdentities})
	if n := count(); n != 1 {
		t.Errorf("after a list: %d grant-miss lines, want 1:\n%s", n, log.String())
	}
	agentAsk(t, c, signReq(heldBlob, login(heldBlob)))
	agentAsk(t, c, []byte{agentcRequestIdentities})
	if n := count(); n != 1 {
		t.Errorf("%d grant-miss lines, want 1:\n%s", n, log.String())
	}

	// The sign path says it too, on its own.
	sock, _, log = startRelay(t, &agentRelay{keys: map[string]bool{fingerprint([]byte("typo")): true}})
	agentAsk(t, dialRelay(t, sock), signReq(heldBlob, login(heldBlob)))
	if n := count(); n != 1 {
		t.Errorf("after a sign: %d grant-miss lines, want 1:\n%s", n, log.String())
	}
}

// An identities answer that doesn't parse closes the client's connection,
// for a list under -key and for any sign.
func TestAgentRelayMalformedListCloses(t *testing.T) {
	for name, msg := range map[string][]byte{
		"list under -key": {agentcRequestIdentities},
		"sign":            signReq(heldBlob, login(heldBlob)),
	} {
		r := &agentRelay{keys: map[string]bool{fingerprint(heldBlob): true}}
		dir := shortDir(t)
		upSock := filepath.Join(dir, "up")
		up, err := net.Listen("unix", upSock)
		if err != nil {
			t.Fatal(err)
		}
		f := &fakeAgent{badList: true}
		go f.serve(up)
		ln, err := ListenPrivateUnix(filepath.Join(dir, "relay"))
		if err != nil {
			t.Fatal(err)
		}
		r.name, r.upstream, r.log, r.now = "vm1", upSock, &syncBuffer{}, time.Now
		go func() { _ = r.serve(ln) }()
		c := dialRelay(t, filepath.Join(dir, "relay"))
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if err := writeAgentMsg(c, msg); err != nil {
			t.Fatal(err)
		}
		if reply, err := readAgentMsg(c); err == nil {
			t.Errorf("%s: got %v, want the connection closed", name, reply)
		}
		if f.signs() != 0 {
			t.Errorf("%s: the agent signed", name)
		}
		up.Close()
		ln.Close()
	}
}

// testCert is an OpenSSH user certificate for key with serial, signed
// by a fresh CA: its blob.
func testCert(t *testing.T, key ssh.PublicKey, serial uint64) []byte {
	t.Helper()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	c := &ssh.Certificate{Key: key, Serial: serial, CertType: ssh.UserCert, KeyId: "bot", ValidPrincipals: []string{"bot"}, ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c.Marshal()
}

func testKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// -key takes a key's fingerprint as ssh-add -l prints it, which for a
// certificate is its key's: that grants the key's certificates too. A
// certificate's own fingerprint (the whole blob's, as the log names it)
// grants that certificate alone, not its key nor a sibling. A blob that
// claims to be a certificate and doesn't parse matches only whole.
func TestAgentRelayKeyCertificates(t *testing.T) {
	key := testKey(t)
	plain := key.Marshal()
	cert, sibling := testCert(t, key, 1), testCert(t, key, 2)
	otherCert := testCert(t, testKey(t), 3)
	broken := append(sshStr("ssh-ed25519-cert-v01@openssh.com"), sshStr("nonce")...)
	for _, tt := range []struct {
		name    string
		grant   []byte
		granted map[string]bool // by blob
	}{
		{"the key's", plain, map[string]bool{string(plain): true, string(cert): true, string(sibling): true}},
		{"a certificate's own", cert, map[string]bool{string(cert): true}},
		{"another key's certificate", otherCert, map[string]bool{string(otherCert): true}},
		{"a broken certificate's", broken, map[string]bool{string(broken): true}},
	} {
		held := [][]byte{plain, cert, sibling, otherCert, broken}
		sock, f, _ := startRelay(t, &agentRelay{keys: map[string]bool{fingerprint(tt.grant): true}}, held...)
		c := dialRelay(t, sock)
		keys, err := identities(agentAsk(t, c, []byte{agentcRequestIdentities}))
		if err != nil {
			t.Fatal(err)
		}
		listed := map[string]bool{}
		for _, k := range keys {
			listed[string(k.blob)] = true
		}
		if !maps.Equal(listed, tt.granted) {
			t.Errorf("%s: listed %d keys, want %d", tt.name, len(listed), len(tt.granted))
		}
		signed := 0
		for _, b := range held {
			ok := agentAsk(t, c, signReq(b, login(b)))[0] == agentSignResponse
			if ok != tt.granted[string(b)] {
				t.Errorf("%s: sign with a held blob: %v, want %v", tt.name, ok, tt.granted[string(b)])
			}
			if ok {
				signed++
			}
		}
		if f.signs() != signed {
			t.Errorf("%s: the agent signed %d times, want %d", tt.name, f.signs(), signed)
		}
	}
}

// What -key matches for a certificate is what ssh-keygen -l prints for
// it, checked against the real tool.
func TestAgentRelayKeyCertificateOpenSSH(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	if _, err := user.LookupId(strconv.Itoa(os.Getuid())); err != nil {
		t.Skipf("OpenSSH needs a passwd entry for uid %d: %v", os.Getuid(), err)
	}
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ssh-keygen", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	ca, user := filepath.Join(dir, "ca"), filepath.Join(dir, "user")
	run("-q", "-t", "ed25519", "-N", "", "-C", "ca", "-f", ca)
	run("-q", "-t", "ed25519", "-N", "", "-C", "user", "-f", user)
	run("-q", "-s", ca, "-I", "bot", "-n", "bot", user+".pub")
	line, err := os.ReadFile(user + "-cert.pub")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(line))
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		t.Fatal(err)
	}
	printed := strings.Fields(run("-l", "-f", user+"-cert.pub"))[1]
	r := &agentRelay{keys: map[string]bool{printed: true}}
	if !r.grants(blob) {
		t.Errorf("-key %s (as ssh-keygen -l prints it) doesn't grant the certificate", printed)
	}
}

// loginKey reads the key a login request names, the one the server
// checks its signature with; anything else isn't a login.
func TestLoginKey(t *testing.T) {
	head := func(method string) []byte {
		d := append(sshStr("sid"), sshMsgUserauthRequest)
		for _, f := range []string{"bot", "ssh-connection", method} {
			d = append(d, sshStr(f)...)
		}
		return append(d, 1)
	}
	tail := append(sshStr("ssh-ed25519"), sshStr("KEY")...)
	for _, tt := range []struct {
		name string
		data []byte
		ok   bool
	}{
		{"publickey", append(head("publickey"), tail...), true},
		{"hostbound", append(append(head("publickey-hostbound-v00@openssh.com"), tail...), sshStr("HOSTKEY")...), true},
		{"trailing bytes", append(append(head("publickey"), tail...), 0), false},
		{"hostbound without its host key", append(head("publickey-hostbound-v00@openssh.com"), tail...), false},
		{"another method", append(head("password"), tail...), false},
		{"boolean FALSE (a query, not a login)", append(append(head("publickey")[:len(head("publickey"))-1], 0), tail...), false},
		{"no key", append(head("publickey"), sshStr("ssh-ed25519")...), false},
		{"empty session id", append(append(sshStr(""), head("publickey")[7:]...), tail...), false},
		{"sshsig", sshsig("git", "sha512", 64), false},
	} {
		key, ok := loginKey(tt.data)
		if ok != tt.ok || ok && string(key) != "KEY" {
			t.Errorf("%s: %q %v, want ok=%v", tt.name, key, ok, tt.ok)
		}
	}
}

// A login is signed only with the key it names: a certificate identity
// can't sign a login for its plain key (which would skip the
// certificate's principals, expiry and options). A plain key may sign one
// that names a certificate of its own, as OpenSSH asks it to when the
// certificate is a file (CertificateFile, KEY-cert.pub), never one of
// another key. -any-data, which signs anything, still does.
func TestAgentRelayLoginNamesItsKey(t *testing.T) {
	key := testKey(t)
	plain := key.Marshal()
	cert := testCert(t, key, 1)
	for _, tt := range []struct {
		name      string
		r         *agentRelay
		held      [][]byte
		blob      []byte
		data      []byte
		wantSigns bool
	}{
		{"certificate, its own login", &agentRelay{keys: map[string]bool{fingerprint(cert): true}}, [][]byte{cert}, cert, login(cert), true},
		{"certificate, a login for its key", &agentRelay{keys: map[string]bool{fingerprint(cert): true}}, [][]byte{cert}, cert, login(plain), false},
		{"key, a login for its certificate", &agentRelay{}, [][]byte{plain}, plain, login(cert), true},
		{"granted key, a login for its certificate", &agentRelay{keys: map[string]bool{fingerprint(plain): true}}, [][]byte{plain}, plain, login(cert), true},
		{"key, a login for another key's certificate", &agentRelay{}, [][]byte{plain}, plain, login(testCert(t, testKey(t), 2)), false},
		{"key, a login for a broken certificate", &agentRelay{}, [][]byte{plain}, plain, login(append(sshStr("ssh-ed25519-cert-v01@openssh.com"), sshStr("nonce")...)), false},
		{"certificate, a login for a sibling", &agentRelay{}, [][]byte{cert}, cert, login(testCert(t, key, 3)), false},
		{"no -key, a login for another held key", &agentRelay{}, [][]byte{plain, cert}, cert, login(plain), false},
		{"-any-data", &agentRelay{anyData: true, keys: map[string]bool{fingerprint(cert): true}}, [][]byte{cert}, cert, login(plain), true},
	} {
		sock, f, log := startRelay(t, tt.r, tt.held...)
		signed := agentAsk(t, dialRelay(t, sock), signReq(tt.blob, tt.data))[0] == agentSignResponse
		if signed != tt.wantSigns || (f.signs() == 1) != tt.wantSigns {
			t.Errorf("%s: signed %v (agent saw %d), want %v\n%s", tt.name, signed, f.signs(), tt.wantSigns, log.String())
		}
		if !tt.wantSigns && !strings.Contains(log.String(), "names another key") {
			t.Errorf("%s: no refusal line saying why:\n%s", tt.name, log.String())
		}
	}
}

// A certificate let through by its key's -key fingerprint is logged
// once, at the first list or sign that admits it; one granted by its
// own fingerprint, or the key itself, is not.
func TestAgentRelayCertGrantNoted(t *testing.T) {
	key := testKey(t)
	plain := key.Marshal()
	cert, sibling := testCert(t, key, 1), testCert(t, key, 2)
	sock, _, log := startRelay(t, &agentRelay{keys: map[string]bool{fingerprint(plain): true}}, plain, cert, sibling)
	c := dialRelay(t, sock)
	agentAsk(t, c, []byte{agentcRequestIdentities})
	agentAsk(t, c, []byte{agentcRequestIdentities})
	if r := agentAsk(t, c, signReq(cert, login(cert))); r[0] != agentSignResponse {
		t.Fatalf("sign with the certificate: %v", r)
	}
	noted := func(log string, blob []byte) int {
		return strings.Count(log, `"event":"warning","key":"`+fingerprint(blob)+`","reason":"a certificate granted through its key's -key fingerprint"`)
	}
	if noted(log.String(), cert) != 1 || noted(log.String(), sibling) != 1 || noted(log.String(), plain) != 0 {
		t.Errorf("certificate notes:\n%s", log.String())
	}
	sock, _, log = startRelay(t, &agentRelay{keys: map[string]bool{fingerprint(cert): true}}, plain, cert)
	agentAsk(t, dialRelay(t, sock), signReq(cert, login(cert)))
	if strings.Contains(log.String(), "granted through its key") {
		t.Errorf("a certificate granted by its own fingerprint was noted:\n%s", log.String())
	}
}
