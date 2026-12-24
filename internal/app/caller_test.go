package app

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

func TestProgramName(t *testing.T) {
	for path, want := range map[string]string{
		"/usr/bin/curl":       "curl",
		"/opt/x/gh (deleted)": "gh", // Linux: updated while it runs
		"/Applications/Some App.app/MacOS/App Helper": "App Helper",
		"/home/me/.local/share/tool/versions/2.1.3":   "tool",
		"/opt/versions/tool":                          "tool",
		"/home/me/2.1.3":                              "2.1.3", // the folder may name a person
		"/tmp/a\x1b[2Jb":                              "a?[2Jb",
		"/tmp/é":                                      "?",
		"/tmp/0123456789012345678901234567890123456789-and-more": "0123456789012345678901234567890123456789",
		"":            callerUnknown,
		"/":           callerUnknown,
		"/versions/1": callerUnknown,
	} {
		if got := programName(path); got != want {
			t.Errorf("programName(%q) = %q, want %q", path, got, want)
		}
	}
}

// me is this test binary's name, as the log has it for its own calls.
func me(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return programName(exe)
}

// Every kind of line a host program's call leaves names it, and a
// sandbox's names none.
func TestAccessLogProgram(t *testing.T) {
	e := newTestEnv(t)
	get := func(hc *http.Client, url, auth string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	want := me(t)
	expect := func(what string, is func(access) bool) {
		t.Helper()
		if got := e.expectAccess(t, is); got.Program != want {
			t.Errorf("%s: program %q, want %q", what, got.Program, want)
		}
	}
	hc := e.client()
	get(hc, "https://"+apiHost+"/x", "Bearer "+ph)
	expect("swapped", func(a access) bool { return a.Verdict == verdictSwapped })
	get(hc, "http://other.proxytest.invalid/x", "")
	expect("plain http", func(a access) bool { return a.Method == http.MethodGet && a.Verdict == verdictPassthrough })
	get(hc, "https://other.proxytest.invalid/x", "")
	expect("tunnel open", func(a access) bool { return a.Event == "open" })
	hc.CloseIdleConnections()
	expect("tunnel close", func(a access) bool { return a.Event == "close" })
	get(e.sandboxed(t, Sandbox{Name: "box", Secrets: []string{"TEST_KEY"}}), "https://"+apiHost+"/x", "Bearer "+ph)
	e.expectAccess(t, func(a access) bool { return a.Sandbox == "box" && a.Program == "" })
}

// Another program's connection, for real: a copy of this test binary under
// a name of its own, and the same one's socket as host capture tells it.
func TestCallerOtherProgram(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "widget", "versions", "1.2.3")
	must(t, os.MkdirAll(filepath.Dir(bin), 0o755))
	must(t, os.WriteFile(bin, b, 0o755))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cmd := exec.Command(bin, "-test.run=^TestPeerHelperDial$")
	cmd.Env = []string{"PEER_DIAL=" + ln.Addr().String()}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	must(t, cmd.Start())
	defer func() { stdin.Close(); _ = cmd.Wait() }()
	must(t, ln.(*net.TCPListener).SetDeadline(time.Now().Add(20*time.Second)))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	settled := func(s clientSocket) string {
		cl := findCaller(s)
		<-cl.done
		return cl.program()
	}
	server, client := addrPorts(c)
	if got := settled(clientSocket{local: client, remote: server}); got != "widget" {
		t.Errorf("the connection's program is %q, want widget", got)
	}
	captured := func(r *http.Request) clientSocket {
		s, ok := capturedSocket(r)
		if !ok {
			t.Fatal("not read as a captured connection")
		}
		return s
	}
	r := &http.Request{Host: ln.Addr().String(), Header: http.Header{capture.Header: {"src=" + c.RemoteAddr().String()}}}
	if got := settled(captured(r)); got != "widget" {
		t.Errorf("the captured connection's program is %q, want widget", got)
	}
	r.Host = "127.0.0.1:1" // the same source port, toward another
	if got := settled(captured(r)); got != callerUnknown {
		t.Errorf("a socket connected elsewhere answered: %q", got)
	}
}

// No answer, or none in time, is "unknown": a line never waits long.
func TestCallerUnknown(t *testing.T) {
	cl, srv := tcpPair(t, "127.0.0.1:0")
	cl.Close()
	_, _ = srv.Read(make([]byte, 1)) // the FIN is in
	server, client := addrPorts(srv)
	gone := findCaller(clientSocket{local: client, remote: server})
	<-gone.done
	bug := startCaller(func() (string, error) { panic("a bug in the lookup") })
	<-bug.done
	for name, c := range map[string]*caller{"none": nil, "gone": gone, "bug": bug, "slow": {done: make(chan struct{})}} {
		if got := c.program(); got != callerUnknown {
			t.Errorf("%s: %q", name, got)
		}
	}
}
