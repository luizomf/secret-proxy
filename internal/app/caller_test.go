package app

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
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
		got := e.expectAccess(t, is)
		if got.Program != want {
			t.Errorf("%s: program %q, want %q", what, got.Program, want)
		}
		if got.PID != 0 {
			t.Errorf("%s: pid %d on a line that isn't a broken handshake's", what, got.PID)
		}
	}
	hc := e.client()
	// A connection closed with its answer may be gone before the lookup ends.
	hc.Transport.(*http.Transport).DisableKeepAlives = false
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
		c := findCaller(s)
		name := nameOf(c)
		if want := cmd.Process.Pid; name != callerUnknown && c.pid != want {
			t.Errorf("%s has pid %d, want %d", name, c.pid, want)
		}
		return name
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

// nameOf is c's name once settled.
func nameOf(c *caller) string {
	got := make(chan string, 1)
	c.whenKnown(func(program string, _ int) { got <- program })
	return <-got
}

// No answer, or none in time, is "unknown".
func TestCallerUnknown(t *testing.T) {
	cl, srv := tcpPair(t, "127.0.0.1:0")
	cl.Close()
	_, _ = srv.Read(make([]byte, 1)) // the FIN is in
	server, client := addrPorts(srv)
	hang := make(chan struct{})
	defer close(hang)
	for name, c := range map[string]*caller{
		"none": nil,
		"gone": findCaller(clientSocket{local: client, remote: server}),
		"bug":  startCaller(func() (string, int, error) { panic("a bug in the lookup") }),
		"slow": startCaller(func() (string, int, error) { <-hang; return "/bin/late", 1, nil }),
	} {
		if got := nameOf(c); got != callerUnknown {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A slow lookup holds the lines, in order, and never the call that wrote
// them; a stop meanwhile loses none.
func TestAccessLogHeldLines(t *testing.T) {
	dir := t.TempDir()
	l := newAccessLog(dir, slog.New(slog.DiscardHandler))
	found := make(chan struct{})
	a := &access{Sandbox: "host", start: time.Now(), caller: startCaller(func() (string, int, error) { <-found; return "/bin/tool", 4242, nil })}
	for _, event := range []string{"open", "close"} {
		a.Event, a.wantPID = event, event == "close"
		l.write(a)
	}
	if b, _ := os.ReadFile(accessFile(dir, "host")); len(b) > 0 {
		t.Fatalf("written before the name was known: %s", b)
	}
	time.AfterFunc(20*time.Millisecond, func() { close(found) })
	l.stop()
	b, err := os.ReadFile(accessFile(dir, "host"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for line := range strings.Lines(string(b)) {
		var x access
		must(t, json.Unmarshal([]byte(line), &x))
		got = append(got, fmt.Sprint(x.Program, " ", x.Event, " ", x.PID))
	}
	if want := []string{"tool open 0", "tool close 4242"}; !slices.Equal(got, want) {
		t.Errorf("lines %q, want %q", got, want)
	}
}

// A lookup that never ends costs a stop no line, not even one whose turn
// comes well after the wait for the name; a write that breaks costs only
// its own.
func TestCallerHeldToTheEnd(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	c := startCaller(func() (string, int, error) { <-hang; return "", 0, nil })
	l := newAccessLog(t.TempDir(), slog.New(slog.DiscardHandler))
	c.whenKnown(func(string, int) { time.Sleep(callerWait * 2 / 5) }) // a slow disk: a stop that waits callerWait alone is over by now
	c.whenKnown(func(string, int) { panic("a bug in the write") })
	l.write(&access{Sandbox: "host", start: time.Now(), caller: c})
	l.stop()
	b, err := os.ReadFile(accessFile(l.dir, "host"))
	if err != nil || !strings.Contains(string(b), `"program":"unknown"`) {
		t.Errorf("the line is lost: %q, %v", b, err)
	}
}

// A bug in writing a line says so in the proxy's log, once a minute, and
// goes no further: a host's line, held or not, and a sandbox's.
func TestAccessLogWritePanicIsLogged(t *testing.T) {
	found := make(chan struct{})
	for _, c := range []struct {
		name, sandbox string
		caller        *caller
	}{
		{"held", "host", startCaller(func() (string, int, error) { <-found; return "/bin/tool", 1, nil })},
		{"not held", "host", nil},
		{"sandbox", "box", nil},
	} {
		var buf syncBuffer
		l := newAccessLog(t.TempDir(), slog.New(slog.NewJSONHandler(&buf, nil)))
		l.files = nil // the first line's file has no map to go in: a panic
		for range 3 {
			l.write(&access{Sandbox: c.sandbox, start: time.Now(), caller: c.caller})
		}
		if c.name == "held" {
			close(found)
		}
		l.stop()
		if n := l.held.Load(); n != 0 {
			t.Errorf("%s: %d lines still count as held", c.name, n)
		}
		out := buf.String()
		if strings.Count(out, "access log panic") != 1 || !strings.Contains(out, "nil map") || !strings.Contains(out, "(*accessLog).put(") {
			t.Errorf("%s: the proxy's log should name the panic and its place once: %q", c.name, out)
		}
	}
}

// A flood of connections leaves a bounded queue behind.
func TestCallerQueueBounded(t *testing.T) {
	hang := make(chan struct{})
	for range 10 * callerQueueMax {
		startCaller(func() (string, int, error) { <-hang; return "", 0, nil })
	}
	if n := callerQueued.Load(); n > callerQueueMax {
		t.Errorf("%d lookups queued, want at most %d", n, callerQueueMax)
	}
	close(hang)
	for end := time.Now().Add(5 * time.Second); callerQueued.Load() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the queue didn't drain")
		}
	}
}
