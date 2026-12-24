package app

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// Which of the host's programs made a call, by name, in its access-log
// line: a hint for whoever reads the log, never a guard. A program picks
// its own file name, a socket can be held by two processes, and a client
// that leaves at once is gone before it is found. So nothing here reaches
// a verdict: who may use the proxy is peer.go's, which never reads a name.
//
// The lookup walks this user's processes, a few milliseconds at worst. It
// runs beside the request, from the connection's first one on, and the
// request's log line, written when its answer is known, picks it up.

// callerUnknown is the name when there is none to tell.
const callerUnknown = "unknown"

// callerWait is the most a log line waits for its lookup, for a call that
// ended before it (a refusal, a dead upstream).
const callerWait = 50 * time.Millisecond

// callerScans holds the lookups running at once: a burst of connections
// waits here, off the request path, instead of taking every core.
var callerScans = make(chan struct{}, 2)

// callerNameMax cuts a longer name in the log.
const callerNameMax = 40

// caller is one connection's program, looked up once.
type caller struct {
	done chan struct{} // closed once name is set
	name string
}

type callerKey struct{}

// callerOf is the caller of the connection ctx belongs to: nil for a
// sandbox's, and for one that peerAllowed refused.
func callerOf(ctx context.Context) *caller {
	if c, ok := ctx.Value(callerKey{}).(*caller); ok {
		return c // inside an intercepted connection (mitm)
	}
	if v, ok := ctx.Value(peerKey{}).(*peerVerdict); ok {
		return v.caller
	}
	return nil
}

// findCaller starts looking for the program that holds socket s.
func findCaller(s clientSocket) *caller {
	return startCaller(func() (string, error) { return socketProgram(s) })
}

// connCaller is findCaller for an accepted connection.
func connCaller(c net.Conn) *caller {
	ra, ok1 := c.RemoteAddr().(*net.TCPAddr)
	la, ok2 := c.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil
	}
	return findCaller(clientSocket{local: ra.AddrPort(), remote: la.AddrPort()})
}

// startCaller runs programPath aside.
func startCaller(programPath func() (string, error)) *caller {
	c := &caller{done: make(chan struct{}), name: callerUnknown}
	go func() {
		defer close(c.done)
		callerScans <- struct{}{}
		defer func() {
			<-callerScans
			_ = recover() // a bug here costs a name, never the proxy
		}()
		if path, err := programPath(); err == nil {
			c.name = programName(path)
		}
	}()
	return c
}

// program is the name for the log.
func (c *caller) program() string {
	if c == nil {
		return callerUnknown
	}
	select {
	case <-c.done:
		return c.name
	default:
	}
	t := time.NewTimer(callerWait)
	defer t.Stop()
	select {
	case <-c.done:
		return c.name
	case <-t.C:
		return callerUnknown
	}
}

// clientSocket is the client's end of a connection: its own address, and
// the one it is connected to, of which portOnly says only the port is known.
type clientSocket struct {
	local, remote netip.AddrPort
	portOnly      bool
}

// is reports whether the socket from local to remote is c.
func (c clientSocket) is(local, remote netip.AddrPort) bool {
	return local == capture.UnmapAddrPort(c.local) && remote.Port() == c.remote.Port() &&
		(c.portOnly || remote == capture.UnmapAddrPort(c.remote))
}

// capturedSocket is the socket of the program whose connection host
// capture's catcher brings in r: connected to the address it dialed, of
// which r tells the port.
func capturedSocket(r *http.Request) (clientSocket, bool) {
	src, ok := captureSource(r.Header.Get(capture.Header))
	_, port := splitTarget(r.Host, "443")
	n, err := strconv.ParseUint(port, 10, 16)
	return clientSocket{src, netip.AddrPortFrom(netip.Addr{}, uint16(n)), true}, ok && err == nil
}

// programName is the name of the program at path: its file's, without the
// folders. One installed as NAME/versions/1.2.3 is NAME.
func programName(path string) string {
	path = strings.TrimSuffix(path, " (deleted)") // Linux: replaced by an update while it runs
	dir, name := filepath.Split(path)
	if dir = filepath.Clean(dir); filepath.Base(dir) == "versions" && name != "" && name[0] >= '0' && name[0] <= '9' {
		name = filepath.Base(filepath.Dir(dir))
	}
	if name = safeText(name); len(name) > callerNameMax {
		name = name[:callerNameMax]
	}
	if strings.Trim(name, "./ ") == "" {
		return callerUnknown
	}
	return name
}
