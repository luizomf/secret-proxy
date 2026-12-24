package app

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// Which of the host's programs made a call, by name, in its access-log
// line: a hint for whoever reads the log, never a guard. A program picks
// its own file name, a socket can be held by two processes, and a client
// that leaves at once is gone before it is found. So nothing here reaches
// a verdict: who may use the proxy is peer.go's, which never reads a name.
//
// The lookup walks this user's processes: under a millisecond to a few,
// tens on a host with very many open files. No call waits for it. It runs
// aside from the connection's first request on, and a log line that is
// ready before it is held, in order, until the name is known.

// callerUnknown is the name when there is none to tell.
const callerUnknown = "unknown"

// callerWait is the longest a line is held.
const callerWait = 250 * time.Millisecond

// callerScans is the lookups running at once, so a burst of connections
// doesn't take every core, and callerQueueMax how many may exist, waiting
// ones included: past it a connection goes unnamed, for its turn would
// come too late anyway.
var (
	callerScans  = make(chan struct{}, 2)
	callerQueued atomic.Int32
)

const callerQueueMax = 64

// callerNameMax cuts a longer name in the log.
const callerNameMax = 40

// caller is one connection's program, looked up once. nil is one that
// isn't looked up.
type caller struct {
	mu   sync.Mutex
	name string
	pid  int                 // 0: not known
	open bool                // lines still wait for name
	held []func(string, int) // those lines' writes, in order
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
	return startCaller(func() (string, int, error) { return socketProgram(s) })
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

// startCaller runs lookup, which gives a program's path and process, aside.
func startCaller(lookup func() (path string, pid int, err error)) *caller {
	if callerQueued.Add(1) > callerQueueMax {
		callerQueued.Add(-1)
		return nil
	}
	c := &caller{name: callerUnknown, open: true}
	late := time.AfterFunc(callerWait, c.release)
	go func() {
		name, pid := callerUnknown, 0
		defer func() {
			_ = recover() // a bug here costs a name, never the proxy
			<-callerScans
			callerQueued.Add(-1)
			late.Stop()
			c.mu.Lock()
			c.name, c.pid = name, pid
			c.mu.Unlock()
			c.release()
		}()
		callerScans <- struct{}{}
		path, id, err := lookup()
		if pid = id; err == nil {
			name = programName(path)
		}
	}()
	return c
}

// release writes the held lines with the name as it is by now. One that
// comes after callerWait still serves the connection's later lines.
func (c *caller) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open = false
	for _, write := range c.held {
		func() {
			// No handler's recover is above this one. The access log's
			// writes report their own panics (accessLog.recovered);
			// whatever gets past that costs a line, never the proxy.
			defer func() { _ = recover() }()
			write(c.name, c.pid)
		}()
	}
	c.held = nil
}

// whenKnown calls write with the program's name and pid: now, or once known,
// after the writes that came before.
func (c *caller) whenKnown(write func(program string, pid int)) {
	if c == nil {
		write(callerUnknown, 0)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open {
		c.held = append(c.held, write)
		return
	}
	write(c.name, c.pid)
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
// which r tells the port. (Two sockets of one source port to different
// addresses on that port look the same: either may answer.)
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
