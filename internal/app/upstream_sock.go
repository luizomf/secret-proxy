package app

import (
	"net"
	"time"
)

// How long a pooled upstream connection may go without a sign of life
// before the kernel drops it. HTTP/1 has no ping, so a pooled
// HTTP/1 connection whose route went away (VPN down, Wi-Fi roam) gets no
// packet back and fails nowhere: a request on it would wait out the
// 5-minute header timeout. Two kernel timers close that gap:
//
//   - keepalive, for a quiet connection (idle in the pool, or waiting on
//     a server that thinks): probed after upstreamKeepIdle of silence,
//     then every upstreamKeepIntvl, and dropped 20 s into the silence:
//     after upstreamKeepCount unanswered probes on macOS, once the user
//     timeout has passed with a probe out on Linux (which ignores the
//     count when a user timeout is set). The pool loses a dead one
//     before a request lands on it.
//   - a user timeout (Linux TCP_USER_TIMEOUT, macOS TCP_RXT_CONNDROPTIME),
//     for a request already written: data unacknowledged that long ends
//     the connection, so the request fails in about 20 s, not 5 min.
//
// Acknowledgements come from the server's kernel, not its code, so a
// server that thinks for minutes isn't cut while the path is up; a path
// down longer than the user timeout is, the same bound HTTP/2's ping
// check gives. Probes start early (5 s) so that the 20 s hold
// three of them on Linux too: a single lost probe or ACK must not cut a
// live connection (with 15 s it did, in review). One cost: on Linux a
// live server that stops reading a large request body for 20 s (a zero
// window) is cut too; macOS doesn't count that.
// Only the upstream transport's connections get these; CONNECT tunnels,
// whose traffic is the client's own, keep the system's defaults.
var (
	upstreamKeepIdle    = 5 * time.Second
	upstreamKeepIntvl   = 5 * time.Second
	upstreamKeepCount   = 3
	upstreamUserTimeout = 20 * time.Second
)

// tuneUpstream sets both timers on a connection the upstream transport
// dialed. Best effort: a socket that refuses keeps the system's defaults.
func tuneUpstream(c net.Conn) {
	if oc, ok := c.(*ownConn); ok {
		c = oc.Conn
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: upstreamKeepIdle, Interval: upstreamKeepIntvl, Count: upstreamKeepCount})
	if rc, err := tc.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) { _ = setUserTimeout(fd, upstreamUserTimeout) })
	}
}
