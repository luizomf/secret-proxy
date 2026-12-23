//go:build linux || darwin

package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"
)

// A pooled HTTP/1 connection has no ping, so the kernel has to notice a
// dead path: every upstream connection the transport dials gets a
// short keepalive and a user timeout. A CONNECT tunnel carries the
// client's own traffic and keeps the system's defaults. Run from
// TestUpstreamSocketTimers in the _linux and _darwin test files, so a
// Mac's `just check` runs both.
func checkUpstreamSocketTimers(t *testing.T, keepIdleOpt int) {
	t.Helper()
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok "+r.Proto)
	}))
	var mu sync.Mutex
	dialed := map[string]*net.TCPConn{}
	inner := e.proxy.Dial
	e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := inner(ctx, network, addr)
		if tc, ok := c.(*net.TCPConn); ok {
			mu.Lock()
			dialed[addr] = tc
			mu.Unlock()
		}
		return c, err
	}
	if a := stallDo(t, e, "GET", "/x", 5*time.Second); a.err != nil || a.code != 200 || a.body != "ok HTTP/1.1" {
		t.Fatalf("intercepted request over HTTP/1: %+v", a)
	}
	// An unbound host: tunneled, not intercepted. Kept alive, so the
	// tunnel is still open when its timers are read.
	c := e.client()
	tr := c.Transport.(*http.Transport)
	tr.DisableKeepAlives = false
	defer tr.CloseIdleConnections()
	if resp, err := c.Get("https://other.proxytest.invalid/"); err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	} else {
		t.Fatalf("tunneled request: %v", err)
	}
	mu.Lock()
	up, tunnel := dialed[apiHost+":443"], dialed["other.proxytest.invalid:443"]
	mu.Unlock()
	if up == nil || tunnel == nil {
		t.Fatalf("dialed %v: want the upstream and the tunnel", dialed)
	}
	want := map[string]int{"keepalive": 1, "idle": int(upstreamKeepIdle.Seconds()), "interval": int(upstreamKeepIntvl.Seconds()), "count": upstreamKeepCount, "user timeout": int(upstreamUserTimeout.Seconds())}
	if got := sockTimers(t, up, keepIdleOpt); !equalTimers(got, want) {
		t.Errorf("upstream connection: %v, want %v", got, want)
	}
	if got := sockTimers(t, tunnel, keepIdleOpt); got["user timeout"] != 0 {
		t.Errorf("tunnel got a user timeout (%v): its traffic is the client's own", got)
	}
}

func sockTimers(t *testing.T, c *net.TCPConn, keepIdleOpt int) map[string]int {
	t.Helper()
	got := map[string]int{}
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	must(t, rc.Control(func(fd uintptr) {
		get := func(level, opt int) int {
			v, err := syscall.GetsockoptInt(int(fd), level, opt)
			if err != nil {
				t.Errorf("getsockopt %d/%d: %v", level, opt, err)
			}
			return v
		}
		if get(syscall.SOL_SOCKET, syscall.SO_KEEPALIVE) != 0 { // macOS answers with the flag's bit
			got["keepalive"] = 1
		}
		got["idle"] = get(syscall.IPPROTO_TCP, keepIdleOpt)
		got["interval"] = get(syscall.IPPROTO_TCP, keepIntvlOpt)
		got["count"] = get(syscall.IPPROTO_TCP, keepCntOpt)
		d, err := userTimeout(fd)
		if err != nil {
			t.Errorf("user timeout: %v", err)
		}
		got["user timeout"] = int(d.Seconds())
	}))
	return got
}

func equalTimers(a, b map[string]int) bool {
	for k, v := range b {
		if a[k] != v {
			return false
		}
	}
	return true
}
