//go:build linux || darwin

package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The kernel half of the upstream timers (tuneUpstream), which the
// userspace relay in stall_test.go can't show (its kernel acknowledges everything): a firewall rule (nft
// on Linux, pf on macOS) drops every packet of the pooled HTTP/1 upstream
// connection, both ways, while new connections pass. Without the socket
// timers each case waits out the 5-minute header timeout. It changes the
// firewall, so it runs only as root with SECRET_PROXY_BLACKHOLE=1, in a
// throwaway VM:
//
//	GOOS=linux go test -c -o sp.test . && sudo SECRET_PROXY_BLACKHOLE=1 ./sp.test -test.run Blackholed -test.v
func TestBlackholedHTTP1Upstream(t *testing.T) {
	if os.Getenv("SECRET_PROXY_BLACKHOLE") != "1" || os.Geteuid() != 0 {
		t.Skip("changes the firewall: root and SECRET_PROXY_BLACKHOLE=1 only, in a throwaway VM")
	}
	bound := upstreamUserTimeout + 10*time.Second
	for _, tc := range []struct {
		name, method string
		pause        time.Duration
		want         int
	}{
		// Written to the dead connection: the user timeout ends it, and
		// Go sends a GET again on a fresh one.
		{"GET at once", "GET", 0, http.StatusOK},
		// Never sent twice: a 502 once the connection is declared lost.
		{"POST at once", "POST", 0, http.StatusBadGateway},
		// Idle meanwhile: keepalive took it out of the pool.
		{"POST after a pause", "POST", upstreamKeepIdle + upstreamUserTimeout, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			var posts atomic.Int32
			e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if b, _ := io.ReadAll(r.Body); len(b) > 0 {
					posts.Add(1)
				}
				io.WriteString(w, "ok "+r.Proto)
			}))
			var mu sync.Mutex
			var ports []int
			inner := e.proxy.Dial
			e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := inner(ctx, network, addr)
				if err == nil {
					mu.Lock()
					ports = append(ports, c.LocalAddr().(*net.TCPAddr).Port)
					mu.Unlock()
				}
				return c, err
			}
			if a := stallDo(t, e, tc.method, "/x", 5*time.Second); a.err != nil || a.code != 200 || a.body != "ok HTTP/1.1" {
				t.Fatalf("warm-up: %+v", a)
			}
			mu.Lock()
			if len(ports) != 1 {
				t.Fatalf("warm-up dialed %d connections, want 1", len(ports))
			}
			port := ports[0]
			mu.Unlock()
			blackholePort(t, port)
			time.Sleep(tc.pause)
			a := stallDo(t, e, tc.method, "/x", 2*bound)
			t.Logf("%s after the blackhole: %d in %v (%s)", tc.method, a.code, a.took.Round(time.Millisecond), a.proxy)
			if a.err != nil || a.took > bound {
				t.Fatalf("request on a blackholed pool: %v after %v (want an answer within %v)", a.err, a.took.Round(time.Millisecond), bound)
			}
			if a.code != tc.want {
				t.Fatalf("status %d, want %d (%q)", a.code, tc.want, a.body)
			}
			if a.code == http.StatusBadGateway && !strings.Contains(a.proxy, "error=connection_terminated") {
				t.Fatalf("Proxy-Status %q, want connection_terminated", a.proxy)
			}
			if tc.method == "POST" {
				want := int32(1) // the warm-up; the 502 one never arrived
				if tc.want == http.StatusOK {
					want = 2
				}
				if n := posts.Load(); n != want {
					t.Fatalf("upstream saw %d POSTs, want %d", n, want)
				}
			}
		})
	}
}

// The other side of those timers: a live connection waiting on a server
// that thinks must survive a short outage that eats a keepalive probe or
// its answer. Here the path is gone from 13 s to 18 s of a 25 s answer.
// With probes from 15 s and a 20 s user timeout, Linux cut it at 20 s
// (one lost probe was enough: found in review).
func TestBriefOutageSparesAQuietConnection(t *testing.T) {
	if os.Getenv("SECRET_PROXY_BLACKHOLE") != "1" || os.Geteuid() != 0 {
		t.Skip("changes the firewall: root and SECRET_PROXY_BLACKHOLE=1 only, in a throwaway VM")
	}
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(25 * time.Second)
		io.WriteString(w, "ok "+r.Proto)
	}))
	port := make(chan int, 1)
	inner := e.proxy.Dial
	e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := inner(ctx, network, addr)
		if err == nil {
			select {
			case port <- c.LocalAddr().(*net.TCPAddr).Port:
			default:
			}
		}
		return c, err
	}
	// A POST: on a fresh connection nothing would hide a cut by resending.
	answered := make(chan answer, 1)
	go func() { answered <- stallDo(t, e, "POST", "/think", 40*time.Second) }()
	var p int
	select {
	case p = <-port:
	case a := <-answered:
		t.Fatalf("answered before any dial: %+v", a)
	}
	time.Sleep(13 * time.Second)
	undo := blackholePort(t, p)
	time.Sleep(5 * time.Second)
	undo()
	a := <-answered
	t.Logf("answer after the outage: %d in %v (%s)", a.code, a.took.Round(time.Millisecond), a.proxy)
	if a.err != nil || a.code != 200 || a.body != "ok HTTP/1.1" {
		t.Fatalf("a live connection was cut by a 5 s outage: %+v", a)
	}
}
