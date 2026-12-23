package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// tcpRelay is a TCP relay in front of an upstream. blackhole makes every
// connection it carries go silent, both ways, without closing it (no FIN,
// no RST): what a pooled connection sees when its route goes away, say
// when a VPN tunnel drops. Connections it accepts afterwards relay.
type tcpRelay struct {
	ln   net.Listener
	mu   sync.Mutex
	dead map[net.Conn]bool // relay-side sockets, true once blackholed
}

func newRelay(t *testing.T, to string) *tcpRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &tcpRelay{ln: ln, dead: map[net.Conn]bool{}}
	t.Cleanup(func() {
		ln.Close()
		r.mu.Lock()
		for c := range r.dead {
			c.Close()
		}
		r.mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", to)
			if err != nil {
				c.Close()
				continue
			}
			r.mu.Lock()
			r.dead[c], r.dead[up] = false, false
			r.mu.Unlock()
			go r.pipe(c, up)
			go r.pipe(up, c)
		}
	}()
	return r
}

// pipe copies src to dst until src fails, dropping what it reads once
// src is blackholed.
func (r *tcpRelay) pipe(src, dst net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			r.mu.Lock()
			dead := r.dead[src]
			r.mu.Unlock()
			if !dead {
				dst.Write(buf[:n])
			}
		}
		if err != nil {
			return
		}
	}
}

func (r *tcpRelay) blackhole() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.dead {
		r.dead[c] = true
	}
}

// answer is what stallDo got.
type answer struct {
	code        int
	body, proxy string // the body, the Proxy-Status header
	took        time.Duration
	err         error
}

// stallDo sends one request through the proxy with its own deadline, so
// a stall shows as a time and an error rather than the test's timeout.
func stallDo(t *testing.T, e *testEnv, method, path string, limit time.Duration) answer {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var body io.Reader
	if method == "POST" {
		body = strings.NewReader("hello")
	}
	req, _ := http.NewRequestWithContext(ctx, method, "https://"+apiHost+path, body)
	req.Header.Set("Authorization", "Bearer "+ph)
	c := e.client()
	c.Timeout = 0
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return answer{took: time.Since(start), err: err}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return answer{resp.StatusCode, string(b), resp.Header.Get("Proxy-Status"), time.Since(start), err}
}

// shortPings makes the upstream HTTP/2 ping check fast for one test.
func shortPings(t *testing.T) {
	t.Helper()
	after, timeout := upstreamPingAfter, upstreamPingTimeout
	upstreamPingAfter, upstreamPingTimeout = 200*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { upstreamPingAfter, upstreamPingTimeout = after, timeout })
}

// h2Upstream puts an HTTP/2 upstream for apiHost behind a relay.
func h2Upstream(t *testing.T, e *testEnv, h http.HandlerFunc) *tcpRelay {
	t.Helper()
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, h)
	e.mu.Lock()
	defer e.mu.Unlock()
	r := newRelay(t, e.routes[apiHost+":443"])
	e.routes[apiHost+":443"] = r.ln.Addr().String()
	return r
}

// A pooled upstream connection that goes silent (its route gone, nothing
// sent back) must not hold the next intercepted request until the header
// timeout. Each case warms the pool, blackholes it, and asks again
// at once or after a pause.
func TestDeadPooledConnection(t *testing.T) {
	const bound = 3 * time.Second // the client gives up at 5 s
	for _, tc := range []struct {
		name, method string
		pause        time.Duration
		want         int
	}{
		// On the dead connection: the ping check closes it, and a GET is
		// sent again on a fresh one.
		{"GET at once", "GET", 0, http.StatusOK},
		// A POST may have reached the upstream, so it is never sent
		// twice: a prompt 502, and the client's next try goes through.
		{"POST at once", "POST", 0, http.StatusBadGateway},
		// The usual case: the change comes, the request later. The ping
		// check has emptied the pool by then.
		{"POST after a pause", "POST", time.Second, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shortPings(t)
			e := newTestEnv(t)
			var posts atomic.Int32
			rl := h2Upstream(t, e, func(w http.ResponseWriter, r *http.Request) {
				if b, _ := io.ReadAll(r.Body); len(b) > 0 {
					posts.Add(1)
				}
				io.WriteString(w, "ok "+r.Proto)
			})
			if a := stallDo(t, e, tc.method, "/x", 5*time.Second); a.err != nil || a.code != 200 || a.body != "ok HTTP/2.0" {
				t.Fatalf("warm-up: %+v", a)
			}
			rl.blackhole()
			time.Sleep(tc.pause)
			a := stallDo(t, e, tc.method, "/x", 5*time.Second)
			if a.err != nil || a.took > bound {
				t.Fatalf("request after the route went away: %v after %v (want an answer within %v)", a.err, a.took.Round(time.Millisecond), bound)
			}
			if a.code != tc.want {
				t.Fatalf("status %d, want %d (%q)", a.code, tc.want, a.body)
			}
			if resent := strings.Contains(e.logBuf.String(), "request sent again"); resent != (tc.method == "GET") {
				t.Fatalf("resend logged: %v, want it for the GET only", resent)
			}
			if a.code == http.StatusBadGateway {
				if !strings.Contains(a.proxy, "error=connection_terminated") {
					t.Fatalf("Proxy-Status %q, want connection_terminated", a.proxy)
				}
				if a := stallDo(t, e, tc.method, "/x", 5*time.Second); a.err != nil || a.code != 200 {
					t.Fatalf("the next try: %+v", a)
				}
			}
			// The warm-up and the one that went through: nothing sent on
			// a fresh connection twice.
			if tc.method == "POST" && posts.Load() != 2 {
				t.Fatalf("upstream saw %d POSTs, want 2", posts.Load())
			}
		})
	}
}

// The ping check never cuts a live response, however long it goes quiet:
// a server answers pings while it thinks.
func TestQuietStreamSurvivesPings(t *testing.T) {
	shortPings(t)
	e := newTestEnv(t)
	h2Upstream(t, e, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(2 * time.Second) // four times ping-after plus its timeout
		io.WriteString(w, "data: late\n\n")
	})
	if a := stallDo(t, e, "GET", "/sse", 10*time.Second); a.err != nil || a.code != 200 || a.body != "data: first\n\ndata: late\n\n" {
		t.Fatalf("quiet stream: %+v", a)
	}
}

// Only a lost reused connection gets a request resent, and only one
// without a body: never one on a fresh connection, a timeout or a POST.
func TestResendRules(t *testing.T) {
	for _, tc := range []struct {
		name, method, path string
		warm               bool // a request first, so the next one reuses its connection
		want               int
	}{
		{"fresh connection lost", "GET", "/close", false, http.StatusBadGateway},
		{"POST on a lost reused connection", "POST", "/close", true, http.StatusBadGateway},
		{"timeout on a reused connection", "GET", "/slow", true, http.StatusGatewayTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := upstreamHeaderTimeout
			upstreamHeaderTimeout = 300 * time.Millisecond
			t.Cleanup(func() { upstreamHeaderTimeout = old })
			e := newTestEnv(t)
			var hits atomic.Int32
			e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadAll(r.Body)
				switch r.URL.Path {
				case "/close": // hang up before any answer
					hits.Add(1)
					if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
						c.Close()
					}
				case "/slow":
					hits.Add(1)
					time.Sleep(time.Second)
				}
				io.WriteString(w, "ok")
			}))
			if tc.warm {
				if a := stallDo(t, e, "GET", "/ok", 5*time.Second); a.code != 200 {
					t.Fatalf("warm-up: %+v", a)
				}
			}
			if a := stallDo(t, e, tc.method, tc.path, 5*time.Second); a.err != nil || a.code != tc.want {
				t.Fatalf("got %+v, want %d", a, tc.want)
			}
			if n := hits.Load(); n != 1 {
				t.Fatalf("upstream got the request %d times, want once", n)
			}
		})
	}
}
