package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/capture"
	"github.com/luizomf/secret-proxy/internal/tunnel"
)

// fakeDst stands for "the internet address the client dialed": the test
// catcher reports it for every redirected connection and reaches it at
// catchEnv.route.
var fakeDst = netip.MustParseAddrPort("203.0.113.10:443")

type catchEnv struct {
	e     *testEnv
	ct    *capture.Catcher
	cfg   *capture.Config
	opts  capture.Options // what ct was made with
	addr  string
	mu    sync.Mutex
	dst   netip.AddrPort // the address the client dialed: fakeDst unless a setup changes it
	route string         // where dst really is
	dials []string       // every address the catcher dialed
	evs   []string
	// orig: what origDst answers. 0 fakeDst, 1 the listener's own address
	// (the kernel's answer without a redirect), 2 no tracking entry.
	orig atomic.Int32
}

func (ce *catchEnv) setRoute(addr string) {
	ce.mu.Lock()
	ce.route = addr
	ce.mu.Unlock()
}

// newCatchEnv runs a catcher in front of e's proxy. With loop, the
// proxy's own dials go through the catcher too, as under a real redirect.
// setup changes ce.cfg and ce.opts before the catcher is made.
func newCatchEnv(t *testing.T, e *testEnv, loop bool, setup ...func(*catchEnv)) *catchEnv {
	t.Helper()
	ce := &catchEnv{e: e, dst: fakeDst, route: e.upstream.Listener.Addr().String()}
	ce.cfg = &capture.Config{UID: 1000, Proxy: e.proxyURL.Host}
	if err := ce.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ce.opts.PeekWait, ce.opts.ProxyWait = 150*time.Millisecond, 600*time.Millisecond
	ce.opts.OrigDst = func(c net.Conn) (netip.AddrPort, error) {
		switch ce.orig.Load() {
		case 1:
			return c.LocalAddr().(*net.TCPAddr).AddrPort(), nil
		case 2:
			return netip.AddrPort{}, errors.New("no entry")
		}
		return ce.dst, nil
	}
	ce.opts.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ce.mu.Lock()
		ce.dials = append(ce.dials, addr)
		to := ce.route
		ce.mu.Unlock()
		if addr != ce.dst.String() {
			return nil, fmt.Errorf("the catcher dialed %s, not the original destination", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
	ce.opts.Event = func(name string) {
		ce.mu.Lock()
		ce.evs = append(ce.evs, name)
		ce.mu.Unlock()
	}
	ce.opts.StartHosts = proxyHosts(t, e)
	for _, f := range setup {
		f(ce)
	}
	ce.ct = capture.NewCatcher(ce.cfg, slog.New(slog.NewJSONHandler(e.logBuf, nil)), ce.opts)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ce.addr = ln.Addr().String()
	go func() { _ = ce.ct.Serve(ln) }() // ends when ln closes
	t.Cleanup(func() { ln.Close() })
	if loop {
		e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			e.mu.Lock()
			e.dialed = append(e.dialed, addr)
			e.mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, ce.addr)
		}
	}
	return ce
}

// proxyHosts is e's proxy's current list, as watchProxy would learn it.
func proxyHosts(t *testing.T, e *testEnv) []string {
	t.Helper()
	hosts, err := capture.FetchHosts(context.Background(), http.DefaultClient, e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	return hosts
}

func (ce *catchEnv) events() []string {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	return slices.Clone(ce.evs)
}

// get is a program that knows nothing of any proxy: it connects to "the
// internet" (the redirect brings it to the catcher) and speaks TLS to
// sni, trusting only ca.
func (ce *catchEnv) get(t *testing.T, sni string, ca *ca.CA, auth string, before func(net.Conn)) (string, error) {
	t.Helper()
	c, err := net.Dial("tcp", ce.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if before != nil {
		before(c)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate())
	tc := tls.Client(c, &tls.Config{ServerName: sni, RootCAs: pool})
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		return "", err
	}
	fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", sni, auth)
	b, err := io.ReadAll(tc)
	return string(b), err
}

// The whole point: an unbound host is reached untouched at the address
// the client dialed (it sees the server's own certificate, the server the
// client's own header); a bound host gets the real value swapped in; and
// the proxy's own upstream connection, captured like any other, is handed
// back instead of intercepted again.
func TestCatcherPassesAndIntercepts(t *testing.T) {
	e := newTestEnv(t)
	ce := newCatchEnv(t, e, true)

	body, err := ce.get(t, evilHost, e.upCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=no") || !strings.Contains(body, "auth=Bearer "+ph) {
		t.Fatalf("unbound host: %v %q", err, body)
	}
	if s := ce.ct.Stats(); s.Passthrough != 1 || s.Intercepted != 0 {
		t.Fatalf("stats after an unbound host: %+v", s)
	}

	body, err = ce.get(t, apiHost, e.proxyCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=yes") || strings.Contains(body, realVal) {
		t.Fatalf("bound host: %v %q", err, body)
	}
	s := ce.ct.Stats()
	if s.Intercepted != 1 || s.OwnPassed != 1 || s.Passthrough != 2 || s.Fallback != 0 {
		t.Fatalf("stats after a bound host: %+v (want it intercepted once, and the proxy's own connection passed once)", s)
	}
	// The key went to the bound host, under its own name.
	if !slices.ContainsFunc(e.allSeen(), func(r seenReq) bool { return r.sni == apiHost && r.auth == "Bearer "+realVal }) {
		t.Error("the real value never reached the bound host")
	}
}

// -include CIDR only changes the firewall rules: once a connection to a
// private address is captured, nothing after (the catcher, the proxy)
// treats it apart from one to the internet. A bound host there gets the
// swap, an unbound one is reached at exactly the address dialed.
func TestCatcherPrivateDestination(t *testing.T) {
	e := newTestEnv(t)
	cfg := &capture.Config{UID: 1000, Proxy: e.proxyURL.Host, Include: []string{"10.20.0.0/16"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	ce := newCatchEnv(t, e, true, func(ce *catchEnv) {
		ce.cfg.Include = cfg.Include
		ce.dst = netip.MustParseAddrPort("10.20.30.40:443")
	})

	body, err := ce.get(t, evilHost, e.upCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=no") || !strings.Contains(body, "auth=Bearer "+ph) {
		t.Fatalf("unbound host at a private address: %v %q", err, body)
	}
	body, err = ce.get(t, apiHost, e.proxyCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=yes") || strings.Contains(body, realVal) {
		t.Fatalf("bound host at a private address: %v %q", err, body)
	}
	if s := ce.ct.Stats(); s.Intercepted != 1 || s.Fallback != 0 || s.Refused != 0 {
		t.Fatalf("stats: %+v", s)
	}
	ce.mu.Lock()
	defer ce.mu.Unlock()
	for _, d := range ce.dials {
		if d != "10.20.30.40:443" {
			t.Errorf("the catcher dialed %s", d)
		}
	}
}

// A lying SNI reroutes nothing: an unbound name is never resolved, the
// connection goes to the address that was dialed.
func TestCatcherDialsOriginalAddressOnly(t *testing.T) {
	e := newTestEnv(t)
	ce := newCatchEnv(t, e, false)
	if _, err := ce.get(t, "other.proxytest.invalid", e.upCA, "x", nil); err != nil {
		t.Fatal(err)
	}
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if !slices.Equal(ce.dials, []string{fakeDst.String()}) {
		t.Fatalf("dialed %v", ce.dials)
	}
}

// rawServer answers each connection with banner (if any) and then echoes,
// noting everything it received.
func rawServer(t *testing.T, banner string) (addr string, received func() []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got bytes.Buffer
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, banner)
				buf := make([]byte, 32<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						mu.Lock()
						got.Write(buf[:n])
						mu.Unlock()
						c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []byte {
		mu.Lock()
		defer mu.Unlock()
		return bytes.Clone(got.Bytes())
	}
}

// Passthrough is byte-identical both ways, for bytes that aren't TLS too.
func TestCatcherPassthroughByteIdentical(t *testing.T) {
	e := newTestEnv(t)
	ce := newCatchEnv(t, e, false)
	addr, received := rawServer(t, "")
	ce.setRoute(addr)

	payload := make([]byte, 3<<20)
	rand.Read(payload)
	payload[0] = 'G' // not a TLS record
	c, err := net.Dial("tcp", ce.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() {
		c.Write(payload)
		c.(*net.TCPConn).CloseWrite()
	}()
	back, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, payload) || !bytes.Equal(received(), payload) {
		t.Fatalf("bytes changed on the way: sent %d, server got %d, came back %d", len(payload), len(received()), len(back))
	}
}

// A protocol where the server speaks first still works: the catcher stops
// waiting for a ClientHello and relays the banner.
func TestCatcherServerSpeaksFirst(t *testing.T) {
	e := newTestEnv(t)
	ce := newCatchEnv(t, e, false)
	addr, received := rawServer(t, "220 hello\r\n")
	ce.setRoute(addr)
	c, err := net.Dial("tcp", ce.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "220 hello\r\n" {
		t.Fatalf("banner: %q %v", line, err)
	}
	io.WriteString(c, "EHLO x\r\n")
	buf := make([]byte, 8)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "EHLO x\r\n" {
		t.Fatalf("echo: %q %v", buf, err)
	}
	if string(received()) != "EHLO x\r\n" {
		t.Fatalf("server received %q", received())
	}
}

// A client slow to send its ClientHello is still intercepted for a bound
// host: the wait is not a correctness timeout.
func TestCatcherLateHelloStillIntercepted(t *testing.T) {
	e := newTestEnv(t)
	ce := newCatchEnv(t, e, true)
	slow := func(net.Conn) { time.Sleep(3 * ce.opts.PeekWait) }
	body, err := ce.get(t, apiHost, e.proxyCA, ph, slow)
	if err != nil || !strings.Contains(body, "real=yes") {
		t.Fatalf("late hello to a bound host: %v %q", err, body)
	}
	// And an unbound one still passes untouched.
	body, err = ce.get(t, evilHost, e.upCA, ph, slow)
	if err != nil || !strings.Contains(body, "real=no") {
		t.Fatalf("late hello to an unbound host: %v %q", err, body)
	}
}

// Proxy gone: bound hosts go direct after the wait (fail open; the
// placeholder leaves unswapped), and nobody waits once it is known down.
func TestCatcherFailsOpenWhenProxyIsDown(t *testing.T) {
	e := newTestEnv(t)
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) { ce.cfg.Proxy = deadAddr(t) })

	start := time.Now()
	body, err := ce.get(t, apiHost, e.upCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=no") || !strings.Contains(body, "auth=Bearer "+ph) {
		t.Fatalf("bound host with the proxy down: %v %q (want it direct, unswapped)", err, body)
	}
	if d := time.Since(start); d < ce.opts.ProxyWait {
		t.Errorf("fell back after %v, before the %v a restart gets", d, ce.opts.ProxyWait)
	}
	start = time.Now()
	if _, err := ce.get(t, apiHost, e.upCA, ph, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > ce.opts.ProxyWait/2 {
		t.Errorf("second connection waited %v with the proxy known down", d)
	}
	if s := ce.ct.Stats(); s.Fallback != 2 || s.Intercepted != 0 {
		t.Errorf("stats: %+v", s)
	}

	// on_proxy_down=refuse: a reset instead.
	ce = newCatchEnv(t, e, false, func(ce *catchEnv) { ce.cfg.Proxy, ce.cfg.OnProxyDown = deadAddr(t), "refuse" })
	if _, err := ce.get(t, apiHost, e.upCA, ph, nil); err == nil {
		t.Error("refuse: the connection went through")
	}
	if s := ce.ct.Stats(); s.Refused != 1 {
		t.Errorf("stats: %+v", s)
	}
	// Unbound hosts never notice.
	if _, err := ce.get(t, evilHost, e.upCA, ph, nil); err != nil {
		t.Errorf("unbound host with the proxy down: %v", err)
	}
}

func deadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// A proxy restart costs a bound-host connection a pause, not a 401: the
// catcher retries until the proxy is back.
func TestCatcherWaitsOutAProxyRestart(t *testing.T) {
	e := newTestEnv(t)
	realAddr := e.proxyURL.Host
	// "Restarting": nothing listens on the proxy's port yet.
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) { ce.cfg.Proxy = deadAddr(t) })
	back := make(chan struct{})
	go func() {
		time.Sleep(ce.opts.ProxyWait / 3)
		forwardTo(t, ce.cfg.Proxy, realAddr) // the proxy, back on its port
		close(back)
	}()
	defer func() { <-back }()
	body, err := ce.get(t, apiHost, e.proxyCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=yes") {
		t.Fatalf("bound host across a restart: %v %q", err, body)
	}
	if s := ce.ct.Stats(); s.Intercepted != 1 || s.Fallback != 0 {
		t.Errorf("stats: %+v", s)
	}
}

// A connection nothing redirected (someone dialed the port) gets the
// counters and is never forwarded anywhere; the probe name is answered by
// the catcher itself.
func TestCatcherStatusAndProbe(t *testing.T) {
	e := newTestEnv(t)
	ce := newCatchEnv(t, e, false)
	_, port, _ := net.SplitHostPort(ce.addr)
	var p int
	if _, err := fmt.Sscan(port, &p); err != nil {
		t.Fatal(err)
	}

	ce.orig.Store(1)
	s, err := capture.Status(p)
	if err != nil || s.UID != 1000 || !s.ProxyUp || s.Hosts != 3 {
		t.Fatalf("status: %+v %v", s, err)
	}
	ce.orig.Store(2)
	if _, err := capture.Status(p); err != nil {
		t.Fatalf("status without a tracking entry: %v", err)
	}
	ce.mu.Lock()
	if len(ce.dials) != 0 {
		t.Errorf("dialed %v for a direct connection", ce.dials)
	}
	ce.mu.Unlock()

	ce.orig.Store(0)
	c, err := net.Dial("tcp", ce.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go func() { _ = tls.Client(c, &tls.Config{ServerName: capture.ProbeSNI}).Handshake() }() // the probe reply is checked below
	reply := make([]byte, len(capture.ProbeReply))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, reply); err != nil || string(reply) != capture.ProbeReply {
		t.Fatalf("probe: %q %v", reply, err)
	}
}

// watchProxy learns the list, and raises proxy-down once the proxy stays
// away and proxy-up when it returns.
func TestCatcherWatchProxyAlerts(t *testing.T) {
	e := newTestEnv(t)
	realAddr := e.proxyURL.Host
	fwdAddr := deadAddr(t)
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) {
		ce.opts.StartHosts = nil
		ce.opts.AlertAfter, ce.opts.BootGrace = 300*time.Millisecond, time.Hour
		ce.cfg.Proxy = fwdAddr
	})

	// Never seen, inside the boot grace: no alert, and nothing intercepted.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ce.ct.WatchProxy(ctx); close(done) }()
	time.Sleep(3 * ce.opts.AlertAfter)
	cancel()
	<-done
	if ev := ce.events(); len(ev) != 0 {
		t.Fatalf("events before the proxy was ever seen: %v", ev)
	}
	if ce.ct.Wants(apiHost, 443) {
		t.Fatal("a host is wanted without a list")
	}

	// Seen, then gone, then back: a forwarder stands for the proxy's port.
	fwd := forwardTo(t, fwdAddr, realAddr)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	go ce.ct.WatchProxy(ctx)
	waitFor(t, "the list", func() bool { return ce.ct.Wants(apiHost, 443) })
	fwd.Close()
	waitFor(t, "proxy-down", func() bool { return slices.Equal(ce.events(), []string{capture.EventProxyDown}) })
	if !ce.ct.Wants(apiHost, 443) {
		t.Error("the list was dropped with the proxy: the catcher no longer knows which connections to fall back on")
	}
	forwardTo(t, fwdAddr, realAddr)
	waitFor(t, "proxy-up", func() bool { return slices.Equal(ce.events(), []string{capture.EventProxyDown, capture.EventProxyUp}) })
}

// forwardTo listens on addr and carries every connection to target: a
// proxy port a test can take away and bring back.
func forwardTo(t *testing.T, addr, target string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				up, err := net.Dial("tcp", target)
				if err != nil {
					c.Close()
					return
				}
				tunnel.Copy(c, up, 0)
			}()
		}
	}()
	return ln
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// fakeProxy answers every CONNECT with answer ("" = accept and say
// nothing) and counts them.
func fakeProxy(t *testing.T, answer string) (addr string, connects func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				if answer == "" {
					io.Copy(io.Discard, c)
					return
				}
				_, _ = http.ReadRequest(bufio.NewReader(c)) // fake server: any request gets the answer
				io.WriteString(c, answer)
			}()
		}
	}()
	return ln.Addr().String(), func() int { return int(n.Load()) }
}

// A proxy that answers, but not with a tunnel, is asked once: the
// connection passes through at once, and the proxy doesn't count as down.
// (It used to be asked again forever.)
func TestCatcherProxyRefusalIsFinal(t *testing.T) {
	for name, answer := range map[string]string{
		"400":                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
		"421 without a pass": "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\n\r\n",
	} {
		e := newTestEnv(t)
		var connects func() int
		ce := newCatchEnv(t, e, false, func(ce *catchEnv) { ce.cfg.Proxy, connects = fakeProxy(t, answer) })
		start := time.Now()
		body, err := ce.get(t, apiHost, e.upCA, ph, nil)
		if err != nil || !strings.Contains(body, "real=no") {
			t.Fatalf("%s: %v %q (want it passed through)", name, err, body)
		}
		if d := time.Since(start); d > ce.opts.ProxyWait/2 || connects() != 1 {
			t.Errorf("%s: %v and %d CONNECTs, want one and no wait", name, d, connects())
		}
		waitFor(t, "the connection to end", func() bool { return ce.ct.Stats().Open == 0 })
		if s := ce.ct.Stats(); !s.ProxyUp || s.Fallback != 0 || s.OwnPassed != 0 {
			t.Errorf("%s: stats %+v", name, s)
		}
	}
}

// A proxy that accepts and never answers costs the first connection
// proxyWait and the next ones nothing: they don't even dial it.
func TestCatcherHungProxy(t *testing.T) {
	e := newTestEnv(t)
	var connects func() int
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) { ce.cfg.Proxy, connects = fakeProxy(t, "") })
	start := time.Now()
	if body, err := ce.get(t, apiHost, e.upCA, ph, nil); err != nil || !strings.Contains(body, "real=no") {
		t.Fatalf("%v %q", err, body)
	}
	if d := time.Since(start); d < ce.opts.ProxyWait || d > 3*ce.opts.ProxyWait {
		t.Errorf("first connection took %v, want about %v", d, ce.opts.ProxyWait)
	}
	n := connects()
	start = time.Now()
	if _, err := ce.get(t, apiHost, e.upCA, ph, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > ce.opts.ProxyWait/2 || connects() != n {
		t.Errorf("with the proxy known down: %v and %d more CONNECTs", d, connects()-n)
	}
}

// A port someone else holds gets no connection at all, whatever the
// state of the last poll.
func TestCatcherNeverDialsAnUntrustedProxy(t *testing.T) {
	e := newTestEnv(t)
	var connects func() int
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) {
		ce.cfg.Proxy, connects = fakeProxy(t, "HTTP/1.1 200 OK\r\n\r\n")
		ce.opts.ProxyCheck = func() error { return errors.New("held by uid 1001") }
	})
	for range 3 {
		if body, err := ce.get(t, apiHost, e.upCA, ph, nil); err != nil || !strings.Contains(body, "real=no") {
			t.Fatalf("%v %q (want it direct)", err, body)
		}
	}
	if connects() != 0 {
		t.Errorf("the untrusted listener got %d connections", connects())
	}
	if s := ce.ct.Stats(); s.Fallback != 3 || s.Intercepted != 0 {
		t.Errorf("stats: %+v", s)
	}
}

// A protocol whose client opens with a few bytes and waits: they are
// passed on, not held for a TLS record header.
func TestCatcherShortOpener(t *testing.T) {
	e := newTestEnv(t)
	addr, received := rawServer(t, "")
	ce := newCatchEnv(t, e, false)
	ce.setRoute(addr)
	c, err := net.Dial("tcp", ce.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hi\n"))
	waitFor(t, "the three bytes to arrive", func() bool { return string(received()) == "hi\n" })
}

// macOS capture's catcher, which the proxy can't see, proves itself with
// its token on the CONNECT it really sends; one without (an older build)
// is passed through and the proxy's log names the fix.
func TestCatcherTokenOnConnect(t *testing.T) {
	e := newTestEnv(t)
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) { return -1, errPeerHidden })
	const good = "0123456789abcdef0123456789abcdef"
	swapCatcherToken(t, func(tok string) bool { return tok == good })

	var vetted []netip.AddrPort
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) {
		ce.opts.Token = good
		ce.opts.ConnCheck = func(_, remote netip.AddrPort) error {
			vetted = append(vetted, remote)
			return nil
		}
	})
	body, err := ce.get(t, apiHost, e.proxyCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=yes") {
		t.Fatalf("with the token: %v %q", err, body)
	}
	if want := netip.MustParseAddrPort(e.proxyURL.Host); !slices.Equal(vetted, []netip.AddrPort{want}) {
		t.Errorf("connections vetted: %v, want the proxy's %s once", vetted, want)
	}

	stale := newCatchEnv(t, e, false)
	body, err = stale.get(t, apiHost, e.upCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=no") {
		t.Fatalf("without a token: %v %q (want it passed through)", err, body)
	}
	if !strings.Contains(e.logBuf.String(), "sudo secret-proxy capture on") {
		t.Error("the proxy's log doesn't name the fix for an older catcher")
	}
}

// recordingListener holds the proxy's port as someone else would: it
// accepts and keeps every byte it is sent. owns says whether a
// connection from the catcher's end local reached it.
func recordingListener(t *testing.T) (addr string, got func() string, owns func(local netip.AddrPort) bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var buf bytes.Buffer
	from := map[netip.AddrPort]bool{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			from[c.RemoteAddr().(*net.TCPAddr).AddrPort()] = true
			mu.Unlock()
			go func() {
				defer c.Close()
				b := make([]byte, 4096)
				for {
					n, err := c.Read(b)
					mu.Lock()
					buf.Write(b[:n])
					mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), func() string {
			mu.Lock()
			defer mu.Unlock()
			return buf.String()
		}, func(local netip.AddrPort) bool {
			for range 100 { // the accept may lag the dial a moment
				mu.Lock()
				ok := from[local]
				mu.Unlock()
				if ok {
					return true
				}
				time.Sleep(5 * time.Millisecond)
			}
			return false
		}
}

// The port check passed (its answer is up to 250 ms old), and in
// the meantime another user took the proxy's port in a restart. What the
// dial reached is vetted itself: the newcomer gets no byte, the catcher's
// token least of all, and the connection goes direct.
func TestCaptureTokenNeverReachesAReplacedProxy(t *testing.T) {
	e := newTestEnv(t)
	const tok = "0123456789abcdef0123456789abcdef"
	addr, got, rogueHolds := recordingListener(t)
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) {
		ce.cfg.Proxy = addr
		ce.opts.Token = tok
		ce.opts.ProxyCheck = func() error { return nil } // the user's, a moment ago
		// As the supervisor answers from the kernel's socket table: the
		// socket at the other end of this four-tuple is the newcomer's.
		ce.opts.ConnCheck = func(local, remote netip.AddrPort) error {
			if remote.String() != addr {
				return fmt.Errorf("vetted %s, not the proxy's address", remote)
			}
			if rogueHolds(local) {
				return errors.New("held by uid 1001")
			}
			return nil
		}
	})
	body, err := ce.get(t, apiHost, e.upCA, ph, nil)
	if err != nil || !strings.Contains(body, "real=no") {
		t.Fatalf("%v %q (want it direct)", err, body)
	}
	if b := got(); strings.Contains(b, tok) || b != "" {
		t.Errorf("the port's new holder received %q", b)
	}
	if s := ce.ct.Stats(); s.Fallback != 1 || s.Intercepted != 0 {
		t.Errorf("stats: %+v", s)
	}
}

// A token with nothing set to vet where it goes is never sent.
func TestCaptureTokenNeedsAConnCheck(t *testing.T) {
	e := newTestEnv(t)
	const tok = "0123456789abcdef0123456789abcdef"
	addr, got, _ := recordingListener(t)
	ce := newCatchEnv(t, e, false, func(ce *catchEnv) {
		ce.cfg.Proxy = addr
		ce.opts.Token = tok
	})
	if body, err := ce.get(t, apiHost, e.upCA, ph, nil); err != nil || !strings.Contains(body, "real=no") {
		t.Fatalf("%v %q (want it direct)", err, body)
	}
	if b := got(); strings.Contains(b, tok) {
		t.Errorf("the token went out unvetted: %q", b)
	}
}
