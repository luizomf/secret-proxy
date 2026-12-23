package app

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// captureConnect sends the catcher's CONNECT for target, naming src as the
// captured connection's source, and returns the answer (its body closed: the test reads the status line and
// headers) and the connection.
func (e *testEnv) captureConnect(t *testing.T, target, src string) (closedResp, net.Conn) {
	t.Helper()
	c, err := net.Dial("tcp", e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s: src=%s\r\n\r\n", target, target, capture.Header, src)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	c.SetReadDeadline(time.Time{})
	return closedResp{resp}, c
}

func passes(resp *http.Response) bool {
	return resp.StatusCode == http.StatusMisdirectedRequest && resp.Header.Get(capture.Header) == capture.Pass
}

const strangerSrc = "198.51.100.7:40000" // nobody's connection

func TestCaptureHostsEndpoint(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "EXPL_KEY", Placeholder: "ex-proxymanagedEXPLKEY0000000000", Hosts: []string{"explicit.proxytest.invalid"}, Headers: []string{"Authorization"}, ExplicitOnly: true},
			Secret{Name: "SB_KEY", Placeholder: "sb-proxymanagedSBKEY000000000000", Hosts: []string{"sbonly.proxytest.invalid"}, Headers: []string{"Authorization"}, SandboxOnly: true})
	})
	resp, err := http.Get("http://" + e.proxyURL.Host + capture.HostsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got capture.HostList
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, %v", resp.StatusCode, err)
	}
	want := []string{apiHost + ":443", "*.wild.proxytest.invalid:443", "other-bound.proxytest.invalid:443"}
	if got.V != capture.Version || !slices.Equal(got.Hosts, want) {
		t.Fatalf("got %+v, want hosts %v", got, want)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("no nosniff")
	}

	// A name that merely resolves here (DNS rebinding) learns nothing.
	req, _ := http.NewRequest(http.MethodGet, "http://"+e.proxyURL.Host+capture.HostsPath, nil)
	req.Host = "rebound.example"
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != http.StatusBadRequest || strings.Contains(string(b), apiHost) {
		t.Fatalf("foreign Host got %d %q", r2.StatusCode, b)
	}
}

// A captured connection to a bound host is intercepted like an opted-in
// client's; one to any other host is handed back, never tunneled by name.
func TestCaptureConnectInterceptsOnlyCapturable(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) { c.Secrets[1].ExplicitOnly = true }) // other-bound

	resp, c := e.captureConnect(t, apiHost+":443", strangerSrc)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bound host: %d", resp.StatusCode)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.proxyCA.Certificate())
	tc := tls.Client(c, &tls.Config{ServerName: apiHost, RootCAs: pool})
	fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", apiHost, ph)
	b, _ := io.ReadAll(tc)
	if !strings.Contains(string(b), "real=yes") || strings.Contains(string(b), realVal) {
		t.Fatalf("captured request not swapped (or the value came back): %q", b)
	}

	e.mu.Lock()
	before := len(e.dialed)
	e.mu.Unlock()
	for _, target := range []string{evilHost + ":443", "other-bound.proxytest.invalid:443", apiHost + ":8443"} {
		resp, _ := e.captureConnect(t, target, strangerSrc)
		if !passes(resp.Response) {
			t.Errorf("%s: %d %q, want pass", target, resp.StatusCode, resp.Header.Get(capture.Header))
		}
	}
	e.mu.Lock()
	dialed := len(e.dialed) - before
	e.mu.Unlock()
	if dialed != 0 {
		t.Errorf("the proxy dialed %d times for connections it handed back", dialed)
	}

	// Explicit-only still swaps for a client that asked for the proxy.
	e.do("GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph2}, "")
	if !slices.ContainsFunc(e.allSeen(), func(s seenReq) bool { return s.auth == "Bearer "+real2 }) {
		t.Error("explicit client of an explicit-only secret: not swapped")
	}

	// A header the proxy can't read is never a reason to intercept, and an
	// empty one is still the catcher's: never a tunnel by name.
	for _, target := range []string{apiHost, evilHost} {
		for _, v := range []string{"nonsense", ""} {
			c2, _ := net.Dial("tcp", e.proxyURL.Host)
			defer c2.Close()
			fmt.Fprintf(c2, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n%s: %s\r\n\r\n", target, target, capture.Header, v)
			r3, err := http.ReadResponse(bufio.NewReader(c2), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Errorf("%s with header %q: %v", target, v, err)
				continue
			}
			r3.Body.Close()
			if !passes(r3) {
				t.Errorf("%s with header %q: %v, want pass", target, v, r3)
			}
		}
	}
}

// An explicit-only secret that shares a host with a capturable one: the
// host is intercepted on the other's account, and a captured client's
// explicit-only placeholder is refused there, never swapped.
func TestCaptureNeverSwapsExplicitOnly(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) {
		c.Secrets[1].Hosts = append(c.Secrets[1].Hosts, apiHost+":443")
		c.Secrets[1].ExplicitOnly = true
	})
	pool := x509.NewCertPool()
	pool.AddCert(e.proxyCA.Certificate())
	ask := func(auth string) string {
		resp, c := e.captureConnect(t, apiHost+":443", strangerSrc)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("shared host: %d", resp.StatusCode)
		}
		tc := tls.Client(c, &tls.Config{ServerName: apiHost, RootCAs: pool})
		fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", apiHost, auth)
		b, _ := io.ReadAll(tc)
		return string(b)
	}
	if out := ask(ph2); !strings.HasPrefix(out, "HTTP/1.1 403") || !strings.Contains(out, "explicit-only") {
		t.Errorf("explicit-only placeholder on a captured connection: %q", out)
	}
	if slices.ContainsFunc(e.allSeen(), func(s seenReq) bool { return strings.Contains(s.auth, real2) || strings.Contains(s.auth, ph2) }) {
		t.Error("the explicit-only secret (or its placeholder) left the proxy on a captured connection")
	}
	if out := ask(ph); !strings.Contains(out, "real=yes") {
		t.Errorf("the capturable secret on the same host: %q", out)
	}
}

// A sandbox's upstream connections are the proxy's own too: untracked,
// a captured one would be intercepted with the host's rights.
func TestCaptureTracksSandboxDials(t *testing.T) {
	e := newTestEnv(t)
	sbc := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{evilHost}, Secrets: []string{"TEST_KEY"}})
	// A sandbox tunnel.
	c, err := net.Dial("unix", e.sandboxSocket(t, "s1"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", evilHost, evilHost)
	r, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("sandbox tunnel: %v", err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("sandbox tunnel: %v", r)
	}
	own := e.ownKeys()
	if len(own) != 1 {
		t.Fatalf("own connections with a sandbox tunnel open: %v", own)
	}
	if resp, _ := e.captureConnect(t, apiHost+":443", own[0].String()); !passes(resp.Response) {
		t.Errorf("a sandbox tunnel's upstream, captured: %d, want pass", resp.StatusCode)
	}
	c.Close()
	// A sandbox's intercepted request (its transport's connection).
	if st, body, err := sdo(t, sbc, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); err != nil || st != 200 || !strings.Contains(body, "real=yes") {
		t.Fatalf("sandbox request: %d %v %q", st, err, body)
	}
	waitOwn := func(n int) []netip.AddrPort {
		deadline := time.Now().Add(5 * time.Second)
		for len(e.ownKeys()) != n && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		return e.ownKeys()
	}
	own = waitOwn(1)
	if len(own) != 1 {
		t.Fatalf("own connections after a sandbox request: %v", own)
	}
	if resp, _ := e.captureConnect(t, apiHost+":443", own[0].String()); !passes(resp.Response) {
		t.Errorf("a sandbox transport's connection, captured: %d, want pass", resp.StatusCode)
	}
	e.proxy.mu.Lock()
	for _, tr := range e.proxy.sbUpstream {
		tr.CloseIdleConnections()
	}
	e.proxy.mu.Unlock()
	if left := waitOwn(0); len(left) != 0 {
		t.Errorf("still tracked: %v", left)
	}

	// The list is the catcher's, on the host's listener: not a sandbox's.
	hc := e.socketClient(e.sandboxSocket(t, "s1"))
	resp, err := hc.Get("http://127.0.0.1" + capture.HostsPath)
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK || strings.Contains(string(b), apiHost) {
			t.Errorf("a sandbox read the capture list: %d %q", resp.StatusCode, b)
		}
	}
}

// A connection closed twice untracks once: the second Close must not
// forget a newer connection that got the same local port.
func TestOwnConnUntracksOnce(t *testing.T) {
	e := newTestEnv(t)
	a, b := net.Pipe()
	defer b.Close()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	k, _ := localKey(raw)
	e.proxy.ownMu.Lock()
	e.proxy.own = map[netip.AddrPort]int{k: 2} // this one, and a newer one on the port
	e.proxy.ownMu.Unlock()
	oc := &ownConn{Conn: raw, p: e.proxy}
	oc.Close()
	oc.Close()
	if !e.proxy.isOwn(k) {
		t.Error("a second Close untracked the newer connection")
	}
	e.proxy.untrackOwn(raw)
	if e.proxy.isOwn(k) {
		t.Error("still tracked")
	}
}

// The proxy's own upstream connections are captured too. It must hand
// them back, or it would intercept its own request to the bound host,
// which dials again, forever. Afterwards nothing stays tracked.
func TestCapturePassesOwnConnections(t *testing.T) {
	e := newTestEnv(t)
	// An intercepted request leaves an upstream connection in the pool.
	if _, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, ""); !strings.Contains(body, "real=yes") {
		t.Fatal(body)
	}
	own := e.ownKeys()
	if len(own) != 1 {
		t.Fatalf("own connections after one request: %v", own)
	}
	resp, _ := e.captureConnect(t, apiHost+":443", own[0].String())
	if !passes(resp.Response) {
		t.Fatalf("own connection: %d, want pass", resp.StatusCode)
	}
	// The same source as IPv4-mapped IPv6 is the same connection.
	mapped := netip.AddrPortFrom(netip.AddrFrom16(own[0].Addr().As16()), own[0].Port())
	if resp, _ := e.captureConnect(t, apiHost+":443", mapped.String()); !passes(resp.Response) {
		t.Errorf("own connection, mapped: %d", resp.StatusCode)
	}

	// A tunnel's upstream is tracked while it lives.
	tc, err := net.Dial("tcp", e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", evilHost, evilHost)
	if r, err := readResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodConnect}); err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("tunnel: %v %v", r, err)
	}
	if n := len(e.ownKeys()); n != 2 {
		t.Errorf("own connections with a tunnel open: %d", n)
	}
	tc.Close()
	e.proxy.transportFor(nil, nil).CloseIdleConnections()
	deadline := time.Now().Add(5 * time.Second)
	for len(e.ownKeys()) != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if left := e.ownKeys(); len(left) != 0 {
		t.Errorf("still tracked after every connection closed: %v", left)
	}
}

func (e *testEnv) ownKeys() []netip.AddrPort {
	e.proxy.ownMu.Lock()
	defer e.proxy.ownMu.Unlock()
	var out []netip.AddrPort
	for k := range e.proxy.own {
		out = append(out, k)
	}
	return out
}

// A sandbox can't play the catcher: the header means nothing on its
// socket, so its CONNECT is judged as any other of its own.
func TestCaptureHeaderIgnoredFromSandbox(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{evilHost}})
	c, err := net.Dial("unix", e.sandboxSocket(t, "s1"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n%s: src=%s\r\n\r\n", evilHost, evilHost, capture.Header, strangerSrc)
	resp, err := readResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("sandbox CONNECT with the header: %v %v", resp, err)
	}
}

// Even with its own CA among the trusted roots (the system store, under
// capture), the proxy refuses an upstream that presents it: a loop back
// into the proxy must not complete TLS and receive the real value.
func TestUpstreamNeverTrustsOwnCA(t *testing.T) {
	e := newTestEnv(t)
	e.proxy.RootCAs.AddCert(e.proxyCA.Certificate())
	leaf, err := e.proxyCA.Leaf(apiHost)
	if err != nil {
		t.Fatal(err)
	}
	var reached atomic.Bool
	e.altUpstream(t, apiHost, *leaf, false, http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { reached.Store(true) }))
	resp, _ := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusBadGateway || reached.Load() {
		t.Fatalf("status %d, upstream reached=%v; want 502 and no request", resp.StatusCode, reached.Load())
	}
	if left := e.ownKeys(); len(left) != 0 {
		t.Errorf("the refused connection is still tracked: %v", left)
	}
	if !strings.Contains(e.logBuf.String(), "own CA") {
		t.Errorf("log doesn't say why: %s", e.logBuf.String())
	}
}

func TestAddExplicitOnly(t *testing.T) {
	f := newAddFixture(t)
	if _, _, _, err := f.run(t, "sk-ant-oat01-"+"Q7wErT5yUi9oPa3sDf1gHjKlZx\n", false, "-host", "api.example.com", "-explicit-only", "EXAMPLE_API_KEY"); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.secret("EXAMPLE_API_KEY"); s == nil || !s.ExplicitOnly || cfg.capturable("api.example.com", "443") || !cfg.intercepts("api.example.com", "443") {
		t.Fatalf("explicit-only not written, or capture would take its host: %+v", s)
	}
}

// ConfigListen is how host capture finds a user's proxy: the config's
// listen, its default when unset, and an error without a config.
func TestConfigListen(t *testing.T) {
	dir := t.TempDir()
	for body, want := range map[string]string{`{"listen": "127.0.0.1:3999"}`: "127.0.0.1:3999", `{}`: "127.0.0.1:3128"} {
		p := filepath.Join(dir, "config.json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := ConfigListen(p); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", body, got, err, want)
		}
	}
	if _, err := ConfigListen(filepath.Join(dir, "none.json")); err == nil {
		t.Error("no error without a config")
	}
}
