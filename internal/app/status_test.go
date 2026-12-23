package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Each kind of upstream failure, as the stdlib really reports it, gets
// its RFC 9209 error type and status.
func TestClassify(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	_, refused := net.Dial("tcp", closed)

	dial := func(e error) error { return &net.OpError{Op: "dial", Net: "tcp", Err: e} }
	cases := []struct {
		name    string
		err     error
		dialing bool
		want    failure
	}{
		{"real refused dial", refused, true, failRefused},
		{"NXDOMAIN in a dial", dial(&net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}), true, failDNS},
		{"SERVFAIL", dial(&net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true}), true, failDNS},
		{"DNS timeout", dial(&net.DNSError{Err: "i/o timeout", Name: "x", IsTimeout: true}), true, failDNSTimeout},
		{"resolver error", &resolveError{errors.New("whatever")}, true, failDNS},
		{"resolver timeout", &resolveError{context.DeadlineExceeded}, true, failDNSTimeout},
		{"dial timeout", dial(os.ErrDeadlineExceeded), true, failConnTimeout},
		{"dial timeout in a round trip", dial(os.ErrDeadlineExceeded), false, failConnTimeout},
		{"context deadline while dialing", context.DeadlineExceeded, true, failConnTimeout},
		{"no route", dial(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), true, failUnroutable},
		{"network unreachable", dial(os.NewSyscallError("connect", syscall.ENETUNREACH)), true, failUnroutable},
		{"reset", &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, false, failTerminated},
		{"EOF", io.EOF, false, failTerminated},
		// The kernel dropping an open connection (keepalive, user timeout).
		{"kernel timeout on an open connection", &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ETIMEDOUT)}, false, failTerminated},
		{"kernel timeout while connecting", dial(os.NewSyscallError("connect", syscall.ETIMEDOUT)), true, failConnTimeout},
		{"kernel timeout in a dial, in a round trip", dial(os.NewSyscallError("connect", syscall.ETIMEDOUT)), false, failConnTimeout},
		{"client gone", context.Canceled, true, failClientGone},
		{"a timeout and a refusal (joined)", errors.Join(dial(os.ErrDeadlineExceeded), refused), true, failRefused},
		{"unknown, dialing", errors.New("weird"), true, failConnectOther},
		{"unknown, round trip", errors.New("weird"), false, failProtocol},
		{"no route, then a timeout (joined)", errors.Join(dial(os.NewSyscallError("connect", syscall.ENETUNREACH)), dial(os.ErrDeadlineExceeded)), true, failConnTimeout},
		{"a timeout, then no route (joined)", errors.Join(dial(os.ErrDeadlineExceeded), dial(os.NewSyscallError("connect", syscall.EHOSTUNREACH))), true, failConnTimeout},
		{"joined inside a wrap", fmt.Errorf("x: %w", errors.Join(errors.New("weird"), refused)), true, failRefused},
		{"local TLS check", errors.New("tls: handshake message of length 99999 bytes exceeds maximum"), false, failTLS},
	}
	for _, c := range cases {
		if got := classify(c.err, c.dialing); got != c.want {
			t.Errorf("%s (%v): %+v, want %+v", c.name, c.err, got, c.want)
		}
	}
}

// The round trip failures only a real transport produces: an untrusted
// certificate, a TLS alert, a TLS handshake that stalls, a response that
// never comes.
func TestClassifyRoundTrip(t *testing.T) {
	roundTrip := func(t *testing.T, tr *http.Transport, url string) error {
		t.Helper()
		resp, err := tr.RoundTrip(httptest.NewRequest(http.MethodGet, url, nil).WithContext(context.Background()))
		if err == nil {
			resp.Body.Close()
			t.Fatal("round trip succeeded")
		}
		return err
	}
	quiet := func(s *httptest.Server) *httptest.Server { s.Config.ErrorLog = slogDiscard(); return s }

	untrusted := quiet(httptest.NewUnstartedServer(http.NotFoundHandler()))
	untrusted.StartTLS()
	defer untrusted.Close()
	if got := classify(roundTrip(t, &http.Transport{}, untrusted.URL), false); got != failTLSCert {
		t.Errorf("untrusted certificate: %+v", got)
	}

	pool := x509.NewCertPool()
	pool.AddCert(untrusted.Certificate())
	wantsCert := quiet(httptest.NewUnstartedServer(http.NotFoundHandler()))
	wantsCert.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	wantsCert.StartTLS()
	defer wantsCert.Close()
	pool.AddCert(wantsCert.Certificate())
	if got := classify(roundTrip(t, &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}, wantsCert.URL), false); got != failTLSAlert {
		t.Errorf("TLS alert: %+v", got)
	}

	silent, _ := net.Listen("tcp", "127.0.0.1:0") // accepts, never answers
	defer silent.Close()
	if got := classify(roundTrip(t, &http.Transport{TLSHandshakeTimeout: 50 * time.Millisecond}, "https://"+silent.Addr().String()), false); got != failConnTimeout {
		t.Errorf("TLS handshake timeout: %+v", got)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	if got := classify(roundTrip(t, &http.Transport{ResponseHeaderTimeout: 50 * time.Millisecond}, slow.URL), false); got != failRespTimeout {
		t.Errorf("response header timeout: %+v", got)
	}

	hangUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Close()
	}))
	defer hangUp.Close()
	if got := classify(roundTrip(t, &http.Transport{}, hangUp.URL), false); got != failTerminated {
		t.Errorf("upstream hung up: %+v", got)
	}
}

func TestProxyStatusValue(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"dns_error", "name did not resolve"}: `secret-proxy; error=dns_error; details="name did not resolve"`,
		{"x", `a "q" \ b` + "\n\x00é"}:        `secret-proxy; error=x; details="a \"q\" \\ b"`,
		{"x", ""}:                             `secret-proxy; error=x`,
	} {
		if got := proxyStatus(in[0], in[1]); got != want {
			t.Errorf("proxyStatus%q = %s, want %s", in, got, want)
		}
	}
}

// rawConnect sends CONNECT target on a fresh connection to the proxy
// (network "tcp" for the host's listener, "unix" for a sandbox socket)
// and returns the answer and its body.
func rawConnect(t *testing.T, network, addr, target string) (closedResp, string) {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return closedResp{resp}, string(b)
}

func wantStatus(t *testing.T, what string, resp *http.Response, status int, proxyStatus string) {
	t.Helper()
	if resp.StatusCode != status || resp.Header.Get("Proxy-Status") != proxyStatus {
		t.Errorf("%s: %d %q, want %d %q", what, resp.StatusCode, resp.Header.Get("Proxy-Status"), status, proxyStatus)
	}
}

// failingDial makes the test proxy's dials fail as the named targets say
// (by "host:port"), and go through as before otherwise.
func failingDial(e *testEnv, fails map[string]error) {
	next := e.proxy.Dial
	e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := fails[addr]; err != nil {
			return nil, err
		}
		return next(ctx, network, addr)
	}
}

// A failed CONNECT from the host's clients says what failed in its
// status and Proxy-Status; the body keeps the whole cause.
func TestHostConnectProxyStatus(t *testing.T) {
	e := newTestEnv(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	e.routes = map[string]string{"refused.proxytest.invalid:443": closed}
	failingDial(e, map[string]error{
		"nx.proxytest.invalid:443":      &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "nx.proxytest.invalid", IsNotFound: true}},
		"slowdns.proxytest.invalid:443": &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "i/o timeout", Name: "slowdns.proxytest.invalid", IsTimeout: true}},
		"slow.proxytest.invalid:443":    &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded},
		"noroute.proxytest.invalid:443": &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)},
	})
	for _, c := range []struct {
		host   string
		status int
		header string
		reason string
	}{
		{"nx", 502, `secret-proxy; error=dns_error; details="name did not resolve"`, "name did not resolve"},
		{"slowdns", 504, `secret-proxy; error=dns_timeout; details="name lookup timed out"`, "name lookup timed out"},
		{"refused", 502, `secret-proxy; error=connection_refused; details="connection refused"`, "connection refused"},
		{"slow", 504, `secret-proxy; error=connection_timeout; details="connection timed out"`, "connection timed out"},
		{"noroute", 502, `secret-proxy; error=destination_ip_unroutable; details="no route to the host"`, "no route to the host"},
	} {
		target := c.host + ".proxytest.invalid:443"
		resp, body := rawConnect(t, "tcp", e.proxyURL.Host, target)
		wantStatus(t, target, resp.Response, c.status, c.header)
		if !strings.HasPrefix(body, "secret-proxy: ") || body == unreachable+"\n" {
			t.Errorf("%s: body %q, want the cause", target, body)
		}
		e.expectAccess(t, func(a access) bool {
			return a.Host == target && a.Verdict == verdictFailed && a.Status == c.status && a.Reason == c.reason
		})
	}
	// A malformed target and a non-proxy request say so too.
	resp, _ := rawConnect(t, "tcp", e.proxyURL.Host, "bad_host!:443")
	wantStatus(t, "invalid target", resp.Response, 400, `secret-proxy; error=http_request_error; details="invalid target host"`)
	r, err := http.Get(e.proxyURL.String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	wantStatus(t, "origin-form request", r, 400, `secret-proxy; error=http_request_error; details="only CONNECT and absolute http:// requests"`)
}

// A sandbox hears the shared unreachable body, now with a status and
// Proxy-Status that say what failed. A name resolving to an internal
// address (or to nothing) is still told exactly as one that doesn't
// exist, status, header and body: "*" can't map internal names.
func TestSandboxConnectProxyStatus(t *testing.T) {
	e := newTestEnv(t)
	sc := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"*", "*:80", "*:9"}, Deny: []string{"denied.proxytest.invalid", "10.9.8.7"}})
	sock := e.sandboxSocket(t, "s1")
	resolve := e.proxy.Resolve
	e.proxy.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "slowdns.proxytest.invalid" {
			return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
		}
		return resolve(ctx, host)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	e.routes = map[string]string{publicIP + ":9": closed}
	failingDial(e, map[string]error{publicIP + ":8443": &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}})
	e.editConfig(t, func(cfg *Config) { cfg.Sandboxes[0].Allow = append(cfg.Sandboxes[0].Allow, "*:8443") })

	nx, nxBody := rawConnect(t, "unix", sock, "nx.proxytest.invalid:443")
	wantStatus(t, "NXDOMAIN", nx.Response, 502, `secret-proxy; error=dns_error; details="name did not resolve"`)
	if nxBody != unreachable+"\n" {
		t.Errorf("NXDOMAIN body %q", nxBody)
	}
	for _, host := range []string{"internal.proxytest.invalid", "rebind.proxytest.invalid", "empty.proxytest.invalid", "mapped.proxytest.invalid", "localhost"} {
		resp, body := rawConnect(t, "unix", sock, host+":443")
		if resp.StatusCode != nx.StatusCode || body != nxBody || !sameHeader(resp.Header, nx.Header) {
			t.Errorf("%s: %d %v %q, want exactly the NXDOMAIN answer %d %v %q", host, resp.StatusCode, resp.Header, body, nx.StatusCode, nx.Header, nxBody)
		}
	}
	// The same over plain HTTP, a deny naming the internal address or not.
	get := func(host string) (closedResp, string) {
		resp, err := sc.Get("http://" + host + "/echo")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return closedResp{resp}, string(b)
	}
	pnx, pnxBody := get("nx.proxytest.invalid")
	wantStatus(t, "plain NXDOMAIN", pnx.Response, 502, `secret-proxy; error=dns_error; details="name did not resolve"`)
	for _, host := range []string{"internal.proxytest.invalid", "rebind.proxytest.invalid", "empty.proxytest.invalid"} {
		resp, body := get(host)
		if resp.StatusCode != pnx.StatusCode || body != pnxBody || !sameHeader(resp.Header, pnx.Header) {
			t.Errorf("plain %s: %d %v %q, want exactly the NXDOMAIN answer", host, resp.StatusCode, resp.Header, body)
		}
	}
	for _, c := range []struct {
		target, header string
		status         int
	}{
		{"slowdns.proxytest.invalid:443", `secret-proxy; error=dns_timeout; details="name lookup timed out"`, 504},
		{"other.proxytest.invalid:9", `secret-proxy; error=connection_refused; details="connection refused"`, 502},
		{"other.proxytest.invalid:8443", `secret-proxy; error=connection_timeout; details="connection timed out"`, 504},
	} {
		resp, body := rawConnect(t, "unix", sock, c.target)
		wantStatus(t, c.target, resp.Response, c.status, c.header)
		if body != unreachable+"\n" {
			t.Errorf("%s: body %q, want the shared unreachable text", c.target, body)
		}
	}
	// A policy refusal names itself.
	resp, _ := rawConnect(t, "unix", sock, "denied.proxytest.invalid:443")
	wantStatus(t, "deny", resp.Response, 403, `secret-proxy; error=http_request_denied; details="`+reasonDenied+`"`)
	resp, _ = rawConnect(t, "unix", sock, "other.proxytest.invalid:22")
	wantStatus(t, "not allowed", resp.Response, 403, `secret-proxy; error=http_request_denied; details="`+reasonNotAllowed+`"`)
}

// sameHeader compares two answers' headers but for Date.
func sameHeader(a, b http.Header) bool {
	a, b = a.Clone(), b.Clone()
	a.Del("Date")
	b.Del("Date")
	return fmt.Sprint(a) == fmt.Sprint(b)
}

// An intercepted request with a swapped secret whose upstream fails:
// the client learns what failed, and nothing in the answer (status line,
// headers, body) holds the real value. Plain HTTP is answered the same.
func TestBoundRequestProxyStatus(t *testing.T) {
	old := upstreamHeaderTimeout
	upstreamHeaderTimeout = 300 * time.Millisecond
	t.Cleanup(func() { upstreamHeaderTimeout = old })
	e := newTestEnv(t)

	untrusted := httptest.NewUnstartedServer(http.NotFoundHandler())
	untrusted.Config.ErrorLog = slogDiscard()
	untrusted.StartTLS()
	defer untrusted.Close()
	slow := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	slow.TLS = &tls.Config{Certificates: []tls.Certificate{multiLeaf(t, e.upCA, upstreamNames)}}
	slow.StartTLS()
	defer slow.Close()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()

	secretBits := []string{realVal, base64.StdEncoding.EncodeToString([]byte("x:" + realVal)), "Bearer " + realVal}
	bearer := map[string]string{"Authorization": "Bearer " + ph}
	for _, c := range []struct {
		route, header string
		status        int
	}{
		{closed, `secret-proxy; error=connection_refused; details="connection refused"`, 502},
		{untrusted.Listener.Addr().String(), `secret-proxy; error=tls_certificate_error; details="the upstream's TLS certificate failed verification"`, 502},
		{slow.Listener.Addr().String(), `secret-proxy; error=http_response_timeout; details="the upstream's response timed out"`, 504},
	} {
		e.proxy.transportFor(nil, nil).CloseIdleConnections()
		e.mu.Lock()
		e.routes = map[string]string{apiHost + ":443": c.route}
		e.mu.Unlock()
		resp, body := e.do("GET", "https://"+apiHost+"/echo", bearer, "")
		wantStatus(t, c.route, resp.Response, c.status, c.header)
		dump, _ := httputil.DumpResponse(resp.Response, false)
		for _, s := range secretBits {
			if strings.Contains(string(dump)+body, s) {
				t.Errorf("%s: the answer holds the real value:\n%s%s", c.header, dump, body)
			}
		}
		e.expectAccess(t, func(a access) bool {
			return a.Host == apiHost+":443" && a.Method == http.MethodGet && a.Verdict == verdictFailed && a.Status == c.status
		})
	}

	e.mu.Lock()
	e.routes = map[string]string{"other.proxytest.invalid:80": closed}
	e.mu.Unlock()
	resp, _ := e.do("GET", "http://other.proxytest.invalid/echo", nil, "")
	wantStatus(t, "plain HTTP", resp.Response, 502, `secret-proxy; error=connection_refused; details="connection refused"`)

	// A refusal inside the intercepted connection says so in fixed text.
	resp, _ = e.do("GET", "https://"+apiHost+"/echo", map[string]string{"X-Client-Chosen-Name": ph}, "")
	wantStatus(t, "refused header", resp.Response, 403, `secret-proxy; error=http_request_denied; details="TEST_KEY placeholder in a header not allowed for it"`)
}

// A sandbox's intercepted request whose name turns internal by the
// transport's dial (rebinding) gets the NXDOMAIN answer there too.
func TestSandboxBoundQuietProxyStatus(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	n := 0
	e.proxy.Resolve = func(_ context.Context, _ string) ([]netip.Addr, error) {
		n++
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr(publicIP)}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.1.1.1")}, nil
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/echo", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	wantStatus(t, "rebinding at dial", resp, 502, `secret-proxy; error=dns_error; details="name did not resolve"`)
	if string(body) != unreachable+"\n" {
		t.Errorf("body %q", body)
	}
}
