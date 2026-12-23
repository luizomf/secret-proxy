package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

// altUpstream starts another TLS server and sends the proxy's dials for
// host:443 there.
func (e *testEnv) altUpstream(t *testing.T, host string, cert tls.Certificate, h2 bool, h http.Handler) {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.EnableHTTP2 = h2
	s.Config.ErrorLog = slogDiscard()
	s.StartTLS()
	t.Cleanup(s.Close)
	e.mu.Lock()
	if e.routes == nil {
		e.routes = map[string]string{}
	}
	e.routes[host+":443"] = s.Listener.Addr().String()
	e.mu.Unlock()
}

// The proxy stands in for the client's own certificate check, so it must
// refuse an upstream it can't verify, before any header leaves.
func TestUpstreamCertVerified(t *testing.T) {
	otherCA, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "otherca"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = otherCA.LimitTo([]string{"proxytest.invalid"})
	must(t, err)
	for name, cert := range map[string]func(e *testEnv) tls.Certificate{
		"untrusted CA": func(_ *testEnv) tls.Certificate { return multiLeaf(t, otherCA, []string{apiHost}) },
		"wrong name":   func(e *testEnv) tls.Certificate { return multiLeaf(t, e.upCA, []string{evilHost}) },
		"IP-only cert": func(e *testEnv) tls.Certificate { return multiLeaf(t, e.upCA, []string{"127.0.0.1"}) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			var hits atomic.Int32
			e.altUpstream(t, apiHost, cert(e), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				io.WriteString(w, "auth="+r.Header.Get("Authorization"))
			}))
			resp, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
			if resp.StatusCode != http.StatusBadGateway || hits.Load() != 0 {
				t.Errorf("status %d, upstream hits %d; want 502 and none", resp.StatusCode, hits.Load())
			}
			if strings.Contains(body, realVal) {
				t.Error("real value in the error page")
			}
		})
	}
}

// A host with a private CA: extra_roots must make the proxy trust it
// upstream too (bundle.pem only helps clients), and a reload that adds
// it takes effect without a restart.
func TestExtraRootsVerifyUpstream(t *testing.T) {
	privCA, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "privca"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = privCA.LimitTo([]string{"proxytest.invalid"})
	must(t, err)
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, privCA, []string{apiHost}), false, http.HandlerFunc(e.handle))
	hdr := map[string]string{"Authorization": "Bearer " + ph}
	if resp, _ := e.do("GET", "https://"+apiHost+"/echo", hdr, ""); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("private CA not in extra_roots: status %d, want 502", resp.StatusCode)
	}
	cfg, _ := loadConfig(e.cfgPath)
	cfg.ExtraRoots = []string{filepath.Join(privCA.Dir, ca.CertFile)}
	b, _ := jsonMarshal(cfg)
	must(t, os.WriteFile(e.cfgPath, b, 0o644))
	future := e.proxy.cfgMod.Add(1e9)
	must(t, os.Chtimes(e.cfgPath, future, future))
	if resp, body := e.do("GET", "https://"+apiHost+"/echo", hdr, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, "real=yes") {
		t.Fatalf("private CA in extra_roots: status %d\n%s", resp.StatusCode, body)
	}
	// Clients started from now on trust it too, through bundle.pem.
	privPEM, _ := os.ReadFile(cfg.ExtraRoots[0])
	if b, _ := os.ReadFile(filepath.Join(e.dir, "state", "bundle.pem")); !bytes.Contains(b, privPEM) {
		t.Error("bundle.pem not rewritten with the new extra_roots")
	}
	// A file without a certificate is a broken config: the previous one stays.
	must(t, os.WriteFile(cfg.ExtraRoots[0]+".bad", []byte("not a pem"), 0o644))
	cfg.ExtraRoots = []string{cfg.ExtraRoots[0] + ".bad"}
	b, _ = jsonMarshal(cfg)
	must(t, os.WriteFile(e.cfgPath, b, 0o644))
	future = future.Add(1e9)
	must(t, os.Chtimes(e.cfgPath, future, future))
	if resp, _ := e.do("GET", "https://"+apiHost+"/echo", hdr, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("bad extra_roots file dropped the working config: status %d", resp.StatusCode)
	}
	if !strings.Contains(e.logBuf.String(), "no PEM certificate") {
		t.Error("bad extra_roots file not logged")
	}
}

// Production talks HTTP/2 to most APIs; the same rules must hold there.
func TestHTTP2Upstream(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(e.handle))
	resp, body := e.do("POST", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "hi")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "real=yes") || strings.Contains(body, realVal) ||
		strings.Contains(resp.Header.Get("X-Echo-Auth"), realVal) {
		t.Fatalf("status %d header %q body %q", resp.StatusCode, resp.Header.Get("X-Echo-Auth"), body)
	}
	seen := e.allSeen()
	if len(seen) != 1 || seen[0].proto != "HTTP/2.0" || seen[0].host != apiHost {
		t.Fatalf("upstream saw %+v", seen)
	}
	resp, _ = e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Host": evilHost, "Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusForbidden || e.seenCount() != 1 {
		t.Errorf("spoofed Host over h2 upstream: status %d, hits %d", resp.StatusCode, e.seenCount())
	}
}

// Every request on a kept-alive intercepted connection is judged on its
// own: a good first request buys nothing for the next.
func TestKeepAliveEachRequestChecked(t *testing.T) {
	e := newTestEnv(t)
	conn := e.rawConnect(t, apiHost+":443", apiHost)
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	auth := "Authorization: Bearer " + ph + "\r\n"
	steps := []struct {
		name, req string
		status    int
		real      string // what the bound upstream must report; "" = not reached
	}{
		{"good", "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\n" + auth + "\r\n", 200, "yes"},
		{"other Host", "GET /echo HTTP/1.1\r\nHost: " + evilHost + "\r\n" + auth + "\r\n", 403, ""},
		{"absolute URI elsewhere", "GET https://" + evilHost + "/echo HTTP/1.1\r\nHost: " + apiHost + "\r\n" + auth + "\r\n", 403, ""},
		{"absolute http URI", "GET http://" + apiHost + ":80/echo HTTP/1.1\r\nHost: " + apiHost + "\r\n" + auth + "\r\n", 403, ""},
		{"Host with other port", "GET /echo HTTP/1.1\r\nHost: " + apiHost + ":8443\r\n" + auth + "\r\n", 403, ""},
		{"path that looks like a host", "GET //" + evilHost + "/echo HTTP/1.1\r\nHost: " + apiHost + "\r\n" + auth + "\r\n", 200, "yes"},
		{"folded header", "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\nAuthorization: Bearer\r\n " + ph + "\r\n\r\n", 0, "*"},
		{"lower-case header name", "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\nauthorization: Bearer " + ph + "\r\n\r\n", 200, "yes"},
		{"two Authorization headers", "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\n" + auth + "Authorization: Bearer other\r\n\r\n", 200, "yes"},
		{"placeholder hidden by Connection", "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\nConnection: X-Api-Key\r\nX-Api-Key: " + ph + "\r\n\r\n", 200, "no"},
		{"good again", "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\n" + auth + "\r\n", 200, "yes"},
	}
	for _, st := range steps {
		before := e.seenCount()
		io.WriteString(conn, st.req)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("%s: %v", st.name, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(b), realVal) {
			t.Errorf("%s: real value came back", st.name)
		}
		if st.status != 0 && resp.StatusCode != st.status {
			t.Errorf("%s: status %d, want %d", st.name, resp.StatusCode, st.status)
		}
		switch st.real {
		case "":
			if e.seenCount() != before {
				t.Errorf("%s: reached the upstream", st.name)
			}
		case "*":
		default:
			if !strings.Contains(string(b), "real="+st.real) {
				t.Errorf("%s: body %q, want real=%s", st.name, b, st.real)
			}
		}
	}
	for _, s := range e.allSeen() {
		if s.sni != apiHost || s.host != apiHost {
			t.Errorf("upstream request with SNI %q Host %q", s.sni, s.host)
		}
	}
}

// Smuggling attempts end at Go's parser; whatever it accepts, nothing
// reaches an upstream under another name.
func TestSmugglingRejected(t *testing.T) {
	for name, req := range map[string]string{
		"CL and TE":          "POST /echo HTTP/1.1\r\nHost: " + apiHost + "\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nAuthorization: Bearer " + ph + "\r\n\r\n0\r\n\r\nGET /echo HTTP/1.1\r\nHost: " + evilHost + "\r\n\r\n",
		"two Host headers":   "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\nHost: " + evilHost + "\r\nAuthorization: Bearer " + ph + "\r\n\r\n",
		"userinfo in Host":   "GET /echo HTTP/1.1\r\nHost: " + apiHost + "@" + evilHost + "\r\n" + "Authorization: Bearer " + ph + "\r\n\r\n",
		"no Host":            "GET /echo HTTP/1.0\r\nAuthorization: Bearer " + ph + "\r\n\r\n",
		"space before colon": "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\nAuthorization : Bearer " + ph + "\r\n\r\n",
		"bare LF in value":   "GET /echo HTTP/1.1\r\nHost: " + apiHost + "\r\nX-A: a\nHost: " + evilHost + "\r\nAuthorization: Bearer " + ph + "\r\n\r\n",
		"CONNECT inside":     "CONNECT " + evilHost + ":443 HTTP/1.1\r\nHost: " + evilHost + ":443\r\nAuthorization: Bearer " + ph + "\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			conn := e.rawConnect(t, apiHost+":443", apiHost)
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(conn, req)
			b, _ := io.ReadAll(conn)
			if strings.Contains(string(b), realVal) {
				t.Error("real value came back")
			}
			for _, s := range e.allSeen() {
				if s.sni != apiHost || s.host != apiHost {
					t.Errorf("upstream request with SNI %q Host %q", s.sni, s.host)
				}
			}
		})
	}
}

// The CONNECT target, once normalized, is the one name that is matched,
// dialed and (by Go's TLS client) checked against the upstream's cert.
func TestConnectTargetTable(t *testing.T) {
	const kelvin = "K" // strings.ToLower folds it to "k"
	tests := []struct {
		target    string
		intercept bool
		dial      string // what a tunnel dials; "" with !intercept = refused
	}{
		{apiHost + ":443", true, ""},
		{"API.ProxyTest.Invalid:443", true, ""},
		{apiHost + ".:443", true, ""},
		{apiHost + "..:443", false, ""}, // not a valid host name: refused
		{apiHost + ":0443", false, ""},  // not canonical (dials 443): refused
		{apiHost + ":8443", false, apiHost + ":8443"},
		{apiHost, true, ""},
		{"x" + apiHost + ":443", false, "x" + apiHost + ":443"},
		{"evilwild.proxytest.invalid:443", false, "evilwild.proxytest.invalid:443"},
		{"b.a.wild.proxytest.invalid:443", true, ""},
		{kelvin + ".wild.proxytest.invalid:443", false, ""}, // Go's parser: 400
		{"user@" + apiHost + ":443", false, ""},
		{"[::1]:443", false, "[::1]:443"},
		{"127.0.0.1:443", false, "127.0.0.1:443"},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			e := newTestEnv(t)
			c, err := net.Dial("tcp", e.proxyURL.Host)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tt.target, tt.target)
			br := bufio.NewReader(c)
			resp, err := readResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !tt.intercept && tt.dial == "" {
				if resp.StatusCode == http.StatusOK || len(e.dialed) != 0 {
					t.Fatalf("CONNECT status %d, dialed %q; want a refusal", resp.StatusCode, e.dialed)
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT status %d", resp.StatusCode)
			}
			var intercepted bool
			var dnsName string
			// The SNI a real client sends for the target (a swap needs it).
			host, _ := splitTarget(tt.target, "443")
			tc := tls.Client(&bufferedConn{Conn: c, r: br}, &tls.Config{
				InsecureSkipVerify: true, ServerName: host,
				VerifyConnection: func(cs tls.ConnectionState) error {
					intercepted = cs.PeerCertificates[0].CheckSignatureFrom(e.proxyCA.Certificate()) == nil
					if n := cs.PeerCertificates[0].DNSNames; len(n) > 0 {
						dnsName = n[0]
					}
					return nil
				},
			})
			if err := tc.Handshake(); err != nil {
				t.Fatal(err)
			}
			if intercepted != tt.intercept {
				t.Fatalf("intercepted = %v, want %v", intercepted, tt.intercept)
			}
			fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", host, ph)
			b, _ := io.ReadAll(tc)
			if strings.Contains(string(b), realVal) {
				t.Error("real value came back")
			}
			e.mu.Lock()
			dialed := append([]string(nil), e.dialed...)
			e.mu.Unlock()
			if !intercepted {
				if len(dialed) != 1 || dialed[0] != tt.dial {
					t.Errorf("dialed %q, want %q", dialed, tt.dial)
				}
				return
			}
			// Intercepted: the leaf, the dial and the binding all name the
			// same normalized host.
			cfg := e.proxy.config()
			if dnsName != host || !cfg.intercepts(host, "443") {
				t.Errorf("leaf for %q, target %q", dnsName, host)
			}
			if len(dialed) != 1 || dialed[0] != host+":443" {
				t.Errorf("dialed %q, want %q", dialed, host+":443")
			}
		})
	}
}

// Everything the upstream can echo the credentials into goes back as the
// placeholder.
func TestScrubEverywhere(t *testing.T) {
	bearer := map[string]string{"Authorization": "Bearer " + ph}
	t.Run("trailer", func(t *testing.T) {
		e := newTestEnv(t)
		req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/trailer", nil)
		req.Header.Set("Authorization", "Bearer "+ph)
		resp, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if got := resp.Trailer.Get("X-Echo-Trailer"); got != "Bearer "+ph {
			t.Errorf("trailer = %q, want the placeholder form", scrubString(got, []pair{{realVal, "<REAL>"}}))
		}
	})
	t.Run("1xx headers", func(t *testing.T) {
		e := newTestEnv(t)
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET /early HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", apiHost, ph)
		b, _ := io.ReadAll(conn)
		if !strings.Contains(string(b), "103 Early Hints") {
			t.Fatalf("no 103 came through: %q", scrubString(string(b), []pair{{realVal, "<REAL>"}}))
		}
		if strings.Contains(string(b), realVal) {
			t.Error("real value in the 1xx headers")
		}
	})
	t.Run("Content-Encoding: Identity", func(t *testing.T) {
		e := newTestEnv(t)
		_, body := e.do("GET", "https://"+apiHost+"/identity", bearer, "")
		if strings.Contains(body, realVal) || !strings.Contains(body, ph) {
			t.Error("identity-encoded body not scrubbed")
		}
	})
	t.Run("Basic credentials echoed without the scheme", func(t *testing.T) {
		e := newTestEnv(t)
		_, body := e.do("GET", "https://"+apiHost+"/token", map[string]string{"Authorization": basic("x", ph)}, "")
		want := strings.TrimPrefix(basic("x", ph), "Basic ")
		if !strings.Contains(body, "token="+want) {
			t.Error("bare Basic token not rewritten to the client's own")
		}
	})
	t.Run("upgrade", func(t *testing.T) {
		e := newTestEnv(t)
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET /upgrade HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n", apiHost, ph)
		b, _ := io.ReadAll(conn)
		if strings.Contains(string(b), realVal) {
			t.Error("real value in the upgraded stream or its headers")
		}
		for _, want := range []string{"101 Switching Protocols", "X-Echo-Auth: Bearer " + ph, "stream auth=Bearer " + ph} {
			if !strings.Contains(string(b), want) {
				t.Errorf("upgrade answer lacks %q", want)
			}
		}
	})
}

// A scrubbed stream still arrives event by event.
func TestScrubDoesNotStallSSE(t *testing.T) {
	e := newTestEnv(t)
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/sse", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first, err := br.ReadString('\n') // would time out if the proxy buffered
	if err != nil || first != "data: auth=Bearer "+ph+"\n" {
		t.Fatalf("first event %q, %v", scrubString(first, []pair{{realVal, "<REAL>"}}), err)
	}
	close(e.sseGo)
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: late") {
		t.Errorf("second event missing: %q", rest)
	}
}

// The stream scrub must find every occurrence however the bytes are cut,
// including values that overlap themselves.
func TestScrubReaderRandomChunks(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for _, value := range []string{"abababab-abab", "aaaaaaaaaaaaaaaa", "xyxyz-xyxyz-xyxyz", realVal} {
		pairs := []pair{{"Bearer " + value, "Bearer PLACEHOLDER"}, {value, "PLACEHOLDER"}}
		for range 300 {
			var in strings.Builder
			for range 20 {
				switch rng.IntN(4) {
				case 0:
					in.WriteString(value)
				case 1:
					in.WriteString(value[:rng.IntN(len(value))])
				case 2:
					in.WriteString("Bearer ")
				default:
					in.WriteString("-pad-")
				}
			}
			r := newScrubReader(io.NopCloser(&randChunks{s: in.String(), rng: rng}), pairs)
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(got), value) {
				t.Fatalf("real %q survived in %q (input %q)", value, got, in.String())
			}
			if want := scrubString(in.String(), pairs); string(got) != want && !strings.Contains(value, "abab") && !strings.Contains(value, "aaaa") && !strings.Contains(value, "xyxyz") {
				t.Fatalf("got %q, want %q", got, want)
			}
		}
	}
}

type randChunks struct {
	s   string
	rng *rand.Rand
}

func (r *randChunks) Read(p []byte) (int, error) {
	if r.s == "" {
		return 0, io.EOF
	}
	n := min(1+r.rng.IntN(9), len(r.s), len(p))
	copy(p, r.s[:n])
	r.s = r.s[n:]
	return n, nil
}

// `secret-proxy env` output is eval'd, so a name must be a plain shell
// identifier.
func TestSecretNameIsShellIdentifier(t *testing.T) {
	for _, name := range []string{"X;touch${IFS}pwned", "A=B", "$(id)", "`id`", "1ABC", "A-B", "A.B", "é"} {
		c := &Config{Secrets: []Secret{{Name: name, Placeholder: "0123456789abcdef-ph", Hosts: []string{"a.example"}, Headers: []string{"Authorization"}}}}
		if err := c.validate(); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
}

type slowStore struct {
	calls atomic.Int32
	delay time.Duration
}

func (s *slowStore) Get(string) (string, error) {
	s.calls.Add(1)
	time.Sleep(s.delay)
	return "", errors.New("locked")
}
func (s *slowStore) Set(string, string) error { return nil }
func (s *slowStore) Delete(string) error      { return nil }

// A locked store must not make requests queue one lookup after another.
func TestCacheFailureDoesNotQueue(t *testing.T) {
	st := &slowStore{delay: 200 * time.Millisecond}
	c := store.NewCache(st, time.Minute)
	start := time.Now()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := c.Get("X"); err == nil {
				t.Error("no error")
			}
		})
	}
	wg.Wait()
	if d := time.Since(start); d > 3*st.delay {
		t.Errorf("8 waiting requests took %v (%d lookups); want about one lookup", d, st.calls.Load())
	}
}

// A CA key without its certificate (a crash between the two writes) must
// not leave a state that never starts.
func TestCAKeyWithoutCert(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	authority, err := ca.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(dir, ca.CertFile))
	again, err := ca.LoadOrCreate(dir)
	if err != nil {
		t.Fatalf("key without cert: %v", err)
	}
	if !again.PrivateKey().Equal(authority.PrivateKey()) {
		t.Error("the key changed")
	}
}

// Without the echo off, the prompt must not read at all: the value would
// show on the terminal.
func TestSetRefusesWhenEchoStaysOn(t *testing.T) {
	in := strings.NewReader("super-secret\n")
	_, err := readSecretTTY("X", in, func(bool) error { return errors.New("stty: not a tty") })
	if err == nil || in.Len() != len("super-secret\n") {
		t.Errorf("err=%v, unread=%d; want an error and nothing read", err, in.Len())
	}
	calls := []bool{}
	v, err := readSecretTTY("X", strings.NewReader("value\r\n"), func(on bool) error { calls = append(calls, on); return nil })
	if err != nil || v != "value" || fmt.Sprint(calls) != "[false true]" {
		t.Errorf("v=%q err=%v echo calls=%v", v, err, calls)
	}
}
