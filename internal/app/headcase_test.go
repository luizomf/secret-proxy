package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clientHead sends one request over c and returns the final response's
// head as the client got it, bytes as written, and drains its body.
func clientHead(t *testing.T, c *tls.Conn, br *bufio.Reader, host, path string) string {
	t.Helper()
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", path, host, ph)
	var head bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("head so far %q: %v", head.String(), err)
		}
		head.WriteString(line)
		if line == "\r\n" && strings.HasPrefix(head.String(), "HTTP/1.1 1") {
			head.Reset() // a 1xx: the final head follows
		} else if line == "\r\n" {
			break
		}
	}
	got := strings.TrimSuffix(head.String(), "\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(io.MultiReader(&head, br)), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	return got
}

// Response header names reach an HTTP/1.1 client as the upstream wrote
// them (S3's x-amz-meta-* in lowercase, which clients read case for
// case), but the ones Go's server reads to frame the response, which
// stay canonical.
func TestResponseHeaderCaseHTTP1(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/raw" {
			// Bytes on the wire, framing headers lowercase too.
			c, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			fmt.Fprint(brw, "HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\n"+
				"HTTP/1.1 200 OK\r\ncontent-length: 3\r\ncontent-type: text/plain\r\nx-amz-meta-sha256: abc\r\nX-lower-MIXED: v\r\nx-twice: 1\r\nX-Twice: 2\r\nconnection: close\r\n\r\nok\n")
			brw.Flush()
			return
		}
		h := w.Header()
		h["x-amz-meta-sha256"] = []string{"abc"} // Go's server writes map keys verbatim
		h["etag"] = []string{`"1"`}
		h.Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ok\n")
	}))
	c := e.rawConnect(t, apiHost+":443", apiHost)
	br := bufio.NewReader(c)
	// Twice on one client connection: the second comes on the pooled
	// upstream connection.
	for i := range 2 {
		head := clientHead(t, c, br, apiHost, "/kept")
		for _, want := range []string{"\r\nx-amz-meta-sha256: abc", "\r\netag: \"1\"", "\r\nContent-Type: text/plain"} {
			if !strings.Contains(head, want) {
				t.Errorf("request %d: no %q in\n%s", i, want, head)
			}
		}
	}
	head := clientHead(t, c, br, apiHost, "/raw")
	for _, want := range []string{"\r\nx-amz-meta-sha256: abc", "\r\nX-lower-MIXED: v", "\r\nX-Twice: 1", "\r\nContent-Type: text/plain"} {
		if !strings.Contains(head, want) {
			t.Errorf("no %q in\n%s", want, head)
		}
	}
	// The scrub reads the body, so it goes chunked: Go's server must have
	// seen the lowercase content-length to drop it.
	if strings.Contains(head, "content-length") || strings.Contains(head, "content-type") || strings.Contains(head, "link:") {
		t.Errorf("framing headers not canonical, or the 103's in the final head:\n%s", head)
	}
}

// An HTTP/2 upstream sends every name in lowercase (RFC 9113 requires
// it): an HTTP/1.1 client gets them that way, framing headers aside.
func TestResponseHeaderCaseHTTP2(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Amz-Meta-Sha256", "abc")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ok "+r.Proto+"\n")
	}))
	c := e.rawConnect(t, apiHost+":443", apiHost)
	head := clientHead(t, c, bufio.NewReader(c), apiHost, "/x")
	for _, want := range []string{"\r\nx-amz-meta-sha256: abc", "\r\nContent-Type: text/plain"} {
		if !strings.Contains(head, want) {
			t.Errorf("no %q in\n%s", want, head)
		}
	}
}

// A WebSocket upgrade to an upstream that speaks HTTP/2 too still goes
// over HTTP/1.1: the proxy's own TLS dial (headcase.go) offers no h2 for
// it, as Go's transport wouldn't; requests after it still get h2.
func TestUpgradeToH2Upstream(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") == "":
			fmt.Fprint(w, "ok "+r.Proto+"\n")
			return
		case r.ProtoMajor != 1:
			http.Error(w, "an upgrade over "+r.Proto, http.StatusHTTPVersionNotSupported)
			return
		}
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		brw.Flush()
	}))
	c := e.rawConnect(t, apiHost+":443", apiHost)
	fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", apiHost)
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "HTTP/1.1 101") {
		t.Fatalf("%q %v", line, err)
	}
	// The dial's h1-only offer didn't stick to the transport's TLS config.
	for range 2 {
		if _, body := e.do("GET", "https://"+apiHost+"/x", nil, ""); body != "ok HTTP/2.0\n" {
			t.Errorf("after the upgrade: %q", body)
		}
	}
}

// A real value the upstream echoes in a header's name never reaches the
// client, in any case: not from Go's canonical form, not from the
// upstream's own spelling, not past the 1 MiB the head capture keeps
// (a review finding).
func TestHeaderNameEchoScrubbed(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		pad := ""
		if r.URL.Path == "/big" {
			pad = "x-pad: " + strings.Repeat("p", maxRawHead+10) + "\r\n"
		}
		fmt.Fprint(brw, "HTTP/1.1 200 OK\r\ncontent-length: 3\r\n"+pad+"x-echo-"+tok+": 1\r\n"+tok+": 2\r\n"+
			"x-dup: "+tok+"\r\nX-DUP: "+tok+"\r\nx-fold: a\r\n "+tok+"\r\nconnection: close\r\n\r\nok\n")
		brw.Flush()
	}))
	for _, path := range []string{"/x", "/big"} {
		c := e.rawConnect(t, apiHost+":443", apiHost)
		head := clientHead(t, c, bufio.NewReader(c), apiHost, path)
		if strings.Contains(strings.ToLower(head), strings.ToLower(realVal)) {
			t.Errorf("%s: the real value went out", path)
		}
		if !strings.Contains(head, "Dup: "+ph) {
			t.Errorf("%s: values not scrubbed as before", path)
		}
	}
}

// The same from an HTTP/2 upstream, whose names come in lowercase: a
// lowercase real value in a name stays out.
func TestHeaderNameEchoScrubbedH2(t *testing.T) {
	e := newTestEnv(t)
	const low = "abcdef0123456789abcdef0123456789"
	e.store(t, "TEST_KEY", low)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("x-echo-"+tok, "1")
		w.Header().Set(tok, "1")
		fmt.Fprint(w, "ok\n")
	}))
	c := e.rawConnect(t, apiHost+":443", apiHost)
	if head := clientHead(t, c, bufio.NewReader(c), apiHost, "/x"); strings.Contains(strings.ToLower(head), low) {
		t.Error("the real value went out")
	}
}

// Bodyless answers (204, HEAD, 304) free their connection before the
// round trip returns, and the next request on it arms it again: each
// keeps its own capture (in review, 8% of them came back canonical).
func TestResponseHeaderCaseConcurrent(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["x-amz-meta-sha256"] = []string{"abc"}
		w.WriteHeader(http.StatusNoContent)
	}))
	var lost atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			c := e.rawConnect(t, apiHost+":443", apiHost)
			br := bufio.NewReader(c)
			for range 150 {
				fmt.Fprintf(c, "GET /x HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\n\r\n", apiHost, ph)
				var head strings.Builder
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						t.Error(err)
						return
					}
					head.WriteString(line)
					if line == "\r\n" {
						break
					}
				}
				if !strings.Contains(head.String(), "\r\nx-amz-meta-sha256: abc") {
					lost.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if n := lost.Load(); n > 0 {
		t.Errorf("%d of %d answers lost the spelling", n, 16*150)
	}
}

// An Upgrade other than WebSocket goes as Go's transport sends it (over
// HTTP/2 an h2 server refuses it), and doesn't pin the host to HTTP/1.1.
func TestNonWebSocketUpgrade(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok "+r.Proto+"\n")
	}))
	e.do("GET", "https://"+apiHost+"/x", map[string]string{"Connection": "Upgrade", "Upgrade": "foo"}, "")
	for range 3 {
		if _, body := e.do("GET", "https://"+apiHost+"/x", nil, ""); body != "ok HTTP/2.0\n" {
			t.Errorf("after an Upgrade: foo: %q", body)
		}
	}
}

// The proxy's own TLS dial times out as Go's transport's does: a connect
// timeout (504), and nothing of the key in the log.
func TestUpstreamTLSHandshakeTimeout(t *testing.T) {
	old := upstreamTLSTimeout
	upstreamTLSTimeout = 300 * time.Millisecond
	t.Cleanup(func() { upstreamTLSTimeout = old })
	e := newTestEnv(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var held []net.Conn
	var mu sync.Mutex
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // accepted, never answered
			mu.Unlock()
		}
	}()
	e.mu.Lock()
	e.routes = map[string]string{apiHost + ":443": l.Addr().String()}
	e.mu.Unlock()
	resp, body := e.do("GET", "https://"+apiHost+"/x", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusGatewayTimeout || !strings.Contains(resp.Header.Get("Proxy-Status"), "connection_timeout") ||
		!strings.Contains(body, "TLS handshake timeout") {
		t.Errorf("%d %q %q", resp.StatusCode, resp.Header.Get("Proxy-Status"), body)
	}
	if strings.Contains(e.logBuf.String(), realVal) {
		t.Error("the real value is in the log")
	}
}

// A stored value that is part of a framing header's name (here
// "encoding", in Content-Encoding) doesn't drop that header: a body in
// two codings, which the scrub can't read, still gets its 502 (a review
// finding).
func TestHeaderNameScrubKeepsFraming(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "TEST_KEY", "encoding")
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip, gzip")
		fmt.Fprint(w, "not readable")
	}))
	resp, _ := e.do("GET", "https://"+apiHost+"/x", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status %d, want 502", resp.StatusCode)
	}
}

// A copy of an upstream transport (http1Only, for a pinned NTLM login)
// dials with its own TLS config: HTTP/1.1 only, even to an upstream that
// speaks HTTP/2 (Clone copied a TLS dial bound to the original).
func TestHeadDialOnTransportCopy(t *testing.T) {
	e := newTestEnv(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["x-amz-meta-sha256"] = []string{"abc"}
		fmt.Fprint(w, r.Proto)
	}))
	one := http1Only(e.proxy.transportFor(nil, nil))
	defer one.CloseIdleConnections()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+apiHost+"/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := one.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "HTTP/1.1" || resp.ProtoMajor != 1 {
		t.Errorf("over %s, upstream saw %q", resp.Proto, b)
	}
}
