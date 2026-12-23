package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// h2Client speaks only HTTP/2 to the bound host, through the proxy.
func (e *testEnv) h2Client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	pool.AddCert(e.proxyCA.Certificate())
	tr := &http.Transport{Proxy: http.ProxyURL(e.proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}}
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP2(true)
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}

func TestH2ClientSwap(t *testing.T) {
	e := newTestEnv(t)
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/v1/x", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := e.h2Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 2 || !strings.Contains(string(b), "real=yes") {
		t.Fatalf("proto %s, body %q", resp.Proto, b)
	}
}

// What gRPC needs over h2: the response streams while the request body is
// still open (each line answered before the next is sent), and trailers
// arrive, scrubbed like headers.
func TestH2ClientDuplexTrailers(t *testing.T) {
	e := newTestEnv(t)
	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/duplex", pr)
	req.Header.Set("Authorization", "Bearer "+ph)
	req.Header.Set("Content-Type", "application/grpc")
	type result struct {
		resp *http.Response
		err  error
	}
	got := make(chan result, 1)
	go func() {
		resp, err := e.h2Client().Do(req) //nolint:bodyclose // the test closes it once received
		got <- result{resp, err}
	}()
	io.WriteString(pw, "one\n")
	res := <-got
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer res.resp.Body.Close()
	br := bufio.NewReader(res.resp.Body)
	for _, w := range []string{"one", "two"} {
		if w == "two" {
			io.WriteString(pw, "two\n")
		}
		line, err := br.ReadString('\n')
		if err != nil || line != "echo:"+w+"\n" {
			t.Fatalf("read %q, %v; want the echo of %q while the body is open", line, err, w)
		}
	}
	pw.Close()
	if _, err := io.ReadAll(br); err != nil {
		t.Fatal(err)
	}
	if res.resp.ProtoMajor != 2 {
		t.Errorf("proto %s", res.resp.Proto)
	}
	if a := res.resp.Trailer.Get("X-Echo-Auth"); a != "Bearer "+ph {
		t.Errorf("trailer X-Echo-Auth %q, want the placeholder back (scrubbed)", a)
	}
}

// A client that speaks both keeps HTTP/1.1 (the server's preference); an
// h2-only one gets h2.
func TestH2OnlyForH2OnlyClients(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()
	c.Transport.(*http.Transport).ForceAttemptHTTP2 = true
	resp, err := c.Get("https://" + apiHost + "/echo")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 1 {
		t.Errorf("a client offering both got %s", resp.Proto)
	}
}

// Cookie fields an h2 client split are one line again before the swap
// (RFC 9113 8.2.3).
func TestH2SplitCookie(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) { c.Secrets[0].Cookie = []string{"session"} })
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/echo", nil)
	req.Header["Cookie"] = []string{"a=1", "session=" + ph}
	resp, err := e.h2Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	seen := e.allSeen()
	if got := seen[len(seen)-1].header.Values("Cookie"); len(got) != 1 || got[0] != "a=1; session="+realVal {
		t.Errorf("upstream got Cookie %q", got)
	}
}

// After a config edit takes the host away, an h2 connection serves the
// request and ends (GOAWAY): the next one is a new CONNECT.
func TestH2StaleConfigEndsConnection(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	c := e.h2Client()
	get := func() error {
		resp, err := c.Get("https://" + apiHost + "/echo")
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := get(); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) { c.Secrets[0].SandboxOnly = true })
	if err := get(); err != nil {
		t.Fatal(err)
	}
	_ = get() // a tunnel now (the fake upstream speaks only HTTP/1.1, so it may fail)
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "host" && a.Method == http.MethodConnect && a.Host == apiHost+":443" && a.Event == "open"
	})
}

// No CONNECT inside an intercepted connection: its bytes would pass
// unread.
func TestConnectInsideInterceptRefused(t *testing.T) {
	e := newTestEnv(t)
	tc := e.rawConnect(t, apiHost+":443", apiHost)
	fmt.Fprintf(tc, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", apiHost, apiHost)
	resp, err := readResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed || e.seenCount() != 0 {
		t.Errorf("status %d, %d upstream requests", resp.StatusCode, e.seenCount())
	}
	// The same over h2 (RFC 9113 8.5): a stream, refused alone.
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest(http.MethodConnect, "https://"+apiHost, pr)
	req.Host = apiHost + ":443"
	h2resp, err := e.h2Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	h2resp.Body.Close()
	if h2resp.ProtoMajor != 2 || h2resp.StatusCode != http.StatusMethodNotAllowed || e.seenCount() != 0 {
		t.Errorf("over h2: %s %d, %d upstream requests", h2resp.Proto, h2resp.StatusCode, e.seenCount())
	}
}

// A sandbox's h2 streams count against its connection cap: one
// connection can't hold more requests open than the cap allows.
func TestH2StreamsCountAgainstSandboxCap(t *testing.T) {
	defer func(old int) { sandboxConns = old }(sandboxConns)
	sandboxConns = 3 // the connection itself, and two streams
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	tr := c.Transport.(*http.Transport)
	tr.DisableKeepAlives = false
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP2(true)
	// One connection first, then two streams held open on it (/sse waits
	// until sseGo), then a third.
	if resp, err := c.Get("https://" + apiHost + "/echo"); err != nil {
		t.Fatal(err)
	} else {
		resp.Body.Close()
	}
	base := e.seenCount()
	held := make(chan *http.Response, 2)
	for range 2 {
		go func() {
			resp, err := c.Get("https://" + apiHost + "/sse") //nolint:bodyclose // the test closes it once received
			if err != nil {
				t.Error(err)
				held <- nil
				return
			}
			held <- resp
		}()
	}
	waitFor(t, "two open streams", func() bool { return e.seenCount() >= base+2 })
	resp, err := c.Get("https://" + apiHost + "/echo")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.ProtoMajor != 2 {
		t.Errorf("a third request: %s %s, want 503 over h2", resp.Proto, resp.Status)
	}
	close(e.sseGo)
	for range 2 {
		if r := <-held; r != nil {
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
		}
	}
	resp, err = c.Get("https://" + apiHost + "/echo")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("after the streams ended: %s", resp.Status)
	}
}

// Stopping ends an intercepted WebSocket at once: its connection stays
// tracked while the upgrade runs.
func TestCloseEndsInterceptedWebSocket(t *testing.T) {
	e := newTestEnv(t)
	e.withWebSocket(t, nil)
	conn, br, resp := e.wsDial(t, "/ws", false)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	start := time.Now()
	if !e.proxy.Close(3 * time.Second) {
		t.Errorf("Close timed out after %v with a WebSocket open", time.Since(start))
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, _, err := wsRead(br); err == nil {
		t.Error("the WebSocket is still open after Close")
	}
}

func grpcMsg(flag byte, m string) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(m))), m...)
}

// The gRPC scrub reads message by message, whatever the read sizes, and
// rewrites each length; what it can't read ends the response.
func TestGRPCScrubReader(t *testing.T) {
	pairs := []pair{{"REALVALUE", "ph"}}
	gz := func(s string) string {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = zw.Write([]byte(s)) // into a buffer
		zw.Close()
		return b.String()
	}
	in := slices.Concat(grpcMsg(0, "a REALVALUE b"), grpcMsg(0, ""), grpcMsg(0x80, "x-auth: REALVALUE\r\n"), grpcMsg(1, gz("gz REALVALUE")), grpcMsg(0x81, gz("t: REALVALUE")))
	var warned []string
	r := &grpcScrubReader{src: io.NopCloser(iotest.OneByteReader(bytes.NewReader(in))), pairs: pairs, enc: "gzip", warn: func(s string) { warned = append(warned, s) }}
	got, err := io.ReadAll(r)
	// A compressed message comes decoded and scrubbed, uncompressed.
	want := slices.Concat(grpcMsg(0, "a ph b"), grpcMsg(0, ""), grpcMsg(0x80, "x-auth: ph\r\n"), grpcMsg(0, "gz ph"), grpcMsg(0x80, "t: ph"))
	if err != nil || !bytes.Equal(got, want) || len(warned) != 0 {
		t.Errorf("got %q, %v, %v", got, err, warned)
	}
	// zstd too, the server's grpc-encoding, with one decoder for the
	// stream.
	{
		zmsg := grpcMsg(1, string(encodeAs(t, "zstd", []byte("z REALVALUE"))))
		in := slices.Concat(zmsg, grpcMsg(0, "REALVALUE"), zmsg)
		r := &grpcScrubReader{src: io.NopCloser(bytes.NewReader(in)), pairs: pairs, enc: "zstd", warn: func(s string) { warned = append(warned, s) }}
		got, err := io.ReadAll(r)
		r.Close()
		if want := slices.Concat(grpcMsg(0, "z ph"), grpcMsg(0, "ph"), grpcMsg(0, "z ph")); err != nil || !bytes.Equal(got, want) || len(warned) != 0 {
			t.Errorf("zstd: got %q, %v, %v", got, err, warned)
		}
	}
	// Messages claiming an 8 MiB window each share one decoder's buffers.
	{
		in := bytes.Repeat(grpcMsg(1, string(zstdWindowFrame([]byte("x"), 23))), 200)
		r := &grpcScrubReader{src: io.NopCloser(bytes.NewReader(in)), pairs: pairs, enc: "zstd", warn: func(s string) { warned = append(warned, s) }}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got, err := io.ReadAll(r)
		runtime.ReadMemStats(&after)
		r.Close()
		if err != nil || len(got) != 200*6 {
			t.Errorf("200 windowed messages: %d bytes, %v", len(got), err)
		}
		if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
			t.Errorf("200 windowed messages allocated %d MiB, want one window's worth", alloc>>20)
		}
	}
	bomb := func(enc string) []byte { return grpcMsg(1, string(encodeAs(t, enc, bytes.Repeat([]byte("x"), 100)))) }
	for name, c := range map[string]struct {
		enc string
		in  []byte
	}{
		"cut":          {"gzip", grpcMsg(0, "REALVALUE")[:8]},
		"cut prefix":   {"gzip", []byte{0, 0, 0}},
		"odd flag":     {"gzip", grpcMsg(2, "x")},
		"over the cap": {"gzip", grpcMsg(0, strings.Repeat("x", 100))},
		"bomb":         {"gzip", bomb("gzip")},
		"zstd bomb":    {"zstd", bomb("zstd")},
		"br":           {"br", grpcMsg(1, string(encodeAs(t, "br", []byte("REALVALUE"))))}, // not a gRPC coding
		"zstd window":  {"zstd", grpcMsg(1, string(zstdWindowFrame([]byte("REALVALUE"), 24)))},
		"not gzip":     {"gzip", grpcMsg(1, "REALVALUE")},
		"not zstd":     {"zstd", grpcMsg(1, "REALVALUE")},
		"snappy":       {"snappy", grpcMsg(1, "REALVALUE")},
	} {
		defer func(old int) { grpcMaxScrub = old }(grpcMaxScrub)
		grpcMaxScrub = 64
		warned = nil
		r := &grpcScrubReader{src: io.NopCloser(bytes.NewReader(c.in)), pairs: pairs, enc: c.enc, warn: func(s string) { warned = append(warned, s) }}
		got, err := io.ReadAll(r)
		if !errors.Is(err, errGRPCScrub) || bytes.Contains(got, []byte("REALVALUE")) || len(warned) != 1 {
			t.Errorf("%s: %q, %v, warned %v", name, got, err, warned)
		}
	}
}

// Over h2, a gRPC reply ending on the real value's first byte reaches the
// client before the server sends more (a two-way stream doesn't stall),
// an echoed value comes back scrubbed with its length rewritten, and the
// server never hears that the client accepts compression.
func TestH2GRPCScrubPerMessage(t *testing.T) {
	e := newTestEnv(t)
	pr, pw := io.Pipe()
	defer pw.Close() // a failure ends the upstream's handler too
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/grpc-chat", pr)
	req.Header.Set("Authorization", "Bearer "+ph)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Grpc-Accept-Encoding", "gzip")
	got := make(chan *http.Response, 1)
	go func() {
		resp, err := e.h2Client().Do(req) //nolint:bodyclose // the test closes it once received
		if err != nil {
			t.Error(err)
		}
		got <- resp
	}()
	pw.Write(grpcMsg(0, "one"))
	resp := <-got
	if resp == nil {
		t.FailNow()
	}
	defer resp.Body.Close()
	msgs := make(chan string)
	go func() {
		defer close(msgs)
		for {
			var h [5]byte
			if _, err := io.ReadFull(resp.Body, h[:]); err != nil {
				return
			}
			b := make([]byte, binary.BigEndian.Uint32(h[1:]))
			if _, err := io.ReadFull(resp.Body, b); err != nil {
				return
			}
			msgs <- string(b)
		}
	}()
	read := func() string {
		select {
		case m := <-msgs:
			return m
		case <-time.After(5 * time.Second):
			t.Fatal("the reply stalled in the proxy")
			return ""
		}
	}
	if m := read(); m != "hello-"+realVal[:1] {
		t.Errorf("first reply %q", m)
	}
	pw.Write(grpcMsg(0, "two"))
	if m := read(); m != "auth=Bearer "+ph+" gae=" {
		t.Errorf("second reply %q, want the placeholder and no grpc-accept-encoding", m)
	}
}
