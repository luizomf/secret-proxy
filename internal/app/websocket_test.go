package app

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// A WS_KEY placeholder and real value of different lengths, so a scrub
// that forgot to rewrite a frame's length shows.
const (
	phWS   = "ws-proxymanagedWSKEY000000000000"
	realWS = "ws-REAL-HOMEASSISTANT-0123456789abcdefghijklmnopqrstuvwxyz"
)

// withWebSocket adds WS_KEY, taken in the first WebSocket message at
// /access_token, bound to apiHost.
func (e *testEnv) withWebSocket(t *testing.T, edit func(s *Secret)) {
	t.Helper()
	if err := (store.DirStore{Dir: e.storeDir}).Set("WS_KEY", realWS); err != nil {
		t.Fatal(err)
	}
	s := Secret{Name: "WS_KEY", Placeholder: phWS, Hosts: []string{apiHost}, WebSocket: []string{"/access_token"}}
	if edit != nil {
		edit(&s)
	}
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, s) })
	e.located = append(e.located, realWS)
}

// The test's own WebSocket codec, written apart from the proxy's.
func wsWrite(w io.Writer, b0 byte, payload []byte, masked bool) error {
	_, err := w.Write(wsFrame(b0, payload, masked))
	return err
}

// wsFrame is one WebSocket frame: first byte b0, then payload's length,
// and payload, masked with a fixed key when masked (a client's).
func wsFrame(b0 byte, payload []byte, masked bool) []byte {
	h := []byte{b0, 0}
	switch n := len(payload); {
	case n < 126:
		h[1] = byte(n)
	case n < 1<<16:
		h[1] = 126
		h = binary.BigEndian.AppendUint16(h, uint16(n))
	default:
		h[1] = 127
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	p := slices.Clone(payload)
	if masked {
		h[1] |= 0x80
		key := []byte{0x12, 0x34, 0x56, 0x78}
		h = append(h, key...)
		for i := range p {
			p[i] ^= key[i%4]
		}
	}
	return append(h, p...)
}

func wsRead(r *bufio.Reader) (b0 byte, payload []byte, masked bool, err error) {
	var h [2]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, false, err
	}
	b0, masked = h[0], h[1]&0x80 != 0
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var x [2]byte
		_, err = io.ReadFull(r, x[:])
		n = uint64(binary.BigEndian.Uint16(x[:]))
	case 127:
		var x [8]byte
		_, err = io.ReadFull(r, x[:])
		n = binary.BigEndian.Uint64(x[:])
	}
	var key [4]byte
	if masked && err == nil {
		_, err = io.ReadFull(r, key[:])
	}
	if err != nil {
		return b0, nil, masked, err
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(r, payload); err != nil {
		return b0, nil, masked, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= key[i%4]
		}
	}
	return b0, payload, masked, nil
}

func wsAccept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC11D65"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// wsMsg is the path a WebSocket message is recorded under in e.seen.
const wsMsg = "(websocket message)"

// serveWS is the fake upstream's WebSocket: it records each data message
// (reassembled) under wsMsg and echoes it back as a text message
// "echo:<message>"; it answers a ping and a close.
func (e *testEnv) serveWS(w http.ResponseWriter, r *http.Request, s seenReq) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "not a websocket", http.StatusBadRequest)
		return
	}
	c, brw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer c.Close()
	ext := ""
	const deflate = "Sec-WebSocket-Extensions: permessage-deflate\r\n"
	switch r.URL.Query().Get("ext") { // a server that agrees to compression unasked
	case "1":
		ext = deflate
	case "empty-first":
		ext = "Sec-WebSocket-Extensions: \r\n" + deflate
	}
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n%sSec-WebSocket-Accept: %s\r\n\r\n", ext, wsAccept(r.Header.Get("Sec-WebSocket-Key")))
	brw.Flush()
	var msg []byte
	for {
		b0, payload, masked, err := wsRead(brw.Reader)
		if err != nil || !masked {
			return
		}
		switch op := b0 & 0x0f; {
		case op == 8:
			c.Write(wsFrame(0x88, nil, false))
			return
		case op == 9:
			c.Write(wsFrame(0x8a, payload, false))
			continue
		case op < 3:
			msg = append(msg, payload...)
		}
		if b0&0x80 == 0 {
			continue // more fragments
		}
		m := s
		m.path, m.body = wsMsg, string(msg)
		e.mu.Lock()
		e.seen = append(e.seen, m)
		e.mu.Unlock()
		reply := "echo:" + string(msg)
		if strings.Contains(reply, "auth?") { // the header as the server got it, past 64 KiB
			reply += " auth:" + r.Header.Get("Authorization") + strings.Repeat("x", 70000)
		}
		c.Write(wsFrame(0x81, []byte(reply), false))
		msg = nil
	}
}

// wsDial opens a WebSocket to apiHost through the proxy (SNI named
// unless noSNI), offering permessage-deflate; it returns the response.
func (e *testEnv) wsDial(t *testing.T, path string, noSNI bool) (net.Conn, *bufio.Reader, closedResp) {
	t.Helper()
	return e.wsDialTo(t, apiHost, path, noSNI)
}

// wsDialTo is wsDial to host, with extra header lines.
func (e *testEnv) wsDialTo(t *testing.T, host, path string, noSNI bool, header ...string) (net.Conn, *bufio.Reader, closedResp) {
	t.Helper()
	var conn net.Conn
	if noSNI {
		conn = e.rawConnectNoSNI(t, host+":443")
	} else {
		conn = e.rawConnect(t, host+":443", host)
	}
	br, resp := wsHandshake(t, conn, host, path, header...)
	return conn, br, resp
}

// wsHandshake sends the upgrade on an open connection to the proxy. The
// answer's body is closed (a 101 has none; the tests read only the status
// line and headers).
func wsHandshake(t *testing.T, conn net.Conn, host, path string, header ...string) (*bufio.Reader, closedResp) {
	t.Helper()
	extra := ""
	for _, h := range header {
		extra += h + "\r\n"
	}
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n%s\r\n", path, host, extra)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	return br, closedResp{resp}
}

// tlsTo finishes a TLS handshake to the proxy for host on conn.
func (e *testEnv) tlsTo(t *testing.T, conn net.Conn, host string) net.Conn {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(e.proxyCA.Certificate())
	tc := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc
}

// wsMessages are the WebSocket messages the fake upstream got.
func (e *testEnv) wsMessages() []string {
	var out []string
	for _, s := range e.allSeen() {
		if s.path == wsMsg {
			out = append(out, s.body)
		}
	}
	return out
}

func authMsg(token string) []byte {
	return []byte(`{"type":"auth","access_token":"` + token + `","note":"` + phWS + `"}`)
}

func TestWebSocketFirstMessage(t *testing.T) {
	e := newTestEnv(t)
	e.withWebSocket(t, nil)
	conn, br, resp := e.wsDial(t, "/ws", false)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// A ping first: control frames go ahead untouched.
	conn.Write(wsFrame(0x89, []byte("hi"), true))
	if b0, p, _, err := wsRead(br); err != nil || b0 != 0x8a || string(p) != "hi" {
		t.Fatalf("pong: %x %q %v", b0, p, err)
	}
	conn.Write(wsFrame(0x81, authMsg(phWS), true))
	b0, echo, masked, err := wsRead(br)
	if err != nil || b0 != 0x81 || masked {
		t.Fatalf("echo frame: %x %v %v", b0, masked, err)
	}
	// The echo comes back scrubbed, its frame length rewritten.
	if want := "echo:" + string(authMsg(phWS)); string(echo) != want {
		t.Errorf("echo %q, want %q", echo, want)
	}
	// Later messages are never swapped.
	long := []byte(`{"access_token":"` + phWS + `","pad":"` + strings.Repeat("x", 60) + `"}`)
	conn.Write(wsFrame(0x81, long, true))
	if _, echo, _, err := wsRead(br); err != nil || string(echo) != "echo:"+string(long) {
		t.Errorf("second echo %q %v", echo, err)
	}
	conn.Write(wsFrame(0x88, nil, true))
	if b0, _, _, err := wsRead(br); err != nil || b0 != 0x88 {
		t.Errorf("close: answered %#x, %v", b0, err)
	}
	conn.Close()

	seen := e.allSeen()
	var msgs []seenReq
	for _, s := range seen {
		if s.path == wsMsg {
			msgs = append(msgs, s)
		}
	}
	if len(msgs) != 2 {
		t.Fatalf("server got %d messages", len(msgs))
	}
	if msgs[0].body != `{"type":"auth","access_token":"`+realWS+`","note":"`+phWS+`"}` {
		t.Errorf("first message as the server read it: %q", msgs[0].body)
	}
	if msgs[1].body != string(long) {
		t.Errorf("second message swapped: %q", msgs[1].body)
	}
	if ext := msgs[0].header.Get("Sec-WebSocket-Extensions"); ext != "" {
		t.Errorf("extensions offered upstream: %q", ext)
	}
	e.expectAccess(t, func(a access) bool { return a.Status == 101 && slices.Equal(a.Secrets, []string{"WS_KEY"}) })
}

// What the first message must be to get a swap: one masked text frame,
// first among data frames, from a client that may use the secret and
// named the host, within scope. Anything else goes out as it came.
func TestWebSocketNotSwapped(t *testing.T) {
	frag := func(conn net.Conn) {
		m := authMsg(phWS)
		conn.Write(wsFrame(0x01, m[:10], true))
		conn.Write(wsFrame(0x80, m[10:], true))
	}
	for _, tc := range []struct {
		name  string
		edit  func(s *Secret)
		path  string
		noSNI bool
		send  func(conn net.Conn)
	}{
		{name: "binary", send: func(c net.Conn) { c.Write(wsFrame(0x82, authMsg(phWS), true)) }},
		{name: "fragmented", send: frag},
		{name: "fragment holding a whole document", send: func(c net.Conn) {
			c.Write(wsFrame(0x01, authMsg(phWS), true))
			c.Write(wsFrame(0x80, []byte(" "), true))
		}},
		{name: "compressed bit", send: func(c net.Conn) { c.Write(wsFrame(0xc1, authMsg(phWS), true)) }},
		{name: "second data message", send: func(c net.Conn) {
			c.Write(wsFrame(0x81, []byte(`{"hello":1}`), true))
			c.Write(wsFrame(0x81, authMsg(phWS), true))
		}},
		{name: "not at the pointer", send: func(c net.Conn) { c.Write(wsFrame(0x81, []byte(`{"token":"`+phWS+`"}`), true)) }},
		{name: "key twice", send: func(c net.Conn) {
			c.Write(wsFrame(0x81, []byte(`{"access_token":"`+phWS+`","access_token":"x"}`), true))
		}},
		{name: "outside the scope", edit: func(s *Secret) { s.Scope = []string{"/api/websocket"} }, send: func(c net.Conn) { c.Write(wsFrame(0x81, authMsg(phWS), true)) }},
		{name: "no SNI", noSNI: true, send: func(c net.Conn) { c.Write(wsFrame(0x81, authMsg(phWS), true)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withWebSocket(t, tc.edit)
			conn, br, resp := e.wsDial(t, "/ws", tc.noSNI)
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status %d", resp.StatusCode)
			}
			tc.send(conn)
			// One echo per data message sent: the server has them all.
			for range strings.Count(tc.name, "second") + 1 {
				if _, _, _, err := wsRead(br); err != nil {
					t.Fatalf("echo: %v", err)
				}
			}
			for _, m := range e.wsMessages() {
				if strings.Contains(m, realWS) {
					t.Errorf("swapped: %q", m)
				}
			}
		})
	}
}

func TestWebSocketGates(t *testing.T) {
	t.Run("value missing", func(t *testing.T) {
		e := newTestEnv(t)
		e.withWebSocket(t, nil)
		must(t, (store.DirStore{Dir: e.storeDir}).Delete("WS_KEY"))
		e.proxy.forceReload()
		if _, _, resp := e.wsDial(t, "/ws", false); resp.StatusCode != http.StatusServiceUnavailable || e.seenCount() != 0 {
			t.Errorf("status %d, upstream hits %d; want 503 before the upgrade", resp.StatusCode, e.seenCount())
		}
	})
	t.Run("extension agreed unasked", func(t *testing.T) {
		e := newTestEnv(t)
		e.withWebSocket(t, nil)
		for _, q := range []string{"1", "empty-first"} {
			if _, _, resp := e.wsDial(t, "/ws?ext="+q, false); resp.StatusCode != http.StatusBadGateway {
				t.Errorf("ext=%s: status %d, want 502", q, resp.StatusCode)
			}
		}
	})
	t.Run("sandbox not granted", func(t *testing.T) {
		e := newTestEnv(t)
		e.withWebSocket(t, nil)
		e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
		// apiHost is intercepted for s1 (TEST_KEY), but WS_KEY isn't its:
		// through its socket, the first message goes as it came.
		conn, br := e.wsViaSocket(t, "s1")
		conn.Write(wsFrame(0x81, authMsg(phWS), true))
		if _, _, _, err := wsRead(br); err != nil {
			t.Fatal(err)
		}
		if m := e.wsMessages(); len(m) != 1 || strings.Contains(m[0], realWS) {
			t.Errorf("a sandbox not granted WS_KEY: %q", m)
		}
		if got := e.proxy.config().wsSecretsFor(e.proxy.config().sandbox("s1"), apiHost, "443", false, apiHost, mustURL("/ws")); len(got) != 0 {
			t.Errorf("armed for a sandbox not granted: %v", got)
		}
		if got := e.proxy.config().wsSecretsFor(nil, apiHost, "443", false, apiHost, mustURL("/ws")); len(got) != 1 {
			t.Errorf("not armed for the host: %v", got)
		}
		if got := e.proxy.config().wsSecretsFor(nil, apiHost, "443", true, apiHost, mustURL("/ws")); len(got) != 1 {
			t.Errorf("not armed on a captured connection: %v", got)
		}
		e.editConfig(t, func(c *Config) { c.secret("WS_KEY").ExplicitOnly = true })
		if got := e.proxy.config().wsSecretsFor(nil, apiHost, "443", true, apiHost, mustURL("/ws")); len(got) != 0 {
			t.Errorf("explicit-only, armed on a captured connection: %v", got)
		}
	})
	t.Run("explicit-only, captured", func(t *testing.T) {
		e := newTestEnv(t)
		e.withWebSocket(t, func(s *Secret) { s.ExplicitOnly = true })
		resp, raw := e.captureConnect(t, apiHost+":443", "127.0.0.1:50000")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("capture CONNECT: %d", resp.StatusCode)
		}
		conn := e.tlsTo(t, raw, apiHost)
		br, wresp := wsHandshake(t, conn, apiHost, "/ws")
		if wresp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", wresp.StatusCode)
		}
		conn.Write(wsFrame(0x81, authMsg(phWS), true))
		if _, _, _, err := wsRead(br); err != nil {
			t.Fatal(err)
		}
		if m := e.wsMessages(); len(m) != 1 || strings.Contains(m[0], realWS) {
			t.Errorf("captured, explicit-only: %q", m)
		}
	})
	t.Run("value changed after the upgrade", func(t *testing.T) {
		e := newTestEnv(t)
		e.withWebSocket(t, nil)
		conn, br, resp := e.wsDial(t, "/ws", false)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", resp.StatusCode)
		}
		const newer = "ws-REAL-NEWER-0123456789abcdefghijklmnopqrstuvwxyz"
		e.located = append(e.located, newer)
		must(t, (store.DirStore{Dir: e.storeDir}).Set("WS_KEY", newer))
		e.proxy.forceReload()
		conn.Write(wsFrame(0x81, authMsg(phWS), true))
		if _, _, _, err := wsRead(br); err != nil {
			t.Fatal(err)
		}
		if m := e.wsMessages(); len(m) != 1 || strings.Contains(m[0], realWS) || strings.Contains(m[0], newer) {
			t.Errorf("swapped after its value changed: %q", m)
		}
	})
	t.Run("sandbox denied the host after the upgrade", func(t *testing.T) {
		e := newTestEnv(t)
		e.withWebSocket(t, nil)
		e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"WS_KEY"}})
		// Granted: swapped.
		conn, br := e.wsViaSocket(t, "s1")
		conn.Write(wsFrame(0x81, authMsg(phWS), true))
		if _, _, _, err := wsRead(br); err != nil {
			t.Fatal(err)
		}
		if m := e.wsMessages(); len(m) != 1 || !strings.Contains(m[0], realWS) {
			t.Fatalf("granted sandbox: %q", m)
		}
		// Upgraded, then the host denied: the first message goes as it came.
		conn, br = e.wsViaSocket(t, "s1")
		e.editConfig(t, func(c *Config) { c.sandbox("s1").Deny = []string{apiHost} })
		conn.Write(wsFrame(0x81, authMsg(phWS), true))
		if _, _, _, err := wsRead(br); err != nil {
			t.Fatal(err)
		}
		if m := e.wsMessages(); len(m) != 2 || strings.Contains(m[1], realWS) {
			t.Errorf("swapped after the sandbox lost the host: %q", m)
		}
	})
	t.Run("revoked after the upgrade", func(t *testing.T) {
		e := newTestEnv(t)
		e.withWebSocket(t, nil)
		conn, br, resp := e.wsDial(t, "/ws", false)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", resp.StatusCode)
		}
		e.editConfig(t, func(c *Config) {
			c.Secrets = slices.DeleteFunc(c.Secrets, func(s Secret) bool { return s.Name == "WS_KEY" })
		})
		conn.Write(wsFrame(0x81, authMsg(phWS), true))
		if _, _, _, err := wsRead(br); err != nil {
			t.Fatal(err)
		}
		if m := e.wsMessages(); len(m) != 1 || strings.Contains(m[0], realWS) {
			t.Errorf("swapped after its secret was removed: %q", m)
		}
	})
	t.Run("header swap on a WebSocket", func(t *testing.T) {
		// TEST_KEY in Authorization (another length than its value): the
		// echo of the real value is scrubbed frame by frame.
		e := newTestEnv(t)
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", apiHost, ph)
		br := bufio.NewReader(conn)
		if resp, err := readResponse(br, nil); err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("%v %v", resp, err)
		}
		conn.Write(wsFrame(0x81, []byte("auth?"), true))
		want := "echo:auth? auth:Bearer " + ph + strings.Repeat("x", 70000)
		if b0, echo, _, err := wsRead(br); err != nil || b0 != 0x81 || string(echo) != want {
			t.Fatalf("echo %x %d bytes %v; want the placeholder back in a whole frame", b0, len(echo), err)
		}
		conn.Write(wsFrame(0x81, []byte("again"), true))
		if _, echo, _, err := wsRead(br); err != nil || string(echo) != "echo:again" {
			t.Fatalf("framing after the scrubbed frame: %q %v", echo, err)
		}
	})
}

func mustURL(path string) *url.URL {
	u, _ := url.Parse(path)
	return u
}

// The proxy's own frame code against odd lengths and splits: a first
// message delivered a byte at a time still swaps, and frames of each
// length form scrub to valid frames.
func TestWebSocketFraming(t *testing.T) {
	for _, n := range []int{0, 1, 125, 126, 127, 65535, 65536, 70000} {
		payload := []byte(strings.Repeat("a", n))
		var b strings.Builder
		b.Write(wsFrame(0x81, payload, true))
		f, whole := parseFrame([]byte(b.String()))
		if !whole || f.size != b.Len() || f.size-f.hdr != n || !f.masked {
			t.Errorf("len %d: %+v %v", n, f, whole)
		}
		for cut := range min(b.Len(), 20) {
			if _, whole := parseFrame([]byte(b.String()[:cut])); whole && cut < b.Len() {
				t.Errorf("len %d cut at %d: whole", n, cut)
			}
		}
	}
	// A byte at a time.
	var sink strings.Builder
	sec := &Secret{Name: "WS_KEY", Placeholder: phWS, WebSocket: []string{"/access_token"}}
	st := testWSStream(&sink, sec, realWS)
	var b strings.Builder
	b.Write(wsFrame(0x89, []byte("p"), true))
	b.Write(wsFrame(0x81, authMsg(phWS), true))
	b.Write(wsFrame(0x81, authMsg(phWS), true))
	for _, c := range []byte(b.String()) {
		if n, err := st.Write([]byte{c}); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	r := bufio.NewReader(strings.NewReader(sink.String()))
	var got []string
	for {
		_, p, _, err := wsRead(r)
		if err != nil {
			break
		}
		got = append(got, string(p))
	}
	want := []string{"p", string(authMsg(realWS)) /* note stays */, string(authMsg(phWS))}
	want[1] = `{"type":"auth","access_token":"` + realWS + `","note":"` + phWS + `"}`
	if !slices.Equal(got, want) || !slices.Equal(st.Swapped(), []string{"WS_KEY"}) {
		t.Errorf("frames %q, swapped %v", got, st.Swapped())
	}
}

type nopRWC struct{ io.Writer }

func (nopRWC) Read([]byte) (int, error) { return 0, io.EOF }
func (nopRWC) Close() error             { return nil }

func testWSStream(sink io.Writer, sec *Secret, val string) *wsStream {
	return newWSStream(nopRWC{sink}, []*Secret{sec}, map[*Secret]string{sec: val}, nil, func(string) {},
		func() map[string]armedWS { return map[string]armedWS{sec.Name: {sec, val}} })
}

// What the client side leaves alone: anything but one masked text frame
// whose value fits.
func TestWebSocketFirstFrameKinds(t *testing.T) {
	sec := &Secret{Name: "WS_KEY", Placeholder: phWS, WebSocket: []string{"/access_token"}}
	frameOf := func(b0 byte, p []byte, masked bool) string {
		var b strings.Builder
		b.Write(wsFrame(b0, p, masked))
		return b.String()
	}
	defer func(old int) { wsMaxFirst = old }(wsMaxFirst)
	for name, tc := range map[string]struct {
		in, val string
	}{
		"unmasked":          {frameOf(0x81, authMsg(phWS), false), realWS},
		"not final":         {frameOf(0x01, authMsg(phWS), true), realWS},
		"over the cap":      {frameOf(0x81, append(authMsg(phWS), strings.Repeat(" ", 64)...), true), realWS},
		"value not UTF-8":   {frameOf(0x81, authMsg(phWS), true), "ws-\xff\xfe"},
		"compressed (RSV1)": {frameOf(0xc1, authMsg(phWS), true), realWS},
		"binary":            {frameOf(0x82, authMsg(phWS), true), realWS},
	} {
		wsMaxFirst = 1 << 20
		if name == "over the cap" {
			wsMaxFirst = 64
		}
		var sink strings.Builder
		st := testWSStream(&sink, sec, tc.val)
		if _, err := st.Write([]byte(tc.in)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if sink.String() != tc.in || len(st.Swapped()) != 0 {
			t.Errorf("%s: changed (%v)", name, st.Swapped())
		}
	}
}

// What the server side can't be read through ends the connection.
func TestWebSocketScrubReader(t *testing.T) {
	pairs := swap{secret: &Secret{Name: "WS_KEY", Placeholder: phWS}}.scrubPairs(realWS)
	read := func(in string) (string, error) {
		r := &wsScrubReader{src: strings.NewReader(in), pairs: pairs, warn: func(string) {}}
		b, err := io.ReadAll(r)
		return string(b), err
	}
	frameOf := func(b0 byte, p string, masked bool) string {
		var b strings.Builder
		b.Write(wsFrame(b0, []byte(p), masked))
		return b.String()
	}
	// Each length form, scrubbed back to a whole frame.
	for _, n := range []int{100, 65535 - len(realWS), 65536 - len(phWS), 70000} {
		got, err := read(frameOf(0x81, realWS+strings.Repeat("a", n), false))
		_, p, _, rerr := wsRead(bufio.NewReader(strings.NewReader(got)))
		if err != nil || rerr != nil || string(p) != phWS+strings.Repeat("a", n) {
			t.Errorf("pad %d: %v %v, %d bytes", n, err, rerr, len(p))
		}
	}
	defer func(old int) { wsMaxScrub = old }(wsMaxScrub)
	wsMaxScrub = 1000
	for name, in := range map[string]string{
		"over the cap": frameOf(0x81, strings.Repeat("a", 1001), false) + frameOf(0x81, realWS, false),
		"masked":       frameOf(0x81, "x", true) + frameOf(0x81, realWS, false),
	} {
		got, err := read(in)
		if !errors.Is(err, errWSScrub) || strings.Contains(got, realWS) {
			t.Errorf("%s: %v, %q", name, err, got)
		}
	}
	// A real value shorter than its placeholder: a ping that fits as it
	// came wouldn't once scrubbed.
	short := "ws-REAL-short-0123"
	r := &wsScrubReader{
		src:   strings.NewReader(frameOf(0x89, short+strings.Repeat("a", 125-len(short)), false)),
		pairs: swap{secret: &Secret{Name: "WS_KEY", Placeholder: phWS}}.scrubPairs(short), warn: func(string) {},
	}
	if got, err := io.ReadAll(r); !errors.Is(err, errWSScrub) || strings.Contains(string(got), short) {
		t.Errorf("control frame too long once scrubbed: %v, %q", err, got)
	}
	// A stream cut inside a frame: what's left is scrubbed too.
	cut := frameOf(0x81, "pad "+realWS+strings.Repeat("a", 50), false)
	if got, _ := read(cut[:len(cut)-10]); strings.Contains(got, realWS) {
		t.Errorf("cut frame: %q", got)
	}
}

// wsViaSocket upgrades to a WebSocket on apiHost through a sandbox's
// socket.
func (e *testEnv) wsViaSocket(t *testing.T, sandbox string) (net.Conn, *bufio.Reader) {
	t.Helper()
	raw, err := net.Dial("unix", e.sandboxSocket(t, sandbox))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	fmt.Fprintf(raw, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", apiHost, apiHost)
	rbr := bufio.NewReader(raw)
	if resp, err := readResponse(rbr, nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	conn := e.tlsTo(t, &bufferedConn{Conn: raw, r: rbr}, apiHost)
	br, resp := wsHandshake(t, conn, apiHost, "/ws")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	return conn, br
}

// An upgrade is Connection naming "upgrade" and Upgrade naming websocket,
// as the reverse proxy decides it.
func TestIsWebSocket(t *testing.T) {
	for _, tc := range []struct {
		conn, upgrade string
		want          bool
	}{
		{"Upgrade", "websocket", true},
		{"keep-alive, Upgrade", "WebSocket", true},
		{"upgrade", " websocket ", true},
		{"", "websocket", false},
		{"keep-alive", "websocket", false},
		{"Upgrade", "h2c", false},
	} {
		h := http.Header{"Upgrade": {tc.upgrade}}
		if tc.conn != "" {
			h.Set("Connection", tc.conn)
		}
		if got := isWebSocket(h); got != tc.want {
			t.Errorf("Connection %q, Upgrade %q: %v", tc.conn, tc.upgrade, got)
		}
	}
}

// websocket_every: every plain text message is read, whatever comes
// between them (pings, binary, fragmented or oversized messages, which
// go as they came), in writes of any size.
func TestWebSocketEveryMessage(t *testing.T) {
	every := &Secret{Name: "WS_KEY", Placeholder: phWS, WebSocket: []string{"/access_token"}, WebSocketEvery: true}
	once := &Secret{Name: "WS_ONCE", Placeholder: "ph-once-0000000000000000", WebSocket: []string{"/once"}}
	vals := map[*Secret]string{every: realWS, once: "real-once"}
	frame := func(b0 byte, p string) []byte {
		var b bytes.Buffer
		b.Write(wsFrame(b0, []byte(p), true))
		return b.Bytes()
	}
	msg := func(tok string) string {
		return `{"type":"auth","access_token":"` + tok + `","once":"ph-once-0000000000000000"}`
	}
	defer func(old int) { wsMaxFirst = old }(wsMaxFirst)
	wsMaxFirst = 256
	big := strings.Repeat("y", 300) + phWS
	in := slices.Concat(
		frame(0x81, msg(phWS)),
		frame(0x89, "ping"),
		frame(0x82, msg(phWS)),          // binary: as it came
		frame(0x01, `{"access_token":`), // fragmented: as it came
		frame(0x80, `"`+phWS+`"}`),
		frame(0x81, big), // over the cap: as it came
		frame(0x81, msg(phWS)),
	)
	for _, step := range []int{len(in), 1, 7} {
		var sink bytes.Buffer
		var warns []string
		st := newWSStream(nopRWC{&sink}, []*Secret{every, once}, vals, nil, func(r string) { warns = append(warns, r) },
			func() map[string]armedWS {
				return map[string]armedWS{every.Name: {every, realWS}, once.Name: {once, "real-once"}}
			})
		for i := 0; i < len(in); i += step {
			if _, err := st.Write(in[i:min(i+step, len(in))]); err != nil {
				t.Fatal(err)
			}
		}
		r := bufio.NewReader(&sink)
		var got []string
		for {
			b0, p, _, err := wsRead(r)
			if err != nil {
				break
			}
			got = append(got, fmt.Sprintf("%x:%s", b0, p))
		}
		want := []string{
			"81:" + `{"type":"auth","access_token":"` + realWS + `","once":"real-once"}`, // the first: both
			"89:ping",
			"82:" + msg(phWS),
			"1:" + `{"access_token":`,
			"80:" + `"` + phWS + `"}`,
			"81:" + big,
			"81:" + `{"type":"auth","access_token":"` + realWS + `","once":"ph-once-0000000000000000"}`, // later: only websocket_every's
		}
		if !slices.Equal(got, want) {
			t.Errorf("writes of %d: got\n%q\nwant\n%q", step, got, want)
		}
		if s := st.Swapped(); !slices.Contains(s, "WS_KEY") || !slices.Contains(s, "WS_ONCE") {
			t.Errorf("swapped: %v", s)
		}
	}
}

// Without websocket_every, a later message is never read.
func TestWebSocketFirstOnly(t *testing.T) {
	sec := &Secret{Name: "WS_KEY", Placeholder: phWS, WebSocket: []string{"/access_token"}}
	var in, sink bytes.Buffer
	in.Write(wsFrame(0x81, authMsg(phWS), true))
	in.Write(wsFrame(0x81, authMsg(phWS), true))
	st := testWSStream(&sink, sec, realWS)
	if _, err := st.Write(in.Bytes()); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(&sink)
	_, first, _, err := wsRead(r)
	must(t, err)
	_, second, _, err := wsRead(r)
	must(t, err)
	if !strings.Contains(string(first), realWS) || strings.Contains(string(second), realWS) {
		t.Errorf("first %q, second %q", first, second)
	}
}

func TestWebSocketEveryNeedsPointers(t *testing.T) {
	if err := (&Secret{Name: "K", Placeholder: "p", Hosts: []string{"a.example"}, WebSocketEvery: true}).validateLocations(); err == nil {
		t.Error("websocket_every without websocket accepted")
	}
}

// A text frame inside an open fragmented message is a protocol error a
// lenient server might join to it: never swapped. A revoked first-only
// secret's placeholder in a later message warns nothing.
func TestWebSocketEveryFragmentAndWarnings(t *testing.T) {
	every := &Secret{Name: "WS_KEY", Placeholder: phWS, WebSocket: []string{"/access_token"}, WebSocketEvery: true}
	once := &Secret{Name: "WS_ONCE", Placeholder: "ph-once-0000000000000000", WebSocket: []string{"/once"}}
	frame := func(b0 byte, p string) []byte {
		var b bytes.Buffer
		b.Write(wsFrame(b0, []byte(p), true))
		return b.Bytes()
	}
	inner := `{"access_token":"` + phWS + `"}`
	in := slices.Concat(
		frame(0x81, `{"hello":1}`),
		frame(0x01, `{"type":"chat","text":`),
		frame(0x81, inner), // inside the open message
		frame(0x80, `}`),
		frame(0x81, `{"once":"ph-once-0000000000000000"}`),
		frame(0x81, inner), // the fragment closed: swapped
	)
	var sink bytes.Buffer
	var warns []string
	armed := map[string]armedWS{every.Name: {every, realWS}} // WS_ONCE revoked
	st := newWSStream(nopRWC{&sink}, []*Secret{every, once}, map[*Secret]string{every: realWS, once: "real-once"}, nil,
		func(r string) { warns = append(warns, r) }, func() map[string]armedWS { return armed })
	if _, err := st.Write(in); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(&sink)
	var got []string
	for {
		_, p, _, err := wsRead(r)
		if err != nil {
			break
		}
		got = append(got, string(p))
	}
	want := []string{`{"hello":1}`, `{"type":"chat","text":`, inner, `}`, `{"once":"ph-once-0000000000000000"}`, `{"access_token":"` + realWS + `"}`}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	for _, w := range warns {
		if strings.Contains(w, "WS_ONCE") {
			t.Errorf("warned about a first-only secret in a later message: %q", w)
		}
	}
}
