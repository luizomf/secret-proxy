package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Response header names as the upstream wrote them. Go reads a
// response's names into canonical form (x-amz-meta-sha256 becomes
// X-Amz-Meta-Sha256), and clients that read a name case for case (boto3's
// user metadata keys) then find another key than direct. So the proxy
// writes each name back to an HTTP/1.1 client as the upstream spelled it:
//
//   - An HTTP/1.1 upstream's bytes are read as they arrive (headConn) and
//     its final head's names kept, once they match the response Go parsed.
//   - An HTTP/2 upstream sent every name in lowercase (RFC 9113 requires
//     it), so lowercase is its spelling.
//   - The names Go's own server reads to frame a response (serverReads)
//     stay canonical: in another case it wouldn't see them. So do the
//     proxy's own (ownHeaders).
//   - A name holding a real value never gets this far: scrubHeader drops
//     it, in any case, before the rename (scrubWriter wraps the
//     spellingWriter), and the rename skips a name the scrub would change.
//
// An HTTP/2 client gets every name in lowercase from Go's server anyway.

// serverReads are the response headers net/http's HTTP/1 server looks up
// by their canonical name to frame a response, and the hop-by-hop ones.
var serverReads = map[string]bool{
	"Connection": true, "Content-Length": true, "Transfer-Encoding": true, "Content-Type": true,
	"Content-Encoding": true, "Date": true, "Trailer": true, "Keep-Alive": true, "Upgrade": true,
}

// ownHeaders are response headers the proxy writes itself.
var ownHeaders = map[string]bool{hintHeader: true, "Proxy-Status": true}

// maxRawHead bounds the head bytes a headConn keeps: past it, Go's names.
const maxRawHead = 1 << 20

// spelling carries the upstream's names from the round trip to the
// response writer: canonical name -> as sent.
type spelling struct {
	mu    sync.Mutex
	names map[string]string
	pairs *[]pair // the real values scrubbed from the response; nil: none
}

type spellingKey struct{}

func (s *spelling) set(names map[string]string) {
	s.mu.Lock()
	s.names = names
	s.mu.Unlock()
}

// apply writes h's names as the upstream spelled them.
func (s *spelling) apply(h http.Header) {
	s.mu.Lock()
	names := s.names
	s.mu.Unlock()
	var pairs []pair
	if s.pairs != nil {
		pairs = *s.pairs
	}
	for _, k := range slices.Collect(maps.Keys(h)) {
		to := names[k]
		if to == "" || to == k || serverReads[k] || ownHeaders[k] || strings.HasPrefix(k, http.TrailerPrefix) ||
			nameHolds(to, pairs) {
			continue
		}
		if _, clash := h[to]; clash {
			continue
		}
		h[to] = h[k]
		delete(h, k)
	}
}

// keepSpelling readies one forwarded request: rp's transport (see
// spellingTransport) fills in the upstream's names, and the writer it
// returns writes them. Only for an HTTP/1 client. pairs points at the
// real values the response is scrubbed of, as the handler grows them
// (nil: none).
func keepSpelling(w http.ResponseWriter, r *http.Request, pairs *[]pair) (http.ResponseWriter, *http.Request) {
	if r.ProtoMajor != 1 {
		return w, r
	}
	s := &spelling{pairs: pairs}
	return &spellingWriter{ResponseWriter: w, s: s}, r.WithContext(context.WithValue(r.Context(), spellingKey{}, s))
}

// spellingWriter renames the final response's headers as it writes them.
type spellingWriter struct {
	http.ResponseWriter
	s    *spelling
	done bool
}

func (w *spellingWriter) WriteHeader(code int) {
	if code >= 200 && !w.done {
		w.done = true
		w.s.apply(w.Header())
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *spellingWriter) Write(b []byte) (int, error) {
	if !w.done {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (w *spellingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// spellingTransport records the upstream's header names for a request
// keepSpelling readied.
type spellingTransport struct{ t http.RoundTripper }

func (st spellingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if isWebSocket(req.Header) {
		// Go's own test for a request that needs HTTP/1: its dial offers
		// no ALPN (as Go's own TLS dial), and Go pools such connections
		// apart from the host's others.
		req = req.WithContext(context.WithValue(req.Context(), onlyH1Key{}, true))
	}
	s, _ := req.Context().Value(spellingKey{}).(*spelling)
	if s == nil {
		return st.t.RoundTrip(req)
	}
	var hc *headCapture
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		// Before the request goes out: what the conn reads from here on
		// is this request's answer (HTTP/1 sends one at a time). The
		// capture is this request's own: a bodyless answer frees the conn
		// before RoundTrip returns, and the next request arms it anew.
		if c, ok := i.Conn.(headKeeper); ok {
			hc = c.arm()
		}
	}}
	resp, err := st.t.RoundTrip(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		return resp, err
	}
	switch {
	case resp.ProtoMajor == 2:
		names := map[string]string{}
		for k := range resp.Header {
			names[k] = strings.ToLower(k)
		}
		s.set(names)
	case hc != nil:
		if h := hc.take(); h != nil && h.matches(resp) {
			s.set(h.names)
		}
	}
	return resp, nil
}

// onlyH1Key marks a request whose connection must be HTTP/1.1 (a
// WebSocket handshake); the dial context carries the request's values.
type onlyH1Key struct{}

// rawHead is an HTTP/1 response head as it came: its status and the
// spelling of each name (canonical -> as sent; canonical when one name
// came in two spellings).
type rawHead struct {
	status int
	names  map[string]string
}

// matches: h is resp's head. Go keeps every name but Transfer-Encoding
// (and a Content-Length beside it), so each of resp's is in h.
func (h *rawHead) matches(resp *http.Response) bool {
	if h.status != resp.StatusCode {
		return false
	}
	for k := range resp.Header {
		if _, ok := h.names[k]; !ok {
			return false
		}
	}
	return true
}

// headKeeper is a headConn, bare or under TLS.
type headKeeper interface {
	arm() *headCapture
}

// headCapture is one request's response head, as its headConn read it.
type headCapture struct {
	mu  *sync.Mutex // its headConn's
	got *rawHead
}

// take is the final head read for this request, or nil.
func (c *headCapture) take() *rawHead {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.got
}

// headConn is an HTTP/1 upstream connection that keeps the head of the
// response to the request in flight, as read off the wire.
type headConn struct {
	net.Conn
	mu      sync.Mutex
	cur     *headCapture // armed: the request in flight's; nil: not keeping
	buf     []byte
	scanned int // buf's bytes before the line cutHead goes on from
}

// tlsHeadConn is a headConn over TLS: the transport reads its state
// (ConnectionState, HandshakeContext) from the *tls.Conn.
type tlsHeadConn struct {
	*tls.Conn
	*headConn
}

func (c *tlsHeadConn) Read(b []byte) (int, error) { return c.headConn.Read(b) }

// newHeadConn wraps c; reads and writes go to c.
func newHeadConn(c net.Conn) *headConn { return &headConn{Conn: c} }

func (c *headConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.feed(b[:n])
	}
	return n, err
}

// arm starts keeping what is read, for the next response: the request
// about to go out's, into the capture it returns.
func (c *headConn) arm() *headCapture {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cur, c.buf, c.scanned = &headCapture{mu: &c.mu}, nil, 0
	return c.cur
}

// stop ends keeping, and lets the buffer go: a pooled connection holds
// none.
func (c *headConn) stop() { c.cur, c.buf, c.scanned = nil, nil, 0 }

func (c *headConn) feed(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur == nil {
		return
	}
	c.buf = append(c.buf, p...)
	for {
		head, rest, next, ok := cutHead(c.buf, c.scanned)
		if !ok {
			c.scanned = next
			if len(c.buf) > maxRawHead {
				c.stop()
			}
			return
		}
		h := parseRawHead(head)
		if h == nil {
			c.stop()
			return
		}
		if h.status >= 100 && h.status < 200 && h.status != http.StatusSwitchingProtocols {
			c.buf, c.scanned = append(c.buf[:0], rest...), 0 // a 1xx: the final head follows
			continue
		}
		c.cur.got = h
		c.stop()
		return
	}
}

// cutHead splits b after a head's blank line (CRLF or a bare LF, as Go
// reads them), looking from from, the start of a line. Not there yet,
// next is where to go on once more is read.
func cutHead(b []byte, from int) (head, rest []byte, next int, ok bool) {
	for i := from; ; {
		j := bytes.IndexByte(b[i:], '\n')
		if j < 0 {
			return nil, nil, i, false
		}
		if line := bytes.TrimSuffix(b[i:i+j], []byte("\r")); len(line) == 0 {
			return b[:i], b[i+j+1:], 0, true
		}
		i += j + 1
	}
}

// parseRawHead reads a status line and header lines; nil if it isn't one.
func parseRawHead(head []byte) *rawHead {
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	proto, rest, _ := strings.Cut(lines[0], " ")
	code, _, _ := strings.Cut(rest, " ")
	status, err := strconv.Atoi(code)
	if !strings.HasPrefix(proto, "HTTP/1.") || len(code) != 3 || err != nil {
		return nil
	}
	h := &rawHead{status: status, names: map[string]string{}}
	for _, l := range lines[1:] {
		if l == "" || l[0] == ' ' || l[0] == '\t' { // a folded line goes on the one before
			continue
		}
		name, _, ok := strings.Cut(l, ":")
		if !ok || !isToken(name) {
			return nil
		}
		k := textproto.CanonicalMIMEHeaderKey(name)
		if was, seen := h.names[k]; seen && was != name {
			name = k
		}
		h.names[k] = name
	}
	return h
}

// keepingHeadDial is t's TLS dial (dialTLSKeepingHead). It reads t's
// own fields, so a copy of t (Clone) needs its own: Clone copies this
// func, still bound to t.
func keepingHeadDial(t *http.Transport) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialTLSKeepingHead(ctx, t, network, addr)
	}
}

// dialTLSKeepingHead is the upstream transports' TLS dial: t's own dial,
// then the handshake Go's transport would make, from t's TLS config as
// it is now, and an HTTP/1 connection wrapped to keep its response
// heads. An HTTP/2 one goes as it is: the transport speaks HTTP/2 only
// on a bare *tls.Conn.
func dialTLSKeepingHead(ctx context.Context, t *http.Transport, network, addr string) (net.Conn, error) {
	raw, err := t.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if hc, ok := raw.(*headConn); ok {
		raw = hc.Conn // the heads are read above TLS
	}
	cfg := t.TLSClientConfig.Clone()
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		cfg.ServerName = host
	}
	if only, _ := ctx.Value(onlyH1Key{}).(bool); only {
		cfg.NextProtos = nil // as Go's transport: no ALPN, so HTTP/1.1
	}
	tc := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, upstreamTLSTimeout)
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		raw.Close()
		if ctx.Err() == nil && hctx.Err() != nil {
			return nil, tlsHandshakeTimeoutError{}
		}
		return nil, err
	}
	if tc.ConnectionState().NegotiatedProtocol == "h2" {
		return tc, nil
	}
	return &tlsHeadConn{Conn: tc, headConn: newHeadConn(tc)}, nil
}

// tlsHandshakeTimeoutError is what Go's transport says when the handshake
// outlasts TLSHandshakeTimeout (classify reads it as a connect timeout).
type tlsHandshakeTimeoutError struct{}

func (tlsHandshakeTimeoutError) Error() string   { return "net/http: TLS handshake timeout" }
func (tlsHandshakeTimeoutError) Timeout() bool   { return true }
func (tlsHandshakeTimeoutError) Temporary() bool { return true }
