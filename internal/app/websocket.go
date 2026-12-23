package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// WebSocket first message: APIs that authenticate after the upgrade
// (Home Assistant's {"type":"auth","access_token":...}, a gateway's
// identify) take the secret in the first message the client sends. A
// binding's "websocket" lists JSON pointers into that message; the proxy
// swaps the placeholder there, whole, like a JSON body field, and leaves
// it as it is anywhere else (servers echo messages). Only the first data
// message (every one with "websocket_every": a re-auth mid-stream), and
// only one text frame (FIN set, no extension bits): a binary, fragmented
// or compressed message goes out unswapped. The upgrade
// request offers no extensions upstream (no permessage-deflate), so both
// directions stay plain for the swap and the response scrub.

// isWebSocket reports whether a request (or a 101) upgrades to
// WebSocket: Connection names "upgrade" and Upgrade is websocket, as the
// reverse proxy itself decides it's an upgrade.
func isWebSocket(h http.Header) bool {
	upgrade := false
	for _, v := range h.Values("Connection") {
		for tok := range strings.SplitSeq(v, ",") {
			upgrade = upgrade || strings.EqualFold(strings.TrimSpace(tok), "upgrade")
		}
	}
	return upgrade && strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket")
}

// errWSScrub ends a WebSocket the response scrub can't follow: a server
// frame over wsMaxScrub, a masked one, or a control frame a scrub would
// make too long. Its bytes never reach the client.
var errWSScrub = errors.New("websocket: a server frame the scrub can't read")

// wsSecretsFor are the secrets whose placeholder the client's messages on
// a WebSocket to host:port may carry (the first; every one with
// websocket_every): bound there, usable by the client,
// path in scope, and not explicit-only on a captured connection. With no
// SNI naming the host there are none (as with every swap).
func (c *Config) wsSecretsFor(sb *Sandbox, host, port string, captured bool, sni string, u *url.URL) []*Secret {
	if sni != host && net.ParseIP(host) == nil {
		return nil
	}
	var out []*Secret
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if len(s.WebSocket) > 0 && sb.mayUse(s) && s.boundTo(host, port) && s.inScope(u.EscapedPath()) && !(captured && s.ExplicitOnly) {
			out = append(out, s)
		}
	}
	return out
}

// wsMaxFirst caps a client message the proxy holds to inspect; a longer
// one goes out unswapped. wsMaxScrub caps a server frame it
// holds to scrub; a longer one ends the connection (errWSScrub).
var (
	wsMaxFirst = 1 << 20
	wsMaxScrub = 16 << 20
)

// wsStream is the upstream side of an upgraded WebSocket: writes (client
// to server) get the first data message's swap (every text message's for
// websocket_every secrets), reads (server to client)
// are scrubbed frame by frame, each frame's length rewritten.
type wsStream struct {
	up    io.ReadWriteCloser
	swaps []*Secret
	vals  map[*Secret]string
	warn  func(reason string) // a message or frame left as it came
	// recheck is the policy when a message to swap arrives (the socket
	// may outlive an edit): each secret still armed, with its value now.
	recheck func() map[string]armedWS

	mu       sync.Mutex
	pending  []byte // client bytes held until a text frame is whole
	skip     int    // bytes left of a frame that goes as it came
	frag     bool   // a fragmented message is open (its continuations to come)
	every    bool   // a secret has websocket_every: every message is read
	seenData bool   // the first data message went
	through  bool   // nothing more to read: client bytes pass as they come
	swapped  []string

	scrub *wsScrubReader
}

// armedWS is a secret a WebSocket's client messages may carry, as of now.
type armedWS struct {
	s *Secret
	v string
}

func newWSStream(up io.ReadWriteCloser, swaps []*Secret, vals map[*Secret]string, pairs []pair, warn func(string), recheck func() map[string]armedWS) *wsStream {
	s := &wsStream{up: up, swaps: swaps, vals: vals, warn: warn, recheck: recheck}
	for _, sec := range swaps {
		s.every = s.every || sec.WebSocketEvery
	}
	s.scrub = &wsScrubReader{src: up, pairs: pairs, warn: warn}
	if len(swaps) == 0 {
		s.through = true
	}
	return s
}

func (s *wsStream) Read(p []byte) (int, error) { return s.scrub.Read(p) }
func (s *wsStream) Close() error               { return s.up.Close() }

// Swapped names the secrets the messages carried.
func (s *wsStream) Swapped() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.swapped)
}

func (s *wsStream) Write(p []byte) (int, error) { //nolint:gocognit // one WebSocket frame per pass; skip, frag, seenData and through are one state machine, read only together
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.through {
		return s.up.Write(p)
	}
	s.pending = append(s.pending, p...)
	var out []byte
frames:
	for !s.through && len(s.pending) > 0 {
		if s.skip > 0 { // the rest of a frame that goes as it came
			n := min(s.skip, len(s.pending))
			out = append(out, s.pending[:n]...)
			s.pending, s.skip = s.pending[n:], s.skip-n
			continue
		}
		f, whole := parseFrame(s.pending)
		if f.hdr == 0 {
			break // its header isn't all here yet
		}
		if f.size < 0 {
			s.warn(s.which() + " over the inspection cap")
			s.through = true
			break
		}
		// A text frame inside an open fragmented message is a protocol
		// error a lenient server might join to the message: never plain.
		plain := f.opcode == 1 && f.fin && f.rsv == 0 && f.masked && f.size-f.hdr <= wsMaxFirst && !s.frag
		switch {
		case f.opcode >= 8:
		case f.opcode == 0: // a continuation: its FIN ends the message
			s.frag = s.frag && !f.fin
		case !s.frag: // a new message; one opened inside stays open
			s.frag = !f.fin
		}
		switch {
		case f.opcode >= 8 && f.size-f.hdr > 125:
			// Invalid (RFC 6455 5.5): the server will close; read no further.
			s.warn("a control frame over 125 bytes")
			s.through = true
		case f.opcode >= 8: // control frames go as they are, between messages
			s.skip = f.size
		case !plain:
			switch {
			case s.seenData && f.opcode == 1:
				s.warn("a later message isn't one plain text frame of 1 MiB at most; left as it came")
			case !s.seenData && f.size-f.hdr > wsMaxFirst:
				s.warn("first message over the inspection cap")
			case !s.seenData:
				s.warn("first message isn't one plain text frame")
			}
			s.seenData = true
			s.skip = f.size
			s.through = !s.every
		case !whole:
			break frames // a text frame the swap may read: held until whole
		default:
			if frame, names := s.swapMsg(f, !s.seenData); names != nil {
				out = append(out, frame...)
				for _, n := range names {
					if !slices.Contains(s.swapped, n) {
						s.swapped = append(s.swapped, n)
					}
				}
			} else {
				out = append(out, s.pending[:f.size]...)
			}
			s.pending = s.pending[f.size:]
			s.seenData = true
			s.through = !s.every
		}
	}
	if s.through {
		out = append(out, s.pending...)
		s.pending = nil
	}
	if len(out) > 0 {
		if _, err := s.up.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// which names the message at hand in a warning.
func (s *wsStream) which() string {
	if s.seenData {
		return "a later message"
	}
	return "first message"
}

// swapMsg rewrites the text frame f (whole in s.pending): each armed
// secret's placeholder at its pointers, the frame masked again with its
// own key. After the first message only secrets with websocket_every
// are armed. nil: nothing to swap; the frame goes as it came.
func (s *wsStream) swapMsg(f frame, first bool) ([]byte, []string) {
	payload := slices.Clone(s.pending[f.hdr:f.size])
	mask(payload, f.key)
	// Which secrets this message may carry: all on the first, only
	// websocket_every's after it. None of their placeholders: nothing to
	// recheck (that may reach the store).
	var cands []*Secret
	for _, sec := range s.swaps {
		if (first || sec.WebSocketEvery) && strings.Contains(string(payload), sec.Placeholder) {
			cands = append(cands, sec)
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	// Only what is still armed now, with the value the scrub was armed
	// with at the upgrade (a revoked grant or a new value: no swap).
	now := s.recheck()
	vals := map[*Secret]string{}
	var sws []swap
	warned := false
	for _, old := range cands {
		cur, ok := now[old.Name]
		if ok && !first && !cur.s.WebSocketEvery {
			continue // websocket_every turned off since the upgrade
		}
		if !ok || cur.v != s.vals[old] {
			s.warn(old.Name + " revoked or changed since the upgrade; " + s.which() + " left as it came")
			continue
		}
		vals[cur.s] = cur.v
		found, unread := findJSON(bytes.NewReader(payload), cur.s.WebSocket, cur.s.Placeholder)
		if unread != "" && !warned {
			// A fixed token: the message's own text never goes in a warning.
			s.warn(s.which() + " left as it came: " + unread)
			warned = true
		}
		for _, st := range found {
			sws = append(sws, swap{secret: cur.s, part: partBody, site: st})
		}
	}
	if len(sws) == 0 {
		return nil, nil
	}
	var names []string
	for _, sw := range sws {
		if !utf8.ValidString(vals[sw.secret]) {
			s.warn(sw.secret.Name + " value isn't valid UTF-8; " + s.which() + " left as it came")
			return nil, nil
		}
		if !slices.Contains(names, sw.secret.Name) {
			names = append(names, sw.secret.Name)
		}
	}
	v, err := splice(string(payload), sws, func(sec *Secret) string { return vals[sec] })
	if err != nil {
		return nil, nil
	}
	out := []byte(v)
	mask(out, f.key)
	return append(frameHeader(f.b0, true, f.key, len(out)), out...), names
}

// frame is a parsed WebSocket frame header: hdr is its length (0 while
// incomplete), size header plus payload (-1 for a length past 1 TiB).
type frame struct {
	b0, opcode, rsv byte
	fin, masked     bool
	key             [4]byte
	hdr, size       int
}

// parseFrame reads a frame's header from b, and reports whether the whole
// frame is there.
func parseFrame(b []byte) (frame, bool) {
	if len(b) < 2 {
		return frame{}, false
	}
	f := frame{b0: b[0], opcode: b[0] & 0x0f, rsv: b[0] & 0x70, fin: b[0]&0x80 != 0, masked: b[1]&0x80 != 0}
	n, i := uint64(b[1]&0x7f), 2
	switch n {
	case 126:
		if len(b) < 4 {
			return f, false
		}
		n, i = uint64(binary.BigEndian.Uint16(b[2:])), 4
	case 127:
		if len(b) < 10 {
			return f, false
		}
		n, i = binary.BigEndian.Uint64(b[2:]), 10
	}
	if f.masked {
		if len(b) < i+4 {
			return f, false
		}
		copy(f.key[:], b[i:i+4])
		i += 4
	}
	f.hdr, f.size = i, -1
	if n > 1<<40 {
		return f, false
	}
	f.size = i + int(n)
	return f, len(b) >= f.size
}

// frameHeader writes a frame header: b0 (FIN, RSV, opcode) as given, the
// length in its shortest form, the mask key when masked.
func frameHeader(b0 byte, masked bool, key [4]byte, n int) []byte {
	h := []byte{b0, 0}
	switch {
	case n < 126:
		h[1] = byte(n) //nolint:gosec // G115: n < 126 in this case
	case n < 1<<16:
		h[1] = 126
		h = binary.BigEndian.AppendUint16(h, uint16(n))
	default:
		h[1] = 127
		h = binary.BigEndian.AppendUint64(h, uint64(n))
	}
	if masked {
		h[1] |= 0x80
		h = append(h, key[:]...)
	}
	return h
}

func mask(b []byte, key [4]byte) {
	for i := range b {
		b[i] ^= key[i%4]
	}
}

// wsScrubReader scrubs server frames (unmasked): each frame is held
// whole, its real values replaced, its length written again, so a
// placeholder of another length leaves the framing intact. A frame over
// wsMaxScrub, a masked one (a protocol error), or a control frame the
// scrub would take past 125 bytes ends the connection (errWSScrub):
// passing it unread could pass a real value. A value split across two
// frames isn't scrubbed. Without pairs it only passes bytes on.
type wsScrubReader struct {
	src   io.Reader
	pairs []pair
	warn  func(string)
	buf   []byte // read, not yet a whole frame
	out   []byte // ready to hand out
	chunk []byte // read buffer, reused
	err   error
}

func (r *wsScrubReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if len(r.pairs) == 0 {
			if len(r.buf) > 0 {
				r.out, r.buf = r.buf, nil
				break
			}
			if r.err != nil {
				return 0, r.err
			}
			return r.src.Read(p)
		}
		f, whole := parseFrame(r.buf)
		switch {
		case f.hdr > 0 && (f.masked || f.size < 0 || f.size-f.hdr > wsMaxScrub):
			r.warn("server frame masked, or over the scrub's cap: connection closed")
			r.buf, r.err = nil, errWSScrub
			return 0, errWSScrub
		case whole:
			payload := scrubString(string(r.buf[f.hdr:f.size]), r.pairs)
			if f.opcode >= 8 && len(payload) > 125 {
				r.warn("server control frame too long once scrubbed: connection closed")
				r.buf, r.err = nil, errWSScrub
				return 0, errWSScrub
			}
			r.out = append(frameHeader(f.b0, false, [4]byte{}, len(payload)), payload...)
			r.buf = r.buf[f.size:]
			continue
		case r.err != nil:
			// The stream ended inside a frame: what's left, scrubbed as
			// bytes (the client sees a cut frame either way).
			if len(r.buf) == 0 {
				return 0, r.err
			}
			r.out, r.buf = []byte(scrubString(string(r.buf), r.pairs)), nil
			continue
		}
		if r.chunk == nil {
			r.chunk = make([]byte, 32*1024)
		}
		n, err := r.src.Read(r.chunk)
		r.buf = append(r.buf, r.chunk[:n]...)
		r.err = err
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}
