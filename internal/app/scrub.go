package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// pair maps a real value (old) back to what the client sent (new).
type pair struct{ old, new string }

func scrubString(s string, pairs []pair) string {
	for _, p := range pairs {
		s = strings.ReplaceAll(s, p.old, p.new)
	}
	return s
}

// scrubHeader scrubs h's values, and drops a header whose name holds a
// real value in any case: Go changes a name's case (canonical form), and
// the name may go out as the upstream wrote it (headcase.go). Not one the
// server reads to frame the answer (serverReads): its name is fixed text,
// never renamed, and dropping Content-Encoding for a value like
// "encoding" would let a body the scrub can't read through.
func scrubHeader(h http.Header, pairs []pair) {
	for k, vs := range h {
		if !serverReads[k] && nameHolds(k, pairs) {
			delete(h, k)
			continue
		}
		for i, v := range vs {
			vs[i] = scrubString(v, pairs)
		}
		h[k] = vs
	}
}

// nameHolds: the header name k holds one of pairs' real values, in any
// case.
func nameHolds(k string, pairs []pair) bool {
	lk := strings.ToLower(k)
	for _, p := range pairs {
		if p.old != "" && strings.Contains(lk, strings.ToLower(p.old)) {
			return true
		}
	}
	return false
}

// scrubReader replaces real values with placeholders in a streamed body.
// It holds back only a tail that could be the start of a real value, so a
// value split across reads is still caught and streams (SSE) don't stall.
type scrubReader struct {
	src     io.ReadCloser
	pairs   []pair
	pending []byte // read from src, not yet scrubbed/emitted
	out     []byte // scrubbed, ready to hand out
	buf     []byte
	eof     bool
}

func newScrubReader(src io.ReadCloser, pairs []pair) *scrubReader {
	return &scrubReader{src: src, pairs: pairs, buf: make([]byte, 32*1024)}
}

func (r *scrubReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		n, err := r.src.Read(r.buf)
		r.pending = append(r.pending, r.buf[:n]...)
		if err == io.EOF {
			r.eof = true
		} else if err != nil {
			return 0, err
		}
		r.flush()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

func (r *scrubReader) flush() {
	for _, pr := range r.pairs {
		if bytes.Contains(r.pending, []byte(pr.old)) {
			r.pending = bytes.ReplaceAll(r.pending, []byte(pr.old), []byte(pr.new))
		}
	}
	keep := 0
	if !r.eof {
		keep = r.partialTail()
	}
	cut := len(r.pending) - keep
	r.out = append(r.out[:0], r.pending[:cut]...)
	r.pending = append(r.pending[:0], r.pending[cut:]...)
}

// partialTail is the length of the longest suffix of pending that is a
// proper prefix of some real value.
func (r *scrubReader) partialTail() int {
	best := 0
	for _, pr := range r.pairs {
		longest := min(len(pr.old)-1, len(r.pending))
		for k := longest; k > best; k-- {
			if bytes.HasSuffix(r.pending, []byte(pr.old[:k])) {
				best = k
				break
			}
		}
	}
	return best
}

func (r *scrubReader) Close() error { return r.src.Close() }

// scrubStream is the upstream side of an upgraded (101) connection: what
// the upstream sends is scrubbed, what the client sends passes through.
type scrubStream struct {
	*scrubReader
	io.Writer
}

// scrubWriter rewrites response headers just before they are sent. It
// covers what ModifyResponse never sees: 1xx responses on the way.
type scrubWriter struct {
	http.ResponseWriter
	pairs []pair
}

func (w *scrubWriter) WriteHeader(code int) {
	scrubHeader(w.Header(), w.pairs)
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (w *scrubWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// isGRPC: a gRPC or gRPC-Web (binary) body, length-prefixed messages.
func isGRPC(contentType string) bool {
	mt, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(contentType)), ";")
	mt = strings.TrimSpace(mt)
	for _, base := range []string{"application/grpc", "application/grpc-web"} {
		if mt == base || strings.HasPrefix(mt, base+"+") {
			return true
		}
	}
	return false
}

// grpcMaxScrub caps a gRPC message the scrub holds whole.
var grpcMaxScrub = 16 << 20

// errGRPCScrub ends a gRPC response the scrub can't read: a message over
// grpcMaxScrub, a cut one, or an unknown flag. Its bytes never reach the
// client.
var errGRPCScrub = errors.New("grpc: a response message the scrub can't read")

// grpcScrubReader scrubs a gRPC response body message by message: each
// is read whole (5-byte prefix: flag, big-endian length), scrubbed, and
// handed on with its new length. gRPC-Web's trailer frame (flag 0x80) is
// scrubbed the same way. A compressed message (the server answering a
// compressed request in kind) is decoded by the response's grpc-encoding
// (gzip, deflate, zstd: gRPC's own codings but snappy) and handed on
// uncompressed (flag 0, which gRPC allows under any grpc-encoding); one
// in another coding ends the response.
type grpcScrubReader struct {
	src   io.ReadCloser
	pairs []pair
	enc   string // the response's grpc-encoding
	zstd  *zstd.Decoder
	warn  func(string)
	out   []byte
	err   error
}

func (r *grpcScrubReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		r.err = r.next()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

func (r *grpcScrubReader) next() error {
	var h [5]byte
	if _, err := io.ReadFull(r.src, h[:]); err == io.EOF {
		return io.EOF
	} else if err != nil {
		return r.fail("a cut message prefix")
	}
	n := binary.BigEndian.Uint32(h[1:])
	switch {
	case h[0]&^0x81 != 0:
		return r.fail("an unknown message flag")
	case int64(n) > int64(grpcMaxScrub):
		return r.fail("a message over 16 MiB")
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r.src, msg); err != nil {
		return r.fail("a cut message")
	}
	flag := h[0]
	if flag&0x01 != 0 {
		var why string
		if msg, why = grpcDecode(r.enc, msg, &r.zstd); why != "" {
			return r.fail(why)
		}
		flag &^= 0x01
	}
	m := scrubString(string(msg), r.pairs)
	r.out = append(binary.BigEndian.AppendUint32([]byte{flag}, uint32(len(m))), m...) //nolint:gosec // G115: read under grpcMaxScrub (16 MiB); passing 4 GiB would take a placeholder 256 times its value
	return nil
}

func (r *grpcScrubReader) fail(reason string) error {
	r.warn(reason)
	return errGRPCScrub
}

func (r *grpcScrubReader) Close() error {
	if r.zstd != nil {
		r.zstd.Close()
	}
	return r.src.Close()
}
