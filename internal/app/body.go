package app

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// bodyCap is the most request body the proxy reads, and decodes, to find
// a placeholder at a declared body location without taking one of
// bigBodies' slots; past it a body may grow to bodyMax. It also caps the
// token answers the proxy reads (respond.go, sts.go).
var bodyCap int64 = 1 << 20

// bodyMax is the most request body the proxy holds in memory, as sent
// and decoded, to find a placeholder at a declared body location: the
// same bound as a SigV4 body it hashes (signBodyCap). A bigger one is
// spooled to disk up to bodies.max_mb (spool.go); past that (or in an
// encoding it can't decode) it goes out as it came, unswapped, and the
// proxy's log says so: a placeholder in it reaches the server only as a
// placeholder. The body is held whole, since a later byte can void an
// earlier swap (a repeated field, a broken part), and no real value
// leaves before the whole body is read.
var bodyMax int64 = 32 << 20

// bigBodies are the slots for bodies past bodyCap: a request holding one
// keeps its body until its handler returns, so memory stays bounded
// however many come at once. One that finds no slot within
// bodyReadTimeout goes out unswapped. A slot holds the body as sent
// (sized from its Content-Length), decoded for a coded one (growing a
// quarter at a time) and the swapped copy, which goes out decoded: about
// 2x bodyMax for a plain body, 4x for a coded one that barely
// compresses, garbage not yet collected included (TestBigBodyMemory
// measures it).
var bigBodies = make(chan struct{}, 4)

// bodyReadTimeout bounds reading a body to inspect (it is read whole
// before the request goes upstream). Past bodyCap, with a slot, the rest
// must keep coming at bigBodyMinRate (after bigBodyGrace) and end within
// bigBodyReadTimeout, SigV4's bound for the same size: a body slower
// than that gives its slot back and goes out unswapped, so slow senders
// can't hold every slot. One that stops for bigBodyStall past what its
// pace allows is cut (400): a read can't be taken back once it fails.
var (
	bodyReadTimeout    = 30 * time.Second
	bigBodyReadTimeout = sigv4BodyReadTimeout
	bigBodyMinRate     = int64(64 << 10) // bytes a second
	bigBodyGrace       = 5 * time.Second
	bigBodyStall       = 10 * time.Second
)

// reqBody is a request body read whole for swapping: as the client sent
// it, decoded, and its content coding ("" for none).
type reqBody struct {
	raw, plain []byte
	enc        string
	spooled    *spooledBody // past bodyMax: the body on disk (raw and plain nil)
}

// errBodyRead is a client body the proxy couldn't read (a broken chunk,
// a client gone): the request is answered 400 and never sent.
var errBodyRead = errors.New("request body unreadable")

// readBody reads r's body for swapping; rc sets its read deadline. Past
// bodyCap (as sent or decoded) the body needs one of bigBodies' slots,
// past bodyMax one of spoolSlots' and room on disk (sp, lim), or isn't
// inspected. skip says why it won't be inspected ("": it will);
// r.Body then still yields every byte the client sent, in order. A body
// whose size or coding rules it out is skipped before it is read.
func readBody(r *http.Request, rc *http.ResponseController, sp *spooler, lim spoolLimits) (b *reqBody, skip string, err error) {
	if r.ContentLength > max(bodyMax, lim.max) {
		return nil, lim.overCap(), nil
	}
	b = &reqBody{}
	switch cs := contentCodings(r.Header); {
	case len(cs) > 1:
		return nil, "more than one Content-Encoding", nil
	case len(cs) == 1 && decoderFor(cs[0]) == nil:
		return nil, "a Content-Encoding it doesn't decode", nil
	case len(cs) == 1:
		b.enc = cs[0]
	}
	mem := &bodySlot{rc: rc}
	rd := &bodyReader{mem: mem, spool: &bodySlot{rc: rc, spooled: true}, sp: sp, lim: lim}
	// readBody owns rd until it returns: then the request's end gives
	// back what rd holds (a client gone mid-read only fails the read).
	ctx := r.Context()
	handed := false // to the request's end; a panic before gives all back here
	defer func() {
		if !handed {
			rd.end()
		}
	}()
	src := r.Body
	raw, skip, err := rd.hold(ctx, src, r.ContentLength, true)
	if err != nil {
		return nil, "", errBodyRead
	}
	// What wasn't inspected goes on as it came; its slots, files and
	// disk are given back once what was read has gone on.
	pass := func(why string) (*reqBody, string, error) {
		r.Body = readCloser{io.MultiReader(&drainReader{r: raw.reader(), done: rd.end}, src), src}
		context.AfterFunc(ctx, rd.end)
		handed = true
		return nil, why, nil
	}
	if skip != "" {
		return pass(skip)
	}
	// The client's body is all read: no deadline may cut it while the
	// decoder waits for a slot (on HTTP/2 one that fires cuts the body).
	_ = rc.SetReadDeadline(time.Time{})
	r.Body = readCloser{raw.reader(), src}
	plain := raw
	if b.enc != "" {
		zr, err := decoderFor(b.enc)(raw.reader())
		if err != nil {
			return pass("undecodable " + b.enc)
		}
		defer zr.Close()
		if plain, skip, err = rd.hold(ctx, zr, -1, false); err != nil {
			return pass("undecodable " + b.enc)
		}
		if skip != "" {
			return pass("decoded, " + skip)
		}
	}
	context.AfterFunc(ctx, rd.end)
	handed = true
	if raw.f == nil && plain.f == nil {
		b.raw, b.plain = raw.mem, plain.mem
		return b, "", nil
	}
	// Spooled: what is still in memory goes to disk too, and the memory
	// slot back.
	if raw, skip = rd.toDisk(raw); skip == "" && b.enc != "" {
		plain, skip = rd.toDisk(plain)
	} else if b.enc == "" {
		plain = raw
	}
	if skip != "" {
		return pass(skip)
	}
	rd.mem.free()
	r.Body = readCloser{raw.reader(), src}
	b.spooled = &spooledBody{raw: raw, plain: plain}
	return b, "", nil
}

// readHeld reads src whole, up to bodyCap, then (if grow allows) up to
// bodyMax. size is src's length if known (-1: not), so the buffer is
// allocated once. pace, if set, is told each read past bodyCap and says
// whether src is too slow to wait for. skip is why it stopped short: src
// goes on past what it read.
func readHeld(src io.Reader, size int64, grow func() bool, pace func(int64) bool) (held []byte, skip string, err error) {
	hint := func(limit int64) int64 {
		if size >= 0 && size < limit {
			return size + 1 // the +1 finds the end without growing
		}
		return limit + 1
	}
	b := make([]byte, 0, hint(bodyCap))
	if b, err = readUpTo(b, src, bodyCap+1, nil); err != nil || int64(len(b)) <= bodyCap {
		return b, "", err
	}
	if !grow() {
		return b, "busy (other big bodies hold every slot)", nil
	}
	if size >= 0 {
		b = slices.Grow(b, int(hint(bodyMax))-len(b))
	}
	var slow bool
	b, err = readUpTo(b, src, bodyMax+1, func(n int64) bool {
		slow = pace != nil && pace(n)
		return slow
	})
	switch {
	case err != nil:
		return b, "", err
	case slow:
		return b, fmt.Sprintf("too slow (under %d KiB/s, or near %s)", bigBodyMinRate>>10, bigBodyReadTimeout), nil
	case int64(len(b)) > bodyMax:
		return b, skipPastMax, nil
	}
	return b, "", nil
}

// skipPastMax is readHeld's skip for a body past bodyMax: one to spool.
const skipPastMax = "past bodyMax"

// readUpTo appends what src yields to b until b holds limit bytes, src
// ends (nil error) or stop, told the bytes read so far, says to.
// Without room, b grows by a quarter (2x, as bytes.Buffer grows, would
// double what a slot can hold).
func readUpTo(b []byte, src io.Reader, limit int64, stop func(int64) bool) ([]byte, error) {
	var read int64
	for int64(len(b)) < limit {
		if len(b) == cap(b) {
			b = slices.Grow(b, int(min(limit-int64(len(b)), max(32<<10, int64(len(b))/4))))
		}
		n, err := src.Read(b[len(b):min(int64(cap(b)), limit)])
		b = b[:len(b)+n]
		read += int64(n)
		if err == io.EOF {
			return b, nil
		}
		if err != nil {
			return b, err
		}
		if stop != nil && n > 0 && stop(read) {
			return b, nil
		}
	}
	return b, nil
}

// bodySlot is a request's claim on one of bigBodies' slots (or, spooled,
// of spoolSlots'): taken by grow, waiting up to bodyReadTimeout, and
// given back by free or when the request's context ends (its handler
// returns), whichever comes first.
type bodySlot struct {
	rc          *http.ResponseController
	spooled     bool
	asked, got  bool
	at          time.Time   // when it was taken
	stop        func() bool // the AfterFunc that gives it back
	releaseOnce sync.Once
}

func (s *bodySlot) slots() chan struct{} {
	if s.spooled {
		return spoolSlots
	}
	return bigBodies
}

// grow takes the slot; then reading the rest of the client's body (if
// client) is paced (see pace). It reports whether it got one; asked
// again, it answers the same until free. The read deadline is lifted
// while it waits: on HTTP/2 a deadline that fires cuts the body for
// good, even one no longer read.
func (s *bodySlot) grow(ctx context.Context, client bool) bool {
	if s.asked {
		return s.got
	}
	s.asked = true
	if client {
		_ = s.rc.SetReadDeadline(time.Time{})
	}
	t := time.NewTimer(bodyReadTimeout)
	defer t.Stop()
	select {
	case s.slots() <- struct{}{}:
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
	s.got, s.at = true, time.Now()
	s.stop = context.AfterFunc(ctx, s.release)
	if client {
		s.pace(0)
	}
	return true
}

// pace is told the bytes read since the slot was taken; it reports a
// body too slow to keep the slot for (behind bigBodyMinRate, or
// spoolMinRate spooled, after bigBodyGrace; or near bigBodyReadTimeout,
// unless spooled), and moves the read deadline to bigBodyStall past what
// that pace allows, within that limit.
func (s *bodySlot) pace(n int64) bool {
	rate, limit := bigBodyMinRate, bigBodyReadTimeout
	if s.spooled {
		rate, limit = spoolMinRate, time.Duration(1<<62)
	}
	allowed := bigBodyGrace + time.Duration(float64(n)/float64(rate)*float64(time.Second))
	stall := min(bigBodyStall, limit/4)
	if took := time.Since(s.at); took > allowed || took > limit-stall {
		return true
	}
	// Where a deadline can't be set, the first one stays: the read may
	// then fail (400), never hang.
	_ = s.rc.SetReadDeadline(s.at.Add(min(allowed+stall, limit)))
	return false
}

// free gives the slot back now, if it was taken; then it may be taken
// again.
func (s *bodySlot) free() {
	if s.got && s.stop() {
		s.release()
		s.asked, s.got, s.releaseOnce = false, false, sync.Once{}
	}
}

func (s *bodySlot) release() { s.releaseOnce.Do(func() { <-s.slots() }) }

// drainReader reads r, then calls done once: a body the proxy held,
// given back as it is passed on.
type drainReader struct {
	r    io.Reader
	done func()
}

func (d *drainReader) Read(p []byte) (int, error) {
	if d.r == nil {
		return 0, io.EOF
	}
	n, err := d.r.Read(p)
	if errors.Is(err, io.EOF) {
		d.done()
		d.r, d.done = nil, nil
	}
	return n, err
}

// encode is plain as the body goes out: in the client's coding again,
// with a window no bigger than the body needs (a small body costs little
// memory), and zstd's within RFC 9659's cap.
func (b *reqBody) encode(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	if b.enc != "" {
		buf.Grow(len(b.raw) + len(b.raw)/8 + 64) // about what the client's encoder made
	}
	var w io.WriteCloser
	switch b.enc {
	case "":
		return plain, nil
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "br":
		w = brotli.NewWriterOptions(&buf, brotli.WriterOptions{Quality: brotli.DefaultCompression, LGWin: max(10, min(22, bits.Len(uint(len(plain)))))})
	case "zstd":
		zw, err := zstd.NewWriter(&buf, zstd.WithEncoderConcurrency(1), zstd.WithLowerEncoderMem(true),
			zstd.WithWindowSize(min(zstdMaxWindow, max(zstd.MinWindowSize, 1<<bits.Len(uint(len(plain)))))))
		if err != nil {
			return nil, err
		}
		w = zw
	default:
		return nil, errors.New("unknown encoding")
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// readCloser reads from r and closes c: a body put back together from
// what was read and what wasn't.
type readCloser struct {
	io.Reader
	c io.Closer
}

func (rc readCloser) Close() error { return rc.c.Close() }

// contentCodings lists h's Content-Encoding codings, every line and
// every comma-separated value, lowercased, without "identity".
func contentCodings(h http.Header) []string {
	var out []string
	for _, v := range h.Values("Content-Encoding") {
		for c := range strings.SplitSeq(v, ",") {
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" && c != "identity" {
				out = append(out, c)
			}
		}
	}
	return out
}

// hasBody reports whether resp, the answer to a request with method,
// carries content: not a HEAD, 1xx, 204 or 304 answer, nor an empty one.
func hasBody(resp *http.Response, method string) bool {
	return method != http.MethodHead && resp.StatusCode >= 200 && resp.StatusCode != http.StatusNoContent &&
		resp.StatusCode != http.StatusNotModified && resp.ContentLength != 0 && resp.Body != nil && resp.Body != http.NoBody
}

// zstdMaxWindow is the most memory a zstd answer may make the decoder
// hold: RFC 9659 caps zstd's window at 8 MiB as a content coding (and
// browsers refuse more). A frame asking for more fails before anything
// is allocated. brotli needs no setting: its window is at most 16 MiB
// unless the large-window extension is turned on, which it never is.
const zstdMaxWindow = 8 << 20

// decoderFor returns what opens a body in coding c (lowercased), or nil
// for a coding the proxy doesn't decode. Each decoder streams and holds
// at most its coding's window (32 KiB for gzip and deflate, 16 MiB for
// br, 8 MiB for zstd), so a bomb costs CPU, not memory; a reader that
// keeps the whole body caps what it reads decoded (bodyCap, grpcMaxScrub).
func decoderFor(c string) func(io.Reader) (io.ReadCloser, error) {
	switch c {
	case "gzip", "x-gzip":
		return func(r io.Reader) (io.ReadCloser, error) { return gzip.NewReader(r) }
	case "deflate":
		return zlib.NewReader
	case "br":
		return func(r io.Reader) (io.ReadCloser, error) { return io.NopCloser(brotli.NewReader(r)), nil }
	case "zstd":
		return func(r io.Reader) (io.ReadCloser, error) {
			d, err := newZstd(r)
			if err != nil {
				return nil, err
			}
			return d.IOReadCloser(), nil
		}
	}
	return nil
}

// newZstd is a zstd decoder reading r: one goroutine-free decoder, its
// window capped at zstdMaxWindow; Close frees it.
func newZstd(r io.Reader) (*zstd.Decoder, error) {
	return zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(zstdMaxWindow), zstd.WithDecoderMaxMemory(zstdMaxWindow))
}

// decodeResponse makes resp's body plain when it comes in one coding the
// proxy decodes (gzip, deflate, br or zstd, as a server may send asked or
// not), so the response scrub, token rewrite and seal read what the
// client will. Anything else stays as it came (two codings at once, an
// unknown one), a 206 slice too (no start to decode from); the proxy then
// refuses it (contentCodingError). cut hears why a body broke off midway.
func decodeResponse(resp *http.Response, method string, cut func(reason string)) {
	cs := contentCodings(resp.Header)
	if len(cs) != 1 || !hasBody(resp, method) || resp.StatusCode == http.StatusPartialContent {
		return
	}
	open := decoderFor(cs[0])
	if open == nil {
		return
	}
	resp.Body = &decodedBody{src: resp.Body, open: open, coding: cs[0], cut: cut}
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	resp.Uncompressed = true
}

// decodedBody decodes src as it is read. The decoder starts on the first
// read, as Go's own gzip does, so headers aren't held for the first body
// bytes (a stream). An undecodable body ends in an error, which cuts the
// response short: nothing past what decoded reaches the client.
type decodedBody struct {
	src    io.ReadCloser
	open   func(io.Reader) (io.ReadCloser, error)
	coding string
	cut    func(reason string)
	r      io.ReadCloser // the decoder, once opened
	srcErr error         // the last error reading src: not the decoder's to report
	err    error
}

// readSrc reads src for the decoder, noting a failure of its own.
func (d *decodedBody) readSrc(p []byte) (int, error) {
	n, err := d.src.Read(p)
	if err != nil && err != io.EOF {
		d.srcErr = err
	}
	return n, err
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func (d *decodedBody) Read(p []byte) (int, error) {
	if d.err != nil {
		return 0, d.err
	}
	if d.r == nil {
		r, err := d.open(readerFunc(d.readSrc))
		if err != nil {
			d.err = err // r may be a typed nil: never kept
			return 0, d.fail()
		}
		d.r = r
	}
	n, err := d.r.Read(p)
	switch {
	case err == io.EOF && d.srcErr != nil:
		// The decoder ended where src broke off (zstd between two
		// frames): a cut body, not a whole one.
		d.err = d.srcErr
		return n, d.err
	case err == io.EOF:
		// Read src to its end (bounded), so its trailers arrive and
		// the connection can be reused: zlib stops at its checksum.
		_, _ = io.Copy(io.Discard, io.LimitReader(d.src, 64<<10)) // a failed drain only costs the reuse
	case err != nil:
		d.err = err
		return n, d.fail()
	}
	return n, err
}

// fail reports a body the decoder couldn't read; one whose upstream
// broke off (or whose client left) isn't the coding's fault.
func (d *decodedBody) fail() error {
	if d.cut != nil && d.srcErr == nil {
		d.cut("undecodable " + d.coding)
	}
	return d.err
}

func (d *decodedBody) Close() error {
	if d.r != nil {
		d.r.Close() // frees the decoder (zstd's buffers)
	}
	return d.src.Close()
}

// unscrubbable is why the proxy can't read an answer it must scrub: still
// compressed (a coding decodeResponse doesn't decode: two at once, an
// unknown one, a 206 slice), or in gRPC-Web's text form (the frames in
// base64, at any alignment); nil when it can.
func unscrubbable(h http.Header) error {
	if len(contentCodings(h)) > 0 {
		return &contentCodingError{codings: h.Values("Content-Encoding")}
	}
	if mt, _, _ := strings.Cut(h.Get("Content-Type"), ";"); strings.HasPrefix(strings.ToLower(strings.TrimSpace(mt)), "application/grpc-web-text") {
		return &contentCodingError{media: strings.ToLower(strings.TrimSpace(mt))}
	}
	return nil
}

// contentCodingError is an answer the proxy must scrub but can't read: it
// came compressed in a way the proxy doesn't decode, or as gRPC-Web text.
// It never reaches the client (502, http_response_content_coding).
type contentCodingError struct {
	codings []string
	media   string // or an answer's media type it can't read (gRPC-Web text)
}

func (e *contentCodingError) Error() string {
	if e.media != "" {
		return fmt.Sprintf("the server answered as %s, base64 text the proxy can't scrub the swapped secret from; nothing was passed on (a gRPC-Web client can ask for application/grpc-web+proto)", e.media)
	}
	return fmt.Sprintf("the server compressed its answer as %q, which the proxy can't decode (it decodes gzip, deflate, br and zstd, one at a time), so it couldn't scrub the swapped secret from it; nothing was passed on", clip(strings.Join(e.codings, ", ")))
}
