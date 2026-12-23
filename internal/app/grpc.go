package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

// gRPC requests: what the proxy answers a gRPC client itself.

// proxyError answers r with the proxy's own error msg and HTTP status: as
// text, or, to a gRPC client, as gRPC carries errors (HTTP 200 with no
// message, grpc-status and grpc-message in the headers: a Trailers-Only
// answer). A gRPC client drops an HTTP error's body and reports only its
// status ("unexpected HTTP status code received from server: 403"), so
// an agent would never read why, nor the fix. The caller sets
// Proxy-Status first; it goes out either way. A nil r (a CONNECT) gets
// text.
func proxyError(w http.ResponseWriter, r *http.Request, msg string, status int) {
	if r == nil || !isGRPC(r.Header.Get("Content-Type")) {
		http.Error(w, msg, status)
		return
	}
	h := w.Header()
	ct := "application/grpc"
	if isGRPCWeb(r.Header.Get("Content-Type")) {
		ct = "application/grpc-web"
	}
	h.Set("Content-Type", ct)
	h.Set("Grpc-Status", strconv.Itoa(grpcCodeFor(status)))
	h.Set("Grpc-Message", grpcMessage(msg))
	h.Del("Content-Length")
	w.WriteHeader(http.StatusOK)
}

// grpcCodeFor is the gRPC status code for one of the proxy's own HTTP
// errors.
func grpcCodeFor(status int) int {
	switch status {
	case http.StatusForbidden:
		return 7 // PERMISSION_DENIED
	case http.StatusBadRequest:
		return 3 // INVALID_ARGUMENT
	case http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return 14 // UNAVAILABLE, as gRPC maps these HTTP codes
	}
	return 13 // INTERNAL
}

// grpcMaxMessage bounds grpc-message before encoding: grpcio drops a
// header past 16 KiB, and the reason with it.
const grpcMaxMessage = 1 << 10

// grpcMessage is msg as grpc-message carries it: percent-encoded outside
// printable ASCII, and "%" itself; past grpcMaxMessage, cut at a
// character's start and marked.
func grpcMessage(msg string) string {
	if len(msg) > grpcMaxMessage {
		cut := grpcMaxMessage
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + " ..."
	}
	var b strings.Builder
	for i := range len(msg) {
		c := msg[i]
		if c < 0x20 || c > 0x7e || c == '%' {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// gRPC request messages: a secret's grpc locations name a field of the
// messages one method takes, "/pkg.Service/Method/2/1": the method's
// path, then field numbers down to a length-delimited field (string or
// bytes) whose whole content is the placeholder (or it and one trailing
// "\n", which the real value gets too). No .proto file is needed: the
// field numbers say where, and the wire format says how long.
//
// A gRPC request ends only when the client closes it, so it is never
// read whole before the dial, as other bodies are: a client stream would
// wait forever. grpcSwapReader reads it message by message instead, each
// held whole (up to grpcMaxScrub), swapped and passed on with its
// lengths written again, before the next is read. What it can't read (a
// compressed message in a coding it doesn't decode, one over the cap, an
// unknown flag, broken framing) goes on as it came, and so does the rest
// of the stream: a placeholder there reaches the server as the
// placeholder, never a real value where none was declared.

// grpcLoc is a parsed grpc location: the method's path and the field
// numbers.
type grpcLoc struct {
	method string
	path   []int
}

// grpcMaxDepth bounds a location's field numbers: each level is one more
// copy of the message when a swap writes its lengths again.
const grpcMaxDepth = 10

// parseGRPCLoc reads "/pkg.Service/Method/2/1".
func parseGRPCLoc(s string) (grpcLoc, error) {
	bad := func(why string) (grpcLoc, error) {
		return grpcLoc{}, fmt.Errorf("bad grpc location %q: %s; write the method's path and the field numbers down to the value, like /google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion/2/1", s, why)
	}
	parts := strings.Split(s, "/")
	if len(parts) < 4 || parts[0] != "" {
		return bad("it needs a /service/method and at least one field number")
	}
	for _, p := range parts[1:3] {
		if p == "" || strings.ContainsFunc(p, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '.'
		}) {
			return bad("the service and method are protobuf names: letters, digits, _ and .")
		}
	}
	if len(parts)-3 > grpcMaxDepth {
		return bad(fmt.Sprintf("at most %d field numbers", grpcMaxDepth))
	}
	l := grpcLoc{method: "/" + parts[1] + "/" + parts[2]}
	for _, p := range parts[3:] {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 1<<29-1 || strconv.Itoa(n) != p {
			return bad("field numbers are 1 to 536870911, in decimal, without leading zeros")
		}
		l.path = append(l.path, n)
	}
	return l, nil
}

// unreadMalformedProtobuf: a message that doesn't parse as protobuf on
// the way to a declared field (a group included).
const unreadMalformedProtobuf = "malformed-protobuf"

// grpcFind looks for ph at path in a protobuf message: found whole (nl:
// with one trailing "\n"), or unread, why the message can't be read
// there, or partial, the field holds ph with something else. A field on
// the way given twice is unread: protobuf merges two of a message field
// and keeps the last of a string, so the server and the proxy could read
// different ones.
func grpcFind(msg []byte, path []int, ph string) (found, nl bool, unread string, partial bool) {
	cur := msg
	for _, num := range path {
		var at pbField
		var seen bool
		for b := cur; len(b) > 0; {
			f, rest, ok := pbNext(b)
			switch {
			case !ok:
				return false, false, unreadMalformedProtobuf, false
			case f.num == num && seen:
				return false, false, unreadDuplicateField, false
			case f.num == num:
				at, seen = f, true
			}
			b = rest
		}
		if !seen || at.typ != 2 {
			return false, false, "", false // nothing there to swap
		}
		cur = at.val
	}
	if s, ok := bytes.CutSuffix(cur, []byte("\n")); ok && string(s) == ph {
		return true, true, "", false
	}
	if string(cur) == ph {
		return true, false, "", false
	}
	return false, false, "", bytes.Contains(cur, []byte(ph))
}

// grpcSet is msg with the field at path, which grpcFind found, holding
// leaf, and every length around it written again. In the leaf's own
// message, a CRC32C of old beside it (an int64 varint, or a wrapper
// message holding only that varint, as Int64Value) becomes leaf's:
// Secret Manager's data_crc32c, Cloud KMS's plaintext_crc32c. The
// proxy can't tell a checksum field without the .proto, so it goes by
// the value: another field equal to old's checksum by chance (one in
// 2^32) would get leaf's. Fields keep their order, unknown ones
// included.
func grpcSet(msg []byte, path []int, old, leaf []byte) []byte {
	was, now := uint64(crc32.Checksum(old, castagnoli)), uint64(crc32.Checksum(leaf, castagnoli))
	out := make([]byte, 0, len(msg)+len(leaf))
	for b := msg; len(b) > 0; {
		f, rest, _ := pbNext(b) // grpcFind read it whole
		b = rest
		switch {
		case f.num == path[0] && len(path) == 1:
			out = append(out, pbBytes(f.num, leaf)...)
		case f.num == path[0]:
			out = append(out, pbBytes(f.num, grpcSet(f.val, path[1:], old, leaf))...)
		case len(path) == 1 && f.typ == 0 && pbVarint(f) == was:
			out = binary.AppendUvarint(pbTag(out, f.num, 0), now)
		case len(path) == 1 && f.typ == 2 && pbWrapped(f.val) == was:
			out = append(out, pbBytes(f.num, binary.AppendUvarint(pbTag(nil, 1, 0), now))...)
		default:
			out = append(out, f.raw...)
		}
	}
	return out
}

// pbTag appends field num's tag of wire type typ to b.
func pbTag(b []byte, num, typ int) []byte {
	return binary.AppendUvarint(b, uint64(num)<<3|uint64(typ)) //nolint:gosec // G115: a field number and a wire type, positive
}

// pbVarint is a varint field's value.
func pbVarint(f pbField) uint64 {
	_, n := binary.Uvarint(f.raw)
	v, _ := binary.Uvarint(f.raw[n:])
	return v
}

// pbWrapped is the value of a message holding one varint field 1 (a
// protobuf wrapper, Int64Value), or 1<<63 for any other (no CRC32C).
func pbWrapped(b []byte) uint64 {
	f, rest, ok := pbNext(b)
	if !ok || len(rest) != 0 || f.num != 1 || f.typ != 0 {
		return 1 << 63
	}
	return pbVarint(f)
}

// grpcDecode is a compressed gRPC message decoded by grpc-encoding enc
// (gzip, deflate, zstd: gRPC's own codings but snappy), at most
// grpcMaxScrub bytes, or why it can't be. zd is the stream's zstd
// decoder, made on first use and reset per message: a fresh one per
// message would let a few bytes claiming an 8 MiB window cost 8 MiB of
// allocation each.
func grpcDecode(enc string, msg []byte, zd **zstd.Decoder) ([]byte, string) {
	var zr io.Reader
	var err error
	switch enc = strings.ToLower(strings.TrimSpace(enc)); enc {
	case "gzip", "deflate":
		var rc io.ReadCloser
		if rc, err = decoderFor(enc)(bytes.NewReader(msg)); err == nil {
			defer rc.Close()
			zr = rc
		}
	case "zstd":
		if *zd == nil {
			*zd, err = newZstd(nil)
		}
		if err == nil {
			err = (*zd).Reset(bytes.NewReader(msg))
			zr = *zd
		}
	default:
		return nil, "a message compressed in a coding the proxy doesn't decode"
	}
	if err == nil {
		msg, err = io.ReadAll(io.LimitReader(zr, int64(grpcMaxScrub)+1))
	}
	if err != nil {
		return nil, "an undecodable compressed message"
	}
	if int64(len(msg)) > int64(grpcMaxScrub) {
		return nil, "a message over 16 MiB decoded"
	}
	return msg, ""
}

// grpcSecret is a secret with grpc locations for the request's method:
// the field paths, and deny, why a swap of it here is refused (not
// granted, plain http, the scope, the SNI, explicit_only under capture;
// nil when allowed), which only a placeholder found at one of them meets.
type grpcSecret struct {
	s     *Secret
	paths [][]int
	deny  error
}

// grpcJob swaps a gRPC request's messages, by grpcSwapReader. Its
// secrets and their values (vals, each read before the dial) are fixed
// before the request goes; what the reader finds on the way, which
// secrets it swapped and why it stopped reading, it reports here, from
// the transport's goroutine.
type grpcJob struct {
	secrets []grpcSecret
	vals    map[*Secret]string
	enc     string           // the request's grpc-encoding
	skipped func(why string) // told once why messages went on unread
	refused func(err error)  // told of a refused message
	mu      sync.Mutex
	used    []string // secrets swapped, in order
	note    string   // why messages went on unread ("": none)
	refuse  error    // why a message was refused (nil: none)
	// Whether a message can still be refused (verdict): a read of the
	// request under way may judge one, until the body ends, is refused,
	// goes on unread, or is closed (by the transport, or by stop once the
	// server sent the call's status).
	inRead bool          // a read is under way
	mid    bool          // and a message has begun arriving
	closed bool          // no message begun after this is judged
	ended  bool          // nothing can be refused any more
	over   chan struct{} // closed once ended (overCh)
}

// grpcVerdictWait caps how long the server's status waits for the
// request's verdict (verdict).
var grpcVerdictWait = 10 * time.Second

// errGRPCUnjudged cuts a call whose server sent its status while a
// message of the request could still be refused.
var errGRPCUnjudged = errors.New("grpc: the server sent the call's status while a message of its request was still arriving; cut, so the call can't end OK before that message is judged")

// errGRPCEnded fails a read of the request once it was closed.
var errGRPCEnded = errors.New("grpc: the call ended; the rest of its request isn't read")

// overCh is the channel closed once no message can be refused any more.
// The caller holds mu.
func (j *grpcJob) overCh() chan struct{} {
	if j.over == nil {
		j.over = make(chan struct{})
	}
	return j.over
}

// endLocked notes that no message can be refused any more. The caller
// holds mu.
func (j *grpcJob) endLocked() {
	if !j.ended {
		j.ended = true
		close(j.overCh())
	}
}

// startRead notes a read of the request under way, or is false once
// the request was closed: then the read fails, judging nothing.
func (j *grpcJob) startRead() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.inRead = !j.closed
	return j.inRead
}

// arriving notes that the read under way has begun a message, which
// stop lets finish, since the client has sent it; or is false once the
// request was closed: then the read fails, judging nothing.
func (j *grpcJob) arriving() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.mid = !j.closed
	return j.mid
}

// endRead notes the read over; last, nothing will be judged after it
// (the body's end, an error, a refusal, the rest going on unread).
func (j *grpcJob) endRead(last bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.inRead, j.mid = false, false
	if last || j.closed {
		j.endLocked()
	}
}

// closeBody notes the transport closed the request: once no read is
// under way, nothing more is judged.
func (j *grpcJob) closeBody() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed = true
	if !j.inRead {
		j.endLocked()
	}
}

// stop ends the request's judging once the server sent the call's
// status: only a message already arriving is still judged. A message the
// client begins after it fails its read, judged by no one (the call is
// over); a read waiting for one is left alone, as is the exchange.
func (j *grpcJob) stop() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed = true
	if !j.inRead || !j.mid {
		j.endLocked()
	}
}

// verdict is the request's refusal, once no message can be refused any
// more: what the server's status waits for, since a server can send it
// before the proxy has read (and judged) the whole request. final: the
// status has come, so the judging stops there (stop). One that isn't
// known within grpcVerdictWait is errGRPCUnjudged, noted on the log.
func (j *grpcJob) verdict(final bool) error {
	if final {
		j.stop()
	}
	j.mu.Lock()
	rerr, over := j.refuse, j.overCh()
	j.mu.Unlock()
	if rerr != nil {
		return rerr
	}
	t := time.NewTimer(grpcVerdictWait)
	defer t.Stop()
	select {
	case <-over:
		return j.refusal()
	case <-t.C:
		j.skip(errGRPCUnjudged.Error())
		return errGRPCUnjudged
	}
}

// refusal is why a message was refused, or nil (a nil job too).
func (j *grpcJob) refusal() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.refuse
}

// swapped is the names of the secrets the job swapped so far.
func (j *grpcJob) swapped() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return slices.Clone(j.used)
}

// skip notes why messages went on unread; the first reason stands.
func (j *grpcJob) skip(why string) {
	j.mu.Lock()
	first := j.note == ""
	if first {
		j.note = why
	}
	j.mu.Unlock()
	if first && j.skipped != nil {
		j.skipped(why)
	}
}

// skipNote is why messages went on unread so far ("": none).
func (j *grpcJob) skipNote() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.note
}

// reader is src, the client's request body, swapped message by message.
func (j *grpcJob) reader(src io.ReadCloser) io.ReadCloser {
	return &grpcSwapReader{j: j, src: src}
}

// grpcSwapReader is a gRPC request body, swapped message by message
// (grpc.go). A refused message never leaves: the read fails with the
// refusal, and the request ends there.
type grpcSwapReader struct {
	j    *grpcJob
	src  io.ReadCloser
	zstd *zstd.Decoder
	out  []byte
	pass bool // reading stopped: the rest goes on as it came
	err  error
}

func (r *grpcSwapReader) Read(p []byte) (int, error) {
	if !r.j.startRead() {
		return 0, errGRPCEnded
	}
	n, err := r.read(p)
	r.j.endRead(err != nil || r.pass)
	return n, err
}

func (r *grpcSwapReader) read(p []byte) (int, error) {
	for len(r.out) == 0 {
		switch {
		case r.err != nil:
			return 0, r.err
		case r.pass:
			return r.src.Read(p)
		}
		r.err = r.next()
		if r.err != nil || r.pass {
			r.zstd = nil // done with it; concurrency 1 runs no goroutines to stop
		}
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// next reads the next message into out, swapped where a secret's
// field holds its placeholder.
func (r *grpcSwapReader) next() error {
	var h [5]byte
	if _, err := io.ReadFull(r.src, h[:1]); err != nil {
		return err // io.EOF between messages: the request's end
	}
	if !r.j.arriving() {
		return errGRPCEnded
	}
	n, err := io.ReadFull(r.src, h[1:])
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		r.out = h[:1+n] // as it came, then the cut: the request fails there
		return io.ErrUnexpectedEOF
	case err != nil:
		return err
	}
	size := binary.BigEndian.Uint32(h[1:])
	switch {
	case h[0]&^0x01 != 0:
		return r.stop(h[:], "an unknown message flag")
	case int64(size) > int64(grpcMaxScrub):
		return r.stop(h[:], "a message over 16 MiB")
	}
	var buf bytes.Buffer
	buf.Grow(int(min(size, 64<<10)))
	buf.Write(h[:])
	if _, err := io.CopyN(&buf, r.src, int64(size)); err != nil {
		r.out = buf.Bytes() // as it came, then the cut: the request fails there
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	frame := buf.Bytes()
	msg := frame[5:]
	if h[0] == 1 {
		plain, why := grpcDecode(r.j.enc, msg, &r.zstd)
		if why != "" {
			return r.stop(frame, why)
		}
		msg = plain
	}
	out, err := r.j.swap(msg)
	switch {
	case err != nil:
		r.j.mu.Lock()
		r.j.refuse = err
		r.j.mu.Unlock()
		if r.j.refused != nil {
			r.j.refused(err)
		}
		return err
	case out == nil:
		r.out = frame // nothing swapped: as it came
	default:
		// Uncompressed (flag 0, which gRPC allows under any
		// grpc-encoding): a server echoing the message coded would hand
		// the client the real value as compressed bits no scrub reads.
		r.out = append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(out))), out...) //nolint:gosec // G115: at most grpcMaxScrub plus a few values
	}
	return nil
}

// stop passes b on as it came, and the rest of the stream after it.
func (r *grpcSwapReader) stop(b []byte, why string) error {
	r.j.skip(why)
	r.out, r.pass = b, true
	return nil
}

// Close closes the client's body. The transport may call it from another
// goroutine while Read decodes (HTTP/2 does, on a reset or an early
// answer), so it leaves the zstd decoder alone: Read drops it.
func (r *grpcSwapReader) Close() error {
	r.j.closeBody()
	return r.src.Close()
}

// swap is msg with each secret's placeholder swapped at its fields, or
// nil when none is there. A placeholder in one of them with something
// else, or of a secret denied here, refuses the message; one it can't
// read there (malformed, a duplicate) leaves the message as it came,
// noted.
func (j *grpcJob) swap(msg []byte) ([]byte, error) {
	var out []byte
	var used []string
	for _, g := range j.secrets {
		ph := g.s.Placeholder
		if !bytes.Contains(msg, []byte(ph)) {
			continue // the usual message: nothing to walk
		}
		for _, path := range g.paths {
			cur := msg
			if out != nil {
				cur = out
			}
			found, nl, unread, partial := grpcFind(cur, path, ph)
			switch {
			case unread != "" && bytes.Contains(cur, []byte(ph)):
				j.skip(unread)
				return nil, nil
			case partial:
				return nil, &refusal{fmt.Sprintf("%s placeholder in field %s of a gRPC message, with something else beside it: send the placeholder alone there (an echo's trailing newline allowed); nothing sent", g.s.Name, fieldPath(path)), g.s.Name + " placeholder in a gRPC field it can't swap"}
			case !found:
				continue
			case g.deny != nil:
				return nil, g.deny
			}
			val, ok := j.vals[g.s]
			if !ok {
				return nil, fmt.Errorf("%s: no value read before the request went", g.s.Name) // never: read before the dial
			}
			old, leaf := ph, val
			if nl {
				old, leaf = ph+"\n", val+"\n"
			}
			out = grpcSet(cur, path, []byte(old), []byte(leaf))
			used = append(used, g.s.Name)
		}
	}
	if out != nil && int64(len(out)) > int64(grpcMaxScrub) {
		return nil, &refusal{"a gRPC message over 16 MiB once swapped; nothing sent", "gRPC message over 16 MiB once swapped"}
	}
	// Only a message that goes on swapped counts its secrets.
	j.mu.Lock()
	for _, n := range used {
		if !slices.Contains(j.used, n) {
			j.used = append(j.used, n)
		}
	}
	j.mu.Unlock()
	return out, nil
}

// fieldPath is path as a grpc location writes it: "2/1".
func fieldPath(path []int) string {
	s := make([]string, len(path))
	for i, n := range path {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, "/")
}

// mediaGRPC is bodyMedia's name for a gRPC request body in protobuf
// (application/grpc, gRPC-Web's binary form; +proto or none): messages
// read one at a time by grpcSwapReader, never held whole. gRPC in JSON
// (+json) and gRPC-Web's base64 text aren't read.
const mediaGRPC = "grpc"

// isGRPCProto: a media type (lowercase, without parameters) of gRPC
// messages in protobuf.
func isGRPCProto(mt string) bool {
	switch mt {
	case "application/grpc", "application/grpc+proto", "application/grpc-web", "application/grpc-web+proto":
		return true
	}
	return false
}

// grpcPaths is the field paths of s's grpc locations for the method at
// path (a request's escaped path, compared byte for byte, as gRPC
// servers do).
func (s *Secret) grpcPaths(path string) [][]int {
	var out [][]int
	for _, g := range s.GRPC {
		if l, err := parseGRPCLoc(g); err == nil && l.method == path {
			out = append(out, l.path)
		}
	}
	return out
}

// planGRPC is the job that swaps the messages of a gRPC request to u
// (grpc-encoding enc), or nil when no secret here has a grpc location
// for its method: the secrets the client (sb) may use, bound to
// host:port and scoped to u's path, like a body's. What would refuse a
// swap of one is found now and met only by a placeholder at its field:
// the request's other checks, made before the dial, can't see the
// messages, which come after it.
func (c *Config) planGRPC(sb *Sandbox, host, port string, tls, captured bool, sni string, u *url.URL, enc string) *grpcJob {
	var j *grpcJob
	for i := range c.Secrets {
		s := &c.Secrets[i]
		paths := s.grpcPaths(u.EscapedPath())
		if len(paths) == 0 || !s.boundTo(host, port) && !s.boundTo(host, "443") {
			continue
		}
		// Not granted, plain http, outside its scope: refused when its
		// placeholder is found at one of the paths, with the fix (a grpc
		// location names the very field, so that's a use of it).
		deny := usable(s, sb, host, port, tls, u)
		switch {
		case deny != nil:
		case captured && s.ExplicitOnly:
			deny = explicitOnlyUsed([]swap{{secret: s}})
		case sni != host && net.ParseIP(host) == nil:
			deny = &blocked{reason: reasonNoSNI}
		}
		if j == nil {
			j = &grpcJob{enc: enc}
		}
		j.secrets = append(j.secrets, grpcSecret{s: s, paths: paths, deny: deny})
	}
	return j
}

// declaresGRPC reports whether a secret the client (sb) may use, bound
// to host:port and scoped to u's path, has a grpc location for u's
// method: a body it can't read there gets a note.
func (c *Config) declaresGRPC(sb *Sandbox, host, port string, u *url.URL) bool {
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if sb.mayUse(s) && s.boundTo(host, port) && s.inScope(u.EscapedPath()) && len(s.grpcPaths(u.EscapedPath())) > 0 {
			return true
		}
	}
	return false
}

// grpcRequest is the job for gRPC request r (nil: not one, or no grpc
// location for its method), or a refusal: a signature over the body
// (job, rj) covers the messages as the client sent them, which the job
// swaps after the dial.
func (c *Config) grpcRequest(sb *Sandbox, host, port string, tls, captured bool, sni string, r *http.Request) *grpcJob {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 || bodyMedia(r.Header.Values("Content-Type")) != mediaGRPC {
		return nil
	}
	return c.planGRPC(sb, host, port, tls, captured, sni, r.URL, r.Header.Get("Grpc-Encoding"))
}

// unsigned refuses a job on a request a binding signs (sigv4, azure,
// oci, hmac: job or rj): the signature would cover the messages as sent.
func (j *grpcJob) unsigned(job *sigJob, rj resignJob) error {
	if j != nil && (job != nil || rj != nil) {
		return &refusal{"a gRPC request with a grpc location for its method, signed by a binding here (sigv4, azure, oci, hmac): the signature would cover the messages as sent, not as swapped; keep the grpc location and the signing binding on different hosts", "gRPC message swap under a request signature"}
	}
	return nil
}

// validateGRPC checks each grpc location parses, and that none of one
// method lies inside another: field 2 and field 2/1 would each read the
// other's value as what it isn't, and which swapped would hang on their
// order.
func (s *Secret) validateGRPC() error {
	var seen []grpcLoc
	for _, g := range s.GRPC {
		l, err := parseGRPCLoc(g)
		if err != nil {
			return err
		}
		for _, o := range seen {
			n := min(len(o.path), len(l.path))
			if o.method == l.method && slices.Equal(o.path[:n], l.path[:n]) {
				return fmt.Errorf("grpc locations %s/%s and %q overlap (one is the other or inside it): keep the one whose field holds the value", o.method, fieldPath(o.path), g)
			}
		}
		seen = append(seen, l)
	}
	return nil
}

// The job in bound (proxy.go): each step nil-safe, a request with no job
// passes them untouched.

// prefetch is the job's secrets as swaps whose values bound reads before
// the dial with the others' (a store that can't give one: 503, nothing
// sent) and scrubs from the answer, swapped or not. They stay out of
// bound's swaps: the answer rules and a 401's token drop read those, and
// a grpc secret is never a token (validateToken).
func (j *grpcJob) prefetch() []swap {
	if j == nil {
		return nil
	}
	var out []swap
	for _, g := range j.secrets {
		if g.deny == nil {
			out = append(out, swap{secret: g.s, part: partGRPC, form: formBase64})
		}
	}
	return out
}

// wireGRPC hands j the values bound read, and where it logs.
func (p *Proxy) wireGRPC(j *grpcJob, vals map[*Secret]string, ent *access, host, path string) {
	if j == nil {
		return
	}
	j.vals = map[*Secret]string{}
	for _, g := range j.secrets {
		if g.deny == nil {
			j.vals[g.s] = vals[g.s]
		}
	}
	l := grpcLog{p, ent, host, path}
	j.skipped, j.refused = l.skipped, l.refused
}

// grpcLog is where a job's request logs, from the transport's goroutine.
type grpcLog struct {
	p          *Proxy
	ent        *access
	host, path string
}

func (l grpcLog) skipped(why string) {
	l.p.logLimited(slog.LevelWarn, "request body not inspected", l.ent.Sandbox+skipLimit, "host", l.host, "method", l.ent.Method, "path", l.path, "reason", why, "sandbox", l.ent.Sandbox)
}

func (l grpcLog) refused(err error) {
	l.p.logLimited(slog.LevelWarn, "refuse", l.ent.Sandbox, "sandbox", l.ent.Sandbox, "host", l.ent.Host, "method", l.ent.Method, "path", l.path, "reason", clip(err.Error()))
}

// rewrite reads out's body through the job; a swap changes its length.
func (j *grpcJob) rewrite(out *http.Request) {
	if j == nil {
		return
	}
	out.Body = j.reader(out.Body)
	out.ContentLength = -1
	out.Header.Del("Content-Length")
	out.GetBody = nil
}

// credentials notes on resp why messages went on unread (when the
// request's own body note hasn't), and is creds with the secrets the job
// swapped so far, for the answer's refusal hint.
func (j *grpcJob) credentials(resp *http.Response, ent *access, creds []string) []string {
	if j == nil {
		return creds
	}
	if n := j.skipNote(); n != "" && ent.bodySkip == "" {
		resp.Header.Add("Proxy-Status", proxyNote("request body not inspected: "+n))
	}
	for _, n := range j.swapped() {
		if !slices.Contains(creds, n) {
			creds = append(slices.Clip(creds), n)
		}
	}
	return creds
}

// answer makes the answer's body end in the refusal once a message was
// refused, never in the server's own status. A server can read the cut
// request as ended and answer grpc-status 0 (an HTTP/1.1 one does when
// the TLS close reaches it before the connection is gone), or send its
// status before it has read the request at all; either would tell the
// client its refused message went through. So the server's status waits
// for the request's verdict (verdict) wherever it rides: at the body's
// end (gRPC's trailers follow it), in a gRPC-Web trailer frame, or, for
// a gRPC-Web request answered in another form (base64 text, compressed
// as the proxy left it), anywhere: its first byte waits. A refusal cuts
// the client's stream instead.
func (j *grpcJob) answer(resp *http.Response) {
	if j == nil || resp.StatusCode == http.StatusSwitchingProtocols { // an upgrade's body is the connection
		return
	}
	b := &refusedEnd{ReadCloser: resp.Body, j: j}
	if resp.Request != nil && isGRPCWeb(resp.Request.Header.Get("Content-Type")) {
		// Frames the proxy can read (binary, not left compressed) show
		// where the trailers are; in any other form they could be
		// anywhere.
		b.frames = isGRPC(resp.Header.Get("Content-Type")) && len(contentCodings(resp.Header)) == 0
		b.hold = !b.frames && resp.StatusCode < http.StatusMultipleChoices // an HTTP error is no OK
	}
	resp.Body = b
}

// isGRPCWeb: a gRPC-Web media type, binary or text.
func isGRPCWeb(contentType string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "application/grpc-web")
}

// modifyResponse runs next on the answer to a request with a job, unless
// a message was refused first: then the client gets the refusal
// (errorHandler), not the server's answer to a cut request. An answer
// whose headers carry the call's OK (gRPC's trailers-only form) waits
// for the request's verdict first. An answer it lets through ends
// in any later refusal (answer), over every reader next put on its body.
func (j *grpcJob) modifyResponse(next func(*http.Response) error) func(*http.Response) error {
	if j == nil {
		return next
	}
	return func(resp *http.Response) error {
		if err := j.refusal(); err != nil {
			return err
		}
		if gs := resp.Header.Get("Grpc-Status"); gs != "" && !grpcFailed(gs) {
			if err := j.verdict(true); err != nil {
				return err
			}
		}
		if err := next(resp); err != nil {
			return err
		}
		j.answer(resp)
		return nil
	}
}

// grpcFailed: a grpc-status that ends the call failed (a number other
// than 0), so it needs no verdict. Anything else could read as OK.
func grpcFailed(status string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(status))
	return err == nil && n != 0
}

// refusedEnd is an answer's body whose server status waits for its job's
// verdict and gives way to a refusal (answer).
type refusedEnd struct {
	io.ReadCloser
	j      *grpcJob
	frames bool    // gRPC-Web framing: a trailer frame (flag 0x80) waits too
	hold   bool    // the first read waits
	pre    [5]byte // a frame's prefix
	out    []byte  // read, not yet handed on
	left   int64   // the current frame's bytes still to hand on
	err    error
}

func (b *refusedEnd) Read(p []byte) (int, error) {
	if b.hold {
		b.hold = false
		b.err = b.j.verdict(false)
	}
	if b.err != nil && len(b.out) == 0 {
		return 0, b.err
	}
	if !b.frames {
		n, err := b.ReadCloser.Read(p)
		return n, b.end(err)
	}
	if len(b.out) == 0 && b.left == 0 {
		b.err = b.prefix()
	}
	if len(b.out) > 0 {
		n := copy(p, b.out)
		b.out = b.out[n:]
		return n, nil
	}
	if b.err != nil {
		return 0, b.err
	}
	n, err := b.ReadCloser.Read(p[:min(int64(len(p)), b.left)])
	b.left -= int64(n)
	return n, b.end(err)
}

// prefix reads the next frame's prefix into out; a trailer frame's waits
// for the verdict. A cut prefix goes on as it came, then the error.
func (b *refusedEnd) prefix() error {
	n, err := io.ReadFull(b.ReadCloser, b.pre[:])
	switch {
	case n == 0 && err != nil:
		return b.end(err)
	case err != nil:
		b.out = b.pre[:n]
		return err
	case b.pre[0]&0x80 != 0: // gRPC-Web's trailers: the call's status
		if verr := b.j.verdict(true); verr != nil {
			return verr
		}
	}
	b.out, b.left = b.pre[:], int64(binary.BigEndian.Uint32(b.pre[1:]))
	return nil
}

// end is err, unless it's the body's end and the verdict is a refusal.
func (b *refusedEnd) end(err error) error {
	if errors.Is(err, io.EOF) {
		if verr := b.j.verdict(true); verr != nil {
			return verr
		}
	}
	return err
}

// errorHandler answers a request whose message was refused before an
// answer came as any refusal (logged already), else as next does.
func (j *grpcJob) errorHandler(next func(http.ResponseWriter, *http.Request, error), upErr *error, status *int) func(http.ResponseWriter, *http.Request, error) {
	if j == nil {
		return next
	}
	return func(w http.ResponseWriter, r *http.Request, err error) {
		rerr := j.refusal()
		if rerr == nil {
			next(w, r, err)
			return
		}
		*upErr = &blocked{reason: fixedReason(rerr)}
		setProxyStatus(w.Header(), "http_request_denied", fixedReason(rerr))
		proxyError(w, r, "secret-proxy: refused: "+rerr.Error(), http.StatusForbidden)
		*status = http.StatusForbidden
	}
}

// settle is the access line's names with the secrets the job swapped,
// and its error: a refusal after the answer began cut the stream (answer).
func (j *grpcJob) settle(names []string, upErr error) ([]string, error) {
	if j == nil {
		return names, upErr
	}
	for _, n := range j.swapped() {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	if rerr := j.refusal(); rerr != nil && upErr == nil {
		upErr = &blocked{reason: fixedReason(rerr)}
	}
	return names, upErr
}
