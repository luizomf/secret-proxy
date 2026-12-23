package app

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// zstdWindowFrame is plain in one zstd frame, a raw block, whose header
// asks for a window of 1<<log bytes (an encoder writing a small body
// declares a window that fits it instead).
func zstdWindowFrame(plain []byte, log int) []byte {
	b := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, byte(log-10) << 3} // magic; no size, no single segment; the window
	h := uint32(1) | uint32(len(plain))<<3                       // last block, raw
	return append(append(b, byte(h), byte(h>>8), byte(h>>16)), plain...)
}

// brLargeWindow is a valid large-window (RFC 9841) brotli stream
// (brotli's own test vector), a 1 KiB window marked large.
var brLargeWindow = []byte("\x11\x0a\x22\x00\x02\x42\x72\x6f\x74\x6c\x69\x20\x50\x44\x46\x20\x73\x74\x72\x65\x61\x6d\x0a\x03")

// encodeAs compresses plain in coding c, as a server would.
func encodeAs(tb testing.TB, c string, plain []byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	switch c {
	case "gzip", "x-gzip", "GZIP":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	case "br":
		w = brotli.NewWriter(&buf)
	case "zstd":
		zw, err := zstd.NewWriter(&buf)
		if err != nil {
			tb.Fatal(err)
		}
		w = zw
	default:
		tb.Fatalf("encodeAs: no coding %q", c)
	}
	if _, err := w.Write(plain); err != nil {
		tb.Fatal(err)
	}
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

// codingUpstream serves apiHost and compresses every answer as the path
// says, whatever the request's Accept-Encoding (which it records): some
// CDNs and appliances do. The body echoes Authorization, as an error page
// quoting the request would.
func codingUpstream(t *testing.T, e *testEnv, h2 bool) *sync.Map {
	t.Helper()
	var asked sync.Map // path -> Accept-Encoding received
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), h2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.URL.Path, r.Header.Get("Accept-Encoding"))
		plain := []byte(strings.Repeat("auth="+r.Header.Get("Authorization")+"\n", 20))
		body := plain
		switch p := r.URL.Path; p {
		case "/gzip", "/x-gzip", "/GZIP", "/deflate", "/br", "/zstd":
			body = encodeAs(t, p[1:], plain)
			w.Header().Set("Content-Encoding", p[1:])
		case "/lines": // identity on the first line, gzip on the second
			body = encodeAs(t, "gzip", plain)
			w.Header()["Content-Encoding"] = []string{"identity", "gzip"}
		case "/big-zstd", "/big-br": // 24 MiB decoded, past every window
			plain = bytes.Repeat(plain, 24<<20/len(plain))
			body = encodeAs(t, p[5:], plain)
			w.Header().Set("Content-Encoding", p[5:])
		case "/compress": // plain bytes under a coding the proxy can't decode
			w.Header().Set("Content-Encoding", "compress")
		case "/zstd-window": // a 16 MiB window, past RFC 9659's 8
			body = zstdWindowFrame(plain, 24)
			w.Header().Set("Content-Encoding", "zstd")
		case "/zstd-segment": // one 9 MiB segment: its window is all of it
			big := bytes.Repeat(plain, 9<<20/len(plain)+1)
			zw, _ := zstd.NewWriter(nil, zstd.WithWindowSize(16<<20))
			body = zw.EncodeAll(big, nil)
			w.Header().Set("Content-Encoding", "zstd")
		case "/br-large": // large-window brotli (RFC 9841), a 1 GiB window
			body = brLargeWindow
			w.Header().Set("Content-Encoding", "br")
		case "/padded": // the value echoed where the 502 quotes the coding, past a clip
			w.Header().Set("Content-Encoding", "br, "+strings.Repeat("x", 160)+r.Header.Get("Authorization"))
		case "/stacked": // two codings: gzip, then br over it
			body = encodeAs(t, "br", encodeAs(t, "gzip", plain))
			w.Header().Set("Content-Encoding", "gzip, br")
		case "/stacked-zstd": // zstd over gzip, one header line each
			body = encodeAs(t, "zstd", encodeAs(t, "gzip", plain))
			w.Header()["Content-Encoding"] = []string{"gzip", "zstd"}
		case "/twice": // gzip twice, one header line each
			body = encodeAs(t, "gzip", encodeAs(t, "gzip", plain))
			w.Header()["Content-Encoding"] = []string{"gzip", "gzip"}
		case "/partial": // a 206 slice of a gzip body
			gz := encodeAs(t, "gzip", plain)
			body = gz[:len(gz)/2]
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(body)-1, len(gz)))
			w.WriteHeader(http.StatusPartialContent)
		case "/corrupt-gzip", "/corrupt-br", "/corrupt-zstd": // a good start, then garbage
			c := p[len("/corrupt-"):]
			enc := encodeAs(t, c, plain)
			body = slices.Concat(enc[:len(enc)/2], bytes.Repeat([]byte{0xff}, 64))
			w.Header().Set("Content-Encoding", c)
		case "/nocontent":
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(http.StatusNoContent)
			return
		case "/empty":
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", "0")
			return
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Encoding", "br")
			return
		}
		w.Write(body)
	}))
	return &asked
}

// An answer compressed whether asked or not reaches the client decoded
// and scrubbed; one the proxy can't decode never reaches it.
func TestResponseUnaskedEncoding(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "h1"
		if h2 {
			name = "h2"
		}
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			asked := codingUpstream(t, e, h2)
			// Accept-Encoding set by hand: Go's client then shows the
			// answer as it came, coded or not.
			hdr := func(kv ...string) map[string]string {
				h := map[string]string{"Authorization": "Bearer " + ph, "Accept-Encoding": "identity"}
				for i := 0; i+1 < len(kv); i += 2 {
					h[kv[i]] = kv[i+1]
				}
				return h
			}
			decoded := func(path string, h map[string]string, wantAE string) {
				t.Helper()
				resp, body := e.do("GET", "https://"+apiHost+path, h, "")
				if strings.Contains(body, realVal) {
					t.Errorf("%s: the real value reached the client", path)
				}
				if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Content-Encoding")) > 0 || !strings.Contains(body, "auth=Bearer "+ph) {
					t.Errorf("%s: %d %v %q, want 200, plain and scrubbed", path, resp.StatusCode, resp.Header.Values("Content-Encoding"), clip(body))
				}
				if got, _ := asked.Load(path); got != wantAE {
					t.Errorf("%s: upstream asked for %q, want %q", path, got, wantAE)
				}
			}
			for _, path := range []string{"/gzip", "/x-gzip", "/GZIP", "/deflate", "/br", "/zstd", "/lines"} {
				decoded(path, hdr(), "gzip")
			}
			// 24 MiB through an 8 MiB (zstd) or 16 MiB (br) window: the
			// decoders stream, so a big answer passes whole.
			for _, path := range []string{"/big-zstd", "/big-br"} {
				resp, body := e.do("GET", "https://"+apiHost+path, hdr(), "")
				line := "auth=Bearer " + ph + "\n"
				if resp.StatusCode != http.StatusOK || len(body) < 20<<20 || strings.Count(body, line)*len(line) != len(body) {
					t.Errorf("%s: %d, %d bytes, want 24 MiB of scrubbed lines", path, resp.StatusCode, len(body))
				}
			}
			// A Range goes out as identity (no slice of a coded body to
			// decode); a server compressing anyway is decoded all the same.
			decoded("/gzip", hdr("Range", "bytes=0-"), "identity")

			// The client's Connection header can't take the proxy's
			// Accept-Encoding away (Go's transport would then ask for gzip,
			// decode one layer and drop every Content-Encoding line).
			decoded("/lines", hdr("Connection", "Accept-Encoding"), "gzip")
			for _, c := range []struct {
				path string
				hdr  map[string]string
			}{
				{"/compress", hdr()},
				{"/padded", hdr()},
				{"/stacked", hdr()},
				{"/stacked-zstd", hdr()},
				{"/twice", hdr()},
				{"/partial", hdr()},
				{"/twice", hdr("Connection", "Accept-Encoding")},
				{"/stacked", hdr("Connection", "Accept-Encoding")},
			} {
				path := c.path
				resp, body := e.do("GET", "https://"+apiHost+path, c.hdr, "")
				if strings.Contains(body, "REALSECRET") || strings.Contains(body, "auth=") {
					t.Errorf("%s: the answer reached the client: %q", path, clip(body))
				}
				if resp.StatusCode != http.StatusBadGateway || !strings.Contains(resp.Header.Get("Proxy-Status"), "http_response_content_coding") ||
					!strings.Contains(body, "can't decode") {
					t.Errorf("%s: %d %q %q, want 502 http_response_content_coding", path, resp.StatusCode, resp.Header.Get("Proxy-Status"), clip(body))
				}
			}

			// Garbage past a good start, or a window past the limits (a
			// memory bomb): the answer is cut, nothing of it coded, and
			// the log says why.
			for _, path := range []string{"/corrupt-gzip", "/corrupt-br", "/corrupt-zstd", "/zstd-window", "/zstd-segment", "/br-large"} {
				req, err := http.NewRequest(http.MethodGet, "https://"+apiHost+path, nil)
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range hdr() {
					req.Header.Set(k, v)
				}
				before := strings.Count(e.logBuf.String(), `"msg":"response body cut"`)
				var b []byte
				resp, rerr := e.client().Do(req) // cut before the headers (h2, or h1 when the abort beats ReverseProxy's head flush): an error here
				if rerr == nil {
					b, rerr = io.ReadAll(resp.Body)
					resp.Body.Close()
				}
				if rerr == nil || bytes.Contains(b, []byte(realVal)) {
					t.Errorf("%s: read %q, %v; want it cut", path, clip(string(b)), rerr)
				}
				if strings.HasPrefix(path, "/zstd-") || path == "/br-large" {
					if len(b) > 0 {
						t.Errorf("%s: %d bytes passed, want none", path, len(b))
					}
				}
				waitFor(t, path+"'s response body cut line", func() bool {
					return strings.Count(e.logBuf.String(), `"msg":"response body cut"`) > before
				})
			}

			// No content, nothing to decode: the answer passes as it came.
			for _, c := range []struct{ method, path string }{{"HEAD", "/head"}, {"GET", "/nocontent"}, {"GET", "/empty"}} {
				resp, _ := e.do(c.method, "https://"+apiHost+c.path, hdr(), "")
				if resp.StatusCode/100 != 2 {
					t.Errorf("%s %s: %d, want it passed on", c.method, c.path, resp.StatusCode)
				}
			}
		})
	}
}

// The decoders' memory limits hold whatever the stream claims: a zstd
// window over 8 MiB (declared, or one segment as big as the body) and
// large-window brotli fail before anything is allocated, while a body
// many times their window streams through.
func TestDecoderLimits(t *testing.T) {
	read := func(c string, b []byte) (int, error) {
		t.Helper()
		zr, err := decoderFor(c)(bytes.NewReader(b))
		if err != nil {
			return 0, err
		}
		defer zr.Close()
		n, err := io.Copy(io.Discard, zr)
		return int(n), err
	}
	plain := []byte("auth=REALVALUE\n")
	if n, err := read("zstd", zstdWindowFrame(plain, 23)); err != nil || n != len(plain) {
		t.Errorf("an 8 MiB window: %d, %v, want it decoded", n, err)
	}
	if _, err := read("zstd", zstdWindowFrame(plain, 24)); !errors.Is(err, zstd.ErrWindowSizeExceeded) {
		t.Errorf("a 16 MiB window: %v, want ErrWindowSizeExceeded", err)
	}
	if _, err := read("zstd", zstdWindowFrame(plain, 41)); !errors.Is(err, zstd.ErrWindowSizeExceeded) {
		t.Errorf("a 2 TiB window: %v, want ErrWindowSizeExceeded", err)
	}
	big := bytes.Repeat(plain, 9<<20/len(plain)+1)
	zw, _ := zstd.NewWriter(nil, zstd.WithWindowSize(16<<20))
	seg := zw.EncodeAll(big, nil)
	var h zstd.Header
	if err := h.Decode(seg); err != nil || !h.SingleSegment || h.FrameContentSize < 9<<20 {
		t.Fatalf("not one 9 MiB segment: %+v, %v", h, err)
	}
	if _, err := read("zstd", seg); !errors.Is(err, zstd.ErrDecoderSizeExceeded) && !errors.Is(err, zstd.ErrWindowSizeExceeded) {
		t.Errorf("one 9 MiB segment: %v, want it refused", err)
	}
	// Valid large-window brotli: it decodes only with the extension on.
	if n, err := read("br", brLargeWindow); err == nil || n != 0 {
		t.Errorf("large-window brotli: %d, %v, want it refused", n, err)
	}
	if b, err := io.ReadAll(brotli.NewReaderOptions(bytes.NewReader(brLargeWindow), brotli.ReaderOptions{LargeWindow: true})); err != nil || len(b) == 0 {
		t.Errorf("the large-window vector isn't valid: %q, %v", b, err)
	}

	// A body whose upstream broke off between two zstd frames (or
	// anywhere) is cut, not passed as whole.
	for _, c := range []string{"zstd", "br", "gzip"} {
		src := io.MultiReader(bytes.NewReader(encodeAs(t, c, plain)), iotest.ErrReader(io.ErrUnexpectedEOF))
		cut := ""
		d := &decodedBody{src: io.NopCloser(src), open: decoderFor(c), coding: c, cut: func(r string) { cut = r }}
		if b, err := io.ReadAll(d); err == nil || cut != "" {
			t.Errorf("%s, upstream cut: %q, %v, cut %q; want an error, not blamed on the coding", c, b, err, cut)
		}
	}
	huge := bytes.Repeat(plain, 48<<20/len(plain))
	for _, c := range []string{"zstd", "br"} {
		if n, err := read(c, encodeAs(t, c, huge)); err != nil || n != len(huge) {
			t.Errorf("%s, 48 MiB: %d, %v, want it whole", c, n, err)
		}
	}
	if decoderFor("compress") != nil || decoderFor("gzip, br") != nil {
		t.Error("a coding the proxy doesn't decode has a decoder")
	}
}
