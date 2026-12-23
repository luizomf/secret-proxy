package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// smallBodies shrinks bodyCap and bodyMax for a test, and bodies' MiB
// with them: bodyMax stays 32 of them.
func smallBodies(t *testing.T, bodyCapTo, bodyMaxTo int64) {
	t.Helper()
	oldCap, oldMax, oldMiB := bodyCap, bodyMax, mib
	bodyCap, bodyMax, mib = bodyCapTo, bodyMaxTo, bodyMaxTo/32
	t.Cleanup(func() { bodyCap, bodyMax, mib = oldCap, oldMax, oldMiB })
}

// encoderFor writes a body in content coding enc, as a client would.
func encoderFor(t *testing.T, enc string, w io.Writer) io.WriteCloser {
	t.Helper()
	switch enc {
	case "gzip":
		return gzip.NewWriter(w)
	case "deflate":
		return zlib.NewWriter(w)
	case "br":
		return brotli.NewWriter(w)
	case "zstd":
		z, err := zstd.NewWriter(w)
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
	t.Fatalf("no encoder for %q", enc)
	return nil
}

func multipartBody(parts ...string) string {
	return strings.Join(parts, "") + "--xYz--\r\n"
}

func mpField(name, v string) string {
	return "--xYz\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + v + "\r\n"
}

func mpFile(name, v string) string {
	return "--xYz\r\nContent-Disposition: form-data; name=\"" + name + "\"; filename=\"f.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n" + v + "\r\n"
}

const mpCT = "multipart/form-data; boundary=xYz"

// TestMultipartSwap: a declared form field in a multipart body's text
// part is swapped, its length set again, also compressed; in a file part
// it goes out as it came.
func TestMultipartSwap(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	t.Run("text field", func(t *testing.T) {
		n := e.seenCount()
		body := multipartBody(mpField("note", "hi"), mpFile("upload", "bytes "+phLoc), mpField("client_secret", phLoc))
		resp, _ := e.do(http.MethodPost, "https://"+apiHost+"/up", map[string]string{"Content-Type": mpCT}, body)
		resp.Body.Close()
		s := e.allSeen()[n]
		want := multipartBody(mpField("note", "hi"), mpFile("upload", "bytes "+phLoc), mpField("client_secret", realLoc))
		if resp.StatusCode != http.StatusOK || s.body != want || s.clen != int64(len(want)) {
			t.Errorf("status %d, server got %q (Content-Length %d)", resp.StatusCode, s.body, s.clen)
		}
	})
	t.Run("file part", func(t *testing.T) {
		n := e.seenCount()
		body := multipartBody(mpFile("client_secret", phLoc))
		resp, _ := e.do(http.MethodPost, "https://"+apiHost+"/up", map[string]string{"Content-Type": mpCT}, body)
		resp.Body.Close()
		if s := e.allSeen()[n]; resp.StatusCode != http.StatusOK || s.body != body {
			t.Errorf("status %d, server got %q; want it unswapped", resp.StatusCode, s.body)
		}
	})
	t.Run("field also in the query", func(t *testing.T) {
		n := e.seenCount()
		body := multipartBody(mpField("client_secret", phLoc))
		resp, _ := e.do(http.MethodPost, "https://"+apiHost+"/up?client_secret=x", map[string]string{"Content-Type": mpCT}, body)
		resp.Body.Close()
		if s := e.allSeen()[n]; resp.StatusCode != http.StatusOK || s.body != body {
			t.Errorf("status %d, server got %q; want it unswapped", resp.StatusCode, s.body)
		}
	})
	for _, enc := range []string{"gzip", "br", "zstd"} {
		t.Run(enc, func(t *testing.T) {
			var buf strings.Builder
			w := encoderFor(t, enc, &buf)
			_, _ = io.WriteString(w, multipartBody(mpField("client_secret", phLoc)))
			w.Close()
			n := e.seenCount()
			resp, _ := e.do(http.MethodPost, "https://"+apiHost+"/up", map[string]string{"Content-Type": mpCT, "Content-Encoding": enc}, buf.String())
			resp.Body.Close()
			// Swapped, it goes out decoded (TestCodedEchoScrubbed).
			s := e.allSeen()[n]
			if resp.StatusCode != http.StatusOK || s.body != multipartBody(mpField("client_secret", realLoc)) || s.header.Get("Content-Encoding") != "" || s.clen != int64(len(s.body)) {
				t.Errorf("status %d, server got %q (Content-Encoding %q)", resp.StatusCode, s.body, s.header.Get("Content-Encoding"))
			}
		})
	}
}

// A real value with a line break can't stand in a multipart field (the
// stores refuse one, but a token endpoint's answer isn't a store): the
// request is refused.
func TestMultipartValueWithLineBreak(t *testing.T) {
	sw := swap{secret: &Secret{Name: "NL_KEY"}, part: partBody, form: formMultipart}
	for _, v := range []string{"a\r\n--xYz", "a\nb", "a\rb"} {
		if why := sw.misfit(v); !strings.Contains(why, "line break") || !strings.Contains(why, "secret-proxy set NL_KEY") {
			t.Errorf("%q: misfit %q", v, why)
		}
	}
	if why := sw.misfit("a b;c\"=d"); why != "" {
		t.Errorf("a value without line breaks: misfit %q", why)
	}
}

// A rotating refresh token goes only in a form-encoded refresh grant
// (what RFC 6749 has token endpoints take): in a multipart body it is
// refused.
func TestRotateNotInMultipart(t *testing.T) {
	s := &Secret{Name: "RT", Placeholder: phLoc, Form: []string{"refresh_token"}, Rotate: []string{"/refresh_token"}}
	body := multipartBody(mpField("grant_type", "refresh_token"), mpField("refresh_token", phLoc))
	r, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/token", strings.NewReader(body))
	r.Header.Set("Content-Type", mpCT)
	sw := swap{secret: s, part: partBody, form: formMultipart}
	var rf *refusal
	if err := refreshGrant([]swap{sw}, &reqBody{raw: []byte(body), plain: []byte(body)}, r); !errors.As(err, &rf) {
		t.Errorf("a multipart refresh grant: %v, want a refusal", err)
	}
}

// bigJSON is a JSON body past the bodyCap bigBodiesSmall sets, under its
// bodyMax, with LOC_KEY's placeholder at its declared pointer.
var bigJSON = `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 1000) + `"}`

// bigBodiesSmall shrinks bodyCap and bodyMax around bigJSON.
func bigBodiesSmall(t *testing.T) {
	t.Helper()
	smallBodies(t, 64, 4096)
}

// A body past bodyCap takes a slot and is swapped (up to bodyMax), with
// its new length; the slot is given back when the request ends.
func TestBigBodySwapped(t *testing.T) {
	bigBodiesSmall(t)
	big := bigJSON
	e := newTestEnv(t)
	e.withLocations(t)
	for _, chunked := range []bool{false, true} {
		n := e.seenCount()
		req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", strings.NewReader(big))
		if chunked {
			req.Body = io.NopCloser(strings.NewReader(big))
			req.ContentLength = -1
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		want := strings.Replace(big, phLoc, realLoc, 1)
		if s := e.allSeen()[n]; resp.StatusCode != http.StatusOK || s.body != want || s.clen != int64(len(want)) {
			t.Errorf("chunked=%v: status %d, server got %d bytes (Content-Length %d)", chunked, resp.StatusCode, len(s.body), s.clen)
		}
	}
	waitSlots(t)
}

// With every slot taken, a body past bodyCap goes out unswapped, whole,
// and the log says why: over HTTP/1.1, and over HTTP/2 with a body past
// the stream's flow-control window (the wait for a slot must not run the
// read deadline out, which on h2 cuts the body).
func TestBigBodyBusy(t *testing.T) {
	smallBodies(t, 64, 4<<20)
	defer func(d time.Duration) { bodyReadTimeout = d }(bodyReadTimeout)
	bodyReadTimeout = 200 * time.Millisecond
	for _, tc := range []struct {
		name string
		h2   bool
		body string
	}{
		{"h1", false, bigJSON},
		{"h2", true, `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 3<<20) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withLocations(t)
			for range cap(bigBodies) {
				bigBodies <- struct{}{}
			}
			c := e.client()
			if tc.h2 {
				c = e.h2Client()
			}
			req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := c.Do(req)
			for range cap(bigBodies) {
				<-bigBodies
			}
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if s := e.allSeen(); resp.StatusCode != http.StatusOK || len(s) != 1 || s[0].body != tc.body {
				t.Errorf("status %d, %d requests upstream; want the body whole and unswapped", resp.StatusCode, len(s))
			}
			if tc.h2 && resp.ProtoMajor != 2 {
				t.Errorf("proto %s", resp.Proto)
			}
			if !strings.Contains(e.logBuf.String(), "busy") {
				t.Error("not logged")
			}
		})
	}
}

// Past bodyCap, the rest of a body has bigBodyReadTimeout, not
// bodyReadTimeout.
func TestBigBodySlow(t *testing.T) {
	bigBodiesSmall(t)
	big := bigJSON
	// The first bodyCap bytes come in time; the rest has
	// bigBodyReadTimeout.
	defer func(d, b time.Duration) { bodyReadTimeout, bigBodyReadTimeout = d, b }(bodyReadTimeout, bigBodyReadTimeout)
	bodyReadTimeout, bigBodyReadTimeout = 200*time.Millisecond, 5*time.Second
	e := newTestEnv(t)
	e.withLocations(t)
	conn := e.rawConnect(t, apiHost+":443", apiHost)
	fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", apiHost, len(big), big[:100])
	time.Sleep(500 * time.Millisecond)
	if _, err := io.WriteString(conn, big[100:]); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || e.seenCount() != 1 || e.allSeen()[0].body != strings.Replace(big, phLoc, realLoc, 1) {
		t.Errorf("status %d; want 200 and the swapped body upstream", resp.StatusCode)
	}
	waitSlots(t)
}

// pacedBodies shrinks the big-body pace so a test can run behind it.
func pacedBodies(t *testing.T) {
	t.Helper()
	bigBodiesSmall(t)
	r, g, st, to := bigBodyMinRate, bigBodyGrace, bigBodyStall, bigBodyReadTimeout
	t.Cleanup(func() { bigBodyMinRate, bigBodyGrace, bigBodyStall, bigBodyReadTimeout = r, g, st, to })
	bigBodyMinRate, bigBodyGrace, bigBodyStall, bigBodyReadTimeout = 1000, 200*time.Millisecond, 400*time.Millisecond, 10*time.Second
}

// A body past bodyCap that keeps coming, but under bigBodyMinRate, gives
// its slot back and goes out unswapped, whole: slow senders can't hold
// every slot.
func TestBigBodyTooSlow(t *testing.T) {
	pacedBodies(t)
	big := bigJSON
	e := newTestEnv(t)
	e.withLocations(t)
	conn := e.rawConnect(t, apiHost+":443", apiHost)
	fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", apiHost, len(big), big[:100])
	// 100 bytes a second, a tenth of the pace, then the rest at once.
	for i := 100; i < 200; i += 10 {
		time.Sleep(100 * time.Millisecond)
		if _, err := io.WriteString(conn, big[i:i+10]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.WriteString(conn, big[200:]); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || e.seenCount() != 1 || e.allSeen()[0].body != big {
		t.Errorf("status %d; want 200 and the body whole and unswapped", resp.StatusCode)
	}
	if !strings.Contains(e.logBuf.String(), "too slow") {
		t.Error("not logged")
	}
	waitSlots(t)
}

// A body past bodyCap that stops for bigBodyStall past its pace is cut:
// nothing goes upstream, and the slot comes back.
func TestBigBodyStalled(t *testing.T) {
	pacedBodies(t)
	big := bigJSON
	e := newTestEnv(t)
	e.withLocations(t)
	conn := e.rawConnect(t, apiHost+":443", apiHost)
	fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", apiHost, len(big), big[:100])
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status %d, want 400 (or the connection closed)", resp.StatusCode)
		}
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("cut after %s", took)
	}
	if n := e.seenCount(); n != 0 {
		t.Errorf("%d requests upstream", n)
	}
	waitSlots(t)
}

// Past bodyMax, a body goes out unswapped, whole.
func TestBigBodyPastMax(t *testing.T) {
	bigBodiesSmall(t)
	e := newTestEnv(t)
	e.withLocations(t)
	noSpool(t, e)
	huge := `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 5000) + `"}`
	resp, _ := e.do(http.MethodPost, "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/json"}, huge)
	resp.Body.Close()
	if s := e.allSeen(); resp.StatusCode != http.StatusOK || s[0].body != huge {
		t.Errorf("status %d; want the body whole and unswapped", resp.StatusCode)
	}
	waitSlots(t)
}

// waitSlots waits for every big-body slot to come back.
func waitSlots(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); len(bigBodies) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d big-body slots still taken", len(bigBodies))
		}
	}
}

func TestBodyMediaMultipart(t *testing.T) {
	if got := bodyMedia([]string{"multipart/form-data; boundary=x"}); got != "multipart" {
		t.Errorf("bodyMedia = %q, want multipart", got)
	}
	cfg := &Config{Secrets: []Secret{{Name: "LOC_KEY", Placeholder: phLoc, Hosts: []string{apiHost}, Form: []string{"client_secret"}}}}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if !cfg.wantsBody(nil, apiHost, "443", true, "multipart") {
		t.Error("a form binding doesn't want a multipart body")
	}
	body := []byte(multipartBody(mpField("client_secret", phLoc)))
	if swaps, err := planBody(cfg, nil, apiHost, "443", &url.URL{Path: "/"}, "multipart", "xYz", body); err != nil || len(swaps) != 1 || swaps[0].form != formMultipart {
		t.Errorf("planBody: %d swaps, %v", len(swaps), err)
	}
}

// A body of unknown length that turns out past bodyMax gives its slot
// back once what was read has gone on, not when the exchange ends.
func TestBigBodySkippedFreesSlot(t *testing.T) {
	bigBodiesSmall(t)
	e := newTestEnv(t)
	e.withLocations(t)
	noSpool(t, e)
	release := make(chan struct{})
	slots := make(chan int, 1)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		time.Sleep(50 * time.Millisecond)
		slots <- len(bigBodies)
		<-release
		_, _ = io.WriteString(w, "ok")
	}))
	huge := `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 5000) + `"}`
	done := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", io.NopCloser(strings.NewReader(huge)))
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/json")
		resp, err := e.client().Do(req)
		if err != nil {
			done <- nil
			return
		}
		resp.Body.Close()
		done <- resp
	}()
	select {
	case n := <-slots:
		if n != 0 {
			t.Errorf("%d slots still taken while the request is in flight", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request never reached the server")
	}
	close(release)
	if resp := <-done; resp == nil || resp.StatusCode != http.StatusOK {
		t.Errorf("response %v", resp)
	}
}

// spliceBytes writes the same body splice does, and refuses what it
// refuses.
func TestSpliceBytes(t *testing.T) {
	s := &Secret{Name: "LOC_KEY"}
	value := func(*Secret) string { return "r&al" }
	v := "a=PH&b=PH&c"
	for _, sws := range [][]swap{
		nil,
		{{secret: s, start: 2, end: 4, put: plainEnc}},
		{{secret: s, start: 7, end: 9, put: queryEnc}, {secret: s, start: 2, end: 4, put: plainEnc}},
		{{secret: s, start: 2, end: 4, put: plainEnc}, {secret: s, start: 3, end: 5, put: plainEnc}},
		{{secret: s, start: 9, end: 12, put: plainEnc}},
	} {
		want, werr := splice(v, sws, value)
		got, gerr := spliceBytes([]byte(v), sws, value)
		if string(got) != want || (werr == nil) != (gerr == nil) {
			t.Errorf("%v: %q, %v; splice %q, %v", sws, got, gerr, want, werr)
		}
	}
}

// TestBigBodyMemory measures what four slots hold at once, each with a
// body of bodyMax (identity and gzip JSON), and keeps the peak inside
// the bound bigBodies documents.
func TestBigBodyMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates about a gigabyte")
	}
	e := newTestEnv(t)
	e.withLocations(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, "ok")
	}))
	// This test measures peak memory, not latency: the default client
	// timeout fails it on a loaded machine (several checks side by side).
	// Only a hung request should, much later.
	client := e.client()
	client.Timeout = 5 * time.Minute
	head := `{"client_secret":"` + phLoc + `","pad":"`
	// Random base64 barely compresses: gzip's worst case, near enough.
	pad := make([]byte, (bodyMax-int64(len(head))-2)*3/4)
	_, _ = rand.Read(pad)
	plain := head + base64.StdEncoding.EncodeToString(pad) + `"}`
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = io.WriteString(zw, plain)
	_ = zw.Close()
	for _, tc := range []struct {
		enc   string
		body  []byte
		bound int64 // per slot
	}{
		{"", []byte(plain), 4 * bodyMax},
		{"gzip", gz.Bytes(), 6 * bodyMax},
	} {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		base := ms.HeapInuse
		var peak uint64
		stop := make(chan struct{})
		sampled := make(chan struct{})
		go func() {
			defer close(sampled)
			for {
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapInuse)
				select {
				case <-stop:
					return
				case <-time.After(2 * time.Millisecond):
				}
			}
		}()
		var wg sync.WaitGroup
		for range cap(bigBodies) {
			wg.Go(func() {
				req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", bytes.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
				if tc.enc != "" {
					req.Header.Set("Content-Encoding", tc.enc)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("status %d", resp.StatusCode)
				}
			})
		}
		wg.Wait()
		close(stop)
		<-sampled
		per := int64(peak-base) / int64(cap(bigBodies))
		t.Logf("enc %q: peak %d MiB over the baseline, %d MiB a slot (%d MiB bodies)", tc.enc, (peak-base)>>20, per>>20, bodyMax>>20)
		if per > tc.bound {
			t.Errorf("enc %q: %d MiB a slot, over %d", tc.enc, per>>20, tc.bound>>20)
		}
	}
	waitSlots(t)
}

// TestCodedEchoScrubbed: a server that ignores the request's
// Content-Encoding and echoes the bytes it got. Coded again, the swapped
// body would carry the real value as compressed bits, which the scrub
// can't see and the client decodes (it did, for all four codings). Sent
// decoded, the echo carries it verbatim and is scrubbed.
func TestCodedEchoScrubbed(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	}))
	plain := `{"client_secret":"` + phLoc + `","text":"` + strings.Repeat("the quick brown fox jumps over the lazy dog ", 40) + `"}`
	for _, enc := range []string{"gzip", "deflate", "br", "zstd"} {
		var buf bytes.Buffer
		zw := encoderFor(t, enc, &buf)
		_, _ = io.WriteString(zw, plain)
		_ = zw.Close()
		req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", enc)
		resp, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(got) != plain {
			t.Errorf("%s: the echo isn't the body, scrubbed, decoded (%d bytes)", enc, len(got))
		}
		if zr, err := decoderFor(enc)(bytes.NewReader(got)); err == nil {
			if dec, _ := io.ReadAll(zr); bytes.Contains(dec, []byte(realLoc)) {
				t.Errorf("%s: the echo decodes to the real value", enc)
			}
		}
	}
}

// noSpool sets bodies.max_mb to bodyMax: nothing is spooled.
func noSpool(t *testing.T, e *testEnv) {
	t.Helper()
	e.editConfig(t, func(c *Config) { c.Bodies = &BodyLimits{MaxMB: int(bodyMax / mib)} })
}

// A JSON refresh grant is read as its top-level members, every one:
// duplicates kept in order, a value that isn't a string as NUL (null as
// ""), and anything but exactly one JSON object refused.
func TestJSONMembers(t *testing.T) {
	got, err := jsonMembers([]byte(`{"grant_type":"a","n":1,"grant_type":"b","o":{"x":"y"},"z":null}`))
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{"grant_type": {"a", "b"}, "n": {"\x00"}, "o": {"\x00"}, "z": {""}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("members %q, want %q", got, want)
	}
	for _, b := range []string{``, `[]`, `"x"`, `{"a":"b"`, `{"a":}`, `{"a":"b"} {}`, `{"a":"b"}x`, `{"a" "b"}`} {
		if _, err := jsonMembers([]byte(b)); err == nil {
			t.Errorf("%q: read, want an error", b)
		}
	}
}
