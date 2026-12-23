package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A refusal reaches a gRPC client as a gRPC error, which it reports
// with the reason: PERMISSION_DENIED in grpc-status, the reason in
// grpc-message, on an HTTP 200 with no message (Trailers-Only), and
// Proxy-Status as on any refusal. Any other client still gets the 403.
func TestGRPCRefusalIsGRPCError(t *testing.T) {
	e := newTestEnv(t)
	call := func(ct string) *http.Response {
		t.Helper()
		c := e.h2Client()
		if h1, ok := strings.CutPrefix(ct, "h1 "); ok { // gRPC-Web's own transport
			ct, c = h1, e.client()
		}
		req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/grpc.Echo/Unary", bytes.NewReader(grpcFrame("hi")))
		req.Header.Set("Content-Type", ct)
		req.Header.Set("TE", "trailers")
		req.Header.Set("X-Other", ph) // a header TEST_KEY doesn't declare
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for _, ct := range []string{"application/grpc", "application/grpc+proto", "application/grpc-web+proto", "h1 application/grpc-web"} {
		resp := call(ct) //nolint:bodyclose // call closed it
		ct = strings.TrimPrefix(ct, "h1 ")
		msg, _ := url.PathUnescape(resp.Header.Get("Grpc-Message"))
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Grpc-Status") != "7" || !strings.Contains(msg, "refused: TEST_KEY placeholder in header X-Other") {
			t.Errorf("%s: %s, grpc-status %q, grpc-message %q", ct, resp.Status, resp.Header.Get("Grpc-Status"), msg)
		}
		if want, _, _ := strings.Cut(ct, "+"); resp.Header.Get("Content-Type") != want {
			t.Errorf("%s: content-type %q, want %q", ct, resp.Header.Get("Content-Type"), want)
		}
		if ps := resp.Header.Get("Proxy-Status"); !strings.Contains(ps, "http_request_denied") {
			t.Errorf("%s: Proxy-Status %q", ct, ps)
		}
	}
	resp := call("application/json") //nolint:bodyclose // call closed it
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Grpc-Status") != "" {
		t.Errorf("a JSON client got %s, grpc-status %q; want the 403", resp.Status, resp.Header.Get("Grpc-Status"))
	}
	if e.seenCount() != 0 {
		t.Error("a refused request reached the server")
	}
	// An upstream that can't be reached: UNAVAILABLE, with the cause.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	e.mu.Lock()
	e.routes = map[string]string{apiHost + ":443": closed}
	e.mu.Unlock()
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/grpc.Echo/Unary", bytes.NewReader(grpcFrame("hi")))
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err = e.h2Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if msg, _ := url.PathUnescape(resp.Header.Get("Grpc-Message")); resp.StatusCode != http.StatusOK || resp.Header.Get("Grpc-Status") != "14" || !strings.Contains(msg, "connection refused") {
		t.Errorf("unreachable upstream: %s, grpc-status %q, grpc-message %q", resp.Status, resp.Header.Get("Grpc-Status"), msg)
	}
}

// grpc-message is percent-encoded outside printable ASCII, and "%" too.
func TestGRPCMessageEncoding(t *testing.T) {
	for in, want := range map[string]string{
		"plain text: ok":  "plain text: ok",
		"100% sure":       "100%25 sure",
		"line\nbreak":     "line%0Abreak",
		"caf\u00e9":       "caf%C3%A9",
		"tab\tand\x7fdel": "tab%09and%7Fdel",
	} {
		if got := grpcMessage(in); got != want {
			t.Errorf("grpcMessage(%q) = %q, want %q", in, got, want)
		}
	}
	// grpcio drops metadata past 16 KiB, the reason with it: a long one
	// is cut, never inside a character.
	long := grpcMessage("a" + strings.Repeat("é", 4000)) // byte 1024 falls inside an é
	if len(long) > 4<<10 || !strings.HasSuffix(long, "%C3%A9 ...") {
		t.Errorf("a long message: %d bytes, ending %q", len(long), long[len(long)-12:])
	}
}

// grpcio, the gRPC of Python (and of the Google Cloud client libraries),
// trusts only its own roots unless GRPC_DEFAULT_SSL_ROOTS_FILE_PATH names
// others: with what `env` prints, it reaches a bound host through the
// proxy and its metadata is swapped; without that variable it refuses
// the proxy's certificate. Skipped without uv, or when uv can't fetch
// grpcio.
func TestGRPCPythonClient(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	py := uvWith(t, "grpcio")
	e := newTestEnv(t)
	call := `import os,grpc
ch=grpc.secure_channel("` + apiHost + `:443",grpc.ssl_channel_credentials())
f=ch.unary_unary("/grpc.Echo/Unary")
print(f(b"hi",metadata=(("authorization","Bearer "+os.environ["TEST_KEY"]),),timeout=10).decode())`
	env := e.optIn(t)
	out, err := py(env, call)
	if err != nil || !strings.Contains(out, "auth=Bearer "+ph) {
		t.Fatalf("%v\n%s", err, out)
	}
	if s := e.lastSeen(t); s.auth != "Bearer "+realVal {
		t.Errorf("the server read authorization %q, want the real value", s.auth)
	}
	// A refusal reaches grpcio's caller as PERMISSION_DENIED, the reason
	// whole (no message: Trailers-Only).
	refused := `import os,grpc
ch=grpc.secure_channel("` + apiHost + `:443",grpc.ssl_channel_credentials())
f=ch.unary_unary("/grpc.Echo/Unary")
try:
    f(b"hi",metadata=(("x-other",os.environ["TEST_KEY"]),),timeout=10)
except grpc.RpcError as err:
    print(err.code(), err.details())`
	if out, err := py(env, refused); err != nil || !strings.Contains(out, "StatusCode.PERMISSION_DENIED secret-proxy: refused: TEST_KEY placeholder in header X-Other") {
		t.Errorf("a refusal: %v\n%s", err, out)
	}
	var without []string
	for _, kv := range env {
		if !strings.HasPrefix(kv, "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=") {
			without = append(without, kv)
		}
	}
	if out, err := py(without, call); err == nil || !strings.Contains(out, "CERTIFICATE_VERIFY_FAILED") {
		t.Errorf("without GRPC_DEFAULT_SSL_ROOTS_FILE_PATH grpcio got through (%v): drop it from env\n%s", err, out)
	}
}

// uvWith is a runner of Python snippets with pkgs, through uv, in a
// clean environment (PATH, a fresh HOME and env), offline once pkgs are
// in uv's cache; it skips the test without uv or when uv can't get them.
func uvWith(t *testing.T, pkgs ...string) func(env []string, code string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("uv"); err != nil {
		t.Skip("uv not installed")
	}
	home := t.TempDir()
	args := []string{"run", "--no-project"}
	for _, p := range pkgs {
		args = append(args, "--with", p)
	}
	warm := exec.Command("uv", append(args, "python", "-c", "pass")...)
	warm.Env = append(filterEnv(os.Environ(), "PROXY", "CERT", "BUNDLE", "GRPC"), "HOME="+home, "UV_CACHE_DIR="+uvCacheDir())
	if out, err := warm.CombinedOutput(); err != nil {
		t.Skipf("uv can't get %v: %v\n%s", pkgs, err, out)
	}
	return func(env []string, code string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "uv", append(args, "python", "-I", "-c", code)...)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TMPDIR=" + os.TempDir(), "UV_OFFLINE=1", "UV_CACHE_DIR=" + uvCacheDir()}, env...)
		cmd.Dir = t.TempDir()
		out, err := cmd.CombinedOutput()
		if bytes.Contains(out, []byte(realVal)) {
			t.Fatal("client output contains the real value")
		}
		return string(out), err
	}
}

// check and doctor tell the proxy's own gRPC error (no body, the verdict
// in grpc-status) from the API's by the access line, as for a JSON
// check_url: a store that can't give the value is the proxy's 503, with
// its fix, never "the placeholder went out as-is".
func TestCheckReadsOwnGRPCError(t *testing.T) {
	for _, ct := range []string{"application/json", "application/grpc"} {
		t.Run(ct, func(t *testing.T) {
			e, state := doctorEnv(t, "/opencli")
			e.editConfig(t, func(c *Config) {
				k := c.secret("TEST_KEY")
				k.CheckMethod, k.CheckBody, k.CheckContentType = http.MethodPost, "\x00\x00\x00\x00\x00", ct
			})
			if err := os.Remove(filepath.Join(e.storeDir, "TEST_KEY")); err != nil {
				t.Fatal(err)
			}
			e.proxy.forceReload()
			f := newFakeSys(t, "darwin")
			err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv)
			if out := f.out.String(); err == nil || !strings.Contains(out, "the proxy answered it itself: TEST_KEY unavailable") || !strings.Contains(err.Error(), "set TEST_KEY") {
				t.Errorf("check: %s%v", out, err)
			}
			f = newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath)...)
			f.probeProxy = proxyAnswers
			if err := Doctor(state, e.cfgPath, nil, f.SysEnv); err == nil || !strings.Contains(f.out.String(), "from the proxy itself: TEST_KEY unavailable") {
				t.Errorf("doctor: %v\n%s", err, f.out.String())
			}
		})
	}
}

// Once a message was refused, the answer ends in the refusal, which cuts
// the client's stream, never in the server's own end, and an answer that
// comes after it is the refusal; without one, it ends as the server
// ended it.
func TestGRPCAnswerEndsInRefusal(t *testing.T) {
	j := &grpcJob{}
	j.closeBody() // the request is over: nothing more to judge
	resp := &http.Response{Body: io.NopCloser(strings.NewReader("frame"))}
	j.answer(resp)
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "frame" {
		t.Errorf("no refusal: %q, %v", b, err)
	}
	rf := &refusal{"refused", "refused"}
	j.refuse = rf
	resp = &http.Response{Body: io.NopCloser(strings.NewReader("frame"))}
	j.answer(resp)
	if b, err := io.ReadAll(resp.Body); !errors.Is(err, rf) || string(b) != "frame" {
		t.Errorf("refused: %q, %v", b, err)
	}
	// An answer that comes after the refusal is the refusal.
	ran := false
	if err := j.modifyResponse(func(*http.Response) error { ran = true; return nil })(&http.Response{Body: http.NoBody}); !errors.Is(err, rf) || ran { //nolint:bodyclose // http.NoBody: nothing to close
		t.Errorf("answer after a refusal: %v, next ran %v", err, ran)
	}
	var none *grpcJob // not a gRPC request with a grpc location
	resp = &http.Response{Body: http.NoBody}
	none.answer(resp)
	if resp.Body != http.NoBody {
		t.Error("no job: the body was wrapped")
	}
}

// The server's status waits for the request's verdict wherever it rides:
// a gRPC-Web trailer frame (the messages before it go on), the answer's
// headers (trailers-only), the body's end, or anywhere in a gRPC-Web
// request's answer the proxy can't read frames in (text, compressed): its
// first byte. The status ends the judging: a message begun after it is
// judged by no one, while a message already arriving is judged and may
// refuse. A verdict that doesn't come in time cuts the
// call; a read after the end fails.
func TestGRPCStatusWaitsForVerdict(t *testing.T) {
	rf := &refusal{"refused", "refused"}
	data, trailer := grpcFrameB(0, []byte("msg")), grpcWebTrailer("grpc-status:0\r\n")
	webReq := &http.Request{Header: http.Header{"Content-Type": {"application/grpc-web+proto"}}}
	// answered is the body j hands on of an answer to webReq, its
	// Content-Type and Content-Encoding ct and enc.
	answered := func(j *grpcJob, ct, enc string, body []byte) io.ReadCloser {
		resp := &http.Response{Header: http.Header{"Content-Type": {ct}}, Body: io.NopCloser(bytes.NewReader(body)), Request: webReq}
		if enc != "" {
			resp.Header.Set("Content-Encoding", enc)
		}
		j.answer(resp)
		return resp.Body
	}
	readAll := func(r io.Reader) <-chan error {
		done := make(chan error, 1)
		go func() { _, err := io.Copy(io.Discard, r); done <- err }()
		return done
	}
	pending := func(t *testing.T, done <-chan error, what string) {
		t.Helper()
		select {
		case err := <-done:
			t.Fatalf("%s went before the verdict (%v)", what, err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	refuse := func(j *grpcJob) {
		j.mu.Lock()
		j.refuse = rf
		j.mu.Unlock()
		j.endRead(true)
	}
	arriving := func() *grpcJob { // a read under way, a message arriving
		j := &grpcJob{}
		j.startRead()
		j.arriving()
		return j
	}

	t.Run("trailer frame", func(t *testing.T) {
		j := arriving()
		body := answered(j, "application/grpc-web+proto", "", slices.Concat(data, trailer))
		got := make([]byte, len(data))
		if _, err := io.ReadFull(body, got); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("the message before the trailers: %q, %v", got, err)
		}
		done := readAll(body)
		pending(t, done, "the trailer frame")
		j.closeBody() // closed mid-read: that read may still refuse
		pending(t, done, "the trailer frame, the body closed mid-read")
		refuse(j)
		if err := <-done; !errors.Is(err, rf) {
			t.Errorf("the trailers' read: %v, want the refusal", err)
		}
		if j.startRead() {
			t.Error("a read after the end may judge")
		}
	})
	t.Run("read waiting for a message", func(t *testing.T) {
		j := &grpcJob{}
		j.startRead()
		if b, err := io.ReadAll(answered(j, "application/grpc-web+proto", "", trailer)); err != nil || !bytes.Equal(b, trailer) {
			t.Errorf("%q, %v, want the server's trailers", b, err)
		}
		if j.arriving() {
			t.Error("a message begun after the status may be judged")
		}
	})
	t.Run("trailers-only", func(t *testing.T) {
		j := arriving()
		resp := &http.Response{Header: http.Header{"Content-Type": {"application/grpc-web+proto"}, "Grpc-Status": {"0"}}, Body: http.NoBody, Request: webReq}
		ran := false
		done := make(chan error, 1)
		go func() { done <- j.modifyResponse(func(*http.Response) error { ran = true; return nil })(resp) }() //nolint:bodyclose // http.NoBody: nothing to close
		pending(t, done, "the headers")
		refuse(j)
		if err := <-done; !errors.Is(err, rf) || ran {
			t.Errorf("headers with the status: %v, next ran %v", err, ran)
		}
	})
	for name, a := range map[string]struct{ ct, enc string }{
		"text":       {"application/grpc-web-text+proto", ""},
		"compressed": {"application/grpc-web+proto", "gzip"}, // as the proxy left it: frames it can't read
	} {
		t.Run(name, func(t *testing.T) {
			j := &grpcJob{}
			j.startRead()
			done := readAll(answered(j, a.ct, a.enc, trailer))
			pending(t, done, "the first byte")
			j.endRead(true) // the request's end, nothing refused
			if err := <-done; err != nil {
				t.Errorf("%v", err)
			}
		})
	}
	t.Run("end", func(t *testing.T) {
		j := arriving()
		resp := &http.Response{Header: http.Header{"Content-Type": {"application/grpc"}}, Body: io.NopCloser(bytes.NewReader(data))}
		j.answer(resp)
		done := readAll(resp.Body)
		pending(t, done, "the body's end")
		refuse(j)
		if err := <-done; !errors.Is(err, rf) {
			t.Errorf("the end: %v, want the refusal", err)
		}
	})
	t.Run("no verdict in time", func(t *testing.T) {
		defer func(d time.Duration) { grpcVerdictWait = d }(grpcVerdictWait)
		grpcVerdictWait = 50 * time.Millisecond
		j := arriving()
		if b, err := io.ReadAll(answered(j, "application/grpc-web+proto", "", trailer)); !errors.Is(err, errGRPCUnjudged) || len(b) != 0 {
			t.Errorf("%q, %v, want the cut", b, err)
		}
	})
}

// A trailers-only grpc-status that isn't a number other than 0 could
// read as OK, so it waits for the verdict.
func TestGRPCFailedStatus(t *testing.T) {
	for status, failed := range map[string]bool{"16": true, "7": true, "0": false, "00": false, "+0": false, "x": false} {
		if grpcFailed(status) != failed {
			t.Errorf("grpc-status %q failed: %v", status, !failed)
		}
	}
}
