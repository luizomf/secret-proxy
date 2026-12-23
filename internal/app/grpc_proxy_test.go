package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// grpcPut is TEST_KEY's grpc location in these tests: a Secret Manager
// AddSecretVersion's shape (smMsg) on a method of the fake upstream's
// echoing gRPC service.
const grpcPut = "/grpc.Chat/Put"

// withGRPC gives TEST_KEY a grpc location at field 2/1 of grpcPut's
// messages; h2 serves the bound host over HTTP/2, as gRPC servers do
// (else the fake upstream's HTTP/1.1, which the proxy may meet too).
func (e *testEnv) withGRPC(t *testing.T, h2 bool) {
	t.Helper()
	e.editConfig(t, func(c *Config) { c.Secrets[0].GRPC = []string{grpcPut + "/2/1"} })
	if h2 {
		e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, upstreamNames), true, http.HandlerFunc(e.serve))
	}
}

// grpcCall sends msgs to method as one gRPC call, with hdr, and returns
// the answer, its messages read whole.
// grpcAnswer is what grpcCall read of an answer, its body read and closed.
type grpcAnswer struct {
	Status          string
	StatusCode      int
	Header, Trailer http.Header
}

func (e *testEnv) grpcCall(t *testing.T, method string, hdr map[string]string, frames ...[]byte) (*grpcAnswer, []string) {
	t.Helper()
	a, msgs, err := e.grpcTry(method, hdr, frames...)
	if err != nil {
		t.Fatal(err)
	}
	return a, msgs
}

// grpcTry is grpcCall for a call that may fail before its answer: a
// stream the proxy cuts can reach the client as a reset.
func (e *testEnv) grpcTry(method string, hdr map[string]string, frames ...[]byte) (*grpcAnswer, []string, error) {
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+method, bytes.NewReader(slices.Concat(frames...)))
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.h2Client().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	var msgs []string
	for {
		m, err := readGRPCFrame(resp.Body)
		if err != nil {
			break
		}
		msgs = append(msgs, m)
	}
	return &grpcAnswer{resp.Status, resp.StatusCode, resp.Header, resp.Trailer}, msgs, nil
}

// seenBodies is what the upstream read on path, one entry a message.
func (e *testEnv) seenBodies(path string) []string {
	var out []string
	for _, s := range e.allSeen() {
		if s.path == path {
			out = append(out, s.body)
		}
	}
	return out
}

// A gRPC message holding the placeholder at its declared field reaches
// the server with the real value there, every length around it written
// again and the CRC32C beside it recomputed; its echo comes back as the
// placeholder; another method's messages, and anything else, go as they
// came. Over an HTTP/2 upstream (gRPC's) and an HTTP/1.1 one.
func TestGRPCSwap(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		t.Run(map[bool]string{true: "h2", false: "h1"}[h2], func(t *testing.T) {
			e := newTestEnv(t)
			e.withGRPC(t, h2)
			other := pbBytes(1, []byte("no field here "+ph))
			resp, msgs := e.grpcCall(t, grpcPut, nil, grpcFrameB(0, smMsg(ph)), grpcFrameB(0, other), grpcFrameB(0, smMsg(ph+"\n")))
			if resp.StatusCode != http.StatusOK || resp.Trailer.Get("Grpc-Status") != "0" {
				t.Fatalf("%s, grpc-status %q (%s)", resp.Status, resp.Trailer.Get("Grpc-Status"), resp.Header.Get("Grpc-Message"))
			}
			if got, want := e.seenBodies(grpcPut), []string{string(smMsg(realVal)), string(other), string(smMsg(realVal + "\n"))}; !slices.Equal(got, want) {
				t.Errorf("the server read %q\nwant %q", got, want)
			}
			// The echo: scrubbed, the value's own lengths aside.
			if len(msgs) != 3 || !strings.Contains(msgs[0], ph) || strings.Contains(strings.Join(msgs, ""), realVal) || msgs[1] != string(other) {
				t.Errorf("echo %q", msgs)
			}
			if a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodPost }); a.Verdict != verdictSwapped || !slices.Equal(a.Secrets, []string{"TEST_KEY"}) {
				t.Errorf("access %+v", a)
			}
			// Another method: no field declared there, the messages go
			// as they came, unnoted.
			resp, _ = e.grpcCall(t, "/grpc.Chat/Get", nil, grpcFrameB(0, smMsg(ph)))
			if got := e.seenBodies("/grpc.Chat/Get"); !slices.Equal(got, []string{string(smMsg(ph))}) || resp.Header.Get("Proxy-Status") != "" {
				t.Errorf("another method: the server read %q, Proxy-Status %q", got, resp.Header.Get("Proxy-Status"))
			}
		})
	}
}

// A client stream is read message by message: each reaches the server,
// swapped, and is answered while the request is still open. Over an
// HTTP/2 upstream and an HTTP/1.1 one.
func TestGRPCSwapStream(t *testing.T) {
	t.Run("h2", func(t *testing.T) { grpcSwapStream(t, true) })
	t.Run("h1", func(t *testing.T) { grpcSwapStream(t, false) })
}

// grpcSwapStream is TestGRPCSwapStream over an HTTP/2 upstream (h2) or
// an HTTP/1.1 one.
func grpcSwapStream(t *testing.T, h2 bool) { //nolint:thelper // a subtest's body, not a helper: each failure names its own line
	e := newTestEnv(t)
	e.withGRPC(t, h2)
	if !h2 {
		dial := e.proxy.Dial
		e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return lingerClose{c}, nil
		}
	}
	pr, pw := io.Pipe()
	defer pw.Close()
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+grpcPut, pr)
	req.Header.Set("Content-Type", "application/grpc")
	got := make(chan *http.Response, 1)
	go func() {
		resp, err := e.h2Client().Do(req) //nolint:bodyclose // the test closes it once received
		if err != nil {
			t.Error(err)
		}
		got <- resp
	}()
	if _, err := pw.Write(grpcFrameB(0, smMsg(ph))); err != nil {
		t.Fatal(err)
	}
	resp := <-got
	if resp == nil {
		t.FailNow()
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	for i := range 2 {
		if i == 1 {
			if _, err := pw.Write(grpcFrameB(0, smMsg(ph))); err != nil {
				t.Fatal(err)
			}
		}
		done := make(chan string, 1)
		go func() { m, _ := readGRPCFrame(br); done <- m }()
		select {
		case m := <-done:
			if !strings.Contains(m, ph) {
				t.Fatalf("reply %d: %q", i, m)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("reply %d stalled: the message waited for the stream's end", i)
		}
		if n := len(e.seenBodies(grpcPut)); n != i+1 || e.seenBodies(grpcPut)[i] != string(smMsg(realVal)) {
			t.Fatalf("after message %d the server read %q", i, e.seenBodies(grpcPut))
		}
	}
	// A message refused once the answer began: the stream is cut, the
	// message never reaches the server, and the access line says blocked.
	// The client's read fails: never a clean end with the server's
	// grpc-status 0, which an HTTP/1.1 server sends once it reads the cut
	// request as ended (lingerClose holds the window for it).
	if _, err := pw.Write(grpcFrameB(0, smMsg("KEY="+ph))); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, br); err == nil || resp.Trailer.Get("Grpc-Status") == "0" {
		t.Errorf("the refused stream ended as the server ended it (%v, grpc-status %q)", err, resp.Trailer.Get("Grpc-Status"))
	}
	if a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodPost }); a.Verdict != verdictBlocked {
		t.Errorf("access %+v", a)
	}
	if n := len(e.seenBodies(grpcPut)); n != 2 {
		t.Errorf("the server read %d messages", n)
	}
}

// lingerClose holds an upstream connection open a moment past its Close:
// the window a loaded host can open between a TLS close_notify and the
// socket's close, in which an HTTP/1.1 server reads the request as ended
// and answers.
type lingerClose struct{ net.Conn }

func (c lingerClose) Close() error {
	time.Sleep(300 * time.Millisecond)
	return c.Conn.Close()
}

// A message the proxy refuses (the placeholder beside something else at
// its field) never reaches the server; the client gets the reason as a
// gRPC error. One it can't read goes as it came, and the answer says why.
//
// The error goes in the answer's headers only while they haven't gone:
// the unary method's server answers once it has read the request, so
// the refusal always comes first. The two-way one (grpcPut) answers
// before it reads, and which comes first is the scheduler's call; either
// way the message never reaches it, the call never ends OK, and the
// access line says blocked.
func TestGRPCSwapRefusedAndNoted(t *testing.T) {
	t.Run("h2", func(t *testing.T) { grpcSwapRefusedAndNoted(t, true) })
	t.Run("h1", func(t *testing.T) { grpcSwapRefusedAndNoted(t, false) })
}

// grpcSwapRefusedAndNoted is TestGRPCSwapRefusedAndNoted over an HTTP/2
// upstream (h2) or an HTTP/1.1 one.
func grpcSwapRefusedAndNoted(t *testing.T, h2 bool) { //nolint:thelper // a subtest's body, not a helper: each failure names its own line
	e := newTestEnv(t)
	e.withGRPC(t, h2)
	const unary = "/grpc.Store/Put"
	e.editConfig(t, func(c *Config) { c.Secrets[0].GRPC = append(c.Secrets[0].GRPC, unary+"/2/1") })
	resp, _ := e.grpcCall(t, unary, nil, grpcFrameB(0, smMsg("KEY="+ph)))
	msg, _ := url.PathUnescape(resp.Header.Get("Grpc-Message"))
	if resp.Header.Get("Grpc-Status") != "7" || !strings.Contains(msg, "TEST_KEY placeholder in field 2/1 of a gRPC message") {
		t.Errorf("%s, grpc-status %q, grpc-message %q", resp.Status, resp.Header.Get("Grpc-Status"), msg)
	}
	// Cut, never a whole (empty) request the server would run.
	if got := e.seenBodies(unary); len(got) != 0 {
		t.Errorf("the server read %q", got)
	}
	if a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodPost }); a.Verdict != verdictBlocked || a.Status != http.StatusForbidden {
		t.Errorf("access %+v", a)
	}

	// (A reset before the answer's headers is a cut too.)
	if resp, _, err := e.grpcTry(grpcPut, nil, grpcFrameB(0, smMsg("KEY="+ph))); err == nil && (resp.Header.Get("Grpc-Status") == "0" || resp.Trailer.Get("Grpc-Status") == "0") {
		t.Errorf("two-way: the refused call ended OK (%s)", resp.Status)
	}
	if got := e.seenBodies(grpcPut); len(got) != 0 {
		t.Errorf("two-way: the server read %q", got)
	}
	if a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodPost }); a.Verdict != verdictBlocked {
		t.Errorf("two-way: access %+v", a)
	}

	// A coding the proxy doesn't decode: as it came, noted. (The
	// unary method again: the note goes on the answer only when
	// its headers haven't gone yet.)
	frame := grpcFrameB(1, smMsg(ph))
	resp, _ = e.grpcCall(t, unary, map[string]string{"Grpc-Encoding": "snappy"}, frame)
	if ps := resp.Header.Get("Proxy-Status"); !strings.Contains(ps, "request body not inspected: a message compressed in a coding the proxy doesn't decode") {
		t.Errorf("Proxy-Status %q", ps)
	}
	// A field given twice: as it came, noted.
	dup := grpcFrameB(0, slices.Concat(smMsg(ph), pbBytes(2, nil)))
	resp, _ = e.grpcCall(t, unary, nil, dup)
	if ps := resp.Header.Get("Proxy-Status"); !strings.Contains(ps, unreadDuplicateField) {
		t.Errorf("duplicate: Proxy-Status %q", ps)
	}
	if got := e.seenBodies(unary); !slices.Equal(got, []string{string(frame), string(dup)}) {
		t.Errorf("the server read %q", got)
	}
}

// A gRPC-Web server may send its status before it has read the request:
// in a trailer frame in the body, or in the headers (trailers-only). A
// message the proxy refuses after that never lets the call end with the
// server's OK: the status waits until the request can't be refused any
// more, and the refusal takes its place. The client sends its message
// slowly, and the server's OK reaches the proxy in the middle of it.
// Over an HTTP/2 upstream and an HTTP/1.1 one.
func TestGRPCWebEarlyStatusRefused(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		for _, method := range []string{"/grpc.Early/Put", "/grpc.EarlyHead/Put"} {
			t.Run(map[bool]string{true: "h2", false: "h1"}[h2]+method, func(t *testing.T) {
				grpcWebEarlyStatusRefused(t, h2, method)
			})
		}
	}
}

// grpcWebEarlyStatusRefused is TestGRPCWebEarlyStatusRefused for one
// upstream and method.
func grpcWebEarlyStatusRefused(t *testing.T, h2 bool, method string) { //nolint:thelper // a subtest's body, not a helper: each failure names its own line
	e := newTestEnv(t)
	e.withGRPC(t, h2)
	e.editConfig(t, func(c *Config) { c.Secrets[0].GRPC = append(c.Secrets[0].GRPC, method+"/2/1") })
	msg := grpcFrameB(0, smMsg("KEY="+ph))
	pr, pw := io.Pipe()
	defer pr.Close()
	go func() {
		_, _ = pw.Write(msg[:3])
		time.Sleep(200 * time.Millisecond) // the message has begun at the proxy
		close(e.earlyGo)
		time.Sleep(300 * time.Millisecond) // the server's OK is there
		_, _ = pw.Write(msg[3:])
		pw.Close()
	}()
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+method, pr)
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	resp, err := e.h2Client().Do(req)
	if err == nil { // a reset before the answer's headers is a cut too
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("Grpc-Status") == "0" || bytes.Contains(body, []byte("grpc-status:0")) {
			t.Errorf("the refused call ended OK: %s, body %q", resp.Status, body)
		}
	}
	if a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodPost }); a.Verdict != verdictBlocked {
		t.Errorf("access %+v", a)
	}
	if got := e.seenBodies(method); len(got) != 0 {
		t.Errorf("the server read %q", got)
	}
}

// A server may end the call while the client is still sending (a client
// stream it answers early): its status goes on at once, the client's
// later sends going nowhere, never held until the proxy gives up. Over
// an HTTP/2 upstream and an HTTP/1.1 one.
func TestGRPCServerEndsFirst(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		for method, want := range map[string]string{"/grpc.Done/Put": "0", "/grpc.DoneHead/Put": "16", "/grpc.DoneWeb/Put": "0"} {
			t.Run(map[bool]string{true: "h2", false: "h1"}[h2]+method, func(t *testing.T) {
				grpcServerEndsFirst(t, h2, method, want)
			})
		}
	}
}

// grpcServerEndsFirst is TestGRPCServerEndsFirst for one upstream and
// method.
func grpcServerEndsFirst(t *testing.T, h2 bool, method, want string) { //nolint:thelper // a subtest's body, not a helper: each failure names its own line
	e := newTestEnv(t)
	e.withGRPC(t, h2)
	e.editConfig(t, func(c *Config) { c.Secrets[0].GRPC = append(c.Secrets[0].GRPC, method+"/2/1") })
	pr, pw := io.Pipe()
	defer pw.Close() // the client's send side stays open until the test ends
	go func() { _, _ = pw.Write(grpcFrameB(0, smMsg(ph))) }()
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+method, pr)
	web := strings.HasPrefix(method, "/grpc.DoneWeb/")
	req.Header.Set("Content-Type", map[bool]string{true: "application/grpc-web+proto", false: "application/grpc"}[web])
	req.Header.Set("TE", "trailers")
	start := time.Now()
	resp, err := e.h2Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Errorf("the answer was cut: %v", err)
	}
	got := resp.Header.Get("Grpc-Status") + resp.Trailer.Get("Grpc-Status")
	if web && bytes.Contains(body, []byte("grpc-status:0")) {
		got = "0"
	}
	if got != want || time.Since(start) > 3*time.Second {
		t.Errorf("%s, grpc-status %q after %v; want %q at once", resp.Status, got, time.Since(start).Round(time.Millisecond), want)
	}
}

// TestGRPCSwapFailClosed: a gRPC call's value is read before the call
// goes: a store that can't give it gets UNAVAILABLE, with nothing sent.
// A placeholder at a declared field that may not be swapped there (out of
// its scope, a sandbox it isn't granted to) is refused with the fix.
func TestGRPCSwapFailClosed(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "GRPC_MISSING", Placeholder: "gm-proxymanagedGRPCMISSING0000", Hosts: []string{apiHost}, GRPC: []string{grpcPut + "/2/1"}},
			Secret{Name: "GRPC_SCOPED", Placeholder: "gs-proxymanagedGRPCSCOPED00000", Hosts: []string{apiHost}, GRPC: []string{"/grpc.Store/Get/2/1"}, Scope: []string{"/v1/**"}},
		)
	})
	resp, _ := e.grpcCall(t, grpcPut, nil, grpcFrameB(0, smMsg(ph)))
	msg, _ := url.PathUnescape(resp.Header.Get("Grpc-Message"))
	if resp.Header.Get("Grpc-Status") != "14" || !strings.Contains(msg, "GRPC_MISSING unavailable") || e.seenCount() != 0 {
		t.Errorf("%s, grpc-status %q, %q, %d sent", resp.Status, resp.Header.Get("Grpc-Status"), msg, e.seenCount())
	}
	// A unary method, whose server answers once it has read the request:
	// the refusal always comes before the answer's headers.
	resp, _ = e.grpcCall(t, "/grpc.Store/Get", nil, grpcFrameB(0, smMsg("gs-proxymanagedGRPCSCOPED00000")))
	msg, _ = url.PathUnescape(resp.Header.Get("Grpc-Message"))
	if resp.Header.Get("Grpc-Status") != "7" || !strings.Contains(msg, "GRPC_SCOPED placeholder on a path outside its scope") || len(e.seenBodies("/grpc.Store/Get")) != 0 {
		t.Errorf("scoped elsewhere: grpc-status %q, %q, the server read %q", resp.Header.Get("Grpc-Status"), msg, e.seenBodies("/grpc.Store/Get"))
	}
}

// A sandbox not granted the secret, on a host it reaches for another one,
// gets the refusal and fix; nothing of the message is sent. (A sandbox
// granted nothing there is tunneled, never read, as for every location.)
func TestGRPCSwapSandboxNotGranted(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) {
		c.Secrets[0].GRPC = []string{"/grpc.Store/Put/2/1"}
		c.Secrets = append(c.Secrets, Secret{Name: "GRANTED", Placeholder: "gr-proxymanagedGRANTED000000", Hosts: []string{apiHost}, Headers: []string{"X-Granted"}})
	})
	c := e.sandboxed(t, Sandbox{Name: "bot", Allow: []string{apiHost}, Secrets: []string{"GRANTED"}})
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/grpc.Store/Put", bytes.NewReader(grpcFrameB(0, smMsg(ph))))
	req.Header.Set("Content-Type", "application/grpc")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	msg, _ := url.PathUnescape(resp.Header.Get("Grpc-Message"))
	if resp.Header.Get("Grpc-Status") != "7" || !strings.Contains(msg, "TEST_KEY is not granted to sandbox bot") || len(e.seenBodies("/grpc.Store/Put")) != 0 {
		t.Errorf("grpc-status %q, %q, the server read %q", resp.Header.Get("Grpc-Status"), msg, e.seenBodies("/grpc.Store/Put"))
	}
}

// What a gRPC secret goes with: never a token (its value is read before
// the call), a TOTP code, a SigV4 key, a client certificate or Digest.
func TestGRPCConfigCombinations(t *testing.T) {
	const loc = "/pkg.Svc/Put/2/1"
	base := func() Secret {
		return Secret{Name: "G", Placeholder: "g-proxymanagedG000000000", Hosts: []string{"api.example.com"}, GRPC: []string{loc}}
	}
	if err := (&Config{Secrets: []Secret{base()}}).validate(); err != nil {
		t.Fatalf("alone: %v", err)
	}
	with := func(f func(*Secret)) []Secret { s := base(); f(&s); return []Secret{s} }
	for name, c := range map[string]struct {
		secrets []Secret
		want    string
	}{
		"oauth":       {with(func(s *Secret) { s.OAuth = &OAuth{TokenURL: "https://oauth2.example.com/token", Grant: grantRefresh} }), "grpc don't go with oauth"},
		"jwt":         {with(func(s *Secret) { s.JWT = &JWT{} }), "grpc don't go with oauth"},
		"issued_by":   {with(func(s *Secret) { s.IssuedBy = &IssuedBy{URL: "https://login.example.com/token"} }), "grpc don't go with oauth"},
		"rotate":      {with(func(s *Secret) { s.Rotate = []string{"/token"}; s.JSON = []string{"/token"} }), "rotate"},
		"totp":        {with(func(s *Secret) { s.TOTP = &TOTP{} }), "totp doesn't go with grpc"},
		"client_cert": {with(func(s *Secret) { s.ClientCert = "K" }), "a client_cert secret has no other location"},
		"digest":      {with(func(s *Secret) { s.Digest = &Digest{Username: "u"} }), "digest"},
		"sigv4 key": {[]Secret{
			func() Secret { s := base(); s.SigV4 = &SigV4{SecretKey: "SK"}; return s }(),
			{Name: "SK", Placeholder: "sk-proxymanaged-000000000000", Hosts: []string{"api.example.com"}},
		}, "sigv4"},
		"sigv4 secret_key": {[]Secret{
			{Name: "AK", Placeholder: "AKIAproxymanaged0000", Hosts: []string{"api.example.com"}, SigV4: &SigV4{SecretKey: "G"}},
			base(),
		}, ""},
	} {
		err := (&Config{Secrets: c.secrets}).validate()
		if err == nil || c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
}

// planGRPC decides each secret's deny before the dial: an SNI that isn't
// the host (an IP host has none to give), explicit_only under capture.
func TestGRPCPlanDenies(t *testing.T) {
	u := &url.URL{Path: "/pkg.Svc/Put"}
	c := &Config{Secrets: []Secret{{Name: "G", Placeholder: "g-proxymanagedG000000000", Hosts: []string{"api.example.com", "10.0.0.5"}, GRPC: []string{"/pkg.Svc/Put/2/1"}, ExplicitOnly: true}}}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	deny := func(host, sni string, captured bool) error {
		j := c.planGRPC(nil, host, "443", true, captured, sni, u, "")
		if j == nil || len(j.secrets) != 1 {
			t.Fatalf("%s: no job", host)
		}
		return j.secrets[0].deny
	}
	if err := deny("api.example.com", "api.example.com", false); err != nil {
		t.Errorf("allowed: %v", err)
	}
	if err := deny("10.0.0.5", "", false); err != nil {
		t.Errorf("an IP host: %v", err)
	}
	var b *blocked
	if err := deny("api.example.com", "", false); !errors.As(err, &b) || b.reason != reasonNoSNI {
		t.Errorf("no SNI: %v", err)
	}
	if err := deny("api.example.com", "api.example.com", true); err == nil || !strings.Contains(err.Error(), "not under host capture") {
		t.Errorf("explicit_only under capture: %v", err)
	}
	if j := c.planGRPC(nil, "other.example.com", "443", true, false, "other.example.com", u, ""); j != nil {
		t.Errorf("a host it isn't bound to: %+v", j)
	}
	// A request a binding signs refuses a job; no job, nothing to refuse.
	j := c.planGRPC(nil, "api.example.com", "443", true, false, "api.example.com", u, "")
	if err := j.unsigned(&sigJob{}, nil); err == nil || !strings.Contains(err.Error(), "signature would cover the messages") {
		t.Errorf("signed: %v", err)
	}
	if err := j.unsigned(nil, nil); err != nil {
		t.Errorf("unsigned: %v", err)
	}
	if err := (*grpcJob)(nil).unsigned(&sigJob{}, nil); err != nil {
		t.Errorf("no job: %v", err)
	}
	// Its values are read as base64-bearing swaps: answers from its hosts
	// get the base64 forms scrubbed too.
	if p := j.prefetch(); len(p) != 1 || p[0].form != formBase64 || p[0].part != partGRPC || !c.Secrets[0].storesBytes() {
		t.Errorf("prefetch %+v, storesBytes %v", p, c.Secrets[0].storesBytes())
	}
}

// What a call's answer carries: the access line names a secret only once
// a message took it; a 403 from the API names the swapped secret in its
// hint; an answer in gRPC-Web text, which the proxy can't scrub, is 502.
func TestGRPCSwapAnswers(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) {
		c.Secrets[0].GRPC = []string{"/grpc.Store/Put/2/1", "/grpc.Deny/Put/2/1", "/grpc.Text/Put/2/1"}
	})
	e.grpcCall(t, "/grpc.Store/Put", nil, grpcFrameB(0, pbBytes(1, []byte("no placeholder"))))
	if a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodPost }); len(a.Secrets) != 0 {
		t.Errorf("no swap, yet the access line names %v", a.Secrets)
	}
	resp, _ := e.grpcCall(t, "/grpc.Deny/Put", nil, grpcFrameB(0, smMsg(ph)))
	if h := resp.Header.Get(hintHeader); resp.StatusCode != http.StatusForbidden || !strings.Contains(h, "TEST_KEY") {
		t.Errorf("an API's 403: %s, hint %q", resp.Status, h)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/grpc.Text/Put", bytes.NewReader(grpcFrameB(0, smMsg(ph))))
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	r2, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	msg, _ := url.PathUnescape(r2.Header.Get("Grpc-Message")) // the proxy's 502, as a gRPC error
	if r2.Header.Get("Grpc-Status") != "14" || !strings.Contains(msg, "base64 text") || len(body) != 0 {
		t.Errorf("a gRPC-Web text answer: %s, grpc-status %q, %q, %q", r2.Status, r2.Header.Get("Grpc-Status"), msg, body)
	}
}

// A gRPC request's Content-Length can't stand once a message grows: it
// goes without one.
func TestGRPCSwapDropsLength(t *testing.T) {
	e := newTestEnv(t)
	e.withGRPC(t, false)
	body := grpcFrameB(0, smMsg(ph))
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+grpcPut, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	req.ContentLength = int64(len(body))
	resp, err := e.client().Do(req) // gRPC-Web over HTTP/1.1, with a length
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	s := e.allSeen()
	if len(s) != 1 || s[0].body != string(smMsg(realVal)) || s[0].clen != -1 {
		t.Errorf("seen %+v", s)
	}
}

// The Google Cloud Python client for Secret Manager, on its default
// transport (gRPC, grpcio), configured only by what `env` prints: its
// AddSecretVersion, with the CRC32C its docs ask for, reaches the server
// with the real value and the checksum recomputed; its placeholder beside
// something else comes back as the proxy's PERMISSION_DENIED. Skipped
// without uv, or when uv can't fetch the library.
func TestGRPCGoogleSecretManagerClient(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	py := uvWith(t, "google-cloud-secret-manager")
	e := newTestEnv(t)
	const method = "/google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion"
	e.editConfig(t, func(c *Config) { c.Secrets[0].GRPC = []string{method + "/2/1"} })
	e.rebundle(t)
	code := func(data string) string {
		return `import os
from google.cloud import secretmanager
from google.auth.credentials import AnonymousCredentials
def crc32c(b):
    c = 0xFFFFFFFF
    for x in b:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ (0x82F63B78 & -(c & 1))
    return c ^ 0xFFFFFFFF
client = secretmanager.SecretManagerServiceClient(credentials=AnonymousCredentials(), client_options={"api_endpoint": "` + apiHost + `:443"})
data = (` + data + `).encode()
try:
    v = client.add_secret_version(parent="projects/p/secrets/s", payload={"data": data, "data_crc32c": crc32c(data)}, timeout=20)
    print("version:", v.name)
except Exception as err:
    print("error:", err)
`
	}
	out, err := py(e.optIn(t), code(`os.environ["TEST_KEY"]`))
	if err != nil || !strings.Contains(out, "version: auth=") {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := e.seenBodies(method); len(got) != 1 || got[0] != string(grpcFrameB(0, smMsg(realVal))) {
		t.Errorf("the server read %q\nwant the real value and its CRC32C", got)
	}
	out, err = py(e.optIn(t), code(`"KEY=" + os.environ["TEST_KEY"]`))
	// api_core's PermissionDenied prints as 403 and the gRPC message.
	if err != nil || !strings.Contains(out, "error: 403 secret-proxy: refused: TEST_KEY placeholder in field 2/1") {
		t.Errorf("a placeholder beside something else: %v\n%s", err, out)
	}
	if n := len(e.seenBodies(method)); n != 1 {
		t.Errorf("the refused message reached the server (%d calls)", n)
	}
}

// A later read of what a gRPC call stored (Secret Manager's
// AccessSecretVersion, or its REST twin), by a request that swaps
// nothing: the value comes back as the placeholder, base64 included; an
// answer in gRPC-Web text, which can't be scrubbed, is refused.
func TestGRPCReadBack(t *testing.T) {
	e := newTestEnv(t)
	e.editConfig(t, func(c *Config) { c.Secrets[0].Headers = nil; c.Secrets[0].GRPC = []string{grpcPut + "/2/1"} })
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, upstreamNames), true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"payload":{"data":"` + base64.StdEncoding.EncodeToString([]byte(realVal)) + `","raw":"` + realVal + `"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/grpc-web-text+proto")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(grpcFrameB(0, smMsg(realVal)))))
	}))
	resp, err := e.h2Client().Get("https://" + apiHost + "/rest")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if bytes.Contains(b, []byte(realVal)) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString([]byte(realVal)))) ||
		!bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString([]byte(ph)))) || !bytes.Contains(b, []byte(ph)) {
		t.Errorf("REST read-back: %s %s", resp.Status, b)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/grpc.Store/Access", bytes.NewReader(grpcFrameB(0, pbBytes(1, []byte("name")))))
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	resp, err = e.h2Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if dec, _ := base64.StdEncoding.DecodeString(string(b)); bytes.Contains(dec, []byte(realVal)) || resp.Header.Get("Grpc-Status") != "14" {
		t.Errorf("gRPC-Web text read-back: %s, grpc-status %q, %q", resp.Status, resp.Header.Get("Grpc-Status"), b)
	}
}
