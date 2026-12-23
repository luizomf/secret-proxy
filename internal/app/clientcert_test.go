package app

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

// clientPair signs a client certificate for cn with ca and returns its
// PEM and its key's PEM (PKCS #8).
func clientPair(tb testing.TB, authority *ca.CA, cn string, key crypto.Signer) (certPEM, keyPEM []byte) {
	tb.Helper()
	if key == nil {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	tmpl := &x509.Certificate{
		SerialNumber: ca.RandSerial(),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, authority.Certificate(), key.Public(), authority.PrivateKey())
	if err != nil {
		tb.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		tb.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
}

// withClientCert adds CERT_KEY: a client certificate (CN cn) bound to
// hosts, its file next to the config, its key stored as `set` stores it.
func (e *testEnv) withClientCert(t *testing.T, cn string, edit func(s *Secret), hosts ...string) {
	t.Helper()
	certPEM, keyPEM := clientPair(t, e.upCA, cn, nil)
	s := Secret{Name: "CERT_KEY", Hosts: hosts, ClientCert: "client.crt"}
	if edit != nil {
		edit(&s)
	}
	e.addClientCert(t, s, certPEM, string(keyPEM))
}

// addClientCert writes s's certificate file, stores key (as a user would
// give it to `set`) and adds s to the config.
func (e *testEnv) addClientCert(t *testing.T, s Secret, certPEM []byte, key string) {
	t.Helper()
	if err := os.WriteFile(listPath(s.ClientCert, e.dir), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	chain, err := parseCertChain(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	s.certChain = chain
	v, err := s.clientKeyValue(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := (store.DirStore{Dir: e.storeDir}).Set(s.Name, v); err != nil {
		t.Fatal(err)
	}
	s.certChain = nil
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, s) })
	if e.certHosts == nil {
		e.certHosts = map[string]bool{}
	}
	for _, h := range s.Hosts {
		e.certHosts[strings.TrimSuffix(h, ":443")] = true
	}
	e.located = append(e.located, v, key)
}

func (e *testEnv) lastSeen(t *testing.T) seenReq {
	t.Helper()
	seen := e.allSeen()
	if len(seen) == 0 {
		t.Fatal("nothing reached the upstream")
	}
	return seen[len(seen)-1]
}

func TestClientCertPresented(t *testing.T) {
	e := newTestEnv(t)
	e.withClientCert(t, "mtls-agent", func(s *Secret) { s.Scope = []string{"/api/**"} }, apiHost)

	resp, body := e.do("GET", "https://"+apiHost+"/api/v1/pods", nil, "")
	if resp.StatusCode != http.StatusOK || e.lastSeen(t).clientCN != "mtls-agent" {
		t.Fatalf("status %d, client CN %q: %s", resp.StatusCode, e.lastSeen(t).clientCN, body)
	}
	e.expectAccess(t, func(a access) bool { return slices.Equal(a.Secrets, []string{"CERT_KEY"}) && a.Status == 200 })
	if !strings.Contains(e.logBuf.String(), `"msg":"inject","secret":"CERT_KEY"`) {
		t.Errorf("no inject line for CERT_KEY:\n%s", e.logBuf)
	}
	// Outside the scope, and to another host: no certificate, also on a
	// kept-alive client (its own pools: a connection that authenticated
	// never carries these).
	c := e.client()
	c.Transport.(*http.Transport).DisableKeepAlives = false
	for i, u := range []string{"/echo", "/api/x", "/echo", "/api/y"} {
		resp, err := c.Get("https://" + apiHost + u)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		want := ""
		if strings.HasPrefix(u, "/api/") {
			want = "mtls-agent"
		}
		if got := e.lastSeen(t).clientCN; got != want {
			t.Errorf("request %d (%s): client CN %q, want %q", i, u, got, want)
		}
	}
	if resp, _ := e.do("GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph2}, ""); resp.StatusCode != http.StatusOK || e.lastSeen(t).clientCN != "" {
		t.Errorf("another host: status %d, client CN %q", resp.StatusCode, e.lastSeen(t).clientCN)
	}
	// Header swaps on the same host still work alongside.
	if resp, body := e.do("GET", "https://"+apiHost+"/api/z", map[string]string{"Authorization": "Bearer " + ph}, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, "real=yes") || e.lastSeen(t).clientCN != "mtls-agent" {
		t.Errorf("with a header swap: %d %q", resp.StatusCode, body)
	}
}

// An HTTP/2 upstream that requires a certificate gets it.
func TestClientCertHTTP2(t *testing.T) {
	e := newTestEnv(t)
	e.withClientCert(t, "mtls-agent", nil, apiHost)
	var cn atomic.Value
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		cn.Store(r.TLS.PeerCertificates[0].Subject.CommonName + " " + r.Proto)
	}))
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	s.TLS = &tls.Config{Certificates: []tls.Certificate{multiLeaf(t, e.upCA, []string{apiHost})}, ClientAuth: tls.RequireAnyClientCert}
	s.EnableHTTP2 = true
	s.Config.ErrorLog = slogDiscard()
	s.StartTLS()
	t.Cleanup(s.Close)
	e.mu.Lock()
	e.routes = map[string]string{apiHost + ":443": s.Listener.Addr().String()}
	e.mu.Unlock()
	if resp, body := e.do("GET", "https://"+apiHost+"/x", nil, ""); resp.StatusCode != http.StatusOK || cn.Load() != "mtls-agent HTTP/2.0" {
		t.Errorf("status %d, saw %v: %s", resp.StatusCode, cn.Load(), body)
	}
}

func TestClientCertRefusals(t *testing.T) {
	t.Run("no SNI", func(t *testing.T) {
		e := newTestEnv(t)
		e.withClientCert(t, "mtls-agent", nil, apiHost)
		conn := e.rawConnectNoSNI(t, apiHost+":443")
		fmt.Fprintf(conn, "GET /echo HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", apiHost)
		resp, err := readResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 {
			t.Errorf("%v %v, upstream hits %d; want 403 and none", resp, err, e.seenCount())
		}
	})
	t.Run("two apply", func(t *testing.T) {
		e := newTestEnv(t)
		e.withClientCert(t, "mtls-agent", nil, apiHost)
		e.editConfig(t, func(c *Config) {
			c.Secrets = append(c.Secrets, Secret{Name: "CERT_TWO", Hosts: []string{"*.proxytest.invalid"}, ClientCert: "client.crt"})
		})
		if resp, body := e.do("GET", "https://"+apiHost+"/echo", nil, ""); resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 ||
			!strings.Contains(body, "both apply") || !strings.Contains(body, "Secret-Proxy-Cert: CERT_KEY (give it a placeholder") {
			t.Errorf("status %d, upstream hits %d: %s", resp.StatusCode, e.seenCount(), body)
		}
	})
	t.Run("key not stored", func(t *testing.T) {
		e := newTestEnv(t)
		e.withClientCert(t, "mtls-agent", nil, apiHost)
		must(t, (store.DirStore{Dir: e.storeDir}).Delete("CERT_KEY"))
		e.proxy.forceReload() // the value cache
		if resp, _ := e.do("GET", "https://"+apiHost+"/echo", nil, ""); resp.StatusCode != http.StatusServiceUnavailable || e.seenCount() != 0 {
			t.Errorf("status %d, upstream hits %d; want 503 and none", resp.StatusCode, e.seenCount())
		}
	})
	t.Run("key of another certificate", func(t *testing.T) {
		e := newTestEnv(t)
		e.withClientCert(t, "mtls-agent", nil, apiHost)
		_, other := clientPair(t, e.upCA, "other", nil)
		must(t, (store.DirStore{Dir: e.storeDir}).Set("CERT_KEY", base64.StdEncoding.EncodeToString(other)))
		e.proxy.forceReload()
		if resp, body := e.do("GET", "https://"+apiHost+"/echo", nil, ""); resp.StatusCode != http.StatusServiceUnavailable || e.seenCount() != 0 {
			t.Errorf("status %d, upstream hits %d; want 503 and none: %s", resp.StatusCode, e.seenCount(), body)
		}
	})
}

// Who gets it: a sandbox it's granted to; not another sandbox, not the
// host for a sandbox-only one, never a captured connection.
func TestClientCertClients(t *testing.T) {
	t.Run("sandboxes", func(t *testing.T) {
		e := newTestEnv(t)
		e.withClientCert(t, "mtls-agent", func(s *Secret) { s.SandboxOnly = true }, apiHost)
		granted := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"CERT_KEY"}})
		e.editConfig(t, func(c *Config) {
			c.Sandboxes = append(c.Sandboxes, Sandbox{Name: "s2", Allow: []string{apiHost}},
				Sandbox{Name: "s3", Secrets: []string{"TEST_KEY"}}, Sandbox{Name: "s4", Secrets: []string{"CERT_KEY"}})
		})
		if err := e.proxy.syncSandboxes(); err != nil {
			t.Fatal(err)
		}
		other := e.socketClient(e.sandboxSocket(t, "s2"))
		intercepted := e.socketClient(e.sandboxSocket(t, "s3")) // apiHost intercepted for it, on TEST_KEY's account
		granted2 := e.socketClient(e.sandboxSocket(t, "s4"))
		for _, tc := range []struct {
			name string
			c    *http.Client
			want string
		}{
			{"granted", granted, "mtls-agent"},
			{"not granted", other, ""},
			{"intercepted, not granted", intercepted, ""},
			{"granted again", granted, "mtls-agent"},
			{"another granted", granted2, "mtls-agent"},
			{"host", e.client(), ""},
		} {
			st, body, err := sdo(t, tc.c, "GET", "https://"+apiHost+"/echo", nil)
			if err != nil || st != 200 {
				t.Fatalf("%s: %d %v: %s", tc.name, st, err, body)
			}
			if e.lastSeen(t).clientCN != tc.want {
				t.Errorf("%s: %d %v, client CN %q, want %q: %s", tc.name, st, err, e.lastSeen(t).clientCN, tc.want, body)
			}
		}
		// Each sandbox its own pool: its dials follow its own policy.
		e.proxy.mu.Lock()
		pools := len(e.proxy.certUpstream)
		e.proxy.mu.Unlock()
		if pools != 2 {
			t.Errorf("%d certificate pools for two sandboxes", pools)
		}
	})
	t.Run("captured", func(t *testing.T) {
		e := newTestEnv(t)
		e.withClientCert(t, "mtls-agent", nil, apiHost)
		if cfg := e.proxy.config(); !cfg.capturable(apiHost, "443") || slices.Contains(cfg.captureHostPatterns(), "only-cert.proxytest.invalid:443") {
			t.Fatal("setup: apiHost should stay capturable (TEST_KEY)")
		}
		// TEST_KEY gets apiHost captured; the certificate stays out.
		resp, conn := e.captureConnect(t, apiHost+":443", "127.0.0.1:50000")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("capture CONNECT: %d", resp.StatusCode)
		}
		pool := x509.NewCertPool()
		pool.AddCert(e.proxyCA.Certificate())
		tc := tls.Client(conn, &tls.Config{ServerName: apiHost, RootCAs: pool})
		fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", apiHost, ph)
		r, err := readResponse(bufio.NewReader(tc), nil)
		if err != nil || r.StatusCode != http.StatusOK || e.lastSeen(t).clientCN != "" {
			t.Errorf("captured: %v %v, client CN %q", r, err, e.lastSeen(t).clientCN)
		}
	})
	t.Run("not capturable alone", func(t *testing.T) {
		e := newTestEnv(t)
		e.withClientCert(t, "mtls-agent", nil, "only-cert.proxytest.invalid")
		if cfg := e.proxy.config(); cfg.capturable("only-cert.proxytest.invalid", "443") {
			t.Error("a host bound only to a client certificate is captured")
		}
	})
}

// A renewed certificate file and key apply at the next request, and the
// connections the old one opened aren't reused.
func TestClientCertRenewed(t *testing.T) {
	e := newTestEnv(t)
	e.withClientCert(t, "mtls-agent", nil, apiHost)
	c := e.client()
	c.Transport.(*http.Transport).DisableKeepAlives = false
	get := func() string {
		resp, err := c.Get("https://" + apiHost + "/echo")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return e.lastSeen(t).clientCN
	}
	if got := get(); got != "mtls-agent" {
		t.Fatalf("client CN %q", got)
	}
	certPEM, keyPEM := clientPair(t, e.upCA, "mtls-agent-2", nil)
	s := e.proxy.config().secret("CERT_KEY")
	chain, _ := parseCertChain(certPEM)
	renewed := *s
	renewed.certChain = chain
	v, err := renewed.clientKeyValue(string(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	e.located = append(e.located, v, string(keyPEM))
	must(t, (store.DirStore{Dir: e.storeDir}).Set("CERT_KEY", v))
	must(t, os.WriteFile(filepath.Join(e.dir, "client.crt"), certPEM, 0o644))
	future := time.Now().Add(time.Hour)
	must(t, os.Chtimes(filepath.Join(e.dir, "client.crt"), future, future))
	if got := get(); got != "mtls-agent-2" {
		t.Errorf("after renewal: client CN %q", got)
	}
}

func TestClientCertConfig(t *testing.T) {
	dir := t.TempDir()
	ca, err := ca.LoadOrCreate(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := clientPair(t, ca, "c", nil)
	must(t, os.WriteFile(filepath.Join(dir, "c.crt"), certPEM, 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "both.pem"), append(append([]byte{}, certPEM...), keyPEM...), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o644))
	cfgPath := filepath.Join(dir, "config.json")
	for _, tc := range []struct {
		name, secret, err string
	}{
		{"ok", `{"name":"K","hosts":["k.example.com:6443"],"client_cert":"c.crt","check_url":"https://k.example.com:6443/version"}`, ""},
		{"absolute path", `{"name":"K","hosts":["k.example.com"],"client_cert":"` + filepath.Join(dir, "c.crt") + `"}`, ""},
		{"with a placeholder", `{"name":"K","placeholder":"k-proxymanaged0000000000","hosts":["k.example.com"],"client_cert":"c.crt"}`, ""},
		{"a short placeholder", `{"name":"K","placeholder":"k-short","hosts":["k.example.com"],"client_cert":"c.crt"}`, "16+ chars"},
		{"with a header", `{"name":"K","hosts":["k.example.com"],"headers":["Authorization"],"client_cert":"c.crt"}`, "no other location"},
		{"key in the file", `{"name":"K","hosts":["k.example.com"],"client_cert":"both.pem"}`, "holds a private key"},
		{"only a key", `{"name":"K","hosts":["k.example.com"],"client_cert":"key.pem"}`, "holds a private key"},
		{"missing file", `{"name":"K","hosts":["k.example.com"],"client_cert":"nope.crt"}`, "no such file"},
	} {
		_, err := parseConfig([]byte(`{"store":"dir:/x","secrets":[`+tc.secret+`]}`), cfgPath)
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.err)
		}
	}
	// No placeholder: env, a sandbox's env file and the log scrubs skip it.
	cfg, err := parseConfig([]byte(`{"store":"dir:/x","secrets":[{"name":"K","hosts":["k.example.com"],"client_cert":"c.crt"}],
		"sandboxes":[{"name":"s","secrets":["K"]}]}`), cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Secrets[0].ExplicitOnly {
		t.Error("a client-cert secret isn't explicit-only")
	}
	if env := sandboxEnv(cfg, cfg.sandbox("s")); slices.ContainsFunc(env, func(kv [2]string) bool { return kv[0] == "K" }) {
		t.Errorf("sandbox env holds K: %v", env)
	}
	if placeholderIn(cfg, "anything") != nil {
		t.Error("an empty placeholder matched")
	}
}

// The key arrives as people have it: PEM of each kind, or a kubeconfig's
// client-key-data (base64 of PEM); it's stored as one line that reads
// back, and refused when it isn't the certificate's.
func TestClientKeyValue(t *testing.T) {
	ca, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ecKey)
	for name, tc := range map[string]struct {
		key crypto.Signer
		in  func(pkcs8PEM []byte) string
	}{
		"PKCS #8 PEM": {nil, func(p []byte) string { return string(p) }},
		"PKCS #1 PEM": {rsaKey, func([]byte) string {
			return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
		}},
		"SEC 1 PEM": {ecKey, func([]byte) string {
			return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
		}},
		"Ed25519":              {edKey, func(p []byte) string { return string(p) }},
		"kubeconfig key-data":  {nil, func(p []byte) string { return base64.StdEncoding.EncodeToString(p) + "\n" }},
		"PEM with a CRLF tail": {nil, func(p []byte) string { return strings.ReplaceAll(string(p), "\n", "\r\n") }},
	} {
		certPEM, keyPEM := clientPair(t, ca, "c", tc.key)
		chain, _ := parseCertChain(certPEM)
		s := Secret{Name: "K", certChain: chain}
		v, err := s.clientKeyValue(tc.in(keyPEM))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.ContainsFunc(v, isCtl) || strings.Contains(v, " ") {
			t.Errorf("%s: stored form isn't one line", name)
		}
		if _, err := s.clientCertificate(v); err != nil {
			t.Errorf("%s: stored form doesn't read back: %v", name, err)
		}
	}
	certPEM, _ := clientPair(t, ca, "c", nil)
	_, otherKey := clientPair(t, ca, "other", nil)
	chain, _ := parseCertChain(certPEM)
	s := Secret{Name: "K", certChain: chain}
	if _, err := s.clientKeyValue(string(otherKey)); err == nil || !strings.Contains(err.Error(), "doesn't belong") {
		t.Errorf("another certificate's key: %v", err)
	}
	for _, bad := range []string{"", "not a key", string(certPEM), "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"} {
		if _, err := s.clientKeyValue(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		} else if strings.Contains(err.Error(), "AAAA") {
			t.Errorf("error quotes the input: %v", err)
		}
	}
}

// Only the key changed (the file first, then `set`, the order the CLI
// takes): 503 in between, the new key at the very next request after.
func TestClientCertKeyRotated(t *testing.T) {
	e := newTestEnv(t)
	e.withClientCert(t, "mtls-agent", nil, apiHost)
	get := func() (int, string) {
		resp, _ := e.do("GET", "https://"+apiHost+"/echo", nil, "")
		return resp.StatusCode, e.lastSeen(t).clientCN
	}
	if st, cn := get(); st != 200 || cn != "mtls-agent" {
		t.Fatalf("%d %q", st, cn)
	}
	certPEM, keyPEM := clientPair(t, e.upCA, "mtls-agent-2", nil)
	must(t, os.WriteFile(filepath.Join(e.dir, "client.crt"), certPEM, 0o644))
	future := time.Now().Add(time.Hour)
	must(t, os.Chtimes(filepath.Join(e.dir, "client.crt"), future, future))
	if st, _ := get(); st != http.StatusServiceUnavailable {
		t.Fatalf("new certificate, old key: %d, want 503", st)
	}
	renewed := *e.proxy.config().secret("CERT_KEY")
	v, err := renewed.clientKeyValue(string(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	e.located = append(e.located, v, string(keyPEM))
	must(t, (store.DirStore{Dir: e.storeDir}).Set("CERT_KEY", v))
	if st, cn := get(); st != 200 || cn != "mtls-agent-2" {
		t.Errorf("after set: %d %q", st, cn)
	}
}

// server_ca: the hosts' CA, trusted on the certificate's pool only, in
// place of the usual roots.
func TestClientCertServerCA(t *testing.T) {
	e := newTestEnv(t)
	other, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	for name, ca := range map[string]*ca.CA{"right.pem": e.upCA, "wrong.pem": other} {
		must(t, os.WriteFile(filepath.Join(e.dir, name), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0o644))
	}
	// A CA's key has no place next to the config.
	_, keyPEM := clientPair(t, other, "x", nil)
	b, _ := os.ReadFile(filepath.Join(e.dir, "right.pem"))
	must(t, os.WriteFile(filepath.Join(e.dir, "with-key.pem"), append(b, keyPEM...), 0o644))
	must(t, os.WriteFile(filepath.Join(e.dir, "client.crt"), b, 0o644))
	if _, err := parseConfig([]byte(`{"store":"dir:/x","secrets":[{"name":"K","hosts":["k.example.com"],"client_cert":"client.crt","server_ca":"with-key.pem"}]}`),
		filepath.Join(e.dir, "c.json")); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Errorf("server_ca with a key: %v", err)
	}
	e.withClientCert(t, "mtls-agent", func(s *Secret) { s.ServerCA = "right.pem"; s.Scope = []string{"/api/**"} }, apiHost)
	if resp, body := e.do("GET", "https://"+apiHost+"/api/x", nil, ""); resp.StatusCode != http.StatusOK || e.lastSeen(t).clientCN != "mtls-agent" {
		t.Fatalf("right CA: %d %s", resp.StatusCode, body)
	}
	n := e.seenCount()
	e.editConfig(t, func(c *Config) { c.secret("CERT_KEY").ServerCA = "wrong.pem" })
	if resp, _ := e.do("GET", "https://"+apiHost+"/api/x", nil, ""); resp.StatusCode != http.StatusBadGateway || e.seenCount() != n {
		t.Errorf("a server the CA didn't sign: %d, upstream hits %d", resp.StatusCode, e.seenCount()-n)
	}
	// Elsewhere (out of scope here) the usual roots still apply.
	if resp, _ := e.do("GET", "https://"+apiHost+"/echo", nil, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("out of scope: %d", resp.StatusCode)
	}
	if _, err := parseConfig([]byte(`{"store":"dir:/x","secrets":[{"name":"K","placeholder":"k-proxymanaged0000000000","hosts":["k.example.com"],"headers":["X"],"server_ca":"right.pem"}]}`),
		filepath.Join(e.dir, "c.json")); err == nil || !strings.Contains(err.Error(), "goes with client_cert") {
		t.Errorf("server_ca without client_cert: %v", err)
	}
}

func TestClientCertAdd(t *testing.T) {
	f := newAddFixture(t)
	ca, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := clientPair(t, ca, "c", nil)
	work := t.TempDir()
	must(t, os.WriteFile(filepath.Join(work, "c.crt"), certPEM, 0o644))
	must(t, os.WriteFile(filepath.Join(work, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0o644))
	t.Chdir(work) // the files are named relative to where the user is
	args := []string{"-client-cert", "c.crt", "-server-ca", "ca.pem", "-host", "k.example:6443", "KUBE_ADMIN"}
	if _, _, _, err := f.run(t, string(keyPEM), true, args...); err == nil || !strings.Contains(err.Error(), "pipe it") {
		t.Errorf("a key at a prompt: %v", err)
	}
	f.unchanged(t)
	if _, _, _, err := f.run(t, "x", false, "-server-ca", "ca.pem", "-host", "k.example", "K2"); err == nil {
		t.Error("-server-ca without -client-cert accepted")
	}
	out, _, _, err := f.run(t, string(keyPEM), false, args...)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.secret("KUBE_ADMIN")
	if s == nil || s.ClientCert != filepath.Join(work, "c.crt") || s.ServerCA != filepath.Join(work, "ca.pem") || !strings.Contains(s.Placeholder, placeholderMark) {
		t.Fatalf("entry: %+v", s)
	}
	stored, err := (store.DirStore{Dir: f.storeDir}).Get("KUBE_ADMIN")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.clientCertificate(stored); err != nil {
		t.Errorf("stored key: %v", err)
	}
	if !strings.Contains(out, "dummy token") {
		t.Errorf("no kubectl hint:\n%s", out)
	}
	// An ordinary secret after it still gets a placeholder.
	if _, _, _, err := f.run(t, "sk-NEWVALUE0123456789abcdef", false, "-host", "api.new.example", "NEW_KEY"); err != nil {
		t.Errorf("add after a client certificate: %v", err)
	}
}

// Keys as tools write them: openssl's EC PARAMETERS first, a file with
// the certificate too; an encrypted one is named as such.
func TestClientKeyFiles(t *testing.T) {
	ca, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "ca"))
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := clientPair(t, ca, "c", nil)
	chain, _ := parseCertChain(certPEM)
	s := Secret{Name: "K", certChain: chain}
	params := "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
	for name, in := range map[string]string{"EC PARAMETERS first": params + string(keyPEM), "certificate first": string(certPEM) + string(keyPEM)} {
		if _, err := s.clientKeyValue(in); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	enc := "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
	if _, err := s.clientKeyValue(enc); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("encrypted key: %v", err)
	}
}

// Several client certificates for one host: the Secret-Proxy-Cert
// header, holding one's placeholder, picks it, and never goes upstream.
// Without it two apply and the request is refused, saying how to pick;
// one that can't go here is refused with no fallback to another.
func TestClientCertPick(t *testing.T) {
	const phA, phB = "ca-proxymanagedCERTA0000000000", "cb-proxymanagedCERTB0000000000"
	e := newTestEnv(t)
	e.withClientCert(t, "agent-a", func(s *Secret) { s.Placeholder = phA }, apiHost)
	certB, keyB := clientPair(t, e.upCA, "agent-b", nil)
	e.addClientCert(t, Secret{Name: "CERT_B", Placeholder: phB, Hosts: []string{apiHost}, ClientCert: "b.crt"}, certB, string(keyB))
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "CERT_SCOPED", Placeholder: "cs-proxymanagedCERTS0000000000", Hosts: []string{apiHost}, ClientCert: "b.crt", Scope: []string{"/admin/**"}})
	})
	for ph, cn := range map[string]string{phA: "agent-a", phB: "agent-b"} {
		resp, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{certHeader: ph}, "")
		seen := e.lastSeen(t)
		if resp.StatusCode != http.StatusOK || seen.clientCN != cn || seen.header.Get(certHeader) != "" {
			t.Errorf("%s: %d %q, server saw CN %q and header %q", cn, resp.StatusCode, body, seen.clientCN, seen.header.Get(certHeader))
		}
	}
	n := e.seenCount()
	for name, tc := range map[string]struct {
		hdr  map[string]string
		want string
	}{
		"none":         {nil, "pick one with the header Secret-Proxy-Cert: $CERT_KEY, or $CERT_B"},
		"unknown":      {map[string]string{certHeader: "nope-not-a-placeholder-at-all"}, "names no client certificate"},
		"an API key":   {map[string]string{certHeader: ph}, "names no client certificate"},
		"out of scope": {map[string]string{certHeader: "cs-proxymanagedCERTS0000000000"}, "outside its scope"},
		"in a header":  {map[string]string{"X-Api-Key": phA}, "not allowed for it"},
	} {
		resp, body := e.do("GET", "https://"+apiHost+"/echo", tc.hdr, "")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, tc.want) || strings.Contains(body, "nope-not") {
			t.Errorf("%s: %d %q", name, resp.StatusCode, body)
		}
	}
	// Two values, an empty one, or a non-canonical spelling: refused.
	for name, hdr := range map[string]http.Header{
		"two values": {certHeader: {phA, phB}},
		"empty":      {certHeader: {""}},
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/echo", nil)
		maps.Copy(req.Header, hdr)
		resp, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plan(cfg, nil, apiHost, "443", true, http.Header{"secret-proxy-cert": {phA}}, mustURL("https://"+apiHost+"/")); err == nil {
		t.Error("a non-canonical spelling skipped the placeholder check")
	}
	// Over plain http: refused, no certificate there.
	if resp, _ := e.do("GET", "http://"+apiHost+"/echo", map[string]string{certHeader: phA}, ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("plain http: %d", resp.StatusCode)
	}
	// On a connection host capture brought in: refused.
	pool := x509.NewCertPool()
	pool.AddCert(e.proxyCA.Certificate())
	cresp, conn := e.captureConnect(t, apiHost+":443", strangerSrc)
	if cresp.StatusCode != http.StatusOK {
		t.Fatalf("capture connect: %d", cresp.StatusCode)
	}
	tc := tls.Client(conn, &tls.Config{ServerName: apiHost, RootCAs: pool})
	fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\n%s: %s\r\nConnection: close\r\n\r\n", apiHost, certHeader, phA)
	if b, _ := io.ReadAll(tc); !strings.HasPrefix(string(b), "HTTP/1.1 403") {
		t.Errorf("captured: %.80q", b)
	}
	// Toward a host it isn't bound to (intercepted for another secret).
	if resp, body := e.do("GET", "https://a.wild.proxytest.invalid/echo", map[string]string{certHeader: phA}, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "not bound") {
		t.Errorf("other host: %d %q", resp.StatusCode, body)
	}
	// A sandbox granted only CERT_B: B by name, A refused, and with no
	// header only B applies.
	c := e.sandboxed(t, Sandbox{Name: "only-b", Secrets: []string{"CERT_B"}})
	for hdr, want := range map[string]int{phB: 200, phA: 403, "": 200} {
		req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/echo", nil)
		if hdr != "" {
			req.Header.Set(certHeader, hdr)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want || want == 200 && e.lastSeen(t).clientCN != "agent-b" {
			t.Errorf("sandbox, header %q: %d", hdr, resp.StatusCode)
		}
	}
	if got := e.seenCount() - n; got != 2 {
		t.Errorf("%d requests reached the server, want the sandbox's 2", got)
	}
}

// check names the certificate it tests when several apply (its
// placeholder in Secret-Proxy-Cert), and add mints a placeholder next to
// secrets that have none (a database's, an older certificate's).
func TestClientCertPickCheckAndAdd(t *testing.T) {
	const phA, phB = "ca-proxymanagedCERTA0000000000", "cb-proxymanagedCERTB0000000000"
	e, state := doctorEnv(t, "/echo")
	e.withClientCert(t, "agent-a", func(s *Secret) { s.Placeholder = phA }, apiHost)
	certB, keyB := clientPair(t, e.upCA, "agent-b", nil)
	e.addClientCert(t, Secret{Name: "CERT_B", Placeholder: phB, Hosts: []string{apiHost}, ClientCert: "b.crt"}, certB, string(keyB))
	e.editConfig(t, func(c *Config) {
		for _, n := range []string{"CERT_KEY", "CERT_B"} {
			c.secret(n).CheckURL = "https://" + apiHost + "/echo"
		}
	})
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for name, cn := range map[string]string{"CERT_KEY": "agent-a", "CERT_B": "agent-b"} {
		if r, err := probe(state, cfg, cfg.secret(name), 10*time.Second); err != nil || r.status != 200 || e.lastSeen(t).clientCN != cn {
			t.Errorf("check %s: %+v %v", name, r, err)
		}
	}

	if _, err := pickPlaceholder("K8S_B", "", shapeOf("cert0"), []string{"", "sk-proxymanaged-other00"}); err != nil {
		t.Errorf("a secret without a placeholder took every one: %v", err)
	}
}

// How a refusal tells a client to pick a client certificate: the host by
// the secret's name, a sandbox by its own variable for it, and one
// without a placeholder by how to give it one.
func TestCertPick(t *testing.T) {
	s := &Secret{Name: "CERT_KEY", Placeholder: "ck-proxymanagedCERT0000000000"}
	sb := &Sandbox{Name: "box", Secrets: []string{"OTHER", "BOX_CERT=CERT_KEY"}}
	for _, c := range []struct {
		name string
		s    *Secret
		sb   *Sandbox
		want string
	}{
		{"host", s, nil, "$CERT_KEY"},
		{"sandbox variable", s, sb, "$BOX_CERT"},
		{"sandbox, same name", s, &Sandbox{Name: "box", Secrets: []string{"CERT_KEY"}}, "$CERT_KEY"},
		{"no placeholder", &Secret{Name: "CERT_KEY"}, sb, "CERT_KEY (give it a placeholder in the config first: 16+ characters, like CERT_KEY-proxymanaged-cert)"},
	} {
		if got := certPick(c.s, c.sb); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
