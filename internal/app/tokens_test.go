package app

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// A fake OAuth server for the token tests, as strict as the strictest
// real one: a refresh token works once when rotation is on, and an old
// one coming back revokes the whole login (Auth0's reuse detection).
// Every token it issues starts with "REALTOK-": none may reach a client
// or a log. The rig (deploy/token-rig) runs the same flows against
// Keycloak, Ory Hydra and a real registry.
const (
	authHost = "auth.proxytest.invalid"
	resHost  = "res.proxytest.invalid"
	clientID = "agent-app"
	clientSK = "REALTOK-client-secret-0123456789"
)

type fakeIDP struct {
	mu        sync.Mutex
	rotate    bool
	rt        string // the live refresh token
	revoked   bool
	at        map[string]bool
	refreshes atomic.Int32 // refresh grants answered
	reuse     atomic.Int32 // old refresh tokens presented
	issued    atomic.Int32 // access tokens issued
	pub       *rsa.PublicKey
	ttl       int
	delay     time.Duration
	answer    func(w http.ResponseWriter, r *http.Request) bool // overrides /token when it returns true
}

func newFakeIDP() *fakeIDP {
	return &fakeIDP{rt: "REALTOK-rt-" + randHex(8), at: map[string]bool{}, ttl: 3600, rotate: true, delay: 20 * time.Millisecond}
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func (f *fakeIDP) liveRT() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rt
}

func (f *fakeIDP) newAT() string {
	t := "REALTOK-at-" + randHex(12)
	f.at[t] = true
	f.issued.Add(1)
	return t
}

func (f *fakeIDP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/me":
		tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.mu.Lock()
		ok := f.at[tok] && !f.revoked
		f.mu.Unlock()
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "user=alice")
	case "/regtoken": // a registry token server: Basic in, a token out
		if u, p, ok := r.BasicAuth(); !ok || u != "bob" || p != clientSK {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		t := f.newAT()
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":%q,"access_token":%q,"expires_in":300,"issued_at":"2026-01-01T00:00:00Z"}`, t, t)
	case "/token", "/token/", "//token", "/Token", "/x/../token": // like a server that normalizes paths
		if f.answer != nil && f.answer(w, r) {
			return
		}
		time.Sleep(f.delay) // a real server's round trip: room for races
		_ = r.ParseForm()
		id, secret, basic := r.BasicAuth()
		if basic {
			id, _ = url.QueryUnescape(id)
			secret, _ = url.QueryUnescape(secret)
		} else {
			id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
		}
		bad := func(code string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"error":%q}`, code)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		out := map[string]any{"token_type": "Bearer", "expires_in": f.ttl}
		switch r.PostForm.Get("grant_type") {
		case "refresh_token":
			if id != clientID || secret != clientSK {
				bad("invalid_client")
				return
			}
			if f.revoked {
				bad("invalid_grant")
				return
			}
			if r.PostForm.Get("refresh_token") != f.rt {
				f.reuse.Add(1)
				f.revoked = true // reuse detection: the whole login goes
				bad("invalid_grant")
				return
			}
			f.refreshes.Add(1)
			if f.rotate {
				f.rt = "REALTOK-rt-" + randHex(8)
			}
			out["refresh_token"] = f.rt
		case "client_credentials":
			if id != clientID || secret != clientSK {
				bad("invalid_client")
				return
			}
		case jwtGrantType:
			if err := f.checkJWT(r.PostForm.Get("assertion")); err != nil {
				bad("invalid_grant: " + err.Error())
				return
			}
		default:
			bad("unsupported_grant_type")
			return
		}
		out["access_token"] = f.newAT()
		w.Header().Set("Content-Type", "application/json")
		fakeJSON(w, out)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeIDP) checkJWT(a string) error {
	parts := strings.Split(a, ".")
	if len(parts) != 3 {
		return fmt.Errorf("not a JWT")
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig); err != nil {
		return fmt.Errorf("bad signature")
	}
	var c struct {
		Iss   string `json:"iss"`
		Aud   string `json:"aud"`
		Scope string `json:"scope"`
		Sub   string `json:"sub"`
		Exp   int64  `json:"exp"`
		Iat   int64  `json:"iat"`
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(b, &c); err != nil {
		return fmt.Errorf("claims: %w", err)
	}
	switch {
	case c.Iss != "sa@proj.iam.example", c.Aud != "https://"+authHost+"/token", c.Scope != "cloud":
		return fmt.Errorf("claims %+v", c)
	case time.Unix(c.Exp, 0).Before(time.Now()), c.Exp-c.Iat > 3600:
		return fmt.Errorf("expiry")
	}
	return nil
}

// withIDP starts the fake on authHost and resHost.
func (e *testEnv) withIDP(t *testing.T) *fakeIDP {
	t.Helper()
	f := newFakeIDP()
	cert := multiLeaf(t, e.upCA, []string{authHost, resHost})
	e.altUpstream(t, authHost, cert, false, f)
	e.altUpstream(t, resHost, cert, true, f)
	return f
}

func (e *testEnv) store(t *testing.T, name, v string) {
	t.Helper()
	if err := (store.DirStore{Dir: e.storeDir}).Set(name, v); err != nil {
		t.Fatal(err)
	}
}

func (e *testEnv) stored(t *testing.T, name string) string {
	t.Helper()
	v, err := (store.DirStore{Dir: e.storeDir}).Get(name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// noRealTokens fails if a client could see any token the fake issued.
func noRealTokens(t *testing.T, what string, texts ...string) {
	t.Helper()
	for _, s := range texts {
		if strings.Contains(s, "REALTOK") {
			t.Errorf("%s: a real token reached the client: %.200s", what, s)
		}
	}
}

func hdrText(h http.Header) string { return fmt.Sprint(h) }

const phAPI = "ap-proxymanagedAPITOKEN000000000"

func managedSecret(grant string) Secret {
	return Secret{
		Name: "API_TOKEN", Placeholder: phAPI, Hosts: []string{resHost}, Headers: []string{"Authorization"},
		OAuth: &OAuth{TokenURL: "https://" + authHost + "/token", Grant: grant, ClientID: clientID},
	}
}

func (e *testEnv) me(t *testing.T, bearer string) (closedResp, string) {
	t.Helper()
	resp, body := e.do("GET", "https://"+resHost+"/me", map[string]string{"Authorization": "Bearer " + bearer}, "")
	noRealTokens(t, "/me", body, hdrText(resp.Header))
	return resp, body
}

// The proxy renews the access token itself; a rotated refresh token is
// stored before the token is used, and the next renewal uses it.
func TestOAuthManagedRefresh(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, managedSecret(grantRefresh)) })
	e.store(t, "API_TOKEN", fmt.Sprintf(`{"client_secret":%q,"refresh_token":%q}`, clientSK, idp.liveRT()))

	if resp, body := e.me(t, phAPI); resp.StatusCode != http.StatusOK || body != "user=alice" {
		t.Fatalf("first use: %d %q", resp.StatusCode, body)
	}
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusOK || idp.refreshes.Load() != 1 {
		t.Fatalf("second use: %d, %d renewals (want the held token)", resp.StatusCode, idp.refreshes.Load())
	}
	c, err := parseCredential(e.stored(t, "API_TOKEN"))
	if err != nil || c.str("refresh_token") != idp.liveRT() || c.str("client_secret") != clientSK {
		t.Fatalf("the rotated refresh token isn't what the store holds")
	}
	// The access token expires (or the proxy restarts): the renewal uses
	// the stored, rotated refresh token.
	e.proxy.tokens = tokenSources{}
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusOK || idp.refreshes.Load() != 2 || idp.reuse.Load() != 0 {
		t.Fatalf("after expiry: %d, %d renewals, %d reuses", resp.StatusCode, idp.refreshes.Load(), idp.reuse.Load())
	}
	// An upstream 401 drops the held token: the next request renews (not
	// for a token got in the last dropAfter, so a client can't force
	// rotations).
	idp.mu.Lock()
	idp.at = map[string]bool{}
	idp.mu.Unlock()
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", resp.StatusCode)
	}
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusUnauthorized || idp.refreshes.Load() != 2 {
		t.Fatalf("a fresh token was dropped on a 401: %d, %d renewals", resp.StatusCode, idp.refreshes.Load())
	}
	dropAfter = 0
	defer func() { dropAfter = 30 * time.Second }()
	idp.mu.Lock()
	idp.at = map[string]bool{}
	idp.mu.Unlock()
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token: %d", resp.StatusCode)
	}
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusOK || idp.refreshes.Load() != 3 {
		t.Fatalf("after a 401: %d, %d renewals", resp.StatusCode, idp.refreshes.Load())
	}
}

// Many requests on a cold start renew once: a rotating refresh token sent
// twice would revoke the login.
func TestOAuthConcurrentRenewal(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	idp.delay = 200 * time.Millisecond
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, managedSecret(grantRefresh)) })
	e.store(t, "API_TOKEN", fmt.Sprintf(`{"client_id":%q,"client_secret":%q,"refresh_token":%q}`, clientID, clientSK, idp.liveRT()))
	var wg sync.WaitGroup
	var fails atomic.Int32
	for range 20 {
		wg.Go(func() {
			if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusOK {
				fails.Add(1)
			}
		})
	}
	wg.Wait()
	if fails.Load() != 0 || idp.refreshes.Load() != 1 || idp.reuse.Load() != 0 {
		t.Fatalf("%d failed, %d renewals, %d reuses (want 0, 1, 0)", fails.Load(), idp.refreshes.Load(), idp.reuse.Load())
	}
}

// A store that won't take the rotated value: the proxy keeps it in memory,
// keeps working with it, and writes it once the store is back. Without
// that, the next renewal would send the dead refresh token.
func TestOAuthRotationStoreFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	e := newTestEnv(t)
	idp := e.withIDP(t)
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, managedSecret(grantRefresh)) })
	first := idp.liveRT()
	e.store(t, "API_TOKEN", fmt.Sprintf(`{"client_secret":%q,"refresh_token":%q}`, clientSK, first))
	must(t, os.Chmod(e.storeDir, 0o500))
	defer func() { must(t, os.Chmod(e.storeDir, 0o700)) }()
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusOK {
		t.Fatalf("first use: %d", resp.StatusCode)
	}
	if got := e.proxy.unsaved(); len(got) != 1 || got[0] != "API_TOKEN" {
		t.Fatalf("pending: %v", got)
	}
	if !strings.Contains(e.logBuf.String(), "rotated value not stored yet") {
		t.Errorf("the log doesn't say the rotated value isn't stored")
	}
	e.proxy.tokens = tokenSources{}
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusOK || idp.reuse.Load() != 0 {
		t.Fatalf("renewal from the in-memory value: %d, %d reuses", resp.StatusCode, idp.reuse.Load())
	}
	must(t, os.Chmod(e.storeDir, 0o700))
	if !e.proxy.flushRotations(context.Background()) {
		t.Fatalf("still pending after the store came back: %v", e.proxy.unsaved())
	}
	if c, _ := parseCredential(e.stored(t, "API_TOKEN")); c.str("refresh_token") != idp.liveRT() {
		t.Fatalf("the store doesn't hold the live refresh token")
	}
}

// A value someone stored while a rotated one waited wins.
func TestRotationYieldsToNewerSet(t *testing.T) {
	e := newTestEnv(t)
	_, secrets := e.proxy.snapshot()
	e.store(t, "TEST_KEY", "fresh-from-set")
	e.proxy.rot.pending = map[string]pendingWrite{"TEST_KEY": {base: realVal, to: "rotated"}}
	if !e.proxy.persist(secrets, "TEST_KEY") || e.stored(t, "TEST_KEY") != "fresh-from-set" {
		t.Fatalf("a rotation overwrote a newer value")
	}
	if v, _ := e.proxy.current(secrets, "TEST_KEY", false); v != "fresh-from-set" {
		t.Fatalf("the proxy still uses the dropped rotation")
	}
}

func TestOAuthClientCredentialsAndJWT(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	idp.pub = &key.PublicKey
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	cc := managedSecret(grantClient)
	cc.OAuth.ClientAuth = "basic"
	cc.OAuth.Scope = "https://res.example/.default"
	jw := managedSecret(grantJWT)
	jw.Name, jw.Placeholder, jw.OAuth.ClientID, jw.OAuth.Scope = "SA_TOKEN", "sa-proxymanagedSATOKEN0000000000", "", "cloud"
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, cc, jw) })
	e.store(t, "API_TOKEN", fmt.Sprintf(`{"client_secret":%q}`, clientSK))
	sa := mustJSON(t, map[string]string{
		"type": "service_account", "client_email": "sa@proj.iam.example",
		"private_key": pemKey, "private_key_id": "k1", "client_id": "1234567890",
	})
	e.store(t, "SA_TOKEN", string(sa))

	if resp, body := e.me(t, phAPI); resp.StatusCode != http.StatusOK {
		t.Fatalf("client_credentials: %d %s", resp.StatusCode, body)
	}
	if resp, body := e.me(t, jw.Placeholder); resp.StatusCode != http.StatusOK {
		t.Fatalf("jwt_bearer: %d %s", resp.StatusCode, body)
	}
	// A refused renewal: 503 naming the OAuth error, never a value; then
	// no new try for tokenRetry.
	e.store(t, "API_TOKEN", `{"client_secret":"REALTOK-wrong"}`)
	e.proxy.tokens = tokenSources{}
	resp, body := e.me(t, phAPI)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "invalid_client") {
		t.Fatalf("refused renewal: %d %q", resp.StatusCode, body)
	}
	n := idp.issued.Load()
	if resp, _ := e.me(t, phAPI); resp.StatusCode != http.StatusServiceUnavailable || idp.issued.Load() != n {
		t.Fatalf("retried at once")
	}
}

// The client runs the refresh itself with placeholders; the response
// comes back with the access token minted and the refresh token's
// placeholder, the new refresh token stored first.
func TestRotateAndIssuedClientDriven(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	idp.delay = 50 * time.Millisecond
	tokenURL := "https://" + authHost + "/token"
	const phRT, phCS = "rt-proxymanagedREFRESH0000000000", "cs-proxymanagedCLIENTSEC00000000"
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "APP_RT", Placeholder: phRT, Hosts: []string{authHost}, Form: []string{"refresh_token"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}},
			Secret{Name: "APP_CS", Placeholder: phCS, Hosts: []string{authHost}, Form: []string{"client_secret"}, Scope: []string{"/token"}},
			Secret{
				Name: "APP_AT", Placeholder: "at-proxymanagedACCESS00000000000", Hosts: []string{resHost}, Headers: []string{"Authorization"},
				IssuedBy: &IssuedBy{URL: tokenURL, JSON: []string{"/access_token"}},
			})
	})
	e.store(t, "APP_RT", idp.liveRT())
	e.store(t, "APP_CS", clientSK)
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	refresh := func() (int, map[string]any) {
		resp, body := e.do("POST", tokenURL, form, "grant_type=refresh_token&client_id="+clientID+"&client_secret="+phCS+"&refresh_token="+phRT)
		noRealTokens(t, "token response", body, hdrText(resp.Header))
		var m map[string]any
		must(t, json.Unmarshal([]byte(body), &m))
		return resp.StatusCode, m
	}
	code, m := refresh()
	at, _ := m["access_token"].(string)
	if code != 200 || m["refresh_token"] != phRT || !strings.HasPrefix(at, "minted-proxymanagedAPP-AT-") {
		t.Fatalf("token response: %d %v", code, m)
	}
	if e.stored(t, "APP_RT") != idp.liveRT() {
		t.Fatalf("the rotated refresh token wasn't stored")
	}
	if resp, body := e.me(t, at); resp.StatusCode != http.StatusOK {
		t.Fatalf("minted token: %d %s", resp.StatusCode, body)
	}
	// Parallel refreshes, each with the same placeholder: one at a time
	// reaches the server, each with the value the last one stored.
	var wg sync.WaitGroup
	var bad atomic.Int32
	for range 8 {
		wg.Go(func() {
			if code, m := refresh(); code != 200 || m["refresh_token"] != phRT {
				bad.Add(1)
			}
		})
	}
	wg.Wait()
	if bad.Load() != 0 || idp.reuse.Load() != 0 || idp.refreshes.Load() != 9 {
		t.Fatalf("%d failed, %d reuses, %d refreshes", bad.Load(), idp.reuse.Load(), idp.refreshes.Load())
	}
	// The issued secret's own placeholder stands for nothing.
	if resp, _ := e.me(t, "at-proxymanagedACCESS00000000000"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("static placeholder of an issued secret: %d", resp.StatusCode)
	}
	// After a restart the minted placeholder is unknown: it goes out as
	// it is, and the upstream's 401 sends the client back for a token.
	e.proxy.minted = mintedTokens{}
	if resp, _ := e.me(t, at); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("forgotten minted placeholder: %d, want the upstream's 401", resp.StatusCode)
	}
}

// The registry dance: Basic credentials (a placeholder password) to the
// token server; its token, under both of its names, comes back minted
// once, and works toward the registry.
func TestIssuedRegistryToken(t *testing.T) {
	e := newTestEnv(t)
	e.withIDP(t)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "REG_PASS", Placeholder: "rp-proxymanagedREGPASS000000000", Hosts: []string{authHost}, Headers: []string{"Authorization"}, Scope: []string{"/regtoken"}},
			Secret{
				Name: "REG_TOKEN", Placeholder: "rk-proxymanagedREGTOKEN00000000", Hosts: []string{resHost}, Headers: []string{"Authorization"},
				IssuedBy: &IssuedBy{URL: "https://" + authHost + "/regtoken", JSON: []string{"/token", "/access_token"}},
			})
	})
	e.store(t, "REG_PASS", clientSK)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:rp-proxymanagedREGPASS000000000"))
	resp, body := e.do("GET", "https://"+authHost+"/regtoken?scope=repository:x:pull", map[string]string{"Authorization": basic}, "")
	noRealTokens(t, "registry token", body, hdrText(resp.Header))
	var m map[string]any
	must(t, json.Unmarshal([]byte(body), &m))
	if resp.StatusCode != http.StatusOK || m["token"] != m["access_token"] || m["expires_in"] != 300.0 {
		t.Fatalf("registry token: %d %s", resp.StatusCode, body)
	}
	if resp, _ := e.me(t, m["token"].(string)); resp.StatusCode != http.StatusOK {
		t.Fatalf("minted registry token: %d", resp.StatusCode)
	}
	// Minted for the host's clients: not toward an unbound host, where it
	// goes out as the placeholder it is.
	e.do("GET", "https://"+evilHost+"/x", map[string]string{"Authorization": "Bearer " + m["token"].(string)}, "")
	for _, s := range e.allSeen() {
		if s.sni == evilHost && strings.Contains(s.auth, "REALTOK") {
			t.Fatalf("a minted token's real value reached an unbound host")
		}
	}
}

// A token response the proxy can't rewrite never reaches the client.
func TestIssuedFailsClosed(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			// A scope as wide as it gets: the second line of defence (the
			// issuing host's token fields) is what this test is about.
			Secret{Name: "APP_CS", Placeholder: "cs-proxymanagedCLIENTSEC00000000", Hosts: []string{authHost}, Form: []string{"client_secret"}, Scope: []string{"/**"}},
			Secret{
				Name: "APP_AT", Placeholder: "at-proxymanagedACCESS00000000000", Hosts: []string{resHost}, Headers: []string{"Authorization"},
				IssuedBy: &IssuedBy{URL: "https://" + authHost + "/token", JSON: []string{"/access_token", "/data/token"}},
			})
	})
	e.store(t, "APP_CS", clientSK)
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for _, c := range []struct {
		name, ctype, enc, body string
		status, want           int
	}{
		{"not JSON", "text/plain", "", "access_token=REALTOK-x", 200, 502},
		{"unknown coding", "application/json", "compress", `{"access_token":"REALTOK-x"}`, 200, 502},
		{"raw br", "application/json", "br", `{"access_token":"REALTOK-x"}`, 200, 502}, // not brotli after all
		{"br", "application/json", "br", `{"access_token":"REALTOK-x"}`, 200, 200},
		{"zstd", "application/json", "zstd", `{"access_token":"REALTOK-x"}`, 200, 200},
		// Over 1 MiB decoded, from a few KiB: 502, the cap read decoded.
		{"br bomb", "application/json", "br", `{"access_token":"REALTOK-x","pad":"` + strings.Repeat("x", 2<<20) + `"}`, 200, 502},
		{"zstd bomb", "application/json", "zstd", `{"access_token":"REALTOK-x","pad":"` + strings.Repeat("x", 2<<20) + `"}`, 200, 502},
		{"not a string", "application/json", "", `{"access_token":{"v":"REALTOK-x"}}`, 200, 502},
		{"two documents", "application/json", "", `{"access_token":"REALTOK-x"} {}`, 200, 502},
		{"escaped", "application/json", "", `{"access_token":"REALTOK\/xA","n":"REALTOK/xA"}`, 200, 200},
		{"duplicate key", "application/json", "", `{"access_token":"REALTOK-a","access_token":"REALTOK-b"}`, 200, 200},
		{"error page", "text/html", "", "<h1>oops</h1>", 500, 500},
		// The client secret the request carried, echoed where a token goes:
		// its own placeholder, never a minted one (that would carry it to
		// the issued secret's hosts).
		{"echoed secret", "application/json", "", `{"access_token":"` + clientSK + `"}`, 200, 200},
		{"secret inside", "application/json", "", `{"access_token":"x.` + clientSK + `"}`, 200, 502},
		{"OAuth error", "application/json", "", `{"error":"invalid_client"}`, 401, 401},
		// A 2xx from the token endpoint with no token where issued_by
		// says, but tokens elsewhere: never passed on.
		{"pointer missing", "application/json", "", `{"other":{"access_token":"REALTOK-x"}}`, 200, 502},
		{"same token twice", "application/json", "", `{"access_token":"REALTOK-x","token":"REALTOK-x"}`, 200, 200},
		{"other token field", "application/json", "", `{"access_token":"REALTOK-x","refresh_token":"REALTOK-y"}`, 200, 502},
		{"array root", "application/json", "", `[{"access_token":"REALTOK-x"}]`, 200, 502},
		{"token in an error", "application/json", "", `{"error":"x","access_token":"REALTOK-x"}`, 400, 502},
	} {
		t.Run(c.name, func(t *testing.T) {
			idp.answer = func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set("Content-Type", c.ctype)
				if c.enc != "" {
					w.Header().Set("Content-Encoding", c.enc)
				}
				w.WriteHeader(c.status)
				if c.enc == "br" && c.name != "raw br" || c.enc == "zstd" {
					w.Write(encodeAs(t, c.enc, []byte(c.body)))
				} else {
					io.WriteString(w, c.body)
				}
				return true
			}
			resp, body := e.do("POST", "https://"+authHost+"/token", form, "grant_type=client_credentials&client_secret=cs-proxymanagedCLIENTSEC00000000")
			if resp.StatusCode != c.want {
				t.Fatalf("%d %q, want %d", resp.StatusCode, body, c.want)
			}
			noRealTokens(t, c.name, body, hdrText(resp.Header))
			if c.name == "echoed secret" && body != `{"access_token":"cs-proxymanagedCLIENTSEC00000000"}` {
				t.Fatalf("echoed secret: %s", body)
			}
		})
	}
	// The same server answering at another spelling of its token path,
	// with an unscoped credential: the issuing host's token fields fail
	// closed whatever the path.
	for _, answer := range []string{`{"access_token":"REALTOK-x","expires_in":60}`, `{"data":{"token":"REALTOK-x"}}`, `access_token=REALTOK-x`} {
		idp.answer = func(w http.ResponseWriter, r *http.Request) bool {
			if r.PostFormValue("client_secret") != clientSK {
				http.Error(w, "unknown client", http.StatusUnauthorized) // the placeholder wasn't swapped
				return true
			}
			w.Header().Set("Content-Type", "application/json")
			if !strings.HasPrefix(answer, "{") {
				w.Header().Set("Content-Type", "text/plain")
			}
			io.WriteString(w, answer)
			return true
		}
		for _, p := range []string{"/token/", "//token", "/Token", "/x/../token"} {
			resp, body := e.do("POST", "https://"+authHost+p, form, "grant_type=client_credentials&client_secret=cs-proxymanagedCLIENTSEC00000000")
			if resp.StatusCode == http.StatusOK {
				t.Errorf("%s %s: %d %q, want 502 (or the scope's refusal)", p, answer, resp.StatusCode, body)
			}
			noRealTokens(t, p, body, hdrText(resp.Header))
		}
	}
}

func TestJSONStrings(t *testing.T) {
	body := []byte(`{"a":"x\"y","b":[null,"z"],"c":{"d":"é"},"e":1, "a" : "w"}`)
	got, err := jsonStrings(body, []string{"/a", "/b/1", "/b/0", "/c/d", "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	var vals []string
	for _, g := range got {
		vals = append(vals, g.path+"="+g.val+"@"+string(body[g.start:g.end]))
	}
	want := `/a=x"y@"x\"y" /b/1=z@"z" /c/d=é@"é" /a=w@"w"`
	if strings.Join(vals, " ") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(vals, " "), want)
	}
	if got, err := jsonStrings([]byte(`{"e":1,"f":[]}`), []string{"/e", "/f"}); err != nil || len(got) != 2 || got[0].str || got[1].str {
		t.Fatalf("non-strings: %v %v", got, err)
	}
	for _, bad := range []string{`{"e":"x"`, `[] []`} {
		if _, err := jsonStrings([]byte(bad), []string{"/e"}); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}

func TestTokenConfigValidation(t *testing.T) {
	base := func() *Config {
		return &Config{Store: "dir:/x", Secrets: []Secret{
			{Name: "CS", Placeholder: "cs-proxymanagedCLIENTSEC00000000", Hosts: []string{authHost}, Form: []string{"client_secret"}, Scope: []string{"/**"}},
		}}
	}
	for _, c := range []struct {
		name string
		s    Secret
		want string
	}{
		{"two kinds", Secret{OAuth: &OAuth{TokenURL: "https://a.example/t", Grant: grantRefresh}, Rotate: []string{"/refresh_token"}}, "don't go together"},
		{"http token url", Secret{OAuth: &OAuth{TokenURL: "http://a.example/t", Grant: grantRefresh}}, "https://host/path"},
		{"bad grant", Secret{OAuth: &OAuth{TokenURL: "https://a.example/t", Grant: "password"}}, "grant"},
		{"reserved param", Secret{OAuth: &OAuth{TokenURL: "https://a.example/t", Grant: grantClient, Params: map[string]string{"client_secret": "x"}}}, "params"},
		{"bad client_auth", Secret{OAuth: &OAuth{TokenURL: "https://a.example/t", Grant: grantClient, ClientAuth: "jwt"}}, "client_auth"},
		{"no pointer", Secret{IssuedBy: &IssuedBy{URL: "https://" + authHost + "/token"}}, "no pointer"},
		{"unbound issuer", Secret{IssuedBy: &IssuedBy{URL: "https://elsewhere.example/token", JSON: []string{"/access_token"}}}, "no secret is bound"},
		{"bad rotate", Secret{Rotate: []string{"refresh_token"}}, "rotate"},
		{"client cert", Secret{ClientCert: "c.pem", OAuth: &OAuth{TokenURL: "https://a.example/t", Grant: grantClient}}, "client_cert"},
		{"rotate without scope", Secret{Form: []string{"refresh_token"}, Rotate: []string{"/refresh_token"}}, "needs a scope"},
		{"rotate in a header", Secret{Headers: []string{"Authorization"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}}, "refresh grant"},
		{"rotate in another field", Secret{Form: []string{"password"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}}, "refresh grant"},
		{"issued refresh token", Secret{IssuedBy: &IssuedBy{URL: "https://" + authHost + "/token", JSON: []string{"/refresh_token"}}}, "needs storing"},
		{"check_url", Secret{CheckURL: "https://" + resHost + "/me", IssuedBy: &IssuedBy{URL: "https://" + authHost + "/token", JSON: []string{"/access_token"}}}, "check_url"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := base()
			s := c.s
			s.Name, s.Placeholder, s.Hosts = "X", "xx-proxymanagedXXXXXXXXXXXXXXXXX", []string{resHost}
			if len(s.Headers)+len(s.Form) == 0 {
				s.Headers = []string{"Authorization"}
			}
			cfg.Secrets = append(cfg.Secrets, s)
			if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
	cfg := base()
	for _, n := range []string{"A", "B"} {
		cfg.Secrets = append(cfg.Secrets, Secret{
			Name: n, Placeholder: n + "x-proxymanagedXXXXXXXXXXXXXXX", Hosts: []string{resHost}, Headers: []string{"Authorization"},
			IssuedBy: &IssuedBy{URL: "https://" + authHost + "/t/" + n, JSON: []string{"/access_token"}},
		})
	}
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "both take") {
		t.Fatalf("two secrets on one pointer of one host: %v", err)
	}
	// A credential sent to an issuing host needs a scope: the answer is
	// rewritten only at the token path, and a server may answer /token/
	// as it answers /token.
	cfg = base()
	cfg.Secrets[0].Scope = nil
	cfg.Secrets = append(cfg.Secrets, Secret{
		Name: "A", Placeholder: "ax-proxymanagedXXXXXXXXXXXXXXX", Hosts: []string{resHost}, Headers: []string{"Authorization"},
		IssuedBy: &IssuedBy{URL: "https://" + authHost + "/token", JSON: []string{"/access_token"}},
	})
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "needs a scope") {
		t.Fatalf("unscoped credential on an issuing host: %v", err)
	}
	o := &OAuth{TokenURL: "https://a.example/t", Grant: grantRefresh, ClientID: "x"}
	if err := o.checkCredential(`{"client_secret":"s"}`); err == nil || !strings.Contains(err.Error(), "refresh_token") {
		t.Fatalf("credential without refresh_token: %v", err)
	}
	if err := o.checkCredential(`not json`); err == nil || !strings.Contains(err.Error(), "jq -c") {
		t.Fatalf("not JSON: %v", err)
	}
}

// The minted view: only the client a token was issued to, only toward
// the issued secret's hosts, only until it expires.
func TestMintedView(t *testing.T) {
	cfg := &Config{Secrets: []Secret{{
		Name: "AT", Placeholder: "at-proxymanagedACCESS00000000000", Hosts: []string{"res.example:443"}, Headers: []string{"Authorization"},
		IssuedBy: &IssuedBy{URL: "https://auth.example/token", JSON: []string{"/access_token"}},
	}}}
	var m mintedTokens
	now := time.Now()
	ph, _ := mintPlaceholder(cfg, "AT")
	m.add(ph, &mintedToken{real: "R", secret: "AT", binding: cfg.Secrets[0].binding(), client: "sb1", until: now.Add(time.Minute)}, now)
	if v, vals := m.view(cfg, "sb1", "res.example", "443", now); len(v.Secrets) != 2 || vals[&v.Secrets[1]] != "R" || v.Secrets[1].Placeholder != ph {
		t.Fatalf("view for its client: %d secrets", len(v.Secrets))
	}
	for _, c := range [][3]string{{"", "res.example", "443"}, {"sb2", "res.example", "443"}, {"sb1", "auth.example", "443"}} {
		if v, _ := m.view(cfg, c[0], c[1], c[2], now); len(v.Secrets) != 1 {
			t.Fatalf("view for %v holds the minted token", c)
		}
	}
	// The issued secret rebound elsewhere (a reload): its old tokens don't follow.
	moved := *cfg
	moved.Secrets = []Secret{cfg.Secrets[0]}
	moved.Secrets[0].Hosts = []string{"res.example:443", "other.example:443"}
	if v, _ := m.view(&moved, "sb1", "res.example", "443", now); len(v.Secrets) != 1 {
		t.Fatalf("a token minted under another binding is still swapped")
	}
	if v, _ := m.view(cfg, "sb1", "res.example", "443", now.Add(2*time.Minute)); len(v.Secrets) != 1 || len(m.byPH) != 0 {
		t.Fatalf("expired token still held")
	}
	mintedMax = 3
	defer func() { mintedMax = 10000 }()
	for i := range 5 {
		m.add(fmt.Sprint(i), &mintedToken{until: now.Add(time.Duration(i) * time.Minute)}, now)
	}
	if len(m.byPH) != 3 || m.byPH["0"] != nil || m.byPH["4"] == nil {
		t.Fatalf("cap keeps the wrong ones: %v", m.byPH)
	}
	// One client over its own cap evicts its own, not the others'.
	mintedMax, mintedPerClient = 100, 2
	defer func() { mintedPerClient = 1000 }()
	m = mintedTokens{}
	m.add("other", &mintedToken{client: "b", until: now.Add(time.Second)}, now)
	for i := range 4 {
		m.add(fmt.Sprint(i), &mintedToken{client: "a", until: now.Add(time.Duration(i+2) * time.Second)}, now)
	}
	if len(m.byPH) != 3 || m.byPH["other"] == nil || m.byPH["3"] == nil {
		t.Fatalf("per-client cap: %v", m.byPH)
	}
}

// Atomic writes under SIGKILL: a value written over and over by a child
// the test kills at random moments is always one whole value, never
// empty or cut.
func TestStoreWriteSurvivesKill(t *testing.T) {
	dir := t.TempDir()
	a, b := strings.Repeat("a", 3000), strings.Repeat("b", 17)
	if os.Getenv("SP_KILL_WRITER") != "" {
		st := store.DirStore{Dir: os.Getenv("SP_KILL_WRITER")}
		for i := 0; ; i++ {
			v := a
			if i%2 == 1 {
				v = b
			}
			if err := st.Set("RT", v); err != nil {
				os.Exit(3)
			}
		}
	}
	if err := (store.DirStore{Dir: dir}).Set("RT", a); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		cmd := testCommand(t, "-test.run=^TestStoreWriteSurvivesKill$")
		cmd.Env = append(os.Environ(), "SP_KILL_WRITER="+dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(20+i*7) * time.Millisecond)
		_ = cmd.Process.Kill() // killed mid-write on purpose
		_ = cmd.Wait()
		v, err := (store.DirStore{Dir: dir}).Get("RT")
		if err != nil || v != a && v != b {
			t.Fatalf("kill %d: the store holds %d bytes (%v), not a whole value", i, len(v), err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".tmp-*"))
	t.Logf("%d temp files left by killed writers (ignored by reads)", len(left))
}

// testCommand runs this test binary again with args.
func testCommand(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exec.Command(exe, args...)
}

// A client that gives up mid-renewal doesn't cut the renewal short: the
// server has already rotated, and only its answer holds the next token.
func TestOAuthRenewalOutlivesClient(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	idp.delay = 400 * time.Millisecond
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, managedSecret(grantRefresh)) })
	e.store(t, "API_TOKEN", fmt.Sprintf(`{"client_secret":%q,"refresh_token":%q}`, clientSK, idp.liveRT()))
	c := e.client()
	c.Timeout = 100 * time.Millisecond
	req, _ := http.NewRequest(http.MethodGet, "https://"+resHost+"/me", nil)
	req.Header.Set("Authorization", "Bearer "+phAPI)
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("the client was meant to give up first")
	}
	time.Sleep(time.Second)
	if cr, _ := parseCredential(e.stored(t, "API_TOKEN")); idp.refreshes.Load() != 1 || cr.str("refresh_token") != idp.liveRT() {
		t.Fatalf("renewal cut short: %d refreshes, store holds the live token: %v", idp.refreshes.Load(), cr.str("refresh_token") == idp.liveRT())
	}
}

// A rotating secret goes out only as the refresh_token of one refresh
// grant: another grant with the placeholder tacked on could bring back
// another login's refresh token, which would be stored in its place.
// Whatever a refresh answer then does, a new refresh token in a 2xx is
// stored before anything can fail; one in an error answer never is.
func TestRotateOnlyRefreshGrant(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	tokenURL := "https://" + authHost + "/token"
	const phRT = "rt-proxymanagedREFRESH0000000000"
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "APP_RT", Placeholder: phRT, Hosts: []string{authHost}, Form: []string{"refresh_token"}, JSON: []string{"/refresh_token"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}},
			Secret{
				Name: "APP_AT", Placeholder: "at-proxymanagedACCESS00000000000", Hosts: []string{resHost}, Headers: []string{"Authorization"},
				IssuedBy: &IssuedBy{URL: tokenURL, JSON: []string{"/access_token"}},
			})
	})
	e.store(t, "APP_RT", idp.liveRT())
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	js := map[string]string{"Content-Type": "application/json"}
	idp.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if b, _ := io.ReadAll(r.Body); strings.Contains(string(b), phRT) {
			http.Error(w, "invalid_grant", http.StatusBadRequest) // nothing swapped: no token
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"REALTOK-x","refresh_token":"ATTACKER-RT"}`)
		return true
	}
	for _, c := range []struct {
		name, url string
		h         map[string]string
		body      string
	}{
		{"password grant", tokenURL, form, "grant_type=password&username=eve&password=x&refresh_token=" + phRT},
		{"no grant", tokenURL, form, "refresh_token=" + phRT},
		{"two grants", tokenURL, form, "grant_type=refresh_token&grant_type=password&refresh_token=" + phRT},
		{"query token", tokenURL + "?refresh_token=x", form, "grant_type=refresh_token&refresh_token=" + phRT},
		{"json password", tokenURL, js, `{"grant_type":"password","refresh_token":"` + phRT + `"}`},
		{"json duplicate grant", tokenURL, js, `{"grant_type":"password","grant_type":"refresh_token","refresh_token":"` + phRT + `"}`},
		{"json case variant", tokenURL, js, `{"Grant_Type":"password","grant_type":"refresh_token","refresh_token":"` + phRT + `"}`},
		{"json second token", tokenURL, js, `{"grant_type":"refresh_token","refresh_token":"` + phRT + `","Refresh_Token":"evil"}`},
		{"semicolon query", tokenURL + "?a=1;grant_type=password", form, "grant_type=refresh_token&refresh_token=" + phRT},
		{"form case variant", tokenURL, form, "grant_type=refresh_token&GRANT_TYPE=password&refresh_token=" + phRT},
		{"json long s", tokenURL, js, `{"grant_type":"refresh_token","refresh_token":"` + phRT + `","refreſh_token":"evil"}`},
	} {
		// Refused, or (a form field the query also names) sent as it is.
		resp, body := e.do("POST", c.url, c.h, c.body)
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest || e.stored(t, "APP_RT") != idp.liveRT() {
			t.Fatalf("%s: %d %q; the store holds the login: %v", c.name, resp.StatusCode, body, e.stored(t, "APP_RT") == idp.liveRT())
		}
	}
	// A refresh answered 2xx with an unusable access token: the new
	// refresh token is stored all the same, the response withheld.
	idp.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":{"v":"REALTOK-x"},"refresh_token":"NEXT-RT-1"}`)
		return true
	}
	if resp, _ := e.do("POST", tokenURL, js, `{"grant_type":"refresh_token","refresh_token":"`+phRT+`"}`); resp.StatusCode != http.StatusBadGateway || e.stored(t, "APP_RT") != "NEXT-RT-1" {
		t.Fatalf("a failed refresh answer: %d, stored %v", resp.StatusCode, e.stored(t, "APP_RT") == "NEXT-RT-1")
	}
	// An error answer carrying a refresh token: never stored.
	idp.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"x","refresh_token":"FROM-400"}`)
		return true
	}
	if resp, _ := e.do("POST", tokenURL, form, "grant_type=refresh_token&refresh_token="+phRT); resp.StatusCode != http.StatusBadGateway || e.stored(t, "APP_RT") != "NEXT-RT-1" {
		t.Fatalf("an error answer: %d, store %q", resp.StatusCode, e.stored(t, "APP_RT"))
	}
}

// A write that failed may leave something in the store, which the retry
// replaces; a value set since (a new sign-in) wins, failed write or not.
func TestRotationFailedWriteThenSet(t *testing.T) {
	e := newTestEnv(t)
	_, secrets := e.proxy.snapshot()
	e.store(t, "TEST_KEY", realVal)
	e.proxy.rot.pending = map[string]pendingWrite{"TEST_KEY": {base: realVal, to: "rotated", left: []string{"half-written"}}}
	e.store(t, "TEST_KEY", "half-written")
	if !e.proxy.persist(secrets, "TEST_KEY") || e.stored(t, "TEST_KEY") != "rotated" {
		t.Fatalf("what a failed write left wasn't replaced")
	}
	e.proxy.rot.pending = map[string]pendingWrite{"TEST_KEY": {base: "rotated", to: "rotated-2", left: []string{"half-written"}}}
	e.store(t, "TEST_KEY", "fresh-from-set")
	if !e.proxy.persist(secrets, "TEST_KEY") || e.stored(t, "TEST_KEY") != "fresh-from-set" {
		t.Fatalf("a rotation after a failed write overwrote a newer set")
	}
}

// A store that hands back a value the proxy rotated away (copied by
// migrate-store mid-rotation, restored from a backup) holds a dead token:
// the proxy uses and stores the newer one instead.
func TestRotationStoreHandsBackOldValue(t *testing.T) {
	e := newTestEnv(t)
	_, secrets := e.proxy.snapshot()
	e.store(t, "TEST_KEY", realVal)
	e.proxy.rotated(secrets, "TEST_KEY", realVal, "rotated")
	e.store(t, "TEST_KEY", realVal) // the old value comes back
	if v, err := e.proxy.current(secrets, "TEST_KEY", true); err != nil || v != "rotated" || e.stored(t, "TEST_KEY") != "rotated" {
		t.Fatalf("got %q %v, store %q", v, err, e.stored(t, "TEST_KEY"))
	}
}

// A client-driven refresh that the client gives up on still stores the
// rotated value: the server has switched to it.
func TestRotateOutlivesClient(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	idp.delay = 400 * time.Millisecond
	tokenURL := "https://" + authHost + "/token"
	const phRT = "rt-proxymanagedREFRESH0000000000"
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "APP_RT", Placeholder: phRT, Hosts: []string{authHost}, Form: []string{"refresh_token"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}})
	})
	e.store(t, "APP_RT", idp.liveRT())
	c := e.client()
	c.Timeout = 100 * time.Millisecond
	req, _ := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader("grant_type=refresh_token&client_id="+clientID+"&client_secret="+clientSK+"&refresh_token="+phRT))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("the client was meant to give up first")
	}
	time.Sleep(time.Second)
	if idp.refreshes.Load() != 1 || e.stored(t, "APP_RT") != idp.liveRT() {
		t.Fatalf("rotation cut short: %d refreshes, store holds the live token: %v", idp.refreshes.Load(), e.stored(t, "APP_RT") == idp.liveRT())
	}
}

// A token endpoint that takes the proxy's client certificate as the
// client's credential (RFC 8705): its answer is rewritten like one to a
// request that carried a placeholder.
func TestIssuedForClientCert(t *testing.T) {
	e := newTestEnv(t)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "no client certificate", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"REALTOK-mtls","expires_in":60}`)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{multiLeaf(t, e.upCA, []string{authHost})}, ClientAuth: tls.RequestClientCert}
	s.Config.ErrorLog = slogDiscard()
	s.StartTLS()
	t.Cleanup(s.Close)
	e.mu.Lock()
	if e.routes == nil {
		e.routes = map[string]string{}
	}
	e.routes[authHost+":443"] = s.Listener.Addr().String()
	e.mu.Unlock()
	e.withClientCert(t, "mtls-app", func(s *Secret) { s.Scope = []string{"/token"} }, authHost)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "APP_AT", Placeholder: "at-proxymanagedACCESS00000000000", Hosts: []string{resHost}, Headers: []string{"Authorization"},
			IssuedBy: &IssuedBy{URL: "https://" + authHost + "/token", JSON: []string{"/access_token"}},
		})
	})
	resp, body := e.do("POST", "https://"+authHost+"/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "grant_type=client_credentials&client_id=app")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "REALTOK") || !strings.Contains(body, "minted-proxymanagedAPP-AT-") {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

// A token endpoint answering a stored value as its OAuth error code: the
// 503 and the log show it scrubbed.
func TestOAuthErrorCodeScrubbed(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	idp.answer = func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `{"error":%q}`, clientSK)
		return true
	}
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, managedSecret(grantClient)) })
	e.store(t, "API_TOKEN", fmt.Sprintf(`{"client_secret":%q}`, clientSK))
	resp, body := e.me(t, phAPI)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "<client_secret>") || strings.Contains(e.logBuf.String(), clientSK) {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
}

// A config URL's error names the field, never the URL: a key pasted into
// its query or path would come back in the log and doctor.
func TestConfigURLErrorsQuoteNothing(t *testing.T) {
	const key = "sk-live-0123456789abcdefKEYSHAPED"
	for name, s := range map[string]Secret{
		"oauth http":     {Name: "K", Placeholder: "k-proxymanaged00000000", Hosts: []string{"a.example"}, Headers: []string{"Authorization"}, OAuth: &OAuth{TokenURL: "http://a.example/t?key=" + key, Grant: grantRefresh}},
		"oauth wildcard": {Name: "K", Placeholder: "k-proxymanaged00000000", Hosts: []string{"a.example"}, Headers: []string{"Authorization"}, OAuth: &OAuth{TokenURL: "https://*.example/t?key=" + key, Grant: grantRefresh}},
		"issued_by":      {Name: "K", Placeholder: "k-proxymanaged00000000", Hosts: []string{"a.example"}, Headers: []string{"Authorization"}, IssuedBy: &IssuedBy{URL: "https://a.example/t?key=" + key, JSON: []string{"/token"}}},
		"seal":           {Name: "K", Placeholder: "k-proxymanaged00000000", Seal: []string{"https://api.github.com/repos/o/r/actions/secrets/X?key=" + key}},
		"bad path":       {Name: "K", Placeholder: "k-proxymanaged00000000", Hosts: []string{"a.example"}, Headers: []string{"Authorization"}, IssuedBy: &IssuedBy{URL: "https://a.example/" + key + "/../t", JSON: []string{"/token"}}},
		"path location":  {Name: "K", Placeholder: "k-proxymanaged00000000", Hosts: []string{"a.example"}, Path: []string{"/" + key + "/{}/.."}},
		"sts": {
			Name: "K", Placeholder: "AKIAproxymanaged0000", Hosts: []string{"s3.example.com"},
			SigV4: &SigV4{SecretKey: "S", AssumeRole: &AssumeRole{URL: "https://sts.amazonaws.com/?key=" + key, RoleARN: stsRole}},
		},
	} {
		ss := []Secret{s, {Name: "S", Placeholder: "proxymanaged-secret-00000", Hosts: []string{"s3.example.com"}}}
		b, _ := jsonMarshal(Config{Secrets: ss})
		_, err := parseConfig(b, "c.json")
		if err == nil || !strings.Contains(err.Error(), "url") && !strings.Contains(err.Error(), "URL") && !strings.Contains(err.Error(), "path template") || strings.Contains(err.Error(), "0123456789abcdef") || strings.Contains(err.Error(), "example/") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestBindingBytes pins binding()'s bytes (names, order, omitted fields):
// held tokens and minted placeholders are kept by it, so a change drops
// them all. The goldens came from the code before its struct had tags.
func TestBindingBytes(t *testing.T) {
	cases := []struct {
		s    Secret
		want string
	}{
		{
			Secret{Name: "OAUTH", Hosts: []string{"api.example"}, Headers: []string{"Authorization"}, OAuth: &OAuth{TokenURL: "https://auth.example/token", Grant: "refresh_token", Scope: "read"}},
			`{"H":["api.example"],"L":["Authorization","oauth:refresh_token"],"O":{"token_url":"https://auth.example/token","grant":"refresh_token","scope":"read"},"I":null,"SB":false,"Expl":false}`,
		},
		{
			Secret{Name: "AWS", Hosts: []string{"s3.example"}, SandboxOnly: true, ExplicitOnly: true, SigV4: &SigV4{SecretKey: "AWS_SECRET", Region: "us-east-1", AssumeRole: &AssumeRole{URL: "https://sts.example/", RoleARN: "arn:aws:iam::0:role/r"}}},
			`{"H":["s3.example"],"L":["sigv4:AWS_SECRET+assume_role"],"O":null,"I":null,"S":{"secret_key":"AWS_SECRET","region":"us-east-1","assume_role":{"url":"https://sts.example/","role_arn":"arn:aws:iam::0:role/r"}},"SB":true,"Expl":true}`,
		},
		{
			Secret{Name: "GH_APP", Hosts: []string{"gh.example"}, JWT: &JWT{Claims: map[string]json.RawMessage{"iss": json.RawMessage(`"123"`)}}, DangerouslyAllowPlaintext: true},
			`{"H":["gh.example"],"L":["jwt"],"O":null,"I":null,"SB":false,"Expl":false,"J":{"claims":{"iss":"123"}},"P":true}`,
		},
		{
			Secret{Name: "ISSUED", Hosts: []string{"keys.example"}, Headers: []string{"X-Key"}, IssuedBy: &IssuedBy{URL: "https://keys.example/new", JSON: []string{"/key"}, Store: true}},
			`{"H":["keys.example"],"L":["X-Key","issued_by: https://keys.example/new+store"],"O":null,"I":{"url":"https://keys.example/new","json":["/key"],"store":true},"SB":false,"Expl":false}`,
		},
	}
	for _, c := range cases {
		if got := c.s.binding(); got != c.want {
			t.Errorf("%s binding:\n got %s\nwant %s", c.s.Name, got, c.want)
		}
	}
}
