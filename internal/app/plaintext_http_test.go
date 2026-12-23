package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

const (
	lanHost  = "lan.proxytest.invalid"
	lanPH    = "lan-proxymanagedPLAINKEY000000000"
	lanReal  = "lan-REALPLAIN-0123456789abcdef-XYZ"
	lanPH2   = "lan-proxymanagedSHUTKEY0000000000"
	lanReal2 = "lan-REALSHUT-99999999999999999999"

	// What plainAPI answers: a key it made, a refresh token.
	plainNewKey = "sk-REALNEWKEY-plain-0123456789"
	plainNewRT  = "rt-ATTACKER-plain-0123456789"
)

// withPlaintext binds LAN_KEY (dangerously_allow_plaintext) and
// SHUT_KEY (not) to lanHost:80, each in a header and a JSON field.
func (e *testEnv) withPlaintext(t *testing.T) {
	t.Helper()
	st := store.DirStore{Dir: e.storeDir}
	for name, v := range map[string]string{"LAN_KEY": lanReal, "SHUT_KEY": lanReal2} {
		if err := st.Set(name, v); err != nil {
			t.Fatal(err)
		}
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "LAN_KEY", Placeholder: lanPH, Hosts: []string{lanHost + ":80"}, Headers: []string{"Authorization"}, JSON: []string{"/token"}, DangerouslyAllowPlaintext: true},
			Secret{Name: "SHUT_KEY", Placeholder: lanPH2, Hosts: []string{lanHost + ":80"}, Headers: []string{"X-Shut"}, JSON: []string{"/shut"}},
		)
	})
	t.Cleanup(func() { e.plainOnlyTo(t, lanHost, lanReal) })
}

// plainOnlyTo fails if value reached the upstream anywhere but host over
// plain http, or went into either log.
func (e *testEnv) plainOnlyTo(t *testing.T, host, value string) {
	t.Helper()
	for _, s := range e.allSeen() {
		if strings.Contains(s.auth+s.body+s.path+s.query+fmt.Sprint(s.header), value) && (s.sni != "" || s.host != host) {
			t.Errorf("a plain-http real value reached %q (SNI %q)", s.host, s.sni)
		}
	}
	logs := e.logBuf.String()
	files, _ := filepath.Glob(filepath.Join(e.proxyCA.Dir, "access*.log*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		logs += string(b)
	}
	if strings.Contains(logs, value) {
		t.Error("a log holds a plain-http real value")
	}
}

// With dangerously_allow_plaintext, a plain http:// request to the very
// host:port the secret is bound to is swapped, and its answer scrubbed
// as an https one's is. Anything else stays refused: another host, the
// same host on another port, a secret without the key on the same host.
func TestPlaintextHTTPSwap(t *testing.T) {
	e := newTestEnv(t)
	e.withPlaintext(t)

	resp, body := e.do("GET", "http://"+lanHost+"/echo", map[string]string{"Authorization": "Bearer " + lanPH}, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("opted-in plain request: %d %q", resp.StatusCode, body)
	}
	seen := e.allSeen()
	if len(seen) != 1 || seen[0].auth != "Bearer "+lanReal || seen[0].sni != "" {
		t.Fatalf("upstream saw %+v, want the real value over plain http", seen)
	}
	// The fake echoes the header back in a header and the body: the
	// client reads only its placeholder.
	if strings.Contains(body, lanReal) || !strings.Contains(body, "auth=Bearer "+lanPH) {
		t.Errorf("answer not scrubbed: %q", body)
	}
	if got := resp.Header.Get("X-Echo-Auth"); got != "Bearer "+lanPH {
		t.Errorf("echo header %q, want the placeholder", got)
	}

	// A JSON body: the opted-in secret's field is swapped; the other
	// secret's field goes out as it came (only its placeholder).
	st, body := e.call("POST", "http://"+lanHost+"/echo", map[string]string{"Content-Type": "application/json"}, `{"token":"`+lanPH+`","shut":"`+lanPH2+`"}`)
	if st != http.StatusOK {
		t.Fatalf("plain JSON body: %d %q", st, body)
	}
	last := e.allSeen()[len(e.allSeen())-1]
	if !strings.Contains(last.body, `"token":"`+lanReal+`"`) || strings.Contains(last.body, lanReal2) || !strings.Contains(last.body, lanPH2) {
		t.Errorf("upstream body %q: want LAN_KEY swapped, SHUT_KEY left as its placeholder", last.body)
	}
	if strings.Contains(body, lanReal) {
		t.Errorf("JSON answer not scrubbed: %q", body)
	}

	before := e.seenCount()
	for _, tc := range []struct {
		name, url string
		hdr       map[string]string
	}{
		{"secret without the key", "http://" + lanHost + "/echo", map[string]string{"X-Shut": lanPH2}},
		{"unbound host", "http://" + evilHost + "/echo", map[string]string{"Authorization": "Bearer " + lanPH}},
		{"bound host, other port", "http://" + lanHost + ":8080/echo", map[string]string{"Authorization": "Bearer " + lanPH}},
		{"https-only secret", "http://" + apiHost + "/echo", map[string]string{"Authorization": "Bearer " + ph}},
	} {
		st, body := e.call("GET", tc.url, tc.hdr, "")
		if st != http.StatusForbidden {
			t.Errorf("%s: %d %q, want 403", tc.name, st, body)
		}
		if strings.Contains(body, "dangerously") {
			t.Errorf("%s: the refusal names the opt-in: %q", tc.name, body)
		}
	}
	if e.seenCount() != before {
		t.Errorf("a refused request reached the upstream")
	}
}

// A binding without a port means 443, so an opted-in secret bound that
// way still gets "use https" on port 80: plain needs the port named.
func TestPlaintextHTTPPortless(t *testing.T) {
	e := newTestEnv(t)
	if err := (store.DirStore{Dir: e.storeDir}).Set("PORTLESS_KEY", lanReal); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "PORTLESS_KEY", Placeholder: lanPH, Hosts: []string{lanHost}, Headers: []string{"Authorization"}, DangerouslyAllowPlaintext: true})
	})
	// A binding to 443 means https: neither port 80 nor http://host:443/
	// (a sandbox downgrading the https host) gets the value.
	for _, u := range []string{"http://" + lanHost + "/echo", "http://" + lanHost + ":443/echo"} {
		st, body := e.call("GET", u, map[string]string{"Authorization": "Bearer " + lanPH}, "")
		if st != http.StatusForbidden || e.seenCount() != 0 {
			t.Errorf("%s with a 443 binding: %d %q, want 403 and nothing upstream", u, st, body)
		}
	}
	if cr := e.proxy.config().plaintextCrossings(); len(cr) != 0 {
		t.Errorf("a 443 binding warned as crossing in clear: %+v", cr)
	}
}

// A query parameter is swapped over plain http too.
func TestPlaintextHTTPQuery(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "LAN_Q", lanReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LAN_Q", Placeholder: lanPH, Hosts: []string{lanHost + ":80"}, Query: []string{"key"}, DangerouslyAllowPlaintext: true})
	})
	t.Cleanup(func() { e.plainOnlyTo(t, lanHost, lanReal) })
	st, body := e.call("GET", "http://"+lanHost+"/echo?key="+lanPH, nil, "")
	if st != http.StatusOK || strings.Contains(body, lanReal) {
		t.Fatalf("plain query: %d %q", st, body)
	}
	if seen := e.allSeen(); len(seen) != 1 || !strings.Contains(seen[0].query, "key="+lanReal) {
		t.Errorf("upstream saw %+v, want the query swapped", seen)
	}
}

// From a sandbox: plain http swaps for the one granted the secret, and
// one that only allows the host gets its refusal, nothing upstream.
func TestPlaintextHTTPSandbox(t *testing.T) {
	e := newTestEnv(t)
	e.withPlaintext(t)
	granted := e.sandboxed(t, Sandbox{Name: "lan", Secrets: []string{"LAN_KEY"}, Internal: []string{lanHost}})
	if st, body := sandboxGet(t, granted, "http://"+lanHost+"/echo", lanPH); st != http.StatusOK || strings.Contains(body, lanReal) {
		t.Fatalf("granted sandbox: %d %q", st, body)
	}
	if seen := e.allSeen(); len(seen) != 1 || seen[0].auth != "Bearer "+lanReal {
		t.Fatalf("upstream saw %+v, want the real value", seen)
	}
	other := e.sandboxed(t, Sandbox{Name: "other", Allow: []string{lanHost + ":80"}, Internal: []string{lanHost}})
	if st, _ := sandboxGet(t, other, "http://"+lanHost+"/echo", lanPH); st != http.StatusForbidden {
		t.Errorf("sandbox not granted the secret: %d, want 403", st)
	}
	if e.seenCount() != 1 {
		t.Error("the ungranted sandbox's request reached the upstream")
	}
}

func sandboxGet(t *testing.T, c *http.Client, u, placeholder string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+placeholder)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// A plain request to a host an opted-in secret is bound to, carrying
// no placeholder, still goes through (now by the swapping path).
func TestPlaintextHTTPNoPlaceholder(t *testing.T) {
	e := newTestEnv(t)
	e.withPlaintext(t)
	st, body := e.call("GET", "http://"+lanHost+"/echo", map[string]string{"Authorization": "Bearer nothing"}, "")
	if st != http.StatusOK || !strings.Contains(body, "auth=Bearer nothing") {
		t.Errorf("plain request without a placeholder: %d %q", st, body)
	}
}

// Digest over plain http, the likeliest login of a device without TLS:
// the proxy answers the challenge with the real password, and the echo
// reads as the client's own response.
func TestPlaintextHTTPDigest(t *testing.T) {
	e := newTestEnv(t)
	ds := &digestServer{alg: "SHA-256", qop: "auth"}
	s := httptest.NewServer(ds)
	t.Cleanup(s.Close)
	e.mu.Lock()
	if e.routes == nil {
		e.routes = map[string]string{}
	}
	e.routes[lanHost+":80"] = s.Listener.Addr().String()
	e.mu.Unlock()
	e.store(t, "DIGEST_PW", digestReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "DIGEST_PW", Placeholder: digestPh, Hosts: []string{lanHost + ":80"}, Digest: &Digest{Username: digestUser}, DangerouslyAllowPlaintext: true})
	})
	resp, body, sent := digestClient(t, e, "http://"+lanHost+"/v1/x", digestUser, digestPh, nil)
	if resp.StatusCode != http.StatusOK || ds.ok.Load() != 1 {
		t.Fatalf("Digest over plain http: %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(body, `response="`+sent+`"`) {
		t.Errorf("the echo isn't the client's own response: %q", body)
	}
}

// An IPv6 literal on the scheme's default port goes upstream bracketed:
// bare, net/http reads its last group as the port (fd00::1:8080 dialed
// as [fd00::1]:8080, the real value with it).
func TestPlaintextHTTPIPv6Target(t *testing.T) {
	const v6 = "fd00::1:8080" // a last group of digits
	for _, tc := range []struct{ url, bind, want string }{
		{"http://[" + v6 + "]/echo", "[" + v6 + "]:80", "[" + v6 + "]:80"},
		{"https://[" + v6 + "]/echo", "[" + v6 + "]:443", "[" + v6 + "]:443"},
	} {
		t.Run(tc.url, func(t *testing.T) {
			e := newTestEnv(t)
			e.editConfig(t, func(c *Config) {
				c.Secrets = append(c.Secrets, Secret{Name: "LAN_KEY", Placeholder: lanPH, Hosts: []string{tc.bind}, Headers: []string{"Authorization"}, DangerouslyAllowPlaintext: true})
			})
			e.store(t, "LAN_KEY", lanReal)
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+lanPH)
			if resp, err := e.client().Do(req); err == nil {
				resp.Body.Close()
			}
			e.mu.Lock()
			dialed := slices.Clone(e.dialed)
			e.mu.Unlock()
			if !slices.Contains(dialed, tc.want) {
				t.Errorf("dialed %q, want %q", dialed, tc.want)
			}
			for _, a := range dialed {
				if a == "[fd00::1]:8080" {
					t.Errorf("dialed %s: the literal's last group read as the port", a)
				}
			}
		})
	}
}

// plainFake is plainAPI's fake: how many requests it got, and the last
// one's Authorization header.
type plainFake struct {
	n    atomic.Int32
	auth atomic.Value // string
}

func (f *plainFake) Load() int32 { return f.n.Load() }

// plainAPI routes lanHost:80 to a fake API that answers /token with a
// new refresh token and anything else with a new key, and counts the
// requests it gets.
func plainAPI(t *testing.T, e *testEnv) *plainFake {
	t.Helper()
	f := &plainFake{}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.n.Add(1)
		f.auth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"refresh_token":"`+plainNewRT+`"}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"k1","key":"`+plainNewKey+`"}`)
	}))
	t.Cleanup(api.Close)
	e.mu.Lock()
	if e.routes == nil {
		e.routes = map[string]string{}
	}
	e.routes[lanHost+":80"] = api.Listener.Addr().String()
	e.mu.Unlock()
	return f
}

// plainTakenWarned fails unless the log holds a WARN line for secret
// saying a value was taken from a plain answer, and no line holds an
// old or new real value.
func (e *testEnv) plainTakenWarned(t *testing.T, secret string, reals ...string) {
	t.Helper()
	logs := e.logBuf.String()
	found := false
	for l := range strings.SplitSeq(logs, "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["level"] == "WARN" && m["secret"] == secret && m["host"] == lanHost+":80" &&
			strings.Contains(fmt.Sprint(m["msg"]), "plain http answer") {
			found = true
		}
	}
	if !found {
		t.Errorf("no warning that %s took a value from a plain answer:\n%s", secret, logs)
	}
	for _, v := range reals {
		if strings.Contains(logs, v) {
			t.Error("the log holds a real value")
		}
	}
}

// A token endpoint over plain http whose secret has
// dangerously_allow_plaintext: the key it creates is taken from the
// plain answer and stored (anyone on the path could have written it:
// the dev's call, warned when used); the client gets the placeholder.
func TestPlaintextHTTPIssuedTokens(t *testing.T) {
	e := newTestEnv(t)
	got := plainAPI(t, e)
	e.store(t, "LAN_ADMIN", lanReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "LAN_ADMIN", Placeholder: lanPH, Hosts: []string{lanHost + ":80"}, Headers: []string{"Authorization"}, DangerouslyAllowPlaintext: true},
			Secret{
				Name: "NEW_KEY", Placeholder: phNewKey, Hosts: []string{lanHost + ":80"}, Headers: []string{"Authorization"}, DangerouslyAllowPlaintext: true,
				IssuedBy: &IssuedBy{URL: "https://" + lanHost + ":80/v1/keys", JSON: []string{"/key"}, Method: "POST", Store: true},
			},
		)
	})
	st, body := e.call("POST", "http://"+lanHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + lanPH}, "")
	if st != http.StatusOK || got.Load() != 1 {
		t.Fatalf("token endpoint over plain http: %d %q, the API got %d requests; want 200 and one", st, body, got.Load())
	}
	if strings.Contains(body, plainNewKey) || !strings.Contains(body, phNewKey) {
		t.Errorf("answer %q: want the placeholder in place of the new key", body)
	}
	if v := e.stored(t, "NEW_KEY"); v != plainNewKey {
		t.Error("the new key wasn't stored")
	}
	e.plainTakenWarned(t, "NEW_KEY", lanReal, plainNewKey)
}

// A minting token endpoint over plain http, its secret opted in: the
// token is held under a minted placeholder, warned the same way.
func TestPlaintextHTTPIssuedMinted(t *testing.T) {
	e := newTestEnv(t)
	got := plainAPI(t, e)
	e.store(t, "LAN_ADMIN", lanReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "LAN_ADMIN", Placeholder: lanPH, Hosts: []string{lanHost + ":80"}, Headers: []string{"Authorization"}, Scope: []string{"/v1/keys"}, DangerouslyAllowPlaintext: true},
			Secret{
				Name: "LAN_TOKEN", Placeholder: phNewKey, Hosts: []string{lanHost + ":80"}, Headers: []string{"Authorization"}, DangerouslyAllowPlaintext: true,
				IssuedBy: &IssuedBy{URL: "https://" + lanHost + ":80/v1/keys", JSON: []string{"/key"}, Method: "POST"},
			},
		)
	})
	st, body := e.call("POST", "http://"+lanHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + lanPH}, "")
	if st != http.StatusOK || got.Load() != 1 || strings.Contains(body, plainNewKey) {
		t.Fatalf("minting endpoint over plain http: %d %q, the API got %d requests; want 200, one, no real token", st, body, got.Load())
	}
	var ans struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal([]byte(body), &ans); err != nil || ans.Key == "" {
		t.Fatalf("answer %q: no minted placeholder", body)
	}
	// The minted placeholder is swapped for the token on the next request.
	if st, body := e.call("GET", "http://"+lanHost+"/x", map[string]string{"Authorization": "Bearer " + ans.Key}, ""); st != http.StatusOK || got.auth.Load() != "Bearer "+plainNewKey {
		t.Errorf("minted placeholder over plain http: %d %q; want the token swapped in", st, body)
	}
	e.plainTakenWarned(t, "LAN_TOKEN", lanReal, plainNewKey)
}

// The opt-in that counts is the one on the secret the answer becomes:
// a token endpoint whose secret lacks it stays refused before it goes,
// even when the credential sent has it.
func TestPlaintextHTTPIssuedTokensNeedsOptIn(t *testing.T) {
	for _, stored := range []bool{true, false} {
		e := newTestEnv(t)
		got := plainAPI(t, e)
		e.store(t, "LAN_ADMIN", lanReal)
		e.editConfig(t, func(c *Config) {
			c.Secrets = append(c.Secrets,
				Secret{Name: "LAN_ADMIN", Placeholder: lanPH, Hosts: []string{lanHost + ":80"}, Headers: []string{"Authorization"}, Scope: []string{"/v1/keys"}, DangerouslyAllowPlaintext: true},
				Secret{
					Name: "NEW_KEY", Placeholder: phNewKey, Hosts: []string{apiHost}, Headers: []string{"Authorization"},
					IssuedBy: &IssuedBy{URL: "https://" + lanHost + ":80/v1/keys", JSON: []string{"/key"}, Method: "POST", Store: stored},
				},
			)
		})
		st, body := e.call("POST", "http://"+lanHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + lanPH}, "")
		if st != http.StatusForbidden || got.Load() != 0 {
			t.Fatalf("store %v: token endpoint over plain http: %d %q, the API got %d requests; want 403 and none", stored, st, body, got.Load())
		}
		if strings.Contains(body, "dangerously") {
			t.Errorf("the refusal names the opt-in: %q", body)
		}
		if v, err := (store.DirStore{Dir: e.storeDir}).Get("NEW_KEY"); err == nil && v != "" {
			t.Error("a token was stored")
		}
	}
}

// A rotating secret with dangerously_allow_plaintext refreshes over
// plain http: the answer's new value is stored (anyone on the path
// could have written it: the dev's call, warned when used) and the
// client gets the placeholder.
func TestPlaintextHTTPRotate(t *testing.T) {
	e := newTestEnv(t)
	got := plainAPI(t, e)
	e.store(t, "LAN_RT", lanReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LAN_RT", Placeholder: lanPH, Hosts: []string{lanHost + ":80", apiHost}, Form: []string{"refresh_token"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}, DangerouslyAllowPlaintext: true})
	})
	st, body := e.call("POST", "http://"+lanHost+"/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "grant_type=refresh_token&refresh_token="+lanPH)
	if st != http.StatusOK || got.Load() != 1 {
		t.Fatalf("rotating refresh over plain http: %d %q, the API got %d requests; want 200 and one", st, body, got.Load())
	}
	if strings.Contains(body, plainNewRT) || !strings.Contains(body, lanPH) {
		t.Errorf("answer %q: want the placeholder in place of the new value", body)
	}
	if v := e.stored(t, "LAN_RT"); v != plainNewRT {
		t.Error("the rotated value wasn't stored")
	}
	e.plainTakenWarned(t, "LAN_RT", lanReal, plainNewRT)
}

// A 401 over plain http gets the hint without `secret-proxy check`,
// which requests https only and has nothing to send there.
func TestPlaintextHTTPRefusedHint(t *testing.T) {
	e := newTestEnv(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	t.Cleanup(api.Close)
	e.mu.Lock()
	if e.routes == nil {
		e.routes = map[string]string{}
	}
	e.routes[lanHost+":80"] = api.Listener.Addr().String()
	e.mu.Unlock()
	e.store(t, "LAN_KEY", lanReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LAN_KEY", Placeholder: lanPH, Hosts: []string{lanHost + ":80"}, Headers: []string{"Authorization"}, DangerouslyAllowPlaintext: true})
	})
	resp, _ := e.do("GET", "http://"+lanHost+"/x", map[string]string{"Authorization": "Bearer " + lanPH}, "")
	if h := resp.Header.Get(hintHeader); resp.StatusCode != http.StatusUnauthorized || h == "" || strings.Contains(h, "secret-proxy check") {
		t.Errorf("%d, hint %q: want one that doesn't send to check", resp.StatusCode, h)
	}
}
