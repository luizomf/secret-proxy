package app

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const (
	phNPM   = "npm_proxymanagedNPMTOKEN000000000000"
	realNPM = "npm_" + "REALnpmTOKEN0123456789abcdefghij"
	sealURL = "https://" + apiHost + "/repos/o/r/actions/secrets/"
)

// ghPub, ghPriv: the fake GitHub's repository key pair.
var ghPub, ghPriv, _ = box.GenerateKey(rand.Reader)

// serveGitHubSecrets is the fake GitHub's secrets API: the repository's
// public key (only for the real token, as GitHub answers), and a PUT that
// takes any secret (the test reads the body from what the server saw).
func serveGitHubSecrets(w http.ResponseWriter, r *http.Request, s seenReq) {
	switch {
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/public-key"):
		if s.auth != "Bearer "+realVal && s.auth != "token "+realVal {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("ETag", `"k1"`)
		fakeJSON(w, map[string]string{"key_id": "K1", "key": base64.StdEncoding.EncodeToString(ghPub[:])})
	case r.Method == http.MethodPut:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, "{}") // as GitHub answers a new secret
	default:
		http.Error(w, "not here", http.StatusNotFound)
	}
}

// openPut is what GitHub reads from the last PUT's encrypted_value.
func openPut(t *testing.T, e *testEnv) (string, bool) {
	t.Helper()
	seen := e.allSeen()
	last := seen[len(seen)-1]
	var b struct {
		EV    string `json:"encrypted_value"`
		KeyID string `json:"key_id"`
	}
	if json.Unmarshal([]byte(last.body), &b) != nil || b.KeyID != "K1" {
		t.Fatalf("the PUT GitHub got: %q", last.body)
	}
	c, err := base64.StdEncoding.DecodeString(b.EV)
	if err != nil {
		return b.EV, false
	}
	m, ok := box.OpenAnonymous(nil, c, ghPub, ghPriv)
	return string(m), ok
}

func sealTo(t *testing.T, key string, msg string) string {
	t.Helper()
	k, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(k) != 32 {
		t.Fatalf("not a key: %q", key)
	}
	var pk [32]byte
	copy(pk[:], k)
	c, err := box.SealAnonymous(nil, []byte(msg), &pk, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(c)
}

func withSeal(t *testing.T) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	e.store(t, "NPM_TOKEN", realNPM)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "NPM_TOKEN", Placeholder: phNPM, Seal: []string{sealURL + "*"}})
	})
	return e
}

// TestSeal: a GitHub secret set to a secret's value without the client
// holding it, as `gh secret set` does it (the public key the proxy hands
// out) and with the placeholder in clear; everything else either goes as
// it came or not at all.
func TestSeal(t *testing.T) {
	e := withSeal(t)
	auth := map[string]string{"Authorization": "Bearer " + ph, "Content-Type": "application/json"}
	put := func(path, ev, keyID string) (closedResp, string) {
		return e.do("PUT", "https://"+apiHost+path, auth, `{"encrypted_value":"`+ev+`","key_id":"`+keyID+`"}`)
	}
	// The key the client gets is the proxy's, not GitHub's.
	resp, body := e.do("GET", sealURL+"public-key", auth, "")
	var k struct {
		KeyID string `json:"key_id"`
		Key   string `json:"key"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &k) != nil || k.KeyID != "K1" || k.Key == base64.StdEncoding.EncodeToString(ghPub[:]) || resp.Header.Get("ETag") != "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("public key: %d %q", resp.StatusCode, body)
	}
	// Another repository's (no seal URL there) is GitHub's own.
	if _, b := e.do("GET", "https://"+apiHost+"/repos/o/other/actions/secrets/public-key", auth, ""); !strings.Contains(b, base64.StdEncoding.EncodeToString(ghPub[:])) {
		t.Errorf("another repo's key rewritten: %q", b)
	}
	for _, tc := range []struct {
		name, ev, keyID, want string
		status                int
	}{
		{"gh secret set", sealTo(t, k.Key, phNPM), "K1", realNPM, 201},
		{"trailing newline", sealTo(t, k.Key, phNPM+"\n"), "K1", realNPM, 201},
		{"in clear", phNPM, "K1", realNPM, 201},
		{"the client's own value", sealTo(t, k.Key, "own-value"), "K1", "own-value", 201},
		// GitHub's own key: the box may hold a placeholder, which GitHub would store.
		{"sealed to GitHub's key", sealTo(t, base64.StdEncoding.EncodeToString(ghPub[:]), phNPM), "K1", "", 403},
		{"not a box", "bm90IGEgYm94", "K1", "", 403},
		{"not whole", sealTo(t, k.Key, "x"+phNPM), "K1", "", 403},
		{"another secret's placeholder", sealTo(t, k.Key, ph), "K1", "", 403},
		{"stale key_id", phNPM, "K0", "", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := e.seenCount()
			resp, body := put("/repos/o/r/actions/secrets/NPM_TOKEN", tc.ev, tc.keyID)
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			if tc.status != 201 {
				// Only the public key fetch reached GitHub, never the PUT.
				for _, s := range e.allSeen()[n:] {
					if s.path != "/repos/o/r/actions/secrets/public-key" {
						t.Errorf("sent: %s %q", s.path, s.body)
					}
				}
				return
			}
			if got, ok := openPut(t, e); !ok || got != tc.want {
				t.Errorf("GitHub opens %q (%v), want %q", got, ok, tc.want)
			}
		})
	}
	// GitHub's owner and repo names take any case: so does a seal URL.
	_, body = e.do("GET", "https://"+apiHost+"/repos/O/R/actions/secrets/public-key", auth, "")
	if strings.Contains(body, base64.StdEncoding.EncodeToString(ghPub[:])) {
		t.Errorf("another case: GitHub's key: %q", body)
	}
	if resp, body := put("/repos/O/R/actions/secrets/NPM_TOKEN", sealTo(t, k.Key, phNPM), "K1"); resp.StatusCode != http.StatusCreated {
		t.Errorf("another case: %d %q", resp.StatusCode, body)
	} else if got, _ := openPut(t, e); got != realNPM {
		t.Errorf("another case: GitHub opens %q", got)
	}
	// Another spelling of a seal URL is refused, key and PUT alike.
	for _, path := range []string{"/repos/o/r//actions/secrets/public-key", "/repos/o/r/actions/./secrets/public-key", "/repos/o/r/actions/secrets/public-key/"} {
		if resp, _ := e.do("GET", "https://"+apiHost+path, auth, ""); resp.StatusCode != http.StatusForbidden {
			t.Errorf("GET %s: %d", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/repos/o/r/actions/secrets/NPM_TOKEN/", "/repos/o/r//actions/secrets/NPM_TOKEN", "/repos/o/r/actions/secrets/NPM%5FTOKEN/"} {
		if resp, _ := put(path, phNPM, "K1"); resp.StatusCode != http.StatusForbidden {
			t.Errorf("PUT %s: %d", path, resp.StatusCode)
		}
	}
	// Any Content-Type (curl -d sends a form's), or none: read as JSON.
	for _, ct := range []string{"application/x-www-form-urlencoded", ""} {
		h := map[string]string{"Authorization": "Bearer " + ph}
		if ct != "" {
			h["Content-Type"] = ct
		}
		resp, body := e.do("PUT", sealURL+"NPM_TOKEN", h, `{"encrypted_value":"`+phNPM+`","key_id":"K1"}`)
		if got, _ := openPut(t, e); resp.StatusCode != http.StatusCreated || got != realNPM {
			t.Errorf("Content-Type %q: %d %q, GitHub opens %q", ct, resp.StatusCode, body, got)
		}
	}
	// A body that isn't JSON: refused.
	if resp, _ := e.do("PUT", sealURL+"NPM_TOKEN", auth, `encrypted_value=`+phNPM); resp.StatusCode != http.StatusForbidden {
		t.Errorf("not JSON: %d", resp.StatusCode)
	}
	// Elsewhere the placeholder goes as it came, unsealed and unswapped.
	if resp, _ := put("/repos/o/other/actions/secrets/X", phNPM, "K1"); resp.StatusCode != http.StatusCreated {
		t.Fatalf("other repo: %d", resp.StatusCode)
	}
	if got, ok := openPut(t, e); ok || got != phNPM {
		t.Errorf("other repo: GitHub got %q", got)
	}
	// GitHub's key can't be fetched (no credentials): 502, nothing sent.
	n := e.seenCount()
	resp, body = e.do("PUT", sealURL+"NPM_TOKEN", map[string]string{"Content-Type": "application/json"}, `{"encrypted_value":"`+phNPM+`","key_id":"K1"}`)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "answered 401") || strings.Contains(body, realNPM) {
		t.Errorf("no key: %d %q", resp.StatusCode, body)
	}
	for _, s := range e.allSeen()[n:] {
		if s.path != "/repos/o/r/actions/secrets/public-key" {
			t.Errorf("sent: %s", s.path)
		}
	}
	e.expectAccess(t, func(a access) bool { return a.Status == 201 && len(a.Secrets) == 2 && a.Secrets[1] == "NPM_TOKEN" })
	// The proxy's own fetch of the key is on record too.
	var own, own401 bool
	for _, a := range e.accessEntries(t) {
		if strings.Contains(a.Reason, "own GET of public-key") {
			own = own || a.Status == 200 && a.Verdict == verdictSwapped && slices.Contains(a.Secrets, "TEST_KEY")
			own401 = own401 || a.Status == 401
		}
	}
	if !own || !own401 {
		t.Errorf("the proxy's GET of public-key isn't logged (200 swapped %v, 401 %v)", own, own401)
	}
}

// TestSealKeyStable: the proxy's key for a GitHub key is the same after a
// restart (same CA), and another for another GitHub key.
func TestSealKeyStable(t *testing.T) {
	e := newTestEnv(t)
	p2, err := newProxy(e.cfgPath, e.proxyCA, e.proxy.log)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := e.proxy.sealKey(ghPub[:])
	b, _ := p2.sealKey(ghPub[:])
	other, _, _ := box.GenerateKey(rand.Reader)
	c, _ := e.proxy.sealKey(other[:])
	if !a.Equal(b) || a.Equal(c) {
		t.Error("not stable per GitHub key")
	}
}

func TestSealConfig(t *testing.T) {
	ok := Config{Secrets: []Secret{
		{Name: "GH", Placeholder: ph, Hosts: []string{"api.github.com"}, Headers: []string{"Authorization"}},
		{Name: "NPM_TOKEN", Placeholder: phNPM, Seal: []string{"https://api.github.com/repos/o/r/actions/secrets/*"}},
	}}
	if err := ok.validate(); err != nil {
		t.Fatalf("valid: %v", err)
	}
	// A seal URL's host is decrypted, for the clients that may use the
	// secret, and the CA covers it, with no other secret bound there.
	alone := Config{
		Secrets:   []Secret{{Name: "NPM_TOKEN", Placeholder: phNPM, SandboxOnly: true, Seal: []string{"https://ghe.example.com:8443/api/v3/repos/o/r/actions/secrets/NPM_TOKEN"}}},
		Sandboxes: []Sandbox{{Name: "ci", Secrets: []string{"NPM_TOKEN"}}, {Name: "other", Secrets: []string{}}},
	}
	if err := alone.validate(); err != nil {
		t.Fatalf("seal alone: %v", err)
	}
	if !alone.interceptsFor(&alone.Sandboxes[0], "ghe.example.com", "8443") || alone.interceptsFor(&alone.Sandboxes[1], "ghe.example.com", "8443") ||
		alone.interceptsFor(nil, "ghe.example.com", "8443") || !slices.Contains(alone.boundHosts(), "ghe.example.com:8443") {
		t.Errorf("seal alone: interception %v", alone.boundHosts())
	}
	for _, tc := range []struct {
		edit func(s *Secret)
		want string
	}{
		{func(s *Secret) { s.Seal = []string{"https://api.github.com/repos/o/r/actions/secrets/**"} }, "ending in /secrets/"},
		{func(s *Secret) { s.Seal = []string{"https://api.github.com/repos/o/r/actions/secrets/public-key"} }, "ending in /secrets/"},
		{func(s *Secret) { s.Seal = []string{"https://api.github.com/repos/o/r/actions/*"} }, "ending in /secrets/"},
		{func(s *Secret) { s.Seal = []string{"https://api.github.com/**/secrets/*"} }, "only as the last"},
		{func(s *Secret) { s.Seal = []string{"http://api.github.com/x/*"} }, "https://host/path"},
		{func(s *Secret) {
			s.Hosts, s.Headers = []string{"login.example.com"}, []string{"Authorization"}
			s.OAuth = &OAuth{TokenURL: "https://login.example.com/token", Grant: grantRefresh}
		}, "seal takes a stored value"},
	} {
		c := ok
		c.Secrets = []Secret{ok.Secrets[0], ok.Secrets[1]}
		tc.edit(&c.Secrets[1])
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
}

// TestSealGhSecretSet: the real `gh secret set`, which seals on its own,
// sets a repository secret to the real value from the placeholder alone.
func TestSealGhSecretSet(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	if _, err := exec.LookPath("gh"); err != nil {
		t.Skip("gh not installed")
	}
	e := newTestEnv(t)
	e.store(t, "NPM_TOKEN", realNPM)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "NPM_TOKEN", Placeholder: phNPM,
			Seal: []string{"https://" + apiHost + "/api/v3/repos/o/r/actions/secrets/*"},
		}) // GitHub Enterprise's path
	})
	env := append([]string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "TMPDIR=" + os.TempDir(),
		"GH_HOST=" + apiHost, "GH_ENTERPRISE_TOKEN=" + ph, "GH_CONFIG_DIR=" + t.TempDir(), "GH_PROMPT_DISABLED=1", "GH_NO_UPDATE_NOTIFIER=1",
	}, e.optIn(t)...)
	for _, args := range [][]string{
		{"secret", "set", "NPM_TOKEN", "--repo", apiHost + "/o/r", "--body", phNPM},
		{"secret", "set", "NPM_TOKEN", "--repo", apiHost + "/o/r"}, // the value on stdin, newline and all
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		cmd := exec.CommandContext(ctx, "gh", args...)
		cmd.Env = env
		if len(args) == 5 {
			cmd.Stdin = strings.NewReader(phNPM + "\n")
		}
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil || strings.Contains(string(out), realNPM) {
			t.Fatalf("gh %v: %v\n%s", args, err, out)
		}
		if got, ok := openPut(t, e); !ok || got != realNPM {
			t.Errorf("gh %v: GitHub opens %q (%v), want the real value", args, got, ok)
		}
	}
}

// TestSealNamed: a seal URL that names the GitHub secret (not *) gets
// the proxy's key too, and only that name is sealed.
func TestSealNamed(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "NPM_TOKEN", realNPM)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "NPM_TOKEN", Placeholder: phNPM, Seal: []string{sealURL + "NPM_TOKEN"}})
	})
	auth := map[string]string{"Authorization": "Bearer " + ph, "Content-Type": "application/json"}
	_, body := e.do("GET", sealURL+"public-key", auth, "")
	var k struct {
		Key string `json:"key"`
	}
	if json.Unmarshal([]byte(body), &k) != nil || k.Key == base64.StdEncoding.EncodeToString(ghPub[:]) {
		t.Fatalf("public key: %q", body)
	}
	resp, body := e.do("PUT", sealURL+"NPM_TOKEN", auth, `{"encrypted_value":"`+sealTo(t, k.Key, phNPM)+`","key_id":"K1"}`)
	if got, _ := openPut(t, e); resp.StatusCode != http.StatusCreated || got != realNPM {
		t.Errorf("named: %d %q, GitHub opens %q", resp.StatusCode, body, got)
	}
	// Another name in that folder isn't a seal URL: the placeholder in
	// clear goes as it came (GitHub can't open it).
	if resp, _ := e.do("PUT", sealURL+"OTHER", auth, `{"encrypted_value":"`+phNPM+`","key_id":"K1"}`); resp.StatusCode != http.StatusCreated {
		t.Errorf("other name: %d", resp.StatusCode)
	}
	if got, ok := openPut(t, e); ok || got != phNPM {
		t.Errorf("other name: GitHub got %q", got)
	}
}

// An explicit_only seal secret on a connection host capture brought in
// (intercepted for another secret): its placeholder in clear is refused,
// never stored at GitHub as the value.
func TestSealCapturedExplicitOnly(t *testing.T) {
	e := withSeal(t)
	e.editConfig(t, func(c *Config) { c.secret("NPM_TOKEN").ExplicitOnly = true })
	pool := x509.NewCertPool()
	pool.AddCert(e.proxyCA.Certificate())
	send := func(method, path, body string) string {
		resp, c := e.captureConnect(t, apiHost+":443", strangerSrc)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("connect: %d", resp.StatusCode)
		}
		tc := tls.Client(c, &tls.Config{ServerName: apiHost, RootCAs: pool})
		fmt.Fprintf(tc, "%s %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", method, path, apiHost, len(body), body)
		b, _ := io.ReadAll(tc)
		return string(b)
	}
	n := e.seenCount()
	// GitHub's own key would let the client seal the placeholder; in
	// clear, or escaped, it would go as is.
	for name, tc := range map[string][2]string{
		"public-key": {"GET", "/repos/o/r/actions/secrets/public-key"},
		"in clear":   {"PUT", `{"encrypted_value":"` + phNPM + `","key_id":"K1"}`},
		"escaped":    {"PUT", `{"encrypted_value":"` + strings.Replace(phNPM, "_", `\u005f`, 1) + `","key_id":"K1"}`},
		"spelling":   {"PUT /repos/o/r//actions/secrets/NPM_TOKEN", `{"encrypted_value":"x","key_id":"K1"}`},
	} {
		method, path, body := tc[0], "/repos/o/r/actions/secrets/NPM_TOKEN", tc[1]
		if method == "GET" {
			path, body = tc[1], ""
		} else if m, p, ok := strings.Cut(method, " "); ok {
			method, path = m, p
		}
		if b := send(method, path, body); !strings.HasPrefix(b, "HTTP/1.1 403") || !strings.Contains(b, "seal URL on a captured connection") { // the refusal's fixed reason
			t.Errorf("%s: %.120q", name, b)
		}
	}
	if got := e.seenCount() - n; got != 0 {
		t.Errorf("%d requests reached GitHub", got)
	}
	if slices.ContainsFunc(e.allSeen(), func(s seenReq) bool { return strings.Contains(s.body, phNPM) }) {
		t.Error("the placeholder reached GitHub")
	}
}
