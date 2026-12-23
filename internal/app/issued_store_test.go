package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const phNewKey = "sk-proxymanagedNEWKEY0000000000000"

// serveKeys is an API that creates keys: POST /v1/keys (or any path
// under it) answers a new one, once, at /key (the admin key, the real
// TEST_KEY, required), or what X-Answer asks (a mask, an echo of the
// body, an empty 201 with the key in Location); GET /v1/keys lists them
// masked, and ?reveal=1 or GET /v1/keys/ID shows the newest whole at
// /key; /v1/whoami takes the newest. Rotation (issued_also_test.go): PUT
// /v1/keys/ID/roll (the admin key; PUT, as a lenient server also PATCH
// or POST with _method=PUT) answers a new one at /result, slowly;
// POST /v1/keys/self/rotate (in any spelling a lenient server reads the
// same) takes the newest key itself, slowly, and answers the next at
// /key (X-Answer "extra": with a refresh_token beside it; "plus": a key
// holding '+', also at /token written as ASP.NET does, \u002B), while an older
// key there gets 401, as GitLab answers a rotated-away token.
func (e *testEnv) serveKeys(w http.ResponseWriter, r *http.Request, s seenReq) {
	w.Header().Set("Content-Type", "application/json")
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case strings.HasPrefix(nearPath(r.URL.EscapedPath()), "/v1/keys/self/rotate") && r.Method == http.MethodPost:
		if len(e.keys) == 0 || s.auth != "Bearer "+e.keys[len(e.keys)-1] {
			http.Error(w, `{"error":"token revoked"}`, http.StatusUnauthorized)
			return
		}
		time.Sleep(200 * time.Millisecond)
		k := fmt.Sprintf("sk-REALNEWKEY-%d-%s", len(e.keys), randHex(12))
		if r.Header.Get("X-Answer") == "plus" {
			k = fmt.Sprintf("sk-REALNEWKEY+%d+%s", len(e.keys), randHex(12))
			e.keys = append(e.keys, k)
			fmt.Fprintf(w, `{"id":"k%d","key":%q,"token":"%s"}`, len(e.keys), k, strings.ReplaceAll(k, "+", `\u002B`))
			return
		}
		e.keys = append(e.keys, k)
		if r.Header.Get("X-Answer") == "extra" {
			fmt.Fprintf(w, `{"id":"k%d","key":%q,"refresh_token":"rt-REALREFRESH-%s"}`, len(e.keys), k, randHex(8))
			return
		}
		fmt.Fprintf(w, `{"id":"k%d","key":%q}`, len(e.keys), k)
	case r.URL.Path == "/v1/whoami":
		if len(e.keys) == 0 || s.auth != "Bearer "+e.keys[len(e.keys)-1] {
			http.Error(w, `{"error":"bad key"}`, http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"ok":true,"echo":%q}`, s.auth)
	case s.auth != "Bearer "+realVal:
		http.Error(w, `{"error":"admin key needed"}`, http.StatusUnauthorized)
	case strings.Contains(strings.ToLower(r.URL.Path), "/roll") && (r.Method == http.MethodPut || r.Method == http.MethodPatch ||
		r.Method == http.MethodPost && r.FormValue("_method") == http.MethodPut):
		time.Sleep(50 * time.Millisecond)
		k := fmt.Sprintf("sk-REALNEWKEY-%d-%s", len(e.keys), randHex(12))
		e.keys = append(e.keys, k)
		fmt.Fprintf(w, `{"success":true,"result":%q}`, k)
	case r.Method == http.MethodPost:
		switch r.Header.Get("X-Answer") {
		case "masked":
			io.WriteString(w, `{"id":"k1","key":"sk-****abcd"}`)
		case "echo":
			b, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, `{"id":"k1","key":%q}`, b)
		case "pair":
			id, sec := "AKID"+randHex(8), "REALNEWKEY-secret-"+randHex(12)
			e.keys = append(e.keys, id, sec)
			fmt.Fprintf(w, `{"access_key_id":%q,"secret_access_key":%q}`, id, sec)
		case "empty":
			w.Header().Set("Location", "/v1/keys/k9?key=sk-REALNEWKEY-located")
			w.WriteHeader(http.StatusCreated)
		default:
			k := fmt.Sprintf("sk-REALNEWKEY-%d-%s", len(e.keys), randHex(12))
			e.keys = append(e.keys, k)
			fmt.Fprintf(w, `{"id":"k%d","key":%q,"note":"shown once: %s"}`, len(e.keys), k, k)
		}
	case r.URL.Query().Get("reveal") == "1" || r.URL.Path != "/v1/keys": // show one again
		fmt.Fprintf(w, `{"id":"k1","key":%q}`, e.keys[len(e.keys)-1])
	default:
		io.WriteString(w, `{"data":[{"id":"k1","key":"sk-****"}]}`)
	}
}

func withIssuedStore(t *testing.T, edit func(s *Secret)) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	s := Secret{
		Name: "NEW_KEY", Placeholder: phNewKey, Hosts: []string{apiHost}, Headers: []string{"Authorization"},
		IssuedBy: &IssuedBy{URL: "https://" + apiHost + "/v1/keys", JSON: []string{"/key"}, Method: "POST", Store: true},
	}
	if edit != nil {
		edit(&s)
	}
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, s) })
	return e
}

// TestIssuedStore: a key an API creates is stored as the secret's value
// before the client sees the answer, which carries the secret's own
// placeholder; the client then uses that placeholder, after a restart
// too. The admin key (TEST_KEY, no scope) works on the rest of the API,
// and a listing's masked copy at the same pointer is left alone.
func TestIssuedStore(t *testing.T) {
	e := withIssuedStore(t, nil)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	// Before any: the placeholder stands for nothing yet.
	if resp, _ := e.do("GET", "https://"+apiHost+"/v1/whoami", map[string]string{"Authorization": "Bearer " + phNewKey}, ""); resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("before any key: %d", resp.StatusCode)
	}
	for i := range 2 {
		resp, body := e.do("POST", "https://"+apiHost+"/v1/keys", admin, "")
		var got struct {
			Key  string `json:"key"`
			Note string `json:"note"`
		}
		if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &got) != nil || got.Key != phNewKey || strings.Contains(body, "REALNEWKEY") {
			t.Fatalf("create %d: %d %q", i, resp.StatusCode, body)
		}
		if v := e.stored(t, "NEW_KEY"); v != e.keys[i] {
			t.Fatalf("stored %q, want the new key", v)
		}
		resp, body = e.do("GET", "https://"+apiHost+"/v1/whoami", map[string]string{"Authorization": "Bearer " + phNewKey}, "")
		if resp.StatusCode != http.StatusOK || strings.Contains(body, "REALNEWKEY") {
			t.Fatalf("use %d: %d %q", i, resp.StatusCode, body)
		}
	}
	// A listing (another method) passes, its masked copies untouched.
	if resp, body := e.do("GET", "https://"+apiHost+"/v1/keys", admin, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, "sk-****") {
		t.Errorf("listing: %d %q", resp.StatusCode, body)
	}
	// The key shown again, on the endpoint's path or any other: it reads
	// as its placeholder.
	for _, path := range []string{"/v1/keys?reveal=1", "/v1/keys/k2", "/v1/keys/k2?format=json"} {
		if resp, body := e.do("GET", "https://"+apiHost+path, admin, ""); resp.StatusCode != http.StatusOK || strings.Contains(body, "REALNEWKEY") || !strings.Contains(body, phNewKey) {
			t.Errorf("shown again at %s: %d %q", path, resp.StatusCode, body)
		}
	}
	if e.stored(t, "NEW_KEY") != e.keys[1] {
		t.Errorf("a key shown again was stored")
	}
	// The admin key, with no scope, works elsewhere on the API.
	if resp, body := e.do("GET", "https://"+apiHost+"/echo", admin, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, "real=yes") {
		t.Errorf("admin elsewhere: %d %q", resp.StatusCode, body)
	}
	// After a restart the stored key is still the placeholder's.
	e.restart(t)
	if resp, body := e.do("GET", "https://"+apiHost+"/v1/whoami", map[string]string{"Authorization": "Bearer " + phNewKey}, ""); resp.StatusCode != http.StatusOK || strings.Contains(body, "REALNEWKEY") {
		t.Errorf("after a restart: %d %q", resp.StatusCode, body)
	}
	// Another spelling of the path: refused before it is sent (a key it
	// made would be lost, never shown nor stored).
	for _, path := range []string{"/v1//keys/", "/v1/keys.json", "/v1/keys;x=1", "/v1/keys%20", "/V1/Keys"} {
		made := len(e.keys)
		if resp, body := e.do("POST", "https://"+apiHost+path, admin, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "spelling") || len(e.keys) != made {
			t.Errorf("another spelling %s: %d %q, %d keys made", path, resp.StatusCode, body, len(e.keys)-made)
		}
	}
	// At the endpoint, what isn't a new key is neither stored nor passed:
	// a mask, the secret's own placeholder echoed, an empty answer.
	stored := e.stored(t, "NEW_KEY")
	for _, h := range []map[string]string{{"X-Answer": "masked"}, {"X-Answer": "echo"}, {"X-Answer": "empty"}} {
		h["Authorization"] = admin["Authorization"]
		if resp, body := e.do("POST", "https://"+apiHost+"/v1/keys", h, phNewKey); resp.StatusCode != http.StatusBadGateway || strings.Contains(body, "REALNEWKEY") || e.stored(t, "NEW_KEY") != stored {
			t.Errorf("%s: %d %q", h["X-Answer"], resp.StatusCode, body)
		}
	}
	noRealTokens(t, "log", e.logBuf.String())
}

func TestIssuedStoreConfig(t *testing.T) {
	base := func(ib IssuedBy) Config {
		return Config{Secrets: []Secret{
			{Name: "ADMIN", Placeholder: ph, Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"}},
			{Name: "NEW_KEY", Placeholder: phNewKey, Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"}, IssuedBy: &ib},
		}}
	}
	c := base(IssuedBy{URL: "https://api.example.com/v1/keys", JSON: []string{"/key"}, Method: "POST", Store: true})
	c.Secrets[1].CheckURL = "https://api.example.com/v1/whoami"
	if err := c.validate(); err != nil {
		t.Fatalf("store, no scope on the admin key, a check_url: %v", err)
	}
	// Two stores on one host may take the same pointer from their own paths.
	two := base(IssuedBy{URL: "https://api.example.com/users/alice/tokens", JSON: []string{"/sha1"}, Method: "POST", Store: true})
	two.Secrets = append(two.Secrets, Secret{
		Name: "BOB_KEY", Placeholder: "sk-proxymanagedBOBKEY000000000000000", Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"},
		IssuedBy: &IssuedBy{URL: "https://api.example.com/users/bob/tokens", JSON: []string{"/sha1"}, Method: "POST", Store: true},
	})
	if err := two.validate(); err != nil {
		t.Errorf("two stores: %v", err)
	}
	for _, tc := range []struct {
		ib   IssuedBy
		want string
	}{
		{IssuedBy{URL: "https://api.example.com/v1/keys", JSON: []string{"/key"}, Store: true}, "store needs the method"},
		{IssuedBy{URL: "https://api.example.com/v1/keys", JSON: []string{"/key"}, Method: "post"}, "in capitals"},
		{IssuedBy{URL: "https://api.example.com/v1/**", JSON: []string{"/key"}, Method: "POST", Store: true}, "not **"},
		// Minting still wants every other secret there scoped.
		{IssuedBy{URL: "https://api.example.com/v1/keys", JSON: []string{"/key"}}, "needs a scope"},
	} {
		c := base(tc.ib)
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
}

// TestIssuedStoreUnreadable: a key created while the store can't be read
// is kept in memory, used, and written once the store reads again, over
// the key it held.
func TestIssuedStoreUnreadable(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads a mode-0 file")
	}
	e := withIssuedStore(t, nil)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	if resp, _ := e.do("POST", "https://"+apiHost+"/v1/keys", admin, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("first: %d", resp.StatusCode)
	}
	item := filepath.Join(e.storeDir, "NEW_KEY")
	must(t, os.Chmod(item, 0))
	defer func() { must(t, os.Chmod(item, 0o600)) }()
	e.proxy.secrets.Forget("NEW_KEY")
	if resp, body := e.do("POST", "https://"+apiHost+"/v1/keys", admin, ""); resp.StatusCode != http.StatusOK || strings.Contains(body, "REALNEWKEY") {
		t.Fatalf("second: %d %q", resp.StatusCode, body)
	}
	if got := e.proxy.unsaved(); len(got) != 1 || got[0] != "NEW_KEY" {
		t.Fatalf("pending: %v", got)
	}
	if resp, _ := e.do("GET", "https://"+apiHost+"/v1/whoami", map[string]string{"Authorization": "Bearer " + phNewKey}, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("the pending key in use: %d", resp.StatusCode)
	}
	must(t, os.Chmod(item, 0o600))
	if !e.proxy.flushRotations(context.Background()) || e.stored(t, "NEW_KEY") != e.keys[1] {
		t.Fatalf("after the store came back: pending %v", e.proxy.unsaved())
	}
	if strings.Contains(e.logBuf.String(), "dropped") {
		t.Errorf("the log says a value was dropped")
	}
}

// TestIssuedStoreSandbox: a sandbox that may use the creating key but not
// the stored one can't replace it.
func TestIssuedStoreSandbox(t *testing.T) {
	e := withIssuedStore(t, nil)
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	status, body, err := sdo(t, c, "POST", "https://"+apiHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + ph})
	if err != nil || status != 403 || !strings.Contains(body, "NEW_KEY isn't granted") || len(e.keys) != 0 {
		t.Errorf("ungranted: %d %q %v, %d keys made", status, body, err, len(e.keys))
	}
	// A host client and a sandbox_only stored secret: the message fits.
	e.editConfig(t, func(c *Config) { c.secret("NEW_KEY").SandboxOnly = true })
	if resp, body := e.do("POST", "https://"+apiHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + ph}, ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "NEW_KEY is sandbox_only, so a host client may not create") || len(e.keys) != 0 {
		t.Errorf("host, sandbox_only: %d %q", resp.StatusCode, body)
	}
	c = e.sandboxed(t, Sandbox{Name: "s2", Secrets: []string{"TEST_KEY", "NEW_KEY"}})
	if status, body, err := sdo(t, c, "POST", "https://"+apiHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + ph}); err != nil || status != 200 || !strings.Contains(body, phNewKey) {
		t.Errorf("granted: %d %q %v", status, body, err)
	}
}

// TestIssuedStoreConcurrent: creations at once end with one of them
// stored, the one the placeholder stands for.
func TestIssuedStoreConcurrent(t *testing.T) {
	e := withIssuedStore(t, nil)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if resp, body := e.do("POST", "https://"+apiHost+"/v1/keys", admin, ""); resp.StatusCode != http.StatusOK || strings.Contains(body, "REALNEWKEY") {
				t.Errorf("create: %d %q", resp.StatusCode, body)
			}
		})
	}
	wg.Wait()
	if !e.proxy.flushRotations(context.Background()) {
		t.Fatalf("pending: %v", e.proxy.unsaved())
	}
	_, secrets := e.proxy.snapshot()
	stored := e.stored(t, "NEW_KEY")
	cur, err := e.proxy.current(secrets, "NEW_KEY", false)
	if err != nil || cur != stored || !slices.Contains(e.keys, stored) {
		t.Errorf("stored %q, in use %q (%v): not one of the created keys, or not the same", stored, cur, err)
	}
}
