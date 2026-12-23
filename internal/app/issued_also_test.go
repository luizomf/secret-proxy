package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
)

// call is e.do for a status and a body.
func (e *testEnv) call(method, rawURL string, hdr map[string]string, body string) (int, string) {
	e.t.Helper()
	resp, b := e.do(method, rawURL, hdr, body)
	return resp.StatusCode, b
}

// alsoEndpoints: NEW_KEY is created at POST /v1/keys (/key), rolled by
// the admin at PUT /v1/keys/*/roll (/result) and rotated by itself at
// POST /v1/keys/self/rotate (/key).
func alsoEndpoints(s *Secret) {
	s.IssuedBy.Also = []IssuedBy{
		{URL: "https://" + apiHost + "/v1/keys/*/roll", Method: "PUT", JSON: []string{"/result"}},
		{URL: "https://" + apiHost + "/v1/keys/self/rotate", Method: "POST", JSON: []string{"/key"}},
	}
}

// TestIssuedStoreAlso: a stored key's other endpoints (a roll, its own
// rotation) store its next value the same way, each at its own pointer,
// and the client keeps its one placeholder.
func TestIssuedStoreAlso(t *testing.T) {
	e := withIssuedStore(t, alsoEndpoints)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	mine := map[string]string{"Authorization": "Bearer " + phNewKey}
	if code, body := e.call("POST", "https://"+apiHost+"/v1/keys", admin, ""); code != http.StatusOK || !strings.Contains(body, phNewKey) {
		t.Fatalf("create: %d %q", code, body)
	}
	code, body := e.call("PUT", "https://"+apiHost+"/v1/keys/k1/roll", admin, "")
	var roll struct {
		Result string `json:"result"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &roll) != nil || roll.Result != phNewKey || strings.Contains(body, "REALNEWKEY") {
		t.Fatalf("roll: %d %q", code, body)
	}
	if v := e.stored(t, "NEW_KEY"); v != e.keys[1] {
		t.Fatalf("after the roll the store holds key %d of %d", slices.Index(e.keys, v), len(e.keys))
	}
	if code, body := e.call("GET", "https://"+apiHost+"/v1/whoami", mine, ""); code != http.StatusOK || strings.Contains(body, "REALNEWKEY") {
		t.Fatalf("after the roll: %d %q", code, body)
	}
	if code, body := e.call("POST", "https://"+apiHost+"/v1/keys/self/rotate", mine, ""); code != http.StatusOK || !strings.Contains(body, phNewKey) || strings.Contains(body, "REALNEWKEY") {
		t.Fatalf("self rotate: %d %q", code, body)
	}
	if v := e.stored(t, "NEW_KEY"); v != e.keys[2] {
		t.Fatalf("after the rotation the store holds key %d of %d", slices.Index(e.keys, v), len(e.keys))
	}
	if code, body := e.call("GET", "https://"+apiHost+"/v1/whoami", mine, ""); code != http.StatusOK {
		t.Fatalf("after the rotation: %d %q", code, body)
	}
	// Another spelling of an also endpoint is refused before it is sent:
	// the server could rotate there, and the answer couldn't be stored.
	for _, tc := range []struct{ method, path string }{
		{"PUT", "/v1/keys/k1/Roll"},
		{"PUT", "/v1/keys/k1/roll/"},
		{"PUT", "/v1/keys/k1/roll.json"},
		{"POST", "/v1/keys/self/rotate.json"},
		{"POST", "/v1/keys/self/rotate/"},
	} {
		made := len(e.keys)
		if code, body := e.call(tc.method, "https://"+apiHost+tc.path, mine, ""); code != http.StatusForbidden || !strings.Contains(body, "spelling") || len(e.keys) != made {
			t.Errorf("another spelling %s %s: %d %q, %d keys made", tc.method, tc.path, code, body, len(e.keys)-made)
		}
	}
	// A rotation whose answer fails closed (a refresh_token no binding
	// covers) still stores the new key first: the server revoked the old.
	hdr := map[string]string{"Authorization": "Bearer " + phNewKey, "X-Answer": "extra"}
	if code, body := e.call("POST", "https://"+apiHost+"/v1/keys/self/rotate", hdr, ""); code != http.StatusBadGateway || strings.Contains(body, "REAL") {
		t.Fatalf("rotation with an uncovered token: %d %q", code, body)
	}
	if v := e.stored(t, "NEW_KEY"); v != e.keys[len(e.keys)-1] {
		t.Fatalf("after a 502 rotation the store holds key %d of %d", slices.Index(e.keys, v), len(e.keys))
	}
	if code, body := e.call("GET", "https://"+apiHost+"/v1/whoami", mine, ""); code != http.StatusOK {
		t.Fatalf("after a 502 rotation: %d %q", code, body)
	}
	noRealTokens(t, "log", e.logBuf.String())
}

// TestIssuedStoreSelfRotateSerial: requests that send a stored key to
// its own rotation go one at a time, so the second sends the key the
// first stored, never the one it rotated away (GitLab revokes the whole
// token family when a rotated-away token comes back).
func TestIssuedStoreSelfRotateSerial(t *testing.T) {
	e := withIssuedStore(t, alsoEndpoints)
	if code, _ := e.call("POST", "https://"+apiHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + ph}, ""); code != http.StatusOK {
		t.Fatalf("create: %d", code)
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			code, body := e.call("POST", "https://"+apiHost+"/v1/keys/self/rotate", map[string]string{"Authorization": "Bearer " + phNewKey}, "")
			if code != http.StatusOK || strings.Contains(body, "REALNEWKEY") {
				t.Errorf("rotate: %d %q", code, body)
			}
		})
	}
	wg.Wait()
	if len(e.keys) != 4 || e.stored(t, "NEW_KEY") != e.keys[3] {
		t.Errorf("%d keys made, the store holds key %d", len(e.keys), slices.Index(e.keys, e.stored(t, "NEW_KEY")))
	}
}

// TestIssuedStoreRollSerial: requests to a stored key's endpoints go one
// at a time whatever credential they carry, so admin rolls end with the
// server's newest key stored, and a self-rotation among them sends the
// current key.
func TestIssuedStoreRollSerial(t *testing.T) {
	e := withIssuedStore(t, alsoEndpoints)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	if code, _ := e.call("POST", "https://"+apiHost+"/v1/keys", admin, ""); code != http.StatusOK {
		t.Fatalf("create: %d", code)
	}
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Go(func() {
			if i == 3 {
				if code, body := e.call("POST", "https://"+apiHost+"/v1/keys/self/rotate", map[string]string{"Authorization": "Bearer " + phNewKey}, ""); code != http.StatusOK {
					t.Errorf("self rotate: %d %q", code, body)
				}
				return
			}
			if code, body := e.call("PUT", "https://"+apiHost+"/v1/keys/k1/roll", admin, ""); code != http.StatusOK {
				t.Errorf("roll: %d %q", code, body)
			}
		})
	}
	wg.Wait()
	if v := e.stored(t, "NEW_KEY"); v != e.keys[len(e.keys)-1] {
		t.Errorf("the store holds key %d of %d", slices.Index(e.keys, v), len(e.keys))
	}
	if code, body := e.call("GET", "https://"+apiHost+"/v1/whoami", map[string]string{"Authorization": "Bearer " + phNewKey}, ""); code != http.StatusOK {
		t.Errorf("after the rolls: %d %q", code, body)
	}
}

// TestIssuedStoreMethodOverride: a request to a stored key's endpoint
// path, in its spelling or another, that carries a method override is
// refused before it is sent: a server honouring it could create or
// rotate the key under a method the proxy doesn't read as the endpoint's.
func TestIssuedStoreMethodOverride(t *testing.T) {
	e := withIssuedStore(t, alsoEndpoints)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	if code, _ := e.call("POST", "https://"+apiHost+"/v1/keys", admin, ""); code != http.StatusOK {
		t.Fatalf("create: %d", code)
	}
	for _, h := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "x-http-method-override"} {
		for _, path := range []string{"/v1/keys/k1/roll", "/v1/keys/k1/Roll", "/v1/keys"} {
			made := len(e.keys)
			hdr := map[string]string{"Authorization": "Bearer " + ph, h: "PUT"}
			if code, body := e.call("POST", "https://"+apiHost+path, hdr, ""); code != http.StatusForbidden || !strings.Contains(body, http.CanonicalHeaderKey(h)) || !strings.Contains(body, "real method") || len(e.keys) != made {
				t.Errorf("%s on POST %s: %d %q, %d keys made", h, path, code, body, len(e.keys)-made)
			}
		}
	}
	// _method in the query: refused the same way, in any spelling of
	// the path and of the name (case, [], PHP's . for _, ; for &, a NUL).
	for _, q := range []string{"_method=PUT", "_METHOD=PUT", "_Method=PUT", "a=1;_method=PUT", "_method[]=PUT", ".method=PUT", "_method%00=PUT", "a=1&_method", "+_method=PUT", "%20_method=PUT", "%09_method=PUT"} {
		for _, path := range []string{"/v1/keys/k1/roll", "/v1/keys/k1/Roll"} {
			made := len(e.keys)
			if code, body := e.call("POST", "https://"+apiHost+path+"?"+q, admin, ""); code != http.StatusForbidden || !strings.Contains(body, "_method") || len(e.keys) != made {
				t.Errorf("POST %s?%s: %d %q, %d keys made", path, q, code, body, len(e.keys)-made)
			}
		}
	}
	// Elsewhere on the host, an override isn't the proxy's business.
	if code, body := e.call("POST", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph, "X-HTTP-Method-Override": "PUT"}, ""); code != http.StatusOK {
		t.Errorf("override elsewhere: %d %q", code, body)
	}
}

// TestIssuedStoreSafeSpelling: another spelling of an endpoint's path
// with a safe method (a listing at /v1/keys/) goes out, held to the
// response guard; the stored key shown there reads as its placeholder.
func TestIssuedStoreSafeSpelling(t *testing.T) {
	e := withIssuedStore(t, alsoEndpoints)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	if code, _ := e.call("POST", "https://"+apiHost+"/v1/keys", admin, ""); code != http.StatusOK {
		t.Fatalf("create: %d", code)
	}
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		for _, path := range []string{"/v1/keys/", "/v1/keys.json"} {
			code, body := e.call(m, "https://"+apiHost+path, admin, "")
			if code != http.StatusOK || strings.Contains(body, "REALNEWKEY") || m == "GET" && !strings.Contains(body, phNewKey) {
				t.Errorf("%s %s: %d %q", m, path, code, body)
			}
		}
	}
}

// TestIssuedStoreUndeclaredMethod: an unsafe method issued_by doesn't
// declare at an endpoint's exact path (PATCH where PUT is declared, a
// form POST whose _method a server reads as PUT) is refused before it
// is sent, for a host client and an ungranted sandbox alike: a server
// may rotate the key under it, and the answer wouldn't be stored. A
// DELETE goes out, held to the response guard.
func TestIssuedStoreUndeclaredMethod(t *testing.T) {
	e := withIssuedStore(t, alsoEndpoints)
	admin := map[string]string{"Authorization": "Bearer " + ph}
	if code, _ := e.call("POST", "https://"+apiHost+"/v1/keys", admin, ""); code != http.StatusOK {
		t.Fatalf("create: %d", code)
	}
	form := map[string]string{"Authorization": "Bearer " + ph, "Content-Type": "application/x-www-form-urlencoded"}
	for _, tc := range []struct {
		method string
		hdr    map[string]string
		body   string
	}{{"PATCH", admin, ""}, {"POST", form, "_method=PUT"}} {
		made := len(e.keys)
		code, body := e.call(tc.method, "https://"+apiHost+"/v1/keys/k1/roll", tc.hdr, tc.body)
		if code != http.StatusForbidden || !strings.Contains(body, "declare") || !strings.Contains(body, tc.method) || len(e.keys) != made {
			t.Errorf("%s %q: %d %q, %d keys made", tc.method, tc.body, code, body, len(e.keys)-made)
		}
	}
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	status, body, err := sdo(t, c, "PATCH", "https://"+apiHost+"/v1/keys/k1/roll", map[string]string{"Authorization": "Bearer " + ph})
	if err != nil || status != http.StatusForbidden || !strings.Contains(body, "declare") {
		t.Errorf("sandbox PATCH: %d %q %v", status, body, err)
	}
	if code, body := e.call("DELETE", "https://"+apiHost+"/v1/keys/k1/roll", admin, ""); code == http.StatusForbidden {
		t.Errorf("DELETE: %d %q", code, body)
	}
}

// TestIssuedStoreSecondName: the stored key under a second name in the
// same answer, escaped another way (\u002B for '+'), is replaced in
// place, not left to the text scrub.
func TestIssuedStoreSecondName(t *testing.T) {
	e := withIssuedStore(t, alsoEndpoints)
	if code, _ := e.call("POST", "https://"+apiHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + ph}, ""); code != http.StatusOK {
		t.Fatalf("create: %d", code)
	}
	code, body := e.call("POST", "https://"+apiHost+"/v1/keys/self/rotate", map[string]string{"Authorization": "Bearer " + phNewKey, "X-Answer": "plus"}, "")
	var got struct {
		Key   string `json:"key"`
		Token string `json:"token"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &got) != nil || got.Key != phNewKey || got.Token != phNewKey {
		t.Fatalf("rotate: %d %q", code, body)
	}
	if v := e.stored(t, "NEW_KEY"); v != e.keys[len(e.keys)-1] || !strings.Contains(v, "+") {
		t.Fatalf("stored key %d of %d", slices.Index(e.keys, v), len(e.keys))
	}
}

// TestIssuedStorePair: two secrets take their own pointers of one
// answer (a key id and its secret), each stored as its own.
func TestIssuedStorePair(t *testing.T) {
	const phID = "ki-proxymanagedKEYID000000000000"
	e := withIssuedStore(t, func(s *Secret) { s.IssuedBy.JSON = []string{"/secret_access_key"} })
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "KEY_ID", Placeholder: phID, Hosts: []string{apiHost}, Headers: []string{"X-Key-Id"},
			IssuedBy: &IssuedBy{URL: "https://" + apiHost + "/v1/keys", Method: "POST", JSON: []string{"/access_key_id"}, Store: true},
		})
	})
	code, body := e.call("POST", "https://"+apiHost+"/v1/keys", map[string]string{"Authorization": "Bearer " + ph, "X-Answer": "pair"}, "")
	if code != http.StatusOK || !strings.Contains(body, phID) || !strings.Contains(body, phNewKey) || strings.Contains(body, "REALNEWKEY") {
		t.Fatalf("create: %d %q", code, body)
	}
	if e.stored(t, "KEY_ID") != e.keys[len(e.keys)-2] || e.stored(t, "NEW_KEY") != e.keys[len(e.keys)-1] {
		t.Errorf("the pair wasn't stored each in its secret")
	}
}

func TestIssuedStoreAlsoConfig(t *testing.T) {
	ep := func(url, method string, ptr ...string) IssuedBy { return IssuedBy{URL: url, Method: method, JSON: ptr} }
	base := func(ib IssuedBy) Config {
		return Config{Secrets: []Secret{
			{Name: "ADMIN", Placeholder: ph, Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"}},
			{Name: "NEW_KEY", Placeholder: phNewKey, Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"}, IssuedBy: &ib},
		}}
	}
	ok := IssuedBy{
		URL: "https://api.example.com/v1/keys", JSON: []string{"/key"}, Method: "POST", Store: true,
		Also: []IssuedBy{ep("https://api.example.com/v1/keys/*/roll", "PUT", "/result")},
	}
	if c := base(ok); c.validate() != nil {
		t.Fatalf("create and roll: %v", c.validate())
	}
	if got := strings.Join(base(ok).Secrets[1].tokenKinds(), " "); !strings.Contains(got, "PUT https://api.example.com/v1/keys/*/roll+store") {
		t.Errorf("list shows %q", got)
	}
	for _, tc := range []struct {
		also  []IssuedBy
		store bool
		want  string
	}{
		{[]IssuedBy{ep("https://api.example.com/v1/keys/*/roll", "PUT", "/result")}, false, "also goes with store only"},
		{[]IssuedBy{ep("https://api.example.com/v1/keys/*/roll", "", "/result")}, true, "also 1: store needs the method"},
		{[]IssuedBy{ep("https://api.example.com/v1/**", "PUT", "/result")}, true, "also 1: store takes one endpoint's path"},
		{[]IssuedBy{ep("https://api.example.com/v1/keys/*/roll", "PUT")}, true, "also 1: json names no pointer"},
		{[]IssuedBy{ep("http://api.example.com/v1/roll", "PUT", "/result")}, true, "also 1: bad URL"},
		{[]IssuedBy{{URL: "https://api.example.com/v1/roll", Method: "PUT", JSON: []string{"/r"}, Store: true}}, true, "also 1: url, method and json only"},
		{[]IssuedBy{ep("https://other.example.com/v1/roll", "PUT", "/result")}, true, "no secret is bound to that host"},
		{[]IssuedBy{ep("https://api.example.com/v1/keys/{}/roll", "PUT", "/result")}, true, "also 1: no {}"},
		// Two endpoints of one secret that can answer the same request.
		{[]IssuedBy{ep("https://api.example.com/V1/*", "POST", "/secret")}, true, "can answer the same request"},
	} {
		ib := IssuedBy{URL: "https://api.example.com/v1/keys", JSON: []string{"/key"}, Method: "POST", Store: tc.store, Also: tc.also}
		c := base(ib)
		c.Secrets[0].Scope = []string{"/v1/keys"} // minting wants one; not what's tested
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
	// Another secret can't take the same pointer of the same endpoint.
	c := base(ok)
	c.Secrets = append(c.Secrets, Secret{
		Name: "BOB_KEY", Placeholder: "sk-proxymanagedBOBKEY000000000000000", Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"},
		IssuedBy: &IssuedBy{URL: "https://api.example.com/v1/keys/*/roll", Method: "PUT", JSON: []string{"/result"}, Store: true},
	})
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "both take /result") {
		t.Errorf("two secrets, one endpoint: %v", err)
	}
	// Nor an endpoint another secret's can answer the same request as.
	c = base(ok)
	c.Secrets = append(c.Secrets, Secret{
		Name: "BOB_KEY", Placeholder: "sk-proxymanagedBOBKEY000000000000000", Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"},
		IssuedBy: &IssuedBy{URL: "https://api.example.com/v1/keys/bob/roll", Method: "PUT", JSON: []string{"/result"}, Store: true},
	})
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "can answer the same request") {
		t.Errorf("two secrets, overlapping endpoints: %v", err)
	}
	// A key pair from one answer: two secrets, one endpoint, their own
	// pointers.
	pair := Config{Secrets: []Secret{
		{Name: "ADMIN", Placeholder: ph, Hosts: []string{"api.example.com"}, Headers: []string{"Authorization"}},
		{
			Name: "KEY_ID", Placeholder: "ki-proxymanagedKEYID000000000000", Hosts: []string{"api.example.com"}, Headers: []string{"X-Key-Id"},
			IssuedBy: &IssuedBy{URL: "https://api.example.com/v1/keys", Method: "POST", JSON: []string{"/access_key_id"}, Store: true},
		},
		{
			Name: "KEY_SECRET", Placeholder: "ks-proxymanagedKEYSECRET00000000", Hosts: []string{"api.example.com"}, Headers: []string{"X-Key-Secret"},
			IssuedBy: &IssuedBy{URL: "https://api.example.com/v1/keys", Method: "POST", JSON: []string{"/secret_access_key"}, Store: true},
		},
	}}
	if err := pair.validate(); err != nil {
		t.Errorf("a key pair from one answer: %v", err)
	}
}
