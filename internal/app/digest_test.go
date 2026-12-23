package app

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// RFC 7616 3.9.1's examples: the same request under MD5 and SHA-256.
func TestDigestRFC7616Vectors(t *testing.T) {
	params := map[string]string{
		"realm": "http-auth@example.org", "nonce": "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v",
		"uri": "/dir/index.html", "qop": "auth", "nc": "00000001", "cnonce": "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
	}
	for alg, want := range map[string]string{
		"MD5":     "8ca523f5e9506fed4657c9700eebdbec",
		"SHA-256": "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
	} {
		d := &digestAuth{params: params, alg: digestAlgs[alg]}
		if got := d.response("Mufasa", "Circle of Life", d.h("GET:/dir/index.html")); got != want {
			t.Errorf("%s: %s, want %s", alg, got, want)
		}
	}
}

// parseDigest reads exactly or not at all: a parameter twice, a bad
// quote or a response that isn't hex is no match.
func TestParseDigest(t *testing.T) {
	v := `Digest username="a\"b", realm="r", nonce=n1, uri="/x?a=1,2", response="00ff", qop=auth, nc=00000001, cnonce="c"`
	d, err := parseDigest(v)
	if err != nil || d.params["username"] != `a"b` || d.params["uri"] != "/x?a=1,2" || d.params["nonce"] != "n1" || v[d.respStart:d.resp] != "00ff" {
		t.Fatalf("%v %+v", err, d)
	}
	for _, bad := range []string{
		`Digest username="a", response="00", response="11"`,
		`Digest username="a, response="00"`,
		`Digest username="a" response="00"`,
		`Digest username="a", response="zz"`,
		`Digest username="a", response=`,
		`Digest username="a"`,
		`Basic YTpi`,
	} {
		if _, err := parseDigest(bad); err == nil {
			t.Errorf("parsed %s", bad)
		}
	}
}

const (
	digestPh   = "dg-proxymanagedDIGESTPW0000000000"
	digestReal = "the real digest password, spaces & \"quotes\""
	digestUser = "atlas-public-key"
)

// digestServer is a Digest-protected API: 401 with a challenge (the
// algorithm and qop the test sets), 200 for the real password with
// Authentication-Info's rspauth, the Authorization it got echoed in the
// body and a header.
type digestServer struct {
	alg, qop string
	ok       atomic.Int32
	last     atomic.Value // the last Authorization it got
}

func (ds *digestServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	challenge := func() {
		c := fmt.Sprintf(`Digest realm="api@rig", nonce="n%d", opaque="op", algorithm=%s`, time.Now().UnixNano(), ds.alg)
		if ds.qop != "" {
			c += `, qop="` + ds.qop + `"`
		}
		w.Header().Set("WWW-Authenticate", c)
		http.Error(w, "auth required", http.StatusUnauthorized)
	}
	auth := r.Header.Get("Authorization")
	ds.last.Store(auth)
	d, err := parseDigest(auth)
	if err != nil || d.supported() != "" || !d.forUser(digestUser) {
		challenge()
		return
	}
	if d.response(digestUser, digestReal, d.h(r.Method+":"+d.params["uri"])) != d.params["response"] {
		challenge()
		return
	}
	ds.ok.Add(1)
	if d.params["qop"] != "" {
		w.Header().Set("Authentication-Info", fmt.Sprintf(`rspauth="%s", qop=%s, nc=%s, cnonce="%s"`,
			d.response(digestUser, digestReal, d.h(":"+d.params["uri"])), d.params["qop"], d.params["nc"], d.params["cnonce"]))
	}
	w.Header().Set("X-Echo-Auth", auth)
	io.WriteString(w, "auth="+auth+"\n")
}

// digestClient GETs url and answers ds's challenge as a Digest client would, with
// password: the algorithm the server named (-sess too), qop auth, and
// userhash when asked.
func digestClient(t *testing.T, e *testEnv, url, user, password string, edit func(p map[string]string)) (closedResp, string, string) {
	t.Helper()
	resp, _ := e.do(http.MethodGet, url, nil, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("first answer %d", resp.StatusCode)
	}
	ch, err := parseDigest(resp.Header.Get("WWW-Authenticate") + `, response="00"`)
	if err != nil {
		t.Fatal(err)
	}
	p := ch.params
	p["uri"] = resp.Request.URL.RequestURI()
	if p["qop"] != "" {
		p["nc"], p["cnonce"] = "00000001", "0a4f113b"
	}
	if edit != nil {
		edit(p)
	}
	d := &digestAuth{params: p}
	q := p["qop"]
	if q == "auth-int" { // computed as auth: the proxy refuses it before any check
		p["qop"] = "auth"
	}
	if why := d.supported(); why != "" {
		t.Fatal(why)
	}
	p["qop"] = q
	uname := user
	if p["userhash"] == "true" {
		uname = d.h(user + ":" + p["realm"])
	}
	resp2 := d.response(user, password, d.h(http.MethodGet+":"+p["uri"]))
	auth := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=%s, response="%s", opaque="%s"`,
		uname, p["realm"], p["nonce"], p["uri"], p["algorithm"], resp2, p["opaque"])
	if p["qop"] != "" {
		auth += fmt.Sprintf(`, qop=%s, nc=%s, cnonce="%s"`, p["qop"], p["nc"], p["cnonce"])
	}
	if p["userhash"] == "true" {
		auth += ", userhash=true"
	}
	r, body := e.do(http.MethodGet, url, map[string]string{"Authorization": auth}, "")
	return r, body, resp2
}

func withDigest(t *testing.T, alg, qop string) (*testEnv, *digestServer) {
	t.Helper()
	e, _ := doctorEnv(t, "/")
	return digestOn(t, e, alg, qop)
}

func digestOn(t *testing.T, e *testEnv, alg, qop string) (*testEnv, *digestServer) {
	t.Helper()
	ds := &digestServer{alg: alg, qop: qop}
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, ds)
	e.store(t, "DIGEST_PW", digestReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "DIGEST_PW", Placeholder: digestPh, Hosts: []string{apiHost}, Digest: &Digest{Username: digestUser}})
	})
	return e, ds
}

// A Digest client answering with the placeholder as its password gets
// in: the proxy answers again with the real one. What the server
// answers from the real password (the echoed response, rspauth) reads
// as the placeholder's, so the client's own check of rspauth passes.
func TestDigestSwap(t *testing.T) {
	for _, tc := range []struct{ alg, qop, userhash string }{
		{"MD5", "auth", ""},
		{"SHA-256", "auth", ""},
		{"SHA-512-256", "auth", ""},
		{"MD5-sess", "auth", ""},
		{"SHA-256-sess", "auth", ""},
		{"MD5", "", ""},
		{"SHA-256", "auth", "true"},
	} {
		t.Run(tc.alg+"/"+tc.qop+"/"+tc.userhash, func(t *testing.T) {
			e, ds := withDigest(t, tc.alg, tc.qop)
			resp, body, sent := digestClient(t, e, "https://"+apiHost+"/v1/x?y=1", digestUser, digestPh, func(p map[string]string) {
				if tc.userhash != "" {
					p["userhash"] = tc.userhash
				}
			})
			if resp.StatusCode != http.StatusOK || ds.ok.Load() != 1 {
				t.Fatalf("%d %q", resp.StatusCode, body)
			}
			if !strings.Contains(body, `response="`+sent+`"`) || !strings.Contains(resp.Header.Get("X-Echo-Auth"), sent) {
				t.Errorf("the echo isn't the client's own response: %q", body)
			}
			if tc.qop != "" {
				d, err := parseDigest("Digest " + resp.Header.Get("Authentication-Info") + `, response="00"`)
				if err != nil {
					t.Fatal(err)
				}
				p := map[string]string{"realm": "api@rig", "uri": "/v1/x?y=1", "qop": "auth", "nc": "00000001", "cnonce": "0a4f113b"}
				maps.Copy(p, d.params)
				// The nonce is the challenge's: read it from what was sent.
				chal, _ := parseDigest(ds.last.Load().(string))
				p["algorithm"], p["nonce"] = tc.alg, chal.params["nonce"]
				want := &digestAuth{params: p}
				want.supported()
				if got := d.params["rspauth"]; got != want.response(digestUser, digestPh, want.h(":/v1/x?y=1")) {
					t.Errorf("rspauth %s isn't the placeholder's", got)
				}
			}
			noValue(t, "response", body+fmt.Sprint(resp.Header))
			e.expectAccess(t, func(a access) bool { return a.Status == 200 && strings.Contains(fmt.Sprint(a.Secrets), "DIGEST_PW") })
		})
	}
}

// Digest logins the proxy doesn't answer: another username or another
// password go out as they came (the client's own credentials, a 401);
// one for the secret's username it can't compute is refused, saying
// why; so is the placeholder toward a host it isn't bound to, and the
// placeholder itself in a Digest header.
func TestDigestNotOurs(t *testing.T) {
	e, ds := withDigest(t, "SHA-256", "auth")
	url := "https://" + apiHost + "/v1/x"
	if r, _, _ := digestClient(t, e, url, "someone-else", digestPh, nil); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("another username: %d", r.StatusCode)
	}
	if r, _, _ := digestClient(t, e, url, digestUser, "not-the-placeholder-0000000000", nil); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("another password: %d", r.StatusCode)
	}
	if r, body, _ := digestClient(t, e, url, digestUser, digestPh, func(p map[string]string) { p["qop"] = "auth-int" }); r.StatusCode != http.StatusForbidden || !strings.Contains(body, "qop auth only") {
		t.Errorf("auth-int: %d %q", r.StatusCode, body)
	}
	if ds.ok.Load() != 0 {
		t.Fatal("the server let one in")
	}
	r, body := e.do("GET", url, map[string]string{"Authorization": `Digest username="` + digestUser + `", response="` + digestPh + `"`}, "")
	if r.StatusCode != http.StatusForbidden || !strings.Contains(body, "curl --digest -u "+digestUser+":$DIGEST_PW") {
		t.Errorf("a literal placeholder: %d %q", r.StatusCode, body)
	}
	// Toward a host it isn't bound to, intercepted for another secret
	// (a host no secret is bound to is tunneled: the hash never meets
	// the proxy).
	d := &digestAuth{params: map[string]string{"realm": "r", "nonce": "n", "uri": "/"}, alg: digestAlgs["MD5"]}
	auth := fmt.Sprintf(`Digest username="%s", realm="r", nonce="n", uri="/", response="%s"`, digestUser, d.response(digestUser, digestPh, d.h("GET:/")))
	r, body = e.do("GET", "https://a.wild.proxytest.invalid/", map[string]string{"Authorization": auth}, "")
	if r.StatusCode != http.StatusForbidden || !strings.Contains(body, "not bound") {
		t.Errorf("unbound host: %d %q", r.StatusCode, body)
	}
}

// check does the client's half of Digest itself.
func TestDigestCheck(t *testing.T) {
	e, state := doctorEnv(t, "/")
	_, ds := digestOn(t, e, "SHA-256", "auth")
	e.editConfig(t, func(c *Config) { c.secret("DIGEST_PW").CheckURL = "https://" + apiHost + "/v1/me" })
	f := newFakeSys(t, "darwin")
	if err := runCheck(state, e.cfgPath, []string{"DIGEST_PW"}, f.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if out := f.out.String(); !strings.Contains(out, "DIGEST_PW: 200 OK, the proxy swapped the real value in") || ds.ok.Load() != 1 {
		t.Errorf("output:\n%s", out)
	} // The asking request (no key, its 401 expected) is marked keyless,
	// so a watcher for failures skips it; every 401 is.
	b := accessUntil(t, state, "", 3)
	for l := range strings.SplitSeq(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(l, `"status":401`) && !strings.Contains(l, `"check_keyless":true`) {
			t.Errorf("a 401 of check's not marked keyless: %s", l)
		}
	}
}

// The config takes digest only on a stored password, with a username.
func TestDigestValidate(t *testing.T) {
	ok := Secret{Name: "D", Placeholder: digestPh, Hosts: []string{apiHost}, Digest: &Digest{Username: "u"}}
	if err := (&Config{Secrets: []Secret{ok}}).validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(s *Secret){
		"no username": func(s *Secret) { s.Digest.Username = "" },
		"quote":       func(s *Secret) { s.Digest.Username = `a"b` },
		"jwt":         func(s *Secret) { s.JWT = &JWT{} },
		"rotate":      func(s *Secret) { s.Rotate = []string{"/x"} },
	} {
		s := ok
		d := *ok.Digest
		s.Digest = &d
		edit(&s)
		if (&Config{Secrets: []Secret{s}}).validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// add -digest USER stores a password, spaces and all, with no header.
func TestAddDigest(t *testing.T) {
	f := newAddFixture(t)
	const v = "correct horse battery staple"
	stdout, stderr, _, err := f.run(t, v+"\n", false, "-host", "cloud.example.com", "-digest", "pubkey1", "-check", "https://cloud.example.com/api/me", "ATLAS_KEY")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.secret("ATLAS_KEY")
	if s == nil || s.Digest == nil || s.Digest.Username != "pubkey1" || len(s.Headers) != 0 || !strings.Contains(stdout, "digest:pubkey1") {
		t.Errorf("entry %+v\n%s", s, stdout)
	}
	if got, _ := (store.DirStore{Dir: f.storeDir}).Get("ATLAS_KEY"); got != v {
		t.Error("value not stored")
	}
	noLeak(t, "stdout", stdout, v, "")
	if _, _, _, err := f.run(t, "x\n", false, "-host", "cloud.example.com", "-digest", `a"b`, "OTHER"); err == nil {
		t.Error("a quote in the username was taken")
	}
}

// Review findings: what the proxy leaves alone and
// what it refuses.
func TestDigestEdges(t *testing.T) {
	e, ds := withDigest(t, "SHA-256", "auth")
	url := "https://" + apiHost + "/v1/x?y=1"
	// A login as the user that the proxy can't answer is refused only
	// where the secret could be swapped: toward another host it's the
	// client's own and goes out as it came.
	other := "https://a.wild.proxytest.invalid/"
	authInt := `Digest username="` + digestUser + `", realm="r", nonce="n", uri="/", qop=auth-int, nc=00000001, cnonce="c", response="00ff"`
	if r, body := e.do("GET", other, map[string]string{"Authorization": authInt}, ""); r.StatusCode != http.StatusOK || strings.Contains(body, "DIGEST_PW") {
		t.Errorf("auth-int toward another host: %d %q", r.StatusCode, body)
	}
	// The answer covers uri: it must be this request's target.
	if r, body, _ := digestClient(t, e, url, digestUser, digestPh, func(p map[string]string) { p["uri"] = "/admin/delete" }); r.StatusCode != http.StatusForbidden || !strings.Contains(body, "isn't this request's target") {
		t.Errorf("another uri: %d %q", r.StatusCode, body)
	}
	if ds.ok.Load() != 0 {
		t.Fatal("the server let one in")
	}
	// Headers a server might read otherwise go out as they came.
	d := &digestAuth{params: map[string]string{"realm": "api@rig", "nonce": "n", "uri": "/v1/x?y=1", "qop": "auth", "nc": "00000001", "cnonce": "c"}, alg: digestAlgs["SHA-256"]}
	good := fmt.Sprintf(`Digest username="%s", realm="api@rig", nonce="n", uri="/v1/x?y=1", algorithm=SHA-256, qop=auth, nc=00000001, cnonce="c", response="%s"`,
		digestUser, d.response(digestUser, digestPh, d.h("GET:/v1/x?y=1")))
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	u := mustURL(url)
	if sw, err := planDigest(cfg, nil, apiHost, "443", true, false, http.Header{"Authorization": {good}}, "GET", u); err != nil || len(sw) != 1 {
		t.Fatalf("the good one: %v %d", err, len(sw))
	}
	for name, h := range map[string]http.Header{
		"username*":     {"Authorization": {good + `, username*=UTF-8''x`}},
		"unquoted junk": {"Authorization": {good + `, opaque=a"b`}},
	} {
		if sw, err := planDigest(cfg, nil, apiHost, "443", true, false, h, "GET", u); err != nil || len(sw) != 0 {
			t.Errorf("%s: %v %d", name, err, len(sw))
		}
	}
	if _, err := planDigest(cfg, nil, apiHost, "443", true, false, http.Header{"Authorization": {good, "Bearer x"}}, "GET", u); err == nil || !strings.Contains(err.Error(), "send one") {
		t.Errorf("two Authorization: %v", err)
	}
	// Captured, an explicit_only secret's user is the client's own.
	cfg.secret("DIGEST_PW").ExplicitOnly = true
	h := http.Header{"Authorization": {strings.Replace(good, "qop=auth", "qop=auth-int", 1)}}
	if _, err := planDigest(cfg, nil, apiHost, "443", true, true, h, "GET", u); err != nil {
		t.Errorf("captured, explicit_only: %v", err)
	}
	if _, err := planDigest(cfg, nil, apiHost, "443", true, false, h, "GET", u); err == nil {
		t.Error("auth-int where the secret goes wasn't refused")
	}
	// The scrub: the response's pairs come first (a short password inside
	// the hex would break them up), upper case too.
	sw, _ := planDigest(cfg, nil, apiHost, "443", true, false, http.Header{"Authorization": {good}}, "GET", u)
	ps := sw[0].scrubPairs("ab")
	if len(ps) < 4 || ps[0].old != sw[0].put("ab") || ps[2].old != strings.ToUpper(ps[0].old) {
		t.Errorf("pairs %v", ps)
	}
	// The config: a digest secret goes nowhere else; no colon in the user.
	for name, s := range map[string]Secret{
		"with a header": {Name: "D", Placeholder: digestPh, Hosts: []string{apiHost}, Headers: []string{"Authorization"}, Digest: &Digest{Username: "u"}},
		"colon":         {Name: "D", Placeholder: digestPh, Hosts: []string{apiHost}, Digest: &Digest{Username: "u:v"}},
	} {
		if (&Config{Secrets: []Secret{s}}).validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
