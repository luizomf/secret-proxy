package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

// Secrets declared at the other locations (locate.go). LOC_KEY has no
// header at all; ODD_KEY's real value needs escaping everywhere, so a
// splice that forgets to encode shows.
const (
	phLoc   = "lk-proxymanagedLOCKEY0000000000000"
	realLoc = "lk-REALLOC-abcdefghijklmnop-0123"
	phOdd   = "od-proxymanagedODDKEY0000000000000"
	realOdd = `od-REAL&+%2F/"\ =?#;,x`
)

// withLocations adds LOC_KEY and ODD_KEY, bound to apiHost, to the
// running proxy's config; the cleanup checks then hold their values (and
// each value's escaped forms) to apiHost and out of the logs too.
func (e *testEnv) withLocations(t *testing.T) {
	t.Helper()
	for name, v := range map[string]string{"LOC_KEY": realLoc, "ODD_KEY": realOdd} {
		if err := (store.DirStore{Dir: e.storeDir}).Set(name, v); err != nil {
			t.Fatal(err)
		}
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{
				Name: "LOC_KEY", Placeholder: phLoc, Hosts: []string{apiHost},
				Query: []string{"key", "api_key"}, Path: []string{"/bot{}/**", "/hooks/*/{}"},
				JSON: []string{"/client_secret", "/auth/0/key"}, Form: []string{"client_secret"}, Cookie: []string{"session"},
			},
			Secret{
				Name: "ODD_KEY", Placeholder: phOdd, Hosts: []string{apiHost},
				Query: []string{"okey"}, Path: []string{"/odd/{}"}, JSON: []string{"/odd"}, Form: []string{"odd"}, Cookie: []string{"oddc"},
			})
	})
	e.located = append(e.located, realLoc, realOdd)
}

func TestFindParams(t *testing.T) {
	tests := []struct {
		raw  string
		want []string // raw bytes of each site
	}{
		{"key=" + ph, []string{ph}},
		{"a=1&key=" + ph + "&b=2", []string{ph}},
		{"k%65y=" + ph, nil},       // a needlessly escaped name (nginx reads another)
		{"k%65y=x&key=" + ph, nil}, // ...is still a duplicate
		{"key=" + strings.ReplaceAll(ph, "-", "%2D"), []string{strings.ReplaceAll(ph, "-", "%2D")}}, // escaped value
		{"key=" + ph + "x", nil},          // not whole
		{"key=x" + ph, nil},               //
		{"other=" + ph, nil},              // undeclared name
		{"key=" + ph + "&key=" + ph, nil}, // a duplicate: neither
		{"key=" + ph + "&key=other", nil}, // a duplicate with another value
		{"key", nil},                      // no value
		{"key=%zz&key=" + ph, nil},        // a duplicate, one badly escaped
		{"key=" + ph + "&KEY=x", nil},     // a duplicate in another case
		{"key=" + ph + "&key", nil},       // a duplicate without a value
	}
	// A name that needs escaping matches in its canonical escape or raw.
	for _, raw := range []string{"api+key=" + ph, "api key=" + ph} {
		if len(findParams(raw, []string{"api key"}, ph)) != 1 {
			t.Errorf("%q: no site", raw)
		}
	}
	if got := notInQuery([]string{"client_secret", "b"}, "x=1&Client%5Fsecret=2"); fmt.Sprint(got) != "[b]" {
		t.Errorf("notInQuery: %q", got)
	}
	if got := notInQuery([]string{"client_secret"}, "a=1;client_secret=2"); len(got) != 0 {
		t.Errorf("notInQuery with a ; separator: %q", got)
	}
	for _, tt := range tests {
		var got []string
		for _, s := range findParams(tt.raw, []string{"key"}, ph) {
			got = append(got, tt.raw[s.start:s.end])
		}
		if fmt.Sprint(got) != fmt.Sprint(tt.want) {
			t.Errorf("%q: sites %q, want %q", tt.raw, got, tt.want)
		}
	}
}

func TestFindCookies(t *testing.T) {
	tests := []struct {
		v    string
		want int
	}{
		{"session=" + ph, 1},
		{"a=1; session=" + ph + "; b=2", 1},
		{"a=1;session=" + ph, 1},
		{"session=" + ph + "x", 0},
		{"other=" + ph, 0},
		{"session=" + ph + "; session=" + ph, 0},
		{`session="` + ph + `"`, 0},
		{`note="a; session=` + ph + `; b"`, 0}, // inside a quoted value
		{"session=" + ph + "; session =other", 0},
		{"session=" + ph + "; SESSION=other", 0},
		{"a=1;\tsession=" + ph, 0},         // nginx doesn't skip a tab after ";"
		{"session=" + ph + "; a=1 b=2", 0}, // SimpleCookie reads two cookies there
		{"session=" + ph + " ; a=1", 0},    // nginx keeps the space in the value
		{"session; session=" + ph, 0},      // Werkzeug reads two session cookies
	}
	// Two Cookie lines swap nothing: Werkzeug joins them with ",", so
	// "a=1" then "session=<p>" reads as a = "1,session=<real>".
	if sites := findCookies("session="+ph, []string{"a=1", "session=" + ph}, []string{"session"}, ph); len(sites) != 0 {
		t.Errorf("a second Cookie line: %d sites", len(sites))
	}
	for _, tt := range tests {
		sites := findCookies(tt.v, nil, []string{"session"}, ph)
		if len(sites) != tt.want {
			t.Errorf("%q: %d sites, want %d", tt.v, len(sites), tt.want)
		}
		for _, s := range sites {
			if tt.v[s.start:s.end] != ph {
				t.Errorf("%q: site %q", tt.v, tt.v[s.start:s.end])
			}
		}
	}
}

func TestFindPath(t *testing.T) {
	tests := []struct {
		tmpl, path string
		want       string // the segment the site covers, "" = no site
	}{
		{"/bot{}/**", "/bot" + ph + "/sendMessage", "bot" + ph},
		{"/bot{}/**", "/bot" + ph, "bot" + ph},
		{"/bot{}/**", "/x/bot" + ph, ""},
		{"/bot{}/**", "/bot" + ph + "x/send", ""},
		{"/hooks/*/{}", "/hooks/T1/" + ph, ph},
		{"/hooks/*/{}", "/hooks/T1/" + ph + "/more", ""},
		{"/hooks/*/{}", "/hooks/" + ph, ""},
		{"/hooks/*/{}", "/HOOKS/T1/" + ph, ""},
		{"/v1/{}.json", "/v1/" + ph + ".json", ph + ".json"},
		{"/v1/{}", "/v1/" + strings.ReplaceAll(ph, "-", "%2D"), strings.ReplaceAll(ph, "-", "%2D")},
		{"/a/{}", "/a%2F" + ph, ""}, // an escaped slash is not a separator
		// A path a server might resolve elsewhere carries nothing.
		{"/hooks/*/{}", "/hooks/../" + ph, ""},
		{"/hooks/*/{}", "/hooks/%2e%2e/" + ph, ""},
		{"/hooks/*/{}", "/hooks/./" + ph, ""},
		{"/hooks/*/{}", "/hooks//" + ph, ""},
		{"/hooks/*/{}", "/hooks/a%2Fb/" + ph, ""},
		{"/hooks/*/{}", "/hooks/a%5Cb/" + ph, ""},
		{"/hooks/*/{}", "/hooks/..;/" + ph, ""},
		{"/hooks/*/{}", "/hooks/%2e%2e;x=1/" + ph, ""},
		{"/hooks/*/{}", "/hooks/..%20/" + ph, ""},
		{"/hooks/*/{}", "/hooks/a%00/" + ph, ""},
		{"/hooks/*/{}", "/hooks/;a/" + ph, ""},   // Tomcat drops the segment: /hooks/<p>
		{"/hooks/*/{}", "/hooks/%3Ba/" + ph, ""}, // read unescaped, like the dot checks
		{"/hooks/*/{}", "/hooks/a;b/" + ph, ph},
		{"/bot{}/**", "/bot" + ph + "/../../x", ""},
		{"/bot{}/**", "/bot" + ph + "/", "bot" + ph},
	}
	for _, tt := range tests {
		if err := checkPathTemplate(tt.tmpl); err != nil {
			t.Fatal(err)
		}
		got := ""
		if s := findPath(tt.path, []string{tt.tmpl}, ph); len(s) == 1 {
			got = tt.path[s[0].start:s[0].end]
		} else if len(s) > 1 {
			t.Errorf("%s %s: %d sites", tt.tmpl, tt.path, len(s))
		}
		if got != tt.want {
			t.Errorf("%s %s: site %q, want %q", tt.tmpl, tt.path, got, tt.want)
		}
	}
	for _, bad := range []string{"bot{}", "/a/b", "/{}/{}", "/**/{}", "/{x}", "/a{}b{", "/{}?q", "/../{}", `/a\b/{}`} {
		if checkPathTemplate(bad) == nil {
			t.Errorf("template %q accepted", bad)
		}
	}
}

func TestFindJSON(t *testing.T) {
	q := `"` + ph + `"`
	tests := []struct {
		body string
		ptrs []string
		want int
	}{
		{`{"client_secret":` + q + `}`, []string{"/client_secret"}, 1},
		{`{"a":{"b":[1,{"c":` + q + `}]}}`, []string{"/a/b/1/c"}, 1},
		{`{"a/b":` + q + `,"m~n":` + q + `}`, []string{"/a~1b", "/m~0n"}, 2},
		{`{"description":` + q + `}`, []string{"/client_secret"}, 0},
		{`{"client_secret":"x` + ph + `"}`, []string{"/client_secret"}, 0},
		{`{"client_secret":` + q + `,"client_secret":` + q + `}`, []string{"/client_secret"}, 0},             // duplicate key
		{`{"client_secret":` + strings.Replace(q, "t", `\`+"u0074", 1) + `}`, []string{"/client_secret"}, 0}, // escaped: not raw
		{`{"client_secret":` + q + `} {}`, []string{"/client_secret"}, 0},                                    // two documents
		{`{"client_secret":` + q, []string{"/client_secret"}, 0},                                             // truncated
		{`[` + q + `]`, []string{"/0"}, 1},
		{`{"x":[` + q + `],"client_secret":` + q + `}`, []string{"/client_secret"}, 1},
		{`{"client_secret":` + q + `} 1`, []string{"/client_secret"}, 0},                                   // a second document
		{`{"client_secret":1,"` + strings.Repeat("k", 40) + `":` + q + `}`, []string{"/client_secret"}, 0}, // a long key after a tracked one
		{`{"auth":[{"key":` + q + `}],"auth":"x"}`, []string{"/auth/0/key"}, 0},                            // a duplicate on the way
		{`{"auth":[{"x":1},{"key":` + q + `}]}`, []string{"/auth/1/key"}, 1},
		{`{"auth":[{"key":"y"},{"key":` + q + `}]}`, []string{"/auth/0/key"}, 0},
		{`{"pad":{"client_secret":` + q + `},"client_secret":` + q + `}`, []string{"/client_secret"}, 1}, // a nested twin is not the member
		{`{"client_secret":` + q + `,"Client_Secret":"x"}`, []string{"/client_secret"}, 0},               // encoding/json binds either
		{`{"client_ſecret":"x","client_secret":` + q + `}`, []string{"/client_secret"}, 0},               // ſ folds to s there
		{`{"Auth":{"x":1},"auth":{"key":` + q + `}}`, []string{"/auth/key"}, 0},                          // a twin on the way
		{`{"Client_Secret":` + q + `}`, []string{"/client_secret"}, 0},                                   // only as declared
	}
	for _, tt := range tests {
		sites, _ := findJSON(strings.NewReader(tt.body), tt.ptrs, ph)
		if len(sites) != tt.want {
			t.Errorf("%s %v: %d sites, want %d", tt.body, tt.ptrs, len(sites), tt.want)
		}
		for _, s := range sites {
			if tt.body[s.start:s.end] != ph {
				t.Errorf("%s: site %q", tt.body, tt.body[s.start:s.end])
			}
		}
	}
	for _, bad := range []string{"client_secret", "", "/a~2", "/a~"} {
		if checkPointer(bad) == nil {
			t.Errorf("pointer %q accepted", bad)
		}
	}
}

// TestPlanURLStrict: a placeholder in the URL swaps only at a declared
// query parameter or path template; anywhere else in the URL it is
// refused, as before locations existed.
func TestPlanURLStrict(t *testing.T) {
	cfg := &Config{Secrets: []Secret{
		{Name: "LOC_KEY", Placeholder: phLoc, Hosts: []string{apiHost}, Query: []string{"key"}, Path: []string{"/bot{}/**"}},
		{Name: "TEST_KEY", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"Authorization"}},
	}}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		url   string
		swaps int // -1: refused
	}{
		{"/v1?key=" + phLoc, 1},
		{"/bot" + phLoc + "/send", 1},
		{"/bot" + phLoc + "/send?key=" + phLoc, 2},
		{"/v1?other=" + phLoc, -1},
		{"/v1?key=" + phLoc + "&key=x", -1},
		{"/v1?key=" + phLoc + "&q=" + phLoc, -1},
		{"/v1?key=" + phLoc + ";x=1", -1},   // the reverse proxy would rewrite it
		{"/v1?key=" + phLoc + "&x=%zz", -1}, // likewise
		{"/v1/" + phLoc, -1},
		{"/bot" + phLoc + "/" + phLoc, -1},
		{"/v1?key=" + ph, -1}, // TEST_KEY declares no query
		{"/v1?q=" + url.QueryEscape("a "+phLoc), -1},
	}
	for _, tt := range tests {
		u, _ := url.Parse(tt.url)
		swaps, err := plan(cfg, nil, apiHost, "443", true, http.Header{}, u)
		switch {
		case tt.swaps < 0 && err == nil:
			t.Errorf("%s: want refusal, got %d swaps", tt.url, len(swaps))
		case tt.swaps >= 0 && err != nil:
			t.Errorf("%s: refused: %v", tt.url, err)
		case tt.swaps >= 0 && len(swaps) != tt.swaps:
			t.Errorf("%s: %d swaps, want %d", tt.url, len(swaps), tt.swaps)
		}
	}
	// Toward an unbound host or over plain http, a declared spot is refused too.
	u, _ := url.Parse("/v1?key=" + phLoc)
	if _, err := plan(cfg, nil, evilHost, "443", true, http.Header{}, u); err == nil {
		t.Error("query placeholder toward an unbound host not refused")
	}
	if _, err := plan(cfg, nil, apiHost, "443", false, http.Header{}, u); err == nil {
		t.Error("query placeholder over plain http not refused")
	}
	// A sandbox not granted the secret is refused at its declared spot.
	sb := &Sandbox{Name: "s"}
	if _, err := plan(cfg, sb, apiHost, "443", true, http.Header{}, u); err == nil {
		t.Error("query placeholder from a sandbox without the grant not refused")
	}
	// A form field the query also names isn't swapped (Tomcat and Flask
	// merge the two and read the query's first), and a cookie in a second
	// Cookie line is refused (Werkzeug joins the lines with ",").
	form := &Config{Secrets: []Secret{{Name: "LOC_KEY", Placeholder: phLoc, Hosts: []string{apiHost}, Form: []string{"client_secret"}, Cookie: []string{"session"}}}}
	if err := form.validate(); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{"": 1, "client_secret=x": 0, "a=1;client_secret=x": 0} {
		if swaps, err := planBody(form, nil, apiHost, "443", &url.URL{Path: "/", RawQuery: q}, "form", "", []byte("client_secret="+phLoc)); err != nil || len(swaps) != want {
			t.Errorf("form with query %q: %d swaps, want %d (%v)", q, len(swaps), want, err)
		}
	}
	if _, err := plan(form, nil, apiHost, "443", true, http.Header{"Cookie": {"a=1", "session=" + phLoc}}, &url.URL{Path: "/"}); err == nil {
		t.Error("a cookie in a second Cookie line not refused")
	}
	if swaps, err := plan(form, nil, apiHost, "443", true, http.Header{"Cookie": {"a=1; session=" + phLoc}}, &url.URL{Path: "/"}); err != nil || len(swaps) != 1 {
		t.Errorf("one Cookie line: %d swaps, %v", len(swaps), err)
	}
	// In a body it is never swapped: it goes out as it came, like any
	// placeholder in a body outside what the client may swap.
	if swaps, err := planBody(&Config{Secrets: []Secret{{Name: "LOC_KEY", Placeholder: phLoc, Hosts: []string{apiHost + ":443"}, JSON: []string{"/k"}}}},
		sb, apiHost, "443", &url.URL{Path: "/"}, "json", "", []byte(`{"k":"`+phLoc+`"}`)); err != nil || len(swaps) != 0 {
		t.Errorf("body placeholder from a sandbox without the grant: %d swaps, %v", len(swaps), err)
	}
}

func TestConfigLocations(t *testing.T) {
	ok := Secret{Name: "K", Placeholder: phLoc, Hosts: []string{apiHost}, JSON: []string{"/k"}}
	if err := (&Config{Secrets: []Secret{ok}}).validate(); err != nil {
		t.Errorf("a JSON-only binding: %v", err)
	}
	for name, s := range map[string]Secret{
		"no location":         {Name: "K", Placeholder: phLoc, Hosts: []string{apiHost}},
		"bad pointer":         {Name: "K", Placeholder: phLoc, Hosts: []string{apiHost}, JSON: []string{"k"}},
		"bad template":        {Name: "K", Placeholder: phLoc, Hosts: []string{apiHost}, Path: []string{"/a"}},
		"bad cookie":          {Name: "K", Placeholder: phLoc, Hosts: []string{apiHost}, Cookie: []string{"a b"}},
		"empty query name":    {Name: "K", Placeholder: phLoc, Hosts: []string{apiHost}, Query: []string{""}},
		"placeholder escapes": {Name: "K", Placeholder: "lk-proxymanaged/LOCKEY000000", Hosts: []string{apiHost}, Query: []string{"k"}},
	} {
		if err := (&Config{Secrets: []Secret{s}}).validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A header-only config still decodes and writes as before: no new keys.
	b, _ := jsonMarshal(Config{Secrets: []Secret{{Name: "K", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"X"}}}})
	for _, k := range []string{`"query"`, `"path"`, `"json"`, `"form"`, `"cookie"`} {
		if bytes.Contains(b, []byte(k)) {
			t.Errorf("header-only config writes %s: %s", k, b)
		}
	}
}

// TestLocationsEndToEnd: each kind through the proxy to the real upstream:
// the server gets the real value at the declared spot and nowhere else,
// and the client sees only the placeholder in the echo.
func TestLocationsEndToEnd(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	base := "https://" + apiHost
	tests := []struct {
		name, method, path string
		hdr                map[string]string
		body               string
		want               func(s seenReq) string // the real value as the server read it, decoded
	}{
		{
			"query", "GET", "/v1?a=1&key=" + phLoc + "&b=2", nil, "",
			func(s seenReq) string { q, _ := url.ParseQuery(s.query); return q.Get("key") },
		},
		{
			"query, odd value", "GET", "/v1?okey=" + phOdd, nil, "",
			func(s seenReq) string { q, _ := url.ParseQuery(s.query); return q.Get("okey") },
		},
		{
			"path", "GET", "/bot" + phLoc + "/sendMessage", nil, "",
			func(s seenReq) string { return strings.TrimSuffix(strings.TrimPrefix(s.path, "/bot"), "/sendMessage") },
		},
		{
			"json", "POST", "/oauth/token",
			map[string]string{"Content-Type": "application/json"},
			`{"client_id":"abc","client_secret":"` + phLoc + `","description":"` + phLoc + `"}`,
			func(s seenReq) string { return jsonField(t, s.body, "client_secret") },
		},
		{
			"json, odd value", "POST", "/x",
			map[string]string{"Content-Type": "application/vnd.api+json; charset=utf-8"},
			`{"odd":"` + phOdd + `"}`, func(s seenReq) string { return jsonField(t, s.body, "odd") },
		},
		{
			"form", "POST", "/oauth/token",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			"grant_type=client_credentials&client_secret=" + phLoc + "&note=" + phLoc,
			func(s seenReq) string { q, _ := url.ParseQuery(s.body); return q.Get("client_secret") },
		},
		{
			"form, odd value", "POST", "/x",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			"odd=" + phOdd, func(s seenReq) string { q, _ := url.ParseQuery(s.body); return q.Get("odd") },
		},
		{
			"cookie", "GET", "/me",
			map[string]string{"Cookie": "theme=dark; session=" + phLoc},
			"", func(s seenReq) string {
				c, _ := http.ParseCookie(s.header.Get("Cookie"))
				for _, k := range c {
					if k.Name == "session" {
						return k.Value
					}
				}
				return ""
			},
		},
	}
	// A value with "/" can't stand in a path segment: escaped, some
	// servers still split on it, others answer 400.
	t.Run("path, odd value", func(t *testing.T) {
		n := e.seenCount()
		if resp, body := e.do("GET", base+"/odd/"+phOdd, nil, ""); resp.StatusCode != http.StatusForbidden || e.seenCount() != n {
			t.Errorf("status %d, upstream hits %d: %s", resp.StatusCode, e.seenCount()-n, body)
		}
	})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := e.seenCount()
			resp, body := e.do(tt.method, base+tt.path, tt.hdr, tt.body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			seen := e.allSeen()
			if len(seen) != n+1 {
				t.Fatalf("upstream hits %d", len(seen)-n)
			}
			s := seen[n]
			want := realLoc
			if strings.Contains(tt.name, "odd") {
				want = realOdd
			}
			if got := tt.want(s); got != want {
				t.Errorf("server read %q at the declared spot", got)
			}
			// Anywhere else in a body, the placeholder went out as it came.
			if strings.Count(tt.body, phLoc) == 2 && !strings.Contains(s.body, phLoc) {
				t.Errorf("an undeclared body spot was swapped: %s", s.body)
			}
			// The client sees only placeholders in the echo.
			for _, v := range []string{realLoc, realOdd, queryEnc(realOdd), pathEnc(realOdd), jsonEnc(realOdd)} {
				if strings.Contains(body, v) {
					t.Errorf("the client saw a real value: %s", body)
				}
			}
			if s.clen >= 0 && s.clen != int64(len(s.body)) {
				t.Errorf("Content-Length %d for a %d-byte body", s.clen, len(s.body))
			}
		})
	}
	// The proxy's log names the path as the client sent it: the
	// placeholder (by name), never the swapped value.
	if !strings.Contains(e.logBuf.String(), `"path":"/bot<LOC_KEY placeholder>/sendMessage"`) {
		t.Errorf("inject line lacks the pre-swap path:\n%s", e.logBuf.String())
	}
	a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodGet && a.Verdict == verdictSwapped })
	if len(a.Secrets) != 1 {
		t.Errorf("access line %+v", a)
	}
}

func jsonField(t *testing.T, body, key string) string {
	t.Helper()
	var m map[string]any
	if err := jsonUnmarshal([]byte(body), &m); err != nil {
		t.Errorf("server got invalid JSON %q: %v", body, err)
		return ""
	}
	s, _ := m[key].(string)
	return s
}

// TestLocationsUndeclared: a placeholder in a header or the URL outside a
// declared spot is refused before it leaves; in a body it goes out as
// it came (servers echo bodies into issues and search, so swapping there
// would publish the real value).
func TestLocationsUndeclared(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	base := "https://" + apiHost
	for _, tt := range []struct {
		name, path string
		hdr        map[string]string
	}{
		{"undeclared query parameter", "/v1?q=" + phLoc, nil},
		{"declared parameter given twice", "/v1?key=" + phLoc + "&key=" + phLoc, nil},
		{"path outside its templates", "/v1/" + phLoc, nil},
		{"undeclared cookie", "/v1", map[string]string{"Cookie": "other=" + phLoc}},
		{"cookie inside a quoted value", "/v1", map[string]string{"Cookie": `note="a; session=` + phLoc + `; b"`}},
		{"path with a dot segment", "/hooks/x/../" + phLoc, nil},
		{"path with an escaped slash", "/hooks/a%2Fb/" + phLoc, nil},
		{"cookie given twice", "/v1", map[string]string{"Cookie": "session=" + phLoc + "; session=" + phLoc}},
		{"a header (LOC_KEY declares none)", "/v1", map[string]string{"Authorization": "Bearer " + phLoc}},
		{"odd value can't be a cookie", "/v1", map[string]string{"Cookie": "oddc=" + phOdd}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := e.seenCount()
			resp, body := e.do("GET", base+tt.path, tt.hdr, "")
			if resp.StatusCode != http.StatusForbidden || e.seenCount() != n {
				t.Errorf("status %d, upstream hits %d; want 403 and none: %s", resp.StatusCode, e.seenCount()-n, body)
			}
		})
	}
	t.Run("cookie given twice, in two headers", func(t *testing.T) {
		n := e.seenCount()
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		fmt.Fprintf(conn, "GET /v1 HTTP/1.1\r\nHost: %s\r\nCookie: session=%s\r\nCookie: session=x\r\nConnection: close\r\n\r\n", apiHost, phLoc)
		resp, err := readResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != http.StatusForbidden || e.seenCount() != n {
			t.Errorf("status %v %v, upstream hits %d; want 403 and none", resp, err, e.seenCount()-n)
		}
	})
	for _, tt := range []struct {
		name, ctype, body string
	}{
		{"undeclared JSON member", "application/json", `{"description":"` + phLoc + `"}`},
		{"declared member given twice", "application/json", `{"client_secret":"` + phLoc + `","client_secret":"` + phLoc + `"}`},
		{"declared member nested elsewhere", "application/json", `{"x":{"client_secret":"` + phLoc + `"}}`},
		{"not JSON", "application/json", `{"client_secret":"` + phLoc + `"`},
		{"JSON sent as text", "text/plain", `{"client_secret":"` + phLoc + `"}`},
		{"undeclared form field", "application/x-www-form-urlencoded", "note=" + phLoc},
		{"form field given twice", "application/x-www-form-urlencoded", "client_secret=" + phLoc + "&client_secret=x"},
		{"multipart file part", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"client_secret\"; filename=\"k.txt\"\r\n\r\n" + phLoc + "\r\n--b--\r\n"},
		{"multipart with LF line ends", "multipart/form-data; boundary=b", "--b\nContent-Disposition: form-data; name=\"client_secret\"\n\n" + phLoc + "\n--b--\n"},
		{"JSON sent as a form", "application/x-www-form-urlencoded", `{"description":"&client_secret=` + phLoc + `&","public":true}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			n := e.seenCount()
			resp, _ := e.do("POST", base+"/issues", map[string]string{"Content-Type": tt.ctype}, tt.body)
			seen := e.allSeen()
			if resp.StatusCode != http.StatusOK || len(seen) != n+1 || seen[n].body != tt.body {
				t.Errorf("status %d; the body should go out byte for byte, unswapped", resp.StatusCode)
			}
		})
	}
}

// TestRequestBodyHandling: compression, chunked bodies, the size cap and
// an HTTP/2 upstream, each with the length the server reads.
func TestRequestBodyHandling(t *testing.T) {
	json := func(v string) string { return `{"client_secret":"` + v + `"}` }
	t.Run("gzip, deflate, br and zstd: swapped, decoded", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLocations(t)
		for _, enc := range []string{"gzip", "deflate", "br", "zstd"} {
			var buf bytes.Buffer
			w := encoderFor(t, enc, &buf)
			io.WriteString(w, json(phLoc))
			w.Close()
			n := e.seenCount()
			resp, _ := e.do("POST", "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/json", "Content-Encoding": enc}, buf.String())
			// Swapped, it goes out decoded (TestCodedEchoScrubbed).
			s := e.allSeen()[n]
			if resp.StatusCode != http.StatusOK || s.body != json(realLoc) || s.header.Get("Content-Encoding") != "" || s.clen != int64(len(s.body)) {
				t.Errorf("%s: status %d, server got %q, Content-Encoding %q (len %d of %d)", enc, resp.StatusCode, s.body, s.header.Get("Content-Encoding"), s.clen, len(s.body))
			}
		}
	})
	t.Run("an encoding it can't decode goes out unswapped", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLocations(t)
		resp, _ := e.do("POST", "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/json", "Content-Encoding": "compress"}, json(phLoc))
		if s := e.allSeen(); resp.StatusCode != http.StatusOK || s[0].body != json(phLoc) {
			t.Errorf("status %d body %q", resp.StatusCode, s[0].body)
		}
		if !strings.Contains(e.logBuf.String(), `"msg":"request body not inspected"`) {
			t.Error("not logged")
		}
	})
	t.Run("over the cap goes out unswapped, whole", func(t *testing.T) {
		smallBodies(t, 64, 64)
		e := newTestEnv(t)
		e.withLocations(t)
		noSpool(t, e)
		big := `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 200) + `"}`
		for _, chunked := range []bool{false, true} {
			n := e.seenCount()
			req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", strings.NewReader(big))
			if chunked {
				req.Body = io.NopCloser(strings.NewReader(big))
				req.ContentLength = -1
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := e.client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if s := e.allSeen()[n]; resp.StatusCode != http.StatusOK || s.body != big {
				t.Errorf("chunked=%v: status %d, body %d bytes", chunked, resp.StatusCode, len(s.body))
			}
		}
		if !strings.Contains(e.logBuf.String(), "over the size cap") {
			t.Error("not logged")
		}
		// A gzip bomb under the cap compressed, over it decoded: unswapped.
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		io.WriteString(w, big)
		w.Close()
		if buf.Len() < 64 {
			n := e.seenCount()
			e.do("POST", "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}, buf.String())
			if s := e.allSeen()[n]; s.body != buf.String() {
				t.Error("an over-cap decoded body was changed")
			}
		}
	})
	t.Run("chunked under the cap: swapped, with its length", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLocations(t)
		req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", io.NopCloser(strings.NewReader(json(phLoc))))
		req.ContentLength = -1
		req.Header.Set("Content-Type", "application/json")
		resp, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		s := e.allSeen()[0]
		if s.body != json(realLoc) || s.clen != int64(len(s.body)) {
			t.Errorf("server got %q, Content-Length %d", s.body, s.clen)
		}
	})
	t.Run("HTTP/2 upstream", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLocations(t)
		e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(e.handle))
		for _, body := range []string{json(phLoc), "client_secret=" + phLoc} {
			ct := "application/json"
			if !strings.HasPrefix(body, "{") {
				ct = "application/x-www-form-urlencoded"
			}
			n := e.seenCount()
			resp, echo := e.do("POST", "https://"+apiHost+"/t?key="+phLoc, map[string]string{"Content-Type": ct}, body)
			s := e.allSeen()[n]
			if resp.StatusCode != http.StatusOK || s.proto != "HTTP/2.0" || strings.Contains(s.body, phLoc) || !strings.Contains(s.body, realLoc) ||
				s.clen != int64(len(s.body)) || !strings.Contains(s.query, realLoc) || strings.Contains(echo, realLoc) {
				t.Errorf("status %d proto %s body %q clen %d query %q", resp.StatusCode, s.proto, s.body, s.clen, s.query)
			}
		}
	})
}

// TestInjectionGate: whatever the location, the real value goes out only
// when the TLS SNI, the Host header and the verified upstream
// certificate all name the bound host.
func TestInjectionGate(t *testing.T) {
	type kind struct {
		name, method, path, ctype, body, header, value string
		more                                           map[string]string
	}
	sigAuthz, sigMore := sigv4GateHeaders(t)
	kinds := []kind{
		{"header", "GET", "/echo", "", "", "Authorization", "Bearer " + ph, nil},
		{"query", "GET", "/echo?key=" + phLoc, "", "", "", "", nil},
		{"path", "GET", "/bot" + phLoc + "/x", "", "", "", "", nil},
		{"json", "POST", "/echo", "application/json", `{"client_secret":"` + phLoc + `"}`, "", "", nil},
		{"form", "POST", "/echo", "application/x-www-form-urlencoded", "client_secret=" + phLoc, "", "", nil},
		{"cookie", "GET", "/echo", "", "", "Cookie", "session=" + phLoc, nil},
		{"sigv4", "GET", "/echo", "", "", "Authorization", sigAuthz, sigMore},
	}
	hdrs := func(k kind) map[string]string {
		h := map[string]string{}
		if k.header != "" {
			h[k.header] = k.value
		}
		if k.ctype != "" {
			h["Content-Type"] = k.ctype
		}
		maps.Copy(h, k.more)
		return h
	}
	otherCA, err := ca.LoadOrCreate(filepath.Join(t.TempDir(), "otherca"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = otherCA.LimitTo([]string{"proxytest.invalid"})
	must(t, err)
	for _, k := range kinds {
		t.Run(k.name+"/all match", func(t *testing.T) {
			e := newTestEnv(t)
			e.withLocations(t)
			e.withSigV4Config(t, "s3")
			if resp, body := e.do(k.method, "https://"+apiHost+k.path, hdrs(k), k.body); resp.StatusCode != http.StatusOK || e.seenCount() != 1 {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
		})
		t.Run(k.name+"/no SNI", func(t *testing.T) {
			e := newTestEnv(t)
			e.withLocations(t)
			e.withSigV4Config(t, "s3")
			conn := e.rawConnectNoSNI(t, apiHost+":443")
			req, _ := http.NewRequest(k.method, "https://"+apiHost+k.path, strings.NewReader(k.body))
			for h, v := range hdrs(k) {
				req.Header.Set(h, v)
			}
			req.Close = true
			must(t, req.Write(conn))
			resp, err := readResponse(bufio.NewReader(conn), req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 {
				t.Errorf("status %d, upstream hits %d; want 403 and none", resp.StatusCode, e.seenCount())
			}
		})
		t.Run(k.name+"/Host names another host", func(t *testing.T) {
			e := newTestEnv(t)
			e.withLocations(t)
			e.withSigV4Config(t, "s3")
			h := hdrs(k)
			h["Host"] = evilHost
			if resp, _ := e.do(k.method, "https://"+apiHost+k.path, h, k.body); resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 {
				t.Errorf("status %d, upstream hits %d; want 403 and none", resp.StatusCode, e.seenCount())
			}
		})
		for name, cert := range map[string]func(e *testEnv) tls.Certificate{
			"certificate for another name": func(e *testEnv) tls.Certificate { return multiLeaf(t, e.upCA, []string{evilHost}) },
			"untrusted certificate":        func(_ *testEnv) tls.Certificate { return multiLeaf(t, otherCA, []string{apiHost}) },
		} {
			t.Run(k.name+"/"+name, func(t *testing.T) {
				e := newTestEnv(t)
				e.withLocations(t)
				e.withSigV4Config(t, "s3")
				var hits atomic.Int32
				e.altUpstream(t, apiHost, cert(e), false, http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
				resp, body := e.do(k.method, "https://"+apiHost+k.path, hdrs(k), k.body)
				if resp.StatusCode != http.StatusBadGateway || hits.Load() != 0 || strings.Contains(body, realLoc) {
					t.Errorf("status %d, upstream hits %d; want 502 and none", resp.StatusCode, hits.Load())
				}
			})
		}
	}
	// No SNI and no placeholder: served as before (nothing to swap).
	e := newTestEnv(t)
	conn := e.rawConnectNoSNI(t, apiHost+":443")
	fmt.Fprintf(conn, "GET /echo HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", apiHost)
	if resp, err := readResponse(bufio.NewReader(conn), nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("no SNI, nothing to swap: %v %v", resp, err)
	}
	// An upstream connection whose certificate went unverified never
	// carries a request, whatever the transport's settings.
	if err := e.proxy.refuseOwnCA(tls.ConnectionState{}); !errors.Is(err, errUnverified) {
		t.Error("an unverified upstream connection was accepted")
	}
}

// rawConnectNoSNI opens a CONNECT tunnel and a TLS session that names no
// server (as a client dialing by address would), checking the leaf by hand.
func (e *testEnv) rawConnectNoSNI(t *testing.T, target string) *tls.Conn {
	t.Helper()
	c, err := net.Dial("tcp", e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	if resp, err := readResponse(br, nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.proxyCA.Certificate())
	tc := tls.Client(&bufferedConn{Conn: c, r: br}, &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: pool})
			return err
		},
	})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc
}

// check puts a header-less secret's placeholder in its first query
// parameter (or cookie); one with only body or path locations can't be
// checked with a GET and says so.
func TestCheckQueryLocated(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	e.withLocations(t)
	e.editConfig(t, func(c *Config) { c.secret("LOC_KEY").CheckURL = "https://" + apiHost + "/v1?x=1" })
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	n := e.seenCount()
	r, err := probe(state, cfg, cfg.secret("LOC_KEY"), 10*time.Second)
	if err != nil || r.status != 200 || r.fromProxy {
		t.Fatalf("probe: %+v %v", r, err)
	}
	if s := e.allSeen()[n]; s.query != "x=1&key="+realLoc {
		t.Errorf("server's query %q", s.query)
	}
	if _, err := probe(state, cfg, &Secret{Name: "J", Placeholder: phLoc, JSON: []string{"/k"}, CheckURL: "https://" + apiHost + "/"}, time.Second); err == nil {
		t.Error("a JSON-only secret was probed")
	}
	// The config refuses that pairing up front, so doctor never trips on it.
	j := Secret{Name: "J", Placeholder: phLoc, Hosts: []string{apiHost}, JSON: []string{"/k"}, CheckURL: "https://" + apiHost + "/"}
	if (&Config{Secrets: []Secret{j}}).validate() == nil {
		t.Error("a check_url on a JSON-only secret was accepted")
	}
}

// A deep or wide document costs a linear walk: only paths along a
// declared pointer are built.
func TestFindJSONLinear(t *testing.T) {
	key := strings.Repeat("k", 95)
	var b strings.Builder
	n := 9000
	for range n {
		b.WriteString(`{"` + key + `":`)
	}
	b.WriteString(`"` + ph + `"`)
	b.WriteString(strings.Repeat("}", n))
	deep := []byte(b.String())
	arrays := []byte(strings.Repeat("[", 9000) + strings.Repeat("]", 9000))
	start := time.Now()
	findJSON(bytes.NewReader(deep), []string{"/client_secret", "/" + key + "/" + key}, ph)
	findJSON(bytes.NewReader(arrays), []string{"/0/0/0"}, ph)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("nested JSON took %v", d)
	}
}

// scope limits a secret to some paths: elsewhere a header or URL
// placeholder is refused, a body one goes out as it came.
func TestScope(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	e.editConfig(t, func(c *Config) { c.secret("LOC_KEY").Scope = []string{"/oauth/token", "/*/send"} })
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	body := "client_secret=" + phLoc
	if resp, _ := e.do("POST", "https://"+apiHost+"/oauth/token", form, body); resp.StatusCode != http.StatusOK || !strings.Contains(e.allSeen()[0].body, realLoc) {
		t.Fatalf("in scope: status %d, body %q", resp.StatusCode, e.allSeen()[0].body)
	}
	if resp, _ := e.do("POST", "https://"+apiHost+"/apps", form, body); resp.StatusCode != http.StatusOK || e.allSeen()[1].body != body {
		t.Errorf("out of scope body: status %d, sent %q", resp.StatusCode, e.allSeen()[1].body)
	}
	if resp, _ := e.do("GET", "https://"+apiHost+"/search?key="+phLoc, nil, ""); resp.StatusCode != http.StatusForbidden || e.seenCount() != 2 {
		t.Errorf("out of scope query: status %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "https://"+apiHost+"/bot"+phLoc+"/send", nil, ""); resp.StatusCode != http.StatusOK {
		t.Errorf("path in scope: status %d", resp.StatusCode)
	}
	for _, bad := range []string{"/a/{}", "oauth"} {
		if (&Config{Secrets: []Secret{{Name: "K", Placeholder: phLoc, Hosts: []string{apiHost}, Query: []string{"k"}, Scope: []string{bad}}}}).validate() == nil {
			t.Errorf("scope %q accepted", bad)
		}
	}
}

// The scrub maps back every form a server may echo a value in.
func TestScrubEchoForms(t *testing.T) {
	s := &Secret{Name: "ODD_KEY", Placeholder: phOdd}
	sw := swap{secret: s, part: partQuery, enc: queryEnc}
	pairs := sw.scrubPairs(realOdd)
	q := url.QueryEscape(realOdd)
	for _, echo := range []string{
		realOdd, q, lowerHex(q), strings.ReplaceAll(q, "+", "%20"), url.PathEscape(realOdd),
		lowerHex(url.PathEscape(realOdd)), jsonEnc(realOdd), jsonEncHTML(realOdd, true), strings.ReplaceAll(jsonEnc(realOdd), "/", `\/`),
	} {
		if got := scrubString("x"+echo+"y", pairs); got != "x"+phOdd+"y" {
			t.Errorf("echo %q scrubbed to %q", echo, got)
		}
	}
}

// Guards the end-to-end tests don't reach on their own.
func TestLocationGuards(t *testing.T) {
	// A cookie of a secret bound elsewhere, next to one bound here: the
	// first placeholder found is usable, the other must still be checked.
	cfg := &Config{Secrets: []Secret{
		{Name: "A", Placeholder: phLoc, Hosts: []string{apiHost}, Cookie: []string{"a"}},
		{Name: "B", Placeholder: phOdd, Hosts: []string{evilHost}, Cookie: []string{"b"}},
	}}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	h := http.Header{"Cookie": {"a=" + phLoc + "; b=" + phOdd}}
	if _, err := plan(cfg, nil, apiHost, "443", true, h, &url.URL{Path: "/"}); err == nil {
		t.Error("a cookie bound to another host was planned")
	}
	// A quote on another Cookie line: joined with "; ", it could wrap the
	// swapped pair.
	h = http.Header{"Cookie": {`note="a`, "a=" + phLoc, `b"`}}
	if swaps, err := plan(cfg, nil, apiHost, "443", true, h, &url.URL{Path: "/"}); err == nil {
		t.Errorf("a cookie between quoted lines was planned: %d swaps", len(swaps))
	}
	// Scope: ";" path parameters and check_url outside it.
	sc := &Secret{Name: "S", Placeholder: phLoc, Hosts: []string{apiHost}, Query: []string{"k"}, Scope: []string{"/oauth/**"}}
	if sc.inScope("/oauth/..;/admin") || sc.inScope("/oauth/.. /admin") || !sc.inScope("/oauth/token") || !sc.inScope("/oauth/my%20file;v=1") {
		t.Error("scope matched a path with a ; parameter, or missed a plain one")
	}
	sc.CheckURL = "https://" + apiHost + "/v1/me"
	if (&Config{Secrets: []Secret{*sc}}).validate() == nil {
		t.Error("a check_url outside the scope was accepted")
	}
	// A real value a JSON or form body can't carry as is.
	sw := swap{secret: &Secret{Name: "X"}, part: partBody}
	if sw.misfit("a\xffb") == "" {
		t.Error("invalid UTF-8 fits a body")
	}
	// Two Content-Type headers name no body kind, nor a charset other
	// than UTF-8 (Tomcat decodes a form in it) or a list.
	for ct, want := range map[string]string{
		"application/json":                                    "json",
		"application/json; charset=UTF-8":                     "json",
		`application/x-www-form-urlencoded; charset="utf-8"`:  "form",
		"application/x-www-form-urlencoded; charset=ibm037":   "",
		"application/json; charset=utf-16":                    "",
		"application/x-www-form-urlencoded, application/json": "",
	} {
		if got := bodyMedia([]string{ct}); got != want {
			t.Errorf("bodyMedia(%q) = %q, want %q", ct, got, want)
		}
	}
	if bodyMedia([]string{"application/json", "application/x-www-form-urlencoded"}) != "" {
		t.Error("two Content-Types named a body kind")
	}
	// A real value with "/" or "\" can't stand in a path segment.
	for _, v := range []string{"a/b", `a\b`, ".", ".."} {
		if (swap{secret: &Secret{Name: "X"}, part: partPath}).misfit(v) == "" {
			t.Errorf("%q fits a path segment", v)
		}
	}
	if (swap{secret: &Secret{Name: "X"}, part: partPath}).misfit("a;b%c d") != "" {
		t.Error("an escapable value doesn't fit a path segment")
	}
}

func TestRequestBodyGuards(t *testing.T) {
	t.Run("two Content-Type headers: unswapped", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLocations(t)
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		body := "client_secret=" + phLoc
		fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", apiHost, len(body), body)
		resp, err := readResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != http.StatusOK || e.allSeen()[0].body != body {
			t.Errorf("%v %v, sent %+v", resp, err, e.allSeen())
		}
	})
	t.Run("decoded over the cap: unswapped", func(t *testing.T) {
		smallBodies(t, 512, 512)
		e := newTestEnv(t)
		e.withLocations(t)
		noSpool(t, e)
		big := `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 4000) + `"}`
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		io.WriteString(w, big)
		w.Close()
		if buf.Len() >= 512 {
			t.Fatalf("compressed body %d bytes: not under the cap", buf.Len())
		}
		e.do("POST", "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}, buf.String())
		if s := e.allSeen()[0]; s.body != buf.String() {
			t.Error("a body over the cap once decoded was changed")
		}
		if !strings.Contains(e.logBuf.String(), "decoded, over the size cap") {
			t.Error("not logged")
		}
	})
	t.Run("a body that trickles in times out", func(t *testing.T) {
		defer func(v time.Duration) { bodyReadTimeout = v }(bodyReadTimeout)
		bodyReadTimeout = 200 * time.Millisecond
		e := newTestEnv(t)
		e.withLocations(t)
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"client_secret\":", apiHost)
		start := time.Now()
		conn.SetReadDeadline(start.Add(5 * time.Second))
		resp, err := readResponse(bufio.NewReader(conn), nil)
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() || err == nil && resp.StatusCode != http.StatusBadRequest || e.seenCount() != 0 {
			t.Errorf("%v %v after %v; want a 400 or a close, and nothing sent", resp, err, time.Since(start))
		}
	})
}

// After an inspected body the read deadline is lifted: a response that
// takes longer than bodyReadTimeout still arrives.
func TestBodyDeadlineLifted(t *testing.T) {
	defer func(v time.Duration) { bodyReadTimeout = v }(bodyReadTimeout)
	bodyReadTimeout = 100 * time.Millisecond
	e := newTestEnv(t)
	e.withLocations(t)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body) // cut short by bodyReadTimeout
		time.Sleep(400 * time.Millisecond)
		io.WriteString(w, "late")
	}))
	resp, body := e.do("POST", "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/json"}, `{"client_secret":"`+phLoc+`"}`)
	if resp.StatusCode != http.StatusOK || body != "late" {
		t.Errorf("status %d body %q", resp.StatusCode, body)
	}
}

// A body too big to inspect, sent slowly, still streams through whole:
// the read deadline set for inspection is lifted when the proxy skips it.
func TestSlowOverCapBodyStreams(t *testing.T) {
	smallBodies(t, 64, 64)
	defer func(d time.Duration) { bodyReadTimeout = d }(bodyReadTimeout)
	bodyReadTimeout = 100 * time.Millisecond
	e := newTestEnv(t)
	e.withLocations(t)
	noSpool(t, e)
	body := `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 200) + `"}`
	conn := e.rawConnect(t, apiHost+":443", apiHost)
	fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", apiHost, len(body))
	time.Sleep(300 * time.Millisecond)
	io.WriteString(conn, body)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := readResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != http.StatusOK || e.seenCount() != 1 || e.allSeen()[0].body != body {
		t.Errorf("%v %v; want 200 and the whole body upstream", resp, err)
	}
}

// JSON encoders that escape more than Go's write a raw value's ASCII as
// \u escapes: Gson (HTML-safe: <>&=' in lowercase hex), .NET's
// System.Text.Json default (+<>&'` and " in uppercase hex, non-ASCII as
// UTF-16), and + or = alone in either case.
func TestScrubEchoFormsUEscapes(t *testing.T) {
	s := &Secret{Name: "U_KEY", Placeholder: phOdd}
	const v = `k+e=y<a>&'b"c\d/é😀` + "`"
	sw := swap{secret: s, part: partQuery, enc: queryEnc}
	pairs := sw.scrubPairs(v)
	for _, echo := range []string{
		`k+e\u003dy\u003ca\u003e\u0026\u0027b\"c\\d/é😀` + "`",                     // Gson
		`k\u002Be=y\u003Ca\u003E\u0026\u0027b\u0022c\\d/\u00E9\uD83D\uDE00\u0060`, // .NET
	} {
		if got := scrubString("x"+echo+"y", pairs); got != "x"+phOdd+"y" {
			t.Errorf("echo %s scrubbed to %s", echo, got)
		}
	}
	const key = "ab+cd/ef=="
	pairs = sw.scrubPairs(key)
	for _, echo := range []string{
		`ab\u002bcd/ef==`, `ab\u002Bcd/ef==`, `ab+cd/ef\u003d\u003d`, `ab+cd/ef\u003D\u003D`,
		`ab\u002bcd/ef\u003d\u003d`, `ab\u002Bcd/ef\u003D\u003D`,
	} {
		if got := scrubString("x"+echo+"y", pairs); got != "x"+phOdd+"y" {
			t.Errorf("echo %s scrubbed to %s", echo, got)
		}
	}
}

// Encoders that write non-ASCII as lowercase UTF-16 \u escapes, a
// surrogate pair for a character past the BMP: Python's json.dumps
// (ensure_ascii, the default), PHP's json_encode ("/" as "\/" too) and
// Newtonsoft.Json with EscapeNonAscii.
func TestScrubEchoFormsNonASCII(t *testing.T) {
	s := &Secret{Name: "U_KEY", Placeholder: phOdd}
	const v = `a/çãé€😀`
	pairs := swap{secret: s, part: partQuery, enc: queryEnc}.scrubPairs(v)
	for _, c := range []struct{ encoder, echo string }{
		{"Python json.dumps", `a/\u00e7\u00e3\u00e9\u20ac\ud83d\ude00`},
		{"PHP json_encode", `a\/\u00e7\u00e3\u00e9\u20ac\ud83d\ude00`},
		{"Newtonsoft EscapeNonAscii", `a/\u00e7\u00e3\u00e9\u20ac\ud83d\ude00`},
	} {
		if got := scrubString("x"+c.echo+"y", pairs); got != "x"+phOdd+"y" {
			t.Errorf("%s: %s scrubbed to %s", c.encoder, c.echo, got)
		}
	}
}
