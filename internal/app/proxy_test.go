package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

func TestConfigValidate(t *testing.T) {
	ok := Secret{Name: "A", Placeholder: "a-proxymanaged0000000", Hosts: []string{"api.a.com"}, Headers: []string{"authorization"}}
	tests := []struct {
		name    string
		secrets []Secret
		wantErr string
	}{
		{"ok", []Secret{ok}, ""},
		{"short placeholder", []Secret{{Name: "A", Placeholder: "short", Hosts: ok.Hosts, Headers: ok.Headers}}, "16+"},
		{"no hosts", []Secret{{Name: "A", Placeholder: ok.Placeholder, Headers: ok.Headers}}, "needs hosts"},
		{"bad wildcard", []Secret{{Name: "A", Placeholder: ok.Placeholder, Hosts: []string{"*.com"}, Headers: ok.Headers}}, "bad host"},
		{"inner wildcard", []Secret{{Name: "A", Placeholder: ok.Placeholder, Hosts: []string{"a.*.com"}, Headers: ok.Headers}}, "bad host"},
		{"url as host", []Secret{{Name: "A", Placeholder: ok.Placeholder, Hosts: []string{"https://api.a.com/v1"}, Headers: ok.Headers}}, "host only"},
		{"path in host", []Secret{{Name: "A", Placeholder: ok.Placeholder, Hosts: []string{"api.a.com/v1"}, Headers: ok.Headers}}, "bad host"},
		{"ip host", []Secret{{Name: "A", Placeholder: ok.Placeholder, Hosts: []string{"[::1]:8443", "127.0.0.1"}, Headers: ok.Headers}}, ""},
		{"bad header", []Secret{{Name: "A", Placeholder: ok.Placeholder, Hosts: ok.Hosts, Headers: []string{"X Api"}}}, "bad header"},
		{"empty header", []Secret{{Name: "A", Placeholder: ok.Placeholder, Hosts: ok.Hosts, Headers: []string{""}}}, "bad header"},
		{"duplicate", []Secret{ok, ok}, "duplicate"},
		{"overlap", []Secret{ok, {Name: "B", Placeholder: ok.Placeholder + "x", Hosts: ok.Hosts, Headers: ok.Headers}}, "overlap"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ss []Secret
			for _, s := range tt.secrets {
				s.Hosts = append([]string(nil), s.Hosts...)
				s.Headers = append([]string(nil), s.Headers...)
				ss = append(ss, s)
			}
			err := (&Config{Secrets: ss}).validate()
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

// TestPlan covers the swap rules without the network.
func TestPlan(t *testing.T) {
	cfg := &Config{Secrets: []Secret{
		{Name: "TEST_KEY", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"Authorization", "X-Api-Key"}},
		{Name: "OTHER_KEY", Placeholder: ph2, Hosts: []string{"other.example"}, Headers: []string{"Authorization"}},
	}}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		host     string
		tls      bool
		header   map[string]string
		url      string
		wantForm string // "" = no swap, "refuse" = refused
		wantOut  string // header value after the swap
	}{
		{"exact", apiHost, true, map[string]string{"X-Api-Key": ph}, "/", "exact", realVal},
		{"bearer", apiHost, true, map[string]string{"Authorization": "Bearer " + ph}, "/", "scheme", "Bearer " + realVal},
		{"bearer lowercase", apiHost, true, map[string]string{"Authorization": "bearer " + ph}, "/", "scheme", "bearer " + realVal},
		{"token (gh)", apiHost, true, map[string]string{"Authorization": "token " + ph}, "/", "scheme", "token " + realVal},
		{"basic password", apiHost, true, map[string]string{"Authorization": basic("x-access-token", ph)}, "/", "basic", basic("x-access-token", realVal)},
		{"no placeholder", apiHost, true, map[string]string{"Authorization": "Bearer something"}, "/", "", ""},
		{"basic without placeholder", apiHost, true, map[string]string{"Authorization": basic("u", "p")}, "/", "", ""},
		{"double space", apiHost, true, map[string]string{"Authorization": "Bearer  " + ph}, "/", "refuse", ""},
		{"suffix", apiHost, true, map[string]string{"X-Api-Key": ph + "x"}, "/", "refuse", ""},
		{"prefix", apiHost, true, map[string]string{"X-Api-Key": "x" + ph}, "/", "refuse", ""},
		{"other scheme", apiHost, true, map[string]string{"Authorization": "Digest " + ph}, "/", "refuse", ""},
		{"SSWS (Okta)", apiHost, true, map[string]string{"Authorization": "SSWS " + ph}, "/", "scheme", "SSWS " + realVal},
		{"ApiKey", apiHost, true, map[string]string{"Authorization": "ApiKey " + ph}, "/", "scheme", "ApiKey " + realVal},
		{"DeepL-Auth-Key", apiHost, true, map[string]string{"Authorization": "DeepL-Auth-Key " + ph}, "/", "scheme", "DeepL-Auth-Key " + realVal},
		{"Token token= (Rails)", apiHost, true, map[string]string{"Authorization": "Token token=" + ph}, "/", "scheme-param", "Token token=" + realVal},
		{"Token token=\"\" quoted", apiHost, true, map[string]string{"Authorization": `Token token="` + ph + `"`}, "/", "scheme-quoted", `Token token="` + realVal + `"`},
		{"param with more", apiHost, true, map[string]string{"Authorization": "Token token=" + ph + ", x=y"}, "/", "refuse", ""},
		{"two params", apiHost, true, map[string]string{"Authorization": "Token a=b, token=" + ph}, "/", "refuse", ""},
		{"challenge scheme", apiHost, true, map[string]string{"Authorization": "Negotiate " + ph}, "/", "refuse", ""},
		{"NTLM", apiHost, true, map[string]string{"Authorization": "NTLM " + ph}, "/", "refuse", ""},
		{"Basic raw", apiHost, true, map[string]string{"Authorization": "Basic " + ph}, "/", "refuse", ""},
		{"scheme not a token", apiHost, true, map[string]string{"Authorization": "Be(arer " + ph}, "/", "refuse", ""},
		{"param name not a token", apiHost, true, map[string]string{"Authorization": "Token to:ken=" + ph}, "/", "refuse", ""},
		{"a placeholder as the scheme", apiHost, true, map[string]string{"Authorization": ph2 + " " + ph}, "/", "refuse", ""},
		{"a placeholder as the param name", apiHost, true, map[string]string{"Authorization": "Token " + ph2 + "=" + ph}, "/", "refuse", ""},
		{"the placeholder twice", apiHost, true, map[string]string{"Authorization": ph + " " + ph}, "/", "refuse", ""},
		{"any scheme outside Authorization", apiHost, true, map[string]string{"X-Api-Key": "hello " + ph}, "/", "refuse", ""},
		{"param outside Authorization", apiHost, true, map[string]string{"X-Api-Key": "Token token=" + ph}, "/", "refuse", ""},
		{"Bearer outside Authorization", apiHost, true, map[string]string{"X-Api-Key": "Bearer " + ph}, "/", "scheme", "Bearer " + realVal},
		{"OAuth 1 signature scheme", apiHost, true, map[string]string{"Authorization": `OAuth oauth_token="` + ph + `"`}, "/", "refuse", ""},
		{"basic username", apiHost, true, map[string]string{"Authorization": basic(ph, "x-oauth-basic")}, "/", "basic-user", basic(realVal, "x-oauth-basic")},
		{"basic username, empty password", apiHost, true, map[string]string{"Authorization": basic(ph, "")}, "/", "basic-user", basic(realVal, "")},
		{"basic both halves", apiHost, true, map[string]string{"Authorization": basic(ph, ph)}, "/", "refuse", ""},
		{"basic other secret in the other half", apiHost, true, map[string]string{"Authorization": basic(ph, ph2)}, "/", "refuse", ""},
		{"basic username with more", apiHost, true, map[string]string{"Authorization": basic(ph+"x", "y")}, "/", "refuse", ""},
		{"basic password with more", apiHost, true, map[string]string{"Authorization": basic("u", "x"+ph)}, "/", "refuse", ""},
		{"basic username toward unbound host", "evil.com", true, map[string]string{"Authorization": basic(ph, "")}, "/", "refuse", ""},
		{"basic username over plain http", apiHost, false, map[string]string{"Authorization": basic(ph, "")}, "/", "refuse", ""},
		{"header not allowed", apiHost, true, map[string]string{"X-Other": ph}, "/", "refuse", ""},
		{"cookie", apiHost, true, map[string]string{"Cookie": "k=" + ph}, "/", "refuse", ""},
		{"unbound host", "evil.com", true, map[string]string{"Authorization": "Bearer " + ph}, "/", "refuse", ""},
		{"plain http", apiHost, false, map[string]string{"Authorization": "Bearer " + ph}, "/", "refuse", ""},
		{"in query", apiHost, true, nil, "/search?key=" + ph, "refuse", ""},
		{"in path", apiHost, true, nil, "/k/" + ph, "refuse", ""},
		{"in query, escaped", apiHost, true, nil, "/s?key=" + url.QueryEscape("x "+ph), "refuse", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range tt.header {
				h.Set(k, v)
			}
			u, _ := url.Parse(tt.url)
			swaps, err := plan(cfg, nil, tt.host, "443", tt.tls, h, u)
			switch {
			case tt.wantForm == "refuse":
				if err == nil {
					t.Fatalf("want refusal, got swaps %v", swaps)
				}
			case err != nil:
				t.Fatalf("unexpected refusal: %v", err)
			case tt.wantForm == "":
				if len(swaps) != 0 {
					t.Fatalf("want no swap, got %v", swaps)
				}
			default:
				if len(swaps) != 1 || swaps[0].form != tt.wantForm {
					t.Fatalf("swaps = %+v, want one %s", swaps, tt.wantForm)
				}
				if got := swaps[0].value(realVal); got != tt.wantOut {
					t.Errorf("value = %q, want %q", got, tt.wantOut)
				}
			}
		})
	}
}

func TestScrubReader(t *testing.T) {
	pairs := []pair{{"Bearer " + realVal, "Bearer " + ph}, {realVal, ph}}
	in := "start " + realVal + " mid " + realVal[:5] + " Bearer " + realVal + " end " + realVal
	want := "start " + ph + " mid " + realVal[:5] + " Bearer " + ph + " end " + ph
	readers := map[string]func(io.Reader) io.Reader{
		"whole":    func(r io.Reader) io.Reader { return r },
		"one byte": iotest.OneByteReader,
		"half":     iotest.HalfReader,
	}
	for name, wrap := range readers {
		t.Run(name, func(t *testing.T) {
			r := newScrubReader(io.NopCloser(wrap(strings.NewReader(in))), pairs)
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("got  %q\nwant %q", got, want)
			}
		})
	}
	// Every split point of a value across two reads.
	for i := 1; i < len(realVal); i++ {
		r := newScrubReader(io.NopCloser(io.MultiReader(strings.NewReader("a"+realVal[:i]), strings.NewReader(realVal[i:]+"b"))), pairs)
		got, _ := io.ReadAll(r)
		if string(got) != "a"+ph+"b" {
			t.Fatalf("split %d: got %q", i, got)
		}
	}
}

func TestInjectBearer(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "real=yes") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if !strings.Contains(e.logBuf.String(), `"msg":"inject","secret":"TEST_KEY","host":"api.proxytest.invalid"`) {
		t.Errorf("no inject log line: %s", e.logBuf.String())
	}
}

func TestInjectExactHeaderAndWildcard(t *testing.T) {
	e := newTestEnv(t)
	_, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"X-Api-Key": ph}, "")
	if !strings.Contains(body, "real=yes") {
		t.Errorf("x-api-key not swapped: %q", body)
	}
	_, body = e.do("GET", "https://a.wild.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if !strings.Contains(body, "real=yes") {
		t.Errorf("wildcard host not swapped: %q", body)
	}
	// "*.wild..." does not cover the apex: tunneled, upstream sees the placeholder.
	_, body = e.do("GET", "https://wild.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if !strings.Contains(body, "real=no") || !strings.Contains(body, ph) {
		t.Errorf("apex should be tunneled untouched: %q", body)
	}
}

func TestBasicAuthGitStyle(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do("GET", "https://"+apiHost+"/repo.git/info/refs?service=git-upload-pack",
		map[string]string{"Authorization": basic("x-access-token", ph)}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "refs/heads/main") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
}

// A token in the username (https://<token>@host/, or a helper that
// answers that way) swaps too, and only toward the secret's hosts.
func TestBasicAuthUsername(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do("GET", "https://"+apiHost+"/repo.git/info/refs?service=git-upload-pack",
		map[string]string{"Authorization": basic(ph, "x-oauth-basic")}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "refs/heads/main") {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	if got := e.allSeen()[0].auth; got != basic(realVal, "x-oauth-basic") {
		t.Errorf("upstream got %q, want the real value as the username", scrubString(got, []pair{{realVal, "<REAL>"}}))
	}
	// Echoed back as base64, it is rewritten to the client's own token.
	_, body = e.do("GET", "https://"+apiHost+"/token", map[string]string{"Authorization": basic(ph, "")}, "")
	if want := strings.TrimPrefix(basic(ph, ""), "Basic "); !strings.Contains(body, "token="+want) {
		t.Errorf("bare Basic token not rewritten: %q", body)
	}
	// Toward an unbound host it's tunneled untouched (the cleanup checks
	// that no real value went there).
	_, body = e.do("GET", "https://other.proxytest.invalid/echo", map[string]string{"Authorization": basic(ph, "")}, "")
	if !strings.Contains(body, "real=no") {
		t.Errorf("unbound host: %q", body)
	}
}

// A real value with a colon can't be a Basic username: the request
// stops at the proxy instead of reaching the host with a wrong split.
func TestBasicUsernameColonFailsClosed(t *testing.T) {
	e := newTestEnv(t)
	if err := (store.DirStore{Dir: e.storeDir}).Set("TEST_KEY", "user:pass-REALSECRET"); err != nil {
		t.Fatal(err)
	}
	resp, _ := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": basic(ph, "")}, "")
	if resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 {
		t.Errorf("status %d, upstream hits %d; want 403 and none", resp.StatusCode, e.seenCount())
	}
	if strings.Contains(e.logBuf.String(), "REALSECRET") {
		t.Error("value in the log")
	}
}

func TestResponseScrub(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do("POST", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "hello")
	if strings.Contains(body, realVal) || strings.Contains(resp.Header.Get("X-Echo-Auth"), realVal) {
		t.Fatal("real value came back to the client")
	}
	if !strings.Contains(body, "auth=Bearer "+ph) || resp.Header.Get("X-Echo-Auth") != "Bearer "+ph {
		t.Errorf("echo not rewritten to the placeholder: header %q body %q", resp.Header.Get("X-Echo-Auth"), body)
	}
	if !strings.Contains(body, "real=yes") {
		t.Errorf("upstream did not get the real value: %q", body)
	}
}

func TestResponseScrubCompressed(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do("GET", "https://"+apiHost+"/gz", map[string]string{"Authorization": "Bearer " + ph, "Accept-Encoding": "gzip"}, "")
	if resp.Header.Get("Content-Encoding") == "gzip" {
		// We asked by hand, so Go didn't decompress: do it here.
		zr, err := gzip.NewReader(strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(zr)
		body = string(b)
	}
	if !strings.Contains(body, "real=yes") || strings.Contains(body, realVal) || !strings.Contains(body, "auth=Bearer "+ph) {
		t.Errorf("compressed echo not scrubbed: %q", body)
	}
}

// TestHostHeaderSpoof guards a classic MITM-proxy bug: deciding by the
// spoofable Host header. The proxy must decide by the CONNECT target / SNI.
func TestHostHeaderSpoof(t *testing.T) {
	t.Run("CONNECT unbound, Host names bound host: tunneled, placeholder only", func(t *testing.T) {
		e := newTestEnv(t)
		_, body := e.do("GET", "https://"+evilHost+"/echo",
			map[string]string{"Host": apiHost, "Authorization": "Bearer " + ph}, "")
		if !strings.Contains(body, "real=no") || !strings.Contains(body, "auth=Bearer "+ph) {
			t.Errorf("evil host should see only the placeholder: %q", body)
		}
		for _, s := range e.allSeen() {
			if s.sni != evilHost {
				t.Errorf("request reached %q, want only %q", s.sni, evilHost)
			}
		}
	})
	t.Run("CONNECT bound, Host names another host: refused", func(t *testing.T) {
		e := newTestEnv(t)
		resp, _ := e.do("GET", "https://"+apiHost+"/echo",
			map[string]string{"Host": evilHost, "Authorization": "Bearer " + ph}, "")
		if resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 {
			t.Errorf("status %d, upstream hits %d; want 403 and none", resp.StatusCode, e.seenCount())
		}
	})
	t.Run("CONNECT bound, absolute-form URL to another host: refused", func(t *testing.T) {
		e := newTestEnv(t)
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		fmt.Fprintf(conn, "GET https://%s/echo HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: close\r\n\r\n", evilHost, apiHost, ph)
		resp, err := readResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 {
			t.Errorf("status %d, upstream hits %d; want 403 and none", resp.StatusCode, e.seenCount())
		}
	})
	t.Run("CONNECT bound, SNI names another host: handshake refused", func(t *testing.T) {
		e := newTestEnv(t)
		c, err := net.Dial("tcp", e.proxyURL.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", apiHost, apiHost)
		br := bufio.NewReader(c)
		if resp, err := readResponse(br, nil); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT: %v", err)
		}
		tc := tls.Client(&bufferedConn{Conn: c, r: br}, &tls.Config{ServerName: evilHost, InsecureSkipVerify: true})
		if err := tc.Handshake(); err == nil {
			t.Error("handshake with mismatched SNI succeeded")
		}
	})
}

// rawConnect opens a CONNECT tunnel and a TLS session trusting the proxy CA.
func (e *testEnv) rawConnect(t *testing.T, target, sni string) *tls.Conn {
	t.Helper()
	c, err := net.Dial("tcp", e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := readResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.proxyCA.Certificate())
	tc := tls.Client(&bufferedConn{Conn: c, r: br}, &tls.Config{ServerName: sni, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tc
}

// A response the client walks away from mid-stream still gets its access
// line (and the proxy log's inject line): the request went out, with the
// real value. ReverseProxy panics with http.ErrAbortHandler there, which
// used to skip both.
func TestAccessLineForCutOffResponse(t *testing.T) {
	e := newTestEnv(t)
	defer close(e.sseGo)
	for _, u := range []string{"https://" + apiHost + "/sse", "http://" + apiHost + "/sse"} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if strings.HasPrefix(u, "https") {
			req.Header.Set("Authorization", "Bearer "+ph)
		}
		resp, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "data: ") {
			t.Fatalf("%s: first event %q, %v", u, line, err)
		}
		resp.Body.Close() // before the second event: the proxy's copy fails
		a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodGet && a.Reason == reasonCutOff })
		if strings.HasPrefix(u, "https") && (a.Verdict != verdictSwapped || a.Status != 200 || len(a.Secrets) != 1) {
			t.Errorf("%s: line %+v, want swapped TEST_KEY, 200", u, a)
		}
	}
	if !strings.Contains(e.logBuf.String(), `"msg":"inject"`) {
		t.Error("no inject line for the cut-off request")
	}
}

func TestNoSwapInBodyOrURL(t *testing.T) {
	e := newTestEnv(t)
	// Body: forwarded verbatim, never rewritten.
	_, body := e.do("POST", "https://"+apiHost+"/echo",
		map[string]string{"Authorization": "Bearer " + ph}, `{"api_key":"`+ph+`"}`)
	seen := e.allSeen()
	if len(seen) != 1 || seen[0].body != `{"api_key":"`+ph+`"}` {
		t.Fatalf("upstream body = %+v", seen)
	}
	if !strings.Contains(body, "real=yes") {
		t.Errorf("header swap missing: %q", body)
	}
	// URL: refused before it leaves.
	for _, u := range []string{"/echo?key=" + ph, "/echo/" + ph} {
		resp, _ := e.do("GET", "https://"+apiHost+u, nil, "")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", u, resp.StatusCode)
		}
	}
	if e.seenCount() != 1 {
		t.Errorf("URL-placeholder requests reached upstream")
	}
}

func TestRefusals(t *testing.T) {
	tests := []struct {
		name string
		url  string
		hdr  map[string]string
	}{
		{"header not allowed", "https://" + apiHost + "/echo", map[string]string{"X-Other": ph}},
		{"other secret's placeholder", "https://" + apiHost + "/echo", map[string]string{"Authorization": "Bearer " + ph2}},
		{"loose form", "https://" + apiHost + "/echo", map[string]string{"Authorization": "Bearer " + ph + " extra"}},
		{"plain http", "http://" + apiHost + "/echo", map[string]string{"Authorization": "Bearer " + ph}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			resp, _ := e.do("GET", tt.url, tt.hdr, "")
			if resp.StatusCode != http.StatusForbidden || e.seenCount() != 0 {
				t.Errorf("status %d, upstream hits %d; want 403 and none", resp.StatusCode, e.seenCount())
			}
			if !strings.Contains(e.logBuf.String(), `"msg":"refuse"`) {
				t.Error("refusal not logged")
			}
		})
	}
}

func TestPlainHTTPForwarded(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do("GET", "http://example.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer nothing"}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "auth=Bearer nothing") {
		t.Errorf("plain http: %d %q", resp.StatusCode, body)
	}
}

func TestFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(dir string) error
	}{
		{"missing", func(dir string) error { return os.Remove(filepath.Join(dir, "TEST_KEY")) }},
		{"empty", func(dir string) error { return os.WriteFile(filepath.Join(dir, "TEST_KEY"), []byte("\n"), 0o600) }},
		{"control chars", func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "TEST_KEY"), []byte("a\r\nInjected: x"), 0o600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			must(t, tc.setup(e.storeDir))
			resp, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
			if resp.StatusCode != http.StatusServiceUnavailable || e.seenCount() != 0 {
				t.Errorf("status %d, upstream hits %d; want 503 and none (%q)", resp.StatusCode, e.seenCount(), body)
			}
		})
	}
}

func TestUnboundHostTunneledUntouched(t *testing.T) {
	e := newTestEnv(t)
	// Both test CAs carry the same subject, so compare signatures.
	byProxy := true
	c := e.client()
	c.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		byProxy = cs.PeerCertificates[0].CheckSignatureFrom(e.proxyCA.Certificate()) == nil
		return nil
	}
	req, _ := http.NewRequest(http.MethodGet, "https://other.proxytest.invalid/echo", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if byProxy {
		t.Error("leaf signed by the proxy CA, want the upstream's own (no interception)")
	}
	if !strings.Contains(string(b), "auth=Bearer "+ph) || !strings.Contains(string(b), "real=no") {
		t.Errorf("unbound host should get the placeholder untouched: %q", b)
	}
	if strings.Contains(e.logBuf.String(), "inject") {
		t.Error("inject logged for an unbound host")
	}
}

func TestConfigReload(t *testing.T) {
	e := newTestEnv(t)
	cfg, _ := loadConfig(e.cfgPath)
	cfg.Secrets[0].Hosts = append(cfg.Secrets[0].Hosts, "other.proxytest.invalid")
	e.bound["other.proxytest.invalid"] = true
	b, _ := jsonMarshal(cfg)
	must(t, os.WriteFile(e.cfgPath, b, 0o644))
	future := e.proxy.cfgMod.Add(1e9)
	must(t, os.Chtimes(e.cfgPath, future, future))
	// `serve` polls the file; a client started after that finds the CA,
	// now valid for the new host too, in bundle.pem.
	before := e.proxyCA.Certificate()
	e.proxy.config()
	after := e.proxyCA.Certificate()
	bundle, _ := os.ReadFile(filepath.Join(e.dir, "state", "bundle.pem"))
	afterPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: after.Raw})
	if after.Equal(before) || !bytes.Contains(bundle, afterPEM) {
		t.Fatal("CA not reissued into bundle.pem for the new host")
	}
	_, body := e.do("GET", "https://other.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if !strings.Contains(body, "real=yes") {
		t.Errorf("new binding not picked up: %q", body)
	}
	// A broken config keeps the last good one.
	must(t, os.WriteFile(e.cfgPath, []byte("{broken"), 0o644))
	future = future.Add(1e9)
	must(t, os.Chtimes(e.cfgPath, future, future))
	_, body = e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if !strings.Contains(body, "real=yes") {
		t.Errorf("broken config dropped the bindings: %q", body)
	}
	e.proxy.config()
	if n := strings.Count(e.logBuf.String(), "config reload failed"); n != 1 {
		t.Errorf("broken config reported %d times, want once", n)
	}
	// A missing file too: `serve` polls every 2 s.
	os.Remove(e.cfgPath)
	for range 3 {
		e.proxy.config()
	}
	if n := strings.Count(e.logBuf.String(), "config reload failed"); n != 2 {
		t.Errorf("missing config reported %d times in all, want 2", n)
	}
}

func TestCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	authority, err := ca.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, ca.KeyFile): 0o600, filepath.Join(dir, ca.CertFile): 0o644} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s mode %v, want %v (%v)", path, fi.Mode().Perm(), want, err)
		}
	}
	verify := func(name string) error {
		leaf, err := authority.Leaf(name)
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(authority.Certificate())
		_, err = leaf.Leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool})
		return err
	}
	// Before any binding is known, the CA vouches for nothing.
	if err := verify("api.example.com"); err == nil {
		t.Error("a CA limited to no host signed a leaf that verifies")
	}
	if changed, err := authority.LimitTo([]string{"api.example.com:443", "*.wild.example:8443", "10.1.2.3:443"}); err != nil || !changed {
		t.Fatalf("limitTo: changed=%v err=%v", changed, err)
	}
	if changed, _ := authority.LimitTo([]string{"10.1.2.3:443", "*.wild.example:8443", "api.example.com:443"}); changed {
		t.Error("same hosts issued a new certificate")
	}
	if c := authority.Certificate(); !c.IsCA || c.MaxPathLen != 0 || !c.MaxPathLenZero || !c.PermittedDNSDomainsCritical {
		t.Error("CA cert constraints wrong")
	}
	again, err := ca.LoadOrCreate(dir)
	if err != nil || !again.Certificate().Equal(authority.Certificate()) {
		t.Fatalf("second load made a new CA: %v", err)
	}
	// The point of the constraints: even with the key, only bound hosts.
	for name, ok := range map[string]bool{
		"api.example.com": true, "a.wild.example": true, "10.1.2.3": true,
		"other.example.com": false, "example.com": false, "bank.example": false, "10.1.2.4": false, "::1": false,
	} {
		if err := verify(name); (err == nil) != ok {
			t.Errorf("leaf for %s: verifies=%v, want %v (%v)", name, err == nil, ok, err)
		}
	}
	leaf, err := authority.Leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(authority.Certificate())
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "other.example.com", Roots: pool}); err == nil {
		t.Error("leaf verifies for another name")
	}
	if c2, _ := authority.Leaf("api.example.com"); c2 != leaf {
		t.Error("leaf not cached")
	}
	must(t, os.Chmod(filepath.Join(dir, ca.KeyFile), 0o644))
	if _, err := ca.LoadOrCreate(dir); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Errorf("loose key mode accepted: %v", err)
	}
}

func TestOptInEnv(t *testing.T) {
	e := newTestEnv(t)
	env, err := optInEnv(e.dir, e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, kv := range env {
		got[kv[0]] = kv[1]
	}
	if got["TEST_KEY"] != ph || got["OTHER_KEY"] != ph2 {
		t.Error("placeholders missing from env")
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "NODE_USE_ENV_PROXY"} {
		if got[k] == "" {
			t.Errorf("%s missing", k)
		}
	}
	// One file for every client: bundle.pem holds the public roots,
	// extra_roots and the proxy CA (the docs say so).
	for _, k := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH"} {
		if got[k] != filepath.Join(e.dir, "bundle.pem") {
			t.Errorf("%s = %s, want bundle.pem", k, got[k])
		}
	}
	for _, v := range got {
		if strings.Contains(v, realVal) {
			t.Error("real value in opt-in env")
		}
	}
}

// A client may send its first bytes in the same packet as CONNECT; they
// sit in the server's read buffer and must still reach the upstream.
func TestTunnelEarlyData(t *testing.T) {
	e := newTestEnv(t)
	c, err := net.Dial("tcp", e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT other.proxytest.invalid:80 HTTP/1.1\r\nHost: other.proxytest.invalid:80\r\n\r\n"+
		"GET /echo HTTP/1.1\r\nHost: other.proxytest.invalid\r\nConnection: close\r\n\r\n")
	br := bufio.NewReader(c)
	if resp, err := readResponse(br, nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "real=no") {
		t.Errorf("early request lost: %q", b)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	c, err := loadConfig("../../examples/config.json")
	if err != nil {
		t.Fatal(err)
	}
	if !c.intercepts("x.api.acme.example", "8443") || c.intercepts("api.acme.example", "8443") {
		t.Error("example host patterns misparsed")
	}
	sb := c.sandbox("site-bot")
	if sb == nil || !sb.allows(c, "github.com", "443") || sb.allows(c, "api.tavily.com", "443") || c.interceptsFor(sb, "api.tavily.com", "443") {
		t.Error("example sandbox misparsed")
	}
	in := c.sandbox("installs")
	if in == nil || !in.allows(c, "registry.npmjs.org", "443") || in.allows(c, "example.com", "443") || in.allows(c, "pypi.org", "80") {
		t.Error("example installs profile misparsed")
	}
}

// A bracketed IPv6 literal without a port (http://[::1]/) is a target
// like any other, not "invalid target host".
func TestIPv6LiteralWithoutPort(t *testing.T) {
	for in, want := range map[string][2]string{
		"[::1]":           {"::1", "80"},
		"[2001:DB8::1]":   {"2001:db8::1", "80"},
		"[::1]:8080":      {"::1", "8080"},
		"example.com":     {"example.com", "80"},
		"[example.com]":   {"[example.com]", "80"}, // not an address: left for hostname.Valid to refuse
		"[::1":            {"[::1", "80"},
		"Example.COM.:81": {"example.com", "81"},
	} {
		if h, p := splitTarget(in, "80"); h != want[0] || p != want[1] {
			t.Errorf("splitTarget(%q) = %q %q, want %q %q", in, h, p, want[0], want[1])
		}
	}

	// Host mode: forwarded like any unbound target.
	e := newTestEnv(t)
	for _, target := range []string{"[::1]", "[2001:db8::1]"} {
		resp, _ := e.do("GET", "http://"+target+"/echo", nil, "")
		if resp.Response == nil || resp.StatusCode != http.StatusOK {
			t.Errorf("host mode http://%s/: %v, want 200", target, resp.Response)
		}
		e.expectAccess(t, func(a access) bool {
			return a.Sandbox == "host" && a.Verdict == verdictPassthrough && a.Host == target+":80"
		})
	}

	// A sandbox that lists them: refused as internal addresses (the floor),
	// with the shared 502, not 400.
	c := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"[::1]:80", "[2001:db8::1]:80"}})
	before := len(e.dialed)
	for _, target := range []string{"[::1]", "[2001:db8::1]"} {
		if st, body, _ := sdo(t, c, "GET", "http://"+target+"/echo", nil); st != http.StatusBadGateway || body != unreachable+"\n" {
			t.Errorf("sandbox http://%s/: %d %q, want 502", target, st, body)
		}
		e.expectAccess(t, func(a access) bool {
			return a.Sandbox == "s1" && a.Verdict == verdictBlocked && a.Host == target+":80" && strings.Contains(a.Reason, "internal address")
		})
	}
	if len(e.dialed) != before {
		t.Errorf("dialed %v for refused targets", e.dialed[before:])
	}
}

// Every per-request line of the proxy's own log is rate limited per
// client (inject per client and secret), so a looping client or a locked
// store can't grow it without bound.
func TestProxyLogPerRequestLinesLimited(t *testing.T) {
	old := logMax
	logMax = 3
	t.Cleanup(func() { logMax = old }) // after the env's cleanup
	e := newTestEnv(t)
	count := func(s string) int { return strings.Count(e.logBuf.String(), s) }
	auth := map[string]string{"Authorization": "Bearer " + ph}

	for range 10 {
		e.do("GET", "https://"+apiHost+"/echo", auth, "")
	}
	if n := count(`"msg":"inject","secret":"TEST_KEY"`); n != 3 {
		t.Errorf("%d inject lines for 10 swaps, want 3", n)
	}
	// Another secret has its own allowance: its last use still shows.
	e.do("GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph2}, "")
	if n := count(`"msg":"inject","secret":"OTHER_KEY"`); n != 1 {
		t.Errorf("%d inject lines for OTHER_KEY, want 1", n)
	}
	if got := lastUses(writeLog(t, e.logBuf.String()))["OTHER_KEY"]; got == "" {
		t.Error("list's last use doesn't see OTHER_KEY")
	}

	// /unasked is cut before its first byte: the client may see the head
	// and a broken body, or no head at all (ReverseProxy flushes the head
	// from a timer that races the abort), as TestResponseUnaskedEncoding
	// allows. Either way nothing of the body passes.
	for range 10 {
		req, err := http.NewRequest(http.MethodGet, "https://"+apiHost+"/unasked", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+ph)
		var b []byte
		resp, rerr := e.client().Do(req)
		if rerr == nil {
			if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Content-Encoding")) > 0 {
				t.Errorf("/unasked: head %d %v, want 200 with no Content-Encoding", resp.StatusCode, resp.Header.Values("Content-Encoding"))
			}
			b, rerr = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		if rerr == nil || len(b) > 0 {
			t.Fatalf("/unasked: read %q, %v; want it cut", clip(string(b)), rerr)
		}
	}
	unasked := 0
	for _, s := range e.allSeen() {
		if s.path == "/unasked" {
			unasked++
		}
	}
	if unasked != 10 {
		t.Errorf("upstream saw %d /unasked requests, want 10 (one each, none sent again)", unasked)
	}
	if n := count(`"msg":"response body cut"`); n != 3 {
		t.Errorf("%d body-cut lines for 10 responses, want 3", n)
	}

	// A store that can't give the value: 503 every time, 3 lines.
	if err := os.Remove(filepath.Join(e.storeDir, "OTHER_KEY")); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(*Config) {}) // a fresh secret cache
	for range 10 {
		if resp, _ := e.do("GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph2}, ""); resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status %d, want 503", resp.StatusCode)
		}
	}
	if n := count(`"msg":"unavailable"`); n != 3 {
		t.Errorf("%d unavailable lines for 10 requests, want 3", n)
	}
}

func writeLog(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "proxy.log")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Close ends the tunnels and intercepted connections clients left open
// and returns only after their last access line: nothing writes into the
// state dir after it, or t.TempDir's removal races a late line
// ("directory not empty").
func TestCloseWaitsForOpenConnections(t *testing.T) {
	e := newTestEnv(t)
	connect := func(target string) {
		c, err := net.Dial("tcp", e.proxyURL.Host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		if resp, err := readResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("CONNECT %s: %v", target, err)
		}
	}
	connect("other.proxytest.invalid:443") // a tunnel, left open
	connect(apiHost + ":443")              // intercepted, no handshake yet
	e.expectAccess(t, func(a access) bool { return a.Event == "open" })

	start := time.Now()
	if !e.proxy.Close(5 * time.Second) {
		t.Fatal("Close timed out")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Close took %v: it waited out a timeout instead of ending connections", d)
	}
	var tunnelClosed, handshakeFailed bool
	for _, a := range e.accessEntries(t) {
		tunnelClosed = tunnelClosed || a.Host == "other.proxytest.invalid:443" && a.Event == "close"
		handshakeFailed = handshakeFailed || a.Host == apiHost+":443" && a.Verdict == verdictFailed
	}
	if !tunnelClosed || !handshakeFailed {
		t.Errorf("lines written before Close returned: tunnel close %v, handshake failure %v", tunnelClosed, handshakeFailed)
	}

	// A line after Close is dropped, never a file reopened.
	os.Remove(accessFile(e.proxyCA.Dir, "host"))
	e.proxy.access.write(e.proxy.entry(t.Context(), "", "GET", apiHost, "443").done(verdictPassthrough, 200, ""))
	if _, err := os.Stat(accessFile(e.proxyCA.Dir, "host")); err == nil {
		t.Error("a write after Close reopened access.log")
	}
}

// Several secrets on one host and header (two accounts): the placeholder
// that arrives picks the value, each request gets its own.
func TestSeveralSecretsOneHost(t *testing.T) {
	e := newTestEnv(t)
	var c Config
	b, _ := os.ReadFile(e.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	const host = "other-bound.proxytest.invalid"
	c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, host) // TEST_KEY too, on OTHER_KEY's host and header
	e.bound[host] = true
	b = mustJSON(t, c)
	must(t, os.WriteFile(e.cfgPath, b, 0o600))
	later := time.Now().Add(time.Second)
	must(t, os.Chtimes(e.cfgPath, later, later)) // the proxy reloads on a new mtime
	for _, tc := range []struct{ name, ph, real string }{{"TEST_KEY", ph, realVal}, {"OTHER_KEY", ph2, real2}, {"TEST_KEY again", ph, realVal}} {
		resp, body := e.do("GET", "https://"+host+"/echo", map[string]string{"Authorization": "Bearer " + tc.ph}, "")
		seen := e.allSeen()
		if resp.StatusCode != http.StatusOK || len(seen) == 0 || seen[len(seen)-1].auth != "Bearer "+tc.real {
			t.Fatalf("%s: status %d, body %q", tc.name, resp.StatusCode, body)
		}
		if strings.Contains(body, realVal) || strings.Contains(body, real2) {
			t.Errorf("%s: a real value echoed back: %q", tc.name, body)
		}
	}
}

// An Authorization parameter can't carry what parsers split it on.
func TestSchemeParamMisfit(t *testing.T) {
	s := &Secret{Name: "K"}
	for _, form := range []string{"scheme-param", "scheme-quoted"} {
		for _, value := range []string{"a b", "a\tb", "a,b", "a;b", `a"b`, `a\b`} {
			if (swap{secret: s, form: form}).misfit(value) == "" {
				t.Errorf("%s took %q", form, value)
			}
		}
		if m := (swap{secret: s, form: form}).misfit("abc-123_./+="); m != "" {
			t.Errorf("%s refused a plain token: %s", form, m)
		}
	}
	if m := (swap{secret: s, form: "scheme"}).misfit("a b"); m != "" {
		t.Errorf("Bearer-style forms keep taking any value: %s", m)
	}
}

// A bad host is never quoted back: a key pasted where a host goes,
// whatever its shape, would land in a log or a transcript.
func TestParseHostPatternQuotesNothing(t *testing.T) {
	for _, key := range []string{"sk-proj-" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr", "3f2a9c1e-7b4d-4e8a-9f1c-2d3e4f5a6b7c", "1234567890123456789012", "abcdefghijklmnopqrstuv"} {
		for _, h := range []string{
			"https://api.example.com/v1?key=" + key,
			"https://" + key + "/v1",
			"api.example.com:" + key,
			key + "/x.example.com",
			"*." + key,
		} {
			if _, err := parseHostPattern(h); err == nil || strings.Contains(err.Error(), key) {
				t.Errorf("%d bytes of input: %v", len(h), err)
			}
		}
		if _, err := parseAllowPattern("*:" + key); err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("allow *:KEY: %v", err)
		}
		if _, err := parseExactPattern("*." + key + ".example.com"); err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("internal *.KEY: %v", err)
		}
	}
}

// parseHostPattern normalizes what the config gives: the default port,
// lowercase, no trailing dot (hostname.Match takes it in that form).
func TestParseHostPatternNormalizes(t *testing.T) {
	for in, want := range map[string]string{"API.X.COM.": "api.x.com:443", "*.X.com:8443": "*.x.com:8443"} {
		if got, err := parseHostPattern(in); err != nil || got != want {
			t.Errorf("parseHostPattern(%q) = %q %v, want %q", in, got, err, want)
		}
	}
}
