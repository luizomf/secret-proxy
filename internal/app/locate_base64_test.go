package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

const (
	phB64   = "bk-proxymanagedB64KEY000000000000"
	realB64 = "bk-REAL+/B64?value\x00\xff-0123"
)

// status is e.do's status and body (e.do reads and closes the body).
func (e *testEnv) status(method, rawURL string, hdr map[string]string, body string) (int, string) {
	e.t.Helper()
	resp, out := e.do(method, rawURL, hdr, body)
	return resp.StatusCode, out
}

// sendStatus is e.send's status and body (e.send closes the body).
func (e *testEnv) sendStatus(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	resp, out := e.send(t, req)
	return resp.StatusCode, out
}

func b64(v string) string  { return base64.StdEncoding.EncodeToString([]byte(v)) }
func crc(v string) uint32  { return crc32.Checksum([]byte(v), crc32.MakeTable(crc32.Castagnoli)) }
func crcS(v string) string { return strconv.FormatUint(uint64(crc(v)), 10) }
func spliceB64(body string, sites []b64Site, realV string) string {
	var sws []swap
	for _, s := range sites {
		sws = append(sws, swap{site: s.site})
	}
	out, err := splice(body, sws, func(*Secret) string { return realV })
	if err != nil {
		panic(err)
	}
	return out
}

func TestFindJSONBase64(t *testing.T) {
	raw := base64.RawStdEncoding.EncodeToString
	url := base64.URLEncoding.EncodeToString
	tests := []struct {
		name, body string
		ptrs       []string
		want       string // the body after the swap ("": unchanged)
		refused    bool
	}{
		{
			"kubernetes data", `{"data":{"token":"` + b64(phB64) + `"}}`,
			[]string{"/data/token"},
			`{"data":{"token":"` + b64(realB64) + `"}}`, false,
		},
		{
			"echo's newline kept", `{"plaintext":"` + b64(phB64+"\n") + `"}`,
			[]string{"/plaintext"},
			`{"plaintext":"` + b64(realB64+"\n") + `"}`, false,
		},
		{
			"unpadded stays unpadded", `{"v":"` + raw([]byte(phB64+"\n")) + `"}`,
			[]string{"/v"},
			`{"v":"` + raw([]byte(realB64+"\n")) + `"}`, false,
		},
		{
			"crc32c as a string", `{"payload":{"data":"` + b64(phB64) + `","dataCrc32c":"` + crcS(phB64) + `"}}`,
			[]string{"/payload/data"},
			`{"payload":{"data":"` + b64(realB64) + `","dataCrc32c":"` + crcS(realB64) + `"}}`, false,
		},
		{
			"crc32c as a number, snake case", `{"payload":{"data_crc32c": ` + crcS(phB64) + `,"data":"` + b64(phB64) + `"}}`,
			[]string{"/payload/data"},
			`{"payload":{"data_crc32c": ` + crcS(realB64) + `,"data":"` + b64(realB64) + `"}}`, false,
		},
		{"someone's own data", `{"data":{"token":"` + b64("my own value") + `"}}`, []string{"/data/token"}, "", false},
		{"not base64", `{"data":{"token":"` + phB64 + `"}}`, []string{"/data/token"}, "", false},
		{"undeclared pointer", `{"data":{"other":"` + b64(phB64) + `"}}`, []string{"/data/token"}, "", false},
		{"inside a bigger value", `{"data":{"env":"` + b64("KEY="+phB64+"\n") + `"}}`, []string{"/data/env"}, "", true},
		{"two newlines", `{"v":"` + b64(phB64+"\n\n") + `"}`, []string{"/v"}, "", true},
		{"line-wrapped", `{"v":"` + b64(phB64)[:20] + `\n` + b64(phB64)[20:] + `"}`, []string{"/v"}, "", true},
		{"duplicate key", `{"v":"` + b64(phB64) + `","V":"x"}`, []string{"/v"}, "", true},
		{"escaped slash", `{"v":"` + strings.Replace(b64(phB64+"\xff\xff"), "/", `\/`, 1) + `"}`, []string{"/v"}, "", true},
		{"wrong crc32c", `{"payload":{"data":"` + b64(phB64) + `","dataCrc32c":"12345"}}`, []string{"/payload/data"}, "", true},
		{"two crc32c", `{"payload":{"data":"` + b64(phB64) + `","dataCrc32c":"` + crcS(phB64) + `","data_crc32c":"` + crcS(phB64) + `"}}`, []string{"/payload/data"}, "", true},
		{"crc32c not decimal", `{"payload":{"data":"` + b64(phB64) + `","dataCrc32c":"0x1"}}`, []string{"/payload/data"}, "", true},
		{"not JSON", `{"v":"` + b64(phB64) + `"`, []string{"/v"}, "", false},
	}
	for _, tt := range tests {
		sites, err := findJSONBase64([]byte(tt.body), tt.ptrs, "B64_KEY", phB64)
		var rf *refusal
		if tt.refused != errors.As(err, &rf) {
			t.Errorf("%s: err %v, want refused %v", tt.name, err, tt.refused)
			continue
		}
		if rf != nil && (!strings.Contains(rf.reason, "B64_KEY") || strings.Contains(rf.reason, phB64)) {
			t.Errorf("%s: reason %q", tt.name, rf.reason)
		}
		got := spliceB64(tt.body, sites, realB64)
		if want := tt.want; want == "" && got != tt.body || want != "" && got != want {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, got, want)
		}
	}
	// The URL alphabet (told by a - or _), written back in it; a value
	// that fits both alphabets is taken as the standard one.
	const phTilde = "bk-proxymanaged~~~B64KEY0000000000" // ~~~ is fn5+ (fn5- in the URL alphabet)
	for in, want := range map[string]string{url([]byte(phTilde)): `{"v":"-_8="}`, b64(phTilde): `{"v":"+/8="}`} {
		body := `{"v":"` + in + `"}`
		if sites, _ := findJSONBase64([]byte(body), []string{"/v"}, "B64_KEY", phTilde); spliceB64(body, sites, "\xfb\xff") != want {
			t.Errorf("%s: %s, want %s", in, spliceB64(body, sites, "\xfb\xff"), want)
		}
	}
}

func TestBase64Pairs(t *testing.T) {
	for _, v := range []string{"abc", "abcd", "abcde"} { // every padding
		for _, nl := range []string{"", "\n"} {
			for _, enc := range b64Encodings {
				// Where forms of v coincide (no padding needed), the
				// placeholder's may come back padded: it decodes the same.
				got := scrubString("x"+enc.EncodeToString([]byte(v+nl))+"y", base64Pairs(v, phB64))
				dec, ok := strings.CutPrefix(got, "x")
				dec, ok2 := strings.CutSuffix(dec, "y")
				b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(dec), "="))
				if !ok || !ok2 || err != nil || string(b) != phB64+nl {
					t.Errorf("%q%q: %s", v, nl, got)
				}
			}
		}
	}
}

// withBase64 adds B64_KEY: a json_base64 location on apiHost (and a
// plain one, to check the two don't mix).
func (e *testEnv) withBase64(t *testing.T) {
	t.Helper()
	if err := (store.DirStore{Dir: e.storeDir}).Set("B64_KEY", "bk-REAL+/B64value-0123456789"); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "B64_KEY", Placeholder: phB64, Hosts: []string{apiHost},
			JSONBase64: []string{"/data/token", "/payload/data"}, JSON: []string{"/stringData/token"},
		})
	})
	e.located = append(e.located, "bk-REAL+/B64value-0123456789")
}

func TestJSONBase64Swap(t *testing.T) {
	const realV = "bk-REAL+/B64value-0123456789"
	hdr := map[string]string{"Content-Type": "application/json"}
	t.Run("swapped, checksum too, and scrubbed from the echo", func(t *testing.T) {
		e := newTestEnv(t)
		e.withBase64(t)
		body := `{"payload":{"data":"` + b64(phB64+"\n") + `","dataCrc32c":"` + crcS(phB64+"\n") + `"}}`
		code, out := e.status("POST", "https://"+apiHost+"/echo", hdr, body)
		s := e.allSeen()[0]
		if want := `{"payload":{"data":"` + b64(realV+"\n") + `","dataCrc32c":"` + crcS(realV+"\n") + `"}}`; code != 200 || s.body != want {
			t.Fatalf("status %d, server got %s", code, s.body)
		}
		if strings.Contains(out, b64(realV+"\n")) || !strings.Contains(out, b64(phB64+"\n")) {
			t.Errorf("echo not scrubbed: %s", out)
		}
	})
	t.Run("AWS's JSON protocol is JSON", func(t *testing.T) {
		e := newTestEnv(t)
		e.withBase64(t)
		e.status("POST", "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/x-amz-json-1.1"}, `{"data":{"token":"`+b64(phB64)+`"}}`)
		if s := e.allSeen()[0]; s.body != `{"data":{"token":"`+b64(realV)+`"}}` {
			t.Errorf("server got %s", s.body)
		}
	})
	t.Run("a placeholder inside a value is refused, nothing sent", func(t *testing.T) {
		e := newTestEnv(t)
		e.withBase64(t)
		code, out := e.status("POST", "https://"+apiHost+"/t", hdr, `{"data":{"token":"`+b64("export X="+phB64)+`"}}`)
		if code != http.StatusForbidden || len(e.allSeen()) != 0 || !strings.Contains(out, "B64_KEY") || !strings.Contains(out, "base64") {
			t.Errorf("status %d, %d sent: %s", code, len(e.allSeen()), out)
		}
	})
	t.Run("a later read from its host comes back scrubbed", func(t *testing.T) {
		e := newTestEnv(t)
		e.withBase64(t)
		// No placeholder sent: the API hands back what it stored.
		_, out := e.status("POST", "https://"+apiHost+"/echo", hdr, `{"stored":"`+b64(realV)+`"}`)
		if strings.Contains(out, b64(realV)) || !strings.Contains(out, b64(phB64)) {
			t.Errorf("not scrubbed: %s", out)
		}
	})
	t.Run("not granted to the sandbox: refused", func(t *testing.T) {
		e := newTestEnv(t)
		e.withBase64(t)
		e.editConfig(t, func(c *Config) {
			for i := range c.Secrets {
				if c.Secrets[i].Name == "B64_KEY" {
					c.Secrets[i].SandboxOnly = true
				}
			}
		})
		code, _ := e.status("POST", "https://"+apiHost+"/t", hdr, `{"data":{"token":"`+b64(phB64)+`"}}`)
		if s := e.allSeen(); code == 200 && len(s) > 0 && strings.Contains(s[0].body, b64(realV)) {
			t.Error("a sandbox-only value went out for the host")
		}
	})
}

// A body swap on a SigV4 request (KMS Encrypt's Plaintext): the client
// signs what it sends, the server verifies the proxy's signature over
// what it gets, whatever payload hash the client declared.
func TestJSONBase64SigV4(t *testing.T) {
	const realV = "bk-REAL+/B64value-0123456789"
	e := newTestEnv(t)
	e.withSigV4(t, "")
	e.withBase64(t)
	e.editConfig(t, func(c *Config) {
		for i := range c.Secrets {
			if c.Secrets[i].Name == "B64_KEY" {
				c.Secrets[i].JSONBase64 = append(c.Secrets[i].JSONBase64, "/Plaintext")
			}
		}
	})
	body := `{"KeyId":"alias/x","Plaintext":"` + b64(phB64) + `"}`
	sent := len(`{"KeyId":"alias/x","Plaintext":"` + b64(realV) + `"}`)
	req := func(payload string, signed ...string) *http.Request {
		r, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-amz-json-1.1")
		r.Header.Set("X-Amz-Target", "TrentService.Encrypt")
		r.Header.Set("X-Amz-Security-Token", awsTokenPh)
		clientSign(t, r, "kms", payload, false, append([]string{"content-type", "x-amz-date", "x-amz-security-token", "x-amz-target"}, signed...)...)
		return r
	}
	for name, r := range map[string]*http.Request{
		"undeclared":         req("!", "content-length"),
		"declared":           req(sha256Hex([]byte(body)), "x-amz-content-sha256", "content-length"),
		"unsigned (S3 only)": req(payloadUnsigned, "x-amz-content-sha256"),
	} {
		code, out := e.sendStatus(t, r)
		if code != 200 || !strings.Contains(out, "<Body>"+strconv.Itoa(sent)+"<") {
			t.Errorf("%s: status %d: %s", name, code, out)
		}
	}
	// A declared hash of another body: the proxy won't sign the swap.
	r := req(sha256Hex([]byte("other")), "x-amz-content-sha256")
	if code, out := e.sendStatus(t, r); code != http.StatusForbidden || !strings.Contains(out, "x-amz-content-sha256") {
		t.Errorf("a declared hash of another body: status %d: %s", code, out)
	}
}

// Every escaped form of a value's base64 scrubs back to the
// placeholder's in the same form, at every padding length.
func TestBase64PairsEscaped(t *testing.T) {
	unesc := strings.NewReplacer(`\/`, "/", `\u002b`, "+", `\u002B`, "+", `\u003d`, "=", `\u003D`, "=")
	for _, v := range []string{"???>>>", "???>>>?", "???>>>??"} { // base64 with + and /, padded by 0, 2 and 1
		pairs := base64Pairs(v, phB64)
		for _, nl := range []string{"", "\n"} {
			for _, enc := range b64Encodings {
				for i, esc := range b64Escapes {
					form := esc(enc.EncodeToString([]byte(v + nl)))
					got := scrubString("x"+form+"y", pairs)
					if strings.Contains(got, form) {
						t.Errorf("%q%q enc %d escape %d: %s not scrubbed", v, nl, slices.Index(b64Encodings, enc), i, form)
						continue
					}
					dec, err := url.PathUnescape(unesc.Replace(strings.TrimSuffix(strings.TrimPrefix(got, "x"), "y")))
					b, err2 := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(dec), "="))
					if err != nil || err2 != nil || string(b) != phB64+nl {
						t.Errorf("%q%q enc %d escape %d: %s", v, nl, slices.Index(b64Encodings, enc), i, got)
					}
				}
			}
		}
	}
	// The forms named in full: PHP, percent-encoding, .NET, Gson.
	all := append(base64Pairs("???>>>", phB64), base64Pairs("???>>>?", phB64)...)
	for _, f := range []string{`Pz8\/Pj4+`, "Pz8%2FPj4%2B", "Pz8%2fPj4%2b", `Pz8/Pj4\u002b`, `Pz8/Pj4\u002B`, `Pz8/Pj4+Pw\u003d\u003d`, "Pz8%2FPj4%2BPw%3D%3D"} {
		if !slices.ContainsFunc(all, func(p pair) bool { return p.old == f }) {
			t.Errorf("no pair for %s", f)
		}
	}
}

// kubeHost answers a Secret's create as the apiserver does for a JSON
// client: stringData moved into data, base64; a value sent in X-Tok is
// stored the same way.
const kubeHost = "kube.proxytest.invalid"

func (e *testEnv) withFakeKube(t *testing.T, s Secret, realV string) {
	t.Helper()
	e.altUpstream(t, kubeHost, multiLeaf(t, e.upCA, []string{kubeHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			StringData map[string]string `json:"stringData"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		v := in.StringData["token"]
		if h := r.Header.Get("X-Tok"); h != "" {
			v = h
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"kind":"Secret","data":{"token":%q}}`, b64(v))
	}))
	e.bound[kubeHost] = true
	e.store(t, s.Name, realV)
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, s) })
}

// A value the request swapped comes back base64 in the answer (the
// apiserver's create of a stringData Secret): scrubbed, whatever
// location it went in.
func TestStoredBytesSwappedScrubbed(t *testing.T) {
	const realV = "kt-REAL+/value?-0123456789"
	for name, s := range map[string]Secret{
		"json_base64 and stringData": {JSONBase64: []string{"/data/token"}, JSON: []string{"/stringData/token"}, Headers: []string{"X-Tok"}},
		"stringData alone":           {JSON: []string{"/stringData/token"}, Headers: []string{"X-Tok"}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			s.Name, s.Placeholder, s.Hosts = "KUBE_TOK", "kt-proxymanagedKUBETOK0000000000", []string{kubeHost}
			e.withFakeKube(t, s, realV)
			for how, req := range map[string][2]string{
				"stringData": {"", `{"stringData":{"token":"` + s.Placeholder + `"}}`},
				"header":     {s.Placeholder, `{}`},
			} {
				hdr := map[string]string{"Content-Type": "application/json"}
				if req[0] != "" {
					hdr["X-Tok"] = req[0]
				}
				code, out := e.status("POST", "https://"+kubeHost+"/api/v1/namespaces/default/secrets", hdr, req[1])
				if code != 200 || strings.Contains(out, b64(realV)) || !strings.Contains(out, b64(s.Placeholder)) {
					t.Errorf("%s: %d %s", how, code, out)
				}
			}
		})
	}
}

// An issued_by store's value with a json_base64 location is stored
// bytes like any other: a later read reads as its placeholder.
func TestStoredBytesIssuedStore(t *testing.T) {
	const realV = "is-REAL+/issued-0123456789"
	e := newTestEnv(t)
	e.withFakeKube(t, Secret{
		Name: "ISSUED", Placeholder: "is-proxymanagedISSUED00000000000", Hosts: []string{kubeHost}, JSONBase64: []string{"/data/token"},
		IssuedBy: &IssuedBy{URL: "https://" + apiHost + "/keys", Method: "POST", Store: true, JSON: []string{"/key"}},
	}, realV)
	code, out := e.status("POST", "https://"+kubeHost+"/x", map[string]string{"X-Tok": realV}, "")
	if code != 200 || strings.Contains(out, b64(realV)) {
		t.Errorf("%d %s", code, out)
	}
}

// A store that can't say what it holds (locked, unreadable): the answer
// can't be scrubbed, so nothing is sent.
func TestStoredBytesStoreUnreadable(t *testing.T) {
	e := newTestEnv(t)
	e.withBase64(t)
	dir := filepath.Join(e.storeDir, "B64_KEY")
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil { // read: "is a directory"
		t.Fatal(err)
	}
	code, out := e.status("GET", "https://"+apiHost+"/x", map[string]string{"Authorization": "Bearer " + ph}, "")
	if code != http.StatusServiceUnavailable || len(e.allSeen()) != 0 || !strings.Contains(out, "secret-proxy check B64_KEY") {
		t.Errorf("%d, %d sent: %s", code, len(e.allSeen()), out)
	}
	// Nothing stored at all is no error: there is nothing to scrub.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.status("GET", "https://"+apiHost+"/x", map[string]string{"Authorization": "Bearer " + ph}, ""); code != 200 {
		t.Errorf("nothing stored: %d", code)
	}
}

// A SigV4 body swap in a body the proxy now reads: past bodyCap (held in a
// slot), and coded (sent on decoded, so the proxy signs the decoded
// bytes; a client that signed content-encoding is refused, as the
// header won't be there).
func TestJSONBase64SigV4Bodies(t *testing.T) {
	const realV = "bk-REAL+/B64value-0123456789"
	e := newTestEnv(t)
	e.withSigV4(t, "")
	e.withBase64(t)
	e.editConfig(t, func(c *Config) {
		for i := range c.Secrets {
			if c.Secrets[i].Name == "B64_KEY" {
				c.Secrets[i].JSONBase64 = append(c.Secrets[i].JSONBase64, "/Plaintext")
			}
		}
	})
	pad := strings.Repeat("p", 1<<20+1000)
	big := `{"Pad":"` + pad + `","Plaintext":"` + b64(phB64) + `"}`
	bigSent := len(`{"Pad":"` + pad + `","Plaintext":"` + b64(realV) + `"}`)
	small := `{"KeyId":"alias/x","Plaintext":"` + b64(phB64) + `"}`
	smallSent := len(`{"KeyId":"alias/x","Plaintext":"` + b64(realV) + `"}`)
	req := func(body []byte, enc string, signed ...string) *http.Request {
		r, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/x-amz-json-1.1")
		r.Header.Set("X-Amz-Target", "TrentService.Encrypt")
		r.Header.Set("X-Amz-Security-Token", awsTokenPh)
		if enc != "" {
			r.Header.Set("Content-Encoding", enc)
		}
		clientSign(t, r, "kms", sha256Hex(body), false, append([]string{"content-type", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token", "x-amz-target"}, signed...)...)
		return r
	}
	if code, out := e.sendStatus(t, req([]byte(big), "")); code != 200 || !strings.Contains(out, "<Body>"+strconv.Itoa(bigSent)+"<") {
		t.Errorf("past bodyCap: status %d: %.300s", code, out)
	}
	for _, enc := range []string{"gzip", "br", "zstd"} {
		var coded bytes.Buffer
		w := encoderFor(t, enc, &coded)
		if _, err := w.Write([]byte(small)); err != nil || w.Close() != nil {
			t.Fatal(enc, err)
		}
		if code, out := e.sendStatus(t, req(coded.Bytes(), enc)); code != 200 || !strings.Contains(out, "<Body>"+strconv.Itoa(smallSent)+"<") {
			t.Errorf("%s: status %d: %s", enc, code, out)
		}
		if code, out := e.sendStatus(t, req(coded.Bytes(), enc, "content-encoding")); code != http.StatusForbidden || !strings.Contains(out, "content-encoding") {
			t.Errorf("%s, content-encoding signed: status %d: %s", enc, code, out)
		}
	}
}

// json_base64 reads JSON bodies only: a multipart text field holding the
// placeholder's base64 goes out as it came (multipart is read for form
// fields).
func TestJSONBase64NotInMultipart(t *testing.T) {
	e := newTestEnv(t)
	e.withBase64(t)
	body := "--xYz\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n" + b64(phB64) + "\r\n--xYz--\r\n"
	code, _ := e.status("POST", "https://"+apiHost+"/echo", map[string]string{"Content-Type": "multipart/form-data; boundary=xYz"}, body)
	if s := e.allSeen(); code != 200 || len(s) != 1 || s[0].body != body {
		t.Errorf("status %d, sent %v", code, s)
	}
}

// json_base64 reads a body held in memory: one spooled to disk (past
// bodyMax) goes out with its base64 placeholder as it came, while its
// json location is still swapped (findJSON streams the file).
func TestJSONBase64Spooled(t *testing.T) {
	spoolSmall(t)
	sf := watchSpool(t)
	e := newTestEnv(t)
	e.withBase64(t)
	pad := strings.Repeat("0123456789abcdef", 600)
	body := `{"pad":"` + pad + `","data":{"token":"` + b64(phB64) + `"},"stringData":{"token":"` + phB64 + `"}}`
	want := strings.Replace(body, `"`+phB64+`"`, `"bk-REAL+/B64value-0123456789"`, 1)
	code, _ := e.status("POST", "https://"+apiHost+"/echo", map[string]string{"Content-Type": "application/json"}, body)
	if s := e.allSeen(); code != 200 || len(s) != 1 || s[0].body != want {
		t.Errorf("status %d, %d sent; want the json location swapped, the json_base64 one as it came", code, len(s))
	}
	if len(sf.files) == 0 {
		t.Error("nothing was spooled")
	}
	waitSpool(t, e)
}

// A SigV4 body swap in a body spooled to disk is refused before its file
// is read into memory to check the client's hash.
func TestSigV4SwapSpooled(t *testing.T) {
	spoolSmall(t)
	e := newTestEnv(t)
	e.withSigV4(t, "")
	e.withBase64(t)
	body := []byte(`{"Pad":"` + strings.Repeat("p", 8<<10) + `","stringData":{"token":"` + phB64 + `"}}`)
	r, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/x-amz-json-1.1")
	r.Header.Set("X-Amz-Target", "TrentService.Encrypt")
	r.Header.Set("X-Amz-Security-Token", awsTokenPh)
	clientSign(t, r, "kms", sha256Hex(body), false, "content-type", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token", "x-amz-target")
	if code, out := e.sendStatus(t, r); code != http.StatusForbidden || !strings.Contains(out, "spooled") {
		t.Errorf("status %d: %.300s", code, out)
	}
	waitSpool(t, e)
}
