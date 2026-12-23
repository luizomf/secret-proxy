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
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// azureDevKey is Azurite's published development key (devstoreaccount1).
const azureDevKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

// resignAt sets the signers' clock for a test.
func resignAt(t *testing.T, now time.Time) {
	t.Helper()
	old := resignNow
	resignNow = func() time.Time { return now }
	t.Cleanup(func() { resignNow = old })
}

// planRaw plans r (raw HTTP/1.1) toward its Host on 443 for c's signers.
func planRaw(t *testing.T, c *Config, raw string) (resignJob, *http.Request, error) {
	t.Helper()
	r, err := http.ReadRequest(bufioReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := planResign(httptest.NewRecorder(), c, nil, r.Host, "443", true, false, nil, nil, r)
	return j, r, err
}

// resignOut is r as the reverse proxy sends it on.
func resignOut(r *http.Request) *http.Request {
	out := r.Clone(r.Context())
	out.URL.Scheme, out.URL.Host, out.Host = "https", r.Host, ""
	return out
}

// TestAzureSDKVectors: requests Microsoft's Python SDKs signed
// (azure-storage-blob 12.31.1, azure-data-tables 12.7.0) with Azurite's
// published key verify, in their form, and sign again to the same
// signature: the proxy's string-to-sign is the SDK's (metadata headers
// in the service's word-sort order, an encoded path, a query list, a
// zero Content-Length signed empty, the Table form).
func TestAzureSDKVectors(t *testing.T) {
	c := &Config{Secrets: []Secret{{Name: "AZ", Placeholder: azureDevKey, Hosts: []string{"acct.blob.core.windows.net:443"}, Azure: &Azure{Account: "devstoreaccount1"}}}}
	resignAt(t, time.Date(2026, 12, 21, 10, 1, 0, 0, time.UTC))
	const date = "x-ms-date: Mon, 21 Dec 2026 10:00:00 GMT\r\n"
	host := "Host: acct.blob.core.windows.net\r\n"
	tests := []struct {
		name, raw, sig string
		form           int
	}{
		{"put block", "PUT /devstoreaccount1/cont/dir/a%20b.txt?comp=block&blockid=QUJD&timeout=30 HTTP/1.1\r\n" + host + date +
			"x-ms-version: 2026-02-06\r\nx-ms-blob-type: BlockBlob\r\nx-ms-meta-a-b: 1\r\nx-ms-meta-ab: 2\r\nx-ms-client-request-id: r1\r\n" +
			"Content-Type: application/octet-stream\r\nContent-Length: 11\r\nContent-MD5: XrY7u+Ae7tCTyyK7j1rNww==\r\n" +
			"Authorization: SharedKey devstoreaccount1:xQJrhDEftz27UX5xWGasZIy5qQHZhqZRY9bzlGIuZTM=\r\n\r\nhello world", "xQJrhDEftz27UX5xWGasZIy5qQHZhqZRY9bzlGIuZTM=", azBlob},
		{"list containers", "GET /devstoreaccount1?comp=list&prefix=Ab&include=metadata HTTP/1.1\r\n" + host + date + "x-ms-version: 2026-02-06\r\n" +
			"Authorization: SharedKey devstoreaccount1:lj89ucnS+bUh4VhW5Mct4Y/9UyMMtaVs4A0VhNJDous=\r\n\r\n", "lj89ucnS+bUh4VhW5Mct4Y/9UyMMtaVs4A0VhNJDous=", azBlob},
		{"create container", "PUT /devstoreaccount1/cont?restype=container HTTP/1.1\r\n" + host + date + "x-ms-version: 2026-02-06\r\nContent-Length: 0\r\n" +
			"Authorization: SharedKey devstoreaccount1:nuHezjyOnvUYllHQHWvOMup6eAGSj8NGNTgX6Z7ZUQk=\r\n\r\n", "nuHezjyOnvUYllHQHWvOMup6eAGSj8NGNTgX6Z7ZUQk=", azBlob},
		{"table insert", "POST /devstoreaccount1/Tables HTTP/1.1\r\n" + host + date + "x-ms-version: 2019-02-02\r\nContent-Type: application/json;odata=nometadata\r\n" +
			"Accept: application/json\r\nDataServiceVersion: 3.0\r\nContent-Length: 22\r\n" +
			"Authorization: SharedKey devstoreaccount1:nqwSoy3bHSLTT9TK4t7jarL66Ptl74tewQl9Alxe1HM=\r\n\r\n{\"TableName\":\"mytab\"}\n", "nqwSoy3bHSLTT9TK4t7jarL66Ptl74tewQl9Alxe1HM=", azTable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j, r, err := planRaw(t, c, tt.raw)
			if err != nil || j == nil {
				t.Fatalf("the SDK's signature refused: %v", err)
			}
			if aj, ok := j.(*azureJob); !ok || aj.form != tt.form {
				t.Errorf("form %+v, want %d", j, tt.form)
			}
			out := resignOut(r)
			if err := j.sign(out, azureDevKey, nil); err != nil {
				t.Fatal(err)
			}
			if got := out.Header.Get("Authorization"); got != "SharedKey devstoreaccount1:"+tt.sig {
				t.Errorf("signed again with the same key: %s", got)
			}
			other := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 64)))
			if err := j.sign(resignOut(r), other, nil); err != nil || j.pairs()[0].old == tt.sig || j.pairs()[0].new != tt.sig {
				t.Errorf("another key: %v %v", err, j.pairs())
			}
			bad := strings.Replace(tt.raw, tt.sig, base64.StdEncoding.EncodeToString(make([]byte, 32)), 1)
			if _, _, err := planRaw(t, c, bad); err == nil || !strings.Contains(err.Error(), "AZ: sign with the placeholder") {
				t.Errorf("a wrong signature: %v", err)
			}
		})
	}
	// Another account's request is the client's own: it goes as it came.
	if j, _, err := planRaw(t, c, strings.Replace(tests[1].raw, "SharedKey devstoreaccount1:", "SharedKey otheraccount:", 1)); j != nil || err != nil {
		t.Errorf("another account: %v %v", j, err)
	}
	// A date off the clock is refused, saying so.
	resignAt(t, time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC))
	if _, _, err := planRaw(t, c, tests[1].raw); err == nil || !strings.Contains(err.Error(), "15 minutes off") {
		t.Errorf("a stale date: %v", err)
	}
}

// TestAzureHeaderOrder: the service's word sort, as the SDKs carry it
// (pairs in the order azure-storage-blob's sort puts them): hyphens
// count only to break ties.
func TestAzureHeaderOrder(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"x-ms-meta-ab", "x-ms-meta-a-b"},
		{"x-ms-blob-type", "x-ms-client-request-id"},
		{"x-ms-date", "x-ms-version"},
		{"x-ms-meta-a", "x-ms-meta-a-b"},
	} {
		if azureCompare(tc.a, tc.b) >= 0 || azureCompare(tc.b, tc.a) <= 0 {
			t.Errorf("%s should sort before %s", tc.a, tc.b)
		}
	}
}

// TestHMACDocVectors: the examples Binance's and GitHub's docs publish
// verify, and sign again to the same signature.
func TestHMACDocVectors(t *testing.T) {
	resignAt(t, time.UnixMilli(1499827319559))
	binance := Secret{
		Name: "BN", Placeholder: "NhqPtmdSJYdKjVHjA7PZj4Mge3R5YNiP1e3UZjInClVN65XAbvqqM6A7H5fATj0j", Hosts: []string{"api.binance.com:443"},
		HMAC: &HMAC{Param: "signature", Message: "{query}{body}", Timestamp: "param:timestamp"},
	}
	github := Secret{
		Name: "GH", Placeholder: "It's a Secret to Everybody", Hosts: []string{"hooks.example.com:443"},
		HMAC: &HMAC{Header: "X-Hub-Signature-256", Prefix: "sha256=", Message: "{body}"},
	}
	c := &Config{Secrets: []Secret{binance, github}}
	const bq = "symbol=LTCBTC&side=BUY&type=LIMIT&timeInForce=GTC&quantity=1&price=0.1&recvWindow=5000&timestamp=1499827319559"
	const bsig = "c8db56825ae71d6d79447849e617115f4a920fa2acdcab2b053c4b2838bd6b71"
	tests := []struct{ name, raw, real, want string }{
		{"binance query", "POST /api/v3/order?" + bq + "&signature=" + bsig + " HTTP/1.1\r\nHost: api.binance.com\r\nContent-Length: 0\r\n\r\n", binance.Placeholder, "signature=" + bsig},
		{"binance body", "POST /api/v3/order?signature=" + bsig + " HTTP/1.1\r\nHost: api.binance.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
			strconv.Itoa(len(bq)) + "\r\n\r\n" + bq, binance.Placeholder, "signature=" + bsig},
		// python-binance's POST: everything in the body, the signature last.
		{"binance signature in the body", "POST /api/v3/order HTTP/1.1\r\nHost: api.binance.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " +
			strconv.Itoa(len(bq+"&signature="+bsig)) + "\r\n\r\n" + bq + "&signature=" + bsig, binance.Placeholder, "signature=" + bsig},
		{
			"github webhook", "POST /hook HTTP/1.1\r\nHost: hooks.example.com\r\nX-Hub-Signature-256: sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17\r\nContent-Length: 13\r\n\r\nHello, World!",
			github.Placeholder, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j, r, err := planRaw(t, c, tt.raw)
			if err != nil || j == nil {
				t.Fatalf("the docs' example refused: %v", err)
			}
			out := resignOut(r)
			if err := j.sign(out, tt.real, nil); err != nil {
				t.Fatal(err)
			}
			var sent []byte
			if out.Body != nil {
				sent, _ = io.ReadAll(out.Body)
			}
			if !strings.Contains(out.URL.RawQuery+out.Header.Get("X-Hub-Signature-256")+string(sent), tt.want) {
				t.Errorf("signed again with the same key: %q %q %q", out.URL.RawQuery, out.Header, sent)
			}
		})
	}
	// The docs' timestamp, an hour later, is refused.
	resignAt(t, time.UnixMilli(1499827319559).Add(time.Hour))
	if _, _, err := planRaw(t, c, tests[0].raw); err == nil || !strings.Contains(err.Error(), "15 minutes off") {
		t.Errorf("stale: %v", err)
	}
}

// ociSigned signs a request the way OCI's SDK does, with key.
func ociSigned(t *testing.T, key *rsa.PrivateKey, keyID, method, target, headers string, extra map[string]string) string {
	t.Helper()
	h := http.Header{}
	h.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	for k, v := range extra {
		h.Set(k, v)
	}
	str, ok := ociSigningString(strings.Fields(headers), method, target, "oci.example.com", h, 0)
	if !ok {
		t.Fatal("a header to sign is missing")
	}
	sum := sha256.Sum256([]byte(str))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	var b strings.Builder
	b.WriteString(method + " " + target + " HTTP/1.1\r\nHost: oci.example.com\r\n")
	for k := range h {
		b.WriteString(k + ": " + h.Get(k) + "\r\n")
	}
	b.WriteString(`Authorization: Signature algorithm="rsa-sha256",headers="` + headers + `",keyId="` + keyID + `",signature="` + base64.StdEncoding.EncodeToString(sig) + `",version="1"` + "\r\n\r\n")
	return b.String()
}

// TestOCISign: a request the placeholder key signed verifies, and leaves
// signed by the real key (which the server checks with its public key),
// the keyId's fingerprint the real key's; what the proxy can't sign
// again as it is gets refused by name.
func TestOCISign(t *testing.T) {
	ph, _ := rsa.GenerateKey(rand.Reader, 2048)
	realKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	phDER, _ := x509.MarshalPKCS8PrivateKey(ph)
	s := Secret{Name: "OCI_KEY", Placeholder: base64.StdEncoding.EncodeToString(phDER), Hosts: []string{"oci.example.com:443"}, OCI: &OCI{}}
	if err := s.validateOCI(); err != nil {
		t.Fatal(err)
	}
	c := &Config{Secrets: []Secret{s}}
	stored, err := ociKeyValue(string(pemOf(t, realKey)))
	if err != nil {
		t.Fatal(err)
	}
	keyID := "ocid1.tenancy.oc1..t/ocid1.user.oc1..u/" + ociFingerprint(ph)
	j, r, err := planRaw(t, c, ociSigned(t, ph, keyID, "GET", "/n/?x=1", "date (request-target) host", nil))
	if err != nil || j == nil {
		t.Fatalf("placeholder-signed: %v", err)
	}
	out := resignOut(r)
	if err := j.sign(out, stored, nil); err != nil {
		t.Fatal(err)
	}
	ps, _ := parseCavage(out.Header.Get("Authorization"))
	if got := cavageGet(ps, "keyId"); got != "ocid1.tenancy.oc1..t/ocid1.user.oc1..u/"+ociFingerprint(realKey) {
		t.Errorf("keyId %s", got)
	}
	str, _ := ociSigningString([]string{"date", "(request-target)", "host"}, "GET", "/n/?x=1", "oci.example.com", out.Header, 0)
	sum := sha256.Sum256([]byte(str))
	sig, _ := base64.StdEncoding.DecodeString(cavageGet(ps, "signature"))
	if err := rsa.VerifyPKCS1v15(&realKey.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Errorf("the realKey key's signature doesn't verify: %v", err)
	}
	for _, tc := range []struct {
		name, headers, why string
		extra              map[string]string
	}{
		{"no date", "(request-target) host", "covers no date", nil},
		{"a hop-by-hop header", "date (request-target) host te", "doesn't reach the server as sent", map[string]string{"TE": "trailers"}},
		{"a pseudo-header", "date (request-target) host", "doesn't sign", nil},
	} {
		raw := ociSigned(t, ph, keyID, "GET", "/n/", tc.headers, tc.extra)
		if tc.name == "a pseudo-header" {
			raw = strings.Replace(raw, `host",`, `host (created)",`, 1)
		}
		if _, _, err := planRaw(t, c, raw); err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	// Signed by another key: refused, saying so.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, _, err := planRaw(t, c, ociSigned(t, other, keyID, "GET", "/n/", "date (request-target) host", nil)); err == nil || !strings.Contains(err.Error(), "OCI_KEY: sign with the key") {
		t.Errorf("another key: %v", err)
	}
}

func pemOf(t *testing.T, k *rsa.PrivateKey) []byte {
	t.Helper()
	return []byte("-----BEGIN RSA PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(k)) + "\n-----END RSA PRIVATE KEY-----\n")
}

// TestSignerConfig: what a signing binding refuses at load, saying why.
func TestSignerConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    Secret
		why  string
	}{
		{"azure placeholder not base64", Secret{Placeholder: "proxymanaged-not-base64!!", Azure: &Azure{Account: "acct"}}, "is base64"},
		{"azure bad account", Secret{Placeholder: azureDevKey, Azure: &Azure{Account: "Bad_Account"}}, "account"},
		{"azure with a header", Secret{Placeholder: azureDevKey, Azure: &Azure{Account: "acct"}, Headers: []string{"Authorization"}}, "no other location"},
		{"oci placeholder not a key", Secret{Placeholder: "proxymanagedOCIKEY0000000", OCI: &OCI{}}, "RSA private key in one line"},
		{"hmac no location", Secret{Placeholder: "proxymanagedHMAC00000000", HMAC: &HMAC{Message: "{body}"}}, "header or param"},
		{"hmac unknown field", Secret{Placeholder: "proxymanagedHMAC00000000", HMAC: &HMAC{Header: "X-Sig", Message: "{bdy}"}}, "unknown field {bdy}"},
		{"hmac signs its own header", Secret{Placeholder: "proxymanagedHMAC00000000", HMAC: &HMAC{Header: "X-Sig", Message: "{header:x-sig}{body}"}}, "own header"},
		{"hmac timestamp not covered", Secret{Placeholder: "proxymanagedHMAC00000000", HMAC: &HMAC{Header: "X-Sig", Message: "{body}", Timestamp: "header:X-Ts"}}, "must cover it"},
		{"hmac base64 key, placeholder not", Secret{Placeholder: "proxymanaged-HMAC-0000!", HMAC: &HMAC{Header: "X-Sig", Message: "{body}", Key: "base64"}}, "base64 key"},
		{"ntlm without username", Secret{Placeholder: "nt-proxymanagedNTLM0000000", NTLM: &NTLM{}}, "needs username"},
		{"ntlm user with a domain", Secret{Placeholder: "nt-proxymanagedNTLM0000000", NTLM: &NTLM{Username: `RIG\u`}}, "without its domain"},
		{"ntlm and hmac", Secret{Placeholder: "nt-proxymanagedNTLM0000000", NTLM: &NTLM{Username: "u"}, HMAC: &HMAC{Header: "X-Sig", Message: "{body}"}}, "one per secret"},
	} {
		s := tc.s
		var err error
		for _, v := range []func() error{s.validateAzure, s.validateOCI, s.validateHMAC, s.validateNTLM} {
			if err == nil {
				err = v()
			}
		}
		if err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// TestSignersThroughProxy: through the proxy, the upstream gets the
// signature the real key makes over what it receives (a body swap
// included, for an HMAC over the body), and an echo of it reads as the
// client's own; a Shared Key request with a body swap is refused.
func TestSignersThroughProxy(t *testing.T) {
	e := newTestEnv(t)
	realKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("R", 64)))
	e.store(t, "AZ_KEY", realKey)
	e.store(t, "HOOK", "hk-REALSECRET-hook-00000000000000")
	e.store(t, "BODY_TOKEN", "bt-REALSECRET-token-0000000000000")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "AZ_KEY", Placeholder: azureDevKey, Hosts: []string{apiHost}, Azure: &Azure{Account: "acct"}},
			Secret{Name: "HOOK", Placeholder: "hk-proxymanagedHOOK0000000000000", Hosts: []string{apiHost}, HMAC: &HMAC{Header: "X-Sig", Prefix: "v1=", Message: "{method} {uri}\n{body}"}},
			Secret{Name: "BODY_TOKEN", Placeholder: "bt-proxymanagedBODYTOKEN000000000", Hosts: []string{apiHost}, JSON: []string{"/token"}},
		)
	})
	date := time.Now().UTC().Format(http.TimeFormat)
	azSignAs := func(method, key string, h http.Header, path string, n int64) string {
		k, _ := base64.StdEncoding.DecodeString(key)
		sts, _ := azureStringToSign(azBlob, "acct", method, path, "comp=list", h, n)
		return azureSign(k, sts)
	}
	azSign := func(key string, h http.Header, path string) string { return azSignAs("GET", key, h, path, 0) }
	h := http.Header{"X-Ms-Date": {date}, "X-Ms-Version": {"2026-02-06"}}
	client := azSign(azureDevKey, h, "/c")
	code, hdr, body := doClosed(e, http.MethodGet, "https://"+apiHost+"/c?comp=list", map[string]string{"X-Ms-Date": date, "X-Ms-Version": "2026-02-06", "Authorization": "SharedKey acct:" + client}, "")
	seen := e.allSeen()
	if code != http.StatusOK || len(seen) == 0 || seen[len(seen)-1].auth != "SharedKey acct:"+azSign(realKey, h, "/c") {
		t.Fatalf("azure: %d %+v", code, seen)
	}
	if !strings.Contains(body, "auth=SharedKey acct:"+client) || hdr.Get("X-Echo-Auth") != "SharedKey acct:"+client {
		t.Errorf("the echo of the proxy's signature didn't read as the client's: %q %q", hdr.Get("X-Echo-Auth"), body)
	}
	// HMAC over the body, with a token the json binding swaps.
	payload := `{"token":"bt-proxymanagedBODYTOKEN000000000"}`
	mac := func(key, body string) string {
		return hex.EncodeToString((&HMAC{}).mac([]byte(key), "POST /hook?a=1\n"+body))
	}
	code, _, body = doClosed(e, http.MethodPost, "https://"+apiHost+"/hook?a=1", map[string]string{"X-Sig": "v1=" + mac("hk-proxymanagedHOOK0000000000000", payload), "Content-Type": "application/json"}, payload)
	seen = e.allSeen()
	got := seen[len(seen)-1]
	if code != http.StatusOK || !strings.Contains(got.body, "bt-REALSECRET-token") || got.header.Get("X-Sig") != "v1="+mac("hk-REALSECRET-hook-00000000000000", got.body) {
		t.Fatalf("hmac: %d %q %q", code, got.body, got.header.Get("X-Sig"))
	}
	noValue(t, "hmac answer", body)
	// A Shared Key request whose body a binding would swap.
	ph := http.Header{"X-Ms-Date": {date}, "X-Ms-Version": {"2026-02-06"}, "Content-Type": {"application/json"}}
	put := azSignAs("PUT", azureDevKey, ph, "/c", int64(len(payload)))
	code, _, body = doClosed(e, http.MethodPut, "https://"+apiHost+"/c?comp=list", map[string]string{
		"X-Ms-Date": date, "X-Ms-Version": "2026-02-06", "Content-Type": "application/json",
		"Authorization": "SharedKey acct:" + put,
	}, payload)
	if code != http.StatusForbidden || !strings.Contains(body, "can't carry a body swap") {
		t.Errorf("azure with a body swap: %d %s", code, body)
	}
}

// TestNTLMPin: a connection-bound login over HTTP/1.1 pins its client
// connection to one upstream connection of its own (HTTP/1.1 only);
// over HTTP/2 or plain HTTP (no client connection to pin) it goes on a
// connection closed after it; a request that would take another shared
// transport (another client certificate), or any login token on a
// logged-in connection (a new NEGOTIATE, a stray AUTHENTICATE), gets a
// fresh one, logged out.
func TestNTLMPin(t *testing.T) {
	shared, other := &http.Transport{TLSClientConfig: &tls.Config{}}, &http.Transport{TLSClientConfig: &tls.Config{}}
	nc, done := newNTLMConn()
	defer done()
	req := func(auth string, major int) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://h/", nil)
		r.ProtoMajor = major
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		return r.WithContext(context.WithValue(r.Context(), ntlmConnKey{}, nc))
	}
	h2 := req("Negotiate abc", 2)
	pinNTLM(h2)
	if t0 := upstreamFor(h2, shared); t0 == shared || !t0.DisableKeepAlives || nc.pin {
		t.Fatal("a login over HTTP/2 went on a pooled connection, or pinned")
	}
	if upstreamFor(req("", 2), shared) != shared {
		t.Fatal("a request without a login over HTTP/2 left the shared transport")
	}
	plain := httptest.NewRequest(http.MethodGet, "http://h/", nil) // no client connection state
	plain.Header.Set("Authorization", "NTLM abc")
	if t0 := upstreamFor(plain, shared); t0 == shared || !t0.DisableKeepAlives {
		t.Fatal("a plain-HTTP login went on a pooled connection")
	}
	r := req("NTLM "+base64.StdEncoding.EncodeToString(append(append([]byte{}, ntlmSig...), 1, 0, 0, 0)), 1)
	pinNTLM(r)
	t1 := upstreamFor(r, shared)
	if t1 == shared || t1.MaxConnsPerHost != 1 || t1.TLSClientConfig.NextProtos[0] != "http/1.1" {
		t.Fatalf("not pinned to an HTTP/1.1 connection of its own: %+v", t1)
	}
	if upstreamFor(req("", 1), shared) != t1 {
		t.Error("a later request left the pinned connection")
	}
	nc.authed = "S"
	if t2 := upstreamFor(req("", 1), other); t2 == t1 || nc.authed != "" {
		t.Error("another client certificate rode the logged-in connection")
	}
	nc.authed = "S"
	pinNTLM(r) // a new NEGOTIATE
	t3 := upstreamFor(r, other)
	if nc.authed != "" || t3 == t1 {
		t.Error("a new login stayed on the logged-in connection")
	}
	nc.authed = "S"
	stray := req("NTLM "+base64.StdEncoding.EncodeToString(append(append([]byte{}, ntlmSig...), 3, 0, 0, 0)), 1)
	pinNTLM(stray) // a short AUTHENTICATE, for no account the proxy knows
	if t4 := upstreamFor(stray, other); nc.authed != "" || t4 == t3 {
		t.Error("a stray AUTHENTICATE rode the logged-in connection")
	}
}

// doClosed is e.do with the response closed (e.do has read it).
func doClosed(e *testEnv, method, rawURL string, hdr map[string]string, body string) (int, http.Header, string) {
	e.t.Helper()
	resp, b := e.do(method, rawURL, hdr, body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header, b
}
