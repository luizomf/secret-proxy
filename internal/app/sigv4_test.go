package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// AWS's published examples (the S3 SigV4 docs and the SigV4 test suite):
// the proxy's check of the client's signature must accept each, which
// pins its canonical request to AWS's, not to a reading of its own.
const (
	awsDocsKeyID  = "AKIA" + "IOSFODNN7EXAMPLE"
	awsDocsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	awsSuiteKeyID = "AKIDEXAMPLE"
	awsSuiteSecr  = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
)

func vectorConfig(host, keyID, secret string) *Config {
	return &Config{Secrets: []Secret{
		{Name: "AWS_ACCESS_KEY_ID", Placeholder: keyID, Hosts: []string{host + ":443"}, SigV4: &SigV4{SecretKey: "AWS_SECRET_ACCESS_KEY"}},
		{Name: "AWS_SECRET_ACCESS_KEY", Placeholder: secret, Hosts: []string{host + ":443"}},
	}}
}

// planVector plans r (raw HTTP/1.1, as a server reads it) toward its
// Host on 443 and returns the signing job.
func planVector(t *testing.T, c *Config, raw string) (*sigJob, *http.Request, error) {
	t.Helper()
	r, err := http.ReadRequest(bufioReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	// The proxy's clock at the example's date.
	date := r.Header.Get("X-Amz-Date") + r.URL.Query().Get("X-Amz-Date")
	if at, err := time.Parse(amzDateLayout, date); err == nil {
		old := sigv4Now
		sigv4Now = func() time.Time { return at.Add(time.Minute) }
		t.Cleanup(func() { sigv4Now = old })
	}
	swaps, err := plan(c, nil, r.Host, "443", true, r.Header, r.URL)
	if err != nil {
		return nil, r, err
	}
	j, err := planSigV4(httptest.NewRecorder(), swaps, r, nil, signBodyCap)
	return j, r, err
}

func TestSigV4Vectors(t *testing.T) {
	s3 := vectorConfig("examplebucket.s3.amazonaws.com", awsDocsKeyID, awsDocsSecret)
	suite := vectorConfig("example.amazonaws.com", awsSuiteKeyID, awsSuiteSecr)
	auth := func(scope, signed, sig string) string {
		return "Authorization: AWS4-HMAC-SHA256 Credential=" + scope + ",SignedHeaders=" + signed + ",Signature=" + sig + "\r\n"
	}
	s3Scope := awsDocsKeyID + "/20130524/us-east-1/s3/aws4_request"
	suiteScope := awsSuiteKeyID + "/20150830/us-east-1/service/aws4_request"
	tests := []struct {
		name string
		c    *Config
		raw  string
	}{
		{"s3 GET object", s3, "GET /test.txt HTTP/1.1\r\nHost: examplebucket.s3.amazonaws.com\r\n" +
			auth(s3Scope, "host;range;x-amz-content-sha256;x-amz-date", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41") +
			"Range: bytes=0-9\r\nx-amz-content-sha256: " + emptySHA256 + "\r\nx-amz-date: 20130524T000000Z\r\n\r\n"},
		{"s3 PUT object", s3, "PUT /test%24file.text HTTP/1.1\r\nHost: examplebucket.s3.amazonaws.com\r\nDate: Fri, 24 May 2013 00:00:00 GMT\r\n" +
			auth(s3Scope, "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd") +
			"x-amz-date: 20130524T000000Z\r\nx-amz-storage-class: REDUCED_REDUNDANCY\r\n" +
			"x-amz-content-sha256: 44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072\r\nContent-Length: 21\r\n\r\nWelcome to Amazon S3."},
		{"s3 GET ?lifecycle", s3, "GET /?lifecycle HTTP/1.1\r\nHost: examplebucket.s3.amazonaws.com\r\n" +
			auth(s3Scope, "host;x-amz-content-sha256;x-amz-date", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543") +
			"x-amz-date: 20130524T000000Z\r\nx-amz-content-sha256: " + emptySHA256 + "\r\n\r\n"},
		{"s3 list objects", s3, "GET /?max-keys=2&prefix=J HTTP/1.1\r\nHost: examplebucket.s3.amazonaws.com\r\n" +
			auth(s3Scope, "host;x-amz-content-sha256;x-amz-date", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7") +
			"x-amz-date: 20130524T000000Z\r\nx-amz-content-sha256: " + emptySHA256 + "\r\n\r\n"},
		{"s3 presigned GET", s3, "GET /test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA" + "IOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
			"&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404 HTTP/1.1\r\n" +
			"Host: examplebucket.s3.amazonaws.com\r\n\r\n"},
		{"suite get-vanilla", suite, "GET / HTTP/1.1\r\nHost: example.amazonaws.com\r\nX-Amz-Date: 20150830T123600Z\r\n" +
			auth(suiteScope, "host;x-amz-date", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31") + "\r\n"},
		{"suite post-vanilla", suite, "POST / HTTP/1.1\r\nHost: example.amazonaws.com\r\nX-Amz-Date: 20150830T123600Z\r\n" +
			auth(suiteScope, "host;x-amz-date", "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b") + "\r\n"},
		{"suite get-vanilla-query-order-key-case", suite, "GET /?Param2=value2&Param1=value1 HTTP/1.1\r\nHost: example.amazonaws.com\r\nX-Amz-Date: 20150830T123600Z\r\n" +
			auth(suiteScope, "host;x-amz-date", "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500") + "\r\n"},
		{"suite post-x-www-form-urlencoded (body hashed)", suite, "POST / HTTP/1.1\r\nHost: example.amazonaws.com\r\nContent-Type: application/x-www-form-urlencoded\r\nX-Amz-Date: 20150830T123600Z\r\n" +
			auth(suiteScope, "content-type;host;x-amz-date", "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a") +
			"Content-Length: 13\r\n\r\nParam1=value1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j, r, err := planVector(t, tt.c, tt.raw)
			if err != nil || j == nil {
				t.Fatalf("AWS's example refused: %v", err)
			}
			// Signed again with the same secret, on the request as it
			// leaves, the signature is AWS's: the proxy's outgoing view
			// matches the client's.
			out := r.Clone(r.Context())
			out.URL.Host, out.Host = r.Host, ""
			if err := j.sign(out, j.signer.Placeholder); err != nil || j.sig != j.client {
				t.Fatalf("re-signed with the same secret: %v, %s != %s", err, j.sig, j.client)
			}
			if b, _ := io.ReadAll(out.Body); r.ContentLength > 0 && int64(len(b)) != r.ContentLength {
				t.Errorf("body after hashing: %d bytes, want %d", len(b), r.ContentLength)
			}
			// One bit off, and it is refused.
			flip := "a"
			if j.client[63] == 'a' {
				flip = "b"
			}
			bad := strings.Replace(tt.raw, j.client, j.client[:63]+flip, 1)
			if _, _, err := planVector(t, tt.c, bad); err == nil || !strings.Contains(err.Error(), "doesn't verify") {
				t.Errorf("a wrong signature: %v", err)
			}
		})
	}
}

// TestSigV4ChunkVector runs the S3 docs' chunked upload through the
// chunk signer: AWS's chunk signatures verify, and signed again with the
// same key every byte comes out the same.
func TestSigV4ChunkVector(t *testing.T) {
	body := chunkedBody(t, []string{
		"ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648",
		"0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497",
		"b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9",
	}, 65536, 1024)
	if len(body) != 66824 {
		t.Fatalf("body %d bytes", len(body))
	}
	raw := "PUT /examplebucket/chunkObject.txt HTTP/1.1\r\nHost: s3.amazonaws.com\r\nx-amz-date: 20130524T000000Z\r\n" +
		"x-amz-storage-class: REDUCED_REDUNDANCY\r\n" +
		"Authorization: AWS4-HMAC-SHA256 Credential=AKIA" + "IOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9\r\n" +
		"x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\nContent-Encoding: aws-chunked\r\nx-amz-decoded-content-length: 66560\r\nContent-Length: 66824\r\n\r\n" + string(body)
	c := vectorConfig("s3.amazonaws.com", awsDocsKeyID, awsDocsSecret)
	j, r, err := planVector(t, c, raw)
	if err != nil {
		t.Fatal(err)
	}
	out := r.Clone(r.Context())
	out.URL.Host, out.Host = r.Host, ""
	if err := j.sign(out, awsDocsSecret); err != nil || j.sig != j.client {
		t.Fatalf("seed: %v", err)
	}
	got, err := io.ReadAll(out.Body)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("re-signed with the same key: %v, %d bytes, same=%v", err, len(got), bytes.Equal(got, body))
	}

	// With another key, the chunks carry other signatures that verify
	// with that key, chained from the new seed.
	j, r, _ = planVector(t, c, raw)
	out = r.Clone(r.Context())
	out.URL.Host, out.Host = r.Host, ""
	if err := j.sign(out, "another-secret"); err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(out.Body)
	if err != nil || len(got) != len(body) || bytes.Equal(got, body) {
		t.Fatalf("re-signed with another key: %v, %d bytes", err, len(got))
	}
	check := &chunkSigner{
		src: bufioReader(string(got)), body: io.NopCloser(nil), head: j.amzDate + "\n" + j.auth.scope() + "\n",
		inKey: deriveKey("another-secret", j.auth), outKey: deriveKey("another-secret", j.auth), inPrev: j.sig, outPrev: j.sig,
	}
	if again, err := io.ReadAll(check); err != nil || !bytes.Equal(again, got) {
		t.Fatalf("the new chunk signatures don't verify with the new key: %v", err)
	}

	// Broken framing or a chunk signed with something else fails the body.
	for name, b := range map[string][]byte{
		"tampered data":    bytes.Replace(body, []byte("aaaa"), []byte("aaab"), 1),
		"truncated":        body[:len(body)-40],
		"bad chunk header": bytes.Replace(body, []byte("400;chunk-signature="), []byte("400;chunk-signaturX="), 1),
	} {
		raw2 := strings.Replace(raw, string(body), string(b), 1)
		j, r, err := planVector(t, c, raw2)
		if err != nil {
			t.Fatal(err)
		}
		out := r.Clone(r.Context())
		out.URL.Host, out.Host = r.Host, ""
		_ = j.sign(out, "another-secret") // the body read below is what fails
		if _, err := io.ReadAll(out.Body); err == nil {
			t.Errorf("%s: body read without error", name)
		}
	}
	key := deriveKey(awsDocsSecret, j.auth)
	extra := &chunkSigner{
		src: bufioReader(string(body) + "x"), body: io.NopCloser(nil), head: j.amzDate + "\n" + j.auth.scope() + "\n",
		inKey: key, outKey: key, inPrev: j.client, outPrev: j.client,
	}
	if _, err := io.ReadAll(extra); err == nil {
		t.Error("data after the final chunk: read without error")
	}
}

// chunkedBody is an aws-chunked body of 'a' chunks of sizes, then the
// final chunk, with the given signatures.
func chunkedBody(t *testing.T, sigs []string, sizes ...int) []byte {
	t.Helper()
	var b bytes.Buffer
	for i, n := range append(sizes, 0) {
		b.WriteString(strconv.FormatInt(int64(n), 16) + ";chunk-signature=" + sigs[i] + "\r\n")
		b.Write(bytes.Repeat([]byte("a"), n))
		b.WriteString("\r\n")
	}
	return b.Bytes()
}

func TestSigV4Refusals(t *testing.T) {
	c := vectorConfig("examplebucket.s3.amazonaws.com", awsDocsKeyID, awsDocsSecret)
	c.Secrets[0].SigV4.Region, c.Secrets[0].SigV4.Service = "eu-west-1", "s3"
	good := "GET /test.txt HTTP/1.1\r\nHost: examplebucket.s3.amazonaws.com\r\n" +
		"Authorization: AWS4-HMAC-SHA256 Credential=AKIA" + "IOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41\r\n" +
		"Range: bytes=0-9\r\nx-amz-content-sha256: " + emptySHA256 + "\r\nx-amz-date: 20130524T000000Z\r\n\r\n"
	if _, _, err := planVector(t, c, good); err == nil || !strings.Contains(err.Error(), "signs only s3/eu-west-1") {
		t.Errorf("scope outside the binding's: %v", err)
	}
	c.Secrets[0].SigV4.Region = ""
	// Each is refused for its own reason, checked before the signature.
	for _, tc := range []struct{ name, raw, why string }{
		{"SigV4a", strings.Replace(good, "AWS4-HMAC-SHA256 ", "AWS4-ECDSA-P256-SHA256 ", 1), "SigV4a"},
		{"two Authorization headers", strings.Replace(good, "Range:", "Authorization: AWS4-HMAC-SHA256 Credential=AKIAOTHER/20130524/us-east-1/s3/aws4_request,SignedHeaders=host,Signature="+emptySHA256+"\r\nRange:", 1), "more than one SigV4 credential"},
		{"date off the credential's day", strings.Replace(good, "x-amz-date: 20130524T000000Z", "x-amz-date: 20130525T000000Z", 1), "on its credential's day"},
		{"no x-amz-date", strings.Replace(good, "x-amz-date: 20130524T000000Z\r\n", "", 1), "needs one X-Amz-Date"},
		{"signed header missing", strings.Replace(good, "Range: bytes=0-9\r\n", "", 1), "which the request lacks"},
		{"hop-by-hop header signed", strings.Replace(strings.Replace(good, "host;range;", "connection;host;range;", 1), "Range:", "Connection: close\r\nRange:", 1), "doesn't reach the server"},
		{"unknown payload form", strings.Replace(good, "x-amz-content-sha256: "+emptySHA256, "x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-EVENTS", 1), "is not supported"},
		{"chunk-signed without a body", strings.Replace(good, "x-amz-content-sha256: "+emptySHA256, "x-amz-content-sha256: "+payloadStreamSigned, 1), "without a body"},
		{"content-length Go would rewrite", strings.Replace(strings.Replace(strings.Replace(good, "GET /test.txt", "PUT /test.txt", 1), "host;range;", "content-length;host;range;", 1), "Range:", "Content-Length: 007\r\nRange:", 1), "content-length Go would write differently"},
		{"two user-agents signed", strings.Replace(strings.Replace(good, "host;range;", "host;range;user-agent;", 1), "Range:", "User-Agent: a\r\nUser-Agent: b\r\nRange:", 1), "user-agent Go won't send"},
		{"websocket extensions signed", strings.Replace(strings.Replace(good, "host;range;", "host;range;sec-websocket-extensions;", 1), "Range:", "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Extensions: permessage-deflate\r\nRange:", 1), "sec-websocket-extensions"},
		{"empty user-agent signed", strings.Replace(strings.Replace(good, "host;range;", "host;range;user-agent;", 1), "Range:", "User-Agent:\r\nRange:", 1), "user-agent Go won't send"},
		{"presigned with X-Amz-Credential beside a header signature", strings.Replace(good, "GET /test.txt ", "GET /test.txt?x-amz-credential=x ", 1), "more than one SigV4 credential"},
		{"content-length signed on a GET", strings.Replace(strings.Replace(good, "host;range;", "content-length;host;range;", 1), "Range:", "Content-Length: 0\r\nRange:", 1), "content-length on a request without a body"},
		{"query the reverse proxy would rewrite", strings.Replace(good, "GET /test.txt ", "GET /test.txt?versionId=a;b&keep=1 ", 1), "can't keep as it is"},
		{"malformed credential", strings.Replace(good, "/us-east-1/s3/aws4_request", "/us-east-1/s3", 1), "malformed SigV4 credential"},
		{"odd region characters", strings.Replace(good, "/us-east-1/s3/", "/us east/s3/", 1), "malformed SigV4 credential"},
		{"secret placeholder too", strings.Replace(good, "Range: bytes=0-9", "Range: bytes=0-9\r\nX-Extra: "+awsDocsSecret, 1), "AWS_SECRET_ACCESS_KEY placeholder in header"},
		{"unsorted SignedHeaders", strings.Replace(good, "host;range;", "range;host;", 1), "malformed SigV4 SignedHeaders"},
	} {
		if _, _, err := planVector(t, c, tc.raw); err == nil || !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.why)
		}
	}
	// The clock: a header signature 20 minutes old, a presigned URL
	// expired or dated ahead, are refused.
	r, _ := http.ReadRequest(bufioReader(good))
	swaps, _ := plan(c, nil, r.Host, "443", true, r.Header, r.URL)
	old := sigv4Now
	t.Cleanup(func() { sigv4Now = old })
	sigv4Now = func() time.Time { return time.Date(2013, 5, 24, 0, 20, 0, 0, time.UTC) }
	if _, err := planSigV4(httptest.NewRecorder(), swaps, r, nil, signBodyCap); err == nil || !strings.Contains(err.Error(), "15 minutes") {
		t.Errorf("stale header signature: %v", err)
	}
	pre := "GET /test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA" + "IOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404 HTTP/1.1\r\n" +
		"Host: examplebucket.s3.amazonaws.com\r\n\r\n"
	for at, why := range map[time.Time]string{
		time.Date(2013, 5, 26, 0, 0, 0, 0, time.UTC):  "expired",
		time.Date(2013, 5, 23, 23, 0, 0, 0, time.UTC): "15 minutes",
	} {
		r, _ := http.ReadRequest(bufioReader(pre))
		swaps, _ := plan(c, nil, r.Host, "443", true, r.Header, r.URL)
		sigv4Now = func() time.Time { return at }
		if _, err := planSigV4(httptest.NewRecorder(), swaps, r, nil, signBodyCap); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("presigned at %s: %v, want %q", at, err, why)
		}
	}
	sigv4Now = func() time.Time { return time.Date(2013, 5, 24, 1, 0, 0, 0, time.UTC) }
	if _, err := planSigV4(httptest.NewRecorder(), func() []swap {
		r, _ := http.ReadRequest(bufioReader(pre))
		sw, _ := plan(c, nil, r.Host, "443", true, r.Header, r.URL)
		return sw
	}(), func() *http.Request { r, _ := http.ReadRequest(bufioReader(pre)); return r }(), nil, signBodyCap); err != nil {
		t.Errorf("presigned an hour ago, valid a day: %v", err)
	}
	for name, raw := range map[string]string{
		"SigV2 header":    "GET / HTTP/1.1\r\nHost: examplebucket.s3.amazonaws.com\r\nAuthorization: AWS " + awsDocsKeyID + ":frJIUN8DYpKDtOLCwo//yllqDzg=\r\n\r\n",
		"SigV2 presigned": "GET /x?AWSAccessKeyId=" + awsDocsKeyID + "&Signature=abc%3D&Expires=1 HTTP/1.1\r\nHost: examplebucket.s3.amazonaws.com\r\n\r\n",
	} {
		if _, _, err := planVector(t, c, raw); err == nil || !strings.Contains(err.Error(), "SigV2") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A credential of another key id is no placeholder: left alone.
	other := strings.Replace(good, awsDocsKeyID, "AKIA"+"OTHERKEY00000000", 1)
	if j, _, err := planVector(t, c, other); err != nil || j != nil {
		t.Errorf("another key id: %v, %v", j, err)
	}
}

func TestSigV4Config(t *testing.T) {
	base := `{"secrets":[
	 {"name":"AWS_ACCESS_KEY_ID","placeholder":"AKIAproxymanaged0000","hosts":["s3.example.com"],"sigv4":{"secret_key":"AWS_SECRET_ACCESS_KEY","region":"us-east-1","service":"s3"}},
	 {"name":"AWS_SECRET_ACCESS_KEY","placeholder":"proxymanaged-aws-secret-000000","hosts":["s3.example.com"]}]}`
	c, err := parseConfig([]byte(base), "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Secrets[0].locations(), ","); got != "sigv4:AWS_SECRET_ACCESS_KEY" {
		t.Errorf("locations: %s", got)
	}
	for name, edit := range map[string][2]string{
		"secret_key missing":              {`"secret_key":"AWS_SECRET_ACCESS_KEY"`, `"secret_key":"NOPE"`},
		"secret_key empty":                {`"secret_key":"AWS_SECRET_ACCESS_KEY"`, `"secret_key":""`},
		"secret_key is itself":            {`"secret_key":"AWS_SECRET_ACCESS_KEY"`, `"secret_key":"AWS_ACCESS_KEY_ID"`},
		"secret_key travels":              {`"placeholder":"proxymanaged-aws-secret-000000",`, `"placeholder":"proxymanaged-aws-secret-000000","headers":["X-Key"],`},
		"bad region":                      {`"region":"us-east-1"`, `"region":"US East"`},
		"placeholder not url-safe":        {`"AKIAproxymanaged0000"`, `"AKIA/proxymanaged000"`},
		"key id rotates":                  {`"hosts":["s3.example.com"],"sigv4"`, `"hosts":["s3.example.com"],"rotate":["/x"],"sigv4"`},
		"secret_key is a websocket value": {`"placeholder":"proxymanaged-aws-secret-000000",`, `"placeholder":"proxymanaged-aws-secret-000000","websocket":["/k"],`},
		"secret_key without placeholder":  {`"placeholder":"proxymanaged-aws-secret-000000",`, ``},
		"no location, signs nothing": {
			`,"sigv4":{"secret_key":"AWS_SECRET_ACCESS_KEY","region":"us-east-1","service":"s3"}`,
			`,"headers":["Authorization"]`,
		},
	} {
		b := strings.Replace(base, edit[0], edit[1], 1)
		if b == base {
			t.Fatalf("%s: edit didn't apply", name)
		}
		if _, err := parseConfig([]byte(b), "test"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReplaceParam(t *testing.T) {
	got, ok := replaceParam("a=1&X-Amz-Signature=old&b=2", "X-Amz-Signature", "new")
	if !ok || got != "a=1&X-Amz-Signature=new&b=2" {
		t.Errorf("%q %v", got, ok)
	}
	if _, ok := replaceParam("a=1", "X-Amz-Signature", "new"); ok {
		t.Error("replaced a missing parameter")
	}
}

func bufioReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

// The test's AWS credentials: placeholders the client signs with, real
// values only the fake S3 (bound to apiHost) may see.
const (
	awsKeyPh    = "AKIAproxymanagedTEST01"
	awsSecretPh = "proxymanaged-aws-secret-TEST0000000"
	awsTokenPh  = "proxymanaged-aws-token-TEST00000000"
	awsKeyReal  = "AKIA" + "REALKEYID0000001"
	awsSecReal  = "REAL/secret+access+key/0123456789abcdefXYZ"
	awsTokReal  = "REALsessionTOKEN/0123+456789abcdef=="
)

// withSigV4 binds the test AWS credentials to apiHost and serves a fake
// S3 there.
func (e *testEnv) withSigV4(t *testing.T, service string) *atomic.Int32 {
	t.Helper()
	e.withSigV4Config(t, service)
	return e.fakeS3(t)
}

// withSigV4Config binds the test AWS credentials to apiHost.
func (e *testEnv) withSigV4Config(t *testing.T, service string) {
	t.Helper()
	for name, v := range map[string]string{"AWS_ACCESS_KEY_ID": awsKeyReal, "AWS_SECRET_ACCESS_KEY": awsSecReal, "AWS_SESSION_TOKEN": awsTokReal} {
		if err := (store.DirStore{Dir: e.storeDir}).Set(name, v); err != nil {
			t.Fatal(err)
		}
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "AWS_ACCESS_KEY_ID", Placeholder: awsKeyPh, Hosts: []string{apiHost}, SigV4: &SigV4{SecretKey: "AWS_SECRET_ACCESS_KEY", Service: service}},
			Secret{Name: "AWS_SECRET_ACCESS_KEY", Placeholder: awsSecretPh, Hosts: []string{apiHost}},
			Secret{Name: "AWS_SESSION_TOKEN", Placeholder: awsTokenPh, Hosts: []string{apiHost}, Headers: []string{"X-Amz-Security-Token"}, Query: []string{"X-Amz-Security-Token"}})
	})
	e.located = append(e.located, awsKeyReal, awsSecReal, awsTokReal)
}

// fakeS3 serves apiHost: it checks every SigV4 signature against the
// real secret (chunk signatures too) and answers like S3's
// SignatureDoesNotMatch, echoing the key id, signature and token it got.
func (e *testEnv) fakeS3(t *testing.T) *atomic.Int32 {
	t.Helper()
	var hits atomic.Int32
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		ok, body, why := upstreamVerify(r)
		auth, _, _ := parseAuthHeader(r.Header.Get("Authorization"))
		pre, _, _ := parsePresigned(r.URL.RawQuery)
		tok := r.Header.Get("X-Amz-Security-Token") + r.URL.Query().Get("X-Amz-Security-Token")
		var out io.Writer = w
		// Compressed whenever the request allows it, as a real API may.
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			defer zw.Close()
			out = zw
		}
		if !ok {
			w.WriteHeader(http.StatusForbidden)
		}
		// Like S3's SignatureDoesNotMatch: the key id, the signature, the
		// token, and the canonical request as hex bytes.
		fmt.Fprintf(out, "<Error><Why>%s</Why><AWSAccessKeyId>%s%s</AWSAccessKeyId><SignatureProvided>%s%s</SignatureProvided><Token>%s</Token><Query>%s</Query><Body>%d</Body><AE>%s</AE><Bytes>%s</Bytes></Error>",
			why, auth.keyID, pre.keyID, auth.signature, pre.signature, tok, r.URL.RawQuery, len(body), r.Header.Get("Accept-Encoding"),
			hexDump("GET\n"+auth.keyID+pre.keyID+"\n"+tok+"\n"+uriEncode(tok, false)+"\n"+auth.signature+pre.signature+"\n"))
	}))
	return &hits
}

// upstreamVerify checks r's SigV4 signature as a server holding the real
// credentials would: real key id, real token, signature by the real
// secret over the request as received, and aws-chunked chunks.
func upstreamVerify(r *http.Request) (ok bool, body []byte, why string) {
	return upstreamVerifyWith(r, func(id string) (string, string, bool) { return awsSecReal, awsTokReal, id == awsKeyReal })
}

// upstreamVerifyWith is upstreamVerify for the credentials creds knows:
// the secret and token of a key id.
func upstreamVerifyWith(r *http.Request, creds func(keyID string) (secret, token string, ok bool)) (ok bool, body []byte, why string) {
	j := &sigJob{signer: &Secret{}}
	var err error
	if r.URL.Query().Get("X-Amz-Credential") != "" {
		j.query = true
		j.auth, j.amzDate, err = parsePresigned(r.URL.RawQuery)
	} else {
		j.auth, _, err = parseAuthHeader(r.Header.Get("Authorization"))
		j.amzDate = r.Header.Get("X-Amz-Date")
	}
	if err != nil {
		return false, nil, "parse: " + err.Error()
	}
	secret, token, known := creds(j.auth.keyID)
	if !known {
		return false, nil, "not the real key id"
	}
	if tok := r.Header.Get("X-Amz-Security-Token") + r.URL.Query().Get("X-Amz-Security-Token"); tok != token {
		return false, nil, "not the real token"
	}
	if r.Header.Get("X-Amz-Security-Token") != "" && !j.query && !slices.Contains(j.auth.signed, "x-amz-security-token") {
		return false, nil, "token header not signed"
	}
	body, _ = io.ReadAll(r.Body)
	j.payload = r.Header.Get("X-Amz-Content-Sha256")
	if j.payload == "" && j.query {
		j.payload = payloadUnsigned
	} else if j.payload == "" {
		j.payload = sha256Hex(body)
	}
	key := deriveKey(secret, j.auth)
	if want := j.signature(key, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.Host); want != j.auth.signature {
		return false, body, "SignatureDoesNotMatch"
	}
	if strings.HasPrefix(j.payload, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") {
		c := &chunkSigner{
			src: bufioReader(string(body)), body: io.NopCloser(nil), trailer: strings.HasSuffix(j.payload, "TRAILER"),
			head: j.amzDate + "\n" + j.auth.scope() + "\n", inKey: key, outKey: key, inPrev: j.auth.signature, outPrev: j.auth.signature,
		}
		if _, err := io.ReadAll(c); err != nil {
			return false, body, "chunk: " + err.Error()
		}
	}
	return true, body, "ok"
}

// clientSign signs req as an AWS SDK holding the placeholders would.
func clientSign(t *testing.T, req *http.Request, service, payload string, presign bool, signed ...string) string {
	t.Helper()
	now := time.Now().UTC()
	j := &sigJob{
		query: presign, payload: payload, amzDate: now.Format(amzDateLayout),
		auth: sigAuth{keyID: awsKeyPh, date: now.Format("20060102"), region: "us-east-1", service: service, signed: append([]string{"host"}, signed...)},
	}
	slices.Sort(j.auth.signed)
	if presign {
		j.payload = payloadUnsigned
		q := req.URL.RawQuery
		if q != "" {
			q += "&"
		}
		req.URL.RawQuery = q + "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + url.QueryEscape(awsKeyPh+"/"+j.auth.scope()) +
			"&X-Amz-Date=" + j.amzDate + "&X-Amz-Expires=300&X-Amz-SignedHeaders=" + strings.Join(j.auth.signed, ";")
	} else {
		req.Header.Set("X-Amz-Date", j.amzDate)
		if payload != "" && !strings.HasPrefix(payload, "!") {
			req.Header.Set("X-Amz-Content-Sha256", payload)
		}
	}
	if strings.HasPrefix(payload, "!") { // undeclared: the body's hash
		b, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(b))
		j.payload = sha256Hex(b)
	}
	if req.ContentLength > 0 {
		req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
	}
	sig := j.signature(deriveKey(awsSecretPh, j.auth), req.Method, req.URL.EscapedPath(), req.URL.RawQuery, req.Header, req.URL.Host)
	if presign {
		req.URL.RawQuery += "&X-Amz-Signature=" + sig
	} else {
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+awsKeyPh+"/"+j.auth.scope()+", SignedHeaders="+strings.Join(j.auth.signed, ";")+", Signature="+sig)
	}
	return sig
}

// send is do for a request built by hand: the same closedResp.
func (e *testEnv) send(t *testing.T, req *http.Request) (closedResp, string) {
	t.Helper()
	resp, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return closedResp{resp}, string(b)
}

// noRealAWS fails when s holds any real AWS value, raw or encoded.
func noRealAWS(t *testing.T, what, s string) {
	t.Helper()
	for _, v := range []string{
		awsKeyReal, awsSecReal, awsTokReal, queryEnc(awsSecReal), queryEnc(awsTokReal),
		hexDump(awsKeyReal), hexDump(awsTokReal), hexDump(uriEncode(awsTokReal, false)),
	} {
		if strings.Contains(s, v) {
			t.Errorf("%s holds a real AWS value: %s", what, s)
		}
	}
}

func TestSigV4ThroughProxy(t *testing.T) {
	e := newTestEnv(t)
	hits := e.withSigV4(t, "s3")
	u := "https://" + apiHost + "/bucket/some%20key+with%2Bodd~chars.txt"

	t.Run("header, hex payload, session token", func(t *testing.T) {
		body := "hello object"
		req, _ := http.NewRequest(http.MethodPut, u+"?x-id=PutObject", strings.NewReader(body))
		req.Header.Set("X-Amz-Security-Token", awsTokenPh)
		req.Header.Set("X-Amz-Meta-Note", "  two   spaces ")
		sig := clientSign(t, req, "s3", sha256Hex([]byte(body)), false, "content-length", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token", "x-amz-meta-note")
		resp, out := e.send(t, req)
		if resp.StatusCode != http.StatusOK || !strings.Contains(out, "<Why>ok</Why>") {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		// The echo comes back with what the client sent: placeholders and
		// its own signature.
		for _, want := range []string{"<AWSAccessKeyId>" + awsKeyPh + "<", "<SignatureProvided>" + sig + "<", "<Token>" + awsTokenPh + "<"} {
			if !strings.Contains(out, want) {
				t.Errorf("echo lacks %s: %s", want, out)
			}
		}
		noRealAWS(t, "response", out)
	})
	t.Run("presigned GET, token in the query", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, u+"?X-Amz-Security-Token="+awsTokenPh, nil)
		sig := clientSign(t, req, "s3", "", true)
		resp, out := e.send(t, req)
		if resp.StatusCode != http.StatusOK || !strings.Contains(out, "<Why>ok</Why>") || !strings.Contains(out, sig) {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		noRealAWS(t, "response", out)
	})
	t.Run("unsigned payload", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPut, u, strings.NewReader("abc"))
		req.Header.Set("X-Amz-Security-Token", awsTokenPh)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date", "x-amz-security-token")
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusOK || !strings.Contains(out, "<Body>3<") {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
	})
	t.Run("aws-chunked, chunk signatures", func(t *testing.T) {
		data := bytes.Repeat([]byte("0123456789"), 20000) // 200000 bytes: 3 chunks
		req, _ := http.NewRequest(http.MethodPut, u, nil)
		req.Header.Set("X-Amz-Security-Token", awsTokenPh)
		req.Header.Set("Content-Encoding", "aws-chunked")
		req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(data)))
		sizes := []int{65536, 65536, len(data) - 131072}
		encLen := 0
		for _, n := range append(sizes, 0) {
			encLen += len(strconv.FormatInt(int64(n), 16)) + len(";chunk-signature=") + 64 + 2 + n + 2
		}
		req.ContentLength = int64(encLen)
		seed := clientSign(t, req, "s3", payloadStreamSigned, false, "content-encoding", "content-length", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length", "x-amz-security-token")
		now, _ := time.Parse(amzDateLayout, req.Header.Get("X-Amz-Date"))
		a := sigAuth{date: now.Format("20060102"), region: "us-east-1", service: "s3"}
		c := &chunkSigner{head: req.Header.Get("X-Amz-Date") + "\n" + a.scope() + "\n"}
		key, prev := deriveKey(awsSecretPh, a), seed
		var b bytes.Buffer
		off := 0
		for _, n := range append(sizes, 0) {
			chunk := data[off : off+n]
			off += n
			sig := c.sign("AWS4-HMAC-SHA256-PAYLOAD", key, prev, emptySHA256+"\n"+sha256Hex(chunk))
			prev = sig
			fmt.Fprintf(&b, "%x;chunk-signature=%s\r\n%s\r\n", n, sig, chunk)
		}
		if b.Len() != encLen {
			t.Fatalf("encoded %d, want %d", b.Len(), encLen)
		}
		req.Body = io.NopCloser(&b)
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusOK || !strings.Contains(out, "<Why>ok</Why>") {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
	})
	t.Run("signed Accept-Encoding: scrubbed all the same", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("X-Amz-Security-Token", awsTokenPh)
		req.Header.Set("Accept-Encoding", "gzip")
		sig := clientSign(t, req, "s3", payloadUnsigned, false, "accept-encoding", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token")
		resp, out := e.send(t, req)
		if resp.StatusCode != http.StatusOK || !strings.Contains(out, "<AE>identity</AE>") {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		if !strings.Contains(out, sig) || !strings.Contains(out, hexDump(awsKeyPh)) || !strings.Contains(out, hexDump(sig)) {
			t.Errorf("echo not mapped back: %s", out)
		}
		noRealAWS(t, "response", out)
	})
	t.Run("chunk-signed without a body: refused, the proxy lives", func(t *testing.T) {
		before := hits.Load()
		req, _ := http.NewRequest(http.MethodPut, u, nil)
		clientSign(t, req, "s3", payloadStreamSigned, false, "x-amz-content-sha256", "x-amz-date")
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || !strings.Contains(out, "without a body") || hits.Load() != before {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		req, _ = http.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("X-Amz-Security-Token", awsTokenPh)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date", "x-amz-security-token")
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusOK {
			t.Fatalf("after: status %d: %s", resp.StatusCode, out)
		}
	})
	t.Run("signed with something else", func(t *testing.T) {
		before := hits.Load()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		a := req.Header.Get("Authorization")
		flip := "0"
		if a[len(a)-1] == '0' {
			flip = "1"
		}
		req.Header.Set("Authorization", a[:len(a)-1]+flip)
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || !strings.Contains(out, "doesn't verify") || hits.Load() != before {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
	})
	t.Run("secret key placeholder sent", func(t *testing.T) {
		before := hits.Load()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("X-Leak", awsSecretPh)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || hits.Load() != before {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
	})
	t.Run("scope outside the binding", func(t *testing.T) {
		before := hits.Load()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "sts", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || !strings.Contains(out, "signs only s3") || hits.Load() != before {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
	})
}

// A non-S3 API declares no payload hash: the proxy hashes the body.
func TestSigV4BodyHashed(t *testing.T) {
	e := newTestEnv(t)
	e.withSigV4(t, "")
	body := `{"prompt":"hi"}`
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/model/anthropic.claude-x-v1%3A0/invoke", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Amz-Security-Token", awsTokenPh)
	clientSign(t, req, "bedrock", "!", false, "content-type", "x-amz-date", "x-amz-security-token")
	if resp, out := e.send(t, req); resp.StatusCode != http.StatusOK || !strings.Contains(out, "<Body>15<") {
		t.Fatalf("status %d: %s", resp.StatusCode, out)
	}
	old := signBodyCap
	signBodyCap = 4
	t.Cleanup(func() { signBodyCap = old })
	req, _ = http.NewRequest(http.MethodPost, "https://"+apiHost+"/model/x/invoke", strings.NewReader(body))
	req.Header.Set("X-Amz-Security-Token", awsTokenPh)
	clientSign(t, req, "bedrock", "!", false, "x-amz-date", "x-amz-security-token")
	if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || !strings.Contains(out, "without x-amz-content-sha256") {
		t.Fatalf("over the cap: status %d: %s", resp.StatusCode, out)
	}
}

// sigv4GateHeaders are the headers of GET https://apiHost/echo signed
// with the test placeholders, for the injection gate.
func sigv4GateHeaders(t *testing.T) (authz string, more map[string]string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/echo", nil)
	clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
	return req.Header.Get("Authorization"), map[string]string{
		"X-Amz-Date": req.Header.Get("X-Amz-Date"), "X-Amz-Content-Sha256": payloadUnsigned,
	}
}

// Signed trailers in both line styles real clients send (AWS SDKs: CRLF
// everywhere; minio-go: LF after the trailing headers and an empty line
// before the signature) verify, come out byte for byte but the
// signatures, and the new ones verify with the new key.
func TestSigV4Trailer(t *testing.T) {
	a := sigAuth{date: "20260101", region: "us-east-1", service: "s3"}
	head := "20260101T000000Z\n" + a.scope() + "\n"
	in, out := deriveKey("placeholder", a), deriveKey("real", a)
	seedIn, seedOut := strings.Repeat("1", 64), strings.Repeat("2", 64)
	c := &chunkSigner{head: head}
	for name, sep := range map[string][2]string{"CRLF": {"\r\n", ""}, "minio-go": {"\n", "\r\n"}} {
		t.Run(name, func(t *testing.T) {
			data := "hello trailer"
			s1 := c.sign("AWS4-HMAC-SHA256-PAYLOAD", in, seedIn, emptySHA256+"\n"+sha256Hex([]byte(data)))
			s0 := c.sign("AWS4-HMAC-SHA256-PAYLOAD", in, s1, emptySHA256+"\n"+emptySHA256)
			ts := c.sign("AWS4-HMAC-SHA256-TRAILER", in, s0, sha256Hex([]byte("x-amz-checksum-crc32c:AAAAAA==\n")))
			body := fmt.Sprintf("%x;chunk-signature=%s\r\n%s\r\n0;chunk-signature=%s\r\nx-amz-checksum-crc32c:AAAAAA==%s%sx-amz-trailer-signature:%s\r\n\r\n",
				len(data), s1, data, s0, sep[0], sep[1], ts)
			r := &chunkSigner{
				src: bufioReader(body), body: io.NopCloser(nil), trailer: true, head: head,
				inKey: in, outKey: out, inPrev: seedIn, outPrev: seedOut,
			}
			got, err := io.ReadAll(r)
			if err != nil || len(got) != len(body) || bytes.Equal(got, []byte(body)) {
				t.Fatalf("%v: %q", err, got)
			}
			check := &chunkSigner{
				src: bufioReader(string(got)), body: io.NopCloser(nil), trailer: true, head: head,
				inKey: out, outKey: out, inPrev: seedOut, outPrev: seedOut,
			}
			if again, err := io.ReadAll(check); err != nil || !bytes.Equal(again, got) {
				t.Fatalf("re-signed trailer doesn't verify with the real key: %v", err)
			}
			bad := strings.Replace(body, "AAAAAA==", "AAAAAB==", 1)
			r = &chunkSigner{
				src: bufioReader(bad), body: io.NopCloser(nil), trailer: true, head: head,
				inKey: in, outKey: out, inPrev: seedIn, outPrev: seedOut,
			}
			if _, err := io.ReadAll(r); err == nil {
				t.Error("a changed trailer verified")
			}
		})
	}
}
