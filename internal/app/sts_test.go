package app

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const stsRole = "arn:aws:iam::123456789012:role/agent-s3"

// fakeSTS answers AssumeRole on authHost for the long-term test key
// (awsKeyReal, awsSecReal), checking its SigV4 signature, and remembers
// every session it issued; fakeS3 on apiHost takes only those.
type fakeSTS struct {
	mu       sync.Mutex
	sessions map[string][2]string // key id -> secret, token
	revoked  map[string]bool
	calls    atomic.Int32
	last     url.Values
	fail     string // an error code to answer 403 with
	delay    time.Duration
}

func (f *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	time.Sleep(f.delay)
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	a, _, err := parseAuthHeader(r.Header.Get("Authorization"))
	j := &sigJob{auth: a, amzDate: r.Header.Get("X-Amz-Date"), payload: sha256Hex(body)}
	form, _ := url.ParseQuery(string(body))
	f.mu.Lock()
	f.last = form
	fail := f.fail
	f.mu.Unlock()
	switch {
	case err != nil || a.keyID != awsKeyReal || a.service != "sts" || a.region != "us-east-1" ||
		j.signature(deriveKey(awsSecReal, a), r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.Host) != a.signature:
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "<ErrorResponse><Error><Code>SignatureDoesNotMatch</Code><Message>key %s</Message></Error></ErrorResponse>", a.keyID)
		return
	case fail != "":
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, "<ErrorResponse><Error><Code>%s</Code><Message>%s is not allowed</Message></Error></ErrorResponse>", fail, awsKeyReal)
		return
	case form.Get("Action") != "AssumeRole" || form.Get("RoleArn") != stsRole:
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	n := f.calls.Load()
	id, sec, tok := fmt.Sprintf("ASIATEMPKEY%09d", n), fmt.Sprintf("TEMPsecret/%d+abcdefghijklmnop", n), fmt.Sprintf("TEMPtoken/%d+QRSTUVWXYZ0123456789==", n)
	f.mu.Lock()
	if f.sessions == nil {
		f.sessions = map[string][2]string{}
	}
	f.sessions[id] = [2]string{sec, tok}
	f.mu.Unlock()
	d, _ := strconv.Atoi(form.Get("DurationSeconds"))
	fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials>
<AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken>
<Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`, id, sec, tok, time.Now().Add(time.Duration(d)*time.Second).UTC().Format(time.RFC3339))
}

func (f *fakeSTS) creds(id string) (string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[id]
	return s[0], s[1], ok && !f.revoked[id]
}

// allValues are every session value issued so far, for leak checks.
func (f *fakeSTS) allValues() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id, s := range f.sessions {
		out = append(out, id, s[0], s[1])
	}
	return out
}

// withSTS binds the test AWS key to apiHost with assume_role on authHost,
// stores the long-term pair, and serves a fake STS and a fake S3 that
// takes only the sessions the STS issued.
func (e *testEnv) withSTS(t *testing.T) (*fakeSTS, *atomic.Int32) {
	t.Helper()
	f := &fakeSTS{}
	e.store(t, "AWS_ACCESS_KEY_ID", awsKeyReal)
	e.store(t, "AWS_SECRET_ACCESS_KEY", awsSecReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "AWS_ACCESS_KEY_ID", Placeholder: awsKeyPh, Hosts: []string{apiHost}, SigV4: &SigV4{
				SecretKey: "AWS_SECRET_ACCESS_KEY", Service: "s3",
				AssumeRole: &AssumeRole{
					URL: "https://" + authHost + "/", RoleARN: stsRole, DurationSeconds: 900,
					Policy: []byte(`{ "Version": "2012-10-17", "Statement": [] }`),
				},
			}},
			Secret{Name: "AWS_SECRET_ACCESS_KEY", Placeholder: awsSecretPh, Hosts: []string{apiHost}})
	})
	e.altUpstream(t, authHost, multiLeaf(t, e.upCA, []string{authHost}), false, f)
	var hits atomic.Int32
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		ok, _, why := upstreamVerifyWith(r, f.creds)
		auth, _, _ := parseAuthHeader(r.Header.Get("Authorization"))
		pre, _, _ := parsePresigned(r.URL.RawQuery)
		tok := r.Header.Get("X-Amz-Security-Token") + r.URL.Query().Get("X-Amz-Security-Token")
		code := "SignatureDoesNotMatch"
		switch {
		case why == "not the real key id":
			code = "InvalidAccessKeyId"
		case ok && strings.HasPrefix(r.URL.Path, "/denied/"):
			ok, why, code = false, "denied", "AccessDenied"
		}
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			w.(http.Flusher).Flush() // chunked, no Content-Length, as S3 sends errors
		}
		// S3's SignatureDoesNotMatch echo, the canonical request as hex.
		fmt.Fprintf(w, "<Error><Code>%s</Code>", code)
		fmt.Fprintf(w, "<Why>%s</Why><AWSAccessKeyId>%s%s</AWSAccessKeyId><Token>%s</Token><Bytes>%s</Bytes></Error>",
			why, auth.keyID, pre.keyID, tok, hexDump("GET\n"+auth.keyID+pre.keyID+"\n"+tok+"\n"+uriEncode(tok, false)+"\n"))
	}))
	t.Cleanup(func() { e.located = append(e.located, f.allValues()...) })
	e.located = append(e.located, awsKeyReal, awsSecReal)
	return f, &hits
}

// noSTSValues fails when s holds the long-term pair or a session value,
// raw, percent-encoded or as hex bytes.
func noSTSValues(t *testing.T, f *fakeSTS, what, s string) {
	t.Helper()
	for _, v := range append(f.allValues(), awsKeyReal, awsSecReal) {
		for _, form := range []string{v, queryEnc(v), uriEncode(v, false), hexDump(v), hexDump(uriEncode(v, false))} {
			if strings.Contains(s, form) {
				t.Errorf("%s holds a real AWS value: %s", what, s)
				return
			}
		}
	}
}

// A binding with assume_role signs with temporary credentials it gets
// from STS itself, adding their session token; the client holds the two
// placeholders only, and nothing it receives holds a real value.
func TestSTSAssumeRole(t *testing.T) {
	e := newTestEnv(t)
	f, hits := e.withSTS(t)
	storeBefore := e.stored(t, "AWS_ACCESS_KEY_ID") + e.stored(t, "AWS_SECRET_ACCESS_KEY")
	u := "https://" + apiHost + "/bucket/key.txt"
	ok := func(t *testing.T, req *http.Request) string {
		t.Helper()
		resp, out := e.send(t, req)
		if resp.StatusCode != http.StatusOK || !strings.Contains(out, "<Why>ok</Why>") {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		noSTSValues(t, f, "response", out+hdrText(resp.Header))
		return out
	}

	t.Run("header signature: the token added and signed", func(t *testing.T) {
		body := "hello"
		req, _ := http.NewRequest(http.MethodPut, u, strings.NewReader(body))
		clientSign(t, req, "s3", sha256Hex([]byte(body)), false, "content-length", "x-amz-content-sha256", "x-amz-date")
		out := ok(t, req)
		for _, want := range []string{"<AWSAccessKeyId>" + awsKeyPh + "<", "<Token>" + stsTokenMark + "<", hexDump(stsTokenMark)} {
			if !strings.Contains(out, want) {
				t.Errorf("echo lacks %s: %s", want, out)
			}
		}
	})
	t.Run("presigned: the token added to the query", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "s3", "", true)
		ok(t, req)
	})
	t.Run("aws-chunked", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPut, u, nil)
		req.Header.Set("Content-Encoding", "aws-chunked")
		data := bytes.Repeat([]byte("x"), 70000)
		sizes := []int{65536, len(data) - 65536}
		req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(data)))
		encLen := 0
		for _, n := range append(sizes, 0) {
			encLen += len(strconv.FormatInt(int64(n), 16)) + len(";chunk-signature=") + 64 + 2 + n + 2
		}
		req.ContentLength = int64(encLen)
		seed := clientSign(t, req, "s3", payloadStreamSigned, false, "content-encoding", "content-length", "x-amz-content-sha256", "x-amz-date", "x-amz-decoded-content-length")
		a := sigAuth{date: req.Header.Get("X-Amz-Date")[:8], region: "us-east-1", service: "s3"}
		c := &chunkSigner{head: req.Header.Get("X-Amz-Date") + "\n" + a.scope() + "\n"}
		key, prev := deriveKey(awsSecretPh, a), seed
		var b bytes.Buffer
		off := 0
		for _, n := range append(sizes, 0) {
			sig := c.sign("AWS4-HMAC-SHA256-PAYLOAD", key, prev, emptySHA256+"\n"+sha256Hex(data[off:off+n]))
			fmt.Fprintf(&b, "%x;chunk-signature=%s\r\n%s\r\n", n, sig, data[off:off+n])
			off, prev = off+n, sig
		}
		req.Body = io.NopCloser(&b)
		ok(t, req)
	})
	t.Run("one STS call, with the role, duration and policy", func(t *testing.T) {
		if n := f.calls.Load(); n != 1 {
			t.Errorf("%d AssumeRole calls, want 1 for every request so far", n)
		}
		f.mu.Lock()
		last := f.last
		f.mu.Unlock()
		if last.Get("DurationSeconds") != "900" || last.Get("RoleSessionName") != stsSessionName || last.Get("Policy") != `{"Version":"2012-10-17","Statement":[]}` {
			t.Errorf("AssumeRole form: %v", last)
		}
	})
	t.Run("a session token from the client: refused", func(t *testing.T) {
		before := hits.Load()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		req.Header.Set("X-Amz-Security-Token", "client-token-000000000000")
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date", "x-amz-security-token")
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || !strings.Contains(out, "adds the session token itself") || hits.Load() != before {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		req, _ = http.NewRequest(http.MethodGet, u+"?X-Amz-Security-Token=x", nil)
		clientSign(t, req, "s3", "", true)
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || hits.Load() != before {
			t.Fatalf("query: status %d: %s", resp.StatusCode, out)
		}
	})
	t.Run("renewed when due: the next session signs", func(t *testing.T) {
		e.proxy.tokens.mu.Lock()
		e.proxy.tokens.tok["AWS_ACCESS_KEY_ID"].renewAt = time.Now().Add(-time.Second)
		e.proxy.tokens.mu.Unlock()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		ok(t, req)
		if n := f.calls.Load(); n != 2 {
			t.Errorf("%d AssumeRole calls, want 2", n)
		}
	})
	t.Run("a denial keeps a young session", func(t *testing.T) {
		e.proxy.tokens.mu.Lock()
		e.proxy.tokens.tok["AWS_ACCESS_KEY_ID"].got = time.Now().Add(-time.Minute) // past dropAfter, not sessionDenyAge
		e.proxy.tokens.mu.Unlock()
		for range 2 {
			req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/denied/x", nil)
			clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
			if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden || !strings.Contains(out, "AccessDenied") {
				t.Fatalf("status %d: %s", resp.StatusCode, out)
			}
		}
		if n := f.calls.Load(); n != 2 {
			t.Errorf("%d AssumeRole calls after AccessDenied, want still 2", n)
		}
	})
	t.Run("a denial renews an old session (revoked sessions answer that way)", func(t *testing.T) {
		e.proxy.tokens.mu.Lock()
		e.proxy.tokens.tok["AWS_ACCESS_KEY_ID"].got = time.Now().Add(-sessionDenyAge)
		e.proxy.tokens.mu.Unlock()
		req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/denied/x", nil)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		e.send(t, req)
		req, _ = http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		ok(t, req)
		if n := f.calls.Load(); n != 3 {
			t.Errorf("%d AssumeRole calls, want 3", n)
		}
	})
	t.Run("a session the server refuses is renewed", func(t *testing.T) {
		e.proxy.tokens.mu.Lock()
		held := e.proxy.tokens.tok["AWS_ACCESS_KEY_ID"]
		held.got = time.Now().Add(-time.Hour) // past dropAfter
		e.proxy.tokens.mu.Unlock()
		f.mu.Lock()
		f.revoked = map[string]bool{held.at: true}
		f.mu.Unlock()
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		if resp, out := e.send(t, req); resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked session: status %d: %s", resp.StatusCode, out)
		}
		req, _ = http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		ok(t, req)
		if n := f.calls.Load(); n != 4 {
			t.Errorf("%d AssumeRole calls, want 4", n)
		}
	})
	if got := e.stored(t, "AWS_ACCESS_KEY_ID") + e.stored(t, "AWS_SECRET_ACCESS_KEY"); got != storeBefore {
		t.Errorf("the store changed")
	}
	noSTSValues(t, f, "proxy log", e.logBuf.String())
	if !strings.Contains(e.logBuf.String(), "STS session renewed") {
		t.Errorf("no renewal logged")
	}
}

// Cold requests in parallel share one AssumeRole; a failing STS fails
// closed (503, nothing sent upstream), names only its error code, and
// isn't asked again for tokenRetry.
func TestSTSConcurrentAndFailure(t *testing.T) {
	e := newTestEnv(t)
	f, hits := e.withSTS(t)
	f.delay = 300 * time.Millisecond
	u := "https://" + apiHost + "/bucket/key.txt"
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodGet, u, nil)
			clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
			resp, err := e.client().Do(req)
			if err == nil {
				codes[i] = resp.StatusCode
				resp.Body.Close()
			}
		})
	}
	wg.Wait()
	if fmt.Sprint(codes) != "[200 200 200 200 200 200 200 200]" || f.calls.Load() != 1 {
		t.Fatalf("codes %v, %d AssumeRole calls (want all 200, one call)", codes, f.calls.Load())
	}

	e2 := newTestEnv(t)
	f2, hits2 := e2.withSTS(t)
	f2.fail = "AccessDenied"
	for i := range 2 {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
		resp, out := e2.send(t, req)
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(out, "STS answered 403 (AccessDenied)") || hits2.Load() != 0 {
			t.Fatalf("try %d: status %d, upstream hits %d: %s", i, resp.StatusCode, hits2.Load(), out)
		}
		noSTSValues(t, f2, "response", out)
	}
	if f2.calls.Load() != 1 {
		t.Errorf("%d AssumeRole calls within tokenRetry, want 1", f2.calls.Load())
	}
	noSTSValues(t, f2, "proxy log", e2.logBuf.String())
	_ = hits
}

func TestSTSConfig(t *testing.T) {
	base := func(ar *AssumeRole) []Secret {
		return []Secret{
			{Name: "K", Placeholder: "AKIAproxymanaged0000", Hosts: []string{"s3.example.com"}, SigV4: &SigV4{SecretKey: "S", AssumeRole: ar}},
			{Name: "S", Placeholder: "proxymanaged-secret-00000", Hosts: []string{"s3.example.com"}},
		}
	}
	good := AssumeRole{URL: "https://sts.us-west-2.amazonaws.com/", RoleARN: stsRole}
	for name, tc := range map[string]struct {
		mod  func(*AssumeRole, []Secret)
		want string
	}{
		"good":             {func(*AssumeRole, []Secret) {}, ""},
		"http":             {func(a *AssumeRole, _ []Secret) { a.URL = "http://sts.amazonaws.com/" }, "https://host/"},
		"query":            {func(a *AssumeRole, _ []Secret) { a.URL = "https://sts.amazonaws.com/?Action=x" }, "no query"},
		"wildcard":         {func(a *AssumeRole, _ []Secret) { a.URL = "https://*.amazonaws.com/" }, "one host"},
		"query location":   {func(_ *AssumeRole, s []Secret) { s[0].Query = []string{"k"} }, "no other location"},
		"cookie location":  {func(_ *AssumeRole, s []Secret) { s[0].Cookie = []string{"k"} }, "no other location"},
		"no role":          {func(a *AssumeRole, _ []Secret) { a.RoleARN = "" }, "role_arn"},
		"role with space":  {func(a *AssumeRole, _ []Secret) { a.RoleARN = stsRole + " x" }, "role_arn"},
		"short":            {func(a *AssumeRole, _ []Secret) { a.DurationSeconds = 60 }, "900 to 43200"},
		"long":             {func(a *AssumeRole, _ []Secret) { a.DurationSeconds = 50000 }, "900 to 43200"},
		"policy array":     {func(a *AssumeRole, _ []Secret) { a.Policy = []byte(`[1]`) }, "JSON object"},
		"region":           {func(a *AssumeRole, _ []Secret) { a.Region = "US East" }, "region"},
		"another location": {func(_ *AssumeRole, s []Secret) { s[0].Headers = []string{"X-Key"} }, "no other location"},
	} {
		t.Run(name, func(t *testing.T) {
			ar := good
			ss := base(&ar)
			tc.mod(&ar, ss)
			b, _ := jsonMarshal(Config{Secrets: ss})
			_, err := parseConfig(b, "c.json")
			switch {
			case tc.want == "" && name == "good" && err != nil:
				t.Fatal(err)
			case tc.want == "" && name != "good" && err == nil:
				t.Fatal("accepted")
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
	for u, want := range map[string]string{
		"https://sts.amazonaws.com/":                "us-east-1",
		"https://sts.eu-west-1.amazonaws.com/":      "eu-west-1",
		"https://sts.cn-north-1.amazonaws.com.cn/":  "cn-north-1",
		"https://sts-fips.us-east-2.amazonaws.com/": "us-east-2",
		"https://minio.example.com:9000/":           "us-east-1",
		"https://sts.example.com/":                  "us-east-1",
	} {
		if got := (&AssumeRole{URL: u}).region(); got != want {
			t.Errorf("%s: region %s, want %s", u, got, want)
		}
	}
	if got := (&AssumeRole{URL: "https://sts.amazonaws.com/", Region: "eu-central-1"}).region(); got != "eu-central-1" {
		t.Errorf("explicit region: %s", got)
	}
}

// The store's bytes for a binding that assumes a role never change: the
// session lives in memory (a restart asks STS again).
func TestSTSStoreUntouched(t *testing.T) {
	e := newTestEnv(t)
	f, _ := e.withSTS(t)
	stat := func() string {
		var s string
		for _, n := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"} {
			fi, err := os.Stat(filepath.Join(e.storeDir, n))
			if err != nil {
				t.Fatal(err)
			}
			s += fmt.Sprint(fi.ModTime().UnixNano(), fi.Size())
		}
		return s
	}
	before := stat()
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/b/k", nil)
	clientSign(t, req, "s3", payloadUnsigned, false, "x-amz-content-sha256", "x-amz-date")
	if resp, out := e.send(t, req); resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, out)
	}
	if stat() != before || f.calls.Load() != 1 {
		t.Errorf("store touched, or %d STS calls", f.calls.Load())
	}
}

func TestAWSErrorCode(t *testing.T) {
	for _, tc := range []struct {
		hdr, body string
		want      string
	}{
		{"", "<Error><Code>ExpiredToken</Code><Message>x</Message></Error>", "ExpiredToken"},
		{"", `<?xml version="1.0" encoding="ISO-8859-1"?><Error><Code>InvalidToken</Code></Error>`, "InvalidToken"},
		{"", "<ErrorResponse><Error><Type>Sender</Type><Code>InvalidClientTokenId</Code></Error></ErrorResponse>", "InvalidClientTokenId"},
		{"", "<Response><Errors><Error><Code>AuthFailure</Code></Error></Errors></Response>", "AuthFailure"},
		{"", `{"__type":"com.amazon.coral.service#ExpiredTokenException","message":"x"}`, "ExpiredTokenException"},
		{"", `{"code":403,"__type" : "UnrecognizedClientException"}`, "UnrecognizedClientException"},
		{"ExpiredTokenException:http://internal.amazon.com/coral/com.amazon.coral.service/", "", "ExpiredTokenException"},
		{"com.amazon.coral.service#ExpiredTokenException", "", "ExpiredTokenException"},
		// An echo of client input names no code.
		{"", "<Error><Code>AccessDenied</Code><Message>you sent &lt;Code&gt;ExpiredToken&lt;/Code&gt;</Message></Error>", "AccessDenied"},
		{"", `{"__type":"ValidationException","message":"<Code>ExpiredToken</Code> \"__type\":\"ExpiredToken\""}`, "ValidationException"},
		{"", `{"message":"<Error><Code>ExpiredToken</Code></Error>"}`, ""},
		{"", "not an error body", ""},
		{"", "<Error><Code>ExpiredToken</Code>" + strings.Repeat("x", 70<<10) + "</Error>", ""}, // past 64 KiB: not read whole, no code
	} {
		r := &http.Response{Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body)), ContentLength: -1}
		if tc.hdr != "" {
			r.Header.Set("X-Amzn-Errortype", tc.hdr)
		}
		got := "(not called)"
		awsErrorCode(r, func(c string) { got = c })
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if got != tc.want {
			t.Errorf("%q %.80q: %q, want %q", tc.hdr, tc.body, got, tc.want)
		}
		if string(b) != tc.body {
			t.Errorf("body changed: %.80q", b)
		}
	}
	// A body closed early: done is still called, once.
	calls := 0
	r := &http.Response{Header: http.Header{}, Body: io.NopCloser(strings.NewReader("<Error><Code>ExpiredToken</Code></Error>"))}
	awsErrorCode(r, func(string) { calls++ })
	_, _ = r.Body.Read(make([]byte, 5))
	r.Body.Close()
	r.Body.Close()
	if calls != 1 {
		t.Errorf("done called %d times", calls)
	}
}

// An STS error code is shown only as letters and dots, scrubbed of the
// long-term pair: a hostile endpoint could answer a value as its code.
func TestSTSCode(t *testing.T) {
	pairs := []pair{{"AKIA" + "LETTERSONLYKEYID", "<access key id>"}}
	for body, want := range map[string]string{
		"<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>":              "AccessDenied",
		"<ErrorResponse><Error><Code>AKIA" + "LETTERSONLYKEYID</Code></Error></ErrorResponse>": "<access key id>",
		"<ErrorResponse><Error><Code>AKIA0123/x+y</Code></Error></ErrorResponse>":              "no credentials",
		"garbage": "no credentials",
	} {
		if got := stsCode([]byte(body), pairs); got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}
