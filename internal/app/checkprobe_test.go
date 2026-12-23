package app

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

// check signs its probe for a SigV4 pair with the two placeholders; the
// proxy signs it again with the real pair, which the fake S3 checks.
// Either name of the pair checks it, and a wrong stored secret fails
// with the fix.
func TestCheckSigV4(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	hits := e.withSigV4(t, "s3")
	e.editConfig(t, func(c *Config) {
		k := c.secret("AWS_ACCESS_KEY_ID")
		k.CheckURL, k.CheckMethod = "https://"+apiHost+"/bucket", "HEAD"
	})
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"} {
		f := newFakeSys(t, "darwin")
		if err := runCheck(state, e.cfgPath, []string{name}, f.SysEnv); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, f.out)
		}
		out := f.out.String()
		if !strings.Contains(out, "AWS_ACCESS_KEY_ID: 200 OK, the proxy swapped the real value in") || strings.Contains(out, "warning") {
			t.Errorf("%s: output:\n%s", name, out)
		}
		noValue(t, "check", out)
	}
	if hits.Load() < 4 { // each check: the signed probe and the keyless one
		t.Errorf("fake S3 saw %d requests", hits.Load())
	}

	if err := (store.DirStore{Dir: e.storeDir}).Set("AWS_SECRET_ACCESS_KEY", "WRONG/secret+0000000000000000000000"); err != nil {
		t.Fatal(err)
	}
	e.proxy.forceReload() // drops the cached value
	f := newFakeSys(t, "darwin")
	err := runCheck(state, e.cfgPath, []string{"AWS_ACCESS_KEY_ID"}, f.SysEnv)
	if err == nil || !strings.Contains(f.out.String(), "403") || !strings.Contains(err.Error(), "secret-proxy set AWS_ACCESS_KEY_ID") {
		t.Errorf("wrong secret: err %v\n%s", err, f.out)
	}
}

// An API that answers no GET before auth gets the method, body and
// content type check_method, check_body and check_content_type give;
// the keyless re-probe sends the same, so a 2xx without the key still
// warns.
func TestCheckPOST(t *testing.T) {
	e, state := doctorEnv(t, "/opencli")
	e.editConfig(t, func(c *Config) {
		k := c.secret("TEST_KEY")
		k.CheckMethod, k.CheckBody, k.CheckContentType = "POST", "\x00\x00\x00\x00\x00", "application/grpc"
	})
	f := newFakeSys(t, "darwin")
	if err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if out := f.out.String(); out != "TEST_KEY: 200 OK, the proxy swapped the real value in on the way out (access log: swapped TEST_KEY)\n" {
		t.Errorf("output:\n%s", out)
	}
	var keyless access
	for _, a := range e.accessEntries(t) {
		if a.Check != "" && a.CheckKeyless {
			keyless = a
		}
	}
	if keyless.Method != http.MethodPost || keyless.Status != 401 {
		t.Errorf("keyless probe: %+v", keyless)
	}

	// The same POST to an echo: 2xx without the key too, so it warns.
	e.editConfig(t, func(c *Config) { c.secret("TEST_KEY").CheckURL = "https://" + apiHost + "/echo" })
	f = newFakeSys(t, "darwin")
	if err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if out := f.out.String(); !strings.Contains(out, "warning: check_url answers 200 without any key too") {
		t.Errorf("output:\n%s", out)
	}
}

// check_method, check_body and check_content_type: with a check_url, a
// cheap method, a body only on POST.
func TestCheckRequestValidate(t *testing.T) {
	base := Secret{Name: "K", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"Authorization"}, CheckURL: "https://" + apiHost + "/x"}
	for name, tc := range map[string]struct {
		edit func(s *Secret)
		ok   bool
	}{
		"head":            {func(s *Secret) { s.CheckMethod = "HEAD" }, true},
		"post body":       {func(s *Secret) { s.CheckMethod, s.CheckBody, s.CheckContentType = "POST", "{}", "application/json" }, true},
		"post empty":      {func(s *Secret) { s.CheckMethod = "POST" }, true},
		"delete":          {func(s *Secret) { s.CheckMethod = "DELETE" }, false},
		"lower":           {func(s *Secret) { s.CheckMethod = "post" }, false},
		"body on GET":     {func(s *Secret) { s.CheckBody = "{}" }, false},
		"type on GET":     {func(s *Secret) { s.CheckContentType = "application/json" }, false},
		"no check_url":    {func(s *Secret) { s.CheckURL, s.CheckMethod = "", "POST" }, false},
		"bad type":        {func(s *Secret) { s.CheckMethod, s.CheckContentType = "POST", "a\nb" }, false},
		"big body":        {func(s *Secret) { s.CheckMethod, s.CheckBody = "POST", strings.Repeat("x", 70<<10) }, false},
		"sigv4 check_url": {func(s *Secret) { s.Headers, s.SigV4 = nil, &SigV4{SecretKey: "S"} }, true},
		"placeholder in body": {func(s *Secret) {
			s.CheckMethod, s.CheckBody, s.CheckContentType = "POST", `{"key":"`+ph+`"}`, "application/json"
		}, false},
	} {
		s := base
		tc.edit(&s)
		secrets := []Secret{s}
		if s.SigV4 != nil {
			secrets = append(secrets, Secret{Name: "S", Placeholder: ph2, Hosts: []string{apiHost}})
		}
		if err := (&Config{Secrets: secrets}).validate(); (err == nil) != tc.ok {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// serveOpenCLI is the fake upstream's /opencli: POST-only, like UGOS
// OpenCLI, so no GET gets to auth.
func serveOpenCLI(w http.ResponseWriter, r *http.Request, s seenReq) {
	switch {
	case r.Method != http.MethodPost:
		http.Error(w, "invalid gRPC full method", http.StatusUpgradeRequired)
	case !strings.HasSuffix(s.auth, " "+realVal):
		http.Error(w, "no key", http.StatusUnauthorized)
	case r.Header.Get("Content-Type") != "application/grpc" || s.body != "\x00\x00\x00\x00\x00":
		http.Error(w, "bad request", http.StatusBadRequest)
	default:
		fmt.Fprint(w, "ok\n")
	}
}

// check's SigV4 probe carries a session token only its own pair's: by
// the name's first word, never for assume_role (the proxy adds its
// session's), and not another pair's on the same host.
func TestCheckSessionToken(t *testing.T) {
	hosts := []string{apiHost + ":443"} // as the config loader writes it
	tok := Secret{Name: "AWS_SESSION_TOKEN", Placeholder: awsTokenPh, Hosts: hosts, Headers: []string{"X-Amz-Security-Token"}}
	cfg := &Config{Secrets: []Secret{tok}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodHead, "https://"+apiHost+"/bucket", nil)
	for name, tc := range map[string]struct {
		k    Secret
		want bool
	}{
		"own pair":    {Secret{Name: "AWS_ACCESS_KEY_ID", SigV4: &SigV4{}}, true},
		"other pair":  {Secret{Name: "R2_ACCESS_KEY_ID", SigV4: &SigV4{}}, false},
		"assume_role": {Secret{Name: "AWS_ACCESS_KEY_ID", SigV4: &SigV4{AssumeRole: &AssumeRole{}}}, false},
	} {
		if got := sessionToken(cfg, &tc.k, req) != nil; got != tc.want {
			t.Errorf("%s: token %v", name, got)
		}
	}
}

// check prints a grpc-status only as a one- or two-digit code, and a
// gRPC answer whose verdict it couldn't read (a bad code, a trailer past
// its 1 MiB read) is never OK.
func TestCheckGRPCStatusUnread(t *testing.T) {
	for _, tc := range []struct {
		ct, status string
		body       int
		want       string
	}{
		{"application/grpc", "0", 5, "0"},
		{"application/grpc", "16", 5, "16"},
		{"application/grpc", "123", 5, grpcUnread},
		{"application/grpc", "1\x1b[2J", 5, grpcUnread},
		{"application/grpc", "", 2 << 20, grpcUnread},
		{"application/grpc", "", 5, ""},
		{"application/json", "", 2 << 20, ""},
	} {
		h := http.Header{"Content-Type": {tc.ct}}
		if tc.status != "" {
			h.Set("Grpc-Status", tc.status)
		}
		resp := &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", tc.body)))}
		_, got := readProbe(resp)
		resp.Body.Close()
		r := probeResult{status: http.StatusOK, grpc: got}
		if got != tc.want || got == grpcUnread && (r.ok() || !strings.Contains(r.describe(), "unread")) {
			t.Errorf("%+v: grpc %q, ok %v, %q", tc, got, r.ok(), r.describe())
		}
		if strings.Contains(r.describe(), "\x1b") {
			t.Errorf("printed raw: %q", r.describe())
		}
	}
}
