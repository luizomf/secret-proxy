package app

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// noRead is a body that must stay unread.
type noRead struct{ t *testing.T }

func (b noRead) Read([]byte) (int, error) {
	b.t.Error("the body was read")
	return 0, io.EOF
}

// TestSignedBodyOverCap: a chunked body over the cap goes upstream
// whole, though too big to sign.
func TestSignedBodyOverCap(t *testing.T) {
	body := "a=1&b=" + strings.Repeat("x", 40)
	r := httptest.NewRequest(http.MethodPost, "https://h/p", io.NopCloser(strings.NewReader(body)))
	r.ContentLength = -1 // chunked: the size shows only by reading
	if _, err := readSignedBody(httptest.NewRecorder(), r, nil, 16); !errors.Is(err, errBodyCap) {
		t.Fatalf("got %v, want the cap", err)
	}
	if got, _ := io.ReadAll(r.Body); string(got) != body {
		t.Errorf("the body went on as %q", got)
	}
}

// TestHMACUnsignedUnread: a request to an hmac {body} host without the
// signature's header streams through, its body unread.
func TestHMACUnsignedUnread(t *testing.T) {
	c := &Config{Secrets: []Secret{{Name: "H", Placeholder: "proxymanagedHMAC0000000000", Hosts: []string{"h"}, HMAC: &HMAC{Header: "X-Sig", Message: "{body}"}}}}
	r := httptest.NewRequest(http.MethodPost, "https://h/p", io.NopCloser(noRead{t}))
	r.ContentLength = -1
	if _, err := planHMAC(c, func(*Secret) bool { return true }, httptest.NewRecorder(), r, nil); !errors.Is(err, errNoJob) {
		t.Errorf("got %v, want no job", err)
	}
}

// TestHMACTimestampSigned: a param timestamp is read only where the
// message signs it.
func TestHMACTimestampSigned(t *testing.T) {
	now := strconv.FormatInt(time.Now().UnixMilli(), 10)
	r := httptest.NewRequest(http.MethodPost, "https://h/p?timestamp="+now, nil)
	bodyOnly := &HMAC{Param: "signature", Message: "{body}", Timestamp: "param:timestamp"}
	if err := hmacTimestamp(bodyOnly, r, []byte(`{"a":1}`), false); err == nil {
		t.Error("read the timestamp from the unsigned query")
	}
	r.URL.RawQuery = "timestamp=1" // unsigned and stale: not read
	if err := hmacTimestamp(bodyOnly, r, []byte("a=1&timestamp="+now), true); err != nil {
		t.Errorf("the signed form body's timestamp: %v", err)
	}
	r.URL.RawQuery = "timestamp=" + now
	if err := hmacTimestamp(&HMAC{Param: "signature", Message: "{query}", Timestamp: "param:timestamp"}, r, nil, false); err != nil {
		t.Errorf("the signed query's timestamp: %v", err)
	}
}

// TestNTLMCarryWithoutSigners: a connection logged in with an ntlm
// secret since dropped from the config is refused, though the config
// now holds no signer at all.
func TestNTLMCarryWithoutSigners(t *testing.T) {
	nc, done := newNTLMConn()
	defer done()
	nc.authed = "GONE"
	r := httptest.NewRequest(http.MethodGet, "https://h/", nil)
	r = r.WithContext(context.WithValue(r.Context(), ntlmConnKey{}, nc))
	_, _, err := planResign(httptest.NewRecorder(), &Config{}, nil, "h", "443", true, false, nil, nil, r)
	var rf *refusal
	if !errors.As(err, &rf) || !strings.Contains(err.Error(), "no longer in the config") {
		t.Errorf("got %v, want the login-gone refusal", err)
	}
}

// TestNTLMRefusedLoginRetires: a 401 to the proxy's AUTHENTICATE leaves
// nothing of that login: the next request gets a new upstream connection.
func TestNTLMRefusedLoginRetires(t *testing.T) {
	nc, done := newNTLMConn()
	defer done()
	nc.t = &http.Transport{}
	j := &ntlmJob{s: &Secret{Name: "S"}, nc: nc, auth: &ntlmAuth{}}
	j.response(&http.Response{StatusCode: http.StatusUnauthorized, Header: http.Header{}})
	if nc.t != nil || nc.authed != "" {
		t.Error("a refused login kept its upstream connection")
	}
}

// TestNTLMPlainHTTPNotPooled: over plain HTTP, where no client
// connection is pinned, a request carrying a login goes upstream on a
// connection of its own, closed after it; others share the pool.
func TestNTLMPlainHTTPNotPooled(t *testing.T) {
	e := newTestEnv(t)
	dials := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.dialed)
	}
	const u = "http://example.proxytest.invalid/echo"
	for range 2 {
		if code, _, _ := doClosed(e, http.MethodGet, u, nil, ""); code != http.StatusOK {
			t.Fatalf("plain: %d", code)
		}
	}
	pooled := dials()
	for _, auth := range []string{"NTLM TlRMTVNTUAABAAAA", "Negotiate TlRMTVNTUAADAAAA"} {
		if code, _, _ := doClosed(e, http.MethodGet, u, map[string]string{"Authorization": auth}, ""); code != http.StatusOK {
			t.Fatalf("plain login: %d", code)
		}
	}
	if got := dials() - pooled; got != 2 {
		t.Errorf("two plain-HTTP logins took %d new upstream connection(s), want one each", got)
	}
	if code, _, _ := doClosed(e, http.MethodGet, u, nil, ""); code != http.StatusOK || dials() != pooled+2 {
		t.Errorf("a request after the logins left the pool (or drew a login's connection): %d dials", dials()-pooled)
	}
}

// TestNTLMHTTPSOnly: NTLM is https-only. A plain connection carries no
// NTLM state today; were one to, a login on it would still be no job and
// leave the connection as it was.
func TestNTLMHTTPSOnly(t *testing.T) {
	nc, done := newNTLMConn()
	defer done()
	c := &Config{Secrets: []Secret{{Name: "NT", Placeholder: "nt-proxymanagedNTLM0000000", NTLM: &NTLM{Username: "u"}}}}
	r := httptest.NewRequest(http.MethodGet, "http://h/", nil)
	r.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(append(append([]byte{}, ntlmSig...), 1, 0, 0, 0)))
	r = r.WithContext(context.WithValue(r.Context(), ntlmConnKey{}, nc))
	_, err := planNTLM(c, func(*Secret) bool { return true }, false, r)
	if !errors.Is(err, errNoJob) || nc.negotiate != nil {
		t.Errorf("a NEGOTIATE over plain http: %v, negotiate kept %v", err, nc.negotiate != nil)
	}
}
