package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// signerBases are a valid secret of each signing kind.
func signerBases(t *testing.T) map[string]Secret {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	hosts := []string{"api.example.com:443"}
	return map[string]Secret{
		"azure": {Name: "S", Placeholder: azurePlaceholder(0), Hosts: hosts, Azure: &Azure{Account: "acct"}},
		"oci":   {Name: "S", Placeholder: base64.StdEncoding.EncodeToString(der), Hosts: hosts, OCI: &OCI{}},
		"hmac":  {Name: "S", Placeholder: "proxymanagedHMAC0000000000", Hosts: hosts, HMAC: &HMAC{Header: "X-Sig", Message: "{body}"}},
		"ntlm":  {Name: "S", Placeholder: "proxymanagedNTLM0000000000", Hosts: hosts, NTLM: &NTLM{Username: "u"}},
	}
}

// TestSignerAloneEveryLocation: a signing secret has no place its value
// travels. Every location field of Secret (found by reflection, so a
// new one is covered or fails here) is refused beside every kind: a
// json_base64 beside hmac sent base64 of the real key in the body.
func TestSignerAloneEveryLocation(t *testing.T) {
	notLocations := map[string]bool{"Hosts": true, "Scope": true, "Rotate": true} // Rotate: a token kind, refused as such
	values := map[string]string{"Headers": "X-Key", "Query": "key", "Path": "/v/{}", "JSON": "/key", "JSONBase64": "/key", "Form": "key", "Cookie": "key", "WebSocket": "/key", "GRPC": "/pkg.Svc/Method/1", "Seal": "/repos/*/secrets/*"}
	typ := reflect.TypeFor[Secret]()
	var fields []string
	for f := range typ.Fields() {
		if f.Type == reflect.TypeFor[[]string]() && f.IsExported() && !notLocations[f.Name] {
			fields = append(fields, f.Name)
		}
	}
	fields = append(fields, "WebSocketEvery")
	for kind, base := range signerBases(t) {
		if err := (&Config{Secrets: []Secret{base}}).validate(); err != nil {
			t.Fatalf("%s base: %v", kind, err)
		}
		for _, name := range fields {
			s := base
			f := reflect.ValueOf(&s).Elem().FieldByName(name)
			if f.Kind() == reflect.Bool {
				f.SetBool(true)
			} else {
				v, ok := values[name]
				if !ok {
					t.Fatalf("no test value for the location %s: add one, and make signerAlone refuse it", name)
				}
				f.Set(reflect.ValueOf([]string{v}))
			}
			if err := s.signerAlone(kind); err == nil {
				t.Errorf("%s with %s: signerAlone took it", kind, name)
			}
			if name == "Seal" {
				continue // seal's own checks refuse it first
			}
			err := (&Config{Secrets: []Secret{s}}).validate()
			if err == nil || !strings.Contains(err.Error(), "no other location") && !strings.Contains(err.Error(), "goes only on a stored value") {
				t.Errorf("%s with %s: %v", kind, name, err)
			}
		}
	}
}

// TestAddSignerJSONBase64: add refuses -json-base64 beside a signing
// kind instead of dropping it.
func TestAddSignerJSONBase64(t *testing.T) {
	f := newAddFixture(t)
	key := base64.StdEncoding.EncodeToString(make([]byte, 64))
	out, _, _, err := f.run(t, key, false, "-azure", "acct", "-json-base64", "/key", "-host", "h.example", "K")
	if err == nil || !strings.Contains(err.Error(), "goes alone") || strings.Contains(out, "added") {
		t.Fatalf("got %v, %q", err, out)
	}
	f.unchanged(t)
}

// TestTOTPNotBesideSigner: a totp block on a signing secret is refused.
func TestTOTPNotBesideSigner(t *testing.T) {
	for kind, s := range signerBases(t) {
		s.TOTP = &TOTP{}
		if err := (&Config{}).validateTOTP(&s); err == nil || !strings.Contains(err.Error(), "totp doesn't go with azure, oci, hmac or ntlm") {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

// TestOwnHintHeader: the hint header the proxy writes is its own, not
// the upstream's to respell.
func TestOwnHintHeader(t *testing.T) {
	if !ownHeaders[hintHeader] {
		t.Errorf("ownHeaders lacks %s", hintHeader)
	}
}

// TestHMACCompanionNotTOTP: check's hmac probe never adds a TOTP
// secret's placeholder (each would spend a code).
func TestHMACCompanionNotTOTP(t *testing.T) {
	const host = "api.example.com"
	cfg := &Config{Secrets: []Secret{
		{Name: "SIG", Placeholder: "proxymanagedSIG0000000000", Hosts: []string{host + ":443"}, HMAC: &HMAC{Header: "X-Sig", Message: "{path}"}},
		{Name: "OTP", Placeholder: "proxymanagedOTP0000000000", Hosts: []string{host + ":443"}, Headers: []string{"X-Otp"}, TOTP: &TOTP{}},
		{Name: "KEY", Placeholder: "proxymanagedKEY0000000000", Hosts: []string{host + ":443"}, Headers: []string{"X-Key"}},
	}}
	req := httptest.NewRequest(http.MethodGet, "https://"+host+"/v1/me", nil)
	if err := signHMACProbe(req, cfg, &cfg.Secrets[0]); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("X-Otp") != "" || req.Header.Get("X-Key") == "" {
		t.Errorf("companions: %v", req.Header)
	}
}

// TestJSONFindersAgree: json and json_base64 read a body the same way:
// one either finder refuses as not strict JSON (invalid UTF-8, a lone
// surrogate escape, a control byte) swaps at neither.
func TestJSONFindersAgree(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte(phB64))
	for name, extra := range map[string]string{
		"clean":          `"x"`,
		"invalid utf-8":  "\"\xff\"",
		"lone surrogate": `"\ud800"`,
		"control byte":   "\"a\x01b\"",
		"trailing value": `"x"} {"y":1`,
		"duplicate key":  `"x", "z": "y"`,
	} {
		body := `{"plain":"` + phB64 + `","b64":"` + b64 + `","z":` + extra + `}`
		found, _ := findJSON(strings.NewReader(body), []string{"/plain"}, phB64)
		plain := len(found) == 1
		sites, err := findJSONBase64([]byte(body), []string{"/b64"}, "B64_KEY", phB64)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if plain != (len(sites) == 1) {
			t.Errorf("%s: json swaps %v, json_base64 %v", name, plain, len(sites) == 1)
		}
		if name == "clean" && !plain {
			t.Errorf("clean: no swap")
		}
	}
}

// TestSpooledJSONBase64Noted: a body spooled past bodyMax goes out with
// its json_base64 location unread, and the log and Proxy-Status say so.
func TestSpooledJSONBase64Noted(t *testing.T) {
	spoolSmall(t)
	e := newTestEnv(t)
	e.store(t, "B64_KEY", "real-b64-value-0000000000000000")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "B64_KEY", Placeholder: phB64, Hosts: []string{apiHost}, JSONBase64: []string{"/key"}})
	})
	b64 := base64.StdEncoding.EncodeToString([]byte(phB64))
	for _, big := range []bool{false, true} {
		pad := ""
		if big {
			pad = strings.Repeat("0123456789abcdef", 1200)
		}
		code, hdr, _ := doClosed(e, http.MethodPost, "https://"+apiHost+"/t", map[string]string{"Content-Type": "application/json"}, `{"pad":"`+pad+`","key":"`+b64+`"}`)
		ps := hdr.Get("Proxy-Status")
		switch {
		case code != http.StatusOK:
			t.Fatalf("big=%v: status %d", big, code)
		case big:
			checkBodyNote(t, e, ps, "json_base64")
			if !strings.Contains(e.logBuf.String(), "json_base64 and protobuf locations went unread") {
				t.Error("the log doesn't say the json_base64 location went unread")
			}
		case strings.Contains(ps, "not inspected"):
			t.Errorf("a body held in memory: %q", ps)
		}
	}
	waitSpool(t, e)
}

// hmacHex is the hex HMAC-SHA256 of msg under key.
func hmacHex(key, msg string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

// TestHMACTwoBindingsRefused: a request signed with the placeholders of
// two hmac bindings is refused, not signed for the first alone (the
// second's signature would go out made with its placeholder).
func TestHMACTwoBindingsRefused(t *testing.T) {
	const a, b = "proxymanagedHMACA000000000", "proxymanagedHMACB000000000"
	c := &Config{Secrets: []Secret{
		{Name: "HA", Placeholder: a, Hosts: []string{"h.example:443"}, HMAC: &HMAC{Header: "X-Sig-A", Message: "{path}"}},
		{Name: "HB", Placeholder: b, Hosts: []string{"h.example:443"}, HMAC: &HMAC{Header: "X-Sig-B", Message: "{path}"}},
	}}
	raw := "GET /v1/x HTTP/1.1\r\nHost: h.example\r\nX-Sig-A: " + hmacHex(a, "/v1/x") + "\r\nX-Sig-B: " + hmacHex(b, "/v1/x") + "\r\n\r\n"
	_, _, err := planRaw(t, c, raw)
	var rf *refusal
	if !errors.As(err, &rf) || !strings.Contains(err.Error(), "HA and HB") {
		t.Errorf("got %v, want the two-bindings refusal", err)
	}
	one := "GET /v1/x HTTP/1.1\r\nHost: h.example\r\nX-Sig-B: " + hmacHex(b, "/v1/x") + "\r\n\r\n"
	if j, _, err := planRaw(t, c, one); err != nil || j == nil || j.key().Name != "HB" {
		t.Errorf("one binding: %v, %v", j, err)
	}
}

// TestJWTStoredSeedRefused: a jwt binding whose stored value is a TOTP
// seed fails closed with plain's refusal, managed or single_use.
func TestJWTStoredSeedRefused(t *testing.T) {
	for _, single := range []bool{false, true} {
		e := newTestEnv(t)
		e.store(t, "GH_APP", totpStoredPrefix+"JBSWY3DPEHPK3PXP")
		e.editConfig(t, func(c *Config) {
			c.Secrets = append(c.Secrets, Secret{
				Name: "GH_APP", Placeholder: phJWT, Hosts: []string{apiHost}, Headers: []string{"Authorization"},
				JWT: &JWT{Claims: map[string]json.RawMessage{"iss": json.RawMessage(`"1"`)}, SingleUse: single},
			})
		})
		code, _, body := doClosed(e, http.MethodGet, "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + phJWT}, "")
		if code == http.StatusOK || !strings.Contains(body, "TOTP seed") || e.seenCount() != 0 {
			t.Errorf("single_use=%v: %d %q, sent %d", single, code, body, e.seenCount())
		}
	}
}

// TestNTLMHTTPSPinned: over intercepted HTTPS (HTTP/1.1), a login pins
// its client connection to an upstream connection of its own
// (upstreamFor); a request on another client connection shares the pool.
func TestNTLMHTTPSPinned(t *testing.T) {
	e := newTestEnv(t)
	dials := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.dialed)
	}
	u := "https://" + apiHost + "/echo"
	for range 2 {
		if code, _, _ := doClosed(e, http.MethodGet, u, nil, ""); code != http.StatusOK {
			t.Fatalf("plain: %d", code)
		}
	}
	pooled := dials()
	if code, _, _ := doClosed(e, http.MethodGet, u, map[string]string{"Authorization": "NTLM TlRMTVNTUAABAAAA"}, ""); code != http.StatusOK {
		t.Fatalf("login: %d", code)
	}
	if got := dials() - pooled; got != 1 {
		t.Errorf("a login took %d new upstream connection(s), want its own", got)
	}
	if code, _, _ := doClosed(e, http.MethodGet, u, nil, ""); code != http.StatusOK || dials() != pooled+1 {
		t.Errorf("a request after the login left the pool: %d dials", dials()-pooled)
	}
}
