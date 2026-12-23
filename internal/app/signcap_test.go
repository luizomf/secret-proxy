package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// bodies.sign_mb: 0 or absent is the default (signBodyCap), anything
// outside 1-1024 is refused.
func TestSignMBValidate(t *testing.T) {
	for mb, ok := range map[int]bool{0: true, 1: true, signMBLimit: true, signMBLimit + 1: false, -1: false} {
		err := (&Config{Bodies: &BodyLimits{SignMB: mb}}).validate()
		if ok != (err == nil) || err != nil && !strings.Contains(err.Error(), "bodies.sign_mb") {
			t.Errorf("sign_mb %d: %v", mb, err)
		}
	}
	if got := (&Config{}).signCap(); got != signBodyCap {
		t.Errorf("default sign cap %d, want %d", got, signBodyCap)
	}
	if got := (&Config{Bodies: &BodyLimits{SignMB: 100}}).signCap(); got != 100*mib {
		t.Errorf("sign_mb 100: cap %d", got)
	}
}

// bodies.sign_mb sets the most body the proxy hashes for a SigV4
// request, up or down from the default.
func TestSignMBSigV4(t *testing.T) {
	oldMib, oldCap := mib, signBodyCap
	mib, signBodyCap = 1, 4 // sign_mb in bytes; a 4-byte default
	t.Cleanup(func() { mib, signBodyCap = oldMib, oldCap })
	e := newTestEnv(t)
	e.withSigV4(t, "")
	body := `{"prompt":"hi"}` // 15 bytes
	send := func() (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/model/x/invoke", strings.NewReader(body))
		req.Header.Set("X-Amz-Security-Token", awsTokenPh)
		clientSign(t, req, "bedrock", "!", false, "x-amz-date", "x-amz-security-token")
		return e.sendStatus(t, req)
	}
	if st, out := send(); st != 403 || !strings.Contains(out, "bodies.sign_mb") {
		t.Errorf("over the default: %d %s", st, out)
	}
	e.editConfig(t, func(c *Config) { c.Bodies = &BodyLimits{SignMB: 16} })
	if st, out := send(); st != 200 {
		t.Errorf("under sign_mb: %d %s", st, out)
	}
	e.editConfig(t, func(c *Config) { c.Bodies = &BodyLimits{SignMB: 8} })
	if st, out := send(); st != 403 || !strings.Contains(out, "over 8 MiB") {
		t.Errorf("over sign_mb: %d %s", st, out)
	}
}

// bodies.sign_mb also sets the most body the proxy holds to check an
// HMAC over it.
func TestSignMBHMAC(t *testing.T) {
	oldMib := mib
	mib = 1
	t.Cleanup(func() { mib = oldMib })
	try := func(signMB int) error {
		c := &Config{Bodies: &BodyLimits{SignMB: signMB}, Secrets: []Secret{{Name: "H", Placeholder: "proxymanagedHMAC0000000000", Hosts: []string{"h"}, HMAC: &HMAC{Header: "X-Sig", Message: "{body}"}}}}
		r := httptest.NewRequest(http.MethodPost, "https://h/p", io.NopCloser(strings.NewReader(strings.Repeat("x", 40))))
		r.ContentLength = -1
		r.Header.Set("X-Sig", "00")
		_, err := planHMAC(c, func(*Secret) bool { return true }, httptest.NewRecorder(), r, nil)
		return err
	}
	if err := try(16); err == nil || !strings.Contains(err.Error(), "more than 16 MiB") {
		t.Errorf("40 bytes under sign_mb 16 (bytes here): %v, want the cap", err)
	}
	if err := try(64); err != nil && strings.Contains(err.Error(), "MiB") {
		t.Errorf("40 bytes under sign_mb 64: %v, want no cap", err)
	}
}

// A body spooled to disk for a swap can't be signed whatever sign_mb
// says, and the refusal says so instead of naming the key.
func TestSignedBodySpooled(t *testing.T) {
	c := &Config{Bodies: &BodyLimits{SignMB: signMBLimit}, Secrets: []Secret{{Name: "H", Placeholder: "proxymanagedHMAC0000000000", Hosts: []string{"h"}, HMAC: &HMAC{Header: "X-Sig", Message: "{body}"}}}}
	r := httptest.NewRequest(http.MethodPost, "https://h/p", strings.NewReader("x"))
	r.Header.Set("X-Sig", "00")
	_, err := planHMAC(c, func(*Secret) bool { return true }, httptest.NewRecorder(), r, &reqBody{spooled: &spooledBody{}})
	if err == nil || !strings.Contains(err.Error(), "spooled") || strings.Contains(err.Error(), "sign_mb") {
		t.Errorf("got %v, want the spooled refusal", err)
	}
}
