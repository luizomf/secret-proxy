package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

// added reads back what add wrote: the config's entry (the config
// still valid) and the stored value.
func (f *addFixture) added(t *testing.T, name string) (Secret, string) {
	t.Helper()
	c, err := loadConfig(f.cfgPath) // and valid
	if err != nil {
		t.Fatal(err)
	}
	s := c.secret(name)
	if s == nil {
		t.Fatalf("%s not in the config", name)
	}
	st, err := store.New("dir:" + f.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	return *s, v
}

// TestAddSigners: one add per signing kind writes the entry, a
// placeholder of the value's shape, and the value; and says how a
// client uses the placeholder.
func TestAddSigners(t *testing.T) {
	t.Run("azure", testAddAzure)
	t.Run("oci", testAddOCI)
	t.Run("hmac", testAddHMAC)
	t.Run("hmac base64 key", testAddHMACBase64)
	t.Run("hmac hex key", testAddHMACHex)
	t.Run("ntlm", testAddNTLM)
}

func testAddAzure(t *testing.T) {
	f := newAddFixture(t)
	key := base64.StdEncoding.EncodeToString(make([]byte, 64))
	out, _, _, err := f.run(t, key, false, "-azure", "devacct", "-host", "devacct.blob.core.windows.net", "AZ_KEY")
	if err != nil {
		t.Fatal(err)
	}
	s, v := f.added(t, "AZ_KEY")
	if s.Azure == nil || s.Azure.Account != "devacct" || v != key {
		t.Fatalf("entry %+v, value stored: %v", s, v == key)
	}
	if b, err := base64.StdEncoding.DecodeString(s.Placeholder); err != nil || len(b) != 64 {
		t.Errorf("placeholder %q isn't a 64-byte key in base64", s.Placeholder)
	}
	if !strings.Contains(out, "AccountName=devacct;AccountKey=$AZ_KEY") {
		t.Errorf("no connection string:\n%s", out)
	}
	noValue(t, "add -azure", out)
}

func testAddOCI(t *testing.T) {
	f := newAddFixture(t)
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	const ids = "ocid1.tenancy.oc1..aaa/ocid1.user.oc1..bbb"
	if _, _, _, err := f.run(t, pemKey, true, "-oci", ids, "-host", "objectstorage.sa-saopaulo-1.oraclecloud.com", "OCI_KEY"); err == nil || !strings.Contains(err.Error(), "pipe it") {
		t.Fatalf("a key typed at a prompt: %v", err)
	}
	out, _, _, err := f.run(t, pemKey, false, "-oci", ids, "-host", "objectstorage.sa-saopaulo-1.oraclecloud.com", "OCI_KEY")
	if err != nil {
		t.Fatal(err)
	}
	s, v := f.added(t, "OCI_KEY")
	stored, _ := ociParseKey(v)
	ph, err := ociParseKey(s.Placeholder)
	if s.OCI == nil || s.OCI.Tenancy != "ocid1.tenancy.oc1..aaa" || s.OCI.User != "ocid1.user.oc1..bbb" || stored == nil || !stored.Equal(k) || err != nil {
		t.Fatalf("entry %+v, stored the key: %v, placeholder a key: %v", s.OCI, stored != nil && stored.Equal(k), err)
	}
	if !strings.Contains(out, "fingerprint="+ociFingerprint(ph)) || !strings.Contains(out, "tenancy=ocid1.tenancy.oc1..aaa") || !strings.Contains(out, "BEGIN PRIVATE KEY") {
		t.Errorf("no SDK config for the placeholder:\n%s", out)
	}
	if strings.Contains(out, ociFingerprint(k)) {
		t.Error("printed the real key's fingerprint")
	}
}

func testAddHMAC(t *testing.T) {
	f := newAddFixture(t)
	const secret = "binance-secret-0123456789abcdefABCDEF0123456789abcdefABCDEF012345"
	out, _, _, err := f.run(t, secret, false, "-hmac-param", "signature", "-hmac-message", "{query}{body}", "-hmac-timestamp", "param:timestamp", "-host", "api.binance.com", "BN_SECRET")
	if err != nil {
		t.Fatal(err)
	}
	noValue(t, "add -hmac", out)
	s, v := f.added(t, "BN_SECRET")
	if s.HMAC == nil || s.HMAC.Param != "signature" || s.HMAC.Timestamp != "param:timestamp" || v != secret {
		t.Fatalf("entry %+v", s.HMAC)
	}
	if len(s.Placeholder) != len(secret) || !strings.Contains(s.Placeholder, placeholderMark) {
		t.Errorf("placeholder %q isn't the value's shape", s.Placeholder)
	}
}

func testAddHMACBase64(t *testing.T) {
	f := newAddFixture(t)
	key := base64.StdEncoding.EncodeToString([]byte("a 40-byte webhook key, base64-encoded..."))
	out, _, _, err := f.run(t, key, false, "-hmac-header", "X-Sig", "-hmac-prefix", "sha256=", "-hmac-message", "{body}", "-hmac-key", "base64", "-host", "hooks.example.com", "HOOK_KEY")
	if err != nil {
		t.Fatal(err)
	}
	noValue(t, "add -hmac-key base64", out)
	s, _ := f.added(t, "HOOK_KEY")
	if b, err := base64.StdEncoding.Strict().DecodeString(s.Placeholder); err != nil || len(b) != 40 || !strings.HasPrefix(s.Placeholder, placeholderMark) {
		t.Errorf("placeholder %q isn't a 40-byte key in base64", s.Placeholder)
	}
}

func testAddNTLM(t *testing.T) {
	f := newAddFixture(t)
	out, _, _, err := f.run(t, "Winter2026!", false, "-ntlm", `CORP\svc-agent`, "-host", "intranet.example.com", "WIN_PW")
	if err != nil {
		t.Fatal(err)
	}
	s, v := f.added(t, "WIN_PW")
	if s.NTLM == nil || s.NTLM.Username != "svc-agent" || s.NTLM.Domain != "CORP" || v != "Winter2026!" {
		t.Fatalf("entry %+v", s.NTLM)
	}
	if !strings.Contains(out, `curl --ntlm -u "CORP\\svc-agent:$WIN_PW" https://intranet.example.com/`) {
		t.Errorf("no curl line:\n%s", out)
	}
	noValue(t, "add -ntlm", out)
}

// TestAddSignerErrors: each refusal names the fix and changes nothing.
func TestAddSignerErrors(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 64))
	for _, c := range []struct {
		name, input string
		args        []string
		want        string
	}{
		{"two kinds", key, []string{"-azure", "acct", "-ntlm", "u", "-host", "h.example", "K"}, "one kind per secret"},
		{"a location", key, []string{"-azure", "acct", "-header", "authorization", "-host", "h.example", "K"}, "goes alone"},
		{"totp too", key, []string{"-azure", "acct", "-totp", "-host", "h.example", "K"}, "goes alone"},
		{"sigv4 too", key, []string{"-ntlm", "u", "-sigv4", "AWS_SECRET", "-host", "h.example", "K"}, "goes alone"},
		{"no host", key, []string{"-azure", "acct", "K"}, "add -host HOST"},
		{"bad account", key, []string{"-azure", "My-Acct", "-host", "h.example", "K"}, "lowercase letters and digits"},
		{"not a key", "not base64!", []string{"-azure", "acct", "-host", "h.example", "K"}, "isn't an account key"},
		{"oci ids", "x", []string{"-oci", "tenancy", "-host", "h.example", "K"}, "-oci TENANCY/USER"},
		{"hmac half", "x", []string{"-hmac-header", "X-Sig", "-host", "h.example", "K"}, "needs -hmac-message"},
		{"hmac bad template", "x", []string{"-hmac-header", "X-Sig", "-hmac-message", "{nope}", "-host", "h.example", "K"}, "-hmac-*: hmac message"},
		{"hmac hex value", "not hex", []string{"-hmac-header", "X-Sig", "-hmac-message", "{body}", "-hmac-key", "hex", "-host", "h.example", "K"}, "isn't a hex key"},
		{"hmac timestamp format", "x", []string{"-hmac-header", "X-Sig", "-hmac-message", "{body}", "-hmac-timestamp-format", "nope", "-host", "h.example", "K"}, "timestamp_format"},
		{"taken", key, []string{"-azure", "acct", "-host", "h.example", "OLD_KEY"}, "secret-proxy set OLD_KEY"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newAddFixture(t)
			_, _, _, err := f.run(t, c.input, false, c.args...)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			f.unchanged(t)
		})
	}
}

func testAddHMACHex(t *testing.T) {
	f := newAddFixture(t)
	key := hex.EncodeToString([]byte("a 24-byte hex hmac key.."))
	out, _, _, err := f.run(t, key, false, "-hmac-header", "X-Sig", "-hmac-message", "{body}", "-hmac-key", "hex", "-host", "hooks.example.com", "HEX_KEY")
	if err != nil {
		t.Fatal(err)
	}
	s, _ := f.added(t, "HEX_KEY")
	if b, err := hex.DecodeString(s.Placeholder); err != nil || len(b) != 24 || !strings.HasPrefix(string(b), placeholderMark) {
		t.Errorf("placeholder %q isn't a marked 24-byte key in hex", s.Placeholder)
	}
	if !strings.Contains(out, "can't spell the proxymanaged mark") {
		t.Errorf("no note on the mark:\n%s", out)
	}
	noValue(t, "add -hmac-key hex", out)
}

// TestMarkedBase64: the text reads proxymanaged and decodes, strictly,
// to n bytes, whatever n mod 3.
func TestMarkedBase64(t *testing.T) {
	for n := 12; n <= 66; n++ {
		p := markedBase64(n, 7)
		b, err := base64.StdEncoding.Strict().DecodeString(p)
		if err != nil || len(b) != n || !strings.HasPrefix(p, placeholderMark) {
			t.Errorf("n=%d: %q (%d bytes, %v)", n, p, len(b), err)
		}
	}
}
