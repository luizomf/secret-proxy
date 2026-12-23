package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSignerUncheckable: an oci secret without the OCIDs its keyId
// needs can't be checked, and check says what to add, sending nothing.
func TestSignerUncheckable(t *testing.T) {
	e, state := doctorEnv(t, "/")
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	e.store(t, "OCI_KEY", "unused")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "OCI_KEY", Placeholder: base64.StdEncoding.EncodeToString(der), Hosts: []string{apiHost}, OCI: &OCI{}, CheckURL: "https://" + apiHost + "/n/"})
	})
	f := newFakeSys(t, "darwin")
	err = runCheck(state, e.cfgPath, []string{"OCI_KEY"}, f.SysEnv)
	if err == nil || !strings.Contains(err.Error(), `add "tenancy" and "user" to OCI_KEY's "oci"`) {
		t.Errorf("got %v", err)
	}
	if n := len(e.allSeen()); n != 0 {
		t.Errorf("check sent %d request(s)", n)
	}
}

// TestSignerCheckConfig: the fields check uses are checked with the
// config.
func TestSignerCheckConfig(t *testing.T) {
	for _, c := range []struct {
		s    Secret
		want string
	}{
		{Secret{OCI: &OCI{Tenancy: "ocid1.tenancy.oc1..a"}}, "together"},
		{Secret{OCI: &OCI{Tenancy: "ocid1.tenancy.oc1..a", User: "ocid1.user/x"}}, "OCID"},
		{Secret{HMAC: &HMAC{TimestampFormat: "rfc822", Timestamp: "header:T"}}, "timestamp_format"},
		{Secret{HMAC: &HMAC{TimestampFormat: "iso"}}, "goes with timestamp"},
		{Secret{OCI: &OCI{Tenancy: "tenancy1", User: "user1"}}, "ocid1.tenancy"},
		{Secret{NTLM: &NTLM{Username: "u"}, CheckMethod: http.MethodPost}, "check signs a GET"},
	} {
		if err := c.s.validateSignerCheck(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: got %v, want %q", c.s, err, c.want)
		}
	}
	if err := (&Secret{OCI: &OCI{Tenancy: "ocid1.tenancy.oc1..a", User: "ocid1.user.oc1..b"}, HMAC: &HMAC{TimestampFormat: "iso", Timestamp: "header:T"}}).validateSignerCheck(); err != nil {
		t.Error(err)
	}
}

// TestSignerProbeShape: check's Table form goes by the service the host
// names, as the SAS planner reads it; an hmac probe carries only the
// companion keys usable at check_url.
func TestSignerProbeShape(t *testing.T) {
	az := &Secret{Placeholder: azurePlaceholder(0), Azure: &Azure{Account: "acct"}}
	for host, table := range map[string]bool{"acct.table.core.windows.net": true, "aztable.example.com": false, "acct.blob.core.windows.net": false} {
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/Tables", nil)
		signAzureProbe(req, az)
		if got := req.Header.Get("Accept") != ""; got != table {
			t.Errorf("%s: Table form %v, want %v", host, got, table)
		}
	}
	const host = "api.example.com"
	cfg := &Config{Secrets: []Secret{
		{Name: "SIG", Placeholder: "proxymanagedSIG0000000000", Hosts: []string{host + ":443"}, HMAC: &HMAC{Header: "X-Sig", Message: "{path}"}},
		{Name: "KEY", Placeholder: "proxymanagedKEY0000000000", Hosts: []string{host + ":443"}, Headers: []string{"X-Key"}},
		{Name: "ELSEWHERE", Placeholder: "proxymanagedOUT0000000000", Hosts: []string{host + ":443"}, Headers: []string{"X-Other"}, Scope: []string{"/other/**"}},
		{Name: "BOXED", Placeholder: "proxymanagedBOX0000000000", Hosts: []string{host + ":443"}, Headers: []string{"X-Boxed"}, SandboxOnly: true},
	}}
	req := httptest.NewRequest(http.MethodGet, "https://"+host+"/v1/me", nil)
	if err := signHMACProbe(req, cfg, &cfg.Secrets[0]); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("X-Key") == "" || req.Header.Get("X-Other") != "" || req.Header.Get("X-Boxed") != "" {
		t.Errorf("companions: %v", req.Header)
	}
}
