package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
)

// TestRigSignerCheck: `check` tests each signing kind against a real
// server. It signs (or logs in) with the placeholder, the proxy signs
// again with the real value, and the server's answer is the verdict:
// Azurite's container list (Shared Key), the OCI verifier's namespace,
// Binance's signed endpoint (with its API key header beside the
// signature) and pyspnego's NTLM login.
func TestRigSignerCheck(t *testing.T) {
	r := needRig(t, "azurite", "pyapi", "ntlm")
	const azHost, ociHost, hmacHost, ntlmHost = "azurite.rig.proxytest.invalid", "oci.rig.proxytest.invalid", "hmac.rig.proxytest.invalid", "ntlm.rig.proxytest.invalid"
	e, state := doctorEnv(t, "/")
	r.route(e, azHost, "azurite")
	r.route(e, ociHost, "pyapi")
	r.route(e, hmacHost, "pyapi")
	r.route(e, ntlmHost, "ntlm")

	realKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&realKey.PublicKey)
	rigWrite(t, filepath.Join(r.dir, "out", "oci", strings.ReplaceAll(ociFingerprint(realKey), ":", "")+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	realDER, _ := x509.MarshalPKCS8PrivateKey(realKey)
	phKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	phDER, _ := x509.MarshalPKCS8PrivateKey(phKey)
	vals := map[string]string{"binance-key": "rig-REAL-binance-api-key-00000000", "binance-secret": "rig-REAL-binance-secret-0000000000"}
	for k, v := range vals {
		rigWrite(t, filepath.Join(r.dir, "out", "hmac", k), []byte(v))
	}
	e.store(t, "AZ_KEY", rigAzureKey)
	e.store(t, "OCI_KEY", base64.StdEncoding.EncodeToString(realDER))
	e.store(t, "BINANCE_KEY", vals["binance-key"])
	e.store(t, "BINANCE_SECRET", vals["binance-secret"])
	e.store(t, "WIN_PW", "rig ntlm pw, not a secret") // testdata/rig/ntlm/users
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "AZ_KEY", Placeholder: azurePlaceholder(0), Hosts: []string{azHost}, Azure: &Azure{Account: "rigaccount"}, CheckURL: "https://" + azHost + "/rigaccount?comp=list"},
			Secret{Name: "OCI_KEY", Placeholder: base64.StdEncoding.EncodeToString(phDER), Hosts: []string{ociHost}, OCI: &OCI{Tenancy: "ocid1.tenancy.oc1..rig", User: "ocid1.user.oc1..rig"}, CheckURL: "https://" + ociHost + "/oci/n/"},
			Secret{Name: "BINANCE_KEY", Placeholder: "bn-proxymanagedBINANCEKEY000000000", Hosts: []string{hmacHost}, Headers: []string{"X-MBX-APIKEY"}},
			Secret{
				Name: "BINANCE_SECRET", Placeholder: "bn-proxymanagedBINANCESECRET000000", Hosts: []string{hmacHost},
				HMAC:     &HMAC{Param: "signature", Message: "{query}{body}", Timestamp: "param:timestamp"},
				CheckURL: "https://" + hmacHost + "/binance/api/v3/order?symbol=BTCUSDT",
			},
			Secret{Name: "WIN_PW", Placeholder: "nt-proxymanagedRIGNTLM00000000000", Hosts: []string{ntlmHost}, NTLM: &NTLM{Username: "rig-ntlm", Domain: "RIG"}, CheckURL: "https://" + ntlmHost + "/a"},
		)
	})
	e.rebundle(t, r.caPEM())
	for _, name := range []string{"AZ_KEY", "OCI_KEY", "BINANCE_SECRET", "WIN_PW"} {
		t.Run(name, func(t *testing.T) {
			f := newFakeSys(t, "darwin")
			err := runCheck(state, e.cfgPath, []string{name}, f.SysEnv)
			out := f.out.String()
			if err != nil || !strings.Contains(out, name+": 200") {
				t.Errorf("%v\n%s", err, out)
			}
			noValue(t, "check "+name, out)
		})
	}
	// A stored value the server doesn't know (it rotated): the server
	// refuses, and check says so.
	rigWrite(t, filepath.Join(r.dir, "out", "hmac", "binance-secret"), []byte("rig-ROTATED-binance-secret-0000000"))
	f := newFakeSys(t, "darwin")
	if err := runCheck(state, e.cfgPath, []string{"BINANCE_SECRET"}, f.SysEnv); err == nil || strings.Contains(f.out.String(), "BINANCE_SECRET: 200") {
		t.Errorf("a wrong secret passed check: %v\n%s", err, f.out.String())
	}
}
