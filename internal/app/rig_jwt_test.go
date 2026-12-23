package app

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestRigJWT: PyJWT, as a real API would, verifies the JWTs the proxy
// signs for a placeholder: RS256 (a GitHub App's key), PS256, ES256 (an
// Apple .p8), ES384, ES512 and EdDSA in Authorization, and an Azure-style
// client_assertion in a form body, its aud checked.
func TestRigJWT(t *testing.T) {
	r := needRig(t, "pyapi")
	e := newTestEnv(t)
	const host = "api.rig.proxytest.invalid"
	r.route(e, host, "pyapi")
	if err := os.MkdirAll(filepath.Join(r.dir, "out", "jwt"), 0o755); err != nil {
		t.Fatal(err)
	}
	keys := jwtTestKeys(t)
	pss := keys["rsa-pkcs1"]
	pss.alg = "PS256"
	keys["rsa-pss"] = pss
	i := 0
	for name, k := range keys {
		i++
		t.Run(name, func(t *testing.T) {
			kid := "rig-" + name
			pub, _ := x509.MarshalPKIXPublicKey(k.pub)
			if err := os.WriteFile(filepath.Join(r.dir, "out", "jwt", kid+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o644); err != nil {
				t.Fatal(err)
			}
			sname := "RIG_JWT_" + strconv.Itoa(i)
			ph := "jw-proxymanagedRIGJWT" + strconv.Itoa(i) + "000000000000"
			stored, err := jwtKeyValue(k.pem)
			if err != nil {
				t.Fatal(err)
			}
			e.store(t, sname, stored)
			aud := "https://" + host + "/token"
			e.editConfig(t, func(c *Config) {
				c.Secrets = append(c.Secrets, Secret{
					Name: sname, Placeholder: ph, Hosts: []string{host},
					Headers: []string{"Authorization"}, Form: []string{"client_assertion"},
					JWT: &JWT{
						Claims: map[string]json.RawMessage{"iss": json.RawMessage(`"rig-` + name + `"`), "aud": json.RawMessage(strconv.Quote(aud))},
						Header: map[string]string{"kid": kid}, ExpiresIn: 540, Alg: map[bool]string{true: "PS256"}[k.alg == "PS256"],
					},
				})
			})
			for _, tc := range []struct {
				how, method, target, body string
				hdr                       map[string]string
			}{
				{"bearer", "GET", "/jwt", "", map[string]string{"Authorization": "Bearer " + ph}},
				{
					"assertion", "POST", "/jwt?aud=" + aud, "grant_type=client_credentials&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=" + ph,
					map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				},
			} {
				id := "jwt-" + name + "-" + tc.how
				tc.hdr["X-Rig-Id"] = id
				resp, body := e.do(tc.method, "https://"+host+tc.target, tc.hdr, tc.body)
				v := r.view("pyapi", id, 3*time.Second)
				if resp.StatusCode != http.StatusOK || fmt.Sprint(v["alg"], v["iss"], v["life"]) != fmt.Sprint([]string{k.alg}, []string{"rig-" + name}, []string{"540"}) {
					t.Errorf("%s: %d %q; PyJWT saw %v", tc.how, resp.StatusCode, body, v)
				}
			}
		})
	}
}
