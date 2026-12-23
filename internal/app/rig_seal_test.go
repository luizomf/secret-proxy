package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// TestRigSeal: libsodium (PyNaCl's SealedBox), holding the repository's
// key as GitHub does, opens what the proxy seals: the placeholder a
// client sealed to the proxy's key, and one sent in clear, both as the
// real value.
func TestRigSeal(t *testing.T) {
	r := needRig(t, "pyapi")
	e := newTestEnv(t)
	const host = "api.rig.proxytest.invalid"
	r.route(e, host, "pyapi")
	e.store(t, "NPM_TOKEN", realNPM)
	e.editConfig(t, func(c *Config) {
		c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, host) // the token the client sends GitHub
		c.Secrets = append(c.Secrets, Secret{Name: "NPM_TOKEN", Placeholder: phNPM, Seal: []string{"https://" + host + "/repos/o/r/actions/secrets/*"}})
	})
	auth := map[string]string{"Authorization": "Bearer " + ph, "Content-Type": "application/json"}
	resp, body := e.do("GET", "https://"+host+"/repos/o/r/actions/secrets/public-key", auth, "")
	var k struct {
		KeyID string `json:"key_id"`
		Key   string `json:"key"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &k) != nil {
		t.Fatalf("public key: %d %q", resp.StatusCode, body)
	}
	for name, ev := range map[string]string{"sealed": sealTo(t, k.Key, phNPM), "in clear": phNPM} {
		id := "seal-" + name
		auth["X-Rig-Id"] = id
		resp, body := e.do("PUT", "https://"+host+"/repos/o/r/actions/secrets/NPM_TOKEN", auth, `{"encrypted_value":"`+ev+`","key_id":"`+k.KeyID+`"}`)
		v := r.view("pyapi", id, 3*time.Second)
		if resp.StatusCode != http.StatusCreated || fmt.Sprint(v["plain"], v["auth"]) != fmt.Sprint([]string{realNPM}, []string{"Bearer " + realVal}) {
			t.Errorf("%s: %d %q; libsodium read %v", name, resp.StatusCode, body, v)
		}
	}
}
