package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRigIssuedStore: Gitea creates an access token and shows it once
// (POST /api/v1/users/{user}/tokens, at /sha1). The proxy stores it as
// GITEA_TOKEN before the client sees the answer, which carries the
// placeholder; the client then reaches Gitea's API with that
// placeholder. The admin's password travels as a Basic placeholder.
func TestRigIssuedStore(t *testing.T) {
	r := needRig(t, "gitea")
	e := newTestEnv(t)
	const host = "gitea.rig.proxytest.invalid"
	r.route(e, host, "gitea")
	pw := "rig-" + randHex(16)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if out, err := r.docker(ctx, "exec", "-T", "gitea", "gitea", "admin", "user", "create", "--admin", "--username", "rigadmin",
		"--password", pw, "--email", "rigadmin@rig.proxytest.invalid", "--must-change-password=false"); err != nil && !strings.Contains(string(out), "already exists") {
		t.Fatalf("gitea admin: %v %s", err, out)
	}
	e.store(t, "GITEA_PASSWORD", pw)
	const phPW, phTok = "gp-proxymanagedGITEAPASSWORD0000", "0000proxymanagedGITEATOKEN000000000000000"
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "GITEA_PASSWORD", Placeholder: phPW, Hosts: []string{host}, Headers: []string{"Authorization"}},
			Secret{
				Name: "GITEA_TOKEN", Placeholder: phTok, Hosts: []string{host}, Headers: []string{"Authorization"},
				IssuedBy: &IssuedBy{URL: "https://" + host + "/api/v1/users/*/tokens", JSON: []string{"/sha1"}, Method: "POST", Store: true},
			})
	})
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("rigadmin:"+phPW))
	resp, body := e.do("POST", "https://"+host+"/api/v1/users/rigadmin/tokens",
		map[string]string{"Authorization": basic, "Content-Type": "application/json"}, `{"name":"rig-`+randHex(4)+`","scopes":["read:user"]}`)
	var tok struct {
		SHA1 string `json:"sha1"`
	}
	if resp.StatusCode != http.StatusCreated || json.Unmarshal([]byte(body), &tok) != nil || tok.SHA1 != phTok {
		t.Fatalf("create: %d %q", resp.StatusCode, body)
	}
	realTok := e.stored(t, "GITEA_TOKEN")
	if len(realTok) != 40 || strings.Contains(body, realTok) {
		t.Fatalf("stored %d chars; the answer holds it: %v", len(realTok), strings.Contains(body, realTok))
	}
	resp, body = e.do("GET", "https://"+host+"/api/v1/user", map[string]string{"Authorization": "token " + phTok}, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"login":"rigadmin"`) {
		t.Errorf("with the token's placeholder: %d %q", resp.StatusCode, body)
	}
	// The listing names tokens without their value: it passes.
	resp, body = e.do("GET", "https://"+host+"/api/v1/users/rigadmin/tokens", map[string]string{"Authorization": basic}, "")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, realTok) {
		t.Errorf("listing: %d %q", resp.StatusCode, body)
	}
}

// TestRigIssuedStoreAlso: a Gitea OAuth2 application's client secret,
// created (POST /api/v1/user/applications/oauth2) and regenerated (PATCH
// .../oauth2/{id}, Gitea's only way to rotate it), both at
// /client_secret: each is stored as GITEA_APP_SECRET, and the
// placeholder then passes Gitea's client check at its token endpoint
// (a bogus code fails after it, "client is not authorized"; a wrong
// secret fails before, "invalid client secret").
func TestRigIssuedStoreAlso(t *testing.T) {
	r := needRig(t, "gitea")
	e := newTestEnv(t)
	const host = "gitea.rig.proxytest.invalid"
	r.route(e, host, "gitea")
	pw := "rig-" + randHex(16)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	user := "rigapp" + randHex(3)
	if out, err := r.docker(ctx, "exec", "-T", "gitea", "gitea", "admin", "user", "create", "--username", user,
		"--password", pw, "--email", user+"@rig.proxytest.invalid", "--must-change-password=false"); err != nil {
		t.Fatalf("gitea user: %v %s", err, out)
	}
	e.store(t, "GITEA_PASSWORD", pw)
	const phPW, phApp = "gp-proxymanagedGITEAPASSWORD0000", "gs-proxymanagedGITEAAPPSECRET000000000000"
	apps := "https://" + host + "/api/v1/user/applications/oauth2"
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "GITEA_PASSWORD", Placeholder: phPW, Hosts: []string{host}, Headers: []string{"Authorization"}},
			Secret{
				Name: "GITEA_APP_SECRET", Placeholder: phApp, Hosts: []string{host}, Form: []string{"client_secret"},
				IssuedBy: &IssuedBy{
					URL: apps, Method: "POST", JSON: []string{"/client_secret"}, Store: true,
					Also: []IssuedBy{{URL: apps + "/*", Method: "PATCH", JSON: []string{"/client_secret"}}},
				},
			})
	})
	hdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+phPW)), "Content-Type": "application/json"}
	const cb = "https://app.rig.proxytest.invalid/cb"
	app := `{"name":"rig-app","redirect_uris":["` + cb + `"],"confidential_client":true}`
	var got struct {
		ID           int64  `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	code, body := e.call("POST", apps, hdr, app)
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &got) != nil || got.ClientSecret != phApp {
		t.Fatalf("create: %d %q", code, body)
	}
	clientCheck := func(when, secret, want string) {
		t.Helper()
		form := url.Values{
			"grant_type": {"authorization_code"}, "client_id": {got.ClientID}, "client_secret": {secret},
			"code": {"bogus"}, "redirect_uri": {cb},
		}.Encode()
		code, body := e.call("POST", "https://"+host+"/login/oauth/access_token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, form)
		if !strings.Contains(body, want) {
			t.Fatalf("%s, the token endpoint: %d %q, want %q", when, code, body, want)
		}
	}
	first := e.stored(t, "GITEA_APP_SECRET")
	clientCheck("created", phApp, "client is not authorized")
	code, body = e.call("PATCH", apps+"/"+strconv.FormatInt(got.ID, 10), hdr, app)
	if code != http.StatusOK || json.Unmarshal([]byte(body), &got) != nil || got.ClientSecret != phApp {
		t.Fatalf("regenerate: %d %q", code, body)
	}
	if second := e.stored(t, "GITEA_APP_SECRET"); second == first || strings.Contains(body, second) {
		t.Fatalf("regenerated: stored the same secret %v, or the answer holds it", second == first)
	}
	clientCheck("regenerated", phApp, "client is not authorized")
	clientCheck("the secret regenerated away", first, "invalid client secret")
}
