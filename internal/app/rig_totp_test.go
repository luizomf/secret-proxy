package app

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestRigTOTPGitea: a real 2FA login. Gitea's API takes Basic
// credentials with the code in X-Gitea-OTP, its web login the password
// and then the code in a form, and both refuse a code already used
// (RFC 6238 §5.2). The password and the seed are in the store; the
// client sends only placeholders. Each code goes out once: a second
// request in a period waits for the next.
func TestRigTOTPGitea(t *testing.T) {
	r := needRig(t, "gitea")
	e := newTestEnv(t)
	const host = "gitea.rig.proxytest.invalid"
	r.route(e, host, "gitea")
	pw := "rig-" + randHex(16)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// Its own user: TestRigIssuedStore signs in as rigadmin without 2FA.
	if out, err := r.docker(ctx, "exec", "-T", "gitea", "gitea", "admin", "user", "create", "--username", "rigtotp",
		"--password", pw, "--email", "rigtotp@rig.proxytest.invalid", "--must-change-password=false"); err != nil {
		t.Fatalf("gitea user: %v %s", err, out)
	}
	// Bound from the start, so the proxy decrypts Gitea for the client
	// (the seed is stored once Gitea makes one). GITEA_OTP_REUSE, the
	// same seed with reuse, is the control.
	const phPW, phOTP, phReuse = "gp-proxymanagedGITEATOTPPW000000", "totpproxymanagedGITEAOTP000000", "totpproxymanagedGITEAOTPREUSE0"
	e.store(t, "GITEA_TOTP_PW", pw)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "GITEA_TOTP_PW", Placeholder: phPW, Hosts: []string{host}, Headers: []string{"Authorization"}, Form: []string{"password"}},
			Secret{Name: "GITEA_OTP", Placeholder: phOTP, Hosts: []string{host}, Headers: []string{"X-Gitea-Otp"}, Form: []string{"passcode"}, TOTP: &TOTP{}},
			Secret{Name: "GITEA_OTP_REUSE", Placeholder: phReuse, Hosts: []string{host}, Form: []string{"passcode"}, TOTP: &TOTP{Reuse: true}},
		)
	})
	base := "https://" + host
	// A browser of its own through the proxy, which sees the 303s.
	browser := func() *http.Client {
		c := e.client()
		c.Jar, _ = cookiejar.New(nil)
		c.Timeout = 75 * time.Second // a code may wait for its period
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return c
	}
	post := func(c *http.Client, path string, form url.Values) (int, string) {
		t.Helper()
		resp, err := c.PostForm(base+path, form)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("Location")
	}
	// Enrol 2FA as the user would, with the real password and a code of
	// the period before (Gitea allows one period of drift), so the
	// proxy's first code is a new one.
	c := browser()
	if st, loc := post(c, "/user/login", url.Values{"user_name": {"rigtotp"}, "password": {pw}}); st != http.StatusSeeOther || strings.Contains(loc, "login") {
		t.Fatalf("login before 2FA: %d %s", st, loc)
	}
	resp, err := c.Get(base + "/user/settings/security/two_factor/enroll")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := regexp.MustCompile(`enter the secret: ([A-Z2-7]+)`).FindSubmatch(page)
	if m == nil {
		t.Fatalf("no secret on the enrol page (%d)", resp.StatusCode)
	}
	seed, _, err := totpInput(string(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := totpSeed(seed)
	if st, loc := post(c, "/user/settings/security/two_factor/enroll", url.Values{"passcode": {(&TOTP{}).code(b, time.Now().Unix()/30-1)}}); st != http.StatusSeeOther || !strings.HasSuffix(loc, "/user/settings/security") {
		t.Fatalf("enrol: %d %s", st, loc)
	}
	e.store(t, "GITEA_OTP", totpStoredPrefix+seed)
	e.store(t, "GITEA_OTP_REUSE", totpStoredPrefix+seed)

	// The API, twice: the second request waits for the next period.
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("rigtotp:"+phPW))
	if st, body := totpDo(e, "GET", base+"/api/v1/user", map[string]string{"Authorization": basic}, ""); st != http.StatusUnauthorized {
		t.Fatalf("no code: %d %q; 2FA isn't on", st, body)
	}
	api := e.client()
	api.Timeout = 75 * time.Second
	for i := range 2 {
		req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/user", nil)
		req.Header.Set("Authorization", basic)
		req.Header.Set("X-Gitea-Otp", phOTP)
		resp, err := api.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"login":"rigtotp"`) {
			t.Errorf("API with the code, request %d: %d %q", i+1, resp.StatusCode, body)
		}
	}

	// The web login: password, then the code, a new period's again.
	login := func(ph string) bool {
		t.Helper()
		c := browser()
		if st, loc := post(c, "/user/login", url.Values{"user_name": {"rigtotp"}, "password": {phPW}}); st != http.StatusSeeOther || !strings.HasSuffix(loc, "/user/two_factor") {
			t.Fatalf("login, password step: %d %s", st, loc)
		}
		st, loc := post(c, "/user/two_factor", url.Values{"passcode": {ph}})
		return st == http.StatusSeeOther && !strings.Contains(loc, "two_factor")
	}
	if !login(phOTP) {
		t.Fatal("web login with the code: refused")
	}
	// Control: reuse sends this period's code, the one the login just
	// used, and Gitea refuses it.
	if login(phReuse) {
		t.Error("a code already used was taken: the server doesn't refuse reuse, so this test proves nothing")
	}
}

// TestRigTOTPParams: pyotp, as a server would, checks codes the proxy
// makes with each algorithm, digits and period, from a JSON body and a
// form.
func TestRigTOTPParams(t *testing.T) {
	r := needRig(t, "pyapi")
	e := newTestEnv(t)
	const host = "api.rig.proxytest.invalid"
	r.route(e, host, "pyapi")
	if err := os.MkdirAll(filepath.Join(r.dir, "out", "totp"), 0o755); err != nil {
		t.Fatal(err)
	}
	// reuse: the JSON and form rows share a period's code, no wait.
	for i, tt := range []*TOTP{{Reuse: true}, {Algorithm: "SHA256", Digits: 8, Period: 60, Reuse: true}, {Algorithm: "SHA512", Digits: 7, Period: 15, Reuse: true}} {
		name := "RIG_TOTP_" + strconv.Itoa(i)
		raw := make([]byte, 20)
		_, _ = rand.Read(raw)
		seed := base32.StdEncoding.EncodeToString(raw)
		if err := os.WriteFile(filepath.Join(r.dir, "out", "totp", name+".txt"), []byte(seed), 0o644); err != nil {
			t.Fatal(err)
		}
		e.store(t, name, totpStoredPrefix+seed)
		ph := "totpproxymanagedRIGTOTP" + strconv.Itoa(i) + "000000"
		e.editConfig(t, func(c *Config) {
			c.Secrets = append(c.Secrets, Secret{Name: name, Placeholder: ph, Hosts: []string{host}, JSON: []string{"/otp"}, Form: []string{"otp"}, TOTP: tt})
		})
		q := "/totp?name=" + name + "&algorithm=" + tt.alg() + "&digits=" + strconv.Itoa(tt.digits()) + "&period=" + strconv.FormatInt(tt.period(), 10)
		for _, tc := range []struct{ how, ctype, body string }{
			{"json", "application/json", `{"otp":"` + ph + `"}`},
			{"form", "application/x-www-form-urlencoded", "otp=" + ph},
		} {
			id := "totp-" + name + "-" + tc.how
			st, body := totpDo(e, "POST", "https://"+host+q, map[string]string{"Content-Type": tc.ctype, "X-Rig-Id": id}, tc.body)
			v := r.view("pyapi", id, 3*time.Second)
			if st != http.StatusOK || strings.Join(v["len"], "") != strconv.Itoa(tt.digits()) {
				t.Errorf("%s %s: %d %q; pyotp saw %v", tt, tc.how, st, body, v)
			}
		}
	}
}
