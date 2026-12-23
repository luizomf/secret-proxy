package app

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestRigDigest: real Digest clients (curl --digest, Python requests'
// HTTPDigestAuth) given only the placeholder as the password log in to
// real servers: Tomcat's DigestAuthenticator in MD5, SHA-256 and
// SHA-512-256, and httpd's mod_auth_digest, whose rspauth (its proof
// from the real password) reaches the client as the placeholder's.
func TestRigDigest(t *testing.T) {
	r := needRig(t, "tomcat", "httpd")
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	const tomcat, httpd = "tomcat.rig.proxytest.invalid", "httpd.rig.proxytest.invalid"
	const user, pw = "rig-digest", "rig digest pw, not a secret" // testdata/rig/{tomcat/digest/users.xml,httpd/htdigest}
	const ph = "dg-proxymanagedRIGDIGEST000000000"
	e := newTestEnv(t)
	r.route(e, tomcat, "tomcat")
	r.route(e, httpd, "httpd")
	e.store(t, "RIG_DIGEST", pw)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_DIGEST", Placeholder: ph, Hosts: []string{tomcat, httpd}, Digest: &Digest{Username: user}})
	})
	e.rebundle(t, r.caPEM())
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "UV_CACHE_DIR=" + uvCacheDir()}, e.optIn(t)...)
	run := func(name string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// The response Tomcat echoes is the one curl sent: hashed from the
	// placeholder (the proxy's own went upstream, and reads back as it).
	echoed := regexp.MustCompile(`auth=(Digest .*)`)
	for _, ctx := range []string{"digest-md5", "digest-sha256", "digest-sha512256"} {
		out, err := run("curl", "-sS", "--max-time", "20", "--digest", "-u", user+":"+ph, "https://"+tomcat+"/"+ctx+"/x?a=1")
		m := echoed.FindStringSubmatch(out)
		if err != nil || !strings.Contains(out, "user="+user) || m == nil {
			t.Errorf("curl %s: %v\n%s", ctx, err, out)
			continue
		}
		d, err := parseDigest(strings.TrimSpace(m[1]))
		if err == nil && d.supported() == "" {
			if want := d.response(user, ph, d.h("GET:"+d.params["uri"])); want != d.params["response"] {
				t.Errorf("%s: the echo isn't the client's response", ctx)
			}
		} else {
			t.Errorf("%s: echo %q: %v", ctx, m[1], err)
		}
		noValue(t, ctx, out)
	}
	// Without the proxy's answer the placeholder is just a wrong password.
	if out, _ := run("curl", "-sS", "--max-time", "20", "-o", "/dev/null", "-w", "%{http_code}", "--digest", "-u", user+":"+ph+"x", "https://"+tomcat+"/digest-md5/x"); out != "401" {
		t.Errorf("a wrong password: %s", out)
	}
	// httpd's rspauth: the one the placeholder gives (curl -v shows what
	// it sent; the proof covers that nonce, cnonce and nc).
	out, err := run("curl", "-sS", "-v", "--max-time", "20", "--digest", "-u", user+":"+ph, "https://"+httpd+"/digest/index.txt")
	sent := regexp.MustCompile(`(?m)^> Authorization: (Digest .*?)\r?$`).FindAllStringSubmatch(out, -1)
	info := regexp.MustCompile(`(?mi)^< Authentication-Info: (.*?)\r?$`).FindStringSubmatch(out)
	if err != nil || !strings.Contains(out, "\nin\n") && !strings.HasSuffix(strings.TrimSpace(out), "in") || len(sent) == 0 || info == nil {
		t.Fatalf("curl httpd: %v\n%s", err, out)
	}
	d, err := parseDigest(sent[len(sent)-1][1])
	if err != nil || d.supported() != "" {
		t.Fatalf("sent %q: %v", sent[len(sent)-1][1], err)
	}
	ia, err := parseDigest("Digest " + info[1] + `, response="00"`)
	if err != nil {
		t.Fatal(err)
	}
	if want := d.response(user, ph, d.h(":"+d.params["uri"])); ia.params["rspauth"] != want {
		t.Errorf("rspauth %s, want the placeholder's %s", ia.params["rspauth"], want)
	}
	if realResp := d.response(user, pw, d.h(":"+d.params["uri"])); strings.Contains(out, realResp) {
		t.Error("httpd's rspauth from the real password reached the client")
	}
	// Python requests, SHA-256. Fetched outside the proxy, then run
	// offline: through the proxy, uv's own index refresh (a stale cache)
	// meets the test CA and fails.
	warm := exec.Command("uv", "run", "--no-project", "--with", "requests", "python", "-c", "import requests")
	warm.Env = append(filterEnv(os.Environ(), "PROXY", "CERT", "BUNDLE"), "HOME="+t.TempDir(), "UV_CACHE_DIR="+uvCacheDir())
	if _, err := exec.LookPath("uv"); err == nil && warm.Run() == nil {
		env = append(env, "UV_OFFLINE=1")
		out, err := run("uv", "run", "--no-project", "--with", "requests", "python", "-c",
			`import requests, sys
from requests.auth import HTTPDigestAuth
r = requests.get(sys.argv[1], auth=HTTPDigestAuth(sys.argv[2], sys.argv[3]), timeout=20)
print(r.status_code, r.text)`, "https://"+tomcat+"/digest-sha256/py", user, ph)
		if err != nil || !strings.HasPrefix(out, "200 user="+user) && !strings.Contains(out, "\n200 user="+user) {
			t.Errorf("requests: %v\n%s", err, out)
		}
	}
}
