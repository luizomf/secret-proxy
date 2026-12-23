package app

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRigNTLM: real NTLM clients (curl --ntlm, Python's requests-ntlm),
// given only the placeholder as the password, log in to an HTTP server
// whose NTLM acceptor is pyspnego's (testdata/rig/ntlm): NTLMv2 with its
// MIC, requests-ntlm's channel binding (of the proxy's certificate, made
// the server's) where the server requires it, and the connection stays
// logged in for the requests after. A wrong password still fails, a
// second client never rides the first one's upstream connection, and
// neither does another login token sent on the logged-in one. Of two
// secrets for one account, the login is the one whose placeholder made it.
func TestRigNTLM(t *testing.T) {
	r := needRig(t, "ntlm")
	if out, err := exec.Command("curl", "-V").Output(); err != nil || !strings.Contains(string(out), " NTLM") {
		t.Skip("no curl with NTLM")
	}
	const host = "ntlm.rig.proxytest.invalid"
	const user, pw = "rig-ntlm", "rig ntlm pw, not a secret" // testdata/rig/ntlm/users
	const ph = "nt-proxymanagedRIGNTLM00000000000"
	e := newTestEnv(t)
	r.route(e, host, "ntlm")
	e.store(t, "RIG_NTLM", pw)
	e.store(t, "RIG_NTLM_OLD", "an old password, not the account's")
	e.editConfig(t, func(c *Config) {
		// Two secrets for one account: the login is the one whose
		// placeholder made it, whichever comes first.
		c.Secrets = append(c.Secrets,
			Secret{Name: "RIG_NTLM_OLD", Placeholder: "nt-proxymanagedRIGNTLMOLD00000000", Hosts: []string{host}, NTLM: &NTLM{Username: user, Domain: "RIG"}},
			Secret{Name: "RIG_NTLM", Placeholder: ph, Hosts: []string{host}, Scope: []string{"/a", "/b", "/redir", "/epa", "/epa/**"}, NTLM: &NTLM{Username: user, Domain: "RIG"}})
	})
	e.rebundle(t, r.caPEM())
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, e.optIn(t)...)
	curl := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "curl", append([]string{"-sS", "--max-time", "20"}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// curl logs in, then sends the second URL on the same connection
	// without logging in again: the server knows it as logged in.
	out, err := curl("--ntlm", "-u", `RIG\`+user+":"+ph, "-H", "X-Rig-Id: curl", "https://"+host+"/a", "https://"+host+"/b")
	if err != nil || !strings.Contains(out, `user=RIG\rig-ntlm path=/a`) || !strings.Contains(out, `user=RIG\rig-ntlm path=/b`) {
		t.Errorf("curl --ntlm: %v\n%s", err, out)
	}
	if log, _ := os.ReadFile(filepath.Join(r.dir, "out", "ntlm.log")); !strings.Contains(string(log), `"path": "/b", "conn": "authenticated", "id": "curl"`) {
		t.Errorf("the second request logged in again, or failed:\n%s", log)
	}
	noValue(t, "curl", out)
	// A login answered with a redirect still logs the connection in: a
	// request past the binding's scope on it is refused, never sent.
	out, _ = curl("--ntlm", "-u", `RIG\`+user+":"+ph, "-H", "X-Rig-Id: redir", "-w", "%{http_code} ", "-o", "/dev/null", "https://"+host+"/redir", "-o", "/dev/null", "https://"+host+"/outside")
	if out != "302 403 " {
		t.Errorf("a redirected login, then a request out of scope: %q", out)
	}
	if log, _ := os.ReadFile(filepath.Join(r.dir, "out", "ntlm.log")); strings.Contains(string(log), "/outside") {
		t.Errorf("a request out of the login's scope reached the server:\n%s", log)
	}
	// Without the proxy's answer the placeholder is a wrong password, and
	// another wrong one gets the server's 401, not the proxy's 403.
	if out, _ := curl("-o", "/dev/null", "-w", "%{http_code}", "--ntlm", "-u", `RIG\`+user+":"+ph+"x", "https://"+host+"/a"); out != "403" {
		t.Errorf("a password that is neither: %s", out)
	}
	if out, _ := curl("-o", "/dev/null", "-w", "%{http_code}", "--ntlm", "-u", `RIG\someone:else`, "https://"+host+"/a"); out != "401" {
		t.Errorf("another account's login: %s", out)
	}
	// requests-ntlm binds its login to the TLS certificate it sees (the
	// proxy's); /epa requires the server's own, which the proxy puts in.
	script := `
import sys, requests, requests_ntlm
s = requests.Session()
s.auth = requests_ntlm.HttpNtlmAuth(sys.argv[2], sys.argv[3])
s.headers["X-Rig-Id"] = "epa"
for p in ("/epa", "/epa/again"):
    r = s.get("https://" + sys.argv[1] + p)
    print(r.status_code, r.text.strip())
# On the logged-in connection, an AUTHENTICATE for no known account, out
# of the binding's scope: never on the logged-in upstream connection.
def stray(r):
    r.headers["Authorization"] = "NTLM TlRMTVNTUAADAAAA"
    r.headers["X-Rig-Id"] = "stray"
    return r
print("stray", s.get("https://" + sys.argv[1] + "/outside", auth=stray).status_code)
# A second session, no login: never the first one's connection.
print(requests.get("https://" + sys.argv[1] + "/epa/nologin").status_code)
`
	out, err = rigPython(t, env, []string{"requests==2.32.5", "requests-ntlm==1.3.0"}, script, host, `RIG\`+user, ph)
	if err != nil || !strings.Contains(out, `200 user=RIG\rig-ntlm path=/epa`) || !strings.Contains(out, `200 user=RIG\rig-ntlm path=/epa/again`) || !strings.Contains(out, "stray 401") || !strings.HasSuffix(strings.TrimSpace(out), "401") {
		t.Errorf("requests-ntlm: %v\n%s", err, out)
	}
	noValue(t, "requests-ntlm", out)
	authed, stray := rigNTLMPeers(t, filepath.Join(r.dir, "out", "ntlm.log"))
	if authed == 0 || stray == 0 || authed == stray {
		t.Errorf("the stray AUTHENTICATE came on the logged-in connection (peer %d, logged in %d)", stray, authed)
	}
}

// rigNTLMPeers reads the rig server's log: the connection (client port)
// requests-ntlm's session was logged in on, and the one its stray
// AUTHENTICATE came on.
func rigNTLMPeers(t *testing.T, path string) (authed, stray int) {
	t.Helper()
	log, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(log)), "\n") {
		var e struct {
			ID   string `json:"id"`
			Conn string `json:"conn"`
			Peer int    `json:"peer"`
		}
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		switch {
		case e.ID == "epa" && e.Conn == "authenticated":
			authed = e.Peer
		case e.ID == "stray":
			stray = e.Peer
		}
	}
	return authed, stray
}
