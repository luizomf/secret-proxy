package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// badLine is a list file line that isn't an entry and looks like a
// value: no log, doctor line or refusal may quote it.
const badLine = "TOKEN=" + realVal

// touchList writes a list file with a later time, so the next poll sees
// it whatever the filesystem's time resolution.
func touchList(t *testing.T, dir, name, body string) {
	t.Helper()
	writeList(t, dir, name, body)
	later := time.Now().Add(time.Duration(len(body)+1) * time.Second)
	if err := os.Chtimes(filepath.Join(dir, name), later, later); err != nil {
		t.Fatal(err)
	}
}

// A list file that is broken when the proxy starts closes that sandbox
// alone: the proxy starts, the host and the other sandboxes work, `env`
// works, and the broken sandbox (still known by its socket) is refused
// everything, its granted secrets' hosts included, never served as the
// host.
func TestBrokenListFileAtStart(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "good.txt", "other.proxytest.invalid\n")
	e.sandboxed(t, Sandbox{Name: "s2", Allow: []string{"@good.txt"}})
	writeList(t, dir, "bad.txt", "other.proxytest.invalid\n"+badLine+"\n")
	e.editConfig(t, func(c *Config) {
		c.Sandboxes = append(c.Sandboxes, Sandbox{Name: "s1", Allow: []string{"@bad.txt", "other.proxytest.invalid"}, Raw: []string{"other.proxytest.invalid:22"}, Secrets: []string{"TEST_KEY"}})
	})

	// A fresh start on that config.
	resolve := e.proxy.Resolve
	e.proxy.closeSandboxes()
	e.restart(t)
	e.proxy.Resolve = resolve
	if err := e.proxy.syncSandboxes(); err != nil {
		t.Fatal(err)
	}
	log := e.logBuf.String()
	if n := strings.Count(log, "sandbox policy didn't load"); n == 0 || !strings.Contains(log, "bad.txt:2") {
		t.Errorf("the proxy's log doesn't name s1's broken file and line:\n%s", log)
	}
	noValue(t, "the proxy's log", log)

	if resp, body := e.do(http.MethodGet, "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, "real=yes") {
		t.Fatalf("host client: %v %q", resp.Response, body)
	}
	s2 := e.socketClient(e.sandboxSocket(t, "s2"))
	if st, _, err := sdo(t, s2, "GET", "https://other.proxytest.invalid/echo", nil); err != nil || st != 200 {
		t.Errorf("the other sandbox: %d %v", st, err)
	}
	if _, err := optInEnv(e.proxyCA.Dir, e.cfgPath); err != nil {
		t.Errorf("env: %v", err)
	}

	// s1: its granted host, a host its inline allow names, a raw entry
	// and plain http, each refused before any dial or swap.
	s1 := e.socketClient(e.sandboxSocket(t, "s1"))
	dialed, seen := len(e.dialed), e.seenCount()
	for _, u := range []string{"https://" + apiHost + "/echo", "https://other.proxytest.invalid/echo"} {
		if st, body, err := sdo(t, s1, "GET", u, map[string]string{"Authorization": "Bearer " + ph}); st == 200 || err == nil && st != 403 || strings.Contains(body, "real=") {
			t.Errorf("%s through s1: %d %v %q, want 403", u, st, err, body)
		}
		e.expectAccess(t, func(a access) bool {
			return a.Sandbox == "s1" && a.Verdict == verdictBlocked && a.Status == 403 && a.Reason == policyBroken("s1").reason
		})
	}
	if _, st := rawSandboxConnect(t, e.sandboxSocket(t, "s1"), "other.proxytest.invalid:22"); st != 403 {
		t.Errorf("raw tunnel through s1: %d, want 403", st)
	}
	st, body, _ := sdo(t, s1, "GET", "http://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph})
	if st != 403 || !strings.Contains(body, "s1") || !strings.Contains(body, "policy didn't load") || strings.Contains(body, "bad.txt") {
		t.Errorf("plain http through s1: %d %q, want 403 saying its policy didn't load", st, body)
	}
	noValue(t, "s1's refusal", body)
	if len(e.dialed) != dialed || e.seenCount() != seen {
		t.Errorf("s1's requests reached out: dialed %v", e.dialed[dialed:])
	}

	// An unrelated reload while the file stays broken: still closed.
	e.editConfig(t, func(c *Config) { c.Sandboxes[0].IdleMinutes = 5 })
	if st, _, _ := sdo(t, s1, "GET", "http://"+apiHost+"/echo", nil); st != http.StatusForbidden {
		t.Errorf("s1 after an unrelated reload: %d, want 403", st)
	}
	e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Reason == policyBroken("s1").reason })

	// Fixed: s1 works at once, no restart.
	touchList(t, dir, "bad.txt", "other.proxytest.invalid\n")
	if st, _, err := sdo(t, s1, "GET", "https://other.proxytest.invalid/echo", nil); err != nil || st != 200 {
		t.Errorf("s1 after the fix: %d %v", st, err)
	}
}

// A running proxy that sees a list file break keeps that sandbox's last
// good policy (a deny never lapses) while every other edit applies; a
// restart on the broken file closes the sandbox; the fix opens it.
func TestBrokenListFileReloadKeepsLastGood(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "deny.txt", evilHost+"\n")
	writeList(t, dir, "allow2.txt", "# none\n")
	e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{"@deny.txt"}})
	s2 := e.sandboxed(t, Sandbox{Name: "s2", Allow: []string{"@allow2.txt"}})
	s1 := e.socketClient(e.sandboxSocket(t, "s1")) // sandboxed moved the sockets
	get := func(c *http.Client, host string) int {
		t.Helper()
		st, _, err := sdo(t, c, "GET", "https://"+host+"/echo", nil)
		if err != nil && strings.Contains(err.Error(), "Forbidden") {
			return 403
		}
		return st
	}
	touch := func(name, body string) { t.Helper(); touchList(t, dir, name, body) }

	touch("deny.txt", evilHost+"\n"+badLine+"\n")
	if st := get(s1, evilHost); st != 403 {
		t.Errorf("s1's deny lapsed when its file broke: %d", st)
	}
	if st := get(s1, "other.proxytest.invalid"); st != 200 {
		t.Errorf("s1 lost its last good policy: %d", st)
	}
	if log := e.logBuf.String(); !strings.Contains(log, "keeping its last good policy") || !strings.Contains(log, "deny.txt:2") {
		t.Errorf("the proxy's log doesn't say s1 keeps its last good policy:\n%s", log)
	}
	// Other edits apply meanwhile: s2's list file, and a grant in the
	// config itself.
	touch("allow2.txt", "other.proxytest.invalid\n")
	if st := get(s2, "other.proxytest.invalid"); st != 200 {
		t.Errorf("s2's edit didn't apply while s1's file is broken: %d", st)
	}
	e.editConfig(t, func(c *Config) { c.Sandboxes[1].Secrets = []string{"TEST_KEY"} })
	if st, body, err := sdo(t, s2, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); err != nil || st != 200 || !strings.Contains(body, "real=yes") {
		t.Errorf("s2's new grant: %d %v %q", st, err, body)
	}
	// Still s1's last good policy after that unrelated reload.
	if st := get(s1, "other.proxytest.invalid"); st != 200 {
		t.Errorf("s1's last good policy dropped by an unrelated reload: %d", st)
	}

	// A restart has no last good policy: s1 is closed.
	resolve := e.proxy.Resolve
	e.proxy.closeSandboxes()
	e.restart(t)
	e.proxy.Resolve = resolve
	if err := e.proxy.syncSandboxes(); err != nil {
		t.Fatal(err)
	}
	if st := get(s1, "other.proxytest.invalid"); st != 403 {
		t.Errorf("s1 after a restart on a broken file: %d, want 403", st)
	}
	e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Reason == policyBroken("s1").reason })
	if st := get(s2, "other.proxytest.invalid"); st != 200 {
		t.Errorf("s2 after the restart: %d", st)
	}
	touch("deny.txt", evilHost+"\n")
	if st := get(s1, "other.proxytest.invalid"); st != 200 {
		t.Errorf("s1 after the fix: %d", st)
	}
	if st := get(s1, evilHost); st != 403 {
		t.Errorf("s1's deny after the fix: %d", st)
	}
	noValue(t, "the proxy's log", e.logBuf.String())
}

// Only list files isolate: a bad inline entry, an unknown profile or a
// missing grant is still a config error. A broken file of a profile no
// sandbox uses fails nothing.
func TestBrokenListFileScope(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "bad.txt", badLine+"\n")
	writeList(t, dir, "ok.txt", "example.com\n")
	secrets := []Secret{{Name: "K", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"Authorization"}}}
	for _, tt := range []struct {
		name string
		sbs  []Sandbox
		prof []Profile
	}{
		{"inline entry", []Sandbox{{Name: "a", Allow: []string{"@bad.txt"}}, {Name: "b", Allow: []string{"https://x.example/"}}}, nil},
		{"unknown profile", []Sandbox{{Name: "a", Allow: []string{"@bad.txt"}}, {Name: "b", Profile: "nope"}}, nil},
		{"missing grant", []Sandbox{{Name: "a", Allow: []string{"@bad.txt"}, Secrets: []string{"NOPE"}}}, nil},
		// A broken file doesn't hide a bad inline entry beside it.
		{"inline entry beside a broken file", []Sandbox{{Name: "a", Allow: []string{"@bad.txt"}, Deny: []string{"https://x.example/"}}}, nil},
		{"inline entry after a broken file", []Sandbox{{Name: "a", Allow: []string{"@bad.txt", "https://x.example/"}}}, nil},
		{"profile inline entry beside a broken file", []Sandbox{{Name: "a", Profile: "p"}}, []Profile{{Name: "p", Allow: []string{"@bad.txt"}, Deny: []string{"https://x.example/"}}}},
	} {
		c := &Config{Secrets: secrets, Sandboxes: tt.sbs, Profiles: tt.prof, dir: dir}
		if err := c.validate(); err == nil {
			t.Errorf("%s: loaded", tt.name)
		}
	}
	c := &Config{
		Secrets: secrets, dir: dir,
		Profiles:  []Profile{{Name: "unused", Deny: []string{"@bad.txt"}}, {Name: "used", Allow: []string{"@bad.txt"}}},
		Sandboxes: []Sandbox{{Name: "a", Profile: "used"}, {Name: "b", Allow: []string{"@ok.txt"}}, {Name: "c", Deny: []string{"@nope.txt"}}},
	}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	for name, closed := range map[string]bool{"a": true, "b": false, "c": true} {
		if got := c.sandbox(name) == nil; got != closed {
			t.Errorf("sandbox %s closed: %v, want %v", name, got, closed)
		}
		if c.sandboxEntry(name) == nil {
			t.Errorf("sandbox %s dropped from the config", name)
		}
	}
	if c.Profiles[0].listErr == nil || !strings.Contains(c.Profiles[0].listErr.Error(), "bad.txt:1") {
		t.Errorf("unused profile's error: %v", c.Profiles[0].listErr)
	}
	// A closed sandbox refuses even when reached by its pointer.
	sb := c.sandboxEntry("a")
	if err := sb.check(c, "example.com", "443"); err == nil {
		t.Error("a closed sandbox's check passed")
	}
	if sb.mayUse(&c.Secrets[0]) {
		t.Error("a closed sandbox may use a secret")
	}
}

// doctor marks a sandbox with a broken list file ❌, naming the file and
// line, never the line.
func TestDoctorBrokenListFile(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "bad.txt", "ok.example\n"+badLine+"\n")
	writeList(t, dir, "gone.txt", "x.example\n")
	e.editConfig(t, func(c *Config) {
		c.Profiles = []Profile{{Name: "spare", Allow: []string{"@gone.txt"}}}
		c.Sandboxes = []Sandbox{{Name: "bot", Allow: []string{"@bad.txt"}}, {Name: "fine", Profile: "open"}}
	})
	if err := os.Remove(filepath.Join(dir, "gone.txt")); err != nil {
		t.Fatal(err)
	}
	f := newFakeSys(t, "darwin")
	if err := Doctor(state, e.cfgPath, nil, f.SysEnv); !errors.Is(err, ErrDoctorFailed) {
		t.Errorf("doctor: %v, want it failed", err)
	}
	out := f.out.String()
	for _, want := range []string{"❌ sandbox bot: ", "bad.txt:2", "✅ sandbox fine: profile open", "⚠️ profile spare: ", "gone.txt"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	noValue(t, "doctor output", out)
}

// `env -sandbox` for a sandbox with a broken list file still prints its
// env file (it holds no policy), and says the sandbox is closed.
func TestEnvFileBrokenSandbox(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "bad.txt", badLine+"\n")
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Sandboxes = []Sandbox{{Name: "s1", Allow: []string{"@bad.txt"}, Secrets: []string{"TEST_KEY"}}}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.cfgPath, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut strings.Builder
	if err := sandboxEnvFile(&out, &errOut, e.proxyCA.Dir, e.cfgPath, "s1"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "TEST_KEY="+ph) || !strings.Contains(errOut.String(), "bad.txt:1") {
		t.Errorf("out %q, stderr %q", out.String(), errOut.String())
	}
	noValue(t, "env -sandbox", out.String()+errOut.String())
}

// A sandbox closed by a broken list file gets nothing from its database
// relay: the socket stays (the sandbox is known), the login is refused
// before any dial, and the access log says why.
func TestBrokenListFileDBRelay(t *testing.T) {
	dir := shortDir(t)
	writeList(t, dir, "bad.txt", badLine+"\n")
	e := newDBEnv(t, []Secret{pgDB("PG_APP", "db.proxytest.invalid:5432", "app")},
		[]Sandbox{{Name: "bot", Allow: []string{"@" + filepath.Join(dir, "bad.txt")}, Secrets: []string{"PG=PG_APP"}}})
	e.set(t, "PG_APP", dbPass)
	f := startFakePG(t, "app", dbPass, "scram", nil)
	e.route("93.184.215.14:5432", f.ln)
	c := dialSock(t, e.sock("bot", "PG", dbPostgres))
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 1)); err == nil || n > 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a closed sandbox's relay answered: %d %v", n, err)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "bot" && a.Verdict == verdictBlocked && a.Reason == policyBroken("bot").reason
	})
	if n, _, _ := f.state(); n != 0 {
		t.Errorf("the server was dialed %d times", n)
	}
}

// smtp-relay for a sandbox whose list file is broken refuses every
// message; the relay's log says why, never quoting the line.
func TestBrokenListFileSMTPRelay(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
	secrets := []Secret{mailAccount("MAIL_PASS", mailHost+":587", "bot@rig.invalid")}
	rg := startSMTPRelay(t, secrets, []string{"MAIL_PASS"}, map[string]*fakeSMTP{mailHost + ":587": up})
	s := rg.dial(t)
	s.send("EHLO me\r\n")
	writeList(t, filepath.Dir(rg.cfg), "bad.txt", badLine+"\n")
	b, err := json.Marshal(Config{Store: "dir:" + rg.store, Secrets: secrets, Sandboxes: []Sandbox{{Name: "bot", Allow: []string{"@bad.txt"}, Secrets: []string{"MAIL_PASS"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rg.cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := s.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(got, "451") || !strings.Contains(got, "policy didn't load") || strings.Contains(got, "bad.txt") {
		t.Errorf("a closed sandbox's message: %q, want 451 saying its policy didn't load", got)
	}
	if log := rg.log.String(); !strings.Contains(log, "policy didn't load") {
		t.Errorf("the relay's log doesn't say why:\n%s", log)
	}
	noValue(t, "the relay's log", rg.log.String())
}

// A sandbox carries its last good lists only through pure file breakage:
// an edit to its profile or inline lists in the same load closes it, so
// old lists never meet new grants. While carried, a grant taken away
// goes at once and a grant added waits for the fix.
func TestBrokenListFileCarryRules(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "deny.txt", evilHost+"\n")
	e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{"@deny.txt"}, Secrets: []string{"TEST_KEY"}})
	s1 := e.socketClient(e.sandboxSocket(t, "s1"))
	auth := map[string]string{"Authorization": "Bearer " + ph}
	swapped := func() bool {
		t.Helper()
		_, body, _ := sdo(t, s1, "GET", "https://"+apiHost+"/echo", auth)
		return strings.Contains(body, "real=yes")
	}
	reached := func(host string) bool {
		t.Helper()
		st, _, err := sdo(t, s1, "GET", "https://"+host+"/echo", nil)
		return err == nil && st == http.StatusOK
	}
	// refused: host:443 is refused for this reason, not any failure.
	refused := func(host, reason string) {
		t.Helper()
		if st, body, err := sdo(t, s1, "GET", "https://"+host+"/echo", auth); err == nil && st != http.StatusForbidden || strings.Contains(body, "real=") {
			t.Errorf("%s: %d %v %q, want refused", host, st, err, body)
		}
		e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Host == host+":443" && a.Reason == reason })
	}
	if !swapped() {
		t.Fatal("granted secret not swapped")
	}
	touchList(t, dir, "deny.txt", evilHost+"\n"+badLine+"\n")
	if !swapped() {
		t.Fatal("not carried on pure file breakage")
	}
	refused(evilHost, reasonDenied)

	// A grant taken away goes at once; added back, it waits for the fix.
	e.editConfig(t, func(c *Config) { c.Sandboxes[0].Secrets = nil })
	if swapped() {
		t.Error("a grant taken from a carried sandbox still swaps")
	}
	e.editConfig(t, func(c *Config) { c.Sandboxes[0].Secrets = []string{"TEST_KEY"} })
	if swapped() {
		t.Error("a grant added to a carried sandbox swaps before the fix")
	}
	if !reached("other.proxytest.invalid") {
		t.Error("the carried lists changed")
	}
	refused(evilHost, reasonDenied)
	touchList(t, dir, "deny.txt", evilHost+"\n")
	if !swapped() {
		t.Error("the added grant doesn't swap after the fix")
	}

	// Lists and grants edited in the load that sees the file break: no
	// mix of old lists and new grants, the sandbox is closed.
	e.editConfig(t, func(c *Config) { c.Sandboxes[0].Secrets = nil })
	touchList(t, dir, "deny.txt", evilHost+"\n"+badLine+"\n")
	e.editConfig(t, func(c *Config) {
		c.Sandboxes[0].Profile = "closed"
		c.Sandboxes[0].Secrets = []string{"TEST_KEY"}
		c.Sandboxes[0].Deny = []string{"@deny.txt", "other.proxytest.invalid"}
	})
	refused(apiHost, policyBroken("s1").reason)
	refused("other.proxytest.invalid", policyBroken("s1").reason)

	// A pooled dial checks the policy as of the dial: closed refuses.
	if _, err := e.proxy.dialerFor(&Sandbox{Name: "s1"})(t.Context(), "tcp", "other.proxytest.invalid:443"); err == nil || !strings.Contains(err.Error(), "policy didn't load") {
		t.Errorf("pooled dial for a closed sandbox: %v", err)
	}

	// Removed, then added back as it was while the file is broken: a new
	// sandbox, no last good lists.
	touchList(t, dir, "deny.txt", evilHost+"\n")
	e.editConfig(t, func(c *Config) {
		c.Sandboxes[0].Profile, c.Sandboxes[0].Deny, c.Sandboxes[0].Secrets = "open", []string{"@deny.txt"}, nil
	})
	if !reached("other.proxytest.invalid") {
		t.Fatal("not open again after the fix")
	}
	touchList(t, dir, "deny.txt", evilHost+"\n"+badLine+"\n")
	var saved Sandbox
	e.editConfig(t, func(c *Config) { saved, c.Sandboxes = c.Sandboxes[0], nil })
	e.editConfig(t, func(c *Config) { c.Sandboxes = []Sandbox{saved} })
	if err := e.proxy.syncSandboxes(); err != nil {
		t.Fatal(err)
	}
	s1 = e.socketClient(e.sandboxSocket(t, "s1"))
	refused("other.proxytest.invalid", policyBroken("s1").reason) // re-added: no last good lists
}

// The read relays tell a closed sandbox's client why it can't sign in.
func TestBrokenListFileReadRelays(t *testing.T) {
	for _, tt := range []struct {
		proto  *readProto
		secret Secret
		server string
		login  func(c *mailClient) string
	}{
		{imapProto, imapAccount("MAIL_PASS", mailHost+":993"), mailHost + ":993", func(c *mailClient) string { return c.imap("a1", "LOGIN MAIL_PASS x") }},
		{pop3Proto, pop3Account("MAIL_PASS", mailHost+":995"), mailHost + ":995", func(c *mailClient) string { c.pop3("USER MAIL_PASS"); return c.pop3("PASS x") }},
	} {
		up := &fakeMailbox{pop3: tt.proto == pop3Proto, implicit: true, caps: []string{"AUTH=PLAIN"}, user: "bot@rig.invalid", pass: smtpPass}
		rg := startReadRelay(t, tt.proto, []Secret{tt.secret}, []string{"MAIL_PASS"}, map[string]*fakeMailbox{tt.server: up})
		writeList(t, filepath.Dir(rg.cfg), "bad.txt", badLine+"\n")
		b, err := json.Marshal(Config{Store: "dir:" + rg.store, Secrets: []Secret{tt.secret}, Sandboxes: []Sandbox{{Name: "bot", Allow: []string{"@bad.txt"}, Secrets: []string{"MAIL_PASS"}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rg.cfg, b, 0o600); err != nil {
			t.Fatal(err)
		}
		c, _ := rg.dial(t)
		if r := tt.login(c); !strings.Contains(r, "policy didn't load") || strings.Contains(r, "bad.txt") {
			t.Errorf("%s sign-in for a closed sandbox: %q", tt.secret.Name, r)
		}
		if logins, _ := up.got(); len(logins) != 0 {
			t.Errorf("the server saw %q", logins)
		}
	}
}

// carryPolicies on configs: only pure file breakage carries. One case
// per field that closes the sandbox instead: its profile, each inline
// list, its profile's lists, and any secret's definition. Unchanged,
// it carries, keeping only the grants both configs give.
func TestCarryPolicies(t *testing.T) {
	dir := t.TempDir()
	base := func() *Config {
		return &Config{
			dir: dir,
			Secrets: []Secret{
				{Name: "K", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"Authorization"}},
				{Name: "L", Placeholder: ph2, Hosts: []string{"other.proxytest.invalid"}, Headers: []string{"X-Key"}},
			},
			Profiles: []Profile{{Name: "p", Allow: []string{"*"}}, {Name: "q", Allow: []string{"*"}}},
			Sandboxes: []Sandbox{{
				Name: "a", Profile: "p", Allow: []string{"x.example"}, Deny: []string{"@deny.txt"},
				Internal: []string{"wiki.home.arpa"}, Raw: []string{"x.example:22"}, Secrets: []string{"K"},
			}},
		}
	}
	load := func(edit func(*Config)) *Config {
		t.Helper()
		c := base()
		edit(c)
		if err := c.validate(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	writeList(t, dir, "deny.txt", evilHost+"\n")
	prev := load(func(*Config) {})
	writeList(t, dir, "deny.txt", badLine+"\n")

	same := load(func(c *Config) { c.Sandboxes[0].Secrets = []string{"K", "L"} })
	same.carryPolicies(prev)
	if sb := same.sandbox("a"); sb == nil || !sb.denies(evilHost, "443") || !slices.Equal(sb.Secrets, []string{"K"}) {
		t.Errorf("pure file breakage: %+v", same.sandboxEntry("a"))
	}
	for name, edit := range map[string]func(*Config){
		"profile":          func(c *Config) { c.Sandboxes[0].Profile = "q" },
		"allow":            func(c *Config) { c.Sandboxes[0].Allow = []string{"y.example"} },
		"deny":             func(c *Config) { c.Sandboxes[0].Deny = []string{"@deny.txt", "y.example"} },
		"internal":         func(c *Config) { c.Sandboxes[0].Internal = nil },
		"raw":              func(c *Config) { c.Sandboxes[0].Raw = []string{"x.example:2222"} },
		"profile's lists":  func(c *Config) { c.Profiles[0].Allow = []string{"*", "*:80"} },
		"granted secret":   func(c *Config) { c.Secrets[0].Hosts = []string{apiHost, "other.proxytest.invalid"} },
		"other secret":     func(c *Config) { c.Secrets[1].Hosts = []string{evilHost} },
		"secret taken out": func(c *Config) { c.Secrets = c.Secrets[:1] },
	} {
		c := load(edit)
		c.carryPolicies(prev)
		if c.sandbox("a") != nil {
			t.Errorf("carried through an edit to its %s", name)
		}
	}

	// Closed stays closed: prev had no last good lists to give.
	closed := load(func(*Config) {})
	again := load(func(*Config) {})
	again.carryPolicies(closed)
	if again.sandbox("a") != nil {
		t.Error("a closed sandbox carried from a closed one")
	}
}

// The two-file case: while a sandbox is carried on one broken file, a
// valid sibling file and a secret's hosts change in the same load. The
// secret's new host must not swap under the old lists.
func TestBrokenListFileSecretEdit(t *testing.T) {
	for _, tt := range []struct {
		name  string
		hosts []string
		files bool // the deny edit lands in the sibling file
		early bool // carried from an earlier load
	}{
		{"two files", []string{apiHost, "other.proxytest.invalid"}, true, false},
		{"one file", []string{apiHost, "other.proxytest.invalid"}, false, false},
		{"hosts replaced", []string{"other.proxytest.invalid"}, true, false},
		{"already carried", []string{apiHost, "other.proxytest.invalid"}, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newTestEnv(t)
			dir := filepath.Dir(e.cfgPath)
			writeList(t, dir, "deny.txt", evilHost+"\n")
			writeList(t, dir, "deny2.txt", "# none\n")
			e.sandboxed(t, Sandbox{Name: "s1", Profile: "closed", Deny: []string{"@deny.txt", "@deny2.txt"}, Secrets: []string{"TEST_KEY"}})
			s1 := e.socketClient(e.sandboxSocket(t, "s1"))
			if tt.early {
				touchList(t, dir, "deny.txt", evilHost+"\n"+badLine+"\n")
				if _, body, _ := sdo(t, s1, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); !strings.Contains(body, "real=yes") {
					t.Fatal("not carried")
				}
			}
			if tt.files {
				touchList(t, dir, "deny2.txt", "other.proxytest.invalid\n")
				touchList(t, dir, "deny.txt", evilHost+"\n"+badLine+"\n\n")
			} else {
				touchList(t, dir, "deny.txt", evilHost+"\nother.proxytest.invalid\n"+badLine+"\n")
			}
			e.editConfig(t, func(c *Config) { c.Secrets[0].Hosts = tt.hosts })
			s1 = e.socketClient(e.sandboxSocket(t, "s1")) // trusts the CA as it is now
			st, body, err := sdo(t, s1, "GET", "https://other.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph})
			if strings.Contains(body, "real=yes") || err == nil && st != http.StatusForbidden {
				t.Errorf("the edited secret's new host: %d %v %q, want refused", st, err, body)
			}
			e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Reason == policyBroken("s1").reason })
		})
	}
}

// resolveFor refuses a closed sandbox before any lookup.
func TestResolveForClosed(t *testing.T) {
	p := &Proxy{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		t.Error("resolved for a closed sandbox")
		return nil, errors.New("no")
	}}
	_, err := p.resolveFor(t.Context(), &Sandbox{Name: "a", closed: true}, "example.com", "443")
	if b, ok := errors.AsType[*blocked](err); !ok || b.reason != policyBroken("a").reason {
		t.Errorf("got %v, want the closed refusal", err)
	}
}

// A closed sandbox's database relay stays closed when the same load
// changes its database secret, and refuses before any dial.
func TestBrokenListFileDBSecretEdit(t *testing.T) {
	dir := shortDir(t)
	deny := filepath.Join(dir, "deny.txt")
	writeList(t, dir, "deny.txt", evilHost+"\n")
	e := newDBEnv(t, []Secret{pgDB("PG_APP", "db.proxytest.invalid:5432", "app")},
		[]Sandbox{{Name: "bot", Deny: []string{"@" + deny}, Secrets: []string{"PG=PG_APP"}}})
	e.set(t, "PG_APP", dbPass)
	f := startFakePG(t, "app", dbPass, "scram", nil)
	e.route("93.184.215.14:5432", f.ln)
	touchList(t, dir, "deny.txt", evilHost+"\n"+badLine+"\n")
	e.editConfig(t, func(c *Config) { c.Secrets[len(c.Secrets)-1].Database.Address = "db2.proxytest.invalid:5432" })
	e.sync(t)
	c := dialSock(t, e.sock("bot", "PG", dbPostgres))
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(make([]byte, 1)); err == nil || n > 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the relay answered: %d %v", n, err)
	}
	e.expectAccess(t, func(a access) bool { return a.Sandbox == "bot" && a.Reason == policyBroken("bot").reason })
	if n, _, _ := f.state(); n != 0 {
		t.Errorf("the server was dialed %d times", n)
	}
}
