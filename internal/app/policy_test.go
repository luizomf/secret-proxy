package app

import (
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/hostname"
)

func TestDenyPattern(t *testing.T) {
	for in, want := range map[string]string{
		"evil.example":      "evil.example:*",
		"Evil.Example.":     "evil.example:*",
		"evil.example:80":   "evil.example:80",
		"evil.example:*":    "evil.example:*",
		"*.ads.example":     "*.ads.example:*",
		"*:80":              "*:80",
		"10.0.0.1":          "10.0.0.1:*",
		"[2001:db8::1]:443": "[2001:db8::1]:443",
		"2001:db8::1":       "[2001:db8::1]:*",
	} {
		if got, err := parseDenyPattern(in); err != nil || got != want {
			t.Errorf("parseDenyPattern(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"*", "*:*", "https://x.example", "a*.example", "x.example:99999", "x.example:y", ""} {
		if got, err := parseDenyPattern(bad); err == nil {
			t.Errorf("parseDenyPattern(%q) = %q, want an error", bad, got)
		}
	}
}

// writeList writes a list file in dir and returns its name.
func writeList(t *testing.T, dir, name, body string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// reloadErr is the proxy's last reload error, read under its lock:
// sandbox sockets read the config too.
func reloadErr(e *testEnv) string {
	e.proxy.mu.Lock()
	defer e.proxy.mu.Unlock()
	return e.proxy.reloadErr
}

// loadErr validates c: the config's error, else what its list files did
// to its profiles and sandboxes (each closed, not the config).
func loadErr(c *Config) error {
	if err := c.validate(); err != nil {
		return err
	}
	var errs []error
	for _, pr := range c.Profiles {
		errs = append(errs, pr.listErr)
	}
	for _, sb := range c.Sandboxes {
		errs = append(errs, sb.listErr)
	}
	return errors.Join(errs...)
}

func TestPolicyValidate(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "ok.txt", "# research hosts\n\nexample.com   # a comment\n*.npmjs.org\nexample.org:8443\n")
	writeList(t, dir, "bad.txt", "example.com\n\nhttps://x.example/path\n")
	writeList(t, dir, "nested.txt", "example.com\n@ok.txt\n")
	writeList(t, dir, "wild.txt", "wiki.home.arpa\n*.home.arpa\n")
	secrets := []Secret{{Name: "K", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"Authorization"}}}
	tests := []struct {
		name     string
		profiles []Profile
		sb       Sandbox
		wantErr  string
	}{
		{"file", nil, Sandbox{Name: "a", Allow: []string{"@ok.txt"}}, ""},
		{"absolute file", nil, Sandbox{Name: "a", Deny: []string{"@" + filepath.Join(dir, "ok.txt")}}, ""},
		{"bad line names file and line", nil, Sandbox{Name: "a", Allow: []string{"@bad.txt"}}, "bad.txt:3: not a valid allow entry"},
		{"nested file", nil, Sandbox{Name: "a", Allow: []string{"@nested.txt"}}, "nested.txt:2: a list file can't name another"},
		{"missing file", nil, Sandbox{Name: "a", Allow: []string{"@nope.txt"}}, "nope.txt: no such file"},
		{"wildcard in an internal file", nil, Sandbox{Name: "a", Internal: []string{"@wild.txt"}}, "wild.txt:2: not a valid internal entry"},
		{"wildcard in a raw file", nil, Sandbox{Name: "a", Raw: []string{"@wild.txt"}}, "wild.txt:2: not a valid raw entry"},
		{"deny star", nil, Sandbox{Name: "a", Deny: []string{"*"}}, "closed"},
		{"builtin profile", nil, Sandbox{Name: "a", Profile: "open"}, ""},
		{"unknown profile", nil, Sandbox{Name: "a", Profile: "nope"}, `profile "nope" is not defined`},
		{"own profile", []Profile{{Name: "research", Allow: []string{"@ok.txt"}, Deny: []string{"ads.example"}}}, Sandbox{Name: "a", Profile: "research"}, ""},
		{"redefined builtin", []Profile{{Name: "open"}}, Sandbox{Name: "a"}, "can't be redefined"},
		{"duplicate profile", []Profile{{Name: "p"}, {Name: "p"}}, Sandbox{Name: "a"}, "duplicate"},
		{"bad profile name", []Profile{{Name: "P x"}}, Sandbox{Name: "a"}, "bad name"},
		// A profile no sandbox uses is still checked (loadErr).
		{"unused profile with a bad file", []Profile{{Name: "p", Allow: []string{"@bad.txt"}}}, Sandbox{Name: "a"}, "profile p: /"},
	}
	// A file that isn't a list (a mistyped @path to a file of secrets):
	// the error names the line, never quotes it.
	writeList(t, dir, "secrets.env", "TOKEN="+realVal+"\n")
	c0 := &Config{Sandboxes: []Sandbox{{Name: "a", Deny: []string{"@secrets.env"}}}, dir: dir}
	if err := loadErr(c0); err == nil || !strings.Contains(err.Error(), "secrets.env:1: not a valid deny entry") || strings.Contains(err.Error(), "REALSECRET") {
		t.Errorf("err = %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Secrets: slices.Clone(secrets), Sandboxes: []Sandbox{tt.sb}, Profiles: tt.profiles, dir: dir}
			err := loadErr(c)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}

	// The effective lists: the profile's, then the sandbox's own, files
	// read, normalized, no repeats; the written lists stay as written.
	c := &Config{
		dir: dir, Secrets: slices.Clone(secrets),
		Profiles:  []Profile{{Name: "research", Allow: []string{"*", "@ok.txt"}, Deny: []string{"ads.example"}}},
		Sandboxes: []Sandbox{{Name: "a", Profile: "research", Allow: []string{"example.com", "extra.example"}, Deny: []string{"*:80"}}},
	}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	sb := c.sandbox("a")
	if want := []string{"*:443", "example.com:443", "*.npmjs.org:443", "example.org:8443", "extra.example:443"}; !slices.Equal(sb.pol.allow, want) {
		t.Errorf("allow %v, want %v", sb.pol.allow, want)
	}
	if want := []string{"ads.example:*", "*:80"}; !slices.Equal(sb.pol.deny, want) {
		t.Errorf("deny %v, want %v", sb.pol.deny, want)
	}
	if !slices.Equal(sb.Allow, []string{"example.com", "extra.example"}) {
		t.Errorf("written allow changed: %v", sb.Allow)
	}
	if want := []string{filepath.Join(dir, "ok.txt")}; !slices.Equal(c.files, want) {
		t.Errorf("files %v, want %v", c.files, want)
	}
}

// Precedence: internal floor > deny > allow (and internal, raw) >
// granted secrets' hosts > default deny.
func TestPolicyPrecedence(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "deny.txt", "tracker.example\n*.ads.example\n")
	c := &Config{
		dir: dir,
		Secrets: []Secret{
			{Name: "K", Placeholder: ph, Hosts: []string{apiHost, "denied-api.example"}, Headers: []string{"Authorization"}},
		},
		Profiles: []Profile{{Name: "noads", Deny: []string{"@deny.txt"}}},
		Sandboxes: []Sandbox{
			{
				Name: "open", Profile: "open", Secrets: []string{"K"},
				Deny:     []string{"evil.example", "denied-api.example", "lab.home.arpa", "git.example:22", "*:8080"},
				Internal: []string{"lab.home.arpa", "wiki.home.arpa"}, Raw: []string{"git.example:22"},
				Allow: []string{"1.2.3.4:8080", "@deny.txt"},
			},
			{Name: "closed", Profile: "closed", Secrets: []string{"K"}},
			{Name: "mixed", Profile: "noads", Allow: []string{"*", "tracker.example:8443"}},
			{
				Name: "lit", Allow: []string{"[2001:db8::1]:443", "[2001:0db8:0::1]:443", "[::ffff:5.6.7.8]:443", "5.6.7.9"},
				Deny: []string{"2001:db8::1", "5.6.7.8"},
			},
		},
	}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		sandbox, host, port, want string
	}{
		{"open", "any.example", "443", ""},
		{"open", "any.example", "80", ""},
		{"open", "any.example", "8443", reasonNotAllowed},
		{"open", "evil.example", "443", reasonDenied},       // deny > allow "*"
		{"open", "evil.example", "80", reasonDenied},        // a portless deny is every port
		{"open", "evil.example", "8443", reasonDenied},      // even one nothing allows
		{"open", "denied-api.example", "443", reasonDenied}, // deny > a granted secret's host
		{"open", apiHost, "443", ""},                        // the grant still allows its host
		{"open", "lab.home.arpa", "443", reasonDenied},      // deny > internal
		{"open", "wiki.home.arpa", "443", ""},               // internal allows
		{"open", "git.example", "22", reasonDenied},         // deny > raw
		{"open", "1.2.3.4", "8080", reasonDenied},           // "*:8080" denies literals too
		{"lit", "2001:db8::1", "443", reasonDenied},
		{"lit", "2001:0db8:0::1", "443", reasonDenied}, // however it's written
		{"lit", "::ffff:5.6.7.8", "443", reasonDenied},
		{"lit", "5.6.7.9", "443", ""},
		{"open", "tracker.example", "443", ""},             // a deny file listed under allow allows
		{"closed", "any.example", "443", reasonNotAllowed}, // closed: secrets' hosts only
		{"closed", apiHost, "443", ""},
		{"closed", "denied-api.example", "443", ""},
		{"mixed", "any.example", "443", ""},
		{"mixed", "tracker.example", "443", reasonDenied},  // the profile's deny file
		{"mixed", "tracker.example", "8443", reasonDenied}, // > the sandbox's own allow
		{"mixed", "x.ads.example", "443", reasonDenied},    // *.suffix
		{"mixed", "ads.example", "443", ""},                // not the suffix itself
	}
	for _, tt := range tests {
		err := c.sandbox(tt.sandbox).check(c, tt.host, tt.port)
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != tt.want {
			t.Errorf("%s -> %s:%s: %q, want %q", tt.sandbox, tt.host, tt.port, got, tt.want)
		}
	}
}

// Through the proxy: a denied host is refused on every path (CONNECT,
// plain http://, a request inside an intercepted connection) and never
// dialed, with "blocked" and the deny reason in the access log; the
// address floor still holds under the open profile.
func TestSandboxDeny(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{evilHost, "other.proxytest.invalid:80"}, Secrets: []string{"TEST_KEY"}})
	before := len(e.dialed)
	for _, u := range []string{"https://" + evilHost + "/echo", "http://" + evilHost + "/echo", "http://other.proxytest.invalid/echo"} {
		st, _, err := sdo(t, c, "GET", u, nil)
		if st != 403 && (err == nil || !strings.Contains(err.Error(), "Forbidden")) {
			t.Errorf("%s: %d %v, want 403", u, st, err)
		}
		e.expectAccess(t, func(a access) bool {
			return a.Sandbox == "s1" && a.Verdict == verdictBlocked && a.Reason == reasonDenied && a.Status == 403
		})
	}
	if len(e.dialed) != before {
		t.Errorf("denied targets were dialed: %v", e.dialed[before:])
	}
	// Not denied on 443: allowed by the profile.
	if st, _, err := sdo(t, c, "GET", "https://other.proxytest.invalid/echo", nil); err != nil || st != 200 {
		t.Errorf("other host on 443: %d %v", st, err)
	}
	// A denied address is never dialed, whichever name resolves to it.
	e.editConfig(t, func(cfg *Config) { cfg.Sandboxes[0].Deny = append(cfg.Sandboxes[0].Deny, publicIP) })
	before = len(e.dialed)
	if _, _, err := sdo(t, c, "GET", "https://other.proxytest.invalid/echo", nil); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("a name resolving to a denied address: %v, want 403", err)
	}
	e.expectAccess(t, func(a access) bool { return a.Host == "other.proxytest.invalid:443" && a.Reason == reasonDenied })
	if len(e.dialed) != before {
		t.Errorf("denied address dialed: %v", e.dialed[before:])
	}
	e.editConfig(t, func(cfg *Config) {
		cfg.Sandboxes[0].Deny = slices.DeleteFunc(cfg.Sandboxes[0].Deny, func(d string) bool { return d == publicIP })
	})

	// The floor: "*" never reaches an internal address.
	if _, _, err := sdo(t, c, "GET", "https://internal.proxytest.invalid/echo", nil); err == nil {
		t.Error("internal address reached under the open profile")
	}
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictBlocked && strings.Contains(a.Reason, "internal address")
	})

	// A deny added while an intercepted connection is open applies to
	// its next request.
	c.Transport.(*http.Transport).DisableKeepAlives = false // one intercepted connection
	if st, body, err := sdo(t, c, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); err != nil || st != 200 || !strings.Contains(body, "real=yes") {
		t.Fatalf("granted host: %d %v %q", st, err, body)
	}
	e.editConfig(t, func(cfg *Config) { cfg.Sandboxes[0].Deny = append(cfg.Sandboxes[0].Deny, apiHost) })
	if st, body, _ := sdo(t, c, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); st != 403 || strings.Contains(body, "real=") {
		t.Errorf("granted host after its deny: %d %q, want 403", st, body)
	}
	e.expectAccess(t, func(a access) bool { return a.Method == http.MethodGet && a.Reason == reasonDenied })
}

// List files are watched with the config: an edit applies without
// touching config.json; a file that turns bad or goes missing keeps its
// sandbox's last good policy (a deny never lapses), and fixing it
// applies again.
func TestListFileReload(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "allow.txt", "# none yet\n")
	writeList(t, dir, "deny.txt", evilHost+"\n")
	c := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"@allow.txt", evilHost}, Deny: []string{"@deny.txt"}})
	get := func(host string) int {
		t.Helper()
		st, _, err := sdo(t, c, "GET", "https://"+host+"/echo", nil)
		if err != nil && strings.Contains(err.Error(), "Forbidden") {
			return 403
		}
		return st
	}
	if st := get("other.proxytest.invalid"); st != 403 {
		t.Fatalf("not yet allowed: %d", st)
	}
	touch := func(name, body string) {
		t.Helper()
		writeList(t, dir, name, body)
		later := time.Now().Add(2 * time.Second)
		must(t, os.Chtimes(filepath.Join(dir, name), later, later))
	}
	touch("allow.txt", "other.proxytest.invalid\n")
	if st := get("other.proxytest.invalid"); st != 200 {
		t.Errorf("after the file allowed it: %d", st)
	}
	// Bad line: the proxy's log names file:line, the last policy stays.
	touch("allow.txt", "other.proxytest.invalid\nnot a host\n")
	if st := get("other.proxytest.invalid"); st != 200 {
		t.Errorf("after a bad edit: %d, want the last good policy", st)
	}
	if log := e.logBuf.String(); !strings.Contains(log, "keeping its last good policy") || !strings.Contains(log, "allow.txt:2:") {
		t.Errorf("the proxy's log doesn't name allow.txt:2:\n%s", log)
	}
	// Fixed; then the deny file goes missing: the deny stays.
	touch("allow.txt", "other.proxytest.invalid\n")
	if st := get("other.proxytest.invalid"); st != 200 {
		t.Errorf("after the fix: %d", st)
	}
	os.Remove(filepath.Join(dir, "deny.txt"))
	if st := get(evilHost); st != 403 {
		t.Errorf("deny lapsed with its file gone: %d", st)
	}
	if log := e.logBuf.String(); !strings.Contains(log, "deny list file") {
		t.Errorf("the proxy's log doesn't name the missing deny file:\n%s", log)
	}
	// Back, empty: the new lists apply.
	touch("deny.txt", "# nothing\n")
	if st := get(evilHost); st != 200 {
		t.Errorf("after the deny was emptied: %d", st)
	}
	if n := strings.Count(e.logBuf.String(), "keeping its last good policy"); n != 2 {
		t.Errorf("%d broken list files logged, want 2 (the bad line, the missing file)", n)
	}
}

// A list file written while a load is past it (a save in two steps:
// truncate, then write) is read again: the stamp kept is that of what was
// read, not of the file after the load.
func TestListStampIsWhatWasRead(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	deny := filepath.Join(dir, "deny.txt")
	writeList(t, dir, "deny.txt", "aaaa.proxytest.invalid\n")
	e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{"@deny.txt"}})

	// A FIFO as extra_roots makes load() pause after it has read the list
	// files, so the second write can be placed exactly there.
	fifo := filepath.Join(dir, "roots.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	pemBytes, _ := os.ReadFile(e.bundle)
	var hook atomic.Pointer[func()]
	var stop atomic.Bool
	go func() {
		for !stop.Load() {
			f, err := os.OpenFile(fifo, os.O_WRONLY, 0) // blocks until load() opens it
			if err != nil {
				return
			}
			if h := hook.Swap(nil); h != nil {
				(*h)()
			}
			_, _ = f.Write(pemBytes) // racing writer: the test reads whatever it finds
			f.Close()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	t.Cleanup(func() {
		stop.Store(true)
		if f, err := os.OpenFile(fifo, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			time.Sleep(20 * time.Millisecond)
			f.Close()
		}
	})
	e.editConfig(t, func(c *Config) { c.ExtraRoots = []string{fifo} })

	must(t, os.WriteFile(deny, nil, 0o600)) // step 1 of the save: truncate
	second := func() {                      // runs inside the proxy's load: t.Error, not t.Fatal
		if err := os.WriteFile(deny, []byte(evilHost+"\naaaa.proxytest.invalid\n"), 0o600); err != nil {
			t.Error(err)
		}
	}
	hook.Store(&second) // step 2 lands while the load is past the list files
	e.proxy.config()
	for range 5 {
		time.Sleep(100 * time.Millisecond)
		if e.proxy.config().sandbox("s1").denies(evilHost, "443") {
			return
		}
	}
	t.Errorf("deny.txt names %s, the proxy enforces an empty deny list and won't read it again", evilHost)
}

// A list file rewritten with the same size and time isn't noticed;
// forceReload (SIGHUP) reads it anyway.
func TestForceReload(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "deny.txt", "aaaa.proxytest.invalid\n")
	e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{"@deny.txt"}})
	path := filepath.Join(dir, "deny.txt")
	fi, _ := os.Stat(path)
	writeList(t, dir, "deny.txt", evilHost+"\n") // same size as before
	must(t, os.Chtimes(path, fi.ModTime(), fi.ModTime()))
	if e.proxy.config().sandbox("s1").denies(evilHost, "443") {
		t.Skip("filesystem reported a change; nothing to force")
	}
	e.proxy.forceReload()
	if !e.proxy.config().sandbox("s1").denies(evilHost, "443") {
		t.Error("forceReload didn't read the list file again")
	}
}

func TestDoctorShowsPolicy(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "deny.txt", "ads.example\n")
	must(t, os.Chmod(filepath.Join(dir, "deny.txt"), 0o666))
	e.editConfig(t, func(c *Config) {
		c.Sandboxes = []Sandbox{{Name: "bot", Profile: "open", Deny: []string{"@deny.txt", apiHost}, Internal: []string{"wiki.home.arpa"}, Secrets: []string{"GH=TEST_KEY"}}}
	})
	f := newFakeSys(t, "darwin")
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	out := f.out.String()
	for _, want := range []string{
		"✅ sandbox bot: profile open; allow *:443, *:80; deny ads.example:*, " + apiHost + ":*; internal wiki.home.arpa:443; raw -; secrets GH=TEST_KEY (" + apiHost + ":443, *.wild.proxytest.invalid:443)",
		"⚠️ sandbox bot: list file ",
		"deny.txt is writable by group or others",
		"⚠️ sandbox bot: its deny list refuses " + apiHost + ":443, a host of granted secret TEST_KEY",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	noValue(t, "doctor output", out)
}

// The floor comes before an address deny: an internal address is refused
// with the shared 502 whether a deny names it or not, so a deny list
// can't tell a sandbox which internal names exist, and an empty resolver
// answer is no deny either. An address deny still beats internal, and
// matches an IPv4 address carried in NAT64 or 6to4.
func TestAddressDenyAfterFloor(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{"10.9.8.7"}})
	before := len(e.dialed)
	for _, host := range []string{"internal.proxytest.invalid", "rebind.proxytest.invalid", "empty.proxytest.invalid"} {
		st, body, err := sdo(t, c, "GET", "http://"+host+"/echo", nil)
		if err != nil || st != http.StatusBadGateway || body != unreachable+"\n" {
			t.Errorf("%s: %d %q %v, want the shared 502", host, st, body, err)
		}
		a := e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Host == host+":80" })
		if a.Verdict != verdictBlocked || a.Reason == reasonDenied {
			t.Errorf("%s: logged %s %q, want blocked, not as a deny", host, a.Verdict, a.Reason)
		}
	}

	// An internal address and a denied public one: the deny is reported
	// (the floor's drop stays silent), as for the public address alone.
	e.editConfig(t, func(cfg *Config) { cfg.Sandboxes[0].Deny = []string{publicIP} })
	for _, host := range []string{"mixed.proxytest.invalid", "nat64.proxytest.invalid", "6to4.proxytest.invalid"} {
		if st, _, err := sdo(t, c, "GET", "http://"+host+"/echo", nil); err != nil || st != http.StatusForbidden {
			t.Errorf("%s (a denied address): %d %v, want 403", host, st, err)
		}
		e.expectAccess(t, func(a access) bool { return a.Host == host+":80" && a.Reason == reasonDenied })
	}

	// internal names the host, deny names its address: deny wins.
	e.editConfig(t, func(cfg *Config) {
		cfg.Sandboxes[0].Deny = []string{"10.9.8.7"}
		cfg.Sandboxes[0].Internal = []string{"internal.proxytest.invalid:80"}
	})
	if st, _, err := sdo(t, c, "GET", "http://internal.proxytest.invalid/echo", nil); err != nil || st != http.StatusForbidden {
		t.Errorf("internal host with a denied address: %d %v, want 403", st, err)
	}
	e.expectAccess(t, func(a access) bool { return a.Host == "internal.proxytest.invalid:80" && a.Reason == reasonDenied })
	if len(e.dialed) != before {
		t.Errorf("dialed %v", e.dialed[before:])
	}
}

// matchDeny: "*:port" is any host on port, address literals included;
// "name:*" is name on any port; otherwise hostname.Match. The reference
// denySet is held to, one entry at a time.
func matchDeny(pattern, host, port string) bool {
	ph, pp, err := net.SplitHostPort(pattern)
	if err != nil || pp != "*" && pp != port {
		return false
	}
	if ph == "*" {
		return true
	}
	// An address matches however it's written (2001:0db8::1, a mapped
	// IPv4): the dial parses it the same way.
	if a, err := netip.ParseAddr(ph); err == nil {
		b, err := netip.ParseAddr(host)
		return err == nil && a.Unmap() == b.WithZone("").Unmap()
	}
	return hostname.Match(net.JoinHostPort(ph, port), host, port)
}

// denySet, the parsed list a check uses, decides as matchDeny does entry
// by entry.
func TestDenySetMatchesMatchDeny(t *testing.T) {
	var entries []string
	for _, in := range []string{
		"evil.example", "evil.example:80", "*.ads.example", "*.ads.example:8443", "*:25",
		"10.0.0.1", "[2001:db8::1]:443", "2001:0DB8::2", "::ffff:10.0.0.3", "*.3.4", "01.02.03.04", "x.example:*",
	} {
		p, err := parseDenyPattern(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		entries = append(entries, p)
	}
	hosts := []string{
		"evil.example", "a.evil.example", "ads.example", "x.ads.example", "a.b.ads.example", "xads.example",
		"10.0.0.1", "::ffff:10.0.0.1", "2001:db8::1", "2001:db8::2", "10.0.0.3", "1.2.3.4", "01.02.03.04",
		"x.example", "other.example", "fe80::1%en0", "",
	}
	all := newDenySet(entries)
	for _, h := range hosts {
		for _, port := range []string{"443", "80", "8443", "25", "22"} {
			anyMatch := false
			for _, e := range entries {
				want := matchDeny(e, h, port)
				anyMatch = anyMatch || want
				d := newDenySet([]string{e})
				if got := d.matches(h, port); got != want {
					t.Errorf("%s vs %s:%s: %v, matchDeny says %v", e, h, port, got, want)
				}
			}
			if got := all.matches(h, port); got != anyMatch {
				t.Errorf("whole list vs %s:%s: %v, want %v", h, port, got, anyMatch)
			}
		}
	}
}

// A failed load keeps the previous policy and keeps watching its files,
// those the load didn't get to included, without loading on every poll.
// A broken list file fails no load: it is watched like the rest, and its
// fix applies without another edit to the config.
func TestFailedLoadKeepsWatching(t *testing.T) {
	e := newTestEnv(t)
	dir := filepath.Dir(e.cfgPath)
	writeList(t, dir, "a.txt", "aaaa.proxytest.invalid\n")
	writeList(t, dir, "b.txt", "bbbb.proxytest.invalid\n")
	e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{"@a.txt"}})
	e.sandboxed(t, Sandbox{Name: "s2", Profile: "open", Deny: []string{"@b.txt"}})
	touch := func(name, body string) {
		t.Helper()
		writeList(t, dir, name, body)
		later := time.Now().Add(time.Duration(len(body)) * time.Second)
		must(t, os.Chtimes(filepath.Join(dir, name), later, later))
	}
	watched := func() []string {
		e.proxy.mu.Lock()
		defer e.proxy.mu.Unlock()
		return slices.Sorted(maps.Keys(e.proxy.listStamps))
	}
	writeConfig := func(edit func(*Config)) {
		t.Helper()
		b, _ := os.ReadFile(e.cfgPath)
		cfg, err := decodeConfig(b) // as written: it may not validate
		if err != nil {
			t.Fatal(err)
		}
		edit(cfg)
		b = mustJSON(t, cfg)
		if err := os.WriteFile(e.cfgPath, b, 0o644); err != nil {
			t.Fatal(err)
		}
		future := e.proxy.cfgMod.Add(time.Second)
		must(t, os.Chtimes(e.cfgPath, future, future))
		e.proxy.config()
	}
	want := []string{filepath.Join(dir, "a.txt"), filepath.Join(dir, "b.txt")}

	// The config fails after s1's lists are read, before s2's.
	writeConfig(func(c *Config) { c.Sandboxes[0].Secrets = []string{"NOPE"} })
	if reloadErr(e) == "" {
		t.Fatal("a grant of a missing secret loaded")
	}
	if !e.proxy.config().sandbox("s2").denies("bbbb.proxytest.invalid", "443") {
		t.Fatal("previous policy not kept")
	}
	if got := watched(); !slices.Equal(got, want) {
		t.Errorf("watching %v after the failed load, want %v", got, want)
	}
	touch("b.txt", "bbbb.proxytest.invalid\n"+evilHost+"\n")
	e.proxy.config() // tries again, fails again on the grant
	e.proxy.mu.Lock()
	stamps := e.proxy.listStamps
	e.proxy.mu.Unlock()
	if stamps.changed() {
		t.Error("a file the failed load didn't read keeps an old stamp: every poll would load")
	}
	writeConfig(func(c *Config) { c.Sandboxes[0].Secrets = nil }) // fixed: everything applies
	if !e.proxy.config().sandbox("s2").denies(evilHost, "443") {
		t.Error("b.txt's edit not applied once the config was fixed")
	}

	// A broken file the config is the first to name is watched too:
	// fixing it applies without another edit to the config.
	writeList(t, dir, "c.txt", "not a host\n")
	writeConfig(func(c *Config) { c.Sandboxes[0].Deny = append(c.Sandboxes[0].Deny, "@c.txt") })
	if err := reloadErr(e); err != "" {
		t.Fatalf("a broken list file failed the load: %s", err)
	}
	if got := watched(); !slices.Contains(got, filepath.Join(dir, "c.txt")) {
		t.Errorf("watching %v after c.txt broke, want c.txt among them", got)
	}
	touch("c.txt", "cccc.proxytest.invalid\n")
	if !e.proxy.config().sandbox("s1").denies("cccc.proxytest.invalid", "443") {
		t.Error("c.txt's fix not applied: the file wasn't watched")
	}
}

// A port is canonical decimal (1-65535, no leading zero, no sign) or it
// is refused, in config entries and request targets alike: the dial reads
// "0443" as 443, but entries and targets are compared as written, so a
// padded port would step around every port-scoped deny.
func TestPortSpelling(t *testing.T) {
	bad := []string{"080", "0443", "+443", "-0", "0", "00", "65536", " 443", "443 ", "4_43", "0x1bb", ""}
	for _, p := range bad {
		if validPort(p) {
			t.Errorf("validPort(%q) = true", p)
		}
		for _, e := range []string{"zeropad.example:" + p, "*:" + p} {
			if got, err := parseAllowPattern(e); err == nil {
				t.Errorf("parseAllowPattern(%q) = %q, want an error", e, got)
			}
			if got, err := parseDenyPattern(e); err == nil {
				t.Errorf("parseDenyPattern(%q) = %q, want an error", e, got)
			}
		}
		if got, err := parseHostPattern("zeropad.example:" + p); err == nil {
			t.Errorf("parseHostPattern(%q) = %q, want an error", "zeropad.example:"+p, got)
		}
	}
	for _, p := range []string{"1", "80", "443", "8025", "65535"} {
		if !validPort(p) {
			t.Errorf("validPort(%q) = false", p)
		}
		if _, err := parseDenyPattern("*:" + p); err != nil {
			t.Errorf("parseDenyPattern(*:%s): %v", p, err)
		}
	}

	// A list file: the sandbox is closed, its error naming the file and
	// line, never quoting it.
	dir := t.TempDir()
	for i, entry := range []string{"zeropad.example:080", "*:025", "zeropad.example:+443", "zeropad.example:0", "zeropad.example:65536"} {
		for _, kind := range []string{"allow", "deny"} {
			name := writeList(t, dir, kind+".txt", "ok.example\n"+entry+"\n")
			sb := Sandbox{Name: "a"}
			if kind == "allow" {
				sb.Allow = []string{"@" + name}
			} else {
				sb.Deny = []string{"@" + name}
			}
			c := &Config{Sandboxes: []Sandbox{sb}, dir: dir}
			err := loadErr(c)
			want := name + ":2: not a valid " + kind + " entry"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%d %s %q: err %v, want %q", i, kind, entry, err, want)
			} else if _, after, _ := strings.Cut(err.Error(), want); strings.Contains(after, entry) || strings.Contains(err.Error(), "zeropad") {
				t.Errorf("%s %q: the error quotes the line: %v", kind, entry, err)
			}
		}
		// Inline, in the config itself: the usual error.
		c := &Config{Sandboxes: []Sandbox{{Name: "a", Profile: "open", Deny: []string{entry}}}, dir: dir}
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), "bad port") {
			t.Errorf("inline deny %q: err %v, want bad port", entry, err)
		}
	}

	// A request target with a padded port: 400, nothing dialed, logged
	// with no port and no allow hint, whatever the lists say.
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Profile: "open", Deny: []string{evilHost + ":443", "*:8025", publicIP + ":443"}})
	sock := e.sandboxSocket(t, "s1")
	refused := func(target string, logged bool) {
		t.Helper()
		before := len(e.dialed)
		conn, st := rawSandboxConnect(t, sock, target)
		conn.Close()
		if st != http.StatusBadRequest {
			t.Errorf("CONNECT %s: %d, want 400", target, st)
		}
		if logged {
			a := e.expectAccess(t, func(a access) bool { return a.Method == http.MethodConnect && a.Status == http.StatusBadRequest })
			if a.Host != "(invalid):0" || allowHint(a) != "" {
				t.Errorf("CONNECT %s logged as %q, hint %q", target, a.Host, allowHint(a))
			}
		}
		if len(e.dialed) != before {
			t.Errorf("CONNECT %s dialed %v", target, e.dialed[before:])
		}
	}
	refused(evilHost+":0443", true)
	refused("other.proxytest.invalid:08025", true)
	refused(publicIP+":+443", false) // net/http refuses this Host before the proxy sees it
	// Absolute-form http:// takes the same gate.
	before := len(e.dialed)
	if st, _, err := sdo(t, e.socketClient(sock), "GET", "http://other.proxytest.invalid:08025/echo", nil); err != nil || st != http.StatusBadRequest {
		t.Errorf("GET :08025: %d %v, want 400", st, err)
	}
	if len(e.dialed) != before {
		t.Errorf("GET :08025 dialed %v", e.dialed[before:])
	}

	// The entry the old hint offered no longer loads: the previous policy
	// stays, and the target is still refused.
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Sandboxes[0].Allow = []string{evilHost + ":0443"}
	b := mustJSON(t, cfg)
	if err := os.WriteFile(e.cfgPath, b, 0o644); err != nil {
		t.Fatal(err)
	}
	future := e.proxy.cfgMod.Add(time.Second)
	must(t, os.Chtimes(e.cfgPath, future, future))
	e.proxy.config()
	if err := reloadErr(e); !strings.Contains(err, "bad port") {
		t.Errorf("allow %s:0443 loaded (reload error %q)", evilHost, err)
	}
	refused(evilHost+":0443", true)
}

// A missing list file is stamped so that it stays unchanged while it is
// missing (no load per poll) and its appearance is a change.
func TestMissingListStamp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "later.txt")
	r := newListReader(dir)
	if c := r.readFile(path); c.openErr == nil {
		t.Fatal("missing file read")
	}
	if r.stamps.changed() {
		t.Error("a missing file counts as changed while still missing: every poll would load")
	}
	writeList(t, dir, "later.txt", "x.example\n")
	if !r.stamps.changed() {
		t.Error("a missing file's appearance is not a change")
	}
}

// An allow entry that is an address on the floor never lets a sandbox
// through (only an internal entry does): doctor warns about it, once
// per entry, and not when the internal list names it too. A public
// address or a name gets no warning.
func TestDoctorWarnsFloorAllow(t *testing.T) {
	e, state := doctorEnv(t, "/me")
	e.editConfig(t, func(c *Config) {
		c.Sandboxes = []Sandbox{
			{Name: "bot", Allow: []string{"192.168.1.10:8443", "fd00::5", "10.0.0.7", "8.8.8.8", "wiki.home.arpa"}, Internal: []string{"10.0.0.7"}},
		}
	})
	f := newFakeSys(t, "darwin")
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // fails on the missing service; only its sandbox lines matter
	var warned []string
	for l := range strings.SplitSeq(f.out.String(), "\n") {
		if strings.HasPrefix(l, "⚠️ sandbox bot:") {
			warned = append(warned, l)
		}
	}
	if len(warned) != 2 || !strings.Contains(warned[0], "192.168.1.10:8443") || !strings.Contains(warned[1], "fd00::5") {
		t.Errorf("warnings:\n%s\nall:\n%s", strings.Join(warned, "\n"), f.out.String())
	}
}
