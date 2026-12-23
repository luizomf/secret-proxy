package app

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// check says the value was swapped in, read from the proxy's access log,
// and nothing else when check_url needs the key.
func TestCheckSaysSwapped(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	f := newFakeSys(t, "darwin")
	if err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if got := f.out.String(); got != "TEST_KEY: 200 OK, the proxy swapped the real value in on the way out (access log: swapped TEST_KEY)\n" {
		t.Errorf("output:\n%s", got)
	}
	noValue(t, "check", f.out.String())
}

// A check_url that answers 2xx without any key (an echo service) proves
// the swap, not the key: check says so.
func TestCheckWarnsKeylessEndpoint(t *testing.T) {
	e, state := doctorEnv(t, "/echo")
	f := newFakeSys(t, "darwin")
	if err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	out := f.out.String()
	if !strings.Contains(out, "swapped TEST_KEY") || !strings.Contains(out, "warning: check_url answers 200 without any key too") {
		t.Errorf("output:\n%s", out)
	}
}

// An answer the proxy made itself: check and doctor give its reason and
// a fix, never journalctl (a machine without systemd has none).
func TestCheckProxyAnswerReason(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	e.mu.Lock()
	e.routes = map[string]string{apiHost + ":443": closed}
	e.mu.Unlock()

	f := newFakeSys(t, "linux")
	err = runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv)
	out := f.out.String()
	if err == nil || !strings.Contains(out, "TEST_KEY: 502 Bad Gateway, the proxy answered it itself: connection refused") ||
		!strings.Contains(err.Error(), "can't reach the host") || !strings.Contains(err.Error(), "log -n 5") {
		t.Errorf("err=%v\n%s", err, out)
	}

	f = newFakeSys(t, "linux", optedIn(t, state, e.cfgPath)...)
	f.probeProxy = proxyAnswers
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	out = f.out.String()
	if !strings.Contains(out, "check_url got 502 from the proxy itself: connection refused; fix: the proxy can't reach the host") || strings.Contains(out, "journalctl") {
		t.Errorf("doctor:\n%s", out)
	}
}

// No check_url: check says how to give it one instead of a dead end.
func TestCheckNoCheckURL(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	e.editConfig(t, func(c *Config) { c.secret("TEST_KEY").CheckURL = "" })
	err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, newFakeSys(t, "darwin").SysEnv)
	if err == nil || !strings.Contains(err.Error(), `as "check_url" in TEST_KEY's entry in `+e.cfgPath) || !strings.Contains(err.Error(), "log -n 5") {
		t.Errorf("err = %v", err)
	}
}

// list's LAST USE comes from the access logs, which every system has
// (no journald, so no service log, showed "-" after swaps).
func TestListLastUseFromAccessLog(t *testing.T) {
	f, s := manageFixture(t)
	state := filepath.Dir(f.cfgPath)
	must(t, os.WriteFile(filepath.Join(state, "access.log"), []byte(`{"time":"2026-12-01T10:00:00Z","sandbox":"host","method":"GET","host":"api.example.com:443","verdict":"swapped","secrets":["NEW_KEY"],"status":200}
not json
{"time":"2026-12-02T11:30:00Z","sandbox":"host","method":"GET","host":"api.example.com:443","verdict":"passthrough","status":200}
{"time":"2026-12-04T11:30:00Z","sandbox":"host","method":"DELETE","host":"api.example.com:443","verdict":"failed","secrets":["NEW_KEY"],"status":502}
`), 0o600))
	must(t, os.WriteFile(filepath.Join(state, "access-box.log"), []byte(`{"time":"2026-12-03T12:00:00Z","sandbox":"box","method":"PATCH","host":"api.example.com:443","verdict":"swapped","secrets":["NEW_KEY"],"status":204}
`), 0o600))
	if err := List(state, f.cfgPath, nil, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if out := s.out.String(); !strings.Contains(out, "PATCH 204") || strings.Contains(out, "DELETE") {
		t.Errorf("list:\n%s", out)
	}
}

// An upstream that answers like the proxy (its body, its Proxy-Status)
// is still the API to check and doctor: the proxy's access line says the
// request went upstream, and nothing it wrote is printed.
func TestCheckIgnoresForgedProxyAnswer(t *testing.T) {
	e, state := doctorEnv(t, "/forge")
	f := newFakeSys(t, "darwin")
	err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv)
	out := f.out.String()
	if err == nil || strings.Contains(out+err.Error(), "FORGED") || !strings.Contains(out, "TEST_KEY: 403 Forbidden, the proxy swapped the real value in") ||
		!strings.Contains(err.Error(), "the API rejected the stored value") {
		t.Errorf("err=%v\n%s", err, out)
	}

	f = newFakeSys(t, "darwin", optedIn(t, state, e.cfgPath)...)
	f.probeProxy = proxyAnswers
	_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
	if out := f.out.String(); strings.Contains(out, "FORGED") || !strings.Contains(out, "check_url got 403 from the API") {
		t.Errorf("doctor:\n%s", out)
	}
}

// Two secrets on one host, both failing the same way, probed together by
// doctor: each line names its own secret and fix, from its own access
// line, found by its check id (it named the other secret 15/15).
func TestDoctorEachSecretItsOwnLine(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "THIRD_KEY", Placeholder: "th-proxymanagedTHIRDKEY000000000",
			Hosts: []string{apiHost}, Headers: []string{"X-Third-Key"}, CheckURL: "https://" + apiHost + "/needkey",
		})
	})
	os.Remove(filepath.Join(e.storeDir, "TEST_KEY")) // both values missing: the proxy answers 503 for each
	for range 5 {
		f := newFakeSys(t, "linux", optedIn(t, state, e.cfgPath)...)
		f.probeProxy = proxyAnswers
		_ = Doctor(state, e.cfgPath, nil, f.SysEnv) // the output is what's checked
		out := f.out.String()
		for _, name := range []string{"TEST_KEY", "THIRD_KEY"} {
			want := name + ": check_url got 503 from the proxy itself: " + name + " unavailable; fix: store the value: "
			if !strings.Contains(out, want) || !strings.Contains(out, "set "+name+" (or unlock the store)") {
				t.Fatalf("missing %q:\n%s", want, out)
			}
		}
	}
}

// check runs back to back against a check_url with a big body, so the
// proxy writes each request's line late (the probe stops reading at
// 1 MiB): the previous run's keyless re-check line, written after this
// run started, must not speak for this run's request (19/40 runs
// said "swapped nothing").
func TestCheckBackToBackLateLines(t *testing.T) {
	_, state := doctorEnv(t, "/big")
	cfgPath := filepath.Join(filepath.Dir(state), "config.json")
	for i := range 6 {
		f := newFakeSys(t, "darwin")
		if err := runCheck(state, cfgPath, []string{"TEST_KEY"}, f.SysEnv); err != nil {
			t.Fatalf("run %d: %v\n%s", i, err, f.out)
		}
		if out := f.out.String(); !strings.Contains(out, "TEST_KEY: 200 OK, the proxy swapped the real value in") {
			t.Fatalf("run %d:\n%s", i, out)
		}
	}
}

// The check id goes no further than the proxy: the upstream never sees
// the header, the access line holds the id, and a value of any other
// shape is dropped, not logged.
func TestCheckIDStaysWithTheProxy(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	id := newCheckID()
	for _, v := range []string{id, "not-an-id " + realVal, strings.ToUpper(id)} {
		resp, _ := e.do("GET", "https://"+apiHost+"/needkey", map[string]string{"Authorization": "Bearer " + ph, checkIDHeader: v}, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	for _, s := range e.allSeen() {
		if _, ok := s.header[checkIDHeader]; ok {
			t.Errorf("the upstream got %s", checkIDHeader)
		}
	}
	b := accessUntil(t, state, `"check":"`+id+`"`)
	if got := strings.Count(string(b), `"check":`); got != 1 || !strings.Contains(string(b), `"check":"`+id+`"`) || strings.Contains(string(b), "not-an-id") {
		t.Errorf("%d check ids in the access log:\n%s", got, b)
	}
}

// findLine takes only the line with its own check id: not another
// request's to the same host with the same status, even one naming the
// secret.
func TestFindLineByCheckID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	const own, other = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	must(t, os.WriteFile(path, []byte(`{"time":"2026-12-17T10:00:01Z","sandbox":"host","method":"GET","host":"api.example.com:443","verdict":"swapped","secrets":["K"],"status":200,"check":"`+own+`"}
{"time":"2026-12-17T10:00:05Z","sandbox":"host","method":"GET","host":"api.example.com:443","verdict":"swapped","secrets":["K"],"status":200}
{"time":"2026-12-17T10:00:05Z","sandbox":"host","method":"GET","host":"api.example.com:443","verdict":"blocked","reason":"other","status":403,"check":"`+other+`"}
`), 0o600))
	if a := findLine(path, own); a == nil || a.Verdict != verdictSwapped || a.Status != 200 {
		t.Errorf("own line: %+v", a)
	}
	if a := findLine(path, ""); a != nil {
		t.Errorf("no id matched %+v", a)
	}
	if a := findLine(path, "00000000000000000000000000000000"); a != nil {
		t.Errorf("an unknown id matched %+v", a)
	}
}

// A check_url that redirects: each hop has its own check id, so the line
// check reads is the final answer's, not the redirect's.
func TestCheckRedirectReadsTheFinalLine(t *testing.T) {
	e, state := doctorEnv(t, "/to-needkey")
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.secret("TEST_KEY")
	r, err := probe(state, cfg, s, 10*time.Second)
	if err != nil || r.status != 200 {
		t.Fatalf("probe: %+v %v", r, err)
	}
	if a := probeLine(state, cfg, s, r.id); a == nil || a.Status != 200 || !slices.Contains(a.Secrets, "TEST_KEY") {
		t.Errorf("line: %+v", a)
	}
	b := accessUntil(t, state, "", 2)
	if n := strings.Count(string(b), `"check":`); n != 2 {
		t.Errorf("%d lines with a check id, want 2 (the redirect, the answer):\n%s", n, b)
	}
}

// A redirect to another host: that hop carries no check id, and check
// says it can't tell what the proxy did there instead of guessing.
func TestCheckCrossHostRedirect(t *testing.T) {
	e, state := doctorEnv(t, "/to-wild")
	f := newFakeSys(t, "darwin")
	err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv)
	if err == nil || !strings.Contains(err.Error(), "check_url redirected to another host") || !strings.Contains(f.out.String(), ", after a redirect to another host") {
		t.Errorf("err=%v\n%s", err, f.out)
	}
	b := accessUntil(t, state, "a.wild.proxytest.invalid", 1)
	if n := strings.Count(string(b), `"check":`); n != 1 || !strings.Contains(string(b), "a.wild.proxytest.invalid") {
		t.Errorf("%d lines with a check id, want 1 (the first hop):\n%s", n, b)
	}
}

// Over plain http:// the proxy takes the check id off too.
func TestCheckIDStrippedOverPlainHTTP(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	id := newCheckID()
	resp, _ := e.do("GET", "http://"+apiHost+"/echo", map[string]string{checkIDHeader: id}, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	seen := e.allSeen()
	if len(seen) == 0 {
		t.Fatal("the upstream saw nothing")
	}
	for _, s := range seen {
		if _, ok := s.header[checkIDHeader]; ok {
			t.Errorf("the upstream got %s", checkIDHeader)
		}
	}
	if b := accessUntil(t, state, `"check":"`+id+`"`); !strings.Contains(string(b), `"check":"`+id+`"`) {
		t.Errorf("no id in the line:\n%s", b)
	}
}

// Over HTTP/2 toward the client too: the id is taken off and logged.
func TestCheckIDStrippedOverH2(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	id := newCheckID()
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/needkey", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	req.Header.Set(checkIDHeader, id)
	resp, err := e.h2Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %d", resp.Proto, resp.StatusCode)
	}
	for _, s := range e.allSeen() {
		if _, ok := s.header[checkIDHeader]; ok {
			t.Errorf("the upstream got %s", checkIDHeader)
		}
	}
	if b := accessUntil(t, state, `"check":"`+id+`"`); !strings.Contains(string(b), `"check":"`+id+`"`) {
		t.Errorf("no id in the line:\n%s", b)
	}
}

// accessUntil is the host's access log once it holds want and at least
// lines[0] lines with a check id, or after 3 s: the proxy writes a line
// when the response is done, a moment after the client has it.
func accessUntil(t *testing.T, state, want string, lines ...int) []byte {
	t.Helper()
	minChecks := 0
	if len(lines) > 0 {
		minChecks = lines[0]
	}
	var b []byte
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		b, _ = os.ReadFile(accessFile(state, "host"))
		if strings.Contains(string(b), want) && strings.Count(string(b), `"check":`) >= minChecks {
			break
		}
	}
	return b
}

// check's request without the key is marked in its access line
// (check_keyless): its 401 is expected, and `log` and -summary keep
// check's own requests apart from programs'.
func TestCheckKeylessMarked(t *testing.T) {
	e, state := doctorEnv(t, "/needkey")
	f := newFakeSys(t, "darwin")
	if err := runCheck(state, e.cfgPath, []string{"TEST_KEY"}, f.SysEnv); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	var keyless, keyed access
	for _, a := range e.accessEntries(t) {
		switch {
		case a.Check != "" && a.CheckKeyless:
			keyless = a
		case a.Check != "":
			keyed = a
		}
	}
	if keyless.Status != 401 || keyless.Verdict != verdictPassthrough || keyed.Status != 200 || keyed.Verdict != verdictSwapped {
		t.Fatalf("keyless %+v\nkeyed %+v", keyless, keyed)
	}
	if c := logColumns(keyless); c[2] != "passthrough (check, no key)" || c[8] == "-" {
		t.Errorf("log shows %q", c)
	}
	refused := keyless // a refusal keeps the proxy's own reason
	refused.Verdict, refused.Reason = verdictBlocked, "not on the sandbox's allowlist"
	if c := logColumns(refused); c[8] != refused.Reason {
		t.Errorf("a refusal's reason became %q", c[8])
	}
	prog := keyless
	prog.Check, prog.CheckKeyless = "", false
	// A refusal carrying a check id (any client can send one) still
	// counts, in -summary and -hints.
	forged := keyless
	forged.Verdict, forged.Status, forged.Sandbox, forged.Reason = verdictBlocked, 403, "s1", "not on the sandbox's allowlist"
	sums := summarize([]record{{a: keyless}, {a: keyed}, {a: prog}, {a: forged}})
	if len(sums) != 2 || sums[0].requests != 1 || sums[0].checks != 2 || sums[0].verdicts[verdictPassthrough] != 1 || sums[1].verdicts[verdictBlocked] != 1 {
		t.Errorf("summary %+v", sums)
	}
	// Only the mark itself: anything else after the id is no id.
	for v, want := range map[string]bool{strings.Repeat("a", 32) + ";keyless": true, strings.Repeat("a", 32) + ";other": false} {
		id, kl := takeCheckID(http.Header{checkIDHeader: {v}})
		if (id != "") != want || kl != want {
			t.Errorf("%q: %q %v", v, id, kl)
		}
	}
}

// An API's 401 or 403 to a request the proxy swapped a secret into
// carries a hint naming it and `check`; others don't.
func TestRefusedSwapHint(t *testing.T) {
	e := newTestEnv(t)
	resp, _ := e.do("GET", "https://"+apiHost+"/needkey", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusOK || resp.Header.Get(hintHeader) != "" {
		t.Fatalf("with the key: %d %q", resp.StatusCode, resp.Header.Get(hintHeader))
	}
	e.store(t, "TEST_KEY", "tk-WRONGVALUE-0000000000000000000")
	e.proxy.forceReload()
	resp, _ = e.do("GET", "https://"+apiHost+"/needkey", map[string]string{"Authorization": "Bearer " + ph}, "")
	if h := resp.Header.Get(hintHeader); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(h, "used TEST_KEY") || !strings.Contains(h, "secret-proxy check TEST_KEY") {
		t.Errorf("%d %q", resp.StatusCode, h)
	}
	resp, _ = e.do("GET", "https://"+apiHost+"/needkey", nil, "")
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get(hintHeader) != "" {
		t.Errorf("nothing swapped: %d %q", resp.StatusCode, resp.Header.Get(hintHeader))
	} // A 403 gets it too; an upstream's own hint never passes.
	resp, _ = e.do("GET", "https://"+apiHost+"/forge", map[string]string{"Authorization": "Bearer " + ph}, "")
	if h := resp.Header.Get(hintHeader); resp.StatusCode != http.StatusForbidden || !strings.Contains(h, "used TEST_KEY") || strings.Contains(h, "FORGED") {
		t.Errorf("403: %d %q", resp.StatusCode, h)
	}
	resp, _ = e.do("GET", "https://"+apiHost+"/forge", nil, "")
	if h := resp.Header.Get(hintHeader); h != "" {
		t.Errorf("the upstream's own hint passed: %q", h)
	}
}

// A placeholder over plain http toward its own host says "use https";
// toward a host it isn't bound to, the host may be mistyped.
func TestRefusalPlainHTTPOrMistyped(t *testing.T) {
	e := newTestEnv(t)
	resp, body := e.do("GET", "http://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "use https://"+apiHost) || strings.Contains(body, "mistyped") {
		t.Errorf("plain http: %d %q", resp.StatusCode, body)
	}
	resp, body = e.do("GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "may be mistyped (`secret-proxy list`") {
		t.Errorf("unbound: %d %q", resp.StatusCode, body)
	}
}
