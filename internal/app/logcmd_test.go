package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fixtureNow is "now" for the fixture logs below.
var fixtureNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func setLogNow(t *testing.T, now time.Time) {
	t.Helper()
	old := logNow
	logNow = func() time.Time { return now }
	t.Cleanup(func() { logNow = old })
}

// dropReply sends a request for the access log's sake: the proxy refusing it
// (an error or a 403) is the usual answer, so the reply is dropped.
func dropReply(t *testing.T, c *http.Client, rawURL string, hdr map[string]string) {
	t.Helper()
	if _, _, err := sdo(t, c, "GET", rawURL, hdr); err != nil {
		t.Logf("%s: %v", rawURL, err) // expected for a refused tunnel
	}
}

// writeFixture writes access entries as JSON lines to dir/name.
func writeFixture(t *testing.T, dir, name string, entries ...access) {
	t.Helper()
	var b bytes.Buffer
	for _, a := range entries {
		line, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(append(line, '\n'))
	}
	if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func at(minutes int) time.Time {
	return fixtureNow.Add(time.Duration(minutes) * time.Minute)
}

// summaryFixture: the host's log over three files (.2, .1, current) and
// one sandbox's, with a tunnel's open and close lines, a dropped line and
// a line older than the window.
func summaryFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFixture(t, dir, "access.log.2",
		access{Time: at(-48 * 60), Sandbox: "host", Method: "GET", Host: "old.example:443", Verdict: verdictSwapped, Secrets: []string{"K"}, Status: 200, Up: 1, Down: 1},
		access{Time: at(-60), Sandbox: "host", Method: "GET", Host: "api.example:443", Verdict: verdictSwapped, Secrets: []string{"K"}, Status: 200, Up: 10, Down: 100})
	writeFixture(t, dir, "access.log.1",
		access{Time: at(-50), Sandbox: "host", Method: "CONNECT", Host: "github.com:443", Verdict: verdictPassthrough, Status: 200, Event: "open"},
		access{Time: at(-40), Sandbox: "host", Method: "CONNECT", Host: "github.com:443", Verdict: verdictPassthrough, Status: 200, Up: 1000, Down: 5000, Event: "close"})
	writeFixture(t, dir, "access.log",
		access{Time: at(-30), Sandbox: "host", Method: "CONNECT", Host: "(invalid):443", Verdict: verdictBlocked, Reason: "invalid target host", Status: 400})
	writeFixture(t, dir, "access-s1.log",
		access{Time: at(-20), Sandbox: "s1", Method: "CONNECT", Host: "evil.example:443", Verdict: verdictBlocked, Reason: reasonNotAllowed, Status: 403},
		access{Time: at(-19), Sandbox: "s1", Method: "CONNECT", Host: "evil.example:443", Verdict: verdictBlocked, Reason: reasonNotAllowed, Status: 403},
		access{Time: at(-18), Sandbox: "s1", Method: "CONNECT", Host: "lab.home.arpa:443", Verdict: verdictBlocked, Reason: "internal address (add the host to the sandbox's internal list to allow it)", Status: 502},
		access{Time: at(-17), Sandbox: "s1", Method: "CONNECT", Host: "dead.example:443", Verdict: verdictFailed, Reason: "name did not resolve", Status: 502},
		access{Time: at(-16), Sandbox: "s1", Method: "-", Host: "-", Verdict: verdictBlocked, Event: "dropped", Reason: "40 refused or failed lines not logged (more than 100 in 10s)"},
		access{Time: at(-15), Sandbox: "s1", Method: "CONNECT", Host: "other.example:443", Verdict: verdictPassthrough, Status: 200, Event: "open"},
		access{Time: at(-14), Sandbox: "s1", Method: "CONNECT", Host: "other.example:443", Verdict: verdictPassthrough, Status: 200, Up: 100, Down: 200, Event: "close"})
	return dir
}

func TestLogSummaryMath(t *testing.T) {
	setLogNow(t, fixtureNow)
	dir := summaryFixture(t)
	o := logOpts{state: dir, since: 24 * time.Hour, errOut: io.Discard}
	recs, err := readLogs(o, logBases(dir, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	sums := summarize(recs)
	if len(sums) != 2 || sums[0].name != "host" || sums[1].name != "s1" {
		t.Fatalf("sections: %+v", sums)
	}
	host, s1 := sums[0], sums[1]
	// The tunnel counts once (its open line); its bytes come from close.
	// old.example is outside the 24h window.
	if host.requests != 3 || host.bytes != 6110 || host.hosts["old.example:443"] != nil {
		t.Errorf("host: %d requests, %d bytes, hosts %v", host.requests, host.bytes, host.hosts)
	}
	if v := host.verdicts; v[verdictSwapped] != 1 || v[verdictPassthrough] != 1 || v[verdictBlocked] != 1 {
		t.Errorf("host verdicts %v", v)
	}
	if h := host.hosts["github.com:443"]; h == nil || h.requests != 1 || h.bytes != 6000 {
		t.Errorf("github tunnel %+v", h)
	}
	if s1.requests != 5 || s1.bytes != 300 || s1.dropped != 40 {
		t.Errorf("s1: %d requests, %d bytes, %d dropped", s1.requests, s1.bytes, s1.dropped)
	}
	if v := s1.verdicts; v[verdictBlocked] != 3 || v[verdictFailed] != 1 || v[verdictPassthrough] != 1 {
		t.Errorf("s1 verdicts %v", v)
	}
	if r := s1.refused[[3]string{verdictBlocked, "evil.example:443", reasonNotAllowed}]; r == nil || r.count != 2 || !r.last.Equal(at(-19)) {
		t.Errorf("evil refusals %+v", r)
	}
	if s1.hosts["-"] != nil {
		t.Error("a dropped line counted as a host")
	}

	var out bytes.Buffer
	if err := Log(dir, []string{"-summary"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"the last 24h",
		"host: 3 requests or tunnels (passthrough 1, swapped 1, blocked 1), 6.0 KiB",
		"s1: 5 requests or tunnels (passthrough 1, blocked 3, failed 1), 300 B",
		"    2  blocked  evil.example:443   last " + at(-19).Local().Format("01-02 15:04:05") + "  " + reasonNotAllowed,
		"name did not resolve",
		"not logged: 40 refused or failed lines",
		"5.9 KiB  github.com:443",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "old.example") {
		t.Errorf("summary holds a line from before -since:\n%s", got)
	}
	// -since 0: everything, the old line too.
	out.Reset()
	must(t, Log(dir, []string{"-summary", "-since", "0", "-sandbox", "host"}, &out, io.Discard))
	if !strings.Contains(out.String(), "old.example") || strings.Contains(out.String(), "s1:") {
		t.Errorf("-since 0 -sandbox host:\n%s", out.String())
	}
	// Every kept file is read, oldest first.
	out.Reset()
	must(t, Log(dir, []string{"-sandbox", "host", "-json", "-n", "100"}, &out, io.Discard))
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 || !strings.Contains(lines[0], "old.example") || !strings.Contains(lines[4], "(invalid)") {
		t.Errorf("chain not read in order:\n%s", out.String())
	}
}

func TestAllowHint(t *testing.T) {
	blockedAt := func(host, reason string) access {
		return access{Sandbox: "s1", Verdict: verdictBlocked, Host: host, Reason: reason}
	}
	for _, tt := range []struct {
		a    access
		want string
	}{
		{blockedAt("evil.example:443", reasonNotAllowed), "evil.example"},
		{blockedAt("x.example:8443", reasonNotAllowed), "x.example:8443"},
		{blockedAt("plain.example:80", reasonNotAllowed), "plain.example:80"},
		{blockedAt("1.2.3.4:443", reasonNotAllowed), "1.2.3.4"},
		{blockedAt("[2001:db8::1]:8443", reasonNotAllowed), "[2001:db8::1]:8443"},
		{blockedAt("[2001:db8::1]:443", reasonNotAllowed), "2001:db8::1"},
		{blockedAt("[2001:db8::1]:80", reasonNotAllowed), "[2001:db8::1]:80"},
		// Lines written before IPv6 hosts were bracketed.
		{blockedAt("2001:db8::1:8443", reasonNotAllowed), "[2001:db8::1]:8443"},
		{blockedAt("2001:db8::1:443", reasonNotAllowed), "2001:db8::1"},
		{blockedAt("[fe80::1%en0]:443", reasonNotAllowed), ""},
		{blockedAt("[::ffff:1.2.3.4]:443", reasonNotAllowed), ""},
		// Names a resolver may read as an address get none.
		{blockedAt("16843009:443", reasonNotAllowed), ""},
		{blockedAt("0x7f000001:443", reasonNotAllowed), ""},
		{blockedAt("1.1:443", reasonNotAllowed), ""},
		{blockedAt("2130706433:80", reasonNotAllowed), ""},
		{blockedAt("0177.0.0.1:443", reasonNotAllowed), ""},
		{blockedAt("host.123:443", reasonNotAllowed), ""},
		{blockedAt("localhost:8080", reasonNotAllowed), ""}, // the floor refuses it anyway
		{blockedAt("(invalid):443", reasonNotAllowed), ""},
		{blockedAt("evil.example:0", reasonNotAllowed), ""},
		// Ports not written in canonical decimal (lines from before they
		// were refused): an entry that names them would pass a deny on
		// the port they dial.
		{blockedAt("evil.example:0443", reasonNotAllowed), ""},
		{blockedAt("evil.example:+443", reasonNotAllowed), ""},
		{blockedAt("evil.example:08025", reasonNotAllowed), ""},
		{blockedAt("[2001:db8::1]:0443", reasonNotAllowed), ""},
		{blockedAt("lab.home.arpa:443", "internal address (add the host to the sandbox's internal list to allow it)"), ""},
		{blockedAt("front.example:443", "SNI differs from the CONNECT host"), ""},
		{blockedAt("smtp.example:25", "not TLS (a raw entry allows a non-TLS protocol)"), ""},
		{blockedAt("deny.example:443", "on the sandbox's deny list"), ""},
		{blockedAt("api.example:443", "K placeholder in a header not allowed for it"), ""},
		{access{Sandbox: "host", Verdict: verdictBlocked, Host: "a.example:443", Reason: reasonNotAllowed}, ""},
		{access{Sandbox: "s1", Verdict: verdictFailed, Host: "a.example:443", Reason: reasonNotAllowed}, ""},
	} {
		if got := allowHint(tt.a); got != tt.want {
			t.Errorf("%s %q: hint %q, want %q", tt.a.Host, tt.a.Reason, got, tt.want)
		}
		// Whatever is suggested is an entry the config takes, as is.
		if tt.want != "" {
			if p, err := parseAllowPattern(tt.want); err != nil || strings.Contains(p, "*") {
				t.Errorf("hint %q: %q %v", tt.want, p, err)
			}
		}
	}
}

// A refusal another list fixes gets that list's entry: the address
// floor an internal one, a non-TLS protocol on a tunnel a raw one (with
// its port, always). Sanitized as allow hints are; none for a refused
// SNI, a deny, or a line from the host's own clients.
func TestListHint(t *testing.T) {
	blockedAt := func(host, reason string) access {
		return access{Sandbox: "s1", Verdict: verdictBlocked, Host: host, Reason: reason}
	}
	// This machine's interfaces: a container bridge's gateway, a LAN.
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("172.17.0.1"), Mask: net.CIDRMask(16, 32)},
			&net.IPNet{IP: net.ParseIP("192.168.1.20"), Mask: net.CIDRMask(24, 32)},
		}, nil
	}
	for _, tt := range []struct {
		a          access
		list, want string
	}{
		{blockedAt("evil.example:443", reasonNotAllowed), "allow", "evil.example"},
		{blockedAt("localhost:8080", reasonNotAllowed), "", ""}, // the floor refuses it anyway
		{blockedAt("172.17.0.5:443", reasonInternal), "internal", "172.17.0.5"},
		{blockedAt("192.168.1.30:8080", reasonInternal), "internal", "192.168.1.30:8080"},
		{blockedAt("smtp.example:587", reasonNotTLS), "raw", "smtp.example:587"},
		{blockedAt("lab.home.arpa:443", reasonInternal), "internal", "lab.home.arpa"},
		{blockedAt("lab.home.arpa:8443", reasonInternal), "internal", "lab.home.arpa:8443"},
		{blockedAt("10.1.2.3:443", reasonInternal), "internal", "10.1.2.3"},
		{blockedAt("[fd00::1]:8443", reasonInternal), "internal", "[fd00::1]:8443"},
		{blockedAt("smtp.example:25", reasonNotTLS), "raw", "smtp.example:25"},
		// Never raw on 443 (fronting), nor internal or raw toward this
		// machine or its link.
		{blockedAt("git.example:443", reasonNotTLS), "", ""},
		{blockedAt("localhost:8080", reasonInternal), "", ""},
		{blockedAt("dev.localhost:443", reasonInternal), "", ""},
		{blockedAt("127.0.0.1:443", reasonInternal), "", ""},
		{blockedAt("[::1]:25", reasonNotTLS), "", ""},
		{blockedAt("169.254.169.254:80", reasonInternal), "", ""},
		{blockedAt("[fe80::1]:443", reasonInternal), "", ""},
		{blockedAt("0.0.0.0:443", reasonInternal), "", ""},
		{blockedAt("[64:ff9b::7f00:1]:443", reasonInternal), "", ""},
		{blockedAt("[2002:7f00:1::]:443", reasonInternal), "", ""},
		{blockedAt("[fd00:ec2::254]:80", reasonInternal), "", ""},
		{blockedAt("172.17.0.1:443", reasonInternal), "", ""},
		// A name the floor dropped for this machine or its link (a
		// loopback or metadata answer) gets none, nor does a name that
		// looks public: whoever runs its DNS picked the address.
		{blockedAt("meta.attacker.example:443", reasonLocal), "", ""},
		{blockedAt("lab.home.arpa:443", reasonLocal), "", ""},
		{blockedAt("meta.attacker.example:443", reasonInternal), "", ""},
		{blockedAt("db.corp.example:5432", reasonInternal), "", ""},
		{blockedAt("198.18.0.5:443", reasonInternal), "", ""},
		// Lines written since keep local answers apart, so a name that
		// looks public gets its entry there.
		{blockedAt("db.corp.example:5432", reasonInternalLAN), "internal", "db.corp.example:5432"},
		{blockedAt("lab.home.arpa:443", reasonInternalLAN), "internal", "lab.home.arpa"},
		{blockedAt("127.0.0.1:443", reasonInternalLAN), "", ""},
		{blockedAt("192.168.1.20:25", reasonNotTLS), "", ""},
		{blockedAt("mail.example:993", reasonNotTLS), "", ""},
		{blockedAt("web.example:8443", reasonNotTLS), "", ""},
		{blockedAt("ldap.example:636", reasonNotTLS), "", ""},
		{blockedAt("dns.example:853", reasonNotTLS), "", ""},
		{blockedAt("localhost:25", reasonNotTLS), "", ""},
		{blockedAt("16843009:443", reasonInternal), "", ""},
		{blockedAt("0x7f000001:25", reasonNotTLS), "", ""},
		{blockedAt("[fe80::1%en0]:443", reasonInternal), "", ""},
		{blockedAt("lab.home.arpa:0443", reasonInternal), "", ""},
		{blockedAt("front.example:443", "SNI differs from the CONNECT host"), "", ""},
		{blockedAt("deny.example:443", reasonDenied), "", ""},
		{access{Sandbox: "host", Verdict: verdictBlocked, Host: "lab.home.arpa:443", Reason: reasonInternal}, "", ""},
		{access{Sandbox: "s1", Verdict: verdictFailed, Host: "lab.home.arpa:443", Reason: reasonInternal}, "", ""},
	} {
		list, got, why := listHint(tt.a)
		if list != tt.list || got != tt.want {
			t.Errorf("%s %q: hint %s %q, want %s %q", tt.a.Host, tt.a.Reason, list, got, tt.list, tt.want)
		}
		// A withheld internal or raw entry gets a reason to show that
		// doesn't name the list it was withheld from.
		withheld := got == "" && (tt.a.Reason == reasonInternal || tt.a.Reason == reasonInternalLAN || tt.a.Reason == reasonLocal || tt.a.Reason == reasonNotTLS)
		if withheld != (why != "") || strings.Contains(why, "internal list") || strings.Contains(why, "a raw entry allows") {
			t.Errorf("%s %q: shown reason %q", tt.a.Host, tt.a.Reason, why)
		}
		// Whatever is suggested is an entry its list takes, as is.
		if tt.want != "" && tt.list != "allow" {
			if p, err := parseExactPattern(tt.want); err != nil || strings.Contains(p, "*") {
				t.Errorf("hint %q: %q %v", tt.want, p, err)
			}
		}
	}
}

func TestLogHintsOutput(t *testing.T) {
	setLogNow(t, fixtureNow)
	dir := t.TempDir()
	writeFixture(t, dir, "access.log",
		access{Time: at(-50), Sandbox: "host", Method: "GET", Host: "api.example:443", Verdict: verdictBlocked, Reason: "K placeholder in the URL", Status: 403})
	writeFixture(t, dir, "access-s1.log",
		access{Time: at(-40), Sandbox: "s1", Method: "CONNECT", Host: "evil.example:443", Verdict: verdictBlocked, Reason: reasonNotAllowed, Status: 403},
		access{Time: at(-30), Sandbox: "s1", Method: "CONNECT", Host: "evil.example:443", Verdict: verdictBlocked, Reason: reasonNotAllowed, Status: 403},
		access{Time: at(-20), Sandbox: "s1", Method: "GET", Host: "plain.example:80", Verdict: verdictBlocked, Reason: reasonNotAllowed, Status: 403},
		access{Time: at(-10), Sandbox: "s1", Method: "CONNECT", Host: "lab.home.arpa:443", Verdict: verdictBlocked, Reason: "internal address (add the host to the sandbox's internal list to allow it)", Status: 502},
		access{Time: at(-9), Sandbox: "s1", Method: "CONNECT", Host: "mail.example:25", Verdict: verdictBlocked, Reason: reasonNotTLS, Status: 403},
		access{Time: at(-8), Sandbox: "s1", Method: "CONNECT", Host: "git.example:443", Verdict: verdictBlocked, Reason: reasonNotTLS, Status: 403},
		access{Time: at(-6), Sandbox: "s1", Method: "CONNECT", Host: "127.0.0.1:8080", Verdict: verdictBlocked, Reason: reasonInternal, Status: 502})
	writeFixture(t, dir, "access-s2.log",
		access{Time: at(-7), Sandbox: "s2", Method: "CONNECT", Host: "zero.example:0443", Verdict: verdictBlocked, Reason: reasonNotAllowed, Status: 403},
		access{Time: at(-5), Sandbox: "s2", Method: "CONNECT", Host: "front.example:443", Verdict: verdictBlocked, Reason: "SNI differs from the CONNECT host", Status: 403})
	var out bytes.Buffer
	if err := Log(dir, []string{"-hints"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	ts := func(m int) string { return at(m).Local().Format("01-02 15:04:05") }
	want := fmt.Sprintf(`SANDBOX  LAST            COUNT  HOST               ADD TO                  REASON
s1       %s  1      127.0.0.1:8080     -                       internal address on this machine or its link (no entry suggested)
s1       %s  1      git.example:443    -                       not TLS on a TLS port (no entry suggested: raw there allows fronting)
s1       %s  1      mail.example:25    raw mail.example:25     not TLS (a raw entry allows a non-TLS protocol)
s1       %s  1      lab.home.arpa:443  internal lab.home.arpa  internal address (add the host to the sandbox's internal list to allow it)
s1       %s  1      plain.example:80   allow plain.example:80  not on the sandbox's allowlist
s1       %s  2      evil.example:443   allow evil.example      not on the sandbox's allowlist
s2       %s  1      front.example:443  -                       SNI differs from the CONNECT host
s2       %s  1      zero.example:0443  -                       not on the sandbox's allowlist

To let them through, review each and add it to the sandbox's list named (nothing was changed).
An internal entry lets the name reach whatever address its DNS gives, loopback included: whoever runs that DNS picks it, so list only a name you control.
A raw entry passes the connection unread: it reaches any name behind that address, not only this one.
  s1 allow: "plain.example:80", "evil.example"
  s1 internal: "lab.home.arpa"
  s1 raw: "mail.example:25"
`, ts(-6), ts(-8), ts(-9), ts(-10), ts(-20), ts(-30), ts(-5), ts(-7))
	if out.String() != want {
		t.Errorf("hints:\n%s\nwant:\n%s", out.String(), want)
	}
	// Only refusals no list entry fixes: none to paste.
	out.Reset()
	must(t, Log(dir, []string{"-hints", "-sandbox", "s2"}, &out, io.Discard))
	if !strings.Contains(out.String(), "No list entry would help") || strings.Contains(out.String(), "To let them through") {
		t.Errorf("s2 hints:\n%s", out.String())
	}
	// Outside the window: nothing.
	out.Reset()
	must(t, Log(dir, []string{"-hints", "-since", "1m"}, &out, io.Discard))
	if !strings.Contains(out.String(), "No sandbox refusals") {
		t.Errorf("-since 1m:\n%s", out.String())
	}
}

func TestLogFlags(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"-summary", "-hints"},
		{"-f", "-summary"},
		{"-summary", "-json"},
		{"-hints", "-verdict", "blocked"},
		{"-since", "yesterday"},
		{"-since", "-1h"},
		{"-since", "5x"},
	} {
		if err := Log(dir, args, io.Discard, io.Discard); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	for _, s := range []string{"0", "90m", "6h", "7d"} {
		if _, err := parseSince(s); err != nil {
			t.Errorf("-since %s: %v", s, err)
		}
	}
}

// -f prints the last lines, then each new one exactly once: across
// rotations (the writer's own), a sandbox file that appears later, and a
// line written in two pieces.
func TestLogFollow(t *testing.T) {
	oldPoll, oldMax := followPoll, accessLogMax
	followPoll, accessLogMax = 5*time.Millisecond, 600
	t.Cleanup(func() { followPoll, accessLogMax = oldPoll, oldMax })
	dir := t.TempDir()
	l := newAccessLog(dir, slog.New(slog.DiscardHandler))
	defer l.close()
	write := func(sandbox, host string) {
		l.write(&access{Sandbox: sandbox, Method: "GET", Host: host + ":443", Verdict: verdictPassthrough, Status: 200, start: time.Now()})
	}
	write("host", "before0")
	write("host", "before1")

	ctx, cancel := context.WithCancel(context.Background())
	out := &syncBuffer{}
	done := make(chan error, 1)
	go func() { done <- runLogCtx(ctx, dir, []string{"-f", "-n", "1"}, out, io.Discard) }()
	waitFor := func(s string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if strings.Contains(out.String(), s) {
				return
			}
		}
		t.Fatalf("-f never showed %q:\n%s", s, out.String())
	}
	waitFor("before1")
	// 600 bytes rotate every few lines.
	for i := range 12 {
		write("host", fmt.Sprintf("live%02d", i))
		time.Sleep(15 * time.Millisecond)
	}
	waitFor("live11")
	if _, err := os.Stat(filepath.Join(dir, accessLogFile+".1")); err != nil {
		t.Fatalf("the log never rotated: %v", err)
	}
	write("s9", "newsandbox")
	waitFor("newsandbox")
	// A line written in two pieces shows once, whole.
	f, err := os.OpenFile(accessFile(dir, "s9"), os.O_WRONLY|os.O_APPEND, 0)
	must(t, err)
	line, err := json.Marshal(access{Time: time.Now(), Sandbox: "s9", Method: "GET", Host: "split.example:443", Verdict: verdictBlocked, Status: 403})
	must(t, err)
	_, err = f.Write(line[:20])
	must(t, err)
	time.Sleep(30 * time.Millisecond)
	_, err = f.Write(append(line[20:], '\n'))
	must(t, err)
	f.Close()
	waitFor("split.example")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if strings.Contains(got, "before0") {
		t.Errorf("-n 1 showed more history:\n%s", got)
	}
	for i := range 12 {
		if n := strings.Count(got, fmt.Sprintf("live%02d", i)); n != 1 {
			t.Errorf("live%02d shown %d times:\n%s", i, n, got)
		}
	}
	if strings.Count(got, "split.example") != 1 || strings.Contains(got, "\x1b[") {
		t.Errorf("split line or color in a buffer:\n%s", got)
	}
}

func TestFollowLineColor(t *testing.T) {
	a := access{Time: fixtureNow, Sandbox: "s1", Method: "CONNECT", Host: "evil.example:443", Verdict: verdictBlocked, Reason: reasonNotAllowed, Status: 403}
	plain, colored := followLine(a, false), followLine(a, true)
	if strings.Contains(plain, "\x1b") || !strings.Contains(colored, "\x1b[31mblocked\x1b[0m") {
		t.Errorf("plain %q, colored %q", plain, colored)
	}
	// Coloring doesn't move the columns.
	if strings.ReplaceAll(strings.ReplaceAll(colored, "\x1b[31m", ""), "\x1b[0m", "") != plain {
		t.Errorf("columns moved:\n%q\n%q", plain, colored)
	}
}

func TestAccessLogKeep(t *testing.T) {
	oldMax := accessLogMax
	accessLogMax = 400
	t.Cleanup(func() { accessLogMax = oldMax })
	dir := t.TempDir()
	l := newAccessLog(dir, slog.New(slog.DiscardHandler))
	defer l.close()
	three, one, zero := 3, 1, 0
	cfg := &Config{AccessLog: &LogRotation{Keep: &three}, Sandboxes: []Sandbox{{Name: "s1", AccessLog: &LogRotation{Keep: &zero}}}}
	l.setConfig(cfg)
	for i := range 40 {
		for _, sb := range []string{"host", "s1"} {
			l.write(&access{Sandbox: sb, Method: "GET", Host: fmt.Sprintf("h%02d.example:443", i), Verdict: verdictPassthrough, start: time.Now()})
		}
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	base := accessFile(dir, "host")
	for i, want := range []bool{true, true, true, false} {
		if exists(rotated(base, i+1)) != want {
			t.Errorf("host .%d exists: %v, want %v", i+1, !want, want)
		}
	}
	if exists(rotated(accessFile(dir, "s1"), 1)) || !exists(accessFile(dir, "s1")) {
		t.Error("keep 0: s1 should have only its current file")
	}
	var out bytes.Buffer
	if err := Log(dir, []string{"-sandbox", "host", "-json", "-n", "0"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	last := lines[len(lines)-1]
	if !strings.Contains(last, "h39.example") || len(lines) < 6 { // four files of two lines or so
		t.Errorf("%d lines read from the chain, last %s", len(lines), last)
	}
	// Hosts were written in rising order: read back the same way.
	prev := ""
	for _, line := range lines {
		var a access
		must(t, json.Unmarshal([]byte(line), &a))
		if a.Host < prev {
			t.Errorf("out of order: %s after %s", a.Host, prev)
		}
		prev = a.Host
	}
	// A smaller keep drops the files past it at the next rotation.
	l.setConfig(&Config{AccessLog: &LogRotation{Keep: &one}})
	for i := range 10 {
		l.write(&access{Sandbox: "host", Method: "GET", Host: fmt.Sprintf("k%02d.example:443", i), Verdict: verdictPassthrough, start: time.Now()})
	}
	if !exists(rotated(base, 1)) || exists(rotated(base, 2)) || exists(rotated(base, 3)) {
		t.Error("keep 1 left older files behind")
	}
}

func TestAccessLogConfig(t *testing.T) {
	n := func(i int) *int { return &i }
	for _, tt := range []struct {
		r       *LogRotation
		wantErr bool
	}{
		{nil, false},
		{&LogRotation{}, false},
		{&LogRotation{MaxMB: 50, Keep: n(5)}, false},
		{&LogRotation{Keep: n(0)}, false},
		{&LogRotation{MaxMB: -1}, true},
		{&LogRotation{MaxMB: 5000}, true},
		{&LogRotation{Keep: n(-1)}, true},
		{&LogRotation{Keep: n(21)}, true},
	} {
		for _, c := range []*Config{{AccessLog: tt.r}, {Sandboxes: []Sandbox{{Name: "s1", AccessLog: tt.r}}}} {
			if err := c.validate(); (err != nil) != tt.wantErr {
				t.Errorf("%+v: err %v", tt.r, err)
			}
		}
	}
	// keep 0 is kept apart from absent, and levels stack.
	c, err := parseConfig([]byte(`{"secrets":[],"access_log":{"max_mb":5,"keep":0},"sandboxes":[{"name":"s1","access_log":{"keep":4}},{"name":"s2"}]}`), "test.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		sb   string
		size int64
		keep int
	}{{"host", 5 << 20, 0}, {"s1", 5 << 20, 4}, {"s2", 5 << 20, 0}} {
		if size, keep := c.rotationFor(tt.sb); size != tt.size || keep != tt.keep {
			t.Errorf("%s: %d %d, want %d %d", tt.sb, size, keep, tt.size, tt.keep)
		}
	}
	if size, keep := (&Config{}).rotationFor("host"); size != accessLogMax || keep != 1 {
		t.Errorf("defaults %d %d", size, keep)
	}
}

// The new outputs hold nothing the access log doesn't: no query string,
// placeholder or value, whatever the clients sent.
func TestLogOutputsNeverHoldSecrets(t *testing.T) {
	oldPoll := followPoll
	followPoll = 5 * time.Millisecond
	t.Cleanup(func() { followPoll = oldPoll })
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	dropReply(t, c, "https://"+apiHost+"/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph})
	dropReply(t, c, "https://"+apiHost+"/"+ph+"?q="+querySentinel, nil)
	dropReply(t, c, "https://"+evilHost+"/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph})
	dropReply(t, c, "http://"+evilHost+"/x?q="+querySentinel+"&k="+ph, nil)
	e.do("GET", "https://"+apiHost+"/echo?q="+querySentinel+"&k="+ph, nil, "")
	e.do("GET", "https://"+apiHost+"/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph}, "")
	e.proxy.access.close()
	var outs []string
	for _, args := range [][]string{{"-summary"}, {"-hints"}, {"-n", "1000"}} {
		var out bytes.Buffer
		if err := Log(e.proxyCA.Dir, args, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		outs = append(outs, out.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var fol bytes.Buffer
	if err := runLogCtx(ctx, e.proxyCA.Dir, []string{"-f", "-n", "1000"}, &fol, io.Discard); err != nil {
		t.Fatal(err)
	}
	plain, screen, colored := watchOutputs(t, e.proxyCA.Dir)
	outs = append(outs, fol.String(), plain, screen, colored)
	if !strings.Contains(plain, "TEST_KEY") || !strings.Contains(screen, evilHost) {
		t.Errorf("watch misses the traffic:\n%s\n%s", plain, screen)
	}
	if !strings.Contains(outs[1], evilHost) || !strings.Contains(outs[0], "swapped") {
		t.Errorf("outputs miss the traffic:\n%s\n%s", outs[0], outs[1])
	}
	for i, o := range outs {
		for _, v := range []string{querySentinel, ph, realVal, ph2, real2, "/echo"} {
			if strings.Contains(o, v) {
				t.Errorf("output %d holds %q", i, v)
			}
		}
	}
}

// Hints for refusals the real proxy logged: an IPv6 target is written
// "[v6]:port", and the entry suggested for it lets that target past the
// allowlist once added. Names a resolver may read as an address get none.
func TestLogHintsRealTargets(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1"})
	targets := map[string]string{ // URL host: the hint wanted
		"[2001:db8::1]:8443": "[2001:db8::1]:8443",
		"[2001:db8::2]":      "[2001:db8::2]:80",
		"16843009":           "",
		"0x7f000001":         "",
		"1.1":                "",
		"2130706433":         "",
	}
	for target := range targets {
		dropReply(t, c, "http://"+target+"/x", nil)
	}
	dropReply(t, c, "https://[2001:db8::3]/x", nil) // CONNECT, port 443
	targets["[2001:db8::3]:443"] = "2001:db8::3"
	for range targets {
		e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Reason == reasonNotAllowed })
	}
	var out bytes.Buffer
	if err := Log(e.proxyCA.Dir, []string{"-hints", "-sandbox", "s1"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var allow []string
	for line := range strings.SplitSeq(out.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, "  s1 allow: "); ok {
			for q := range strings.SplitSeq(rest, ", ") {
				s, err := strconv.Unquote(q)
				if err != nil {
					t.Fatalf("paste line %q: %v", line, err)
				}
				allow = append(allow, s)
			}
		}
	}
	var want []string
	for _, h := range targets {
		if h != "" {
			want = append(want, h)
		}
	}
	slices.Sort(allow)
	slices.Sort(want)
	if !slices.Equal(allow, want) {
		t.Fatalf("paste line %q, want %q:\n%s", allow, want, out.String())
	}

	// Added as suggested, each is past the allowlist: the floor answers
	// now (2001:db8::/32 is internal), not "not allowed".
	e.editConfig(t, func(cfg *Config) { cfg.Sandboxes[0].Allow = allow })
	dropReply(t, c, "http://[2001:db8::1]:8443/x", nil)
	dropReply(t, c, "http://[2001:db8::2]/x", nil)
	dropReply(t, c, "https://[2001:db8::3]/x", nil)
	for range 3 {
		e.expectAccess(t, func(a access) bool {
			return a.Sandbox == "s1" && strings.HasPrefix(a.Host, "[2001:db8::") && strings.Contains(a.Reason, "internal address")
		})
	}
}

// A name the floor drops for this machine or its link (a loopback, a
// metadata address, one of this machine's own) is told to the sandbox
// exactly as a name that doesn't resolve, as any internal one is, and
// `log -hints` offers no internal entry for it: whoever runs that DNS
// picked the address. A private name on a LAN address still gets one.
func TestLogHintsLocalAnswer(t *testing.T) {
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old })
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.1.20"), Mask: net.CIDRMask(24, 32)}}, nil
	}
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"*"}})
	sock := e.sandboxSocket(t, "s1")
	answers := map[string][]string{
		"loop.attacker.example":  {"127.0.0.1"},
		"meta.attacker.example":  {"169.254.169.254"},
		"meta6.attacker.example": {"fd00:ec2::254"},
		"self.attacker.example":  {"192.168.1.20"},
		"both.attacker.example":  {"10.0.0.5", "127.0.0.1"},
		"lab.home.arpa":          {"10.0.0.5"},
		"git.corp.example":       {"10.0.0.6"},
	}
	e.proxy.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range answers[host] {
			out = append(out, netip.MustParseAddr(a))
		}
		if out == nil {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return out, nil
	}
	nx, nxBody := rawConnect(t, "unix", sock, "nx.proxytest.invalid:443")
	for _, host := range slices.Sorted(maps.Keys(answers)) {
		resp, body := rawConnect(t, "unix", sock, host+":443")
		if resp.StatusCode != nx.StatusCode || body != nxBody || !sameHeader(resp.Header, nx.Header) {
			t.Errorf("%s: %d %v %q, want exactly the NXDOMAIN answer", host, resp.StatusCode, resp.Header, body)
		}
		want := reasonLocal
		if host == "lab.home.arpa" || host == "git.corp.example" {
			want = reasonInternalLAN
		}
		e.expectAccess(t, func(a access) bool { return a.Host == host+":443" && a.Reason == want })
	}
	var out bytes.Buffer
	if err := Log(e.proxyCA.Dir, []string{"-hints", "-sandbox", "s1"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var internal []string
	for line := range strings.SplitSeq(out.String(), "\n") {
		if rest, ok := strings.CutPrefix(line, "  s1 internal: "); ok {
			internal = append(internal, strings.Split(rest, ", ")...)
		}
		if f := strings.Fields(line); len(f) > 5 && f[5] == "internal" {
			if f[6] != "lab.home.arpa" && f[6] != "git.corp.example" {
				t.Errorf("an internal entry for a name on this machine or its link: %q", line)
			}
		}
	}
	slices.Sort(internal)
	if !slices.Equal(internal, []string{`"git.corp.example"`, `"lab.home.arpa"`}) {
		t.Errorf("internal paste lines %q, want only the LAN names:\n%s", internal, out.String())
	}
}

// A name that answered a LAN address once and this machine or its link
// another time in the window, on any port, gets no internal entry from
// any of its lines: its DNS can point it here.
func TestLogHintsLocalAnswerOnce(t *testing.T) {
	setLogNow(t, fixtureNow)
	dir := t.TempDir()
	writeFixture(t, dir, "access-s1.log",
		access{Time: at(-20), Sandbox: "s1", Method: "CONNECT", Host: "lab.home.arpa:443", Verdict: verdictBlocked, Reason: reasonInternal, Status: 502},
		access{Time: at(-10), Sandbox: "s1", Method: "CONNECT", Host: "lab.home.arpa:443", Verdict: verdictBlocked, Reason: reasonLocal, Status: 502},
		access{Time: at(-8), Sandbox: "s1", Method: "CONNECT", Host: "lab.home.arpa:8443", Verdict: verdictBlocked, Reason: reasonInternalLAN, Status: 502},
		access{Time: at(-5), Sandbox: "s1", Method: "CONNECT", Host: "db.home.arpa:443", Verdict: verdictBlocked, Reason: reasonInternal, Status: 502})
	var out bytes.Buffer
	if err := Log(dir, []string{"-hints"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "internal lab.home.arpa") || !strings.Contains(out.String(), `  s1 internal: "db.home.arpa"`+"\n") {
		t.Errorf("hints:\n%s", out.String())
	}
}

// The caller's column: its name when the line has one, its pid too when
// the line has that.
func TestLogColumnsCaller(t *testing.T) {
	for _, c := range []struct {
		a    access
		want string
	}{
		{access{Sandbox: "box"}, "box"},
		{access{Sandbox: "host", Program: "node"}, "host (node)"},
		{access{Sandbox: "host", Program: "node", PID: 4242}, "host (node, pid 4242)"},
	} {
		if got := logColumns(c.a)[1]; got != c.want {
			t.Errorf("%+v: %q, want %q", c.a, got, c.want)
		}
	}
}
