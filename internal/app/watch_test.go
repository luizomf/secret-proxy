package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var (
	sgrSeq  = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	drawSeq = regexp.MustCompile(`\x1b\[2J|\x1b\[[0-9]+;1H\x1b\[K`)
)

func watchRecs(entries ...access) []record {
	var out []record
	for _, a := range entries {
		out = append(out, record{a: a})
	}
	return out
}

func swappedAt(t time.Time, host string, status int, names ...string) access {
	return access{Time: t, Sandbox: "host", Method: "GET", Host: host, Verdict: verdictSwapped, Secrets: names, Status: status, MS: 212}
}

func tunnelLine(event string, t time.Time, host string, ms int64) access {
	return access{Time: t, Sandbox: "host", Method: "CONNECT", Host: host, Verdict: verdictPassthrough, Event: event, Status: 200, MS: ms}
}

// session is a line of a Redis relay session that lasts 10 s.
func session(event, reason string) access {
	a := access{Time: at(-9), Sandbox: "host", Method: "REDIS", Host: "cache.example:6379", Verdict: verdictSwapped, Secrets: []string{"REDIS_PASS"}, Status: 200, Event: event, Reason: reason}
	if event == "close" {
		a.Time, a.MS = a.Time.Add(10*time.Second), 10_000
	}
	return a
}

func rowText(m *watchModel) []string {
	var out []string
	for _, l := range m.render(100, 40, fixtureNow, false)[3:] {
		if f := strings.Fields(l); len(f) > 0 {
			out = append(out, strings.Join(f[1:], " ")) // without the time: its zone is the machine's
		}
	}
	return out
}

// No line is wider than the pane or the screen taller than it, at any
// size; color changes no character, and without it there is no escape.
func TestWatchRenderFits(t *testing.T) {
	m := &watchModel{from: at(-60)}
	long := strings.Repeat("quite-long.", 12) + "example:443"
	recs := watchRecs(
		swappedAt(at(-9), "api.acme.example:443", 200, "ACME_API_KEY"),
		swappedAt(at(-8), long, 503, strings.Repeat("LONG_NAME_", 9), "OTHER_KEY"),
		tunnelLine("open", at(-7), long, 3),
		tunnelLine("open", at(-7), long, 9),
		access{Time: at(-6), Sandbox: strings.Repeat("box", 15), Method: "CONNECT", Host: long, Verdict: verdictBlocked, Status: 403, Reason: reasonNotAllowed},
		access{Time: at(-5), Sandbox: "host", Method: "POST", Host: "[2001:db8::1]:8443", Verdict: verdictFailed, Status: 502, MS: 352_955, Reason: "connection refused"},
		access{Time: at(-4), Sandbox: "host", Method: "GET", Host: "api.acme.example:443", Verdict: verdictPassthrough, Status: 200, Check: "x"},
	)
	for i := range 30 {
		recs = append(recs, record{a: swappedAt(at(-3), fmt.Sprintf("h%d.example:443", i), 200, fmt.Sprintf("KEY_%d", i))})
	}
	m.add(recs)
	m.bad = 3
	for _, w := range []int{1, 5, 12, 20, 40, 60, watchNarrow - 1, watchNarrow, 120, 300} {
		for _, h := range []int{1, 5, 6, 10, 24, 200} {
			plain, colored := m.render(w, h, fixtureNow, false), m.render(w, h, fixtureNow, true)
			if len(plain) > h || len(plain) != len(colored) {
				t.Errorf("%dx%d: %d lines plain, %d colored", w, h, len(plain), len(colored))
				continue
			}
			for i, l := range plain {
				if n := utf8.RuneCountInString(l); n > w {
					t.Errorf("%dx%d: line %d is %d wide: %q", w, h, i, n, l)
				}
				if strings.Contains(l, "\x1b") {
					t.Errorf("%dx%d: an escape without color: %q", w, h, l)
				}
				if got := sgrSeq.ReplaceAllString(colored[i], ""); got != l {
					t.Errorf("%dx%d: color changed the text:\n%q\n%q", w, h, got, l)
				}
			}
		}
	}
}

// calledBy is a, made by a program of the host.
func calledBy(program string, a access) access {
	a.Program = program
	return a
}

func TestWatchRows(t *testing.T) {
	keyless := access{Time: at(-8), Sandbox: "host", Method: "GET", Host: "api.acme.example:443", Verdict: verdictPassthrough, Status: 401, Check: "x", CheckKeyless: true}
	keylessTaken := keyless
	keylessTaken.Status = 200
	keylessCut := keylessTaken
	keylessCut.Reason = reasonCutOff
	sandboxed := swappedAt(at(-1), "api.acme.example:443", 200, "ACME_API_KEY")
	sandboxed.Sandbox = "site-bot"
	cases := []struct {
		name string
		recs []record
		want []string
	}{
		{
			"the same call again is one row, moved to the end",
			watchRecs(swappedAt(at(-3), "a.example:443", 200, "A"), swappedAt(at(-3), "b.example:8443", 200, "B"), swappedAt(at(-3).Add(50*time.Second), "a.example:443", 201, "A")),
			[]string{"● b.example:8443 B 200 212ms", "● a.example A 201 212ms ×2"},
		},
		{
			"after a minute's silence it is a new row",
			watchRecs(swappedAt(at(-3), "a.example:443", 200, "A"), swappedAt(at(-1), "a.example:443", 200, "A")),
			[]string{"● a.example A 200 212ms", "● a.example A 200 212ms"},
		},
		{
			"another outcome, key or client is another row",
			watchRecs(swappedAt(at(-1), "api.acme.example:443", 200, "ACME_API_KEY"), swappedAt(at(-1), "api.acme.example:443", 401, "ACME_API_KEY"), sandboxed),
			[]string{"● api.acme.example ACME_API_KEY 200 212ms", "● api.acme.example ACME_API_KEY 401 212ms", "● site-bot > api.acme.example ACME_API_KEY 200 212ms"},
		},
		{
			// Any client can send check's header: hidden, it would hide a call.
			"check's request without the key shows, let in or not",
			watchRecs(keyless, keylessTaken),
			[]string{"○ api.acme.example check, no key 401 0ms", "○ api.acme.example check, no key 200 0ms"},
		},
		{
			"a reason shows on check's request without the key too",
			watchRecs(keylessCut),
			[]string{"○ api.acme.example response cut off (check, no key) 200 0ms"},
		},
		{
			"a session cut by the relay closes, and a row says why",
			watchRecs(session("open", ""), session("close", "redis CONFIG")),
			[]string{"● cache.example:6379 REDIS_PASS 10s", "! cache.example:6379 REDIS_PASS: redis CONFIG 10s"},
		},
		{
			"a tunnel is one call: open, then how long it lasted",
			watchRecs(tunnelLine("open", at(-9), "t.example:443", 40), tunnelLine("open", at(-9).Add(time.Second), "t.example:443", 40), tunnelLine("close", at(-6), "t.example:443", 3*60_000+41)),
			[]string{"┄ t.example tunnel open ×2"},
		},
		{
			"each program has its rows; a line from before they were logged has none",
			watchRecs(calledBy("curl", swappedAt(at(-1), "a.example:443", 200, "A")), calledBy("gh", swappedAt(at(-1), "a.example:443", 200, "A")), swappedAt(at(-1), "a.example:443", 200, "A"), calledBy("curl", swappedAt(at(-1), "a.example:443", 200, "A"))),
			[]string{"● (gh) a.example A 200 212ms", "● a.example A 200 212ms", "● (curl) a.example A 200 212ms ×2"},
		},
		{
			"a tunnel ends on its own program's row, or on the one still unknown when it opened",
			watchRecs(calledBy("gh", tunnelLine("open", at(-9), "t.example:443", 40)), calledBy("unknown", tunnelLine("open", at(-8), "t.example:443", 40)), calledBy("curl", tunnelLine("close", at(-5), "t.example:443", 3*60_000+41))),
			[]string{"┄ (gh) t.example tunnel open", "┄ (unknown) t.example tunnel 3m00s"},
		},
		{
			"every tunnel closed",
			watchRecs(tunnelLine("open", at(-9), "t.example:443", 40), tunnelLine("close", at(-6), "t.example:443", 3*60_000+41)),
			[]string{"┄ t.example tunnel 3m00s"},
		},
		{
			"a sleep in between makes the close count short; it still closes",
			watchRecs(tunnelLine("open", at(-9), "t.example:443", 40), tunnelLine("close", at(-6), "t.example:443", 1000)),
			[]string{"┄ t.example tunnel 1.0s"},
		},
		{
			"a close whose tunnel opened before the screen did changes nothing",
			watchRecs(tunnelLine("open", at(-2), "t.example:443", 40), tunnelLine("close", at(-1), "t.example:443", 50*60_000)),
			[]string{"┄ t.example tunnel open"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &watchModel{from: at(-60)}
			m.add(c.recs)
			got := rowText(m)
			if len(m.keys) > 0 {
				got = got[:len(got)-1] // the keys' line
			}
			if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
		})
	}
}

func TestShownHost(t *testing.T) {
	for in, want := range map[string]string{
		"api.github.com:443":                   "api.github.com",
		"wiki.home.arpa:8443":                  "wiki.home.arpa:8443",
		"192.0.2.7:443":                        "192.0.2.7",
		"[2001:db8::7]:443":                    "2001:db8::7",
		"[2001:db8::7]:5432":                   "[2001:db8::7]:5432",
		"-":                                    "-",
		"(invalid):0":                          "(invalid):0",
		"http-intake.logs.us5.example.com:443": "http-intake.logs.us5.example.com",
		"generativelanguage.googleapis.example:443": "generativelanguage.googleapis.example",
		// An account's id, a webhook's token, a UUID, an account number.
		"0123456789abcdef0123456789abcdef.r2.storage.example:443":  "[id].r2.storage.example",
		"bucket-x7k2q9ab3dw1.s3.storage.example:443":               "bucket-[id].s3.storage.example",
		"6f1c1a52-8a4e-4a57-9d3c-0b1f5a3e7c21.hooks.example:443":   "[id].hooks.example",
		"0123456789abcdef0123456789abcdef.example:443":             "[id].example",
		"[fe80::1%anything-typed-here]:443":                        "fe80::1%[id]",
		"123456789012.ecr.us-east-1.cloud.example:443":             "[id].ecr.us-east-1.cloud.example",
		"qwertyuiopasdfghjklzxcvbnmqwerty.tunnel.home.example:443": "[id].tunnel.home.example",
	} {
		if got := shownHost(in); got != want {
			t.Errorf("shownHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFitCall(t *testing.T) {
	for _, c := range []struct {
		who, program, host string
		w                  int
		want               string
	}{
		{"host", "", "api.acme.example:443", 40, "api.acme.example"},
		{"host", "", "api.acme.example:443", 10, "…e.example"},
		{"host", "gh", "api.acme.example:443", 40, "(gh) api.acme.example"},
		{"host", "git-remote-http", "api.acme.example:443", 24, "(git-rem…) …acme.example"},
		{"host", "a\x1b[2Jb", "api.acme.example:443", 40, "(a?[2Jb) api.acme.example"},
		{"site-bot", "", "api.acme.example:443", 40, "site-bot > api.acme.example"},
		{"site-bot", "", "api.acme.example:443", 24, "site-bot > …acme.example"},
		{"a-long-sandbox-name", "", "api.acme.example:443", 24, "a-long-… > …acme.example"},
	} {
		if got := fitCall(c.who, c.program, c.host, c.w); got != c.want {
			t.Errorf("fitCall(%q, %q, %q, %d) = %q, want %q", c.who, c.program, c.host, c.w, got, c.want)
		}
	}
}

func TestFmtMS(t *testing.T) {
	for ms, want := range map[int64]string{
		-5: "0ms", 0: "0ms", 999: "999ms", 1000: "1.0s", 9999: "9.9s", 10_000: "10s", 59_999: "59s",
		60_000: "1m00s", 352_955: "5m52s", 3_600_000: "1h00m", 359_999_000: "99h59m", 360_000_000: "4d",
	} {
		if got := fmtMS(ms); got != want {
			t.Errorf("fmtMS(%d) = %q, want %q", ms, got, want)
		}
	}
}

// watchOutputs is what watch prints of dir's logs: piped, and as drawn on
// a screen, without and with color.
func watchOutputs(t *testing.T, dir string) (plain, screen, colored string) {
	t.Helper()
	oldPoll := followPoll
	followPoll = 5 * time.Millisecond
	t.Cleanup(func() { followPoll = oldPoll })
	outs := make([]string, 3)
	for i := range outs {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		var out bytes.Buffer
		var err error
		if i == 0 {
			err = runWatchCtx(ctx, dir, []string{"-since", "0"}, &out, io.Discard)
		} else {
			o := logOpts{state: dir, errOut: io.Discard, color: i == 2}
			err = watchScreen(ctx, o, &out, func() (int, int) { return 200, 50 }, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		outs[i] = out.String()
	}
	return outs[0], outs[1], outs[2]
}

// A line in the log is input: it can't steer the terminal, and a field
// watch doesn't know never shows, whatever wrote it there.
func TestWatchHostileLines(t *testing.T) {
	dir := t.TempDir()
	esc := `\u001b[2J\u001b]0;owned\u0007\u009b31m\r\n\u202e`
	lines := `{"time":"2026-12-11T12:00:00Z","sandbox":"host` + esc + `","method":"GET` + esc + `","host":"evil` + esc + `.example:443","verdict":"swapped","secrets":["K` + esc + `"],"status":200,"path":"/PATHSENTINEL","query":"QUERYSENTINEL","value":"VALUESENTINEL"}
{"time":"2026-12-11T12:00:01Z","sandbox":"host","method":"CONNECT","host":"noport` + esc + `","verdict":"blocked` + esc + `","reason":"why` + esc + `","status":-7,"ms":-9}
not json NOTJSONSENTINEL
{"time":"2026-12-11T12:00:02Z","host":"` + strings.Repeat("x", 2<<20) + `"}
{"time":"2026-12-11T12:00:03Z","sandbox":"host","method":"GET","host":"last.example:443","verdict":"passthrough","status":200}
`
	if err := os.WriteFile(filepath.Join(dir, accessLogFile), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	// The end of the file alone would skip the lines before the huge one.
	small := strings.Join(append(strings.SplitAfter(lines, "\n")[:3], strings.SplitAfter(lines, "\n")[4]), "")
	small2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(small2, accessLogFile), []byte(small), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, small2} {
		plain, screen, colored := watchOutputs(t, d)
		for name, s := range map[string]string{
			"plain": plain, "screen": drawSeq.ReplaceAllString(screen, "\n"),
			"colored": sgrSeq.ReplaceAllString(drawSeq.ReplaceAllString(colored, "\n"), ""),
		} {
			if !strings.Contains(s, "last.example") {
				t.Errorf("%s misses the last line:\n%q", name, s)
			}
			if strings.Contains(s, "SENTINEL") {
				t.Errorf("%s shows a field or line it doesn't know:\n%q", name, s)
			}
			for _, r := range s {
				if r != '\n' && (r < ' ' || r >= 0x7f && r <= 0x9f || r == '\u202e') {
					t.Errorf("%s lets %q through:\n%q", name, r, s)
					break
				}
			}
		}
	}
}

// Idle, the screen writes nothing: not a byte until a line comes.
func TestWatchIdle(t *testing.T) {
	setLogNow(t, fixtureNow)
	oldPoll := followPoll
	followPoll = 2 * time.Millisecond
	t.Cleanup(func() { followPoll = oldPoll })
	dir := t.TempDir()
	writeFixture(t, dir, accessLogFile, swappedAt(at(-1), "a.example:443", 200, "A"))
	ctx, cancel := context.WithCancel(context.Background())
	out := &syncBuffer{}
	done := make(chan error, 1)
	go func() {
		done <- watchScreen(ctx, logOpts{state: dir, since: time.Hour}, out, func() (int, int) { return 80, 24 }, nil)
	}()
	waitFor := func(s string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), s); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("never drew %q:\n%q", s, out.String())
			}
		}
	}
	waitFor("a.example")
	first := len(out.String())
	time.Sleep(50 * time.Millisecond) // some 25 polls
	if n := len(out.String()); n != first {
		t.Errorf("an idle screen wrote %d bytes more", n-first)
	}
	// A sandbox that starts logging later is picked up, and only the rows
	// that changed are drawn.
	b := swappedAt(at(0), "b.example:443", 200, "A")
	b.Sandbox = "late"
	writeFixture(t, dir, "access-late.log", b)
	waitFor("late > b.example")
	if more := out.String()[first:]; strings.Contains(more, "a.example") || strings.Contains(more, "\x1b[2J") {
		t.Errorf("a new row redrew the others:\n%q", more)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Once the proxy left refused lines out of the log, the counts say there
// were more.
func TestWatchDropped(t *testing.T) {
	m := &watchModel{}
	m.add(watchRecs(access{Time: at(-1), Sandbox: "s1", Method: "-", Host: "-", Verdict: verdictBlocked, Event: "dropped", Reason: "4321 refused or failed lines not logged"}))
	if got := m.render(100, 24, fixtureNow, false)[1]; got != "● 0 key  ! 0+ failed  ✗ 0+ blocked" {
		t.Errorf("legend: %q", got)
	}
}

// Right after a rotation the older file is read too, and never twice.
func TestWatchStartAfterRotation(t *testing.T) {
	setLogNow(t, fixtureNow)
	dir := t.TempDir()
	refused := func(minute int) access {
		return access{Time: at(minute), Sandbox: "host", Method: "CONNECT", Host: "evil.example:443", Verdict: verdictBlocked, Status: 403}
	}
	writeFixture(t, dir, accessLogFile+".1", refused(-90), refused(-10), refused(-9))
	writeFixture(t, dir, accessLogFile, swappedAt(at(-1), "a.example:443", 200, "A"))
	o := logOpts{state: dir, since: time.Hour}
	tails, recs, from := watchStart(o)
	closeTails(tails)
	if len(recs) != 3 || !from.Equal(at(-60)) {
		t.Errorf("%d lines from %v, want 3 from %v", len(recs), from, at(-60))
	}
	// Files older still, not read: the counts start at the first line that was.
	writeFixture(t, dir, accessLogFile+".1", refused(-10), refused(-9))
	writeFixture(t, dir, accessLogFile+".2", refused(-20))
	tails, recs, from = watchStart(o)
	closeTails(tails)
	if len(recs) != 3 || !from.Equal(at(-10)) {
		t.Errorf("%d lines from %v, want 3 from %v", len(recs), from, at(-10))
	}
	// The file read as the current one has just become the older one.
	fi, err := os.Stat(filepath.Join(dir, accessLogFile+".1"))
	must(t, err)
	if got, more := readOlder(filepath.Join(dir, accessLogFile), fi, o); len(got) > 0 || !more {
		t.Errorf("read twice: %d lines, more %v", len(got), more)
	}
}

// The terminal is put back as it was: wrap, cursor, main screen.
func TestWatchTerminalRestores(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "tty"))
	must(t, err)
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	must(t, watchTerminal(ctx, logOpts{state: dir, since: time.Hour}, f))
	b, err := os.ReadFile(f.Name())
	must(t, err)
	if s := string(b); !strings.HasPrefix(s, "\x1b[?1049h\x1b[?25l\x1b[?7l") || !strings.HasSuffix(s, "\x1b[?7h\x1b[?25h\x1b[?1049l") || !strings.Contains(s, "no calls yet") {
		t.Errorf("wrote %q", s)
	}
}

// The first screen reads the end of a big log, from a whole line on, and
// says from when its counts are.
func TestWatchReadsTheEnd(t *testing.T) {
	setLogNow(t, fixtureNow)
	dir := t.TempDir()
	var entries []access
	for i := range 12_000 {
		entries = append(entries, swappedAt(at(-50).Add(time.Duration(i)*200*time.Millisecond), "a.example:443", 200, "A"))
	}
	writeFixture(t, dir, accessLogFile, entries...)
	tails, recs, from := watchStart(logOpts{state: dir, since: time.Hour})
	defer closeTails(tails)
	if len(recs) == 0 || len(recs) == len(entries) || !from.Equal(recs[0].a.Time) || !recs[len(recs)-1].a.Time.Equal(entries[len(entries)-1].Time) {
		t.Fatalf("%d of %d lines, from %v", len(recs), len(entries), from)
	}
	for _, x := range tails {
		if x.bad != 0 {
			t.Errorf("%d lines cut in half", x.bad)
		}
	}
	// A filter doesn't change how far back the lines read go.
	filtered, recs, since := watchStart(logOpts{state: dir, since: time.Hour, verdict: verdictBlocked})
	defer closeTails(filtered)
	if len(recs) != 0 || !since.Equal(from) {
		t.Errorf("filtered: %d lines from %v, want none from %v", len(recs), since, from)
	}
}
