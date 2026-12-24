package app

import (
	"cmp"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// What watch shows: a model fed with access-log lines, and its drawing as
// lines of text. No input or output here, so tests drive it directly.
// Every string from the log reaches the screen through safeText, and a
// host through shownHost.

// watchGap ends a row: the same call after a longer silence starts a new
// one, so older rows keep saying when something happened.
const watchGap = time.Minute

// watchMaxRows is how many rows are kept: more than any pane is tall.
const watchMaxRows = 500

// watchKey is what makes two calls the same row.
type watchKey struct {
	who, program, host, detail string
	kind                       watchKind
	status                     int    // 400 and up; 0 for the rest, which all went well
	check                      string // checkNote
}

type watchRow struct {
	watchKey
	last   time.Time // of the last call
	n      int
	status int    // the last one's
	ms     int64  // the last one's
	key    string // the first one's name: its color is the row's
	tunnel bool   // or a database session: it opens and closes
	opened []time.Time
	batch  int // the add that touched it last
}

type keyUse struct {
	name string
	n    int
	last time.Time
}

// watchModel is everything on the screen.
type watchModel struct {
	from    time.Time // the counts start here
	rows    []*watchRow
	counts  [watchKinds]int
	keys    []*keyUse
	minutes map[int64]int // calls by minute, for the chart
	bad     int           // lines that weren't access-log JSON
	dropped bool          // the proxy left refused or failed lines out of the log
	batch   int
	drawn   int64 // the minute on screen
}

// add takes new lines in, in time order.
func (m *watchModel) add(recs []record) {
	if len(recs) == 0 {
		return
	}
	m.batch++
	for _, r := range recs {
		m.addOne(r.a)
	}
	if over := len(m.rows) - watchMaxRows; over > 0 {
		m.rows = slices.Delete(m.rows, 0, over)
	}
}

func (m *watchModel) addOne(a access) {
	k := watchKey{who: a.Sandbox, program: a.Program, host: a.Host, detail: watchDetail(a), kind: kindOf(a), check: checkNote(a)}
	if a.Status >= 400 {
		k.status = a.Status
	}
	began := a.Time.Add(-time.Duration(a.MS) * time.Millisecond)
	if m.from.IsZero() {
		m.from = a.Time
	}
	if a.Event == "close" {
		m.closeOne(k, began, a.MS)
		if a.Reason == "" {
			return
		}
		k.kind = kindFailed // cut before its end: a row of its own says why
	}
	i := len(m.rows) - 1
	for i >= 0 && m.rows[i].watchKey != k {
		i--
	}
	var row *watchRow
	if i >= 0 && a.Time.Sub(m.rows[i].last) <= watchGap {
		row = m.rows[i]
		m.rows = slices.Delete(m.rows, i, i+1)
	} else {
		row = &watchRow{watchKey: k}
		if len(a.Secrets) > 0 {
			row.key = a.Secrets[0]
		}
	}
	m.rows = append(m.rows, row) // the latest call is always at the end
	row.last, row.status, row.ms, row.batch = a.Time, a.Status, a.MS, m.batch
	row.n++
	if a.Event == "open" {
		row.tunnel = true
		row.opened = append(row.opened, began)
	}
	if a.Event == "dropped" {
		m.dropped = true // it stands for many lines, and says how many
		return
	}
	m.counts[k.kind]++
	if a.Event == "close" {
		row.status = 0 // a session's 200 says it began well, not how it ended
		return         // counted as failed too, but it is no new call for the chart
	}
	if m.minutes == nil {
		m.minutes = map[int64]int{}
	}
	m.minutes[a.Time.Unix()/60]++
	if a.Verdict == verdictSwapped {
		for _, name := range a.Secrets {
			m.useKey(name, a.Time)
		}
	}
}

// closeOne ends a tunnel on the row that has it open. Both its lines count
// back to the same start, give or take their rounding; a machine that
// slept in between makes the close count short, so failing an exact match
// it is the oldest one open since before. One that opened before the
// screen did has no row, and changes nothing.
func (m *watchModel) closeOne(k watchKey, began time.Time, ms int64) {
	const rounding = 5 * time.Millisecond
	var row *watchRow
	at := -1
	for _, r := range m.rows {
		if r.sameSession(k) {
			for i, o := range r.opened {
				switch d := began.Sub(o); {
				case d.Abs() <= rounding:
					r.close(i, ms, m.batch)
					return
				case d > 0 && row == nil:
					row, at = r, i
				}
			}
		}
	}
	if row != nil {
		row.close(at, ms, m.batch)
	}
}

// sameSession: the close o may say more than its open k did (a reason, or
// the program, when the open was logged before its lookup ended).
func (k watchKey) sameSession(o watchKey) bool {
	return k.who == o.who && (k.program == o.program || k.program == callerUnknown) && k.host == o.host && k.kind == o.kind
}

func (r *watchRow) close(i int, ms int64, batch int) {
	r.opened = slices.Delete(r.opened, i, i+1)
	r.ms, r.batch = ms, batch
}

func (m *watchModel) useKey(name string, at time.Time) {
	i := slices.IndexFunc(m.keys, func(u *keyUse) bool { return u.name == name })
	if i < 0 {
		m.keys = append(m.keys, &keyUse{name: name})
		i = len(m.keys) - 1
	}
	m.keys[i].n++
	m.keys[i].last = at
}

// checkNote marks a line whose request carried a check id, in log's
// words. Any client can send one, so such a line counts like the others.
func checkNote(a access) string {
	switch {
	case a.CheckKeyless:
		return " (check, no key)"
	case a.Check != "":
		return " (check)"
	}
	return ""
}

// watchDetail is what a row says beside its host: the keys' names, or
// why it went wrong.
func watchDetail(a access) string {
	names := strings.Join(a.Secrets, "+")
	switch {
	case a.Reason != "" && names != "":
		return safeText(names + ": " + a.Reason)
	case a.Reason != "":
		return safeText(a.Reason)
	}
	return safeText(names)
}

// safeText keeps s from steering the terminal: anything that isn't
// printable ASCII, which is all the proxy writes, becomes "?".
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
}

// shownHost is a host as watch shows it: without the port HTTPS implies,
// and with [id] for each part that looks like an id or a token. Some
// services put one there (an account's own host name, a webhook's), and
// this screen is left open, shared and recorded.
func shownHost(hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return safeText(hostport)
	}
	if ip, err := netip.ParseAddr(host); err != nil {
		labels := strings.Split(host, ".")
		for i := range max(len(labels)-1, 1) { // all but the top-level domain
			labels[i] = hideIDs(labels[i])
		}
		host = strings.Join(labels, ".")
	} else if ip.Zone() != "" {
		host = ip.WithZone("").String() + "%[id]" // a zone is any text the client chose
	}
	if port == "443" {
		return safeText(host)
	}
	return safeText(net.JoinHostPort(host, port))
}

// hideIDs replaces what looks like an id in one label of a host name,
// whole (a UUID, whose parts are short) or between its hyphens.
func hideIDs(label string) string {
	if whole := strings.ReplaceAll(label, "-", ""); len(whole) >= 20 && strings.Trim(strings.ToLower(whole), "0123456789abcdef") == "" {
		return "[id]"
	}
	parts := strings.Split(label, "-")
	for i, p := range parts {
		if looksLikeID(p) {
			parts[i] = "[id]"
		}
	}
	return strings.Join(parts, "-")
}

// looksLikeID: a long number, a long run of letters and digits mixed, or
// one longer than words get.
func looksLikeID(s string) bool {
	digits := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return len(s) >= 28 || len(s) >= 12 && digits >= 2 || len(s) >= 9 && digits >= 4
}

// watchPlainLine is one log line for a pipe.
func watchPlainLine(a access) string {
	cols := []string{a.Time.Local().Format("01-02 15:04:05"), watchLooks[kindOf(a)].name, callName(a.Sandbox, a.Program, a.Host)}
	if d := watchDetail(a); d != "" {
		cols = append(cols, d)
	}
	switch a.Event {
	case "open":
		cols = append(cols, "open")
	case "close":
		cols = append(cols, "closed", fmtMS(a.MS))
	case "":
		cols = append(cols, strconv.Itoa(a.Status), fmtMS(a.MS))
	}
	if c := checkNote(a); c != "" {
		cols = append(cols, c[1:])
	}
	return strings.Join(cols, "  ")
}

// callName is who called what: "NAME > host" for a sandbox, "(PROGRAM)
// host" for one of the host's own: its socket proves the first, while the
// second is a hint (caller.go). A line from before programs were logged
// has the host alone.
func callName(who, program, host string) string {
	return callFrom(who, program, math.MaxInt) + shownHost(host)
}

// callFrom is callName up to the host, the name cut at w columns.
func callFrom(who, program string, w int) string {
	switch {
	case who != "host":
		return cutRight(safeText(who), w) + " > "
	case program != "":
		return "(" + cutRight(safeText(program), w) + ") "
	}
	return ""
}

// fitCall is callName in w columns: the sandbox or program keeps up to a
// third of them, and the host is what gets cut.
func fitCall(who, program, host string, w int) string {
	if name := callName(who, program, host); utf8.RuneCountInString(name) <= w {
		return name
	}
	from := callFrom(who, program, w/3)
	return cutRight(from, w) + cutLeft(shownHost(host), w-utf8.RuneCountInString(from))
}

// fmtMS is a duration in at most 6 columns.
func fmtMS(ms int64) string {
	d := time.Duration(max(ms, 0)) * time.Millisecond
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < 10*time.Second:
		return fmt.Sprintf("%.1fs", d.Truncate(100*time.Millisecond).Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	case d < 100*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours())/24)
}

// fmtCount is a count in at most 4 columns, up to a billion.
func fmtCount(n int) string {
	switch {
	case n < 10_000:
		return strconv.Itoa(n)
	case n < 1_000_000:
		return strconv.Itoa(n/1000) + "k"
	}
	return strconv.Itoa(n/1_000_000) + "M"
}

// span is a piece of a line in one style (SGR codes; "" for none).
type span struct{ text, sgr string }

func cols(spans []span) int {
	n := 0
	for _, s := range spans {
		n += utf8.RuneCountInString(s.text)
	}
	return n
}

// paint joins spans, cut at w columns.
func paint(spans []span, w int, color bool) string {
	var b strings.Builder
	for _, s := range spans {
		text := cutRight(s.text, w)
		w -= utf8.RuneCountInString(text)
		if color && s.sgr != "" && text != "" {
			text = "\x1b[" + s.sgr + "m" + text + "\x1b[0m"
		}
		b.WriteString(text)
	}
	return b.String()
}

// spread puts right at the end of a line w wide, when it fits.
func spread(left, right []span, w int) []span {
	gap := w - cols(left) - cols(right)
	if gap < 2 {
		return left
	}
	return append(append(left, span{strings.Repeat(" ", gap), ""}), right...)
}

// cutRight and cutLeft fit s into w columns. A host loses its left side:
// its end says whose it is.
func cutRight(s string, w int) string {
	r := []rune(s)
	switch {
	case len(r) <= w:
		return s
	case w <= 0:
		return ""
	}
	return string(r[:w-1]) + "…"
}

func cutLeft(s string, w int) string {
	r := []rune(s)
	switch {
	case len(r) <= w:
		return s
	case w <= 0:
		return ""
	}
	return "…" + string(r[len(r)-w+1:])
}

func padRight(s string, w int) string {
	return s + strings.Repeat(" ", max(0, w-utf8.RuneCountInString(s)))
}

func padLeft(s string, w int) string {
	return strings.Repeat(" ", max(0, w-utf8.RuneCountInString(s))) + s
}

// watchNarrow is the width under which a row takes two lines.
const watchNarrow = 72

const (
	sgrDim  = "2"
	sgrBold = "1"
)

// render draws the screen: at most h lines, none wider than w.
func (m *watchModel) render(w, h int, now time.Time, color bool) []string {
	title := []span{{"secret-proxy", sgrBold}}
	if !m.from.IsZero() {
		title = append(title, span{" since " + clockOrDate(m.from, now), sgrDim})
	}
	head := [][]span{
		spread(title, m.chart(w-cols(title)-2, now), w),
		m.legend(w),
		{{strings.Repeat("─", max(w, 0)), sgrDim}},
	}
	var foot [][]span
	if len(m.keys) > 0 && h >= 10 {
		foot = [][]span{m.keyLine(w)}
	}
	if h < 6 {
		head = nil
	}
	room := h - len(head) - len(foot)
	var body [][]span
	for _, r := range slices.Backward(m.rows) {
		lines := m.rowLines(r, w, now)
		if len(body)+len(lines) > room {
			break
		}
		body = append(lines, body...)
	}
	if len(m.rows) == 0 && room > 0 {
		body = [][]span{{{"no calls yet: they show here as they come", sgrDim}}}
	}
	for len(body) < room && len(foot) > 0 {
		body = append(body, nil) // the keys sit at the bottom
	}
	var out []string
	for _, l := range slices.Concat(head, body, foot) {
		out = append(out, paint(l, w, color))
	}
	return out
}

// clockOrDate is t's time of day, or its date when that isn't today.
func clockOrDate(t, now time.Time) string {
	t = t.Local()
	if t.Format(time.DateOnly) != now.Local().Format(time.DateOnly) {
		return t.Format("01-02 15:04")
	}
	return t.Format("15:04")
}

// chart is the last minutes' calls in at most w columns, one bar each, the
// current one last.
func (m *watchModel) chart(w int, now time.Time) []span {
	const bars = "▁▂▃▄▅▆▇█"
	const label = len(" peak 9999/min")
	n := min(30, w-label)
	peak, minute := 0, now.Unix()/60
	for i := range n {
		peak = max(peak, m.minutes[minute-int64(i)])
	}
	for t := range m.minutes {
		if t < minute-60 {
			delete(m.minutes, t) // off any chart
		}
	}
	if peak == 0 || n < 5 {
		return nil
	}
	var b strings.Builder
	for i := n - 1; i >= 0; i-- {
		at := 0 // none; the smallest count is a step up from it
		if c := m.minutes[minute-int64(i)]; c > 0 {
			at = (c*7 + peak - 1) / peak
		}
		b.WriteRune([]rune(bars)[at])
	}
	return []span{{b.String(), "36"}, {" peak " + fmtCount(peak) + "/min", sgrDim}}
}

// legend is the counts by kind, which also says what each mark means;
// without the names when they don't fit.
func (m *watchModel) legend(w int) []span {
	build := func(names bool) []span {
		var out []span
		for k, look := range watchLooks {
			n := m.counts[k]
			refused := watchKind(k) == kindFailed || watchKind(k) == kindBlocked
			if n == 0 && watchKind(k) != kindKey && (!m.dropped || !refused) {
				continue
			}
			if len(out) > 0 {
				out = append(out, span{"  ", ""})
			}
			text := " " + fmtCount(n)
			if refused && m.dropped {
				text += "+" // the log itself says there were more
			}
			if names {
				text += " " + look.name
			}
			out = append(out, span{look.mark, look.sgr}, span{text, ""})
		}
		if m.bad > 0 {
			out = append(out, span{fmt.Sprintf("  %s unreadable lines", fmtCount(m.bad)), "33"})
		}
		return out
	}
	if full := build(true); cols(full) <= w {
		return full
	}
	return build(false)
}

// keyLine is the keys used, the latest first.
func (m *watchModel) keyLine(w int) []span {
	keys := slices.Clone(m.keys)
	slices.SortStableFunc(keys, func(x, y *keyUse) int {
		return cmp.Or(y.last.Compare(x.last), strings.Compare(x.name, y.name))
	})
	out := []span{{"keys", sgrDim}}
	for i, u := range keys {
		name, n := safeText(u.name), " ×"+fmtCount(u.n)
		if i > 0 && cols(out)+2+utf8.RuneCountInString(name+n) > w {
			more := fmt.Sprintf("  +%d", len(keys)-i)
			if cols(out)+len(more) <= w {
				out = append(out, span{more, sgrDim})
			}
			break
		}
		out = append(out, span{"  ", ""}, span{name, m.keyColor(u.name)}, span{n, sgrDim})
	}
	return out
}

// keyColor gives each key its own color, by the order they first showed.
// Red and yellow stay for what went wrong.
func (m *watchModel) keyColor(name string) string {
	palette := []string{"32", "35", "34", "36", "92", "95", "94", "96"}
	i := slices.IndexFunc(m.keys, func(u *keyUse) bool { return u.name == name })
	return palette[max(i, 0)%len(palette)]
}

// rowLines draws a row: one line, or two in a narrow pane.
func (m *watchModel) rowLines(r *watchRow, w int, now time.Time) [][]span {
	look := watchLooks[r.kind]
	hostSGR, detailSGR, timeSGR := "", look.sgr, sgrDim
	detail, more := r.detail, "" // more stays when detail is cut
	switch r.kind {
	case kindKey:
		detailSGR = m.keyColor(r.key)
	case kindNoKey, kindTunnel:
		detailSGR = sgrDim
		if detail == "" {
			detail = look.name
		}
	default:
	}
	if r.check != "" {
		hostSGR, more = sgrDim, r.check
	}
	if r.check == " (check, no key)" && r.kind == kindNoKey && r.detail == "" {
		detail, more = "check, no key", ""
	}
	if r.batch == m.batch {
		timeSGR = "" // touched by the last lines that came
	}
	status, statusSGR := "", sgrDim
	took := fmtMS(r.ms)
	switch {
	case r.tunnel && len(r.opened) > 0:
		took = "open"
		if n := len(r.opened); n > 1 {
			more = fmt.Sprintf(", %s open", fmtCount(n))
		}
	case r.tunnel:
	case r.status > 0:
		status = strconv.Itoa(r.status)
	}
	switch {
	case r.watchKey.status >= 500:
		statusSGR = "31"
	case r.watchKey.status >= 400:
		statusSGR = "33"
	}
	count := ""
	if r.n > 1 {
		count = "×" + fmtCount(r.n)
	}
	clock := r.last.Local().Format("15:04:05")
	if now.Sub(r.last) >= 24*time.Hour {
		clock = r.last.Local().Format("01-02   ")
	}
	const left = 8 + 1 + 1 + 1 // the time, the mark, a space after each
	if w < watchNarrow {
		hostW := max(w-left-6, 0)
		detailW := max(w-left-12, 0)
		return [][]span{
			{{clock + " ", timeSGR}, {look.mark + " ", look.sgr}, {padRight(fitCall(r.who, r.program, r.host, hostW), hostW), hostSGR}, {padLeft(count, 6), sgrDim}},
			{{strings.Repeat(" ", left), ""}, {padRight(cutRight(detail, detailW-len(more))+more, detailW), detailSGR}, {padLeft(status, 5), statusSGR}, {padLeft(took, 7), sgrDim}},
		}
	}
	room := w - left - 2 - 5 - 7 - 6
	hostW := min(room*55/100, 44)
	detailW := room - hostW
	return [][]span{{
		{clock + " ", timeSGR},
		{look.mark + " ", look.sgr},
		{padRight(fitCall(r.who, r.program, r.host, hostW), hostW) + "  ", hostSGR},
		{padRight(cutRight(detail, detailW-len(more))+more, detailW), detailSGR},
		{padLeft(status, 5), statusSGR},
		{padLeft(took, 7), sgrDim},
		{padLeft(count, 6), sgrDim},
	}}
}
