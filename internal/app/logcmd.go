package app

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/hostname"
)

const logUsage = `usage: secret-proxy log [-n N] [-verdict V] [-sandbox NAME] [-since D] [-json] [-f]
       secret-proxy log -summary [-sandbox NAME] [-since D]
       secret-proxy log -hints [-sandbox NAME] [-since D]

The access logs (STATE/access.log for the host's clients,
STATE/access-NAME.log for each sandbox, each with its older files .1,
.2, ...): one line per request the proxy decrypted or forwarded over
http://, per refusal, and two per tunnel (open, then close with its
bytes). Shows the last N lines (default 50) that match, merged in time
order:
  -verdict   passthrough, swapped, blocked or failed
  -sandbox   a sandbox's name, or "host" for the host's own clients
  -since     only lines this recent: 90m, 6h, 7d (0: all)
  -json      the raw JSON lines
  -f         then each new line as it comes, until interrupted (colored
             by verdict on a terminal; NO_COLOR turns that off)
  -summary   per sandbox: counts by verdict, top hosts by requests and by
             bytes, every refused host with its reason (default -since 24h)
  -hints     the list entries that would have let each sandbox's
             refusals through: "allow" for its allowlist, "internal"
             past the address floor, "raw" for a protocol that isn't
             TLS; to review and paste into the config; nothing is
             applied (default -since 24h)
It never holds a header, body, path, query or value.`

// logNow is the clock -since counts back from; tests set it.
var logNow = time.Now

// followPoll is how often -f looks for new lines.
var followPoll = 500 * time.Millisecond

// logOpts are the log command's flags.
type logOpts struct {
	n                int
	verdict, sandbox string
	since            time.Duration
	raw, follow      bool
	summary, hints   bool
	sinceSet         bool
	color            bool
	state            string
	out, errOut      io.Writer
	sinceText        string
}

// Log prints to out; warnings (lines it couldn't read) go to errOut.
func Log(state string, args []string, out, errOut io.Writer) error {
	return runLogCtx(context.Background(), state, args, out, errOut)
}

// runLogCtx is Log; -f stops when ctx ends.
func runLogCtx(ctx context.Context, state string, args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	o := logOpts{state: state, out: out, errOut: errOut}
	fs.IntVar(&o.n, "n", 50, "")
	fs.StringVar(&o.verdict, "verdict", "", "")
	fs.StringVar(&o.sandbox, "sandbox", "", "")
	fs.StringVar(&o.sinceText, "since", "", "")
	fs.BoolVar(&o.raw, "json", false, "")
	fs.BoolVar(&o.follow, "f", false, "")
	fs.BoolVar(&o.summary, "summary", false, "")
	fs.BoolVar(&o.hints, "hints", false, "")
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, logUsage)
		return nil
	} else if err != nil || len(pos) > 0 {
		return cli.UsageError{Cmd: "log", Msg: "log: bad arguments"}
	}
	if err := settleLogOpts(&o); err != nil {
		return err
	}
	o.color = o.follow && !o.raw && writerIsTerminal(out) && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"

	switch {
	case o.summary:
		recs, err := readLogs(o, logBases(state, o.sandbox), nil)
		if err != nil {
			return err
		}
		return printSummary(out, o, recs)
	case o.hints:
		recs, err := readLogs(o, logBases(state, o.sandbox), nil)
		if err != nil {
			return err
		}
		return printHints(out, recs)
	case o.follow:
		return followLogs(ctx, o)
	}
	recs, err := readLogs(o, logBases(state, o.sandbox), nil)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		fmt.Fprintf(out, "No matching entries in the access logs in %s.\n", state)
		return nil
	}
	recs = lastN(recs, o.n)
	if o.raw {
		for _, r := range recs {
			fmt.Fprintf(out, "%s\n", r.line)
		}
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tSANDBOX\tVERDICT\tMETHOD\tHOST\tSTATUS\tUP\tDOWN\tREASON")
	for _, r := range recs {
		c := logColumns(r.a)
		fmt.Fprintln(tw, strings.Join(c[:], "\t"))
	}
	return tw.Flush()
}

// settleLogOpts checks the flags' values and how they combine, and fills
// in what they imply: -since parsed, and its 24h default for -summary
// and -hints.
func settleLogOpts(o *logOpts) error {
	switch o.verdict {
	case "", verdictPassthrough, verdictSwapped, verdictBlocked, verdictFailed:
	default:
		return errors.New("-verdict is passthrough, swapped, blocked or failed")
	}
	if o.sandbox != "" && o.sandbox != "host" && !cli.IsSandboxName(o.sandbox) {
		return errors.New("-sandbox: not a sandbox name (lowercase letters, digits, - and _)")
	}
	if o.sinceText != "" {
		var err error
		if o.since, err = parseSince(o.sinceText); err != nil {
			return errors.New("-since is a duration like 90m, 6h or 7d (0: all)")
		}
		o.sinceSet = true
	}
	modes := 0
	for _, m := range []bool{o.follow, o.summary, o.hints} {
		if m {
			modes++
		}
	}
	switch {
	case modes > 1:
		return errors.New("log: -f, -summary and -hints don't combine")
	case (o.summary || o.hints) && (o.raw || o.verdict != ""):
		return errors.New("log: -summary and -hints take only -sandbox and -since")
	}
	if (o.summary || o.hints) && !o.sinceSet {
		o.since = 24 * time.Hour
	}
	return nil
}

// parseSince is time.ParseDuration plus whole days ("7d").
func parseSince(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 || n > 3650 {
			return 0, errors.New("bad days")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, errors.New("bad duration")
	}
	return d, nil
}

// writerIsTerminal: a terminal, never a pipe, file or test buffer.
func writerIsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && isTerminal(f)
}

// record is one access line, parsed and raw.
type record struct {
	a    access
	line []byte
}

// keep reports whether a matches the filters.
func (o logOpts) keep(a access) bool {
	if o.verdict != "" && a.Verdict != o.verdict || o.sandbox != "" && a.Sandbox != o.sandbox {
		return false
	}
	return o.since <= 0 || !a.Time.Before(logNow().Add(-o.since))
}

// logBases are the current files to read: one sandbox's, or the host's
// and every sandbox's. Names come from the directory listing, and only
// those a sandbox could have are read.
func logBases(state, sandbox string) []string {
	if sandbox != "" {
		return []string{accessFile(state, sandbox)}
	}
	out := []string{accessFile(state, "host")}
	ents, _ := os.ReadDir(state)
	for _, e := range ents {
		name, ok := strings.CutPrefix(e.Name(), "access-")
		if name, ok2 := strings.CutSuffix(name, ".log"); ok && ok2 && cli.IsSandboxName(name) {
			out = append(out, filepath.Join(state, e.Name()))
		}
	}
	return out
}

// logChain is base's older files, oldest first (.N .. .1), then base.
func logChain(base string) []string {
	ents, _ := os.ReadDir(filepath.Dir(base))
	var nums []int
	prefix := filepath.Base(base) + "."
	for _, e := range ents {
		if s, ok := strings.CutPrefix(e.Name(), prefix); ok {
			if n, err := strconv.Atoi(s); err == nil && n > 0 && strconv.Itoa(n) == s {
				nums = append(nums, n)
			}
		}
	}
	slices.Sort(nums)
	var out []string
	for _, n := range slices.Backward(nums) {
		out = append(out, rotated(base, n))
	}
	return append(out, base)
}

// readLogs reads every file of bases' chains and returns the lines that
// match, in time order. limit caps how much of a base file is read (-f
// reads the rest itself); files missing are skipped.
func readLogs(o logOpts, bases []string, limit map[string]io.Reader) ([]record, error) {
	var recs []record
	for _, base := range bases {
		for _, f := range logChain(base) {
			var got []record
			var err error
			if r, ok := limit[f]; ok {
				if r == nil {
					continue
				}
				got, err = readRecords(r, f, o, o.errOut)
			} else {
				fh, oerr := os.Open(f) //nolint:gosec // G304: a file of the access logs' own chain in the state dir
				if errors.Is(oerr, os.ErrNotExist) {
					continue
				} else if oerr != nil {
					return nil, oerr
				}
				got, err = readRecords(fh, f, o, o.errOut)
				fh.Close()
			}
			recs = append(recs, got...)
			if err != nil {
				return nil, err
			}
		}
	}
	// One file per sandbox: merge them in time order.
	slices.SortStableFunc(recs, func(x, y record) int { return x.a.Time.Compare(y.a.Time) })
	return recs, nil
}

// readRecords parses r's lines, counting those that aren't access-log
// JSON on errOut.
func readRecords(r io.Reader, name string, o logOpts, errOut io.Writer) ([]record, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var recs []record
	bad := 0
	for sc.Scan() {
		var a access
		if json.Unmarshal(sc.Bytes(), &a) != nil {
			bad++
			continue
		}
		if o.keep(a) {
			recs = append(recs, record{a, append([]byte(nil), sc.Bytes()...)})
		}
	}
	if bad > 0 {
		fmt.Fprintf(errOut, "secret-proxy: %d lines in %s are not access-log JSON (skipped)\n", bad, name)
	}
	if err := sc.Err(); err != nil {
		return recs, fmt.Errorf("%s: %w (the lines after it were not read)", name, err)
	}
	return recs, nil
}

func lastN(recs []record, n int) []record {
	if from := len(recs) - n; from > 0 && n > 0 {
		return recs[from:]
	}
	return recs
}

// logColumns is one line of the table: time, sandbox, verdict (with the
// secrets swapped), method, host, status, up, down, reason.
func logColumns(a access) [9]string {
	v := a.Verdict
	if len(a.Secrets) > 0 {
		v += " " + strings.Join(a.Secrets, ",")
	}
	if a.Event == "open" {
		v += " (open)"
	}
	switch {
	case a.CheckKeyless:
		v += " (check, no key)"
	case a.Check != "":
		v += " (check)"
	}
	reason := a.Reason
	switch {
	case reason != "":
	case a.CheckKeyless && a.Verdict == verdictPassthrough && (a.Status == http.StatusUnauthorized || a.Status == http.StatusForbidden):
		reason = fmt.Sprintf("sent without the key on purpose: %d is the right answer", a.Status)
	default:
		reason = "-"
	}
	who := a.Sandbox
	if a.Program != "" {
		who += " (" + safeText(a.Program)
		if a.PID != 0 {
			who += ", pid " + strconv.Itoa(a.PID)
		}
		who += ")"
	}
	return [9]string{
		a.Time.Local().Format("01-02 15:04:05"), who, v, a.Method, a.Host,
		strconv.Itoa(a.Status), strconv.FormatInt(a.Up, 10), strconv.FormatInt(a.Down, 10), reason,
	}
}

// followWidths pads -f's columns, which can't be aligned after the fact.
var followWidths = [9]int{14, 22, 22, 7, 34, 6, 9, 9, 0}

// followHeader names -f's columns at their widths.
func followHeader() string {
	return padColumns([9]string{"TIME", "SANDBOX", "VERDICT", "METHOD", "HOST", "STATUS", "UP", "DOWN", "REASON"}, -1, "")
}

// padColumns joins c at followWidths; the column at index colored gets
// color around it (after padding is counted, so columns stay put).
func padColumns(c [9]string, colored int, color string) string {
	var b strings.Builder
	for i, s := range c {
		pad := ""
		if w := followWidths[i]; w > len(s) {
			pad = strings.Repeat(" ", w-len(s))
		}
		if i == colored && color != "" {
			s = color + s + "\x1b[0m"
		}
		b.WriteString(s + pad)
		if i < len(c)-1 {
			b.WriteString(" ")
		}
	}
	return strings.TrimRight(b.String(), " ")
}

var verdictColors = map[string]string{
	verdictSwapped: "\x1b[32m", // green
	verdictBlocked: "\x1b[31m", // red
	verdictFailed:  "\x1b[33m", // yellow
}

// followLine formats a for -f: fixed widths, the verdict colored when
// color is set.
func followLine(a access, color bool) string {
	col := ""
	if color {
		col = verdictColors[a.Verdict]
	}
	return padColumns(logColumns(a), 2, col)
}

// tail follows one base file across rotation: it keeps the file it
// opened, reads it to the end, and moves to the new file once the name
// points elsewhere (a rotation renames the old one away first).
type tail struct {
	path    string
	f       *os.File
	off     int64
	partial []byte
	bad     int
}

// open opens t.path; atEnd starts past what's there.
func (t *tail) open(atEnd bool) {
	f, err := os.Open(t.path)
	if err != nil {
		return
	}
	t.f, t.off, t.partial = f, 0, nil
	if atEnd {
		if fi, err := f.Stat(); err == nil {
			t.off = fi.Size()
		}
	}
}

// read returns the complete lines added since the last read.
func (t *tail) read(o logOpts) []record {
	if t.f == nil {
		t.open(false)
		if t.f == nil {
			return nil
		}
	}
	recs := t.drain(o)
	fi, err := os.Stat(t.path)
	cur, _ := t.f.Stat()
	switch {
	case err != nil || cur == nil || !os.SameFile(fi, cur):
		// Rotated (or removed): what the old file got before the rename
		// is final; then the new file from its start.
		recs = append(recs, t.drain(o)...)
		t.f.Close()
		t.f = nil
		t.open(false)
		if t.f != nil {
			recs = append(recs, t.drain(o)...)
		}
	case fi.Size() < t.off: // truncated in place
		t.off, t.partial = 0, nil
		recs = append(recs, t.drain(o)...)
	}
	return recs
}

func (t *tail) drain(o logOpts) []record {
	var recs []record
	buf := make([]byte, 64<<10)
	for {
		n, err := t.f.ReadAt(buf, t.off)
		t.off += int64(n)
		t.partial = append(t.partial, buf[:n]...)
		for {
			i := bytes.IndexByte(t.partial, '\n')
			if i < 0 {
				break
			}
			line := t.partial[:i]
			t.partial = t.partial[i+1:]
			var a access
			if json.Unmarshal(line, &a) != nil {
				t.bad++
				continue
			}
			if o.keep(a) {
				recs = append(recs, record{a, append([]byte(nil), line...)})
			}
		}
		if len(t.partial) > 1<<20 { // no line is this long: drop it
			t.partial, t.bad = nil, t.bad+1
		}
		if n == 0 || err != nil {
			return recs
		}
	}
}

func (t *tail) close() {
	if t.f != nil {
		t.f.Close()
	}
}

// reportBad says on errOut how many lines since the last call weren't
// access-log JSON.
func (t *tail) reportBad(errOut io.Writer) {
	if t.bad > 0 {
		fmt.Fprintf(errOut, "secret-proxy: %d lines in %s are not access-log JSON (skipped)\n", t.bad, t.path)
		t.bad = 0
	}
}

// pollTails adds a tail for each log file that has appeared and returns
// the lines all of them gained since the last call, in time order.
func pollTails(tails map[string]*tail, o logOpts) []record {
	for _, base := range logBases(o.state, o.sandbox) {
		if tails[base] == nil {
			tails[base] = &tail{path: base} // new: read from its start
		}
	}
	var got []record
	for _, t := range tails {
		got = append(got, t.read(o)...)
	}
	slices.SortStableFunc(got, func(x, y record) int { return x.a.Time.Compare(y.a.Time) })
	return got
}

// followLogs prints the last N matching lines, then each new one, until
// ctx ends. New sandbox files are picked up as they appear.
func followLogs(ctx context.Context, o logOpts) error {
	tails := map[string]*tail{}
	defer func() {
		for _, t := range tails {
			t.close()
		}
	}()
	// Open first, then read history up to where each tail starts, so no
	// line is shown twice or missed.
	limit := map[string]io.Reader{}
	for _, base := range logBases(o.state, o.sandbox) {
		t := &tail{path: base}
		t.open(true)
		tails[base] = t
		if t.f != nil {
			limit[base] = io.NewSectionReader(t.f, 0, t.off)
		} else {
			limit[base] = nil
		}
	}
	recs, err := readLogs(o, slices.Collect(maps.Keys(tails)), limit)
	if err != nil {
		return err
	}
	if !o.raw {
		fmt.Fprintln(o.out, followHeader())
	}
	emit := func(recs []record) {
		for _, r := range recs {
			if o.raw {
				fmt.Fprintf(o.out, "%s\n", r.line)
			} else {
				fmt.Fprintln(o.out, followLine(r.a, o.color))
			}
		}
	}
	emit(lastN(recs, o.n))
	tick := time.NewTicker(followPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		got := pollTails(tails, o)
		for _, t := range tails {
			t.reportBad(o.errOut)
		}
		emit(got)
	}
}

// sbSummary is one sandbox's part of -summary.
type sbSummary struct {
	name     string
	requests int
	bytes    int64
	dropped  int
	checks   int // check's and doctor's own requests, not counted
	verdicts map[string]int
	hosts    map[string]*hostStat
	refused  map[[3]string]*refStat // verdict, host, reason
}

type hostStat struct {
	host     string
	requests int
	bytes    int64
}

type refStat struct {
	verdict, host, reason string
	count                 int
	last                  time.Time
}

// summarize groups recs by sandbox. A tunnel counts once, as its open
// line (so one cut short by a restart still counts), and its bytes come
// from its close line; a dropped line counts the refusals it stands for.
func summarize(recs []record) []*sbSummary {
	by := map[string]*sbSummary{}
	for _, r := range recs {
		a := r.a
		s := by[a.Sandbox]
		if s == nil {
			s = &sbSummary{name: a.Sandbox, verdicts: map[string]int{}, hosts: map[string]*hostStat{}, refused: map[[3]string]*refStat{}}
			by[a.Sandbox] = s
		}
		if a.Event == "dropped" {
			// The line's reason starts with the count; one that doesn't adds none.
			var n int
			if _, err := fmt.Sscanf(a.Reason, "%d", &n); err == nil {
				s.dropped += n
			}
			continue
		}
		// A client picks its own check id: only what went through is set
		// apart, never a refusal or a failure.
		if a.Check != "" && (a.Verdict == verdictPassthrough || a.Verdict == verdictSwapped) {
			s.checks++
			continue
		}
		h := s.hosts[a.Host]
		if h == nil {
			h = &hostStat{host: a.Host}
			s.hosts[a.Host] = h
		}
		b := a.Up + a.Down
		h.bytes += b
		s.bytes += b
		if a.Event == "close" {
			continue
		}
		s.requests++
		h.requests++
		s.verdicts[a.Verdict]++
		if a.Verdict == verdictBlocked || a.Verdict == verdictFailed {
			k := [3]string{a.Verdict, a.Host, a.Reason}
			rs := s.refused[k]
			if rs == nil {
				rs = &refStat{verdict: a.Verdict, host: a.Host, reason: a.Reason}
				s.refused[k] = rs
			}
			rs.count++
			rs.last = a.Time
		}
	}
	out := slices.Collect(maps.Values(by))
	slices.SortFunc(out, func(x, y *sbSummary) int {
		switch {
		case x.name == "host":
			return -1
		case y.name == "host":
			return 1
		}
		return strings.Compare(x.name, y.name)
	})
	return out
}

// summaryTop is how many hosts -summary lists per ranking.
const summaryTop = 10

func printSummary(out io.Writer, o logOpts, recs []record) error {
	window := "all lines"
	if o.since > 0 {
		window = "since " + logNow().Add(-o.since).Local().Format("01-02 15:04") + " (the last " + cmp.Or(o.sinceText, "24h") + ")"
	}
	fmt.Fprintf(out, "Access logs in %s, %s.\n", o.state, window)
	sums := summarize(recs)
	if len(sums) == 0 {
		fmt.Fprintln(out, "No entries.")
		return nil
	}
	for _, s := range sums {
		printSandboxSummary(out, s)
	}
	return nil
}

// printSandboxSummary prints one sandbox's part of -summary.
func printSandboxSummary(out io.Writer, s *sbSummary) {
	var vs []string
	for _, v := range []string{verdictPassthrough, verdictSwapped, verdictBlocked, verdictFailed} {
		if s.verdicts[v] > 0 {
			vs = append(vs, fmt.Sprintf("%s %d", v, s.verdicts[v]))
		}
	}
	fmt.Fprintf(out, "\n%s: %d requests or tunnels (%s), %s\n", s.name, s.requests, strings.Join(vs, ", "), fmtBytes(s.bytes))
	if s.checks > 0 {
		fmt.Fprintf(out, "  (and %d of check's and doctor's own requests, not counted)\n", s.checks)
	}
	hosts := slices.Collect(maps.Values(s.hosts))
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	slices.SortFunc(hosts, func(x, y *hostStat) int {
		return cmp.Or(cmp.Compare(y.requests, x.requests), strings.Compare(x.host, y.host))
	})
	fmt.Fprintln(tw, "  top hosts by requests:")
	for _, h := range hosts[:min(summaryTop, len(hosts))] {
		if h.requests > 0 {
			fmt.Fprintf(tw, "    %d\t%s\n", h.requests, h.host)
		}
	}
	slices.SortFunc(hosts, func(x, y *hostStat) int {
		return cmp.Or(cmp.Compare(y.bytes, x.bytes), strings.Compare(x.host, y.host))
	})
	fmt.Fprintln(tw, "  top hosts by bytes:")
	for _, h := range hosts[:min(summaryTop, len(hosts))] {
		if h.bytes > 0 {
			fmt.Fprintf(tw, "    %s\t%s\n", fmtBytes(h.bytes), h.host)
		}
	}
	if len(s.refused) > 0 {
		fmt.Fprintln(tw, "  refused or failed:")
		refs := slices.Collect(maps.Values(s.refused))
		slices.SortFunc(refs, func(x, y *refStat) int {
			return cmp.Or(cmp.Compare(y.count, x.count), strings.Compare(x.host, y.host), strings.Compare(x.reason, y.reason))
		})
		for _, r := range refs {
			reason := r.reason
			if reason == "" {
				reason = "-"
			}
			fmt.Fprintf(tw, "    %d\t%s\t%s\tlast %s\t%s\n", r.count, r.verdict, r.host, r.last.Local().Format("01-02 15:04:05"), reason)
		}
	}
	tw.Flush()
	if s.dropped > 0 {
		fmt.Fprintf(out, "  not logged: %d refused or failed lines (over the access log's rate limit)\n", s.dropped)
	}
}

// fmtBytes is n in B, KiB, MiB or GiB.
func fmtBytes(n int64) string {
	switch {
	case n < 1<<10:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	case n < 1<<30:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
}

// allowHint is the "allow" entry that lets a blocked access through, or
// "" when none should be suggested. Only the allowlist refusal gets one:
// every other refusal (a deny, an internal address, a bad SNI, not TLS, a
// placeholder, an invalid host) is the proxy doing its job, and an allow
// line wouldn't fix it or shouldn't. Never a wildcard: the entry names
// exactly the host and port that were refused, as an address literal or
// a name "*" would take (none a resolver may read as an address).
func allowHint(a access) string {
	if a.Reason != reasonNotAllowed {
		return ""
	}
	host, port, ok := hintTarget(a)
	if !ok || localTarget(host) { // the floor refuses this machine whatever allow says
		return ""
	}
	hint := host
	if port != "443" {
		hint = net.JoinHostPort(host, port)
	}
	// It must be an entry the config takes, naming this host and port.
	p, err := parseAllowPattern(hint)
	if err != nil {
		return ""
	}
	h, pt := splitTarget(p, "443")
	if !matchAllow(p, hostname.Norm(host), port) || h != hostname.Norm(host) || pt != port {
		return ""
	}
	return hint
}

// listHint is the list and entry that let a blocked access through:
// allowHint's "allow" entry, an "internal" one past the address floor,
// or a "raw" one (host:port, always) for a protocol that isn't TLS on a
// tunnel. Every other refusal gets none; a refused SNI neither, nor a
// raw one on a port TLS usually runs on, since a raw entry there would
// let the sandbox front another name; nor anything toward this machine
// or its link (localTarget, reasonLocal), nor an internal entry for a
// host hostReach calls public. For an internal or not-TLS refusal with
// no entry, why is a reason to show instead of the logged one, which
// names the list it was withheld from.
func listHint(a access) (list, entry, why string) {
	switch a.Reason {
	case reasonNotAllowed:
		if e := allowHint(a); e != "" {
			return "allow", e, ""
		}
		return "", "", ""
	case reasonLocal:
		return "", "", reasonLocal + " (no entry suggested)"
	case reasonInternal, reasonInternalLAN:
		list, why = "internal", "internal address (no entry suggested)"
	case reasonNotTLS:
		list, why = "raw", "not TLS (no entry suggested)"
	default:
		return "", "", ""
	}
	host, port, ok := hintTarget(a)
	switch {
	case !ok:
		return "", "", why
	case localTarget(host) && list == "internal":
		return "", "", "internal address on this machine or its link (no entry suggested)"
	case localTarget(host):
		return "", "", "not TLS, toward this machine or its link (no entry suggested)"
	case a.Reason == reasonInternal && hostReach(host) == reachPublic:
		// A line written before reasonLocal: a name that looks public
		// may have resolved to this machine or its link.
		return "", "", "internal address for a host that looks public (no entry suggested)"
	case list == "raw" && tlsPorts[port]:
		return "", "", "not TLS on a TLS port (no entry suggested: raw there allows fronting)"
	}
	entry = net.JoinHostPort(host, port)
	if list == "internal" && port == "443" {
		entry = host
	}
	// It must be an entry the config takes, naming exactly this target.
	p, err := parseExactPattern(entry)
	if err != nil || !hostname.Match(p, hostname.Norm(host), port) {
		return "", "", why
	}
	if h, pt := splitTarget(p, "443"); h != hostname.Norm(host) || pt != port {
		return "", "", why
	}
	return list, entry, ""
}

// withholdLocalNames drops the internal entry of each row (by sandbox,
// host and logged reason) whose name also answered this machine or its
// link in the window, on any port.
func withholdLocalNames(rows map[[3]string]*hintRow) {
	local := map[[2]string]bool{}
	for k := range rows {
		if k[2] == reasonLocal {
			local[[2]string{k[0], hintHost(k[1])}] = true
		}
	}
	for _, row := range rows {
		if row.list == "internal" && local[[2]string{row.sandbox, hintHost(row.host)}] {
			row.list, row.entry, row.reason = "", "", reasonLocal+" at other times (no entry suggested)"
		}
	}
}

// hintHost is a logged host:port's host, normalised, to compare lines
// on other ports.
func hintHost(hp string) string {
	h, _, err := net.SplitHostPort(hp)
	if err != nil {
		h = hp
	}
	return hostname.Norm(h)
}

// tlsPorts are ports TLS usually runs on (HTTPS and its alternates, a
// CDN's, IMAPS, POP3S, SMTPS, LDAPS, DNS over TLS): a raw entry there
// skips the SNI check of what is most likely TLS.
var tlsPorts = map[string]bool{
	"443": true, "8443": true, "2053": true, "2083": true, "2087": true, "2096": true,
	"993": true, "995": true, "465": true, "636": true, "853": true,
}

// localTarget: host is this machine or its link, which no hint opens a
// sandbox to: localhost (and names under it), or an address hereAddr
// names.
func localTarget(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return hereAddr(a)
	}
	h := hostname.Norm(host)
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// hintTarget is the host and port of a sandbox's blocked access that a
// list entry may name, or !ok for a line no entry should be built from:
// the host's own clients, a tunnel's close, an invalid or wildcard host,
// a port not in canonical decimal, a zoned or IPv4-mapped address, or a
// name a resolver may read as an address (16843009, 0x7f000001, 1.1),
// which would hide one behind something that doesn't look like it, in a
// line meant to be pasted after a glance.
func hintTarget(a access) (host, port string, ok bool) {
	if a.Verdict != verdictBlocked || a.Sandbox == "host" || a.Event != "" {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(a.Host)
	if err != nil {
		// Lines written before IPv6 hosts were bracketed: "2001:db8::1:443".
		i := strings.LastIndexByte(a.Host, ':')
		if i < 0 {
			return "", "", false
		}
		host, port = a.Host[:i], a.Host[i+1:]
	}
	if !hostname.Valid(host) || strings.Contains(host, "*") || !validPort(port) {
		return "", "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || addr.Is4In6() {
			return "", "", false
		}
	} else if !starName(hostname.Norm(host)) {
		return "", "", false
	}
	return host, port, true
}

type hintRow struct {
	sandbox, host, reason, list, entry string
	count                              int
	last                               time.Time
}

// printHints lists each sandbox's refusals by host, newest first, with
// the list entry that would have let each through ("-" for none), then
// the entries ready to paste, by sandbox and list. It only prints:
// nothing is applied.
func printHints(out io.Writer, recs []record) error {
	rows := map[[3]string]*hintRow{}
	for _, r := range recs {
		a := r.a
		if a.Verdict != verdictBlocked || a.Sandbox == "host" || a.Event != "" {
			continue
		}
		k := [3]string{a.Sandbox, a.Host, a.Reason}
		row := rows[k]
		if row == nil {
			row = &hintRow{sandbox: a.Sandbox, host: a.Host, reason: a.Reason}
			var why string
			if row.list, row.entry, why = listHint(a); why != "" {
				row.reason = why
			}
			rows[k] = row
		}
		row.count++
		row.last = a.Time
	}
	if len(rows) == 0 {
		fmt.Fprintln(out, "No sandbox refusals in that window: nothing to suggest.")
		return nil
	}
	withholdLocalNames(rows)
	list := slices.Collect(maps.Values(rows))
	slices.SortFunc(list, func(x, y *hintRow) int {
		return cmp.Or(strings.Compare(x.sandbox, y.sandbox), y.last.Compare(x.last), strings.Compare(x.host, y.host), strings.Compare(x.reason, y.reason))
	})
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SANDBOX\tLAST\tCOUNT\tHOST\tADD TO\tREASON")
	paste := map[[2]string][]string{} // sandbox, list: entries
	var order [][2]string
	for _, r := range list {
		add := "-"
		if r.entry != "" {
			add = r.list + " " + r.entry
			k := [2]string{r.sandbox, r.list}
			if q := strconv.Quote(r.entry); !slices.Contains(paste[k], q) {
				if paste[k] == nil {
					order = append(order, k)
				}
				paste[k] = append(paste[k], q)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", r.sandbox, r.last.Local().Format("01-02 15:04:05"), r.count, r.host, add, r.reason)
	}
	tw.Flush()
	if len(order) == 0 {
		fmt.Fprintln(out, "\nNo list entry would help: these refusals aren't about the allowlist, the address floor or a non-TLS protocol.")
		return nil
	}
	// Lists in a fixed order within each sandbox.
	rank := map[string]int{"allow": 0, "internal": 1, "raw": 2}
	slices.SortStableFunc(order, func(x, y [2]string) int {
		return cmp.Or(strings.Compare(x[0], y[0]), rank[x[1]]-rank[y[1]])
	})
	fmt.Fprintln(out, "\nTo let them through, review each and add it to the sandbox's list named (nothing was changed).")
	lists := map[string]bool{}
	for _, k := range order {
		lists[k[1]] = true
	}
	if lists["internal"] {
		fmt.Fprintln(out, "An internal entry lets the name reach whatever address its DNS gives, loopback included: "+
			"whoever runs that DNS picks it, so list only a name you control.")
	}
	if lists["raw"] {
		fmt.Fprintln(out, "A raw entry passes the connection unread: it reaches any name behind that address, not only this one.")
	}
	for _, k := range order {
		fmt.Fprintf(out, "  %s %s: %s\n", k[0], k[1], strings.Join(paste[k], ", "))
	}
	return nil
}
