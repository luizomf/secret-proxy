package app

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
)

const watchUsage = `usage: secret-proxy watch [-sandbox NAME] [-verdict V] [-since D]

A live screen of the access logs, to leave open in a terminal pane: which
host was called, with which key (its name, never its value), how it went
and how long it took. q or Ctrl+C leaves (Ctrl+Z does nothing).

  ●  a key went out     ○  read by the proxy, no key in it
  ┄  tunnel, unread     !  failed     ✗  refused by the proxy

The same call again within a minute stays one row, with a count (×N). A
sandbox's calls read "NAME > host"; your own programs' "(program) host",
the program's file name: a hint, "unknown" when it left too soon to tell.
  -sandbox   a sandbox's name, or "host" for the host's own clients
  -verdict   passthrough, swapped, blocked or failed
  -since     how far back the first screen looks (default 1h)

Piped, it prints the last 50 lines, then each new one, plain. It only
reads the access logs, which hold no path, query, header or body, and it
hides the part of a host name that looks like an id or a token ([id]);
'secret-proxy log' shows the name whole.`

// watchTail is how much of each log file's end the first screen reads: a
// few thousand calls, whatever size the file may grow to.
const watchTail = 1 << 20

// Watch shows the access logs live on out; warnings go to errOut.
func Watch(state string, args []string, out, errOut io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer stop()
	return runWatchCtx(ctx, state, args, out, errOut)
}

func runWatchCtx(ctx context.Context, state string, args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	o := logOpts{state: state, out: out, errOut: errOut}
	fs.StringVar(&o.verdict, "verdict", "", "")
	fs.StringVar(&o.sandbox, "sandbox", "", "")
	fs.StringVar(&o.sinceText, "since", "1h", "")
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(out, watchUsage)
		return nil
	} else if err != nil || len(pos) > 0 {
		return cli.UsageError{Cmd: "watch", Msg: "watch: bad arguments"}
	}
	if err := settleLogOpts(&o); err != nil {
		return err
	}
	f, ok := out.(*os.File)
	if !ok || !isTerminal(f) || os.Getenv("TERM") == "dumb" {
		return watchPlain(ctx, o)
	}
	o.color = os.Getenv("NO_COLOR") == ""
	return watchTerminal(ctx, o, f)
}

// watchTerminal runs the screen on terminal f and puts it back as it was.
func watchTerminal(ctx context.Context, o logOpts, f *os.File) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if isTerminal(os.Stdin) {
		// Keys typed over the screen would show on it, and q wait for Enter.
		if err := sttyEcho(false); err == nil {
			defer sttyEcho(true) //nolint:errcheck // leaving anyway; the call worked at the start
			go func() {
				keys := bufio.NewReader(os.Stdin)
				for {
					switch k, err := keys.ReadByte(); {
					case err != nil:
						return
					case k == 'q':
						cancel()
						return
					}
				}
			}()
		}
	}
	resized, stop := notifyResize()
	defer stop()
	// The alternate screen, no cursor, no wrap; and back.
	if _, err := io.WriteString(f, "\x1b[?1049h\x1b[?25l\x1b[?7l"); err != nil {
		return err
	}
	defer io.WriteString(f, "\x1b[?7h\x1b[?25h\x1b[?1049l") //nolint:errcheck // leaving: a terminal that is gone needs no restoring
	return watchScreen(ctx, o, f, func() (int, int) { return terminalSize(f) }, resized)
}

// watchScreen redraws only when a line came, the size changed or the
// minute did (the chart moves), and then only the rows that differ.
func watchScreen(ctx context.Context, o logOpts, out io.Writer, size func() (w, h int), resized <-chan os.Signal) error {
	tails, recs, from := watchStart(o)
	defer closeTails(tails)
	m := &watchModel{from: from}
	var shown []string
	shownW, shownH := 0, 0
	draw := func() error {
		w, h := size()
		lines := m.render(w, h, logNow(), o.color)
		var b strings.Builder
		if w != shownW || h != shownH {
			b.WriteString("\x1b[2J")
			shown, shownW, shownH = nil, w, h
		}
		for i := range max(len(lines), len(shown)) {
			now, was := "", ""
			if i < len(lines) {
				now = lines[i]
			}
			if i < len(shown) {
				was = shown[i]
			}
			if now != was {
				// Erased before, not after: past the last column an
				// erase takes that column's character.
				fmt.Fprintf(&b, "\x1b[%d;1H\x1b[K%s", i+1, now)
			}
		}
		shown = lines
		if b.Len() == 0 {
			return nil
		}
		_, err := io.WriteString(out, b.String())
		return err
	}
	tick := time.NewTicker(followPoll)
	defer tick.Stop()
	for first := true; ; first = false {
		for _, t := range tails {
			m.bad += t.bad
			t.bad = 0
		}
		minute := logNow().Unix() / 60
		if len(recs) > 0 || first || minute != m.drawn {
			m.add(recs)
			m.drawn = minute
			if err := draw(); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-resized:
			recs = nil
			if err := draw(); err != nil {
				return err
			}
		case <-tick.C:
			recs = pollTails(tails, o)
		}
	}
}

// watchPlain prints one line per call, without color or cursor moves.
func watchPlain(ctx context.Context, o logOpts) error {
	tails, recs, _ := watchStart(o)
	defer closeTails(tails)
	recs = lastN(recs, 50)
	tick := time.NewTicker(followPoll)
	defer tick.Stop()
	for {
		for _, t := range tails {
			t.reportBad(o.errOut)
		}
		for _, r := range recs {
			if _, err := fmt.Fprintln(o.out, watchPlainLine(r.a)); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			recs = pollTails(tails, o)
		}
	}
}

// watchStart opens every log near its end and returns the recent lines
// that match, with the time from which none is missing: -since ago, or
// later when what was read doesn't go back that far.
func watchStart(o logOpts) (tails map[string]*tail, recs []record, from time.Time) {
	tails = map[string]*tail{}
	if o.since > 0 {
		from = logNow().Add(-o.since)
	}
	all := o // the filters come last: how far the lines go back is every line's
	all.verdict, all.since = "", 0
	for _, base := range logBases(o.state, o.sandbox) {
		t := &tail{path: base}
		tails[base] = t
		more := t.openLast(watchTail)
		var was os.FileInfo
		if t.f != nil {
			was, _ = t.f.Stat()
		}
		got := t.read(all)
		if !more && (len(got) == 0 || got[0].a.Time.After(from)) {
			var older []record
			older, more = readOlder(base, was, all)
			got = append(older, got...)
		}
		if more && len(got) > 0 && got[0].a.Time.After(from) {
			from = got[0].a.Time
		}
		recs = append(recs, got...)
	}
	recs = slices.DeleteFunc(recs, func(r record) bool { return r.a.Time.Before(from) || !o.keep(r.a) })
	slices.SortStableFunc(recs, func(x, y record) int { return x.a.Time.Compare(y.a.Time) })
	return tails, recs, from
}

// readOlder reads the end of base's newest older file, for a log that
// rotated a moment ago; more says there are lines before those. was is the
// file already read as base: when a rotation just made it the older one,
// it isn't read twice.
func readOlder(base string, was os.FileInfo, o logOpts) (recs []record, more bool) {
	t := &tail{path: rotated(base, 1)}
	more = t.openLast(watchTail)
	defer t.close()
	if t.f == nil {
		return nil, false
	}
	if fi, err := t.f.Stat(); err != nil || was != nil && os.SameFile(fi, was) {
		return nil, true
	}
	recs = t.drain(o)
	_, err := os.Stat(rotated(base, 2))
	return recs, more || err == nil
}

func closeTails(tails map[string]*tail) {
	for _, t := range tails {
		t.close()
	}
}

// openLast opens t.path at the first whole line of its last n bytes; cut
// says there was more before it.
func (t *tail) openLast(n int64) (cut bool) {
	t.open(true)
	if t.off <= n {
		t.off = 0
		return false
	}
	part, _ := bufio.NewReader(io.NewSectionReader(t.f, t.off-n, n)).ReadBytes('\n')
	t.off += int64(len(part)) - n
	return true
}

// watchKind is what happened to a call, as watch tells them apart.
type watchKind int

const (
	kindKey watchKind = iota
	kindNoKey
	kindTunnel
	kindFailed
	kindBlocked
	watchKinds
)

// watchLooks is each kind's mark, name and color. The marks differ, so
// the screen reads the same without color.
var watchLooks = [watchKinds]struct{ mark, name, sgr string }{
	kindKey:     {"●", "key", "32"},
	kindNoKey:   {"○", "no key", "36"},
	kindTunnel:  {"┄", "tunnel", "2"},
	kindFailed:  {"!", "failed", "33"},
	kindBlocked: {"✗", "blocked", "31"},
}

func kindOf(a access) watchKind {
	switch {
	case a.Verdict == verdictBlocked:
		return kindBlocked
	case a.Verdict == verdictFailed:
		return kindFailed
	case a.Verdict == verdictSwapped:
		return kindKey
	case a.Method == http.MethodConnect:
		return kindTunnel
	}
	return kindNoKey
}
