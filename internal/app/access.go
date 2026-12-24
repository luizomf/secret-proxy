package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luizomf/secret-proxy/internal/hostname"
)

// The access log: one JSON line per tunnel, per request inside an
// intercepted connection or over plain http://, and per refusal. It holds
// who (host or sandbox, and the host's program), where (host:port), the
// verdict, the status and the bytes; never a header, body, path or query,
// and reasons are fixed text, never an upstream's error message. Two exceptions, both a client's
// own: a request's check id (takeCheckID), 32 hex digits sent for its own
// line, and its program's file name (caller.go), cut to printable ASCII.
const (
	accessLogFile = "access.log"

	verdictPassthrough = "passthrough" // tunneled, or intercepted with nothing swapped
	verdictSwapped     = "swapped"     // a placeholder went out as the real value
	verdictBlocked     = "blocked"     // the proxy refused it
	verdictFailed      = "failed"      // the proxy tried and couldn't
)

// accessLogMax is the default size at which access.log becomes
// access.log.1, and accessLogKeep how many such older files stay (the
// oldest is dropped): by default the two together stay under twice it.
// A config's access_log changes both, per log.
var (
	accessLogMax  int64 = 10 << 20
	accessLogKeep       = 1
)

// LogRotation is a config's access_log: when a log file rotates and how
// many older files it keeps. Unset fields take the level above (a
// sandbox's, then the top-level one, then the defaults).
type LogRotation struct {
	MaxMB int  `json:"max_mb,omitzero"` // rotate at this many MiB
	Keep  *int `json:"keep,omitzero"`   // older files kept: .1 (newest) .. .N
}

// Bounds of access_log: a typo can't fill the disk or rotate on every
// line.
const (
	logMaxMBLimit = 1024
	logKeepLimit  = 20
)

func (r *LogRotation) validate(where string) error {
	if r == nil {
		return nil
	}
	if r.MaxMB < 0 || r.MaxMB > logMaxMBLimit {
		return fmt.Errorf("%saccess_log.max_mb: 1 to %d (0 or absent: the default)", where, logMaxMBLimit)
	}
	if r.Keep != nil && (*r.Keep < 0 || *r.Keep > logKeepLimit) {
		return fmt.Errorf("%saccess_log.keep: 0 to %d older files", where, logKeepLimit)
	}
	return nil
}

// rotationFor is the rotation of sandbox's log ("host": the host's):
// its own access_log, then the config's, then the defaults.
func (c *Config) rotationFor(sandbox string) (maxSize int64, keep int) {
	maxSize, keep = accessLogMax, accessLogKeep
	levels := []*LogRotation{c.AccessLog}
	if sb := c.sandboxEntry(sandbox); sb != nil {
		levels = append(levels, sb.AccessLog)
	}
	for _, r := range levels {
		if r == nil {
			continue
		}
		if r.MaxMB > 0 {
			maxSize = int64(r.MaxMB) << 20
		}
		if r.Keep != nil {
			keep = *r.Keep
		}
	}
	return maxSize, keep
}

type access struct {
	Time    time.Time `json:"time"`
	Sandbox string    `json:"sandbox"` // "host" for the host's listener
	// Program is the host program that called, by its file's name, or
	// "unknown": a hint (caller.go). None on a sandbox's line.
	Program string `json:"program,omitzero"`
	// PID is Program's process, only on the line of a TLS handshake the
	// client broke off: among several of one name, the one to restart.
	PID     int      `json:"pid,omitzero"`
	Method  string   `json:"method"`
	Host    string   `json:"host"` // host:port
	Verdict string   `json:"verdict"`
	Secrets []string `json:"secrets,omitzero"` // names swapped in
	// TLS is a database or broker relay's upstream TLS version ("1.2",
	// "1.3") on a session's open and close lines; none for a plain one.
	TLS    string `json:"tls,omitzero"`
	Reason string `json:"reason,omitzero"`
	Status int    `json:"status"`
	Up     int64  `json:"up"`   // bytes from the client
	Down   int64  `json:"down"` // bytes to the client
	MS     int64  `json:"ms"`
	// Event marks a tunnel's two lines: "open" when it starts (so one
	// cut short by a restart is still on record), "close" with its bytes.
	Event string `json:"event,omitzero"`
	// Check is the id a `check` or `doctor` request carried (takeCheckID):
	// the tool's own request, not a program's. CheckKeyless marks the one
	// it sends without the key, to see check_url refuse it (its 401 is
	// the expected answer, not a failure).
	Check        string `json:"check,omitzero"`
	CheckKeyless bool   `json:"check_keyless,omitzero"`

	start   time.Time
	caller  *caller // Program's lookup, for the host's
	wantPID bool    // the line names PID, too
	// bodySkip is why a body the request's bindings declare a field in
	// wasn't inspected: the answer says so (Proxy-Status).
	bodySkip string
}

// entry starts the line of a call to host:port; ctx is its connection's,
// which knows the program behind it.
func (p *Proxy) entry(ctx context.Context, sandbox, method, host, port string) *access {
	sandbox = sandboxLabel(sandbox)
	if !hostname.Valid(host) {
		host = "(invalid)" // whatever a client typed there stays out
	}
	if !validPort(port) {
		port = "0"
	}
	return &access{Sandbox: sandbox, Method: logMethod(method), Host: net.JoinHostPort(host, port), start: time.Now(), caller: callerOf(ctx)}
}

// sandboxLabel names a listener in the logs: the sandbox, or "host".
func sandboxLabel(name string) string {
	if name == "" {
		return "host"
	}
	return name
}

// validPort: a port in canonical decimal, 1-65535, as strconv.Itoa
// writes it. Ports are compared as written (in allow and deny entries,
// request targets, the logs), while the dial reads "0443" or "+443" as
// 443: any other spelling would step around a port-scoped deny.
func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && p == strconv.Itoa(n)
}

// logMethod keeps the logs to known methods: any other (the client
// chooses it, at any length) is OTHER.
func logMethod(m string) string {
	switch m {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "QUERY",
		"POSTGRES", "MYSQL", "REDIS", "MONGODB": // database relays (dbrelay.go)
		return m
	}
	return "OTHER"
}

// checkIDHeader carries the id of a check or doctor request (probeWith in
// commands.go). A proxy that decrypts the request takes it off before
// anything else reads it, so it doesn't go upstream (check_url's host is
// bound, so decrypted; a tunnel can't strip it, and the value is random),
// and writes it into that request's access line: check finds its own line by
// it, never by host, status and time, which another request to that host
// could match. It travels on the request side and the proxy writes the
// line, so no upstream can forge it.
const checkIDHeader = "Secret-Proxy-Check"

// newCheckID is a fresh id for one check request: 128 random bits.
func newCheckID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// checkKeyless follows the id of check's request without the key.
const checkKeyless = ";keyless"

// takeCheckID removes the check id header from h and returns its value
// when it has the shape newCheckID gives (32 lowercase hex digits, then
// maybe checkKeyless), "" otherwise: a client's other text stays out of
// the log.
func takeCheckID(h http.Header) (id string, keyless bool) {
	v := h.Values(checkIDHeader)
	h.Del(checkIDHeader)
	if len(v) != 1 {
		return "", false
	}
	id, keyless = strings.CutSuffix(v[0], checkKeyless)
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		return "", false
	}
	return id, keyless
}

func (a *access) done(verdict string, status int, reason string) *access {
	a.Verdict, a.Status, a.Reason = verdict, status, reason
	return a
}

// reasonCutOff marks a forwarded request whose response stopped
// mid-stream (the client or the upstream went away); reasonPanic one
// whose handler panicked otherwise (a bug; net/http logs the panic).
// Verdict and status are what the request had got to.
const (
	reasonCutOff = "response cut off"
	reasonPanic  = "proxy error mid-request"
)

// stopped sets reason (from forward) unless the line has one already.
func (a *access) stopped(reason string) *access {
	if reason != "" && a.Reason == "" {
		a.Reason = reason
	}
	return a
}

// result sets the verdict of a forwarded request from its outcome.
func (a *access) result(status int, upErr error) *access {
	var b *blocked
	switch {
	case errors.As(upErr, &b):
		return a.done(verdictBlocked, status, b.reason)
	case upErr != nil:
		return a.done(verdictFailed, status, classify(upErr, false).reason)
	case len(a.Secrets) > 0:
		return a.done(verdictSwapped, status, "")
	}
	return a.done(verdictPassthrough, status, "")
}

// accessLog appends lines to STATE/access.log for the host's clients and
// STATE/access-NAME.log for each sandbox (mode 600), each rotated on its
// own (rotationFor): a busy sandbox can't push the host's or another
// sandbox's lines out. A write error is reported once per file.
type accessLog struct {
	dir     string
	log     *slog.Logger
	mu      sync.Mutex
	files   map[string]*logFile
	held    atomic.Int64 // lines waiting for their program's name
	cfg     *Config      // for rotation; nil: the defaults
	stopped bool         // by stop: later lines are dropped, no file reopened
	broken  limiter      // panics in writing a line
}

// setConfig makes the next writes rotate as cfg says.
func (l *accessLog) setConfig(cfg *Config) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.cfg = cfg
	l.mu.Unlock()
}

type logFile struct {
	path    string
	sandbox string
	f       *os.File
	size    int64
	failed  bool
	refused limiter        // blocked and failed lines
	opened  func(*os.File) // if set, called on each (re)open
}

// A file takes at most refusedMax blocked or failed lines per
// refusedWindow; past that it counts them and writes one line saying how
// many it left out. A sandbox hammering refused targets can't roll its own
// log in seconds (and others never could: they have their own files).
var (
	refusedMax    = 100
	refusedWindow = 10 * time.Second
)

// limiter allows max events per window and counts the rest.
type limiter struct {
	mu      sync.Mutex
	start   time.Time
	n       int
	dropped int
}

// drain returns, once, how many a window that has ended left out.
func (l *limiter) drain(now time.Time, window time.Duration) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dropped == 0 || now.Sub(l.start) < window {
		return 0
	}
	d := l.dropped
	l.start, l.n, l.dropped = now, 0, 0
	return d
}

// allowN reports whether one more event fits in the window, and how many
// the window that just ended left out.
func (l *limiter) allowN(now time.Time, maxN int, window time.Duration) (ok bool, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= window {
		dropped = l.dropped
		l.start, l.n, l.dropped = now, 0, 0
	}
	if l.n >= maxN {
		l.dropped++
		return false, dropped
	}
	l.n++
	return true, dropped
}

func newAccessLog(dir string, log *slog.Logger) *accessLog {
	return &accessLog{dir: dir, log: log, files: map[string]*logFile{}}
}

// accessFile is the file holding sandbox's lines ("host": the host's).
// Sandbox names are plain (IsSandboxName), so they make safe file names.
func accessFile(dir, sandbox string) string {
	if sandbox == "host" {
		return filepath.Join(dir, accessLogFile)
	}
	return filepath.Join(dir, "access-"+sandbox+".log")
}

// write logs a as it is now. A host program's line may reach the file a
// moment later, once the program's name is known (caller.go).
func (l *accessLog) write(a *access) {
	if l == nil {
		return
	}
	a.Time = time.Now().UTC()
	a.MS = time.Since(a.start).Milliseconds()
	if a.Sandbox != "host" {
		l.put(a)
		return
	}
	line := *a // the caller of write goes on with a
	l.held.Add(1)
	a.caller.whenKnown(func(program string, pid int) {
		defer l.held.Add(-1)
		line.Program = program
		if line.wantPID {
			line.PID = pid
		}
		l.put(&line)
	})
}

// recovered, deferred by put, stops a panic in writing a line, any line: a
// bug there costs the line, never the call or (where nothing above recovers)
// the proxy, and says so in the proxy's log, at most once a minute.
func (l *accessLog) recovered() {
	v := recover()
	if v == nil {
		return
	}
	if ok, more := l.broken.allowN(time.Now(), 1, time.Minute); ok {
		l.log.Error("access log panic: a line is lost", "panic", clip(fmt.Sprint(v)), "more_since_last", more, "stack", string(debug.Stack()))
	}
}

// put appends a's line to its file.
func (l *accessLog) put(a *access) {
	defer l.recovered() // first, so it runs last, l.mu free
	b, err := json.Marshal(a)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopped {
		return
	}
	lf := l.files[a.Sandbox]
	if lf == nil {
		lf = &logFile{path: accessFile(l.dir, a.Sandbox), sandbox: a.Sandbox}
		l.files[a.Sandbox] = lf
	}
	ok, dropped := true, lf.refused.drain(a.Time, refusedWindow)
	if a.Verdict == verdictBlocked || a.Verdict == verdictFailed {
		var d int
		ok, d = lf.refused.allowN(a.Time, refusedMax, refusedWindow)
		dropped += d
	}
	if dropped > 0 {
		sum, err := json.Marshal(&access{
			Time: a.Time, Sandbox: a.Sandbox, Method: "-", Host: "-", Verdict: verdictBlocked, Event: "dropped",
			Reason: fmt.Sprintf("%d refused or failed lines not logged (more than %d in %v)", dropped, refusedMax, refusedWindow),
		})
		if err == nil { // the same Time as a's line, which marshaled
			l.writeTo(lf, append(sum, '\n'))
		}
	}
	if ok {
		l.writeTo(lf, b)
	}
}

// rotation is lf's sandbox's rotation under the current config; l.mu held.
func (l *accessLog) rotation(sandbox string) (int64, int) {
	if l.cfg == nil {
		return accessLogMax, accessLogKeep
	}
	return l.cfg.rotationFor(sandbox)
}

func (l *accessLog) writeTo(lf *logFile, b []byte) {
	maxSize, keep := l.rotation(lf.sandbox)
	if err := lf.write(b, maxSize, keep); err != nil && !lf.failed {
		lf.failed = true
		l.log.Error("access log write failed", "path", lf.path, "err", err.Error())
	}
}

// open opens lf's file for appending (mode 600) and notes its size.
func (lf *logFile) open() error {
	f, err := os.OpenFile(lf.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	lf.f, lf.size = f, fi.Size()
	if lf.opened != nil {
		lf.opened(f)
	}
	return nil
}

func (lf *logFile) write(b []byte, maxSize int64, keep int) error {
	if lf.f == nil {
		if err := lf.open(); err != nil {
			return err
		}
	}
	if lf.size > 0 && lf.size+int64(len(b)) > maxSize {
		lf.f.Close()
		lf.f = nil
		if err := rotate(lf.path, keep); err != nil {
			return err
		}
		return lf.write(b, maxSize, keep)
	}
	n, err := lf.f.Write(b)
	lf.size += int64(n)
	return err
}

// rotate shifts path.1 .. path.(keep-1) up by one, makes path path.1,
// and removes older files past keep (left by a larger keep before).
// With keep 0, path is removed: the log starts over.
func rotate(path string, keep int) error {
	for i := keep - 1; i >= 1; i-- {
		err := os.Rename(rotated(path, i), rotated(path, i+1))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var err error
	if keep == 0 {
		err = os.Remove(path)
	} else {
		err = os.Rename(path, rotated(path, 1))
	}
	if err != nil {
		return err
	}
	for i := keep + 1; ; i++ {
		if err := os.Remove(rotated(path, i)); err != nil {
			return nil //nolint:nilerr // the first gap ends the old files; the rotation itself is done
		}
	}
}

// rotated is the name of path's i-th older file.
func rotated(path string, i int) string { return path + "." + strconv.Itoa(i) }

// heldWait is the longest stop waits for held lines: twice callerWait, so
// one held to the very end is still written.
const heldWait = 2 * callerWait

// stop closes the files for good, the held lines written: a line written later is dropped
// (shutdown). close alone lets the next line reopen its file.
func (l *accessLog) stop() {
	if l == nil {
		return
	}
	for end := time.Now().Add(heldWait); l.held.Load() > 0 && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	l.mu.Lock()
	l.stopped = true
	l.mu.Unlock()
	l.close()
}

func (l *accessLog) close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, lf := range l.files {
		if lf.f != nil {
			lf.f.Close()
			lf.f = nil
		}
	}
}

// countWriter counts the body bytes sent to the client.
type countWriter struct {
	http.ResponseWriter
	n int64
}

func (w *countWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (w *countWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// countReader counts the body bytes the client sent. Atomic: the
// transport's write loop may still be reading the body when an aborted
// handler logs the count.
type countReader struct {
	io.ReadCloser
	n *atomic.Int64
}

func (r *countReader) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	r.n.Add(int64(n))
	return n, err
}
