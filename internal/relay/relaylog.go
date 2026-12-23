package relay

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Log is the log the relays share (gpg-relay, smtp-relay): one
// JSON line per use of a secret, written before the use (no line, no
// use), and one per refusal, at most RefusalsPerMin a minute so a
// sandbox can't fill the disk; the next line written says how many were
// dropped. Never the data signed, decrypted or sent.
type Log struct {
	Name    string // the sandbox, in every line
	W       io.Writer
	Now     func() time.Time
	PerMin  int // uses allowed a minute
	mu      sync.Mutex
	window  time.Time // start of the current minute of refusal lines
	refused int       // refusal lines written in it
	dropped int       // refusal lines dropped since the last one written
	useWin  time.Time // start of the current minute of uses
	uses    int       // uses in it
}

// Event is what a line says beyond its time and relay.
type Event struct {
	Event  string   `json:"event"`
	Key    string   `json:"key,omitempty"`    // gpg: the keygrip
	Secret string   `json:"secret,omitempty"` // smtp: the account's secret
	Server string   `json:"server,omitempty"` // smtp: host:port
	From   string   `json:"from,omitempty"`   // smtp: the envelope sender
	Rcpts  int      `json:"rcpts,omitempty"`  // smtp: recipients accepted
	To     []string `json:"to,omitempty"`     // smtp: their addresses
	Bytes  int64    `json:"bytes,omitempty"`  // smtp: message size
	Status int      `json:"status,omitempty"` // smtp: the server's last reply code
	Reason string   `json:"reason,omitempty"`
}

// OpenLog opens path for appending (mode 600), or stderr for "".
func OpenLog(path string) (io.Writer, func(), error) {
	if path == "" {
		return os.Stderr, func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // G304: the log file the user named
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}

// Slot takes one of the minute's uses, if any are left.
func (l *Log) Slot() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	if now.Sub(l.useWin) >= time.Minute {
		l.useWin, l.uses = now, 0
	}
	if l.uses >= l.PerMin {
		return false
	}
	l.uses++
	return true
}

// Refusal logs a refused request, within the minute's budget.
func (l *Log) Refusal(ev Event) {
	l.mu.Lock()
	now := l.Now()
	if now.Sub(l.window) >= time.Minute {
		l.window, l.refused = now, 0
	}
	if l.refused >= RefusalsPerMin {
		l.dropped++
		l.mu.Unlock()
		return
	}
	l.refused++
	l.mu.Unlock()
	if ev.Event == "" {
		ev.Event = "refused"
	}
	_ = l.Note(ev) // a refusal stands whether or not its line is written
}

// Note writes one line; an error means it wasn't written.
func (l *Log) Note(ev Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	line, err := json.Marshal(struct {
		Time  string `json:"time"`
		Relay string `json:"relay,omitempty"`
		Event
		Suppressed int `json:"suppressed,omitempty"`
	}{l.Now().UTC().Format(time.RFC3339Nano), l.Name, ev, l.dropped})
	if err != nil {
		return err
	}
	if _, err := l.W.Write(append(line, '\n')); err != nil {
		return err
	}
	l.dropped = 0
	return nil
}

// ownedByMe: fi's owner is this process's user.
func ownedByMe(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// ListenPrivateUnix listens on path with mode 600 from the first moment
// (umask), replacing only a socket nobody answers on. Its folder must
// be writable by its owner only, or someone else could swap the socket
// between the checks and the listen.
func ListenPrivateUnix(path string) (net.Listener, error) {
	if len(path) > 100 {
		return nil, fmt.Errorf("socket path %s is too long for a Unix socket", path)
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if dir.Mode().Perm()&0o022 != 0 || !ownedByMe(dir) {
		return nil, fmt.Errorf("%s is writable by others or not yours; put the socket in a folder only you can write", filepath.Dir(path))
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		c, err := net.DialTimeout("unix", path, time.Second) //nolint:noctx // no context here: a local liveness probe, bounded by its timeout
		if err == nil {
			c.Close()
			return nil, fmt.Errorf("%s is in use by another process", path)
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%s: can't tell whether another process serves it: %w", path, err)
		}
		os.Remove(path)
	}
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path) //nolint:noctx // no context here: a listen doesn't block, and the relay closes ln
	syscall.Umask(old)
	return ln, err
}

// RefusalsPerMin caps the refusal lines a relay logs a minute.
const RefusalsPerMin = 30

// warnStart logs one warning line per loosening flag a relay runs with
// (-any-data and the like): doctor can't see a relay's flags, so its log
// says. stderr, when not nil (the log is a file), hears them too. A
// warning that can't be written, to either, stops the start.
func warnStart(cmd string, warnings []string, note func(warning string) error, stderr io.Writer) error {
	for _, w := range warnings {
		if err := note(w); err != nil {
			return fmt.Errorf("%s: writing a start warning to the log: %w", cmd, err)
		}
		if stderr == nil {
			continue
		}
		if _, err := fmt.Fprintf(stderr, "%s: warning: %s\n", cmd, w); err != nil {
			return fmt.Errorf("%s: writing a start warning to stderr: %w", cmd, err)
		}
	}
	return nil
}
