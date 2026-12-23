package app

import (
	"os"
	"sync"
)

// serve -log FILE: the proxy's own log goes to FILE, rotated like the
// access log (FILE.1 is the older one), instead of to stderr. For
// macOS, where launchd appends stderr to a file it never rotates;
// journald caps its own on Linux.
//
// stdout and stderr follow the current file too, so a panic's trace and
// serve's last error land in it, and the handle launchd opened on the
// file is let go: nothing keeps writing to a rotated-away file.
var (
	serveLogMax  int64 = 10 << 20
	serveLogKeep       = 1
)

type serveLog struct {
	mu sync.Mutex
	lf logFile
}

// openServeLog opens path for appending (mode 600) and points stdout
// and stderr at it.
func openServeLog(path string) (*serveLog, error) {
	l := &serveLog{lf: logFile{path: path, opened: redirectStd}}
	if err := l.lf.open(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *serveLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.lf.write(b, serveLogMax, serveLogKeep); err != nil {
		return 0, err
	}
	return len(b), nil
}

// redirectStd points stdout and stderr at f (dupStd: per OS). Best
// effort: the log itself works without it.
func redirectStd(f *os.File) {
	dupStd(int(f.Fd()))
}
