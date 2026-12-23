package relay

import (
	"bytes"
	"os"
	"sync"
	"testing"
)

// syncBuffer is a log the relay writes while a test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// must fails the test where a fixture step (a mode or a file written)
// went wrong, rather than later and somewhere less telling.
func must(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}

// shortDir is a temp dir short enough for a Unix socket path (macOS caps
// it near 104 bytes; t.TempDir() can be longer).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "sp") //nolint:usetesting // t.TempDir's path is the one too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}
