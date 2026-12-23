package capture

import (
	"io/fs"
	"testing"
)

// noConfig is a proxyListen for tests: no user has a config, so capture
// takes the default proxy address.
func noConfig(string) (string, error) { return "", fs.ErrNotExist }

// must fails the test where a fixture step (a file written, a link made)
// went wrong, rather than later and somewhere less telling.
func must(tb testing.TB, err error) {
	tb.Helper()
	if err != nil {
		tb.Fatal(err)
	}
}
