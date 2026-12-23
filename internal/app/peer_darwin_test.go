package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// The macOS catcher's token: what the supervisor writes, the proxy
// takes; anything another user could have planted, it doesn't.
func TestCatcherToken(t *testing.T) {
	dir := t.TempDir()
	must(t, os.Chmod(dir, 0o755))
	path := filepath.Join(dir, "proxy-token")
	tok, err := capture.WriteTokenAt(path, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	me := os.Getuid()
	if !catcherTokenAt(path, me, tok) {
		t.Fatal("the token written was refused")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o400 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	for name, got := range map[string]string{"wrong": tok[:len(tok)-1] + "x", "short": tok[:8], "empty": ""} {
		if catcherTokenAt(path, me, got) {
			t.Errorf("%s token taken", name)
		}
	}
	if catcherTokenAt(path, 0, tok) && me != 0 {
		t.Error("a folder root doesn't own was trusted")
	}
	must(t, os.Chmod(dir, 0o775))
	if catcherTokenAt(path, me, tok) {
		t.Error("a folder others may write was trusted")
	}
	must(t, os.Chmod(dir, 0o755))
	must(t, os.Chmod(path, 0o440))
	if catcherTokenAt(path, me, tok) {
		t.Error("a file others may read was trusted")
	}
	must(t, os.Chmod(path, 0o400))
	link := filepath.Join(dir, "link")
	must(t, os.Symlink(path, link))
	if catcherTokenAt(link, me, tok) {
		t.Error("a symlink was followed")
	}
	// A new start, a new token: the old one is done.
	tok2, err := capture.WriteTokenAt(path, os.Getuid())
	if err != nil || tok2 == tok || catcherTokenAt(path, me, tok) || !catcherTokenAt(path, me, tok2) {
		t.Errorf("rewrite: %v", err)
	}
}
