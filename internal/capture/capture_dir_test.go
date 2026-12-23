//go:build unix

package capture

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// `capture try|on` under sudo keeps the caller's umask: with 077 the
// config directory came out 0700 and the catcher couldn't read its
// config. The directory gets 0755 however it starts (others can't
// write it either), and a system directory keeps its sticky bit.
func TestCaptureDirMode(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	base := t.TempDir()
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(base, "existing")
	sticky := filepath.Join(base, "sticky")
	loose := filepath.Join(base, "loose")
	for _, d := range []string{existing, sticky, loose} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(sticky, 0o700|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o777); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		dir  string
		want os.FileMode
	}{
		{filepath.Join(base, "new", "etc-secret-proxy"), 0o755},
		{existing, 0o755},
		{sticky, 0o755 | os.ModeSticky},
		{loose, 0o755},
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(existing, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureDir755(link); err == nil {
		t.Error("followed a symlink")
	}
	for _, tt := range tests {
		if err := ensureDir755(tt.dir); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(tt.dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode() &^ os.ModeDir; got != tt.want {
			t.Errorf("%s: mode %v, want %v", filepath.Base(tt.dir), got, tt.want)
		}
	}
}

// The catcher's config folder must be root's alone, through a link too
// (macOS's /etc), or `capture try|on` refuses and says how to fix it.
func TestCheckConfigDir(t *testing.T) {
	if err := checkConfigDir("/etc"); err != nil {
		t.Errorf("/etc: %v", err)
	}
	mine := t.TempDir()
	err := checkConfigDir(mine)
	if err == nil || !strings.Contains(err.Error(), "sudo chown -h root ") {
		t.Errorf("a folder of mine: %v", err)
	}
	if os.Getuid() != 0 && !strings.Contains(err.Error(), "sudo chown -h root "+mine+" ") {
		t.Errorf("the fix doesn't name the folder: %v", err)
	}
	// A link that root didn't make, even to a folder root owns.
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatal(err)
	}
	if err := checkConfigDir(link); err == nil {
		t.Error("a link in my folder passed")
	}
}
