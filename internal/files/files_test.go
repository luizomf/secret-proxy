package files

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The zero Syncer, what WriteAtomic and SyncDir use, really calls
// (*os.File).Sync: on a closed file that fails, where a no-op wouldn't.
func TestZeroSyncerSyncs(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "f")
	if err != nil {
		t.Fatal(err)
	}
	if err := (Syncer{}).File(f); err != nil {
		t.Fatalf("sync of an open file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := (Syncer{}).File(f); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("sync of a closed file: %v, want os.ErrClosed (was the sync skipped?)", err)
	}
}

// WriteAtomic syncs the new file before the rename puts it in place, then
// the folder, so a crash leaves the old file or the new one, whole.
func TestWriteAtomicSyncs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var synced []string
	s := Syncer{Sync: func(f *os.File) error {
		name := f.Name()
		if name != dir {
			// The file synced is the temp one, still beside the old file.
			if b, err := os.ReadFile(path); err != nil || string(b) != "old" {
				t.Errorf("at the file's sync, %s holds %q %v: renamed before the sync", path, b, err)
			}
			name = filepath.Base(name)
		}
		synced = append(synced, name)
		return nil
	}}
	if err := s.WriteAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(synced) != 2 || !strings.HasPrefix(synced[0], ".tmp-") || synced[1] != dir {
		t.Fatalf("synced %q, want the temp file and then %s", synced, dir)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "new" {
		t.Fatalf("%s: %q %v", path, b, err)
	}
}

// A failed sync fails the write and leaves the old file and no temp file.
func TestWriteAtomicSyncFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("disk full")
	s := Syncer{Sync: func(*os.File) error { return boom }}
	if err := s.WriteAtomic(path, []byte("new"), 0o600); !errors.Is(err, boom) {
		t.Fatalf("err %v, want the sync's", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "old" {
		t.Fatalf("%s: %q %v, want the old file", path, b, err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".tmp-*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

// A folder sync the filesystem can't do (EINVAL, ENOTSUP) is no failure:
// the rename stands. Any other error is.
func TestSyncDirErrors(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		err error
		ok  bool
	}{{syscall.EINVAL, true}, {syscall.ENOTSUP, true}, {syscall.EIO, false}} {
		err := Syncer{Sync: func(*os.File) error { return tc.err }}.SyncDir(dir)
		if (err == nil) != tc.ok {
			t.Errorf("sync error %v: SyncDir returned %v", tc.err, err)
		}
	}
}
