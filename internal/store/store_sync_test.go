package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/luizomf/secret-proxy/internal/files"
)

// syncEvent is one fsync as recordSyncs saw it: what was synced, whether
// it was a directory, and what target held at that moment.
type syncEvent struct {
	path   string
	dir    bool
	data   string // a file's content when synced
	target string // target's content then ("" when missing)
}

// recordSyncs swaps the stores' syncer for one that records each sync
// against target.
func recordSyncs(t *testing.T, target string) *[]syncEvent {
	t.Helper()
	var evs []syncEvent
	orig := syncer
	t.Cleanup(func() { syncer = orig })
	syncer = files.Syncer{Sync: func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		ev := syncEvent{path: f.Name(), dir: fi.IsDir()}
		if !ev.dir {
			b, _ := os.ReadFile(f.Name())
			ev.data = string(b)
		}
		b, _ := os.ReadFile(target)
		ev.target = string(b)
		evs = append(evs, ev)
		return orig.File(f)
	}}
	return &evs
}

// checkDurable holds a write of want over old in target to what survives
// a power cut: the new bytes synced in a temp file while target still
// held old (before the rename), then target's directory synced once
// target held want (after the rename). Remove or reorder any sync and
// this fails; atomicity alone (the SIGKILL loop) can't tell.
func checkDurable(t *testing.T, evs []syncEvent, target, old, want string) {
	t.Helper()
	fileSynced, dirSynced := -1, -1
	for i, ev := range evs {
		switch {
		case !ev.dir && ev.data == want && ev.target == old && ev.path != target:
			if fileSynced < 0 {
				fileSynced = i
			}
		case ev.dir && filepath.Clean(ev.path) == filepath.Dir(target) && ev.target == want:
			dirSynced = i
		}
	}
	if fileSynced < 0 {
		t.Errorf("the new bytes were never synced in a temp file before the rename: %+v", evs)
	}
	if dirSynced < 0 || dirSynced < fileSynced {
		t.Errorf("the directory wasn't synced after the rename: %+v", evs)
	}
}

func TestWriteFileAtomicSyncs(t *testing.T) {
	target := filepath.Join(t.TempDir(), "KC_USER")
	if err := os.WriteFile(target, []byte("old-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	evs := recordSyncs(t, target)
	if err := syncer.WriteAtomic(target, []byte("rotated-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkDurable(t, *evs, target, "old-value", "rotated-value")
}

// The dir store's Set is the path a rotated refresh token takes.
func TestDirStoreSetSyncs(t *testing.T) {
	d := DirStore{Dir: t.TempDir()}
	if err := d.Set("KC_RT", "old-value"); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(d.Dir, "KC_RT")
	evs := recordSyncs(t, target)
	if err := d.Set("KC_RT", "rotated-value"); err != nil {
		t.Fatal(err)
	}
	checkDurable(t, *evs, target, "old-value", "rotated-value")
}

// systemd-creds writes the encrypted file itself; the proxy syncs it and
// the directory around the rename. A fake systemd-creds "encrypts" by
// copying stdin, so the content is the value.
func TestSystemdCredsSetSyncs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for systemd-creds")
	}
	fake := filepath.Join(t.TempDir(), "systemd-creds")
	// argv: --user encrypt --name=ID - OUT
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ncat > \"$5\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := systemdCreds
	systemdCreds = fake
	t.Cleanup(func() { systemdCreds = orig })
	cs := SystemdCredsStore{Dir: t.TempDir()}
	if err := cs.Set("KC_RT", "old-value"); err != nil {
		t.Fatal(err)
	}
	target := cs.File("KC_RT")
	evs := recordSyncs(t, target)
	if err := cs.Set("KC_RT", "rotated-value"); err != nil {
		t.Fatal(err)
	}
	checkDurable(t, *evs, target, "old-value", "rotated-value")
}

// A failing sync fails the write (a failed file sync leaves the old
// value; a failed directory sync comes after the rename): the proxy then
// keeps a rotated value in memory and retries, never logs it stored.
func TestStoreSyncErrorFailsWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script stands in for systemd-creds")
	}
	fake := filepath.Join(t.TempDir(), "systemd-creds")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ncat > \"$5\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := systemdCreds
	systemdCreds = fake
	t.Cleanup(func() { systemdCreds = orig })
	for _, st := range []Store{DirStore{Dir: t.TempDir()}, SystemdCredsStore{Dir: t.TempDir(), Decrypt: func(file, _ string) (string, error) {
		b, err := os.ReadFile(file)
		return string(b), err
	}}} {
		if err := st.Set("KC_RT", "old-value"); err != nil {
			t.Fatal(err)
		}
		for _, failDir := range []bool{false, true} {
			prev := syncer
			syncer = files.Syncer{Sync: func(f *os.File) error {
				if fi, err := f.Stat(); err == nil && fi.IsDir() == failDir {
					return errors.New("EIO")
				}
				return prev.File(f)
			}}
			err := st.Set("KC_RT", "rotated-value")
			syncer = prev
			if err == nil {
				t.Errorf("%T: a failed sync (dir %v) still reported the write done", st, failDir)
			}
			if !failDir {
				if v, _ := st.Get("KC_RT"); v != "old-value" {
					t.Errorf("%T: a write whose file sync failed replaced the value", st)
				}
			}
			if err := st.Set("KC_RT", "old-value"); err != nil {
				t.Fatal(err)
			}
		}
	}
}
