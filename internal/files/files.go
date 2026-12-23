// Package files writes files so a crash never leaves half of one
// (write to a temp file, sync, rename, sync the folder), and expands ~ in
// configured paths.
package files

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Syncer writes and flushes files to disk through Sync, (*os.File).Sync
// when nil. The zero value is what WriteAtomic and SyncDir use; a package
// that tests its own writes' durability passes one that records or fails
// each sync (store's tests do).
type Syncer struct{ Sync func(*os.File) error }

// WriteAtomic replaces path with data, whole or not at all.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	return Syncer{}.WriteAtomic(path, data, mode)
}

// SyncDir flushes a directory's entries (a rename into it) to disk.
func SyncDir(dir string) error { return Syncer{}.SyncDir(dir) }

// File flushes f, a file or directory, to disk.
func (s Syncer) File(f *os.File) error {
	if s.Sync == nil {
		return f.Sync()
	}
	return s.Sync(f)
}

// WriteAtomic replaces path with data, whole or not at all.
func (s Syncer) WriteAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	// On disk before the rename, and the rename on disk before returning:
	// a crash or power cut leaves the old file or the new one, whole. (A
	// rotated refresh token written here may be the only live copy.)
	if err := s.File(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return s.SyncDir(filepath.Dir(path))
}

// SyncDir flushes a directory's entries (a rename into it) to disk.
func (s Syncer) SyncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // G304: the caller's own directory, opened to fsync it
	if err != nil {
		return err
	}
	defer d.Close()
	if err := s.File(d); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err // some filesystems can't sync a directory; the rename stands
	}
	return nil
}

// ExpandHome expands a configured path: a leading ~/ to the home dir,
// else any $VARIABLE.
func ExpandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		h, _ := os.UserHomeDir()
		return filepath.Join(h, rest)
	}
	return os.ExpandEnv(p)
}
