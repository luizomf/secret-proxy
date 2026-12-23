//go:build darwin || linux || freebsd || openbsd || netbsd || dragonfly

package app

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
)

// errLockBusy: another process held the lock for the whole wait.
var errLockBusy = errors.New("lock held by another process")

// lockFile takes an exclusive lock on path (made 0600 if missing), across
// processes, waiting until ctx ends (errLockBusy at its deadline). unlock
// releases it.
func lockFile(ctx context.Context, path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // G304: a lock file in the state dir, opened without following a link
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			var once sync.Once
			return func() { once.Do(func() { f.Close() }) }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, errLockBusy
			}
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
