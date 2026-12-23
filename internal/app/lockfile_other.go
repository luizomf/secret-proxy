//go:build !(darwin || linux || freebsd || openbsd || netbsd || dragonfly)

package app

import (
	"context"
	"errors"
)

var errLockBusy = errors.New("lock held by another process")

func lockFile(context.Context, string) (func(), error) {
	return nil, errors.New("file locks need Linux, macOS or a BSD")
}
