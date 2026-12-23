//go:build !linux && !darwin

package app

import (
	"errors"
	"time"
)

func setUserTimeout(fd uintptr, d time.Duration) error { return nil }

func userTimeout(fd uintptr) (time.Duration, error) {
	return 0, errors.New("no user timeout on this system")
}
