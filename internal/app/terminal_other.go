//go:build !darwin && !linux

package app

import "os"

// isTerminal: a character device (no termios ioctl here).
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
