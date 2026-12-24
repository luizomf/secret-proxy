//go:build !darwin && !linux

package app

import "os"

// terminalSize: not asked here.
func terminalSize(*os.File) (w, h int) { return 80, 24 }

// notifyResize never sends here.
func notifyResize() (resized <-chan os.Signal, stop func()) { return nil, func() {} }
