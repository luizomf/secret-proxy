//go:build darwin || linux

package app

import (
	"os"
	"syscall"
	"unsafe"
)

// isTerminal asks the kernel, as isatty does: a character device alone
// isn't one. /dev/null is a character device too (an agent's or docker
// exec's stdin); taken for a terminal, it sent add to a prompt nobody
// could answer.
func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(getTermios), uintptr(unsafe.Pointer(&t))) //nolint:gosec // G103: the termios ioctl takes a pointer
	return errno == 0
}
