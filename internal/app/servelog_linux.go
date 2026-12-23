package app

import "syscall"

// dupStd makes fd 1 and 2 copies of fd (the old ones are closed).
func dupStd(fd int) {
	_ = syscall.Dup3(fd, 1, 0) // best effort, as redirectStd says
	_ = syscall.Dup3(fd, 2, 0)
}
