package app

import "syscall"

// dupStd makes fd 1 and 2 copies of fd (the old ones are closed).
func dupStd(fd int) {
	_ = syscall.Dup2(fd, 1) // best effort, as redirectStd says
	_ = syscall.Dup2(fd, 2)
}
