package app

import "syscall"

// getTermios is the ioctl that reads a terminal's settings: it fails on
// anything that isn't one.
const getTermios = syscall.TIOCGETA
