package app

import (
	"syscall"
	"time"
)

// TCP_RXT_CONNDROPTIME: seconds of retransmitting before the connection
// is dropped.
func setUserTimeout(fd uintptr, d time.Duration) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_RXT_CONNDROPTIME, int(d.Seconds()))
}

func userTimeout(fd uintptr) (time.Duration, error) {
	v, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_RXT_CONNDROPTIME)
	return time.Duration(v) * time.Second, err
}
