package app

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// unixPeer is the user and process on the other end of a Unix socket, as
// the kernel recorded them when it connected (LOCAL_PEERCRED and
// LOCAL_PEERPID): nothing the peer says counts.
func unixPeer(c net.Conn) (uid, pid int, err error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1, -1, errors.New("not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, -1, err
	}
	uid, pid = -1, -1
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil {
			serr = e
			return
		}
		if cred.Version != xucredVersion {
			serr = errors.New("unknown xucred version")
			return
		}
		uid = int(cred.Uid)
		if p, e := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID); e == nil {
			pid = p
		}
	}); err != nil {
		return -1, -1, err
	}
	if serr != nil {
		return -1, -1, serr
	}
	return uid, pid, nil
}

// xucredVersion is XUCRED_VERSION from <sys/ucred.h>, which x/sys lacks.
const xucredVersion = 0
