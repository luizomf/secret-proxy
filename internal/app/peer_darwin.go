package app

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"github.com/luizomf/secret-proxy/internal/capture"
	"github.com/luizomf/secret-proxy/internal/files"
)

// The macOS half of peer checks (peer.go). macOS shows the kernel's
// socket list (net.inet.tcp.pcblist64) only to root and Apple's own
// tools, and a process's descriptors only to its own user and root. So
// the proxy, under its user, looks for the client's socket among its
// own user's processes (libproc, as lsof does): found, the peer is that
// user; not found, it is someone else, whose UID stays unknown
// (errPeerHidden).

// proc_info(2) calls and flavours, from <sys/proc_info.h>.
const (
	procInfoListPids   = 1        // PROC_INFO_CALL_LISTPIDS
	procInfoPidInfo    = 2        // PROC_INFO_CALL_PIDINFO
	procInfoPidFdInfo  = 3        // PROC_INFO_CALL_PIDFDINFO
	procUIDOnly        = 4        // PROC_UID_ONLY
	procPidListFds     = 1        // PROC_PIDLISTFDS
	procPidPathInfo    = 11       // PROC_PIDPATHINFO
	procPidPathMax     = 4 * 1024 // PROC_PIDPATHINFO_MAXSIZE
	procPidFdSocket    = 3        // PROC_PIDFDSOCKETINFO
	proxFdTypeSocket   = 2        // PROX_FDTYPE_SOCKET
	sockInfoTCP        = 2        // SOCKINFO_TCP
	iniIPv4, iniIPv6   = 1, 2
	socketFdInfoLen    = 792 // struct socket_fdinfo
	sfiOffKind         = 256 // psi.soi_kind
	sfiOffFport        = 264 // psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport
	sfiOffLport        = 268 // ...insi_lport
	sfiOffVflag        = 288 // ...insi_vflag
	sfiOffFaddr        = 296 // ...insi_faddr (16 bytes; IPv4 in the last 4)
	sfiOffLaddr        = 312 // ...insi_laddr
	procFdInfoLen      = 8   // struct proc_fdinfo
	peerScanBufInitial = 16 << 10
)

// The offsets come from clang on the macOS SDK (offsetof, the same on
// arm64 and x86_64); TestPeerUIDSelf proves them against a real socket.

func procInfo(call, pid, flavor int, arg uint64, buf []byte) (int, error) {
	var p unsafe.Pointer
	if len(buf) > 0 {
		p = unsafe.Pointer(&buf[0]) //nolint:gosec // G103: proc_pidinfo takes a buffer pointer
	}
	r, _, e := syscall.Syscall6(syscall.SYS_PROC_INFO, uintptr(call), uintptr(pid), uintptr(flavor), uintptr(arg), uintptr(p), uintptr(len(buf)))
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

// peerUID is this user's UID when one of its processes holds the client
// side of the connection (local address client, remote server), and
// errPeerHidden otherwise.
func peerUID(client, server netip.AddrPort) (int, error) {
	if _, err := socketPID(clientSocket{local: client, remote: server}); err != nil {
		return -1, err
	}
	return os.Getuid(), nil
}

// socketPID is the process of this user that holds the TCP socket c,
// errPeerHidden when none does.
func socketPID(c clientSocket) (int, error) {
	buf := make([]byte, peerScanBufInitial)
	var n int
	for {
		var err error
		if n, err = procInfo(procInfoListPids, procUIDOnly, os.Getuid(), 0, buf); err != nil {
			return -1, fmt.Errorf("listing this user's processes: %w", err)
		}
		if n < len(buf) {
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	pids := make([]int32, 0, n/4)
	for i := 0; i+4 <= n; i += 4 {
		if p := int32(binary.NativeEndian.Uint32(buf[i:])); p > 0 { //nolint:gosec // G115: the kernel's pid_t, bit for bit
			pids = append(pids, p)
		}
	}
	// The newest first, as the kernel lists them: a client is mostly a
	// process that just started (curl, git) or one that keeps going.
	fds := make([]byte, peerScanBufInitial)
	si := make([]byte, socketFdInfoLen)
	for _, pid := range pids {
		var m int
		for {
			var err error
			if m, err = procInfo(procInfoPidInfo, int(pid), procPidListFds, 0, fds); err != nil {
				m = 0 // gone, or not ours to read (setuid): not the client
				break
			}
			if m < len(fds) {
				break
			}
			fds = make([]byte, 2*len(fds))
		}
		for i := 0; i+procFdInfoLen <= m; i += procFdInfoLen {
			if binary.NativeEndian.Uint32(fds[i+4:]) != proxFdTypeSocket {
				continue
			}
			fd := int32(binary.NativeEndian.Uint32(fds[i:]))                                                                         //nolint:gosec // G115: the kernel's int32 fd, bit for bit
			if k, err := procInfo(procInfoPidFdInfo, int(pid), procPidFdSocket, uint64(fd), si); err != nil || k < socketFdInfoLen { //nolint:gosec // G115: a negative fd becomes an argument the kernel refuses
				continue
			}
			if l, r, ok := sockInfoTCPAddrs(si); ok && c.is(l, r) {
				return int(pid), nil
			}
		}
	}
	return -1, errPeerHidden
}

// socketProgram is the program that holds the client socket c, its path and
// pid (known alone when the path can't be read, 0 when neither is).
func socketProgram(c clientSocket) (path string, pid int, err error) {
	pid, err = socketPID(c)
	if err != nil {
		return "", 0, err
	}
	buf := make([]byte, procPidPathMax)
	if _, err := procInfo(procInfoPidInfo, pid, procPidPathInfo, 0, buf); err != nil {
		return "", pid, err
	}
	name, _, _ := bytes.Cut(buf, []byte{0})
	return string(name), pid, nil
}

// sockInfoTCPAddrs reads a TCP socket's local and remote address out of
// struct socket_fdinfo.
func sockInfoTCPAddrs(si []byte) (local, remote netip.AddrPort, ok bool) {
	ne := binary.NativeEndian
	if int32(ne.Uint32(si[sfiOffKind:])) != sockInfoTCP { //nolint:gosec // G115: the kernel's int32 kind, bit for bit
		return local, remote, false
	}
	port := func(off int) uint16 { // network byte order, in an int
		var b [2]byte
		ne.PutUint16(b[:], uint16(ne.Uint32(si[off:]))) //nolint:gosec // G115: the port is the field's low 16 bits
		return binary.BigEndian.Uint16(b[:])
	}
	addr := func(off int) netip.Addr {
		if si[sfiOffVflag]&iniIPv4 != 0 {
			return netip.AddrFrom4([4]byte(si[off+12 : off+16]))
		}
		return netip.AddrFrom16([16]byte(si[off : off+16])).Unmap()
	}
	if si[sfiOffVflag]&(iniIPv4|iniIPv6) == 0 {
		return local, remote, false
	}
	return netip.AddrPortFrom(addr(sfiOffLaddr), port(sfiOffLport)), netip.AddrPortFrom(addr(sfiOffFaddr), port(sfiOffFport)), true
}

// catcherTokenOK: got is the token in capture.TokenPath, and that file is
// what only root could have left for this user.
func catcherTokenOK(got string) bool {
	return catcherTokenAt(capture.TokenPath, 0, got)
}

// catcherTokenAt: path's folder belongs to dirOwner (root, but for
// tests) and nobody else may write it; path belongs to this user alone.
func catcherTokenAt(path string, dirOwner int, got string) bool {
	if len(got) < 32 {
		return false
	}
	d, err := os.Lstat(filepath.Dir(path))
	if err != nil || !d.IsDir() || d.Mode().Perm()&0o022 != 0 {
		return false
	}
	if o, ok := files.Owner(d); !ok || o != dirOwner {
		return false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) //nolint:gosec // G304: checked above: a dir only its owner writes, no link followed
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return false
	}
	if o, ok := files.Owner(fi); !ok || o != os.Getuid() {
		return false
	}
	b := make([]byte, 256)
	n, _ := io.ReadFull(f, b)
	want := strings.TrimSpace(string(b[:n]))
	return len(want) >= 32 && subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}
