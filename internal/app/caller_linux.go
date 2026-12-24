package app

import (
	"cmp"
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// socketProgram is the program that holds the client socket c, its path and
// pid (known alone when the path can't be read, 0 when neither is):
// sock_diag gives the socket's inode, and the process is the one with a
// descriptor on it. Only this user's processes let their descriptors be
// read. Never /proc/net/tcp: it lists every connection that just closed,
// so a loop of short calls makes it slow for the calls after them.
func socketProgram(c clientSocket) (path string, pid int, err error) {
	o, err := diagClient(c)
	if err != nil {
		return "", 0, err
	}
	if o.uid != os.Getuid() {
		return "", 0, errPeerHidden
	}
	pids, err := dirNames("/proc")
	if err != nil {
		return "", 0, err
	}
	pids = slices.DeleteFunc(pids, func(s string) bool { return s[0] < '0' || s[0] > '9' })
	// The newest first: a client is mostly a process that just started
	// (curl, git) or one that keeps going.
	slices.SortFunc(pids, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(b, a)) })
	want := "socket:[" + strconv.FormatUint(uint64(o.inode), 10) + "]"
	for _, p := range pids {
		dir := "/proc/" + p
		fds, err := dirNames(dir + "/fd")
		if err != nil {
			continue // gone, or not ours to read
		}
		for _, fd := range fds {
			if l, err := os.Readlink(dir + "/fd/" + fd); err == nil && l == want {
				pid, _ = strconv.Atoi(p) // digits, by the filter above
				path, err = os.Readlink(dir + "/exe")
				return path, pid, err
			}
		}
	}
	return "", 0, errPeerNotFound
}

// dirNames is a folder's entries as the kernel lists them.
func dirNames(dir string) ([]string, error) {
	d, err := os.Open(dir) //nolint:gosec // G304: a folder of /proc
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdirnames(-1)
}

// diagClient is c's owner. With only the port of the far end known, the
// kernel lists the connections between the two ports, and c's address
// picks one: IPv4, then IPv6, whose sockets reach IPv4 addresses too.
func diagClient(c clientSocket) (sockOwner, error) {
	if !c.portOnly {
		return diagOwner(c.local, c.remote)
	}
	fd, err := diagOpen()
	if err != nil {
		return sockOwner{uid: -1}, err
	}
	defer syscall.Close(fd)
	for i, family := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		if o, err := diagByPorts(fd, family, c, uint32(i+1)); err == nil {
			return o, nil
		}
	}
	return sockOwner{uid: -1}, errPeerNotFound
}

func diagByPorts(fd int, family byte, c clientSocket, seq uint32) (sockOwner, error) {
	none := sockOwner{uid: -1}
	const established = 1 // TCP_ESTABLISHED
	req := make([]byte, nlmHdrLen+diagReqLen)
	ne := binary.NativeEndian
	ne.PutUint32(req[0:], uint32(len(req))) //nolint:gosec // G115: a fixed-size request
	ne.PutUint16(req[4:], sockDiagByFamily)
	ne.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
	ne.PutUint32(req[8:], seq)
	r := req[nlmHdrLen:]
	r[0], r[1] = family, syscall.IPPROTO_TCP
	ne.PutUint32(r[4:], 1<<established)
	binary.BigEndian.PutUint16(r[8:], c.local.Port())
	binary.BigEndian.PutUint16(r[10:], c.remote.Port())
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return none, err
	}
	found, ferr := none, errPeerNotFound
	buf := make([]byte, 32<<10)
	for { // to the end of the answer: the next question uses the same socket
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return none, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return none, err
		}
		for _, m := range msgs {
			switch {
			case m.Header.Seq != seq:
			case m.Header.Type == syscall.NLMSG_DONE || m.Header.Type == nlmsgError:
				return found, ferr
			case m.Header.Type == sockDiagByFamily && len(m.Data) >= diagMsgLen:
				a := netip.AddrFrom16([16]byte(m.Data[8:24])).Unmap()
				if family == syscall.AF_INET {
					a = netip.AddrFrom4([4]byte(m.Data[8:12]))
				}
				if c.is(netip.AddrPortFrom(a, binary.BigEndian.Uint16(m.Data[4:])), capture.UnmapAddrPort(c.remote)) {
					found, ferr = diagMsgOwner(m.Data)
				}
			}
		}
	}
}
