package app

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// The Linux half of peer checks (peer.go): the kernel's socket table,
// asked for the client's socket by its exact four-tuple over sock_diag,
// the same netlink interface `ss` uses (no privilege needed), with
// /proc/net/tcp as the fallback when netlink can't answer.

const (
	sockDiagByFamily = 20 // SOCK_DIAG_BY_FAMILY
	netlinkSockDiag  = 4  // NETLINK_SOCK_DIAG
	nlmsgError       = 2  // NLMSG_ERROR
	nlmHdrLen        = 16
	diagReqLen       = 56 // struct inet_diag_req_v2
	diagMsgLen       = 72 // struct inet_diag_msg
	tcpListen        = 10 // TCP_LISTEN
)

// peerUID is the UID of the process that owns the client side of a TCP
// connection: the socket whose local address is client and whose
// remote is server.
func peerUID(client, server netip.AddrPort) (int, error) {
	o, err := diagOwner(client, server)
	if err == nil {
		return o.uid, nil
	}
	// A miss is asked again of /proc/net/tcp too: sock_diag also answers
	// ENOENT when the kernel has no TCP diag module to ask.
	uid, perr := procUID(client, server)
	if errors.Is(err, errPeerNotFound) {
		return uid, perr
	}
	if perr != nil && !errors.Is(perr, errPeerNotFound) {
		// Not wrapped: judgePeer lets a connection through on
		// errors.Is(errPeerNotFound). The checks above keep either part
		// from being that today; %v keeps it so if they change.
		return -1, fmt.Errorf("sock_diag: %v; /proc/net/tcp: %v", err, perr) //nolint:errorlint // see above
	}
	return uid, perr
}

// sockOwner is who holds a socket.
type sockOwner struct {
	uid   int
	inode uint32 // what /proc/PID/fd calls it
}

// diagOpen is a sock_diag socket; the caller closes it.
func diagOpen() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, netlinkSockDiag)
	if err != nil {
		return -1, err
	}
	tv := syscall.Timeval{Sec: 2}
	// Without the timeout a lost answer would block the request for good.
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// diagOwner asks sock_diag for exactly one socket. A client that dialed an
// IPv4-mapped address has an IPv6 socket, so a miss as IPv4 asks again
// as IPv6 with the mapped addresses.
func diagOwner(client, server netip.AddrPort) (sockOwner, error) {
	fd, err := diagOpen()
	if err != nil {
		return sockOwner{uid: -1}, err
	}
	defer syscall.Close(fd)
	c, s := capture.UnmapAddrPort(client), capture.UnmapAddrPort(server)
	o, err := diagAsk(fd, c, s, c.Addr().Is4() && s.Addr().Is4(), 1)
	if errors.Is(err, errPeerNotFound) && c.Addr().Is4() && s.Addr().Is4() {
		return diagAsk(fd, client, server, false, 2)
	}
	return o, err
}

func diagAsk(fd int, client, server netip.AddrPort, v4 bool, seq uint32) (sockOwner, error) {
	none := sockOwner{uid: -1}
	req := make([]byte, nlmHdrLen+diagReqLen)
	ne := binary.NativeEndian
	ne.PutUint32(req[0:], uint32(len(req))) //nolint:gosec // G115: a fixed-size request
	ne.PutUint16(req[4:], sockDiagByFamily)
	ne.PutUint16(req[6:], syscall.NLM_F_REQUEST)
	ne.PutUint32(req[8:], seq)
	r := req[nlmHdrLen:]
	r[0] = syscall.AF_INET6
	if v4 {
		r[0] = syscall.AF_INET
	}
	r[1] = syscall.IPPROTO_TCP
	ne.PutUint32(r[4:], 0xffffffff) // every state; the answer's is checked below
	id := r[8:]                     // struct inet_diag_sockid
	binary.BigEndian.PutUint16(id[0:], client.Port())
	binary.BigEndian.PutUint16(id[2:], server.Port())
	putDiagAddr(id[4:20], client.Addr(), v4)
	putDiagAddr(id[20:36], server.Addr(), v4)
	ne.PutUint32(id[40:], 0xffffffff) // INET_DIAG_NOCOOKIE
	ne.PutUint32(id[44:], 0xffffffff)
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return none, err
	}
	buf := make([]byte, 8192)
	for {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			return none, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return none, err
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue // a late answer to the IPv4 question
			}
			switch {
			case m.Header.Type == nlmsgError:
				if len(m.Data) < 4 {
					return none, errors.New("sock_diag: short error")
				}
				e := -int32(ne.Uint32(m.Data)) //nolint:gosec // G115: netlink's negative errno, bit for bit
				if e == int32(syscall.ENOENT) {
					return none, errPeerNotFound
				}
				return none, fmt.Errorf("sock_diag: %w", syscall.Errno(e)) //nolint:gosec // G115: netlink's errno; whatever its value, this returns an error
			case m.Header.Type == sockDiagByFamily && len(m.Data) >= diagMsgLen:
				// The answer must be the socket asked about: an exact
				// lookup that finds no connection may return a listener
				// on the client's address and port instead.
				if m.Data[1] == tcpListen || !bytes.Equal(m.Data[4:40], req[nlmHdrLen+8:nlmHdrLen+44]) {
					return none, errPeerNotFound
				}
				return diagMsgOwner(m.Data)
			}
		}
	}
}

// diagMsgOwner reads struct inet_diag_msg. A socket with no inode is no
// process's: a request, a time-wait or FIN-WAIT-2 minisocket (which the
// kernel reports as uid 0) or an orphan its process closed. Its client
// is gone, so nothing vouches for it.
func diagMsgOwner(m []byte) (sockOwner, error) {
	ne := binary.NativeEndian
	uid, inode := ne.Uint32(m[64:]), ne.Uint32(m[68:])
	if inode == 0 {
		return sockOwner{uid: -1}, errPeerNotFound
	}
	return sockOwner{int(uid), inode}, nil
}

func putDiagAddr(b []byte, a netip.Addr, v4 bool) {
	if v4 {
		x := a.Unmap().As4()
		copy(b, x[:])
		return
	}
	x := a.As16()
	copy(b, x[:])
}

// procUID finds the client's socket in /proc/net/tcp and tcp6.
func procUID(client, server netip.AddrPort) (int, error) {
	var errs []error
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f) //nolint:gosec // G304: one of two fixed /proc paths
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if uid, ok := procTCPUID(string(b), client, server); ok {
			return uid, nil
		}
	}
	if len(errs) == 2 {
		return -1, errors.Join(errs...)
	}
	return -1, errPeerNotFound
}

// procTCPUID reads /proc/net/tcp's text for the socket from client to
// server, under diagMsgOwner's rule: no inode, nobody's.
func procTCPUID(procTCP string, client, server netip.AddrPort) (int, bool) {
	c, s := capture.UnmapAddrPort(client), capture.UnmapAddrPort(server)
	for line := range strings.SplitSeq(procTCP, "\n") {
		// sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		la, lp, ok1 := capture.ProcSockAddr(f[1])
		ra, rp, ok2 := capture.ProcSockAddr(f[2])
		if !ok1 || !ok2 || lp != c.Port() || rp != s.Port() || la.Unmap() != c.Addr() || ra.Unmap() != s.Addr() {
			continue
		}
		uid, err1 := strconv.Atoi(f[7])
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if err1 != nil || err2 != nil || inode == 0 {
			return -1, false
		}
		return uid, true
	}
	return -1, false
}

// catcherTokenOK: the Linux catcher is known by its UID instead.
func catcherTokenOK(string) bool { return false }
