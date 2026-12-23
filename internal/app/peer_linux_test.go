package app

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

// check-linux runs only *_linux_test.go's tests: the shared peer tests
// run here too, and the /proc/net/tcp fallback on its own.
func TestPeerLinux(t *testing.T) {
	t.Run("self", TestPeerUIDSelf)
	t.Run("gone", TestPeerUIDGone)
	t.Run("dual-stack client", TestPeerUIDDualStack)
	t.Run("dual-stack client, sock_diag alone", func(t *testing.T) {
		client, server := dualStackPair(t)
		if uid, err := diagUID(client, server); err != nil || uid != os.Getuid() {
			t.Fatalf("diagUID = %d, %v; want %d", uid, err, os.Getuid())
		}
	})
	t.Run("sock_diag", func(t *testing.T) {
		for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
			_, srv := tcpPair(t, addr)
			server, client := addrPorts(srv)
			if uid, err := diagUID(client, server); err != nil || uid != os.Getuid() {
				t.Errorf("%s: diagUID = %d, %v; want %d", addr, uid, err, os.Getuid())
			}
			// Asked the other way round it names the proxy's own socket,
			// not the client's: never a match for the question.
			if uid, err := diagUID(netip.MustParseAddrPort("127.0.0.1:1"), server); err == nil {
				t.Errorf("%s: a made-up client came back as uid %d", addr, uid)
			}
		}
	})
	// A listener on the client's own address and port is not the client.
	t.Run("listener on the client's port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		other := ln.Addr().(*net.TCPAddr).AddrPort()
		if uid, err := diagUID(other, netip.MustParseAddrPort("127.0.0.1:3128")); err == nil {
			t.Errorf("a listener answered for a connection: uid %d", uid)
		}
	})
	t.Run("proc fallback", func(t *testing.T) {
		_, srv := tcpPair(t, "127.0.0.1:0")
		server, client := addrPorts(srv)
		if uid, err := procUID(client, server); err != nil || uid != os.Getuid() {
			t.Errorf("procUID = %d, %v; want %d", uid, err, os.Getuid())
		}
	})
}

func TestProcTCPUID(t *testing.T) {
	// 127.0.0.1:40000 -> 127.0.0.1:3128 established, uid 1001, inode 555;
	// the same tuple's server side; a time-wait row (inode 0).
	proc := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0C38 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 777 1 0 20 4 30 10 -1
   1: 0100007F:9C40 0100007F:0C38 01 00000000:00000000 00:00000000 00000000  1001        0 555 1 0 20 4 30 10 -1
   2: 0100007F:9C41 0100007F:0C38 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0
`
	c := netip.MustParseAddrPort("127.0.0.1:40000")
	s := netip.MustParseAddrPort("127.0.0.1:3128")
	if uid, ok := procTCPUID(proc, c, s); !ok || uid != 1001 {
		t.Errorf("client row: %d %v", uid, ok)
	}
	if _, ok := procTCPUID(proc, netip.MustParseAddrPort("127.0.0.1:40001"), s); ok {
		t.Error("a time-wait row (no inode) vouched for a uid")
	}
	if _, ok := procTCPUID(proc, netip.MustParseAddrPort("127.0.0.1:40002"), s); ok {
		t.Error("a missing row was found")
	}
}
