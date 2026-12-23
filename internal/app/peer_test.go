package app

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// swapPeer makes every peer lookup answer f until the test ends.
func swapPeer(t *testing.T, f func(client, server netip.AddrPort) (int, error)) {
	t.Helper()
	old := peerHook.Swap(&f)
	t.Cleanup(func() { peerHook.Store(old) })
}

// swapCatcherToken makes every catcher token check answer f until the
// test ends.
func swapCatcherToken(t *testing.T, f func(string) bool) {
	t.Helper()
	old := tokenHook.Swap(&f)
	t.Cleanup(func() { tokenHook.Store(old) })
}

// tcpPair is a connection to a fresh listener on addr: the client's end
// and the accepted end.
func tcpPair(t *testing.T, addr string) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skip("no listener on", addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return client, server
}

func addrPorts(c net.Conn) (local, remote netip.AddrPort) {
	return c.LocalAddr().(*net.TCPAddr).AddrPort(), c.RemoteAddr().(*net.TCPAddr).AddrPort()
}

// The real lookup finds this process's own connections, on both
// loopbacks, from the side the proxy sees (the accepted end).
func TestPeerUIDSelf(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(addr, func(t *testing.T) {
			_, srv := tcpPair(t, addr)
			server, client := addrPorts(srv)
			uid, err := peerUID(client, server)
			if err != nil || uid != os.Getuid() {
				t.Fatalf("peerUID = %d, %v; want %d", uid, err, os.Getuid())
			}
			if v := (&Proxy{}).judgePeer(client, server); !v.ok {
				t.Errorf("own connection refused: %s", v.why)
			}
		})
	}
}

// A client that has closed its side holds nothing a lookup may vouch
// for: on Linux its socket turns into a minisocket the kernel reports
// as uid 0, which must not read as root.
func TestPeerUIDGone(t *testing.T) {
	cl, srv := tcpPair(t, "127.0.0.1:0")
	server, client := addrPorts(srv)
	cl.Close()
	_, _ = srv.Read(make([]byte, 1)) // the FIN is in
	time.Sleep(50 * time.Millisecond)
	uid, err := peerUID(client, server)
	if err == nil {
		t.Fatalf("a closed client's connection came back as uid %d", uid)
	}
	if !errors.Is(err, errPeerNotFound) && !errors.Is(err, errPeerHidden) {
		t.Errorf("err = %v", err)
	}
	if v := (&Proxy{}).judgePeer(client, server); v.ok {
		t.Error("a closed client's connection was served")
	}
}

// Another user's connection, for real: as root (Linux: the check-linux
// root pass) a copy of this test binary dials as nobody; on a Mac with
// passwordless sudo, nc does.
func TestPeerUIDForeign(t *testing.T) {
	uid, v := dialAsOther(t, 65534)
	if runtime.GOOS == "linux" && uid != 65534 {
		t.Errorf("peerUID = %d; want 65534", uid)
	}
	if v.ok {
		t.Error("another user's connection was served")
	}
}

// Host capture's catcher, on Linux, is served by its user's UID: the
// check-linux root pass makes that user first.
func TestPeerUIDCatcher(t *testing.T) {
	u, err := user.Lookup(capture.User)
	if runtime.GOOS != "linux" || os.Getuid() != 0 || err != nil {
		t.Skip("Linux, as root, with the " + capture.User + " user (the check-linux root pass)")
	}
	n, _ := strconv.Atoi(u.Uid)
	uid, v := dialAsOther(t, n)
	if uid != n || !v.ok {
		t.Errorf("the catcher's connection: uid %d, served %v (%s)", uid, v.ok, v.why)
	}
}

// dialAsOther has another user dial a local listener and returns what
// the lookup and the verdict say about that connection.
func dialAsOther(t *testing.T, other int) (int, peerResult) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var cmd *exec.Cmd
	switch {
	case os.Getuid() == 0:
		self, _ := os.Executable()
		dir, err := os.MkdirTemp("", "peer") //nolint:usetesting // another user runs a binary from it, and t.TempDir's parent is 0700
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
		must(t, os.Chmod(dir, 0o755))
		bin := filepath.Join(dir, "t")
		b, err := os.ReadFile(self)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bin, b, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd = exec.Command(bin, "-test.run=^TestPeerHelperDial$")
		cmd.Env = []string{"PEER_DIAL=" + ln.Addr().String()}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(other), Gid: 65534}}
	case runtime.GOOS == "darwin" && exec.Command("sudo", "-n", "-u", "nobody", "true").Run() == nil:
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		cmd = exec.Command("sudo", "-n", "-u", "nobody", "/usr/bin/nc", "127.0.0.1", port)
	default:
		t.Skip("needs root, or passwordless sudo on a Mac, to dial as another user")
	}
	stdin, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }() // best-effort cleanup
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	server, client := addrPorts(c)
	uid, err := peerUID(client, server)
	if runtime.GOOS == "darwin" && !errors.Is(err, errPeerHidden) {
		t.Errorf("peerUID = %d, %v; want errPeerHidden", uid, err)
	}
	if runtime.GOOS == "linux" && err != nil {
		t.Errorf("peerUID: %v", err)
	}
	return uid, (&Proxy{}).judgePeer(client, server)
}

// TestPeerHelperDial is TestPeerUIDForeign's other user.
func TestPeerHelperDial(t *testing.T) {
	addr := os.Getenv("PEER_DIAL")
	if addr == "" {
		t.Skip("a helper process for TestPeerUIDForeign")
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, os.Stdin) // until the test is done
	c.Close()
}

// The host listener refuses another user with a 403 that says why and
// what to do; what spends no secret still answers.
func TestHostListenerOwnerOnly(t *testing.T) {
	e := newTestEnv(t)
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) { return 4242, nil })
	pc, err := net.Dial("tcp", e.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	fmt.Fprintf(pc, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", apiHost, apiHost)
	resp, err := http.ReadResponse(bufio.NewReader(pc), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "uid 4242") || !strings.Contains(string(body), "secret-proxy setup") {
		t.Errorf("CONNECT: %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Proxy-Status"), "secret-proxy") {
		t.Errorf("no Proxy-Status: %v", resp.Header)
	}
	// Plain http:// through the proxy: the same.
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(e.proxyURL)}}
	r2, err := cl.Get("http://" + apiHost + "/x")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Errorf("plain http: %d", r2.StatusCode)
	}
	// The capture host list holds no secret: anyone (root's `capture on`).
	r3, err := http.Get(e.proxyURL.String() + capture.HostsPath)
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Errorf("capture hosts: %d", r3.StatusCode)
	}
	if !strings.Contains(e.logBuf.String(), `"uid":4242`) {
		t.Errorf("no log line names the uid: %s", e.logBuf.String())
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "host" && a.Status == http.StatusForbidden && a.Reason == "another user"
	})

	// A lookup that fails refuses too, and says so.
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) { return -1, errors.New("netlink: boom") })
	r4, err := cl.Get("http://" + apiHost + "/x")
	if err != nil {
		t.Fatal(err)
	}
	b4, _ := io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != http.StatusForbidden || !strings.Contains(string(b4), "can't tell") {
		t.Errorf("failed lookup: %d %q", r4.StatusCode, b4)
	}
}

// A sandbox's socket is its own identity: no lookup, whoever the peer is.
func TestSandboxSocketSkipsPeerCheck(t *testing.T) {
	e := newTestEnv(t)
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) {
		t.Error("a sandbox request was looked up")
		return 4242, nil
	})
	hc := e.sandboxed(t, Sandbox{Name: "box", Secrets: []string{"TEST_KEY"}})
	resp, err := hc.Get("https://" + apiHost + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		t.Errorf("sandbox request refused")
	}
}

// macOS capture's catcher: its token lets a hidden peer in, and the
// header never travels on; an older catcher (no token) hears the fix.
func TestHostListenerCatcherToken(t *testing.T) {
	e := newTestEnv(t)
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) { return -1, errPeerHidden })
	const good = "0123456789abcdef0123456789abcdef"
	swapCatcherToken(t, func(tok string) bool { return tok == good })

	get := func(hdr http.Header) (closedResp, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://"+apiHost+"/tok", nil)
		maps.Copy(req.Header, hdr)
		cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(e.proxyURL), DisableKeepAlives: true}}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return closedResp{resp}, string(b)
	}
	resp, _ := get(http.Header{capture.TokenHeader: {good}})
	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("the catcher's token was refused")
	}
	e.mu.Lock()
	for _, r := range e.seen {
		if r.header.Get(capture.TokenHeader) != "" {
			t.Error("the catcher's token went upstream")
		}
	}
	e.mu.Unlock()
	if resp, _ := get(http.Header{capture.TokenHeader: {"0123456789abcdef0123456789abcdeX"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a wrong token: %d", resp.StatusCode)
	}
	// A catcher from before the vetted-token fix sends its token
	// unvetted, under the old name: refused, and told to update.
	resp, body := get(http.Header{capture.Header: {"src=127.0.0.1:1"}, oldCatcherTokenHeader: {good}})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "sudo secret-proxy capture on") {
		t.Errorf("an old catcher: %d %q", resp.StatusCode, body)
	}
	resp, body = get(http.Header{capture.Header: {"src=127.0.0.1:1"}})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "sudo secret-proxy capture on") {
		t.Errorf("an older catcher: %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(e.logBuf.String(), "no valid token") {
		t.Error("no log line for the older catcher")
	}
}

// One lookup per connection: keep-alive requests reuse its verdict.
func TestPeerVerdictPerConnection(t *testing.T) {
	e := newTestEnv(t)
	var n atomic.Int32
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) { n.Add(1); return os.Getuid(), nil })
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(e.proxyURL)}}
	for range 3 {
		resp, err := cl.Get("http://" + apiHost + "/k")
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	if got := n.Load(); got != 1 {
		t.Errorf("%d lookups for one connection", got)
	}
}

// A zoned link-local address of this host is still this host.
func TestLocalAddrZone(t *testing.T) {
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, _ := netip.AddrFromSlice(n.IP)
			if ip.Is6() && ip.IsLinkLocalUnicast() {
				if z := ip.WithZone(ifc.Name); !localAddr(z) {
					t.Errorf("%s not local", z)
				}
				return
			}
		}
	}
	t.Skip("no IPv6 link-local address here")
}

// Off loopback (warned at start), a client on another machine has no UID
// here and is served as before; one on this host never is.
func TestPeerOffLoopback(t *testing.T) {
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) { return -1, errPeerNotFound })
	p := &Proxy{}
	if v := p.judgePeer(netip.MustParseAddrPort("198.51.100.7:40000"), netip.MustParseAddrPort("192.0.2.1:3128")); !v.ok {
		t.Errorf("a remote client on an off-loopback listener: %s", v.why)
	}
	if v := p.judgePeer(netip.MustParseAddrPort("127.0.0.1:40000"), netip.MustParseAddrPort("192.0.2.1:3128")); v.ok {
		t.Error("a local client nobody holds was served")
	}
	if v := p.judgePeer(netip.MustParseAddrPort("198.51.100.7:40000"), netip.MustParseAddrPort("127.0.0.1:3128")); v.ok {
		t.Error("an unknown client on loopback was served")
	}
}

// A dual-stack client (the JVM, .NET) opens an IPv6 socket and dials the
// IPv4-mapped loopback; the proxy sees plain IPv4. The lookup must still
// find it, or such a tool of the owner's gets a 403.
func TestPeerUIDDualStack(t *testing.T) {
	client, server := dualStackPair(t)
	if uid, err := peerUID(client, server); err != nil || uid != os.Getuid() {
		t.Fatalf("peerUID = %d, %v; want %d", uid, err, os.Getuid())
	}
}

// dualStackPair connects an AF_INET6 socket (V6ONLY off) to the mapped
// loopback of an IPv4 listener and returns the accepted end's view.
func dualStackPair(t *testing.T) (client, server netip.AddrPort) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Skip("no IPv6 sockets:", err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0); err != nil {
		t.Fatal(err)
	}
	sa := &syscall.SockaddrInet6{Port: ln.Addr().(*net.TCPAddr).Port, Addr: netip.MustParseAddr("::ffff:127.0.0.1").As16()}
	if err := syscall.Connect(fd, sa); err != nil {
		t.Fatal("dialing the IPv4-mapped loopback:", err)
	}
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	server, client = addrPorts(c)
	if !client.Addr().Is4() {
		t.Fatalf("the server saw %s, not plain IPv4", client)
	}
	return client, server
}
