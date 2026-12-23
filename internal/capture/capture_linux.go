package capture

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/luizomf/secret-proxy/internal/files"
)

// The Linux half of host capture: the redirected connection's original
// destination, the nftables table and the process that owns it, and the
// catcher's life under systemd.

const (
	captureMinUID = 1000 // regular users start here on Linux
	soOriginalDst = 80   // SO_ORIGINAL_DST and IP6T_SO_ORIGINAL_DST
	// captureSpool holds one file per alert event (capture_cmd_linux.go).
	captureSpool = "/run/secret-proxy-capture-alert"
)

// originalDst is the address a redirected connection's client dialed,
// from the connection-tracking entry the redirect made.
func originalDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	local, _ := tc.LocalAddr().(*net.TCPAddr)
	raw, err := tc.SyscallConn()
	if err != nil || local == nil {
		return netip.AddrPort{}, errors.New("no socket")
	}
	var dst netip.AddrPort
	var serr error
	err = raw.Control(func(fd uintptr) {
		// The syscall package has no getsockopt for a sockaddr, so two of
		// its typed ones stand in: each is at least as big as the sockaddr
		// the kernel writes, and begins with the same bytes.
		if local.IP.To4() != nil {
			var m *syscall.IPv6Mreq // 20 bytes; sockaddr_in is 16: family, port, addr
			if m, serr = syscall.GetsockoptIPv6Mreq(int(fd), syscall.SOL_IP, soOriginalDst); serr == nil {
				a := m.Multiaddr
				dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(a[4:8])), binary.BigEndian.Uint16(a[2:4]))
			}
			return
		}
		var m *syscall.IPv6MTUInfo // begins with a sockaddr_in6
		if m, serr = syscall.GetsockoptIPv6MTUInfo(int(fd), syscall.SOL_IPV6, soOriginalDst); serr == nil {
			p := (*[2]byte)(unsafe.Pointer(&m.Addr.Port)) //nolint:gosec // G103: the port's two bytes, as the kernel stored them; network byte order
			dst = netip.AddrPortFrom(netip.AddrFrom16(m.Addr.Addr).Unmap(), binary.BigEndian.Uint16(p[:]))
		}
	})
	if err == nil {
		err = serr
	}
	return dst, err
}

// listenerOwnedBy fails unless every socket listening on port belongs to
// uid. The proxy's port is above 1024: while the user's proxy is down,
// any local user could take it and name the hosts to be handed over.
func listenerOwnedBy(proxy netip.AddrPort, uid int) error {
	port := proxy.Port()
	found := false
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f) //nolint:gosec // G304: one of two fixed /proc paths
		if err != nil {
			continue
		}
		owners, err := listenerUIDs(string(b), proxy)
		if err != nil {
			return err
		}
		for _, o := range owners {
			found = true
			if o != uid {
				return fmt.Errorf("port %d is held by uid %d, not the captured user %d: not trusted as the proxy", port, o, uid)
			}
		}
	}
	if !found {
		return fmt.Errorf("nothing listens on port %d", port)
	}
	return nil
}

// rulesHolder is the `nft -i` child that owns the capture table. The
// table lives exactly as long as that process, and that process lives
// exactly as long as the pipe from the catcher: however the catcher dies,
// the kernel takes the redirect away with it.
type rulesHolder struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	gone  chan error
	errs  *syncWriter
}

// syncWriter keeps the first 8 KiB of nft's complaints.
type syncWriter struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.b.Len() < 8<<10 {
		w.b.Write(p)
	}
	return len(p), nil
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.TrimSpace(w.b.String())
}

// How long the rules may take to show up after they were sent, and how
// long one `nft list` may take to say so (tests shorten both).
var (
	rulesLoadWait = 5 * time.Second
	rulesListWait = 2 * time.Second
)

// nftPath: the system's nft before whatever $PATH offers; it runs with
// CAP_NET_ADMIN. A variable for the tests.
var nftPath = func() string {
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if files.Exists(p) {
			return p
		}
	}
	if p, err := exec.LookPath("nft"); err == nil {
		return p
	}
	return "/usr/sbin/nft"
}

// holdRules loads lines into a new `nft -i` as one command, so one
// transaction: all of it or nothing (interactive nft reports a bad line
// and goes on to the next). Then it checks that the table listed is this
// load's, by nonce: a table of the same name that someone else holds
// refuses the load and would otherwise pass for ours. On any error the
// child is gone and so is whatever it loaded.
func holdRules(lines []string, nonce string) (*rulesHolder, error) {
	h := &rulesHolder{cmd: exec.Command(nftPath(), "-i"), gone: make(chan error, 1), errs: &syncWriter{}} //nolint:gosec // G204: the system's nft (fixed paths first), rules of our own
	var err error
	if h.stdin, err = h.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	h.cmd.Stdout, h.cmd.Stderr = io.Discard, h.errs
	if err := h.cmd.Start(); err != nil {
		return nil, fmt.Errorf("nft: %w (capture needs nftables)", err)
	}
	go func() { h.gone <- h.cmd.Wait(); close(h.gone) }()
	if _, err := io.WriteString(h.stdin, strings.Join(lines, "; ")+"\n"); err != nil {
		h.release()
		return nil, fmt.Errorf("nft: %w", err)
	}
	deadline := time.Now().Add(rulesLoadWait)
	for {
		// Bounded: this runs with the redirect already live and the unit
		// not yet ready, so a list that never returned would leave a start
		// hanging with no watchdog (a real hang happened around here).
		ctx, cancel := context.WithTimeout(context.Background(), rulesListWait)
		list := exec.CommandContext(ctx, nftPath(), "list", "table", "inet", captureTable) //nolint:gosec // G204: the system's nft (fixed paths first), fixed arguments
		list.WaitDelay = time.Second
		out, lerr := list.CombinedOutput()
		cancel()
		if msg := h.errs.String(); msg != "" {
			h.release()
			return nil, fmt.Errorf("the capture rules didn't load: %s", msg)
		}
		if lerr == nil && bytes.Contains(out, []byte(nonce)) && bytes.Contains(out, []byte("flags owner")) {
			return h, nil
		}
		select {
		case <-h.gone: //nolint:errcheck // its stderr, in the message, says why
			return nil, fmt.Errorf("nft exited while loading the rules: %s", h.errs)
		default:
		}
		if time.Now().After(deadline) {
			h.release()
			if lerr != nil && len(bytes.TrimSpace(out)) == 0 {
				out = []byte("nft list: " + lerr.Error()) // a list that hung and was killed says nothing itself
			}
			return nil, fmt.Errorf("the capture rules didn't load: %s %s", h.errs, bytes.TrimSpace(out))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// release ends the child; the kernel removes the table.
func (h *rulesHolder) release() {
	h.stdin.Close()
	select {
	case <-h.gone: //nolint:errcheck // ending it was the point
	case <-time.After(2 * time.Second):
		_ = h.cmd.Process.Kill() // fails only once it has exited
	}
}

// dropCapabilities gives up every capability on every thread: the unit
// grants CAP_NET_ADMIN so the nft child can load the table, and the
// catcher itself, which talks to every captured connection, needs none.
// (It still holds the pipe into that child, which keeps the capability:
// what is dropped is the catcher's own use of it, not the reach of
// someone who took the catcher over.) It fails in a binary linked with
// cgo, where Go can't make a syscall on every thread; the caller refuses
// to serve then.
func dropCapabilities() error {
	const prCapAmbient, prCapAmbientClearAll = 47, 4
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0); e != 0 {
		return fmt.Errorf("clear ambient capabilities: %w", e)
	}
	hdr := struct {
		version uint32
		pid     int32
	}{0x20080522, 0} // _LINUX_CAPABILITY_VERSION_3
	var data [2]struct{ effective, permitted, inheritable uint32 }
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 { //nolint:gosec // G103: capset takes pointers to its header and data
		return fmt.Errorf("capset: %w", e)
	}
	return nil
}

// The steps of a catcher's start, for a start that hangs: each is
// sent to systemd as STATUS= (systemctl status shows it while the unit
// is activating), and a start that doesn't finish exits with a code
// that names the step, which systemd's own journal line keeps even when
// the catcher's output is what blocked:
//
//	status=2N  the step was N; every goroutine's stack is in the journal
//	status=3N  the step was N; writing that dump didn't finish in time
const (
	stageListen = iota // listeners up, nothing loaded yet
	stageRules         // loading and checking the nftables rules
	stageCaps          // rules loaded, dropping capabilities
	stageLog           // writing the "capturing" line
	stageReady         // sending READY=1 to systemd
)

var stageNames = []string{"listening", "loading the rules", "dropping capabilities", "logging \"capturing\"", "notifying systemd"}

type startStage struct{ n atomic.Int32 }

func (s *startStage) set(n int32) {
	s.n.Store(n)
	_ = sdNotify("STATUS=starting: " + stageNames[n]) // best effort: the exit code names the step too
}

// startDeadline ends a start that isn't ready after d: it writes every
// goroutine's stack and the step to w, and exits with 20+step, or with
// 30+step if writing takes longer than grace (w blocked). A hang that
// stops the Go scheduler stops this too: the unit's TimeoutStartSec is
// the bound there, and the stop hook (capture stop-event) writes the
// last STATUS= to the journal.
func startDeadline(ready <-chan struct{}, st *startStage, d, grace time.Duration, w io.Writer, exit func(int)) {
	select {
	case <-ready:
		return
	case <-time.After(d):
	}
	select {
	case <-ready: // finished as the timer fired
		return
	default:
	}
	n := int(st.n.Load())
	done := make(chan struct{})
	go func() {
		_ = pprof.Lookup("goroutine").WriteTo(w, 2) // best effort, as the line after it
		fmt.Fprintf(w, "the catcher didn't finish starting in %v (stuck at step %d, %s): exiting with %d, so the rules go and traffic is direct\n", d, n, stageNames[n], 20+n)
		close(done)
	}()
	select {
	case <-done:
		exit(20 + n)
	case <-time.After(grace):
		exit(30 + n)
	}
}

// sdNotify tells systemd state ("READY=1", "WATCHDOG=1"); a no-op outside
// a notify unit.
func sdNotify(state string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	// A datagram to a full queue blocks: never for long.
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = io.WriteString(c, state)
	return err
}

// spoolEvent leaves an alert event for the alert unit to pick up. The
// name carries nothing but the time and one of captureEvents.
func spoolEvent(log *slog.Logger) func(string) {
	return func(name string) {
		f := filepath.Join(captureSpool, fmt.Sprintf("%d-%s", time.Now().UnixNano(), name))
		if err := touchNew(f); err != nil {
			log.Error("alert event not delivered", "event", name, "err", err.Error())
		}
	}
}

// touchNew creates an empty file that didn't exist: never through a link
// someone left under that name.
func touchNew(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644) //nolint:gosec // G302,G304: an empty spool event; O_EXCL|O_NOFOLLOW, never through a link
	if err != nil {
		return err
	}
	return f.Close()
}

func captureServe(cfgPath string, noRules bool) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	if os.Getuid() == cfg.UID {
		return fmt.Errorf("the catcher runs as uid %d, the user it captures: its own connections would come back to it. Run it under its own user (`sudo secret-proxy capture on` sets that up)", cfg.UID)
	}
	ct := NewCatcher(cfg, log, Options{
		OrigDst:    originalDst,
		Event:      spoolEvent(log),
		ProxyCheck: func() error { return listenerOwnedBy(netip.MustParseAddrPort(cfg.Proxy), cfg.UID) },
	})

	port := strconv.Itoa(cfg.Port)
	ln4, err := net.Listen("tcp4", "127.0.0.1:"+port) //nolint:noctx // no context yet: a listen doesn't block, and the process ends with it
	if err != nil {
		return err
	}
	errc := make(chan error, 3)
	ln6, err := net.Listen("tcp6", "[::1]:"+port) //nolint:noctx // as ln4
	if errors.Is(err, syscall.EADDRINUSE) {
		return fmt.Errorf("[::1]:%s is taken by another program, which would receive the IPv6 connections: %w", port, err)
	}
	v6 := err == nil
	if !v6 {
		log.Warn("no IPv6 loopback listener (IPv6 off?): only IPv4 is captured", "err", err.Error())
	}
	ct.v6 = v6
	go func() { errc <- ct.Serve(ln4) }()
	if v6 {
		go func() { errc <- ct.Serve(ln6) }()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ct.WatchProxy(ctx)
	// A start that never gets to "ready" has no watchdog yet: end it
	// here, saying where it was.
	ready := make(chan struct{})
	var st startStage
	go startDeadline(ready, &st, 15*time.Second, 3*time.Second, os.Stderr, os.Exit)

	// The redirect loads only now, with the listeners up.
	if !noRules {
		st.set(stageRules)
		routes, _ := os.ReadFile("/proc/net/ipv6_route")
		nonce := fmt.Sprintf("secret-proxy-capture-%d-%d", os.Getpid(), time.Now().UnixNano())
		lines, err := captureRules(cfg, onLinkGlobal6(string(routes)), v6, nonce)
		if err != nil {
			return err
		}
		h, err := holdRules(lines, nonce)
		if err != nil {
			return err
		}
		defer h.release()
		go func() { errc <- fmt.Errorf("nft exited (%v): the capture rules are gone", <-h.gone) }() //nolint:errorlint // nil when nft exits 0, which %w prints as %!w(<nil>)
		st.set(stageCaps)
		if err := dropCapabilities(); err != nil {
			return fmt.Errorf("can't drop capabilities, so not serving (a build with cgo? build with CGO_ENABLED=0): %w", err)
		}
	}
	st.set(stageLog)
	log.Info("capturing", "uid", cfg.UID, "port", cfg.Port, "proxy", cfg.Proxy, "rules", !noRules, "include", cfg.Include)
	st.set(stageReady)
	// Tried until it goes through: a busy systemd is no reason to exit;
	// one that never takes it is a start that hangs, for the deadline.
	for i := 0; ; i++ {
		err := sdNotify("READY=1\nSTATUS=capturing")
		if err == nil {
			break
		}
		if i == 0 {
			log.Warn("systemd didn't take READY: trying again", "err", err.Error())
		}
		time.Sleep(500 * time.Millisecond)
	}
	close(ready) // only now: a READY that hangs is still a start that hangs

	// The watchdog is fed only by a connection the accept loop answered:
	// a catcher that hangs is killed, and its rules with it.
	if usec, _ := strconv.Atoi(os.Getenv("WATCHDOG_USEC")); usec > 0 {
		go func() {
			for range time.Tick(time.Duration(usec) * time.Microsecond / 3) {
				if _, err := Status(cfg.Port); err == nil {
					// A ping that fails is a ping missed: systemd's
					// watchdog judges the catcher on those.
					_ = sdNotify("WATCHDOG=1")
				}
			}
		}()
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-sig:
		_ = sdNotify("STOPPING=1") // stopping either way
		return nil
	case err := <-errc:
		return err
	}
}

// hostOnLink6 is the LAN's global IPv6 prefixes, as the rules read them.
func hostOnLink6() []netip.Prefix {
	routes, _ := os.ReadFile("/proc/net/ipv6_route")
	return onLinkGlobal6(string(routes))
}

// hostRouteIf: nftables redirects whatever interface a connection leaves
// by, so the route never matters to doctor.
var hostRouteIf func(netip.AddrPort) string

// hostDaemonState: nftables takes an included range on every interface,
// and no probe sends a family direct, so no daemon state matters to doctor.
var hostDaemonState func() daemonState
