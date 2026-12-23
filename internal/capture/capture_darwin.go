//go:build darwin

package capture

import (
	"bufio"
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
)

// Host capture on macOS, with pf. EXPERIMENTAL: the default build refuses
// to turn it on (capture_gate_off.go); proven only in a throwaway macOS VM
// (deploy/capture-rig-macos).
//
// Shape: a root supervisor (a launchd daemon) owns everything privileged.
// It enables pf with a reference token (never `pfctl -d`), loads the rules
// into an anchor under Apple's "com.apple/*" (capture_pf.go), and runs the
// catcher (capture.go) as its own hidden user with a socketpair: pf
// ioctls and the kernel's socket list need root at the time of the call,
// so the supervisor answers the catcher's two questions (where was this
// connection going, who holds the proxy's port). pf rules have no owner
// process, unlike Linux's table, so failing open is done by hand:
//
//   - the catcher exits: the anchor is emptied, then it restarts;
//   - the supervisor dies or stops beating for 3 s: a root flusher child
//     empties the anchor; launchd restarts the job, whose start empties
//     it again;
//   - the captured path breaks for one family (IPv6 behind a Tailscale
//     exit node, measured): the per-family probe takes that family out
//     and its 443 goes direct, with an alert;
//   - the path off the default route that an included range takes
//     breaks: the include probe takes the included ranges out, the same
//     way.
//
// If all of it dies and launchd doesn't restart the job, the rules stay
// until `capture off` or a reboot.

const (
	captureMinUID    = 501 // regular users start here on macOS
	captureLabel     = "local.secret-proxy-capture"
	captureHelperDir = "/Library/PrivilegedHelperTools"
	// A root daemon must never run a file someone else can replace: the
	// binary lives under a directory chain only root can write (checked
	// before every install), not under /usr/local, which Homebrew may hand
	// to a user.
	captureBin = captureHelperDir + "/secret-proxy-capture"
	// /var/run is root:daemon 775: capture's files live in a directory of
	// its own that only root writes. A reboot wipes it, so a try never
	// survives one.
	captureRunDir = "/var/run/secret-proxy-capture"
	// User is the catcher's system user.
	User          = "_secret-proxy-capture"
	pfctlPath     = "/sbin/pfctl"
	launchctlPath = "/bin/launchctl"
	dsclPath      = "/usr/bin/dscl"
)

// pfAnchor sits under Apple's own "com.apple/*", which the stock
// /etc/pf.conf already evaluates: capture never edits that file, and a
// `pfctl -f /etc/pf.conf` (macOS and Internet Sharing do it) keeps it.
const pfAnchor = "com.apple/900.secret-proxy-capture"

// Where the supervisor keeps its event log, its state for `on` and
// `status`, its start count, pf token and launchd jobs (tests point them
// elsewhere).
var (
	captureTryPlist   = captureRunDir + "/" + captureLabel + ".plist"
	captureOnPlist    = "/Library/LaunchDaemons/" + captureLabel + ".plist"
	pfTokenPath       = captureRunDir + "/pftoken"
	captureEventLog   = "/var/log/secret-proxy-capture-events.log"
	captureStatePath  = captureRunDir + "/state.json"
	captureStartsPath = captureRunDir + "/starts"
)

const captureGateMsg = "macOS host capture is experimental, and this build of secret-proxy can't turn it on. To try it (throwaway Macs first), build with -tags capturemac: just build-capture-mac. `capture off` works in every build"

// captureGate: whether try|on|confirm|supervise may run (tests flip it).
var captureGate = captureMacBuilt

var captureUsage = `usage: sudo secret-proxy capture <on|try|confirm|off|status>

Host capture (macOS, EXPERIMENTAL; builds with -tags capturemac only):
every program of your user reaches the proxy without HTTPS_PROXY. pf sends
your TCP 443 connections to non-local addresses through a small catcher; a
host you bound a key to goes to your proxy, every other connection goes on
untouched.

  try [5m]   turn it on for a while: it turns itself off again unless you
             run 'capture confirm' (a reboot also leaves it off)
  confirm    keep what 'try' turned on, also across reboots
  on         turn it on and keep it (try + confirm in one step)
  off        turn it off: new connections are direct at once
             (-purge also removes the daemon, config, binary and user)
  status     on or off, each family's state, the catcher's counters

Flags for on and try:
  -alert CMD          run CMD (sh -c) as you when capture stops protecting
                      or recovers: SECRET_PROXY_EVENT is ` + captureMacUsageEvents + `
  -on-proxy-down M    direct (default) or refuse, as on Linux
  -exclude CIDR       never capture this range (repeat)
  -include CIDR       capture this private, CGNAT or ULA range too (repeat);
                      IPv4 also off the default route (a tailnet), where
                      a probe checks it, IPv6 only by the default route;
                      -exclude wins where both match
  -proxy ADDR         your proxy, when it isn't the config's 'listen'

It fails open: a family whose captured path breaks, or the path an
included range takes off the default route (probes check both every 15 s
and on network changes), goes direct with an alert, and the rules go
when the catcher or its supervisor stops.`

// sysExec runs a system tool with a time limit. Every pfctl, launchctl,
// dscl, scutil and sudo call goes through it, so tests can see that the gate
// keeps them all from running.
var sysExec = func(timeout time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: a system tool by its full path; the only command from outside is the alert one, from root's config
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		err = fmt.Errorf("%s %s: timed out after %s", name, strings.Join(args, " "), timeout)
	}
	return strings.TrimSpace(string(out)), err
}

func pfctl(stdin string, args ...string) (string, error) {
	out, err := sysExec(2*time.Second, stdin, pfctlPath, args...)
	var keep []string
	for l := range strings.SplitSeq(out, "\n") {
		if l != "" && !strings.Contains(l, "ALTQ") && !strings.Contains(l, "pf already enabled") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n"), err
}

func launchctl(args ...string) (string, error) {
	return sysExec(10*time.Second, "", launchctlPath, args...)
}

// pfFlush empties the anchor (an empty ruleset loaded over it: open
// connections keep their states, new ones go direct) and checks that it
// is empty, three tries.
func pfFlush() error {
	var err error
	for i := range 3 {
		if i > 0 {
			time.Sleep(200 * time.Millisecond)
		}
		if _, err = pfctl("", "-a", pfAnchor, "-f", "/dev/null"); err != nil {
			continue
		}
		var nat, rules string
		if nat, err = pfctl("", "-a", pfAnchor, "-s", "nat"); err != nil {
			continue
		}
		if rules, err = pfctl("", "-a", pfAnchor, "-s", "rules"); err != nil {
			continue
		}
		if strings.Contains(nat, "rdr") || strings.Contains(rules, "pass") {
			err = errors.New("the anchor still holds rules after the flush")
			continue
		}
		return nil
	}
	return err
}

func pfEnable() (string, error) {
	out, err := pfctl("", "-E")
	for l := range strings.SplitSeq(out, "\n") {
		if t, ok := strings.CutPrefix(l, "Token : "); ok {
			return strings.TrimSpace(t), nil
		}
	}
	return "", fmt.Errorf("pfctl -E: no token (%v): %s", err, out) //nolint:errorlint // nil when pfctl exits 0 without a token, which %w prints as %!w(<nil>)
}

// pfiocNatlook is XNU's struct pfioc_natlook (bsd/net/pfvar.h, with the
// Apple extensions): four pf_addr, four pf_state_xport unions, af, proto,
// proto_variant, direction. 84 bytes; the ioctl number encodes the size.
type pfiocNatlook struct {
	saddr, daddr, rsaddr, rdaddr       [16]byte
	sxport, dxport, rsxport, rdxport   [4]byte
	af, proto, protoVariant, direction uint8
}

const diocNatlook = 0xC0000000 | unsafe.Sizeof(pfiocNatlook{})<<16 | 'D'<<8 | 23

// natlook asks pf where a redirected connection was going: DIOCNATLOOK
// with the client as source, the catcher's address as destination, PF_OUT.
// XNU refuses it (EPERM) to a caller that isn't root at the time of the
// call, even on a descriptor root opened.
func natlook(pf *os.File, src, dst netip.AddrPort) (netip.AddrPort, error) {
	var nl pfiocNatlook
	if src.Addr().Is4() {
		nl.af = syscall.AF_INET
		a, b := src.Addr().As4(), dst.Addr().As4()
		copy(nl.saddr[:], a[:])
		copy(nl.daddr[:], b[:])
	} else {
		nl.af = syscall.AF_INET6
		a, b := src.Addr().As16(), dst.Addr().As16()
		copy(nl.saddr[:], a[:])
		copy(nl.daddr[:], b[:])
	}
	binary.BigEndian.PutUint16(nl.sxport[:], src.Port())
	binary.BigEndian.PutUint16(nl.dxport[:], dst.Port())
	nl.direction = 2 // PF_OUT
	nl.proto = syscall.IPPROTO_TCP
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, pf.Fd(), diocNatlook, uintptr(unsafe.Pointer(&nl))) //nolint:gosec // G103: the ioctl fills the struct it is given; TestNatlookLayout pins its layout
	if e != 0 {
		return netip.AddrPort{}, e
	}
	var a netip.Addr
	if nl.af == syscall.AF_INET {
		a = netip.AddrFrom4([4]byte(nl.rdaddr[:4]))
	} else {
		a = netip.AddrFrom16(nl.rdaddr)
	}
	return netip.AddrPortFrom(a, binary.BigEndian.Uint16(nl.rdxport[:2])), nil
}

// sysctlRaw reads a sysctl's bytes by name (name2mib, then the value).
func sysctlRaw(name string) ([]byte, error) {
	call := func(mib []int32, old *byte, oldlen *uintptr, nw *byte, nwlen uintptr) syscall.Errno {
		_, _, e := syscall.Syscall6(syscall.SYS___SYSCTL, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), //nolint:gosec // G103: sysctl takes pointers to the name and buffers, alive in the caller
			uintptr(unsafe.Pointer(old)), uintptr(unsafe.Pointer(oldlen)), uintptr(unsafe.Pointer(nw)), nwlen) //nolint:gosec // G103: as above
		return e
	}
	n := []byte(name)
	mib := make([]int32, 12)
	ml := uintptr(len(mib) * 4)
	if e := call([]int32{0, 3}, (*byte)(unsafe.Pointer(&mib[0])), &ml, &n[0], uintptr(len(n))); e != 0 { //nolint:gosec // G103: name2mib writes the mib as bytes, ml of them at most
		return nil, fmt.Errorf("sysctl %s: %w", name, e)
	}
	mib = mib[:ml/4]
	for range 5 {
		var size uintptr
		if e := call(mib, nil, &size, nil, 0); e != 0 {
			return nil, fmt.Errorf("sysctl %s: %w", name, e)
		}
		size += size/4 + 4096 // sockets come and go between the two calls
		buf := make([]byte, size)
		e := call(mib, &buf[0], &size, nil, 0)
		if e == syscall.ENOMEM {
			continue
		}
		if e != 0 {
			return nil, fmt.Errorf("sysctl %s: %w", name, e)
		}
		return buf[:size], nil
	}
	return nil, fmt.Errorf("sysctl %s: kept growing", name)
}

// proxyOwnerCheck: the proxy's port belongs to the captured user. Root
// only (an unprivileged caller sees an empty socket list: errPCBHidden).
func proxyOwnerCheck(proxy netip.AddrPort, uid int) error {
	raw, err := sysctlRaw("net.inet.tcp.pcblist64")
	if err != nil {
		return err
	}
	ls, _, err := parsePCBList64(raw)
	if err != nil {
		return err
	}
	return proxyOwnedBy(ls, proxy, uid)
}

// proxyConnCheck: the proxy-side socket of the catcher's connection from
// catcher to proxy belongs to the captured user (proxyConnOwnedBy). Root
// only, like proxyOwnerCheck. A socket not yet in the table is looked
// for again a few times: a miss costs that connection its swap.
// A variable: tests of serveNatlook replace it.
var proxyConnCheck = func(catcher, proxy netip.AddrPort, uid int) error {
	var err error
	for i := range 4 {
		if i > 0 {
			time.Sleep(5 * time.Millisecond)
		}
		var raw []byte
		if raw, err = sysctlRaw("net.inet.tcp.pcblist64"); err != nil {
			return err
		}
		var conns []pcbConn
		if _, conns, err = parsePCBList64(raw); err != nil {
			return err
		}
		if err = proxyConnOwnedBy(conns, catcher, proxy, uid); !errors.Is(err, errProxyConnNotFound) {
			return err
		}
	}
	return err
}

// answerNatlook answers an 'n' request in resp: where the connection was
// going, and whether it is the include probe's.
func answerNatlook(pf *os.File, req, resp []byte, probes *probePorts) {
	src, to := decodeAP(req[1:19]), decodeAP(req[19:])
	if src.Addr().Is4() != to.Addr().Is4() {
		resp[0] = natError // nonsense from the catcher: never a panic here
		return
	}
	dst, err := natlook(pf, src, to)
	switch {
	case err == nil:
		encodeAP(resp[1:], dst)
		if probes.is(src, dst) {
			resp[0] = natProbe
		}
	case errors.Is(err, syscall.ENOENT):
		resp[0] = natNoState
	default:
		resp[0] = natError
	}
}

// serveNatlook answers the catcher until the socketpair closes.
func serveNatlook(log *slog.Logger, pf *os.File, conn *os.File, cfg *Config, probes *probePorts) {
	req, resp := make([]byte, natReqLen), make([]byte, natRespLen)
	proxy := netip.MustParseAddrPort(cfg.Proxy)
	lastOwner := "<nil>"
	var connWarned time.Time
	for {
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		clear(resp)
		switch req[0] {
		case 'n':
			answerNatlook(pf, req, resp, probes)
		case 'o':
			err := proxyOwnerCheck(proxy, cfg.UID)
			if msg := fmt.Sprint(err); msg != lastOwner {
				lastOwner = msg
				if err != nil {
					log.Warn("proxy port check", "err", msg)
				} else {
					log.Info("proxy port check: the captured user's")
				}
			}
			if err != nil {
				resp[0] = natNotOwner
			}
		case 'p':
			// Asked before each CONNECT, the one that carries the token:
			// never a cached answer.
			resp[0] = natNotOwner // a yes only where it's proven
			catcher, to := decodeAP(req[1:19]), decodeAP(req[19:])
			if to != UnmapAddrPort(proxy) {
				resp[0] = natError // only the proxy's connections are vouched for
				break
			}
			if err := proxyConnCheck(catcher, proxy, cfg.UID); err != nil {
				if time.Since(connWarned) >= 10*time.Second {
					connWarned = time.Now()
					log.Warn("proxy connection check: the catcher's token stays home (someone else's socket took the connection?)", "err", err.Error())
				}
				break
			}
			resp[0] = natOK
		default:
			return
		}
		if _, err := conn.Write(resp); err != nil {
			return
		}
	}
}

// The catcher's end of the socketpair.
var (
	natConn net.Conn
	natMu   sync.Mutex
)

// askSupervisor sends one request and reads its answer. A supervisor
// that doesn't answer in 1 s (stopped, hung), or a pair that fails, ends
// the catcher: an answer that comes late would be read as the next
// question's, so nothing on the pair is trusted again. The supervisor
// (or, when it is stuck, the flusher) then empties the rules.
func askSupervisor(op byte, a, b netip.AddrPort) []byte {
	natMu.Lock()
	defer natMu.Unlock()
	resp := make([]byte, natRespLen)
	err := natConn.SetDeadline(time.Now().Add(time.Second))
	if err == nil {
		_, err = natConn.Write(natRequest(op, a, b))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "catcher: can't ask the supervisor, exiting:", err)
		os.Exit(4) //nolint:gocritic // exitAfterDefer: natMu stays held on purpose, so nothing else is asked on a pair that failed
	}
	if _, err := io.ReadFull(natConn, resp); err != nil {
		fmt.Fprintln(os.Stderr, "catcher: the supervisor didn't answer in 1 s, exiting:", err)
		os.Exit(4)
	}
	return resp
}

// ownAddrs is this host's addresses, read again every 5 s.
var ownAddrs = &addrCache{ttl: 5 * time.Second, read: hostAddrs}

func hostAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

// onLink6 is this host's global IPv6 prefixes (the LAN's public /64).
func onLink6() []netip.Prefix {
	var ps []netip.Prefix
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, _ := netip.AddrFromSlice(n.IP)
		ones, _ := n.Mask.Size()
		if ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && ones >= 48 && ones < 128 {
			ps = append(ps, netip.PrefixFrom(ip, ones).Masked())
		}
	}
	return ps
}

// originalDst is the address a redirected connection's client dialed.
// A connection from loopback was never redirected (the rdr rules skip
// loopback sources): someone dialed the port (status, the watchdog), so
// its own local address comes back, which the catcher answers with the
// counters. A redirected one pf has no state for, or one bound for this
// host itself (it would loop), is unknown: reset.
func originalDst(c net.Conn) (netip.AddrPort, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return netip.AddrPort{}, errors.New("not a TCP connection")
	}
	ra, ok1 := tc.RemoteAddr().(*net.TCPAddr)
	la, ok2 := tc.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return netip.AddrPort{}, fmt.Errorf("%w: the connection has no addresses", errOrigDstUnknown)
	}
	r, l := UnmapAddrPort(ra.AddrPort()), UnmapAddrPort(la.AddrPort())
	if r.Addr().IsLoopback() {
		return l, nil
	}
	resp := askSupervisor('n', r, l)
	if resp[0] == natProbe {
		return decodeAP(resp[1:]), errProbeConn
	}
	if resp[0] != natOK {
		return netip.AddrPort{}, fmt.Errorf("%w: natlook answered %d", errOrigDstUnknown, resp[0])
	}
	dst := decodeAP(resp[1:])
	// Fresh: a cached miss could loop.
	own, err := hostAddrs()
	if err != nil || len(own) == 0 {
		return netip.AddrPort{}, fmt.Errorf("%w: this host's addresses can't be read, so %s can't be told apart from them", errOrigDstUnknown, dst)
	}
	if slices.Contains(own, dst.Addr()) {
		return netip.AddrPort{}, fmt.Errorf("%w: %s is this host", errOrigDstUnknown, dst)
	}
	return dst, nil
}

// captureServeDarwin is the catcher, run by the supervisor as User
// with fd 3 = the socketpair, fd 4 = lifeline, fd 5 = event channel.
func captureServeDarwin(cfgPath string) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	if os.Getuid() == cfg.UID || os.Getuid() == 0 {
		return fmt.Errorf("the catcher runs under its own user, neither root nor uid %d", cfg.UID)
	}
	natFile := os.NewFile(3, "natlook")
	life, ev := os.NewFile(4, "lifeline"), os.NewFile(5, "events")
	if natFile == nil || life == nil || ev == nil {
		return errors.New("capture serve is started by capture supervise")
	}
	if natConn, err = net.FileConn(natFile); err != nil { // deadlines need the poller
		return err
	}
	natFile.Close()
	go func() {
		_, _ = io.Copy(io.Discard, life) // however it ends, the other end is closed
		os.Exit(3)                       // the supervisor is gone
	}()
	var evMu sync.Mutex
	send := func(s string) {
		evMu.Lock()
		defer evMu.Unlock()
		if _, err := io.WriteString(ev, s+"\n"); err != nil {
			os.Exit(3)
		}
	}
	ct := NewCatcher(cfg, log, Options{
		OrigDst: originalDst,
		Token:   os.Getenv(catcherTokenEnv),
		Event:   func(name string) { send("event " + name) },
		ProxyCheck: func() error {
			if askSupervisor('o', netip.AddrPort{}, netip.AddrPort{})[0] != natOK {
				return fmt.Errorf("port %s: not held by uid %d, or nothing listens (the supervisor's log says which)", cfg.Proxy, cfg.UID)
			}
			return nil
		},
		ConnCheck: func(local, remote netip.AddrPort) error {
			if askSupervisor('p', local, remote)[0] != natOK {
				return fmt.Errorf("the connection to %s reached a socket that isn't uid %d's (the supervisor's log says why)", cfg.Proxy, cfg.UID)
			}
			return nil
		},
	})
	port := strconv.Itoa(cfg.Port)
	ln4, err := net.Listen("tcp4", "127.0.0.1:"+port) //nolint:noctx // no context here: a listen doesn't block, and the process ends with it
	if err != nil {
		return err
	}
	ln6, err := net.Listen("tcp6", "[::1]:"+port) //nolint:noctx // as ln4
	if err != nil {
		return fmt.Errorf("[::1]:%s: %w", port, err)
	}
	ct.v6 = true
	errc := make(chan error, 2)
	go func() { errc <- ct.Serve(ln4) }()
	go func() { errc <- ct.Serve(ln6) }()
	go ct.WatchProxy(context.Background())
	send("ready")
	return <-errc
}

// captureState is what the supervisor tells `capture on` and `status`.
type captureState struct {
	PID       int    `json:"pid"`
	V4        string `json:"v4"` // captured, direct, no-route, checking
	V6        string `json:"v6"`
	Incl      string `json:"incl,omitempty"` // the include probe's verdict; empty: nothing off the default route to probe
	Probed    bool   `json:"probed"`         // every family has a verdict
	RulesLost bool   `json:"rules_lost"`
	Until     int64  `json:"until,omitzero"`
	// InclIfs are the interfaces the included ranges' rule is on, off the
	// default route; always written (absent: an older daemon), for doctor.
	InclIfs *[]string `json:"incl_ifs,omitempty"`
}

// supervisor is `capture supervise`'s state.
type supervisor struct {
	log      *slog.Logger
	cfg      *Config
	cfgPath  string
	pf       *os.File
	cuid     uint32 // the catcher's user
	cgid     uint32
	ugid     uint32 // the captured user's primary group, for probes
	deadline time.Time
	sig      chan os.Signal
	beat     *os.File
	// flusherDied closes when the flusher is gone: the job starts over.
	flusherDied chan struct{}
	token       string
	alerts      *alerter

	fam4, fam6   familyProbe
	last4, last6 probeOutcome
	seen4, seen6 bool        // a probe of the family finished
	famIncl      familyProbe // the included ranges off the default route
	lastIncl     probeOutcome
	seenIncl     bool
	// inclLive is the include probe's addresses while rules that redirect
	// them are loaded, nil otherwise: the prober (another goroutine) dials
	// them only then.
	inclLive   atomic.Pointer[[]inclProbe]
	probePorts probePorts // the include probe's connections in flight
	inclIfs    string     // the interfaces the included ranges were last taken on
	inclNone   bool       // IPv4 is included, but no interface off the default route takes it
	// runProbe runs one probe (s.probe; tests replace it).
	runProbe       func(gid uint32, args ...string) probeOutcome
	rulesLost      bool
	stateErr       bool                        // the last state write failed (logged once)
	flushFailing   bool                        // flush-failed raised, not yet followed by a good flush
	rulesBack      bool                        // the rules just came back: probe again at once
	routeIf        func(netip.AddrPort) string // tests replace it
	loaded         string
	addrsStale     bool // the last address read failed: logged once per stretch
	checkFails     int  // pfCheck's failures in a row; kept across catchers, so a pf that stays broken reaches the give-up
	capturingSince time.Time
}

func (s *supervisor) event(name string) {
	s.log.Warn("capture event", "event", name)
	if f, err := os.OpenFile(captureEventLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644); err == nil { //nolint:gosec // G302: event names and times, for the user to read
		fmt.Fprintf(f, "%s %s\n", time.Now().Format(time.RFC3339Nano), name)
		f.Close()
	}
	s.alerts.send(name)
}

func (s *supervisor) doBeat() {
	_, _ = s.beat.Write([]byte{1}) // it fails once the flusher is gone, which flusherDied tells the main loop
}

func (s *supervisor) families() pfFamilies {
	ifOf := routeIf
	if s.routeIf != nil {
		ifOf = s.routeIf
	}
	f := pfFamilies{V4: !s.fam4.Down, V6: !s.fam6.Down, If4: ifOf(probeAddr4), If6: ifOf(probeAddr6), InclDown: s.famIncl.Down}
	// The probe's group must be the catcher's own: shared with the
	// captured user's processes, the probe's rule would take theirs too.
	if s.cgid != 0 && s.cgid != s.ugid {
		f.ProbeGID = s.cgid
	}
	return f
}

// rulesGone: the anchor was emptied, so nothing redirects the include
// probe's addresses any more.
func (s *supervisor) rulesGone() {
	s.inclLive.Store(nil)
}

// routeIf is the interface a connection to dst would leave by: a UDP
// "connect" picks the route and sends nothing.
func routeIf(dst netip.AddrPort) string {
	network := "udp4"
	if dst.Addr().Is6() {
		network = "udp6"
	}
	c, err := net.Dial(network, dst.String()) //nolint:noctx // a UDP "connect" to an address doesn't block
	if err != nil {
		return ""
	}
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	c.Close()
	if !ok {
		return ""
	}
	la := ua.AddrPort().Addr().Unmap()
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok && ip.Unmap() == la {
					return i.Name
				}
			}
		}
	}
	return ""
}

// loadRules loads the rules for the families in effect, when they differ
// from what is loaded (or always, with force).
func (s *supervisor) loadRules(force bool) error {
	if s.rulesLost && !force {
		return nil // emptied on purpose until pf is back
	}
	own, err := ownAddrs.get()
	switch {
	case own == nil:
		return err // never rules without this host's addresses
	case err != nil && !s.addrsStale:
		s.addrsStale = true
		s.log.Warn("rules keep the last list of this host's addresses", "err", err.Error())
	case err == nil && s.addrsStale:
		s.addrsStale = false
		s.log.Info("this host's addresses read again")
	}
	fams := s.families()
	// The include probe runs while IPv4's own rule is loaded: the
	// included ranges' rule rides with it.
	if fams.V4 && pfIfName(fams.If4) && fams.If4 != "lo0" && fams.ProbeGID != 0 {
		ifOf := routeIf
		if s.routeIf != nil {
			ifOf = s.routeIf
		}
		if fams.InclProbes, err = includeProbes(s.cfg, own, fams.If4, ifOf); err != nil {
			return err
		}
	}
	rules, err := pfRules(s.cfg, own, onLink6(), fams)
	if err != nil {
		return err
	}
	if !force && rules == s.loaded {
		return nil
	}
	s.rulesGone() // until the new rules are in
	// The state file lists the include rule's interfaces for doctor: it is
	// written whenever the rules change, not only after a probe round.
	defer s.writeState()
	if out, err := pfctl(rules, "-a", pfAnchor, "-f", "-"); err != nil {
		s.loaded = "" // unknown now: the next load, even unforced, tries again
		return fmt.Errorf("%w: %s", err, out)
	}
	s.loaded = rules
	if len(fams.InclProbes) > 0 {
		s.inclLive.Store(&fams.InclProbes)
	}
	// Which interfaces take the included ranges off the default route
	// (none: only the default route's rule takes them), logged when it
	// changes and shown by status.
	var ifs []string
	for _, p := range fams.InclProbes {
		ifs = append(ifs, p.If)
	}
	incl4, _ := includedRanges(s.cfg, ownPrefixes(own))
	s.inclNone = len(incl4) > 0 && len(ifs) == 0 && fams.V4 && pfIfName(fams.If4)
	if now := strings.Join(ifs, " "); len(incl4) > 0 && now != s.inclIfs {
		s.inclIfs = now
		s.log.Info("included ranges off the default route: taken on these interfaces, each probed", "interfaces", now)
	}
	return nil
}

// pfLost says why pf doesn't reach capture's anchor, "" when it does: pf
// enabled, the main ruleset still evaluating com.apple/*.
func (s *supervisor) pfLost() (string, error) {
	out, err := pfctl("", "-s", "info")
	s.doBeat()
	if err != nil {
		return "", err
	}
	if !strings.Contains(out, "Status: Enabled") {
		return "pf was disabled", nil
	}
	out, err = pfctl("", "-s", "nat")
	s.doBeat()
	if err != nil {
		return "", err
	}
	if !strings.Contains(out, `rdr-anchor "com.apple/*"`) {
		return "the main ruleset no longer reaches com.apple/*", nil
	}
	return "", nil
}

// keepEmpty empties the anchor while capture is lost, whatever loaded it
// meanwhile: one alert per failing stretch, not one per check.
func (s *supervisor) keepEmpty() {
	err := pfFlush()
	if err != nil && !s.flushFailing {
		s.event(eventFlushFailed)
	}
	s.flushFailing = err != nil
	s.doBeat()
}

// pfCheck: pf reaching the anchor (pfLost), our rules in place. A
// deliberate `pfctl -d` or a foreign main ruleset is not fought: capture
// is lost (alerted) until it comes back. Rules lost from the anchor alone
// are put back.
func (s *supervisor) pfCheck() error {
	lost, err := s.pfLost()
	if err != nil {
		return err
	}
	if lost == "" && !s.rulesLost { // after a loss it is empty on purpose: loaded below
		out, err := pfctl("", "-a", pfAnchor, "-s", "nat")
		s.doBeat()
		if err != nil {
			return err
		}
		if !strings.Contains(out, "port "+strconv.Itoa(s.cfg.Port)) {
			s.log.Error("the anchor lost its rules: loading them again")
			if err := s.loadRules(true); err != nil {
				return err
			}
			s.doBeat()
		}
	}
	switch {
	case lost != "" && s.rulesLost:
		s.keepEmpty()
	case lost != "":
		s.rulesLost = true
		s.log.Error("capture not in effect", "why", lost)
		// Half a ruleset (filter anchors kept, rdr-anchor gone) would send
		// route-to'd SYNs nowhere: empty ours until pf is whole again.
		s.rulesGone()
		err := pfFlush()
		if err != nil {
			s.event(eventFlushFailed)
		}
		s.flushFailing = err != nil
		s.loaded = ""
		s.event(eventRulesLost)
		s.writeState()
	case s.rulesLost:
		if err := s.loadRules(true); err != nil {
			// Still lost: the next check tries again. pf reads the anchor
			// again, so rules a failed flush left there would take
			// connections with no probe watching them.
			s.keepEmpty()
			return err
		}
		s.doBeat()
		s.rulesLost = false
		s.event(eventRulesBack)
		s.writeState()
		s.rulesBack = true
	}
	return nil
}

func famState(f familyProbe, last probeOutcome, seen bool) string {
	switch {
	case f.Down:
		return "direct"
	case !seen:
		return "checking"
	case last == probeNoRoute:
		return "no-route"
	case last == probeFailed:
		return "checking"
	}
	return "captured"
}

func (s *supervisor) writeState() {
	st := captureState{PID: os.Getpid(), V4: famState(s.fam4, s.last4, s.seen4), V6: famState(s.fam6, s.last6, s.seen6), RulesLost: s.rulesLost}
	p := s.inclLive.Load()
	switch {
	case p != nil && len(*p) > 0 || s.famIncl.Down:
		st.Incl = famState(s.famIncl, s.lastIncl, s.seenIncl)
	case s.inclNone:
		st.Incl = "none"
	}
	ifs := []string{}
	if p != nil {
		for _, q := range *p {
			ifs = append(ifs, q.If)
		}
	}
	st.InclIfs = &ifs
	// The families decide whether capture took; the include verdict
	// comes when it comes (status shows it).
	st.Probed = st.V4 != "checking" && st.V6 != "checking"
	if !s.deadline.IsZero() {
		st.Until = time.Now().Add(time.Until(s.deadline)).Unix()
	}
	b, err := json.Marshal(st)
	if err == nil {
		err = files.WriteAtomic(captureStatePath, append(b, '\n'), 0o644)
	}
	if err != nil && !s.stateErr {
		s.log.Error("state file: capture status says off or an old verdict, and capture on, try and confirm wait for it in vain and turn capture off", "err", err.Error())
	}
	s.stateErr = err != nil
}

// familyRound is one probe round's outcome per family, and the include
// probe's, with the addresses it dialed (inclOf).
type familyRound struct {
	v4, v6, incl probeOutcome
	inclOf       *[]inclProbe
}

// probe runs `capture probe ARGS` as the captured user, with group gid.
func (s *supervisor) probe(gid uint32, args ...string) probeOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, captureBin, append([]string{"capture", "probe"}, args...)...)             //nolint:gosec // G204: our own root-only binary; the supervisor builds the arguments
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(s.cfg.UID), Gid: gid}} //nolint:gosec // G115: Validate, on every load, keeps the uid a regular user's and under 1<<32-1
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return probeOK
	case errors.As(err, &ee) && ee.ExitCode() == 3:
		return probeNoRoute
	case errors.As(err, &ee) && ee.ExitCode() == 4:
		return probeUnsure // its port was taken: no verdict
	}
	return probeFailed
}

// probeIncl dials each include probe address, as the captured user with
// the catcher's group (the group its own rule matches). Failed when one
// fails; no route when there is nothing to dial, or the rules changed
// meanwhile (this round says nothing then).
func (s *supervisor) probeIncl(ctx context.Context) (probeOutcome, *[]inclProbe) {
	p := s.inclLive.Load()
	if p == nil {
		return probeNoRoute, nil
	}
	run := s.runProbe
	if run == nil {
		run = s.probe
	}
	out := probeNoRoute
	for _, ip := range *p {
		if ctx.Err() != nil || s.inclLive.Load() != p {
			return probeUnsure, p
		}
		o := s.probeFrom(run, ip.Addr)
		switch o {
		case probeFailed:
			out = probeFailed
		case probeOK:
			if out != probeFailed {
				out = probeOK
			}
		case probeNoRoute:
		case probeUnsure:
			return probeUnsure, p
		}
	}
	if s.inclLive.Load() != p {
		return probeUnsure, p // the rules changed meanwhile: not what was dialed
	}
	return out, p
}

// probeSilent is the include probe's connection (macOS): from port, to
// addr, and it sends nothing. The catcher, told by the supervisor that
// this is the probe's connection, answers first; anything else (a real
// host there, when nothing redirected it) gets no byte from it.
func probeSilent(addr netip.AddrPort, port int) (probeOutcome, error) {
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{Port: port}}
	c, err := d.Dial("tcp4", addr.String())
	if err != nil {
		switch {
		case errors.Is(err, syscall.EADDRINUSE):
			return probeUnsure, nil
		case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL):
			return probeNoRoute, nil
		}
		return probeFailed, fmt.Errorf("tcp4: a connection to %s wasn't redirected (%w)", addr, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, len(ProbeReply))
	if _, err := io.ReadFull(c, reply); err != nil || string(reply) != ProbeReply {
		return probeFailed, fmt.Errorf("tcp4: the catcher didn't answer on %s", addr)
	}
	return probeOK, nil
}

// probeFrom runs one include probe from a port of its own, so natlook
// can tell its connection from a program's to the same address. A port
// that is taken is tried again with another, three times: unsure only
// then, so something holding ports can't freeze the verdict cheaply.
func (s *supervisor) probeFrom(run func(uint32, ...string) probeOutcome, a netip.Addr) probeOutcome {
	for range 3 {
		var r [2]byte
		_, _ = crand.Read(r[:])
		port := 49152 + binary.BigEndian.Uint16(r[:])%16384
		if !s.probePorts.add(port, a) {
			continue
		}
		o := run(s.cgid, "-addr", a.String(), "-port", strconv.Itoa(int(port)))
		s.probePorts.remove(port)
		if o != probeUnsure {
			return o
		}
	}
	return probeUnsure
}

// prober runs both families' probes, and the include probe, every 15 s,
// and soon after a kick.
func (s *supervisor) prober(ctx context.Context, kick <-chan struct{}, out chan<- familyRound) {
	for {
		last := time.Now()
		run := s.runProbe
		if run == nil {
			run = s.probe
		}
		r := familyRound{v4: run(s.ugid, "-family", "4"), v6: run(s.ugid, "-family", "6")}
		r.incl, r.inclOf = s.probeIncl(ctx)
		select {
		case out <- r:
		case <-ctx.Done():
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-kick:
			// A burst of route messages is one change; and never more
			// than a round every 5 s, whatever the network does.
			time.Sleep(time.Second)
			if wait := 5*time.Second - time.Since(last); wait > 0 {
				time.Sleep(wait)
			}
			for len(kick) > 0 {
				<-kick
			}
		case <-time.After(15 * time.Second):
		}
	}
}

// applyProbe takes a round's outcome: a family's verdict that changed
// reloads the rules and alerts. It says whether a family is unsure (one
// failure), so the caller probes again at once.
func (s *supervisor) applyProbe(r familyRound) (again bool) {
	if s.rulesLost {
		return false // no rules, nothing for a probe to prove
	}
	s.last4, s.last6, s.seen4, s.seen6 = r.v4, r.v6, true, true
	switch {
	case r.inclOf != s.inclLive.Load():
		r.incl = probeUnsure // dialed under rules since replaced
	case r.incl == probeNoRoute:
	case r.v4 != probeOK:
		// The include path is IPv4's too: its own probe speaks for both
		// (and its rule takes the included ranges' with it).
		r.incl = probeUnsure
	}
	if r.incl != probeUnsure {
		s.lastIncl, s.seenIncl = r.incl, true
	}
	changed := false
	for _, f := range []struct {
		p          *familyProbe
		o          probeOutcome
		down, back string
		name       string
	}{
		{&s.fam4, r.v4, eventIPv4Direct, eventIPv4Back, "IPv4"},
		{&s.fam6, r.v6, eventIPv6Direct, eventIPv6Back, "IPv6"},
		{&s.famIncl, r.incl, eventIncludeDirect, eventIncludeBack, "-include off the default route"},
	} {
		if f.p.observe(f.o) {
			changed = true
			if f.p.Down {
				s.log.Error("the captured path is broken: this family's 443 goes direct", "family", f.name)
				s.event(f.down)
			} else {
				s.log.Info("the captured path works again", "family", f.name)
				s.event(f.back)
			}
		}
		if f.p.fails == 1 || f.p.Down && f.p.oks == 1 {
			again = true
		}
	}
	if changed {
		if err := s.loadRules(false); err != nil {
			s.log.Error("loading rules", "err", err.Error())
		}
	}
	s.writeState()
	return again
}

// watchRoutes sends on kick whenever the routing table or an address
// changes (a PF_ROUTE socket; no exec).
func watchRoutes(kick chan<- struct{}) {
	syscall.ForkLock.RLock()
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err == nil {
		syscall.CloseOnExec(fd) // never into a probe or a catcher
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return
	}
	f := os.NewFile(uintptr(fd), "route")
	buf := make([]byte, 2048)
	for {
		n, err := f.Read(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		switch buf[3] { // rtm_type
		case syscall.RTM_ADD, syscall.RTM_DELETE, syscall.RTM_CHANGE:
			// rtm_flags (offset 8 in a route message): ARP/NDP entries
			// come and go all the time and change no route that matters.
			if fl := binary.NativeEndian.Uint32(buf[8:]); fl&(syscall.RTF_LLINFO|syscall.RTF_WASCLONED) != 0 {
				continue
			}
			select {
			case kick <- struct{}{}:
			default:
			}
		case syscall.RTM_NEWADDR, syscall.RTM_DELADDR, syscall.RTM_IFINFO:
			select {
			case kick <- struct{}{}:
			default:
			}
		}
	}
}

// catcherAlive: the catcher answers its port, in a second.
func catcherAlive(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second) //nolint:noctx // bounded by its timeout
	if err != nil {
		return false
	}
	defer c.Close()
	if c.SetDeadline(time.Now().Add(time.Second)) != nil {
		return false // closed already; and never a read that could hang the watchdog
	}
	var st Stats
	return json.NewDecoder(c).Decode(&st) == nil
}

// tooManyStarts counts this job's starts across launchd's restarts: a
// supervisor that fails early, every time, gives up after five in two
// minutes instead of looping every second. A run that captured for a
// minute clears the count.
func tooManyStarts(log *slog.Logger) bool {
	var times []int64
	if b, err := os.ReadFile(captureStartsPath); err == nil {
		for f := range strings.FieldsSeq(string(b)) {
			if t, err := strconv.ParseInt(f, 10, 64); err == nil {
				times = append(times, t)
			}
		}
	}
	now := time.Now().Unix()
	times = slices.DeleteFunc(times, func(t int64) bool { return now-t > 120 || t > now })
	times = append(times, now)
	if len(times) > 5 {
		os.Remove(captureStartsPath)
		return true
	}
	var b strings.Builder
	for _, t := range times {
		fmt.Fprintln(&b, t)
	}
	if err := files.WriteAtomic(captureStartsPath, []byte(b.String()), 0o600); err != nil {
		log.Error("start count: a supervisor that keeps failing early won't give up after five starts", "err", err.Error())
	}
	return false
}

// captureSupervise is the launchd daemon (root).
func captureSupervise(cfgPath string, until int64) error {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	s := &supervisor{log: log, cfgPath: cfgPath, alerts: newAlerter(log)}
	defer s.alerts.wait(30 * time.Second)
	if !captureGate {
		log.Error(captureGateMsg)
		return nil // exit 0: launchd leaves it down
	}
	// Whatever a supervisor that died left: gone before anything else,
	// its pf reference included (so `capture off` leaves pf as found).
	// Under the run lock, so a second supervisor never empties a live
	// job's anchor; an earlier job's flusher holds it while it empties.
	startFlush := func() {
		if err := pfFlush(); err != nil {
			log.Error("flush at start", "err", err.Error())
			s.event(eventFlushFailed)
		}
	}
	if err := ensureRunDir(); err != nil {
		startFlush()
		log.Error("capture's run directory", "err", err.Error())
		s.event(eventGaveUp)
		return nil // exit 0: nothing a restart would fix
	}
	lock, err := lockRun(15 * time.Second)
	if err != nil {
		return fmt.Errorf("the run lock (another supervisor runs?): %w", err)
	}
	defer lock.Close()
	startFlush()
	if old, err := os.ReadFile(pfTokenPath); err == nil {
		// Best effort: a reference pf no longer has fails too, and one it
		// keeps only leaves pf enabled, without capture's rules, until a
		// reboot.
		_, _ = pfctl("", "-X", strings.TrimSpace(string(old)))
		os.Remove(pfTokenPath)
	}
	if tooManyStarts(log) {
		log.Error("capture keeps failing to start: giving up (sudo secret-proxy capture on starts it again)")
		s.event(eventGaveUp)
		return nil
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	s.cfg = cfg
	if until > 0 {
		// Read once: from here on the monotonic clock counts, not the wall.
		s.deadline = time.Now().Add(time.Until(time.Unix(until, 0)))
		if !time.Now().Before(s.deadline) {
			return captureExpire(s)
		}
	}
	u, err := user.LookupId(strconv.Itoa(cfg.UID))
	if err != nil {
		return fmt.Errorf("captured user %d: %w", cfg.UID, err)
	}
	g, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return fmt.Errorf("captured user %d: gid %q", cfg.UID, u.Gid)
	}
	s.ugid = uint32(g)
	if s.cuid, s.cgid, err = catcherIDs(cfg.UID); err != nil {
		return err
	}
	if s.cgid == s.ugid {
		return fmt.Errorf("the catcher's user %s shares group %d with the captured user: want a group of its own", User, s.cgid)
	}
	if s.pf, err = os.OpenFile("/dev/pf", os.O_RDONLY, 0); err != nil {
		return err
	}
	if s.token, err = pfEnable(); err != nil {
		return err
	}
	savePFToken(log, s.token)
	defer func() {
		_, _ = pfctl("", "-X", s.token) // best effort, as the old token above
		os.Remove(pfTokenPath)
	}()
	if s.beat, s.flusherDied, err = startFlusher(); err != nil {
		return err
	}
	s.sig = make(chan os.Signal, 1)
	signal.Notify(s.sig, syscall.SIGTERM, syscall.SIGINT)
	kick := make(chan struct{}, 1)
	go watchRoutes(kick)
	var crashes []time.Time
	for {
		why := s.runCatcher(kick)
		switch why {
		case "flusher":
			return errors.New("the flusher exited") // launchd starts the job over
		case "signal":
			// launchd's bootout (capture off) or a shutdown: not an alert.
			// Non-zero, so a stray SIGTERM gets the job restarted.
			log.Info("stopped by a signal")
			os.Remove(captureStatePath)
			return errors.New("stopped by a signal")
		case "deadline":
			return captureExpire(s)
		}
		s.event(eventStopped)
		now := time.Now()
		crashes = append(crashes, now)
		crashes = slices.DeleteFunc(crashes, func(t time.Time) bool { return now.Sub(t) > time.Minute })
		if len(crashes) >= 5 {
			s.event(eventGaveUp)
			os.Remove(captureStatePath)
			return nil // exit 0: launchd's KeepAlive{SuccessfulExit:false} leaves it off
		}
		for range 2 {
			s.doBeat()
			time.Sleep(500 * time.Millisecond)
		}
	}
}

// catcherIDs is the catcher's own hidden user: never root, never the
// captured user, never a regular account.
func catcherIDs(captured int) (uint32, uint32, error) {
	u, err := user.Lookup(User)
	if err != nil {
		return 0, 0, fmt.Errorf("the catcher's user %s: %w (sudo secret-proxy capture on creates it)", User, err)
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 || gid == 0 || int(uid) == captured || uid >= captureMinUID {
		return 0, 0, fmt.Errorf("the catcher's user %s has uid %s gid %s: want a system id, not root nor the captured user", User, u.Uid, u.Gid)
	}
	return uint32(uid), uint32(gid), nil
}

// captureExpire ends a `try` nobody confirmed.
func captureExpire(s *supervisor) error {
	if err := pfFlush(); err != nil {
		s.event(eventFlushFailed)
	}
	os.Remove(captureTryPlist)
	os.Remove(captureStatePath)
	s.log.Info("capture try expired: off")
	return nil // exit 0: not restarted
}

// startFlusher starts `capture flusher` (root) and returns the pipe it
// watches. If the flusher dies, the job starts over.
//
// Its own process group: launchd kills a dead job's process group, and
// the flusher must outlive the supervisor to do its one job.
func startFlusher() (*os.File, chan struct{}, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(self, "capture", "flusher") //nolint:gosec // G204: this binary, with fixed arguments
	cmd.ExtraFiles = []*os.File{r}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	r.Close()
	died := make(chan struct{})
	go func() {
		_ = cmd.Wait() // whatever its status, it is gone
		close(died)
	}()
	return w, died, nil
}

// flushAbandoned empties the anchor of a supervisor that is gone.
func flushAbandoned() {
	// A newer job already runs (it holds the lock): its rules are its
	// own. Otherwise hold the lock while emptying. Any other lock error:
	// flush anyway, failing open.
	lock, lerr := lockRun(0)
	if errors.Is(lerr, syscall.EWOULDBLOCK) {
		fmt.Fprintln(os.Stderr, "flusher: the supervisor is gone and a new one runs: leaving its rules")
		return
	}
	if lerr == nil {
		defer lock.Close()
	}
	err := pfFlush()
	for i := 0; err != nil && i < 5; i++ {
		time.Sleep(time.Second)
		err = pfFlush()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "flusher: the supervisor is gone and the anchor could not be emptied:", err)
	} else {
		fmt.Fprintln(os.Stderr, "flusher: the supervisor is gone: anchor emptied")
	}
}

// captureFlusher is that child: fd 3 carries a byte every 500 ms from the
// supervisor's main loop. It empties the anchor when the pipe closes (the
// supervisor died) or the beat stops for 3 s (stopped, hung, or stuck in
// a check that can't finish).
func captureFlusher() error {
	in := os.NewFile(3, "beat")
	if in == nil {
		return errors.New("capture flusher is started by capture supervise")
	}
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	beats := make(chan bool)
	go func() {
		b := make([]byte, 64)
		for {
			if _, err := in.Read(b); err != nil {
				close(beats)
				return
			}
			beats <- true
		}
	}()
	flushed := false
	timer := time.NewTimer(3 * time.Second)
	for {
		select {
		case _, ok := <-beats:
			if !ok {
				flushAbandoned()
				return nil
			}
			flushed = false // it beats again; its own check reloads the rules
			timer.Reset(3 * time.Second)
		case <-timer.C:
			if !flushed {
				fmt.Fprintln(os.Stderr, "flusher: no beat for 3 s: emptying the anchor")
				if err := pfFlush(); err != nil {
					fmt.Fprintln(os.Stderr, "flusher: the anchor could not be emptied, trying again:", err)
				} else {
					flushed = true
				}
			}
			timer.Reset(time.Second)
		}
	}
}

// runCatcher runs one catcher until it exits, a signal or the deadline.
// The anchor is emptied before it returns, and before the catcher is
// killed, so no connection goes to a dead port on the way out.
//
// One function on purpose: its defers hold the catcher's pipes and token
// for exactly as long as it runs, and a helper that returned would drop
// them. Its complexity stays in the lint baseline, a ceiling, not behind
// a nolint.
func (s *supervisor) runCatcher(kick chan struct{}) string {
	log, cfg := s.log, s.cfg
	lifeR, lifeW, err := os.Pipe()
	if err != nil {
		return "exited"
	}
	defer lifeW.Close()
	evR, evW, err := os.Pipe()
	if err != nil {
		lifeR.Close()
		return "exited"
	}
	defer evR.Close()
	// Close-on-exec: the supervisor's end must reach no child (a probe, a
	// pfctl); the catcher gets its own end as fd 3 through ExtraFiles.
	syscall.ForkLock.RLock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err == nil {
		syscall.CloseOnExec(fds[0])
		syscall.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		lifeR.Close()
		evW.Close()
		return "exited"
	}
	natMine, natTheirs := os.NewFile(uintptr(fds[0]), "natlook"), os.NewFile(uintptr(fds[1]), "natlook")
	defer natMine.Close()
	go serveNatlook(log, s.pf, natMine, cfg, &s.probePorts)
	self, _ := os.Executable()
	cmd := exec.Command(self, "capture", "serve", "-config", s.cfgPath) //nolint:gosec // G204: this binary, with the config path launchd's job gave
	cmd.ExtraFiles = []*os.File{natTheirs, lifeR, evW}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	// The proxy serves only its own user's processes, and the catcher's
	// aren't visible to it: a token, new at every start, vouches for the
	// catcher (app's peer.go). A failure costs only interception (a 403, so
	// placeholders go out unswapped), so the catcher still starts.
	if tok, err := writeCatcherToken(cfg.UID); err != nil {
		log.Error("catcher token: the proxy will refuse this catcher, so captured connections go out unswapped until it starts again", "err", err.Error())
	} else {
		cmd.Env = append(cmd.Env, catcherTokenEnv+"="+tok)
		defer os.Remove(TokenPath) // good only while this catcher runs
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: s.cuid, Gid: s.cgid, Groups: []uint32{}}}
	err = cmd.Start()
	lifeR.Close()
	evW.Close()
	natTheirs.Close()
	if err != nil {
		log.Error("catcher start", "err", err.Error())
		return "exited"
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(evR)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := func(why string) string {
		cancel()
		s.rulesGone()
		if err := pfFlush(); err != nil {
			log.Error("flush", "err", err.Error())
			s.event(eventFlushFailed)
		}
		_ = cmd.Process.Kill() // it fails only on one that has exited
		<-exited               //nolint:errcheck // ending it was the point
		return why
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	// Ready first, rules after: never a redirect to a port nobody holds.
	readyBy := time.Now().Add(15 * time.Second)
wait:
	for {
		select {
		case l := <-lines:
			if l != "ready" {
				return stop("exited")
			}
			break wait
		case err := <-exited:
			log.Error("catcher exited before ready", "err", fmt.Sprint(err))
			return "exited"
		case <-s.sig:
			return stop("signal")
		case <-s.flusherDied:
			log.Error("flusher exited: starting over")
			return stop("flusher")
		case now := <-tick.C:
			s.doBeat()
			if now.After(readyBy) {
				log.Error("catcher didn't get ready in 15 s")
				return stop("exited")
			}
		}
	}
	// While pf is off or half there, no rules: pfCheck loads them when it
	// is whole again (rules-back).
	if !s.rulesLost {
		if err := s.loadRules(true); err != nil {
			log.Error("loading rules", "err", err.Error())
			return stop("exited")
		}
	}
	if s.rulesLost {
		log.Info("catcher ready; rules wait for pf to be whole again")
	} else {
		log.Info("capturing", "uid", cfg.UID, "port", cfg.Port, "anchor", pfAnchor, "families", fmt.Sprintf("%+v", s.families()), "include", cfg.Include)
	}
	s.capturingSince = time.Now()
	s.writeState()
	results := make(chan familyRound)
	probeKick := make(chan struct{}, 1)
	go s.prober(ctx, probeKick, results)
	kickProbe := func() {
		select {
		case probeKick <- struct{}{}:
		default:
		}
	}
	lastOK, lastTick := time.Now(), time.Now()
	var n int
	var recheckAt time.Time
	for {
		select {
		case err := <-exited:
			cancel()
			s.rulesGone()
			if err := pfFlush(); err != nil {
				s.event(eventFlushFailed)
			}
			log.Error("catcher exited", "err", fmt.Sprint(err))
			return "exited"
		case l, ok := <-lines:
			if !ok {
				lines = nil
				continue
			}
			if name, ok := strings.CutPrefix(l, "event "); ok && (name == EventProxyDown || name == EventProxyUp) {
				s.event(name)
			}
		case <-s.sig:
			return stop("signal")
		case <-s.flusherDied:
			log.Error("flusher exited: starting over")
			return stop("flusher")
		case r := <-results:
			if s.applyProbe(r) {
				kickProbe()
			}
		case <-kick:
			// The network changed: rules (own addresses, the route's
			// interface) and probes, soon. A burst doesn't push it back.
			// An address this host just took (inside an -include, it would
			// go round the catcher until listed) is read then, not after
			// ownAddrs' 5 s; the 10 s reload below is the backstop.
			ownAddrs.invalidate()
			if recheckAt.IsZero() {
				recheckAt = time.Now().Add(time.Second)
			}
		case now := <-tick.C:
			s.doBeat()
			n++
			// A gap past the flusher's 3 s (a stop, a hang) may have
			// emptied the anchor under us: load it again.
			if now.Sub(lastTick) > 2500*time.Millisecond && !s.rulesLost {
				log.Warn("the main loop stalled: reloading the rules", "gap", now.Sub(lastTick).String())
				if err := s.loadRules(true); err != nil {
					log.Error("loading rules", "err", err.Error())
				}
			}
			lastTick = now
			if s.rulesBack {
				s.rulesBack = false
				kickProbe()
			}
			if !s.deadline.IsZero() && !now.Before(s.deadline) {
				return stop("deadline")
			}
			if !recheckAt.IsZero() && !now.Before(recheckAt) {
				recheckAt = time.Time{}
				if err := s.loadRules(false); err != nil {
					log.Error("loading rules", "err", err.Error())
				}
				kickProbe()
				continue
			}
			switch {
			case n%4 == 0:
				// Watchdog: a catcher that stops answering loses its rules.
				if catcherAlive(cfg.Port) {
					lastOK = now
				} else if now.Sub(lastOK) > 10*time.Second {
					log.Error("catcher stopped answering: killing it")
					return stop("exited")
				}
			case n%20 == 10:
				if err := s.pfCheck(); err == nil {
					s.checkFails = 0
				} else if s.checkFails++; s.checkFails >= 3 {
					log.Error("pf can't be checked: starting over", "err", err.Error())
					return stop("exited")
				}
				if err := s.loadRules(false); err != nil { // own addresses may have changed
					log.Error("loading rules", "err", err.Error())
				}
			case n%20 == 15 && now.Sub(s.capturingSince) > time.Minute:
				os.Remove(captureStartsPath) // a stable run: the start count begins again
			}
		}
	}
}

// alerter runs the alert command, one event at a time, off the main loop.
type alerter struct {
	log  *slog.Logger
	ch   chan string
	done chan struct{}
}

func newAlerter(log *slog.Logger) *alerter {
	a := &alerter{log: log, ch: make(chan string, 64), done: make(chan struct{})}
	go func() {
		defer close(a.done)
		for ev := range a.ch {
			cfg, err := loadConfig(captureAlertConfigPath)
			if err != nil || len(cfg.Alert) == 0 {
				continue
			}
			if err := runAlertDarwin(cfg, ev); err != nil {
				log.Error("alert command failed", "event", ev, "err", err.Error())
			}
		}
	}()
	return a
}

func (a *alerter) send(ev string) {
	select {
	case a.ch <- ev:
	default:
		a.log.Error("alert queue full: event dropped", "event", ev)
	}
}

// wait lets queued alerts finish before the process exits.
func (a *alerter) wait(d time.Duration) {
	close(a.ch)
	select {
	case <-a.done:
	case <-time.After(d):
	}
}

// scutilPath reads the Bonjour name.
const scutilPath = "/usr/sbin/scutil"

// stableHostName is the name alerts carry: `scutil --get LocalHostName`,
// which doesn't follow the network (only a rename, or Bonjour's "-2" on a
// name clash, changes it). os.Hostname() is the kernel's name, which configd
// rewrites from DHCP and reverse DNS (a Tailscale exit node turns it into
// the tailnet name), so a problem and its "-back" would name two hosts.
// It is the fallback when scutil fails.
func stableHostName() string {
	if out, err := sysExec(2*time.Second, "", scutilPath, "--get", "LocalHostName"); err == nil {
		if h := strings.TrimSpace(out); h != "" {
			return h
		}
	}
	h, _ := os.Hostname()
	return h
}

// runAlertDarwin runs the alert command as alert_user, never as root, in
// that user's login session (launchctl asuser), where a notification or
// `say` reaches them. The interface is Linux's: sh -c CMD with
// SECRET_PROXY_EVENT and SECRET_PROXY_HOST (the Bonjour name, stableHostName).
func runAlertDarwin(cfg *Config, event string) error {
	u, err := user.Lookup(cfg.AlertUser)
	if err != nil {
		return err
	}
	if u.Uid == "0" {
		return errors.New("alert_user is root")
	}
	host := stableHostName()
	args := []string{
		"asuser", u.Uid, "/usr/bin/sudo", "-n", "-H", "-u", u.Username, "--",
		"/usr/bin/env", "SECRET_PROXY_EVENT=" + event, "SECRET_PROXY_HOST=" + host,
	}
	out, err := sysExec(5*time.Minute, "", launchctlPath, append(args, cfg.Alert...)...)
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// ensureRunDir makes captureRunDir, root's alone (readable: status reads
// the state as the user).
func ensureRunDir() error {
	if err := os.Mkdir(captureRunDir, 0o755); err != nil && !os.IsExist(err) { //nolint:gosec // G301: status reads the state in it as the user
		return err
	}
	if err := checkRunDir(captureRunDir); err != nil {
		return err
	}
	return os.Chmod(captureRunDir, 0o755) //nolint:gosec // G302: as above, whatever sudo's umask made it
}

// captureLockPath: the running supervisor holds it, so a flusher left
// over from an earlier job never empties a newer job's rules.
const captureLockPath = captureRunDir + "/lock"

// lockRun takes captureLockPath, waiting up to wait for it.
func lockRun(wait time.Duration) (*os.File, error) {
	f, err := os.OpenFile(captureLockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	end := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || !time.Now().Before(end) {
			f.Close()
			return nil, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// checkRunDir: dir is root's alone and its parent is root's. The parent
// (/var/run) is the system's own root:daemon 775: a process of group
// daemon could still swap the directory, a residual left to the system's
// own daemons.
func checkRunDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, _ := files.Owner(fi)
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || owner != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: must be a directory only root can write (owner %d, mode %v)", dir, owner, fi.Mode())
	}
	pfi, err := os.Stat(filepath.Dir(dir))
	if err != nil {
		return err
	}
	if po, _ := files.Owner(pfi); po != 0 || pfi.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("%s: must belong to root and not be world-writable", filepath.Dir(dir))
	}
	return nil
}

// checkRootOnly: every directory from / down to dir belongs to root and
// nobody else can write it, so what root installs there stays root's.
func checkRootOnly(dir string) error {
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		owner, _ := files.Owner(fi)
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || owner != 0 || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s: must be a directory only root can write (owner %d, mode %v)", p, owner, fi.Mode())
		}
		if p == "/" {
			return nil
		}
	}
}

// ensureCaptureUser creates the catcher's hidden user and group, with a
// free id under 500, unless they exist.
func ensureCaptureUser() error {
	if _, err := user.Lookup(User); err == nil {
		return nil
	}
	used := map[string]bool{}
	for _, q := range [][]string{{"/Users", "UniqueID"}, {"/Groups", "PrimaryGroupID"}} {
		out, err := sysExec(10*time.Second, "", dsclPath, ".", "-list", q[0], q[1])
		if err != nil {
			return fmt.Errorf("dscl -list %s: %w: %s", q[0], err, out)
		}
		for l := range strings.SplitSeq(out, "\n") {
			if f := strings.Fields(l); len(f) == 2 {
				used[f[1]] = true
			}
		}
	}
	id := ""
	for n := 300; n < 500; n++ {
		if !used[strconv.Itoa(n)] {
			id = strconv.Itoa(n)
			break
		}
	}
	if id == "" {
		return errors.New("no free system id between 300 and 499 for the catcher's user")
	}
	g, u := "/Groups/"+User, "/Users/"+User
	for _, a := range [][]string{
		{"-create", g},
		{"-create", g, "PrimaryGroupID", id},
		{"-create", g, "RealName", "secret-proxy capture"},
		{"-create", g, "Password", "*"},
		{"-create", u},
		{"-create", u, "UniqueID", id},
		{"-create", u, "PrimaryGroupID", id},
		{"-create", u, "UserShell", "/usr/bin/false"},
		{"-create", u, "NFSHomeDirectory", "/var/empty"},
		{"-create", u, "RealName", "secret-proxy capture"},
		{"-create", u, "Password", "*"},
		{"-create", u, "IsHidden", "1"},
	} {
		if out, err := sysExec(10*time.Second, "", dsclPath, append([]string{"."}, a...)...); err != nil {
			return fmt.Errorf("dscl %s: %w: %s", strings.Join(a, " "), err, out)
		}
	}
	for range 20 {
		if _, err := user.Lookup(User); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("created %s, but it doesn't resolve", User)
}

func removeCaptureUser() {
	// Uninstalling: best effort, as the removes beside it are.
	_, _ = sysExec(10*time.Second, "", dsclPath, ".", "-delete", "/Users/"+User)
	_, _ = sysExec(10*time.Second, "", dsclPath, ".", "-delete", "/Groups/"+User)
}

// installCaptureBin copies this binary to captureBin (new file, renamed
// over: a signed binary replaced in place gets SIGKILLed).
func installCaptureBin() error {
	if err := ensureDir755(captureHelperDir); err != nil {
		return err
	}
	if err := checkRootOnly(captureHelperDir); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(self) //nolint:gosec // G304: this binary, which capture installs
	if err != nil {
		return err
	}
	return files.WriteAtomic(captureBin, b, 0o755)
}

// launchdPoll paces launchdUnload's wait (tests shorten it).
var launchdPoll = 100 * time.Millisecond

// launchdUnload boots the job out and waits until launchd has let go of
// it (false if it didn't): a bootstrap right after a bootout fails with
// EIO (measured). The wait is 100 polls long by the clock, not by count:
// a launchctl that hangs (each print times out) costs one print, not a
// hundred, and capture off empties the rules after it.
func launchdUnload() bool {
	_, _ = launchctl("bootout", "system/"+captureLabel) // it fails when there is no job; launchdLoaded says whether one is left
	end := time.Now().Add(100 * launchdPoll)
	for {
		if !launchdLoaded() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
		time.Sleep(launchdPoll)
	}
}

// launchdLoaded tells that launchd still has capture's job: unless
// launchctl says it has no such job, it may (a print that timed out, a
// launchctl that broke), and nothing is loaded over it.
func launchdLoaded() bool {
	out, err := launchctl("print", "system/"+captureLabel)
	return err == nil || !strings.Contains(out, "Could not find service")
}

func launchdLoad(path, body string) error {
	if !launchdUnload() {
		return errors.New("launchd didn't let go of capture's job (sudo launchctl print system/" + captureLabel + ")")
	}
	if err := files.WriteAtomic(path, []byte(body), 0o644); err != nil {
		return err
	}
	if out, err := launchctl("bootstrap", "system", path); err != nil {
		return fmt.Errorf("launchctl bootstrap: %w: %s", err, out)
	}
	return nil
}

// savePFToken keeps pf's enable token where capture off finds it after a
// supervisor killed with -9; a write that fails costs only that, so it
// is logged, not fatal.
func savePFToken(log *slog.Logger, token string) {
	if err := files.WriteAtomic(pfTokenPath, []byte(token+"\n"), 0o600); err != nil {
		log.Error("pf token file: if this supervisor is killed with -9, pf keeps its enable reference until a reboot", "err", err.Error())
	}
}

func captureSudoUser() (*user.User, error) {
	id := os.Getenv("SUDO_UID")
	if id == "" {
		return nil, errors.New("capture takes the traffic of the user who runs it through sudo, and SUDO_UID isn't set: run `sudo secret-proxy capture ...` from your own account, not from a root shell")
	}
	return user.LookupId(id)
}

func captureOnDarwin(try bool, args []string, proxyListen func(string) (string, error)) error {
	a, err := parseOn(try, args)
	if err != nil {
		return err
	}
	cfg, wait := a.cfg, a.wait
	u, err := captureSudoUser()
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	cfg.UID = uid
	if a.alert != "" {
		cfg.Alert, cfg.AlertUser = []string{"/bin/sh", "-c", a.alert}, u.Username
	}
	// Running it again keeps what the last run for this user set (as on
	// Linux); a flag given now wins, and an empty one clears.
	if prev, err := loadConfig(captureAlertConfigPath); err == nil && prev.UID == uid {
		if kept := keepPrevious(cfg, prev, a.set); len(kept) > 0 {
			fmt.Printf("kept from the last run: %s\n", strings.Join(kept, "; "))
		}
	}
	if cfg.Proxy == "" {
		cfg.Proxy = "127.0.0.1:3128"
		if listen, err := proxyListen(filepath.Join(u.HomeDir, "Library", "Application Support", "secret-proxy", "config.json")); err == nil {
			cfg.Proxy = listen
		}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if w := includeWarning(cfg); w != "" {
		fmt.Fprintln(os.Stderr, w)
	}
	if pfInclude6(cfg) {
		fmt.Fprintln(os.Stderr, "note: on macOS an included IPv6 range is captured only where it leaves by the default route")
	}
	// An include can't put the probe back: an exclude wins over it.
	for _, e := range cfg.Exclude {
		if p, err := netip.ParsePrefix(e); err == nil && (p.Contains(probeAddr4.Addr()) || p.Contains(probeAddr6.Addr())) {
			return fmt.Errorf("-exclude %s covers the probe's address (%s, %s): capture couldn't check itself", e, probeAddr4.Addr(), probeAddr6.Addr())
		}
	}
	if _, err := FetchHosts(context.Background(), &http.Client{Timeout: 3 * time.Second}, cfg.Proxy); err != nil {
		return fmt.Errorf("%s's proxy doesn't answer on %s (%w). Capture hands bound hosts to it, so start it first (`secret-proxy doctor`); -proxy ADDR names another address", u.Username, cfg.Proxy, err)
	}
	if try && files.Exists(captureOnPlist) {
		return errors.New("capture is already on and confirmed, so a trial couldn't revert to off across a reboot. Turn it off first (sudo secret-proxy capture off), or change it with `capture on`")
	}
	if err := preCheckConfigDir(); err != nil { // before anything is installed
		return err
	}
	if err := installCaptureBin(); err != nil {
		return err
	}
	if err := ensureRunDir(); err != nil {
		return err
	}
	if err := ensureCaptureUser(); err != nil {
		return err
	}
	if err := ensureDir755(filepath.Dir(captureConfigPath)); err != nil { // the catcher reads its config
		return err
	}
	if err := checkConfigDir(filepath.Dir(captureConfigPath)); err != nil {
		return err
	}
	if err := writeConfigs(cfg); err != nil {
		return err
	}
	return startDarwin(try, wait, u.Username)
}

// startDarwin loads capture's job, a trial's with its deadline wait from
// now, and waits for its first verdicts; whatever fails turns capture
// off (gaveUp).
func startDarwin(try bool, wait time.Duration, username string) error {
	os.Remove(captureStartsPath)
	os.Remove(captureStatePath)
	var err error
	if try {
		os.Remove(captureOnPlist)
		until := time.Now().Add(wait).Unix()
		err = launchdLoad(captureTryPlist, launchdPlist(captureLabel, captureBin, captureConfigPath, "-until", strconv.FormatInt(until, 10)))
	} else {
		os.Remove(captureTryPlist)
		err = launchdLoad(captureOnPlist, launchdPlist(captureLabel, captureBin, captureConfigPath))
	}
	if err != nil {
		return gaveUp(fmt.Errorf("capture didn't start: %w", err), "")
	}
	st, err := waitProbed(stateWait)
	if err != nil {
		return gaveUp(fmt.Errorf("capture didn't take: %w (sudo tail -n 30 %s)", err, captureLogPath), "")
	}
	if st.V4 != "captured" && st.V6 != "captured" {
		return gaveUp(fmt.Errorf("capture didn't take a test connection as %s on IPv4 (%s) or IPv6 (%s)", username, st.V4, st.V6), "")
	}
	printVerdicts(st)
	if try {
		fmt.Printf("capture is on for %s, on trial: it turns itself off in %s.\n  keep it:      sudo secret-proxy capture confirm\n  turn it off:  sudo secret-proxy capture off\n", username, wait)
		return nil
	}
	fmt.Printf("capture is on for %s, and stays on across reboots.\n  turn it off:  sudo secret-proxy capture off\n  look at it:   secret-proxy capture status\n", username)
	return nil
}

// printVerdicts is what `capture on` and `try` say of the first probes.
func printVerdicts(st *captureState) {
	fmt.Printf("IPv4: %s, IPv6: %s\n", st.V4, st.V6)
	if st.Incl != "" && st.Incl != "none" {
		fmt.Printf("  -include off the default route: %s (capture status shows it)\n", st.Incl)
	}
	for fam, v := range map[string]string{"IPv4": st.V4, "IPv6": st.V6} {
		if v == "direct" {
			fmt.Printf("  %s 443 goes direct: a test connection through capture never came back (a VPN or exit node?). It is checked again every 15 s.\n", fam)
		}
	}
}

// stateWait is how long on, try and confirm wait for the daemon's first
// verdicts, reading its state every statePoll.
var stateWait, statePoll = 40 * time.Second, 500 * time.Millisecond

// waitProbed waits for the supervisor's first verdict on each family.
func waitProbed(d time.Duration) (*captureState, error) {
	end := time.Now().Add(d)
	wrote := false
	for time.Now().Before(end) {
		time.Sleep(statePoll)
		b, err := os.ReadFile(captureStatePath)
		if err != nil {
			continue
		}
		wrote = true
		var st captureState
		if json.Unmarshal(b, &st) != nil {
			continue
		}
		if st.RulesLost {
			return nil, errors.New("pf is off, or its main ruleset doesn't reach com.apple/* (sudo pfctl -s info; sudo pfctl -s nat)")
		}
		if st.Probed {
			return &st, nil
		}
	}
	if !wrote {
		return nil, fmt.Errorf("the capture daemon wrote no state in %s (its log says why)", d)
	}
	return nil, fmt.Errorf("no verdict from the capture daemon in %s", d)
}

func captureConfirm() error {
	if !files.Exists(captureTryPlist) {
		return errors.New("no capture try to confirm (a trial that wasn't confirmed in time turned itself off): run `sudo secret-proxy capture try` again")
	}
	// The deadline lives in the trial's job: once launchd has let go of
	// it, nothing turns capture off later. A job it holds on to may be on
	// its way out (its exit empties the rules) or still running to its
	// deadline: capture can't be said to stay on either way.
	if !launchdUnload() {
		return errors.New("launchd didn't let go of the trial's job, so capture may be off already, or still turn itself off at its deadline: see `secret-proxy capture status`, then run `sudo secret-proxy capture confirm` again")
	}
	// The job restarts without its deadline: new connections go direct for
	// about a second meanwhile.
	os.Remove(captureStatePath)
	if err := launchdLoad(captureOnPlist, launchdPlist(captureLabel, captureBin, captureConfigPath)); err != nil {
		os.Remove(captureOnPlist) // it would bring capture back at the next boot
		return gaveUp(fmt.Errorf("the confirm couldn't start capture (%w)", err), "run `sudo secret-proxy capture try` again")
	}
	os.Remove(captureTryPlist)
	st, err := waitProbed(stateWait)
	if err != nil || st.Until != 0 || st.V4 != "captured" && st.V6 != "captured" {
		why := "no test connection came back"
		switch {
		case err != nil:
			why = err.Error()
		case st.Until != 0:
			why = "the job that came up still has the trial's deadline"
		}
		return gaveUp(fmt.Errorf("capture didn't come back after the confirm (%s; sudo tail -n 30 %s)", why, captureLogPath), "")
	}
	fmt.Println("capture confirmed: it stays on, also across reboots. Turn it off with: sudo secret-proxy capture off")
	return nil
}

// gaveUp turns capture off after an on, try or confirm that failed, and
// returns why with where capture stands: off, then next (what to run
// then, if anything), or what turning it off left (captureOffDarwin's
// error), which capture off is named for.
func gaveUp(why error, next string) error {
	if err := captureOffDarwin(); err != nil {
		return fmt.Errorf("%w; turning it off failed too: %w: run `sudo secret-proxy capture off`", why, err)
	}
	if next != "" {
		return fmt.Errorf("%w, so it is off: %s", why, next)
	}
	return fmt.Errorf("%w, so it is off", why)
}

// captureOffDarwin stops the daemon and empties the anchor; its error
// says which of the two didn't happen.
func captureOffDarwin() error {
	gone := launchdUnload()
	if old, err := os.ReadFile(pfTokenPath); err == nil { // a supervisor killed with -9
		// Best effort: one that fails only leaves pf enabled, without
		// capture's rules, until a reboot.
		_, _ = pfctl("", "-X", strings.TrimSpace(string(old)))
		os.Remove(pfTokenPath)
	}
	os.Remove(captureTryPlist)
	os.Remove(captureOnPlist)
	if gone {
		os.Remove(captureStatePath) // a job launchd kept still runs: status says so
	}
	os.Remove(captureStartsPath)
	kept := "launchd didn't let go of capture's job, which may load its rules again (sudo launchctl print system/" + captureLabel + ")"
	err := pfFlush()
	switch {
	case err != nil && !gone:
		return fmt.Errorf("%s, and the pf anchor %s could not be emptied: %w (sudo pfctl -a %s -s nat)", kept, pfAnchor, err, pfAnchor)
	case err != nil:
		return fmt.Errorf("the daemon is stopped, but the pf anchor %s could not be emptied: %w (sudo pfctl -a %s -s nat)", pfAnchor, err, pfAnchor)
	case !gone:
		return errors.New("the pf anchor is emptied, but " + kept)
	}
	return nil
}

func captureStatusDarwin(w io.Writer) error {
	b, err := os.ReadFile(captureStatePath)
	var st captureState
	if err != nil || json.Unmarshal(b, &st) != nil || syscall.Kill(st.PID, 0) == syscall.ESRCH {
		fmt.Fprintln(w, "capture: off (traffic is direct)")
		return nil //nolint:nilerr // no state, or a dead daemon's: that is capture off
	}
	port := captureDefaultPort
	cfg, cerr := loadConfig(captureConfigPath)
	if cerr == nil {
		port = cfg.Port
	}
	name := "?"
	if cerr == nil {
		name = strconv.Itoa(cfg.UID)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
	}
	fmt.Fprintf(w, "capture: on for %s (EXPERIMENTAL on macOS)\n", name)
	if st.Until > 0 {
		fmt.Fprintf(w, "  on trial until %s: sudo secret-proxy capture confirm keeps it\n", time.Unix(st.Until, 0).Format(time.TimeOnly))
	}
	fmt.Fprintf(w, "  IPv4: %s, IPv6: %s\n", st.V4, st.V6)
	switch st.Incl {
	case "":
	case "none":
		fmt.Fprintln(w, "  -include off the default route: no other interface found, so included IPv4 ranges are taken by the default route alone")
	case "direct":
		fmt.Fprintln(w, "  -include off the default route: direct (a test connection there never came back: the included ranges go direct until one does)")
	default:
		on := ""
		if st.InclIfs != nil && len(*st.InclIfs) > 0 {
			on = " on " + strings.Join(*st.InclIfs, ", ")
		}
		fmt.Fprintf(w, "  -include off the default route: %s%s\n", st.Incl, on)
	}
	if cerr == nil {
		where := ""
		if pfInclude6(cfg) {
			where = ", IPv6 only by the default route"
		}
		for _, l := range includeStatus(cfg, where) {
			fmt.Fprintln(w, l)
		}
	}
	if st.RulesLost {
		fmt.Fprintln(w, "  NOT IN EFFECT: pf is off or its main ruleset no longer reaches com.apple/* (sudo pfctl -s info)")
	}
	s, err := Status(port)
	if err != nil {
		fmt.Fprintf(w, "  the catcher doesn't answer on port %d (%v)\n", port, err)
		return nil
	}
	if s.ProxyUp {
		fmt.Fprintf(w, "  proxy: answering, %d bound host pattern(s)\n", s.Hosts)
	} else {
		fmt.Fprintln(w, "  proxy: NOT answering: connections to bound hosts leave untouched (placeholders, so 401s); check `secret-proxy doctor`")
	}
	fmt.Fprintf(w, "  connections: %d captured, %d open; %d passed through, %d to the proxy, %d fell back, %d refused, %d unreachable\n",
		s.Captured, s.Open, s.Passthrough, s.Intercepted, s.Fallback, s.Refused, s.Failed)
	return nil
}

// captureProbeCmd is `capture probe`: both families as you (no flags),
// one family for the supervisor (-family; exit 3: no route), or the
// include probe (-addr and -port, from the supervisor; exit 4: its port
// is taken).
func captureProbeCmd(args []string) error {
	const usage = "usage: secret-proxy capture probe [-family 4|6 | -addr IPV4 -port N]"
	fs := flag.NewFlagSet("capture probe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fam := fs.String("family", "", "")
	at := fs.String("addr", "", "")
	port := fs.Int("port", 0, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *fam != "" && *at != "" || (*at != "") != (*port != 0) {
		return errors.New(usage)
	}
	network, addr := "tcp4", probeAddr4
	var out probeOutcome
	var err error
	switch {
	case *at != "":
		// The include probe: an address redirected for it alone
		// (pfRules), from the port the supervisor told natlook.
		a, perr := netip.ParseAddr(*at)
		if perr != nil || !a.Is4() || *port < 1024 || *port > 65535 {
			return errors.New(usage)
		}
		out, err = probeSilent(netip.AddrPortFrom(a, 443), *port)
	case *fam == "":
		return captureProbe(os.Stdout)
	case *fam == "4" || *fam == "6":
		if *fam == "6" {
			network, addr = "tcp6", probeAddr6
		}
		out, err = probeFamily(network, addr)
	default:
		return errors.New(usage)
	}
	switch out {
	case probeNoRoute:
		fmt.Printf("%s: no route\n", network)
		os.Exit(3)
	case probeUnsure:
		fmt.Printf("%s: its port is taken\n", network)
		os.Exit(4)
	case probeFailed:
		return err
	case probeOK:
	}
	fmt.Printf("%s: captured\n", network)
	return nil
}

// Run runs `secret-proxy capture`: host capture on, off, or its status.
// proxyListen reads a user's proxy address from their config
// (app.ConfigListen).
func Run(args []string, proxyListen func(configPath string) (string, error)) error {
	if len(args) == 0 {
		return cli.UsageError{Cmd: "capture", Msg: "capture needs what to do: on, try, confirm, off or status"}
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		fmt.Println(captureUsage)
		return nil
	case "probe":
		return captureProbeCmd(rest)
	case "status":
		return captureStatusDarwin(os.Stdout)
	case "serve":
		if !captureGate {
			return errors.New(captureGateMsg)
		}
		fs := flag.NewFlagSet("capture serve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", captureConfigPath, "")
		if err := fs.Parse(rest); err != nil {
			return errors.New("usage: secret-proxy capture serve [-config FILE]  (launchd runs this)")
		}
		return captureServeDarwin(*cfgPath)
	}
	if !slices.Contains(captureRootCmds, cmd) {
		return errors.New(captureUnknownCmd)
	}
	// The gate before anything else, root included. A gated binary run as
	// the daemon exits 0, so launchd leaves it down instead of looping.
	if !captureGate && cmd == "supervise" {
		fmt.Fprintln(os.Stderr, captureGateMsg)
		return nil
	}
	if !captureGate && slices.Contains([]string{"on", "try", "confirm"}, cmd) {
		return errors.New(captureGateMsg)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("capture %s changes pf and installs a system daemon: run it with sudo (sudo %s capture %s)", cmd, os.Args[0], cmd)
	}
	switch cmd {
	case "off":
		return captureOffCmd(rest)
	case "flusher":
		return captureFlusher()
	case "on", "try":
		return captureOnDarwin(cmd == "try", rest, proxyListen)
	case "confirm":
		return captureConfirm()
	case "supervise":
		fs := flag.NewFlagSet("capture supervise", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cfgPath := fs.String("config", captureConfigPath, "")
		until := fs.Int64("until", 0, "")
		if err := fs.Parse(rest); err != nil {
			return errors.New("usage: secret-proxy capture supervise [-config FILE] [-until UNIX]  (launchd runs this)")
		}
		return captureSupervise(*cfgPath, *until)
	}
	return errors.New(captureUnknownCmd)
}

// captureOffCmd is `capture off [-purge]`.
func captureOffCmd(rest []string) error {
	fs := flag.NewFlagSet("capture off", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	purge := fs.Bool("purge", false, "")
	if err := fs.Parse(rest); err != nil || fs.NArg() > 0 {
		return cli.UsageError{Cmd: "capture", Msg: "capture off takes only -purge"}
	}
	if err := captureOffDarwin(); err != nil {
		return err
	}
	if *purge {
		os.Remove(captureConfigPath)
		os.Remove(captureAlertConfigPath)
		os.Remove(filepath.Dir(captureConfigPath)) // only if empty
		os.Remove(captureBin)
		removeCaptureUser()
		fmt.Println("capture is off and uninstalled: traffic is direct.")
		return nil
	}
	fmt.Println("capture is off: traffic is direct. (sudo secret-proxy capture off -purge also removes what it installed.)")
	return nil
}

// captureRootCmds are the subcommands that need root, the ones the sudo
// hint may name. launchd runs flusher and supervise.
var captureRootCmds = []string{"on", "try", "confirm", "off", "flusher", "supervise"}

// On reports a running supervisor (its state file and pid) capturing
// uid. Absent or dead means off: its pf rules go with it.
func On(uid int) (on, known bool) {
	b, err := os.ReadFile(captureStatePath)
	var st captureState
	if err != nil || json.Unmarshal(b, &st) != nil || st.PID <= 0 || syscall.Kill(st.PID, 0) == syscall.ESRCH {
		return false, true
	}
	cfg, err := loadConfig(captureConfigPath)
	if err != nil {
		return false, false
	}
	// A family pf sends past capture (direct, no route) or still being
	// probed catches nothing.
	return cfg.UID == uid && !st.RulesLost && (st.V4 == "captured" || st.V6 == "captured"), true
}

// hostOnLink6 is the LAN's global IPv6 prefixes, as the rules read them.
func hostOnLink6() []netip.Prefix { return onLink6() }

// hostRouteIf: pf takes only what leaves by the default route (pfRules),
// so doctor asks the route (Coverage.OffRoute).
var hostRouteIf = routeIf

// hostDaemonState is the running daemon's verdicts, and the interfaces
// its include rule is on (Coverage.state); nothing when its state can't
// be read.
func hostDaemonState() daemonState {
	b, err := os.ReadFile(captureStatePath)
	var st captureState
	if err != nil || json.Unmarshal(b, &st) != nil {
		return daemonState{}
	}
	return daemonState{v4: st.V4, v6: st.V6, incl: st.Incl, inclIfs: st.InclIfs}
}
