package capture

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// The macOS side of host capture, the parts that touch nothing: pf rule
// text, the kernel's socket list, the catcher's questions to its
// supervisor, the launchd job and the per-family probe's verdicts. No
// build tag, so every host runs their tests; capture_darwin.go uses them.

// The documentation addresses `capture probe` dials (capture_probe.go).
// A family the probe found broken keeps only these redirected, so the
// probe sees it recover.
var (
	probeAddr4 = netip.MustParseAddrPort("192.0.2.1:443")
	probeAddr6 = netip.MustParseAddrPort("[2001:db8::1]:443")
)

// pfFamilies says which families' 443 goes through the catcher, and out
// of which interface. A family that is off goes direct, except for the
// probe's own address. If4 and If6 are the interfaces the probe's
// addresses route through (the default route, in effect): capture takes
// only what leaves there, the path the probe proves. A destination routed
// elsewhere (a split-tunnel VPN) goes direct, except an included IPv4
// range (pfRules). Empty: no route, no rule.
//
// InclProbes are the interfaces off the default route that an included
// range leaves by, and the include probe's address on each
// (includeProbes): the included ranges are taken on those interfaces
// alone, and each address stays redirected for the probe alone, by its
// own group, ProbeGID, which no program of the captured user's runs with.
// InclDown: that probe found the path broken, so the included ranges go
// direct.
type pfFamilies struct {
	V4, V6     bool
	If4, If6   string
	InclProbes []inclProbe
	InclDown   bool
	ProbeGID   uint32
}

// inclProbe is one interface off the default route that an included
// range leaves by, and the address the include probe dials there.
type inclProbe struct {
	If   string
	Addr netip.Addr
}

// pfIfName: a kernel interface name, nothing pf could read as syntax.
func pfIfName(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// pfRules is the anchor's ruleset. The trick mitmproxy documents: pf's
// rdr sees only inbound packets, so the user's outbound SYN is first
// routed to lo0 (route-to, matched by the socket's uid), comes back in
// there, and rdr sends it to the catcher.
//
// Measured in a macOS 27 VM (the spike notes have the data):
//
//   - rdr to 127.0.0.1:P breaks plain loopback connections to P (the
//     SYN-ACK vanishes), whatever the rule's destination: the rdr rules
//     skip loopback sources. Redirected connections never come from
//     loopback; their source was picked for the real interface.
//   - With the default route through a utun (a VPN, a Tailscale exit
//     node) the reply to the client's own utun address went into the
//     tunnel: the IPv4 pass rule pins replies to lo0 (reply-to), which
//     needs rdr without "pass". IPv6 has no such fix (reply-to (lo0 ::1)
//     mangled the reply): the per-family probe catches that case and
//     takes the family out (fams), so its 443 goes direct.
//   - pf's `tos` doesn't match IPv6, and a quick pass by DSCP would skip
//     a later block rule (a kill switch): no bypass rule at all. The
//     proxy's own upstream connections come back by its 421 hand-back.
//
// An included range is often routed through another interface than the
// default route's (a tailnet on its own utun). Its IPv4 is taken there
// by a table of the included ranges alone (includedRanges). The client's
// source is then that interface's address, the case reply-to above
// fixes. Its IPv6 has no such fix (measured: the same rule for IPv6 over
// a utun that isn't the default route left connections hanging), so it
// stays with the default route's rule. The rule rides with the family's
// own: a family the probe took out, or with no default route (no probe
// verdict), loses its included ranges too.
//
// The family's probe proves only the default route's path; the include
// probe proves the others, and the included ranges are taken only on the
// interfaces it dials (InclProbes): one address per interface an
// included range leaves by, dialed as the captured user with the
// catcher's group. An interface it doesn't know (a more specific route
// inside a range, an interface that came up since the last reload) goes
// direct; one found is taken at once and proven within a round, as a
// family is. A rule of its own, matching that
// group, keeps the probe's addresses redirected for the probe alone, so
// it sees the path come back. When it fails (InclDown), the included
// ranges' rule goes and they go direct off the default route (the
// default route's own rule still takes what leaves there).
//
// own are this host's addresses and onLink6 its global IPv6 prefixes: a
// connection to the host itself reaches lo0 without route-to, of any
// user, and rdr (which has no uid match) would send it round the catcher,
// so own stay in the tables inside an included range too.
func pfRules(cfg *Config, own []netip.Addr, onLink6 []netip.Prefix, fams pfFamilies) (string, error) {
	keep := ownPrefixes(own)
	local4, local6, err := localRanges(cfg, onLink6, keep)
	if err != nil {
		return "", err
	}
	incl4, err := includedRanges(cfg, keep)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table <sp_local4> const { %s }\n", strings.Join(local4, " "))
	fmt.Fprintf(&b, "table <sp_local6> const { %s }\n", strings.Join(local6, " "))
	if len(incl4) > 0 {
		fmt.Fprintf(&b, "table <sp_incl4> const { %s }\n", strings.Join(incl4, " "))
	}
	// The include rules need the family's own (they ride with it), and a
	// probe group of their own: no probe, no capture off the default route.
	probes := len(incl4) > 0 && len(fams.InclProbes) > 0 && fams.ProbeGID != 0 && fams.V4 && pfIfName(fams.If4) && fams.If4 != "lo0"
	var inclIfs string
	if probes {
		var ps, ifs []string
		for _, p := range fams.InclProbes {
			if !p.Addr.Is4() || !slices.ContainsFunc(incl4, func(c string) bool { return netip.MustParsePrefix(c).Contains(p.Addr) }) {
				return "", fmt.Errorf("include probe %s: not in an included IPv4 range", p.Addr)
			}
			if !pfIfName(p.If) || p.If == "lo0" || p.If == fams.If4 || slices.Contains(ifs, p.If) {
				return "", fmt.Errorf("include probe on %q: not an interface off the default route", p.If)
			}
			ps, ifs = append(ps, p.Addr.String()), append(ifs, p.If)
		}
		fmt.Fprintf(&b, "table <sp_inclprobe> const { %s }\n", strings.Join(ps, " "))
		inclIfs = ifs[0]
		if len(ifs) > 1 {
			inclIfs = "{ " + strings.Join(ifs, " ") + " }"
		}
	}
	fmt.Fprintf(&b, "rdr on lo0 inet proto tcp from ! 127.0.0.0/8 to ! <sp_local4> port 443 -> 127.0.0.1 port %d\n", cfg.Port)
	fmt.Fprintf(&b, "rdr on lo0 inet6 proto tcp from ! ::1 to ! <sp_local6> port 443 -> ::1 port %d\n", cfg.Port)
	fmt.Fprintf(&b, "pass in quick on lo0 reply-to (lo0 127.0.0.1) inet proto tcp from ! 127.0.0.0/8 to 127.0.0.1 port %d keep state\n", cfg.Port)
	fmt.Fprintf(&b, "pass in quick on lo0 inet6 proto tcp from ! ::1 to ::1 port %d keep state\n", cfg.Port)
	to4, to6 := "! <sp_local4>", "! <sp_local6>"
	if !fams.V4 {
		to4 = probeAddr4.Addr().String()
	}
	if !fams.V6 {
		to6 = probeAddr6.Addr().String()
	}
	route4 := pfIfName(fams.If4) && fams.If4 != "lo0"
	if route4 {
		fmt.Fprintf(&b, "pass out quick on %s route-to (lo0 127.0.0.1) inet proto tcp from any to %s port 443 user %d keep state\n", fams.If4, to4, cfg.UID)
	}
	if pfIfName(fams.If6) && fams.If6 != "lo0" {
		fmt.Fprintf(&b, "pass out quick on %s route-to (lo0 ::1) inet6 proto tcp from any to %s port 443 user %d keep state\n", fams.If6, to6, cfg.UID)
	}
	if probes && !fams.InclDown {
		fmt.Fprintf(&b, "pass out quick on %s route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_incl4> port 443 user %d keep state\n", inclIfs, cfg.UID)
	}
	if probes {
		fmt.Fprintf(&b, "pass out quick on %s route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_inclprobe> port 443 user %d group %d keep state\n", inclIfs, cfg.UID, fams.ProbeGID)
	}
	return b.String(), nil
}

// ownPrefixes is this host's addresses as /32s and /128s.
func ownPrefixes(own []netip.Addr) []netip.Prefix {
	keep := make([]netip.Prefix, 0, len(own))
	for _, a := range own {
		a = a.Unmap().WithZone("")
		keep = append(keep, netip.PrefixFrom(a, a.BitLen()))
	}
	return keep
}

// includeProbes picks the interfaces the included ranges are taken on,
// and the include probe's address on each: for each interface an
// included IPv4 range leaves by, other than def (the default route's,
// which the family's probe proves) and lo0, one address of the first
// range that leaves there. ifOf is the route lookup (routeIf). Each range
// is asked by one address, so a more specific route inside it (part of a
// range on yet another interface) isn't found, and goes direct. The
// address is the range's last but one, as a /24's .254: never a network
// or broadcast address, and less often a real host's than the first (a
// router's); for a /32 include it is that host.
func includeProbes(cfg *Config, own []netip.Addr, def string, ifOf func(netip.AddrPort) string) ([]inclProbe, error) {
	incl4, err := includedRanges(cfg, ownPrefixes(own))
	if err != nil {
		return nil, err
	}
	var out []inclProbe
	for _, c := range incl4 {
		a := probeAddrIn(netip.MustParsePrefix(c))
		i := ifOf(netip.AddrPortFrom(a, 443))
		if !pfIfName(i) || i == "lo0" || i == def || slices.ContainsFunc(out, func(p inclProbe) bool { return p.If == i }) {
			continue
		}
		out = append(out, inclProbe{i, a})
	}
	return out, nil
}

// probeAddrIn is p's last address but one; a /32's own, a /31's last.
func probeAddrIn(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	n := binary.BigEndian.Uint32(a[:]) | ^uint32(0)>>p.Bits()
	if p.Bits() < 31 {
		n--
	}
	binary.BigEndian.PutUint32(a[:], n)
	return netip.AddrFrom4(a)
}

// pfInclude6: an -include is IPv6, which macOS takes only by the default
// route (pfRules): the start warning and status say so then, and only then.
func pfInclude6(cfg *Config) bool {
	return slices.ContainsFunc(cfg.Include, func(e string) bool {
		p, err := netip.ParsePrefix(e)
		return err == nil && p.Addr().Is6()
	})
}

// addrCache is this host's addresses, read again at most every ttl, or
// at the next get after invalidate (the network changed). A read that
// fails, or finds none (lo0 is always there), keeps the last good list
// and says so (errAddrsStale); with none yet it is an error and no list,
// so no rules load without this host's addresses in them: rdr would send
// a connection to the host itself round the catcher.
type addrCache struct {
	ttl  time.Duration
	read func() ([]netip.Addr, error)

	mu  sync.Mutex
	at  time.Time
	cur []netip.Addr
}

// errAddrsStale comes with the last good list when a fresh read failed.
var errAddrsStale = errors.New("this host's addresses can't be read again: the last list stands")

func (c *addrCache) get() ([]netip.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil && !c.at.IsZero() && time.Since(c.at) < c.ttl {
		return c.cur, nil
	}
	got, err := c.read()
	if err == nil && len(got) == 0 {
		err = errors.New("no addresses at all")
	}
	if err != nil {
		if c.cur != nil {
			return c.cur, fmt.Errorf("%w: %w", errAddrsStale, err)
		}
		return nil, fmt.Errorf("this host's addresses: %w", err)
	}
	c.cur, c.at = got, time.Now()
	return got, nil
}

// invalidate makes the next get read the addresses again.
func (c *addrCache) invalidate() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}

// pcbListener is one listening TCP socket from net.inet.tcp.pcblist64.
type pcbListener struct {
	Addr netip.Addr // unspecified for a wildcard
	V4   bool       // takes IPv4 (a v4 socket, or a dual-stack v6 one)
	V6   bool
	Port uint16
	UID  uint32
}

// pcbConn is one connected TCP socket from net.inet.tcp.pcblist64.
type pcbConn struct {
	Local, Remote netip.AddrPort
	UID           uint32
	State         int32
}

// The layout of struct xtcpcb64 (<netinet/tcp_var.h>, public in the macOS
// SDK; offsets from clang, the same on arm64 and x86_64): xt_len, then
// xinpcb64 (inp_fport, inp_lport, inp_vflag, the foreign and local
// address unions, xsocket64 with so_uid), then the tcpcb fields with
// t_state.
const (
	xtcpcb64Len      = 472
	xinpgenLen       = 24
	pcbOffFport      = 20
	pcbOffLport      = 22
	pcbOffVflag      = 96
	pcbOffFaddr      = 100
	pcbOffLaddr      = 116
	pcbOffUID        = 252
	pcbOffState      = 292
	tcpsClosed       = 0
	tcpsListen       = 1
	tcpsTimeWait     = 10
	inpIPv4, inpIPv6 = 1, 2
)

// errPCBHidden: the kernel answered with no sockets at all. Measured on
// macOS 27: an unprivileged process whose responsible process isn't
// Apple's gets an empty list, while root sees everything. Not the same
// as "nothing listens".
var errPCBHidden = errors.New("the kernel showed no sockets at all (an unprivileged caller gets an empty list)")

// parsePCBList64 reads the listeners and the connected sockets out of
// pcblist64's bytes: an xinpgen header, xtcpcb64 records, a trailing
// xinpgen. Any record of another size is an error: a layout this code
// doesn't know is never guessed at.
func parsePCBList64(raw []byte) ([]pcbListener, []pcbConn, error) {
	if len(raw) < xinpgenLen {
		return nil, nil, fmt.Errorf("pcblist64: %d bytes, shorter than its header", len(raw))
	}
	head := int(binary.NativeEndian.Uint32(raw))
	if head != xinpgenLen {
		return nil, nil, fmt.Errorf("pcblist64: header of %d bytes, want %d", head, xinpgenLen)
	}
	var out []pcbListener
	var conns []pcbConn
	n := 0
	off := head
	for {
		if off+4 > len(raw) {
			return nil, nil, errors.New("pcblist64: cut short (no trailer)")
		}
		l := int(binary.NativeEndian.Uint32(raw[off:]))
		if l == xinpgenLen {
			break // the trailer
		}
		if l != xtcpcb64Len || off+l > len(raw) {
			return nil, nil, fmt.Errorf("pcblist64: a record of %d bytes, want %d (an unknown kernel layout)", l, xtcpcb64Len)
		}
		r := raw[off : off+l]
		off += l
		n++
		v := r[pcbOffVflag]
		v6 := v&inpIPv6 != 0
		state := int32(binary.NativeEndian.Uint32(r[pcbOffState:])) //nolint:gosec // G115: the kernel's int32 t_state, bit for bit
		uid := binary.NativeEndian.Uint32(r[pcbOffUID:])
		lport := binary.BigEndian.Uint16(r[pcbOffLport:])
		if state != tcpsListen {
			conns = append(conns, pcbConn{
				Local:  netip.AddrPortFrom(pcbAddr(r, pcbOffLaddr, v6), lport),
				Remote: netip.AddrPortFrom(pcbAddr(r, pcbOffFaddr, v6), binary.BigEndian.Uint16(r[pcbOffFport:])),
				UID:    uid, State: state,
			})
			continue
		}
		out = append(out, pcbListener{Addr: pcbAddr(r, pcbOffLaddr, v6), Port: lport, UID: uid, V4: v&inpIPv4 != 0, V6: v6})
	}
	if n == 0 {
		return nil, nil, errPCBHidden
	}
	return out, conns, nil
}

// pcbAddr reads an address union: a v6 socket's 16 bytes (a v4-mapped
// one unmapped), else IPv4 in its last 4.
func pcbAddr(r []byte, off int, v6 bool) netip.Addr {
	if v6 {
		return netip.AddrFrom16([16]byte(r[off : off+16])).Unmap()
	}
	return netip.AddrFrom4([4]byte(r[off+12 : off+16]))
}

// pcbOwners is who would receive a connection to proxy: the listeners on
// that very address or, when there is none, on a wildcard of its family.
// The same rule as Linux's listenerUIDs.
func pcbOwners(ls []pcbListener, proxy netip.AddrPort) []uint32 {
	var exact, wild []uint32
	want := proxy.Addr().Unmap()
	for _, l := range ls {
		if l.Port != proxy.Port() {
			continue
		}
		switch {
		case l.Addr == want:
			exact = append(exact, l.UID)
		case l.Addr.IsUnspecified() && (want.Is4() && l.V4 || want.Is6() && l.V6):
			wild = append(wild, l.UID)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return wild
}

// proxyOwnedBy: every listener that would take a connection to proxy
// belongs to uid, and there is one.
func proxyOwnedBy(ls []pcbListener, proxy netip.AddrPort, uid int) error {
	owners := pcbOwners(ls, proxy)
	if len(owners) == 0 {
		return fmt.Errorf("nothing listens on %s", proxy)
	}
	for _, o := range owners {
		if int64(o) != int64(uid) {
			return fmt.Errorf("%s is held by uid %d, not the captured user %d: not trusted as the proxy", proxy, o, uid)
		}
	}
	return nil
}

// proxyConnOwnedBy: the other end of the catcher's connection from
// catcher to proxy, the proxy-side socket the kernel holds for that very
// four-tuple, belongs to uid. A connection's two ends never change, so
// unlike the port's owner a moment ago (proxyOwnedBy) this is still true
// when the catcher writes into it. The socket a listener accepts takes
// the listener's owner when it is made (on XNU at the SYN, measured as
// root in a VM: TestPCBConnLive); proxyConnCheck looks again a few times
// in case a kernel makes it a moment later. Records without a live
// socket (closed, TIME_WAIT) can't receive anything and don't count;
// every other match must be uid's.
func proxyConnOwnedBy(conns []pcbConn, catcher, proxy netip.AddrPort, uid int) error {
	catcher, proxy = UnmapAddrPort(catcher), UnmapAddrPort(proxy)
	found := false
	for _, c := range conns {
		if UnmapAddrPort(c.Local) != proxy || UnmapAddrPort(c.Remote) != catcher || c.State == tcpsClosed || c.State == tcpsTimeWait {
			continue
		}
		if int64(c.UID) != int64(uid) {
			return fmt.Errorf("the connection %s -> %s reached a socket of uid %d, not the captured user %d: not trusted as the proxy", catcher, proxy, c.UID, uid)
		}
		found = true
	}
	if !found {
		return fmt.Errorf("%w: %s -> %s", errProxyConnNotFound, catcher, proxy)
	}
	return nil
}

// errProxyConnNotFound: no socket in the table is the proxy's end of
// that connection (it closed already?).
var errProxyConnNotFound = errors.New("no proxy-side socket for the catcher's connection")

// The catcher's questions to its root supervisor, over a socketpair (pf
// ioctls and the socket list need root at the time of the call). A
// request: an op byte and two addresses (16 bytes, IPv4 mapped, and a
// port each). 'n': where was the connection from the first address to
// the second going; 'o': does the proxy's port belong to the captured
// user; 'p': does the other end of the connection from the first address
// (the catcher's) to the second (the proxy's) belong to the captured
// user. The answer: a status byte and an address.
const (
	natReqLen, natRespLen = 37, 19
	natOK                 = 0 // found / yes
	natNoState            = 1 // pf has no state for it: nobody redirected it
	natError              = 2
	natNotOwner           = 3
	natProbe              = 4 // found, and it is the include probe's connection (probePorts)
)

// probePorts are the include probe's connections in flight: the local
// port the supervisor told each probe to dial from, and the address it
// dials. The supervisor's natlook answer marks such a connection, so the
// catcher answers it at once, and the probe sends nothing before that.
type probePorts struct {
	mu sync.Mutex
	m  map[uint16]netip.Addr
}

func (p *probePorts) add(port uint16, a netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.m[port]; ok {
		return false
	}
	if p.m == nil {
		p.m = map[uint16]netip.Addr{}
	}
	p.m[port] = a
	return true
}

func (p *probePorts) remove(port uint16) {
	p.mu.Lock()
	delete(p.m, port)
	p.mu.Unlock()
}

// is: the connection from src to dst (its original destination) is a
// probe's in flight. By source port: a program's connection from that
// very port to that address in the same moment would get the probe's
// answer (one port in 16384, for milliseconds).
func (p *probePorts) is(src, dst netip.AddrPort) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.m[src.Port()]
	return ok && src.Addr().Is4() && a == dst.Addr() && dst.Port() == 443
}

func encodeAP(b []byte, ap netip.AddrPort) {
	a := ap.Addr().As16()
	if !ap.Addr().IsValid() {
		a = [16]byte{}
	}
	copy(b, a[:])
	binary.BigEndian.PutUint16(b[16:], ap.Port())
}

func decodeAP(b []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[:16])).Unmap(), binary.BigEndian.Uint16(b[16:18]))
}

func natRequest(op byte, a, b netip.AddrPort) []byte {
	req := make([]byte, natReqLen)
	req[0] = op
	encodeAP(req[1:], a)
	encodeAP(req[19:], b)
	return req
}

// The macOS-only alert events: captureEvents (the four shared with Linux)
// plus these. Same hook, same SECRET_PROXY_EVENT; a hook should treat a
// name it doesn't know as "look at capture".
const (
	eventRulesLost   = "rules-lost"   // pf is off or lost the anchor: capture is not in effect
	eventRulesBack   = "rules-back"   //
	eventFlushFailed = "flush-failed" // the anchor could not be emptied: captured connections may hang
	eventIPv4Direct  = "ipv4-direct"  // the probe found IPv4 capture broken: IPv4 443 goes direct
	eventIPv4Back    = "ipv4-back"
	eventIPv6Direct  = "ipv6-direct" // the same for IPv6 (a Tailscale exit node, so far)
	eventIPv6Back    = "ipv6-back"
	// The include probe found the path off the default route broken: the
	// included ranges go direct.
	eventIncludeDirect = "include-direct"
	eventIncludeBack   = "include-back"
)

var captureMacEvents = []string{eventRulesLost, eventRulesBack, eventFlushFailed, eventIPv4Direct, eventIPv4Back, eventIPv6Direct, eventIPv6Back, eventIncludeDirect, eventIncludeBack}

// probeOutcome is one run of `capture probe -family N` (or `-addr A`).
type probeOutcome int

const (
	probeOK      probeOutcome = iota
	probeNoRoute              // the family has no route: nothing to capture, nothing broken
	probeFailed               // a connection went in and the catcher's answer never came back
	probeUnsure               // this round says nothing (the rules changed under it, its family failed): counts kept
)

// familyProbe keeps one family's verdict, with hysteresis: two failures
// in a row take the family out, two successes in a row put it back. A
// family with no route keeps its verdict.
type familyProbe struct {
	Down       bool
	fails, oks int
}

// observe takes one probe's outcome and says whether the verdict changed.
func (f *familyProbe) observe(o probeOutcome) (changed bool) {
	switch o {
	case probeUnsure:
		return false
	case probeNoRoute:
		f.fails, f.oks = 0, 0
		return false
	case probeOK:
		f.fails = 0
		f.oks++
		if f.Down && f.oks >= 2 {
			f.Down, f.oks = false, 0
			return true
		}
	case probeFailed:
		f.oks = 0
		f.fails++
		if !f.Down && f.fails >= 2 {
			f.Down, f.fails = true, 0
			return true
		}
	}
	return false
}

// launchdPlist is the capture daemon's job. KeepAlive on a failed exit
// only: an exit 0 (gave up, a try that expired) stays down.
func launchdPlist(label, bin, cfgPath string, extra ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + xmlEscape(label) + `</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, a := range append([]string{bin, "capture", "supervise", "-config", cfgPath}, extra...) {
		b.WriteString("    <string>" + xmlEscape(a) + "</string>\n")
	}
	b.WriteString(`  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>1</integer>
  <key>ExitTimeOut</key><integer>10</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>` + captureLogPath + `</string>
  <key>StandardErrorPath</key><string>` + captureLogPath + `</string>
</dict>
</plist>
`)
	return b.String()
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

const captureLogPath = "/var/log/secret-proxy-capture.log"

// captureMacUsageEvents is the event list in the macOS usage text.
const captureMacUsageEvents = `proxy-down,
                      proxy-up, stopped, gave-up, rules-lost, rules-back,
                      ipv4-direct, ipv4-back, ipv6-direct, ipv6-back,
                      include-direct, include-back or flush-failed`
