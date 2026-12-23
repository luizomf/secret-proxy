package capture

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// captureTable is the one nftables table capture owns.
const captureTable = "secret_proxy_capture"

// Destinations capture leaves alone: this host, the LAN, the tailnet,
// link-local, multicast. What is left is "the internet". -include opens
// a local range (localRanges), except the never ones.
var (
	captureLocal4 = []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", // multicast and reserved
	}
	captureLocal6 = []string{"::/127", "fc00::/7", "fe80::/10", "ff00::/8"}
)

// captureNever are the local ranges no config opens. The proxy and the
// catcher live on loopback, and 0.0.0.0/8, multicast and reserved
// addresses are no server's. IPv6 link-local needs a zone to dial, and
// the catcher keeps only a redirected connection's address and port.
var captureNever = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::/127"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// localRanges is what capture leaves alone, per family, as CIDRs: the
// built-in local ranges and onLink (the LAN's IPv6 prefixes) less
// cfg.Include, then cfg.Exclude and keep (this host's addresses) on top.
// So an exclude wins over an include, this host is never captured, and
// the never ranges stay whatever the config says.
func localRanges(cfg *Config, onLink, keep []netip.Prefix) (v4, v6 []string, err error) {
	var include []netip.Prefix
	for _, e := range cfg.Include {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return nil, nil, errors.New("an -include isn't a CIDR")
		}
		include = append(include, p.Masked())
	}
	var out []netip.Prefix
	open := func(p netip.Prefix) {
		if slices.ContainsFunc(captureNever, func(n netip.Prefix) bool { return n.Overlaps(p) }) {
			out = append(out, p)
			return
		}
		out = append(out, subtract(p, include)...)
	}
	for _, s := range append(slices.Clone(captureLocal4), captureLocal6...) {
		open(netip.MustParsePrefix(s))
	}
	for _, e := range cfg.Exclude {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return nil, nil, errors.New("an -exclude isn't a CIDR")
		}
		out = append(out, p.Masked())
	}
	for _, p := range onLink {
		if p.Addr().Is6() && !p.Addr().Is4In6() {
			open(p.Masked())
		}
	}
	for _, p := range keep {
		out = append(out, p.Masked())
	}
	for _, p := range out {
		if s := p.String(); p.Addr().Is4() && !slices.Contains(v4, s) {
			v4 = append(v4, s)
		} else if p.Addr().Is6() && !slices.Contains(v6, s) {
			v6 = append(v6, s)
		}
	}
	return v4, v6, nil
}

// Coverage is the installed capture config as doctor reads it: what its
// rules leave alone, and the -include list in effect.
type Coverage struct {
	cfg    *Config
	onLink []netip.Prefix
	// routeIf is the route lookup where capture takes only what leaves by
	// the default route (macOS); nil where the route doesn't matter.
	routeIf func(netip.AddrPort) string
	// state is the running daemon's word, where routeIf is set.
	state func() daemonState
}

// daemonState is what the running capture daemon's state says (macOS);
// zero when it can't be read.
type daemonState struct {
	v4, v6 string // each family's verdict: captured, direct, no-route, checking
	incl   string // the include probe's, for the included ranges off the default route
	// inclIfs are the interfaces the include rule is on; nil when the
	// daemon doesn't say (inclPath).
	inclIfs *[]string
}

// of is the verdict of a's family.
func (st daemonState) of(a netip.Addr) string {
	if a.Unmap().Is6() {
		return st.v6
	}
	return st.v4
}

// InstalledCoverage reads the installed config, and the LAN's IPv6
// prefixes the rules leave alone as this host sees them now.
func InstalledCoverage() (*Coverage, error) {
	cfg, err := loadConfig(captureConfigPath)
	if err != nil {
		return nil, err
	}
	return &Coverage{cfg: cfg, onLink: hostOnLink6(), routeIf: hostRouteIf, state: hostDaemonState}, nil
}

// Include is the -include list in effect. A `capture on -include` replaces
// it, so a fix that adds a range names these too.
func (c *Coverage) Include() []string { return slices.Clone(c.cfg.Include) }

// LeftOut tells how the rules treat connections to a: out when capture
// leaves them alone (a built-in local range or the LAN's IPv6 prefix no
// -include opens, or an -exclude), includable when -include could take
// them in. This host's own addresses don't count: no bound host is one.
func (c *Coverage) LeftOut(a netip.Addr) (out, includable bool) {
	return leftOut(c.cfg, c.onLink, a)
}

// OffRoute says why capture doesn't take connections to a: its family
// goes direct now, or they leave by another interface than the default
// route's, when no -include changes that or a's include isn't taken
// there now (offRoute); "" when it takes them, or the route doesn't
// matter (only macOS asks).
func (c *Coverage) OffRoute(a netip.Addr) string {
	if c.routeIf == nil {
		return ""
	}
	var st daemonState
	if c.state != nil {
		st = c.state()
	}
	var incl *inclPath
	if r, err := includedRanges(c.cfg, nil); err == nil && len(r) > 0 && c.state != nil {
		incl = &inclPath{verdict: st.incl, v4: st.v4, ifs: st.inclIfs}
		for _, s := range r {
			incl.ranges = append(incl.ranges, netip.MustParsePrefix(s))
		}
	}
	return offRoute(a, c.routeIf, st.of(a), incl)
}

// inclPath is what takes the included IPv4 ranges off the default route
// (macOS): their own rule, on the interfaces the include probe dials,
// while that probe doesn't find the path broken (pfRules).
type inclPath struct {
	ranges  []netip.Prefix // the included IPv4 ranges (includedRanges)
	verdict string         // the include probe's, as the daemon's state says it
	v4      string         // IPv4's verdict: the include rule rides with its rule
	// ifs are the interfaces the rule is on; nil when the daemon doesn't
	// say (a build older than the list, or a state unreadable), and then
	// its verdict alone counts: taken unless direct or none, or with no
	// verdict while IPv4 isn't captured. A daemon from before the include
	// probe wrote no verdict, and took included ranges everywhere.
	ifs *[]string
}

// goesDirect completes "which this Mac reaches ..." for an included
// address that leaves by via, off the default route, when the include
// rule doesn't take it there; "" when it does. While the probe is still
// checking, the rule is loaded: taken.
func (p *inclPath) goesDirect(via string) string {
	switch {
	case p.verdict == "direct":
		return "by " + via + ", off its default route, where the included ranges go direct while host capture's include probe finds that path broken (secret-proxy capture status)"
	case p.ifs != nil && !slices.Contains(*p.ifs, via), p.ifs == nil && (p.verdict == "none" || p.verdict == "" && p.v4 != "captured"):
		return "by " + via + ", off its default route, an interface host capture doesn't take the included ranges on (a more specific route inside one, an interface newer than its rules, IPv4 gone direct, or no include probe; secret-proxy capture status)"
	}
	return ""
}

// offRoute: macOS pf takes a family's 443 only where it leaves by the
// default route's interface (pfRules), except an included IPv4 range,
// which it also takes on the other interfaces its include probe finds.
// So a connection to a that leaves by another interface (a tailnet, a
// split-tunnel VPN) goes direct when a is IPv6, or IPv4 outside the local
// ranges (an -include takes only those), or when the family has no
// default route at all, or when a is included but the include rule
// isn't on via (incl, nil when nothing is included). And whatever the
// interface, while the daemon sends a's family direct (verdict, as its
// state says: its probe found the captured path broken), since either
// family captured counts as capture on. A "no-route" verdict adds
// nothing: with no default route the case above says so, and one left
// from before a route came back is stale while the reloaded rule takes
// the family (until the next probe round). The answer completes
// "which this Mac reaches ..."; "" when none of that holds. ifOf is the
// route lookup (routeIf); an address with no route, or loopback (lo0),
// says nothing. A local address nothing includes is LeftOut's to name.
func offRoute(a netip.Addr, ifOf func(netip.AddrPort) string, verdict string, incl *inclPath) string {
	a = a.Unmap().WithZone("")
	def, fam := probeAddr4, "IPv4"
	if a.Is6() {
		def, fam = probeAddr6, "IPv6"
	}
	via := ifOf(netip.AddrPortFrom(a, 443))
	if via == "" || via == "lo0" {
		return ""
	}
	if verdict == "direct" {
		return "while host capture sends " + fam + " direct: its probe finds the captured path broken (a VPN or exit node? secret-proxy capture status)"
	}
	d := ifOf(def)
	local := slices.ContainsFunc(captureLocal4, func(c string) bool { return netip.MustParsePrefix(c).Contains(a) })
	switch {
	case via == d:
		return ""
	case d == "":
		return "with no " + fam + " default route, so host capture takes no " + fam + " at all"
	case a.Is6():
		return "by another interface than its default route (a tailnet or VPN), where host capture takes no IPv6"
	case !local:
		return "by another interface than its default route (a split-tunnel VPN), where host capture takes only included private and tailnet ranges"
	case incl != nil && slices.ContainsFunc(incl.ranges, func(p netip.Prefix) bool { return p.Contains(a) }):
		return incl.goesDirect(via)
	}
	return ""
}

// leftOut answers from the same ranges the rules load (localRanges).
func leftOut(cfg *Config, onLink []netip.Prefix, a netip.Addr) (out, includable bool) {
	a = a.Unmap().WithZone("")
	v4, v6, err := localRanges(cfg, onLink, nil)
	if err != nil {
		return false, false // Validate refused such a config already
	}
	in := func(cidrs []string) bool {
		return slices.ContainsFunc(cidrs, func(c string) bool {
			p, err := netip.ParsePrefix(c)
			return err == nil && p.Contains(a)
		})
	}
	if !in(v4) && !in(v6) {
		return false, false
	}
	never := slices.ContainsFunc(captureNever, func(p netip.Prefix) bool { return p.Contains(a) })
	return true, !never && !in(cfg.Exclude)
}

// includedRanges is the IPv4 part of what -include opens, as CIDRs: the
// parts of cfg.Include inside a built-in local range, less the never
// ranges, cfg.Exclude and keep. None of it is in localRanges' lists, so a
// destination here is one the redirect takes. IPv4 only: no rule takes an
// included IPv6 range off the default route (pfRules).
func includedRanges(cfg *Config, keep []netip.Prefix) ([]string, error) {
	var local []netip.Prefix
	for _, s := range captureLocal4 {
		local = append(local, netip.MustParsePrefix(s))
	}
	cuts := slices.Clone(captureNever)
	for _, e := range cfg.Exclude {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return nil, errors.New("an -exclude isn't a CIDR")
		}
		cuts = append(cuts, p.Masked())
	}
	for _, p := range keep {
		cuts = append(cuts, p.Masked())
	}
	var v4 []string
	for _, e := range cfg.Include {
		inc, err := netip.ParsePrefix(e)
		if err != nil {
			return nil, errors.New("an -include isn't a CIDR")
		}
		inc = inc.Masked()
		for _, l := range local {
			if !inc.Overlaps(l) {
				continue
			}
			p := inc // two overlapping CIDRs: the longer lies inside the other
			if l.Bits() > p.Bits() {
				p = l
			}
			for _, q := range subtract(p, cuts) {
				if s := q.String(); !slices.Contains(v4, s) {
					v4 = append(v4, s)
				}
			}
		}
	}
	return v4, nil
}

// subtract is p without the cuts, as the fewest CIDRs.
func subtract(p netip.Prefix, cuts []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{p}
	for _, c := range cuts {
		var next []netip.Prefix
		for _, q := range out {
			switch {
			case !q.Overlaps(c):
				next = append(next, q)
			case c.Bits() <= q.Bits(): // c covers q
			default:
				// q holds c: at each length from q's down to c's, the half
				// that misses c stays.
				for bits := q.Bits() + 1; bits <= c.Bits(); bits++ {
					next = append(next, sibling(netip.PrefixFrom(c.Addr(), bits).Masked()))
				}
			}
		}
		out = next
	}
	return out
}

// sibling is the other half of p's parent: p with its last prefix bit
// flipped.
func sibling(p netip.Prefix) netip.Prefix {
	i := p.Bits() - 1
	if p.Addr().Is4() {
		a := p.Addr().As4()
		a[i/8] ^= 0x80 >> (i % 8)
		return netip.PrefixFrom(netip.AddrFrom4(a), p.Bits())
	}
	a := p.Addr().As16()
	a[i/8] ^= 0x80 >> (i % 8)
	return netip.PrefixFrom(netip.AddrFrom16(a), p.Bits())
}

// captureRules is the ruleset as single-line nft commands, sent as one
// transaction to an `nft -i` that then owns the table
// (`flags owner`), so the kernel removes it when that process exits and
// nobody else, root included, can delete or flush it.
//
// The one redirect: TCP 443 from the captured user's sockets to an address
// that is neither this host's nor in a local range (localRanges). Everything else (other
// users, other ports, UDP, forwarded and container traffic, which never
// pass the output hook with that user's socket) stays outside by
// construction. onLink are the routing table's on-link global IPv6
// prefixes when the rules load: the LAN's public prefix.
func captureRules(cfg *Config, onLink []netip.Prefix, v6 bool, nonce string) ([]string, error) {
	local4, local6, err := localRanges(cfg, onLink, nil)
	if err != nil {
		return nil, err
	}
	t := "inet " + captureTable
	// With no IPv6 listener to receive them, IPv6 connections aren't
	// redirected: to a dead port they would be refused, and to a port
	// someone else then took they would be handed over.
	family := ""
	if !v6 {
		family = "meta nfproto ipv4 "
	}
	return []string{
		fmt.Sprintf("add table %s { flags owner; }", t),
		// auto-merge: an exclude inside a built-in range is not an error.
		fmt.Sprintf("add set %s local4 { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }", t, strings.Join(local4, ", ")),
		fmt.Sprintf("add set %s local6 { type ipv6_addr; flags interval; auto-merge; elements = { %s }; }", t, strings.Join(local6, ", ")),
		// Just before the other dstnat chains (Docker's, firewalld's,
		// kube-proxy's): the first chain to set a mapping wins. Theirs map
		// this host's own addresses (published ports), which go untouched
		// here, or, with -include, a service address: the catcher then
		// dials it as its own user, and their mapping applies to that.
		fmt.Sprintf("add chain %s output { type nat hook output priority dstnat - 5; policy accept; }", t),
		fmt.Sprintf("add rule %s output fib daddr type { local, broadcast, multicast, anycast } accept", t),
		fmt.Sprintf("add rule %s output ip daddr @local4 accept", t),
		fmt.Sprintf("add rule %s output ip6 daddr @local6 accept", t),
		// The proxy's own sockets, marked (app's capture_mark_linux.go): they
		// would only be handed back. The mark never leaves the host.
		fmt.Sprintf("add rule %s output ip dscp %#02x accept", t, DSCP),
		fmt.Sprintf("add rule %s output ip6 dscp %#02x accept", t, DSCP),
		// After the nat chain has seen it, on every packet this host
		// sends: with no socket match, because the last packets of a
		// connection (an ACK or RST after the close) have no socket left
		// and would carry the mark out.
		fmt.Sprintf("add chain %s unmark { type filter hook output priority filter; policy accept; }", t),
		fmt.Sprintf("add rule %s unmark ip dscp %#02x ip dscp set cs0", t, DSCP),
		fmt.Sprintf("add rule %s unmark ip6 dscp %#02x ip6 dscp set cs0", t, DSCP),
		// The UID match sits on the redirect itself: a packet with no
		// socket matches nothing here.
		fmt.Sprintf("add rule %s output %smeta skuid %d tcp dport 443 redirect to :%d comment \"%s\"", t, family, cfg.UID, cfg.Port, nonce),
	}, nil
}

// listenerUIDs reads /proc/net/tcp's (or tcp6's) text for the owners of
// the sockets that would receive a connection to proxy: those listening
// on that very address or, when there is none, on the wildcard. A
// listener elsewhere (127.0.0.2, another family) is nobody's business.
func listenerUIDs(procTCP string, proxy netip.AddrPort) ([]int, error) {
	var exact, wild []int
	for line := range strings.SplitSeq(procTCP, "\n") {
		// sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid ...
		f := strings.Fields(line)
		if len(f) < 8 || f[3] != "0A" {
			continue
		}
		addr, port, ok := ProcSockAddr(f[1])
		if !ok || port != proxy.Port() {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		if err != nil {
			return nil, fmt.Errorf("/proc/net/tcp: uid %q", f[7])
		}
		switch {
		case addr.Unmap() == proxy.Addr().Unmap():
			exact = append(exact, uid)
		case addr.IsUnspecified() && (addr.Is6() || proxy.Addr().Unmap().Is4()):
			wild = append(wild, uid)
		}
	}
	if len(exact) > 0 {
		return exact, nil
	}
	return wild, nil
}

// ProcSockAddr parses /proc/net/tcp's "0100007F:0C38": the address as
// 32-bit words in the machine's byte order, then the port.
func ProcSockAddr(s string) (netip.Addr, uint16, bool) {
	a, p, ok := strings.Cut(s, ":")
	port, err := strconv.ParseUint(p, 16, 16)
	raw, herr := hex.DecodeString(a)
	if !ok || err != nil || herr != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr, uint16(port), true
}

// onLinkGlobal6 reads /proc/net/ipv6_route's text for on-link global
// unicast prefixes (no gateway, not loopback, not a single address). It
// is read when the rules load: a prefix that arrives later (roaming) is
// captured like the internet until the catcher restarts, which costs a
// LAN host on 443 the peek, nothing more.
func onLinkGlobal6(procRoutes string) []netip.Prefix {
	var out []netip.Prefix
	global := netip.MustParsePrefix("2000::/3")
	for line := range strings.SplitSeq(procRoutes, "\n") {
		f := strings.Fields(line)
		// dest plen src splen nexthop metric refcnt use flags dev
		if len(f) != 10 || len(f[0]) != 32 || f[9] == "lo" || strings.Trim(f[4], "0") != "" {
			continue
		}
		var plen int
		var raw [16]byte
		// /48 and longer: a LAN's prefix. A shorter one with no gateway is
		// a tunnel's catch-all (2000::/3 dev wg0), the internet itself.
		if _, err := fmt.Sscanf(f[1], "%x", &plen); err != nil || plen < 48 || plen >= 128 {
			continue
		}
		if _, err := hex.Decode(raw[:], []byte(f[0])); err != nil {
			continue
		}
		p := netip.PrefixFrom(netip.AddrFrom16(raw), plen)
		if global.Contains(p.Addr()) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
