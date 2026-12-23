package app

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// Host capture takes only TLS on port 443, with the host's name in the
// hello, toward an address its rules don't leave alone (private ranges
// only with -include). A bound host outside that is never swapped for a
// program that reaches the proxy through capture alone: the placeholder
// goes out and the server answers 401, which pushes a dev toward putting
// the real key in the app's config. doctor says so, and which opt-in
// reaches it.

// captureView is the installed capture config (capture.Coverage): the
// -include list in effect, what its rules leave alone, and (macOS) what
// leaves by another interface than the default route's, where its rules
// don't reach and no -include helps.
type captureView interface {
	Include() []string
	LeftOut(a netip.Addr) (out, includable bool)
	OffRoute(a netip.Addr) (why string)
}

// installedCapture is RealSys's captureCoverage.
func installedCapture() (captureView, error) {
	c, err := capture.InstalledCoverage()
	if err != nil {
		return nil, err // never a nil *Coverage in the interface
	}
	return c, nil
}

// captureGap is one bound host capture can't take, and why.
type captureGap struct {
	why string
	// opens are the /32s and /128s an -include would take in; nil when
	// it can't (an -exclude, loopback) or when the reason is another.
	opens []string
	// lanName: a name that didn't resolve here but reads as a LAN one;
	// an -include of its range would take it in.
	lanName bool
	partial bool // only some of its addresses: some connections are swapped
}

// gapFor says why capture can't take the bound host pattern p (host:port
// as the config holds it); ok false when it takes it or doctor can't
// tell. view nil: only what needs no config (the port, a bare address).
func (e SysEnv) gapFor(ctx context.Context, p string, view captureView) (g captureGap, ok bool) {
	host, port, err := net.SplitHostPort(p)
	if err != nil {
		host, port = p, "443"
	}
	if port != "443" {
		return captureGap{why: "it is on port " + port + " and host capture takes only 443"}, true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return captureGap{why: "it is a bare address, and host capture needs the host's name in the TLS hello"}, true
	}
	if view == nil {
		return captureGap{}, false
	}
	var addrs []netip.Addr
	if !strings.Contains(host, "*") && e.lookupHost != nil {
		addrs, _ = e.lookupHost(ctx, host)
	}
	if len(addrs) == 0 {
		// A wildcard, or a name that doesn't resolve here (mDNS without
		// cgo, a split-horizon name): its suffix may still say LAN.
		if hostReach(host) == reachPrivate {
			// With an -include in effect doctor can't tell whether it
			// covers this name: may, then.
			return captureGap{why: "it reads as a LAN name, and host capture leaves the LAN out unless -include takes its range in", lanName: true, partial: len(view.Include()) > 0}, true
		}
		return captureGap{}, false
	}
	// left: addresses its rules leave out; routed: ones that leave by
	// another interface than the default route's (macOS), included or
	// not, each with why (offWhy, in order).
	var left, seen, offWhy []string
	routed := map[string][]string{}
	for _, a := range addrs {
		a = a.Unmap()
		if slices.Contains(seen, a.String()) {
			continue
		}
		seen = append(seen, a.String())
		if why := view.OffRoute(a); why != "" {
			if routed[why] == nil {
				offWhy = append(offWhy, why)
			}
			routed[why] = append(routed[why], a.String())
			continue
		}
		out, includable := view.LeftOut(a)
		if !out {
			continue
		}
		left = append(left, a.String())
		if includable {
			g.opens = append(g.opens, netip.PrefixFrom(a, a.BitLen()).String())
		}
	}
	n := len(left)
	for _, r := range routed {
		n += len(r)
	}
	if n == 0 {
		return captureGap{}, false
	}
	if len(g.opens) < n {
		g.opens = nil // an -include can't take them all: HTTPS_PROXY then
	}
	g.partial = n < len(seen)
	var why []string
	if len(left) > 0 {
		why = append(why, strings.Join(left, ", ")+", which host capture leaves out (a LAN, tailnet or excluded address)")
	}
	for _, w := range offWhy {
		why = append(why, strings.Join(routed[w], ", ")+", which this Mac reaches "+w)
	}
	g.why = "it resolves to " + strings.Join(why, ", and to ")
	return g, true
}

// captureReachCheck warns, while host capture is on, for each bound host
// it can't take: a program relying on capture alone sends the
// placeholder there. explicit_only hosts are left out: capture is never
// their opt-in. Names resolve at once, under one short deadline.
func captureReachCheck(r *report, self string, cfg *Config, e SysEnv) {
	type bound struct {
		p string
		s *Secret
	}
	var hosts []bound
	for _, p := range proxiedBound(cfg.hostBoundHosts()) {
		if s := cfg.boundSecret(p); s != nil && !s.ExplicitOnly && !slices.ContainsFunc(hosts, func(b bound) bool { return b.p == p }) {
			hosts = append(hosts, bound{p, s})
		}
	}
	if len(hosts) == 0 || e.hostCaptured == nil {
		return
	}
	if on, known := e.hostCaptured(e.uid); !on || !known {
		return
	}
	var view captureView
	if e.captureCoverage != nil {
		view, _ = e.captureCoverage() // unreadable: the port and address checks only
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	gaps := make([]captureGap, len(hosts))
	found := make([]bool, len(hosts))
	var wg sync.WaitGroup
	for i, b := range hosts {
		wg.Go(func() { gaps[i], found[i] = e.gapFor(ctx, b.p, view) })
	}
	wg.Wait()

	// A `capture on -include` replaces the list in effect, so the one
	// command keeps what is there and adds every address found.
	var include []string
	if view != nil {
		include = view.Include()
	}
	adds := false
	for i := range hosts {
		for _, o := range gaps[i].opens {
			if found[i] && !slices.Contains(include, o) {
				include, adds = append(include, o), true
			}
		}
	}
	includeCmd := "sudo secret-proxy capture on -include " + strings.Join(include, ",") + " (keeps the ranges already included; it exposes no value: a bound host there gets the swap, the rest passes through)"
	proxyFix := `HTTPS_PROXY for the programs that call it: eval "$(` + self + ` env)"; if only those call it, "explicit_only": true on its binding ends this warning`
	for i, b := range hosts {
		g := gaps[i]
		if !found[i] {
			continue
		}
		fix := proxyFix
		switch {
		case g.opens != nil && adds:
			fix = includeCmd + ", or " + proxyFix
		case g.lanName:
			fix = "sudo secret-proxy capture on -include " + strings.Join(append(slices.Clone(include), "RANGE"), ",") + " with RANGE its LAN's (keeps the ranges already included), or " + proxyFix
		}
		verb := "won't"
		if g.partial {
			verb = "may not"
		}
		r.warn(fmt.Sprintf("host capture is on, but it %s swap %s for %s: %s. A program that relies on capture alone sends the placeholder there (a 401)",
			verb, b.s.Name, strings.TrimSuffix(b.p, ":443"), g.why), fix)
	}
}

// captureAsk answers noProxyCheck's question per listed host: does
// host capture catch it? Capture's state and config are read once, and
// only when a listed host needs them (a hung port costs seconds).
type captureAsk struct {
	e               SysEnv
	asked           bool
	captured, known bool
	view            captureView
}

// catches: catchable false, with miss saying why, when capture can't take
// p at all; else captured and known are capture's state. A LAN-looking
// name it can't resolve may be in an include: that alone doesn't count.
func (c *captureAsk) catches(p string) (catchable, captured, known bool, miss string) {
	if !c.asked {
		c.asked = true
		if c.e.hostCaptured != nil {
			c.captured, c.known = c.e.hostCaptured(c.e.uid)
		}
		if (c.captured || !c.known) && c.e.captureCoverage != nil {
			c.view, _ = c.e.captureCoverage()
		}
	}
	if c.captured || !c.known {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		g, gap := c.e.gapFor(ctx, p, c.view)
		cancel()
		if gap && !g.lanName {
			return false, c.captured, c.known, g.why
		}
	}
	return true, c.captured, c.known, ""
}

// resolveHost resolves a bound host for doctor, within ctx's deadline.
func resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
