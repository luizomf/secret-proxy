package app

import (
	"net"
	"net/netip"
	"slices"
	"strings"
)

// A no_proxy entry sends its hosts direct, for example an agent's own API,
// so the agent survives a dead proxy. A secret bound to one of those hosts
// would then never be swapped: its clients go around the proxy and send
// the placeholder as-is. So a bound host always takes the proxy path:
// `env` and `run` leave out every no_proxy entry that covers a host a
// host-usable secret is bound to.

// noProxyFor is cfg's no_proxy without the entries that would send a
// host-bound host direct.
func noProxyFor(cfg *Config) []string {
	bound := proxiedBound(cfg.hostBoundHosts())
	var out []string
	for _, e := range cfg.NoProxy {
		if len(coveredBy(e, bound)) == 0 {
			out = append(out, e)
		}
	}
	return out
}

// proxiedBound is hosts (patterns, host:port) without the loopback ones:
// clients reach loopback directly whatever NO_PROXY says (Go always
// does), so dropping localhost or 127.0.0.1 would only put every local
// call on the proxy without making such a key work.
func proxiedBound(hosts []string) []string {
	var out []string
	for _, b := range hosts {
		if !isLoopbackPattern(b) {
			out = append(out, b)
		}
	}
	return out
}

func isLoopbackPattern(b string) bool {
	h, _, err := net.SplitHostPort(b)
	if err != nil {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// directBound pairs each no_proxy entry with the bound hosts it covers
// (patterns as the config holds them, host:port), for the entries that
// cover any. noProxy is a NO_PROXY value or the config's list.
func directBound(noProxy []string, bound []string) [][2]string {
	var out [][2]string
	for _, e := range noProxy {
		for _, h := range coveredBy(e, bound) {
			out = append(out, [2]string{strings.TrimSpace(e), h})
		}
	}
	return out
}

// coveredBy returns the bound host patterns ("api.x.com:443",
// "*.x.com:443") that a client honoring the NO_PROXY entry e would
// reach directly. Clients differ: curl and Go match a name and its
// subdomains, Python requests a bare entry as any suffix. So a bare
// entry counts as any suffix, one with a leading dot (or "*.") whole
// labels only; addresses compare as addresses, CIDRs by containment.
// Dropping an entry only routes more through the proxy.
func coveredBy(e string, bound []string) []string {
	e = strings.ToLower(strings.TrimSpace(e))
	if e == "" {
		return nil
	}
	if e == "*" {
		return slices.Clone(bound)
	}
	// An entry may carry a port ("host:8080", "[::1]:8080"); any port
	// counts.
	if h, _, err := net.SplitHostPort(e); err == nil {
		e = h
	}
	e = strings.Trim(e, "[]")
	prefix, cidrErr := netip.ParsePrefix(e)
	addr, addrErr := netip.ParseAddr(e)
	dotted := strings.HasPrefix(e, ".") || strings.HasPrefix(e, "*.")
	d := strings.TrimSuffix(strings.TrimLeft(e, "*."), ".")
	under := func(h, d string) bool { // h is d or inside it
		if dotted {
			return h == d || strings.HasSuffix(h, "."+d)
		}
		return strings.HasSuffix(h, d)
	}
	var out []string
	for _, b := range bound {
		h, _, err := net.SplitHostPort(b)
		if err != nil {
			continue
		}
		if ip, err := netip.ParseAddr(h); err == nil {
			if cidrErr == nil && prefix.Contains(ip.Unmap()) || addrErr == nil && addr.Unmap() == ip.Unmap() {
				out = append(out, b)
			}
			continue
		}
		if d == "" || cidrErr == nil || addrErr == nil {
			continue
		}
		if suffix, ok := strings.CutPrefix(h, "*."); ok {
			// *.x.com: an entry inside x.com, or x.com or above it.
			if strings.HasSuffix(d, "."+suffix) || under(suffix, d) {
				out = append(out, b)
			}
		} else if under(h, d) {
			out = append(out, b)
		}
	}
	return out
}

// splitNoProxy reads a NO_PROXY value.
func splitNoProxy(v string) []string {
	var out []string
	for f := range strings.SplitSeq(v, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
