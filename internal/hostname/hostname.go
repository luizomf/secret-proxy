// Package hostname checks and matches host names the way the config
// writes them: normalized (lowercase, no trailing dot), and bound by
// patterns like api.example.com:443 or *.example.com:443.
package hostname

import (
	"net"
	"net/netip"
	"strings"
)

// IsName accepts a lowercase DNS name: dot-separated labels of
// letters, digits, '-' and '_'.
func IsName(s string) bool {
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || strings.HasPrefix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

// Norm is h as the config compares it: lowercase, without a trailing dot.
func Norm(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

// Match reports whether pattern ("name:port" or "*.suffix:port")
// matches the normalized host and port. "*.x.com" matches "a.x.com" and
// "a.b.x.com", never "x.com" or "evilx.com".
func Match(pattern, host, port string) bool {
	ph, pp, err := net.SplitHostPort(pattern)
	if err != nil || pp != port {
		return false
	}
	if suffix, ok := strings.CutPrefix(ph, "*."); ok {
		return strings.HasSuffix(host, "."+suffix)
	}
	return ph == host
}

// Valid reports a host name (labels of letters, digits, - and _, at most 63
// bytes each) or an address literal (a zone of the same characters), at
// most 253 bytes in all. The gate for every target the proxy logs or dials.
func Valid(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == "" || IsName(strings.ToLower(a.Zone()))
	}
	if !IsName(h) {
		return false
	}
	for l := range strings.SplitSeq(h, ".") {
		if len(l) > 63 {
			return false
		}
	}
	return true
}
