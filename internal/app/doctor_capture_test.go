package app

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// fakeCapture leaves 192.168.0.0/16 alone, but 192.168.9.0/24, which is
// excluded (so no -include opens it); 10.0.0.0/8 is already included.
type fakeCapture struct{}

func (fakeCapture) Include() []string { return []string{"10.0.0.0/8"} }

func (fakeCapture) LeftOut(a netip.Addr) (out, includable bool) {
	if netip.MustParsePrefix("192.168.9.0/24").Contains(a) {
		return true, false
	}
	lan := netip.MustParsePrefix("192.168.0.0/16").Contains(a) || netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(a) // a ULA, not included
	return lan, lan
}

// OffRoute: a tailnet reached by another interface than the default
// route's, with IPv6 on it, and a public range behind a split-tunnel VPN.
func (fakeCapture) OffRoute(a netip.Addr) string {
	switch {
	case netip.MustParsePrefix("fd7a:115c:a1e0::/48").Contains(a):
		return "by another interface than its default route (a tailnet or VPN), where host capture takes no IPv6"
	case netip.MustParsePrefix("198.51.100.0/24").Contains(a):
		return "by another interface than its default route (a split-tunnel VPN), where host capture takes only included private and tailnet ranges"
	}
	return ""
}

// captureFakes: capture on or off, fakeCapture, names from a fixed table.
func captureFakes(f *fakeSys, on bool) {
	f.hostCaptured = func(int) (bool, bool) { return on, true }
	f.captureCoverage = func() (captureView, error) { return fakeCapture{}, nil }
	names := map[string][]string{
		"nas.lan.test":  {"192.168.1.10"},
		"nas2.lan.test": {"192.168.1.11", "192.168.1.10"},
		"cam.lan.test":  {"192.168.9.5"},
		"api.pub.test":  {"203.0.113.7"},
		"odd.pub.test":  {"203.0.113.8"},
		"both.pub.test": {"203.0.113.9", "192.168.1.12"},
		"in.corp.test":  {"10.1.2.3"},
		"mix.lan.test":  {"192.168.1.20", "192.168.9.6"},
		"tail6.test":    {"fd7a:115c:a1e0::1"},
		"dual.test":     {"192.168.1.30", "fd7a:115c:a1e0::5"},
		"vpn.pub.test":  {"198.51.100.7"},
		"tailmix.test":  {"10.1.2.4", "fd7a:115c:a1e0::6"},
	}
	f.lookupHost = func(_ context.Context, h string) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range names[h] {
			out = append(out, netip.MustParseAddr(a))
		}
		if out == nil {
			return nil, errors.New("no such host")
		}
		return out, nil
	}
}

// warnLine is doctor's ⚠️ line about name, or "".
func warnLine(out, name string) string {
	for l := range strings.Lines(out) {
		if strings.HasPrefix(l, "⚠️ ") && strings.Contains(l, " swap "+name+" ") {
			return l
		}
	}
	return ""
}

// With host capture on, doctor warns for each bound host capture can't
// take and names the opt-in that reaches it: -include where it can take
// the address in (one command keeping the includes in effect and adding
// every address found, since -include replaces the list), HTTPS_PROXY
// where it can't (an excluded address, another port, a bare address).
// A public name, one already included, an unresolved public name, and an
// explicit_only host get nothing. Capture off: nothing at all.
func TestDoctorCaptureReach(t *testing.T) {
	cfg := &Config{Secrets: []Secret{
		{Name: "NAS_KEY", Hosts: []string{"nas.lan.test:443"}},
		{Name: "NAS2_KEY", Hosts: []string{"nas2.lan.test:443"}},
		{Name: "CAM_KEY", Hosts: []string{"cam.lan.test:443"}},
		{Name: "MIX_KEY", Hosts: []string{"mix.lan.test:443"}},
		{Name: "BOTH_KEY", Hosts: []string{"both.pub.test:443"}},
		{Name: "PORT_KEY", Hosts: []string{"odd.pub.test:8443"}},
		{Name: "BARE_KEY", Hosts: []string{"203.0.113.9:443"}},
		{Name: "LAN_KEY", Hosts: []string{"*.home.arpa:443"}},
		{Name: "PUB_KEY", Hosts: []string{"api.pub.test:443", "*.pub.test:443", "gone.test:443", "in.corp.test:443"}},
		{Name: "MINE_KEY", Hosts: []string{"nas3.lan.test:443"}, ExplicitOnly: true},
	}}
	const combined = "capture on -include 10.0.0.0/8,192.168.1.10/32,192.168.1.11/32,192.168.1.12/32 "
	for _, on := range []bool{true, false} {
		f := newFakeSys(t, "linux")
		captureFakes(f, on)
		var b bytes.Buffer
		captureReachCheck(&report{w: &b}, "secret-proxy", cfg, f.SysEnv)
		out := b.String()
		for name, include := range map[string]bool{
			"NAS_KEY": true, "NAS2_KEY": true, "BOTH_KEY": true,
			"CAM_KEY": false, "MIX_KEY": false, "PORT_KEY": false, "BARE_KEY": false, "LAN_KEY": false,
		} {
			l := warnLine(out, name)
			if (l != "") != on {
				t.Errorf("capture on=%v: %s warned %q", on, name, l)
				continue
			}
			if on && strings.Contains(l, combined) != include {
				t.Errorf("%s names the -include command %v: %s", name, !include, l)
			}
			if on && !strings.Contains(l, "HTTPS_PROXY") {
				t.Errorf("%s doesn't name HTTPS_PROXY: %s", name, l)
			}
		}
		for _, name := range []string{"PUB_KEY", "MINE_KEY"} {
			if l := warnLine(out, name); l != "" {
				t.Errorf("warned for %s: %s", name, l)
			}
		}
		if strings.Contains("\n"+out, "\n❌") {
			t.Errorf("a failure, not a warning:\n%s", out)
		}
	}
}

// On macOS an address reached by another interface than the default
// route's is direct, and an -include changes nothing for an IPv6 one (nor
// for a public one): doctor names HTTPS_PROXY alone, whether the address
// is already included or not, and leaves a dual-stack host's IPv4 out of
// the -include command, since that alone wouldn't cover it.
func TestDoctorCaptureReachOffRoute(t *testing.T) {
	cfg := &Config{Secrets: []Secret{
		{Name: "TAIL6_KEY", Hosts: []string{"tail6.test:443"}},
		{Name: "DUAL_KEY", Hosts: []string{"dual.test:443"}},
		{Name: "VPN_KEY", Hosts: []string{"vpn.pub.test:443"}},
		{Name: "TAILMIX_KEY", Hosts: []string{"tailmix.test:443"}},
		{Name: "NAS_KEY", Hosts: []string{"nas.lan.test:443"}},
	}}
	f := newFakeSys(t, "darwin")
	captureFakes(f, true)
	var b bytes.Buffer
	captureReachCheck(&report{w: &b}, "secret-proxy", cfg, f.SysEnv)
	out := b.String()
	for _, name := range []string{"TAIL6_KEY", "DUAL_KEY", "VPN_KEY"} {
		l := warnLine(out, name)
		if l == "" || !strings.Contains(l, "HTTPS_PROXY") || !strings.Contains(l, "another interface") {
			t.Errorf("%s: want a warning naming the route and HTTPS_PROXY: %q", name, l)
		}
	}
	if l := warnLine(out, "TAILMIX_KEY"); !strings.Contains(l, "may not swap") || !strings.Contains(l, "HTTPS_PROXY") || strings.Contains(l, "10.1.2.4") {
		t.Errorf("an included IPv4 and an off-route IPv6: want may not, HTTPS_PROXY, only the IPv6 named: %q", l)
	}
	if l := warnLine(out, "TAIL6_KEY") + warnLine(out, "DUAL_KEY") + warnLine(out, "VPN_KEY") + warnLine(out, "TAILMIX_KEY"); strings.Contains(l, "capture on -include") {
		t.Errorf("-include named for a host it can't cover:\n%s", l)
	}
	if strings.Contains(out, "192.168.1.30/32") {
		t.Errorf("the dual-stack host's IPv4 went into the -include command:\n%s", out)
	}
	if l := warnLine(out, "NAS_KEY"); !strings.Contains(l, "capture on -include 10.0.0.0/8,192.168.1.10/32 ") {
		t.Errorf("a LAN host off no route lost its -include command: %q", l)
	}
	var c captureAsk
	c.e = f.SysEnv
	if catchable, _, _, miss := c.catches("tail6.test:443"); catchable || !strings.Contains(miss, "another interface") {
		t.Errorf("NO_PROXY's check: tail6.test catchable %v (%q)", catchable, miss)
	}
}

// A capture config doctor can't read leaves only what needs none: the
// port and the bare address.
func TestDoctorCaptureReachUnreadable(t *testing.T) {
	cfg := &Config{Secrets: []Secret{
		{Name: "NAS_KEY", Hosts: []string{"nas.lan.test:443"}},
		{Name: "PORT_KEY", Hosts: []string{"odd.pub.test:8443"}},
	}}
	f := newFakeSys(t, "linux")
	captureFakes(f, true)
	f.captureCoverage = func() (captureView, error) { return nil, errors.New("permission denied") }
	var b bytes.Buffer
	captureReachCheck(&report{w: &b}, "secret-proxy", cfg, f.SysEnv)
	if out := b.String(); warnLine(out, "NAS_KEY") != "" || warnLine(out, "PORT_KEY") == "" {
		t.Errorf("unreadable config:\n%s", out)
	}
}

// A NO_PROXY entry that sends a bound host direct fails when capture,
// though on, can't take that host either: it isn't caught.
func TestDoctorNoProxyCaptureMiss(t *testing.T) {
	cfg := &Config{Secrets: []Secret{
		{Name: "NAS_KEY", Hosts: []string{"nas.lan.test:443"}},
		{Name: "PUB_KEY", Hosts: []string{"api.pub.test:443"}},
	}}
	f := newFakeSys(t, "linux", "NO_PROXY=nas.lan.test,api.pub.test")
	captureFakes(f, true)
	var b bytes.Buffer
	noProxyCheck(&report{w: &b}, "secret-proxy", cfg, f.SysEnv)
	out := b.String()
	if !strings.Contains(out, "❌ this shell's NO_PROXY lists nas.lan.test,") {
		t.Errorf("the LAN host isn't a failure:\n%s", out)
	}
	if !strings.Contains(out, "⚠️ this shell's NO_PROXY lists api.pub.test,") {
		t.Errorf("the public host isn't a warning:\n%s", out)
	}
}

// The real doctor can classify bound hosts (fakeSys leaves it out).
func TestRealSysClassifiesCapture(t *testing.T) {
	if e := RealSys(); e.captureCoverage == nil || e.lookupHost == nil {
		t.Error("realSys can't tell which bound hosts capture leaves out")
	}
}
