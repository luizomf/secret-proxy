package capture

import (
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPFRules(t *testing.T) {
	cfg := &Config{UID: 501, Proxy: "127.0.0.1:3128", Port: 3129, Exclude: []string{"203.0.113.0/24", "2001:db8:5::/48"}}
	own := []netip.Addr{netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("2001:db8:aa::5"), netip.MustParseAddr("10.0.0.2")}
	onLink := []netip.Prefix{netip.MustParsePrefix("2001:db8:aa::/64")}
	both, err := pfRules(cfg, own, onLink, pfFamilies{V4: true, V6: true, If4: "en0", If6: "en0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"rdr on lo0 inet proto tcp from ! 127.0.0.0/8 to ! <sp_local4> port 443 -> 127.0.0.1 port 3129\n",
		"rdr on lo0 inet6 proto tcp from ! ::1 to ! <sp_local6> port 443 -> ::1 port 3129\n",
		"pass in quick on lo0 reply-to (lo0 127.0.0.1) inet proto tcp from ! 127.0.0.0/8 to 127.0.0.1 port 3129 keep state\n",
		"pass out quick on en0 route-to (lo0 127.0.0.1) inet proto tcp from any to ! <sp_local4> port 443 user 501 keep state\n",
		"pass out quick on en0 route-to (lo0 ::1) inet6 proto tcp from any to ! <sp_local6> port 443 user 501 keep state\n",
		" 203.0.113.0/24 ", " 198.51.100.7/32 ", " 2001:db8:aa::5/128 ", " 2001:db8:aa::/64 ", " 2001:db8:5::/48 ",
	} {
		if !strings.Contains(both, want) {
			t.Errorf("rules lack %q:\n%s", want, both)
		}
	}
	// No bypass by DSCP: a quick pass on tos would skip a later block rule.
	if strings.Contains(both, "tos") {
		t.Errorf("a tos rule is back:\n%s", both)
	}
	// 10.0.0.2 is inside 10.0.0.0/8 already, but listed once more is fine;
	// a duplicate of the same string is not.
	if strings.Count(both, " 10.0.0.0/8 ") != 1 {
		t.Errorf("10.0.0.0/8 listed more than once:\n%s", both)
	}
	// Every route-to carries the user match: no other user's traffic moves.
	for l := range strings.SplitSeq(both, "\n") {
		if strings.Contains(l, "route-to") && !strings.Contains(l, "user 501") {
			t.Errorf("route-to without the user: %s", l)
		}
	}

	v4only, _ := pfRules(cfg, nil, nil, pfFamilies{V4: true, If4: "en0", If6: "utun4"})
	if !strings.Contains(v4only, "on utun4 route-to (lo0 ::1) inet6 proto tcp from any to 2001:db8::1 port 443 user 501") || strings.Contains(v4only, "inet6 proto tcp from any to ! <sp_local6>") {
		t.Errorf("IPv6 out: only the probe's address should still be redirected:\n%s", v4only)
	}
	if !strings.Contains(v4only, "inet proto tcp from any to ! <sp_local4> port 443") {
		t.Errorf("IPv6 out took IPv4 with it:\n%s", v4only)
	}
	none, _ := pfRules(cfg, nil, nil, pfFamilies{If4: "en0", If6: "en0"})
	if !strings.Contains(none, "inet proto tcp from any to 192.0.2.1 port 443") {
		t.Errorf("both out: the IPv4 probe address should stay:\n%s", none)
	}
	if _, err := pfRules(&Config{UID: 501, Port: 3129, Exclude: []string{"nope"}}, nil, nil, pfFamilies{}); err == nil {
		t.Error("a bad exclude was accepted")
	}
	// No route for a family, or a name pf could misread: no route-to at all.
	for _, f := range []pfFamilies{{V4: true, V6: true}, {V4: true, V6: true, If4: "en0 to any", If6: "lo0"}} {
		r, _ := pfRules(cfg, nil, nil, f)
		if strings.Contains(r, "route-to") {
			t.Errorf("%+v: a route-to rule:\n%s", f, r)
		}
	}
	if r, _ := pfRules(cfg, nil, nil, pfFamilies{V4: true, If4: "en0"}); strings.Contains(r, "inet6 proto tcp from any") {
		t.Errorf("IPv6 has no route, yet a rule:\n%s", r)
	}
}

// pcbRecord builds one xtcpcb64 the way the kernel lays it out.
func pcbRecord(addr netip.Addr, port uint16, uid uint32, state int32, vflag byte) []byte {
	r := make([]byte, xtcpcb64Len)
	binary.NativeEndian.PutUint32(r, xtcpcb64Len)
	binary.BigEndian.PutUint16(r[pcbOffLport:], port)
	r[pcbOffVflag] = vflag
	if addr.Is4() {
		a := addr.As4()
		copy(r[pcbOffLaddr+12:], a[:])
	} else {
		a := addr.As16()
		copy(r[pcbOffLaddr:], a[:])
	}
	binary.NativeEndian.PutUint32(r[pcbOffUID:], uid)
	binary.NativeEndian.PutUint32(r[pcbOffState:], uint32(state))
	return r
}

// pcbConnRecord builds a connected socket's xtcpcb64: local, remote.
func pcbConnRecord(local, remote netip.AddrPort, uid uint32, state int32, vflag byte) []byte {
	r := pcbRecord(local.Addr(), local.Port(), uid, state, vflag)
	binary.BigEndian.PutUint16(r[pcbOffFport:], remote.Port())
	if a := remote.Addr(); vflag&inpIPv6 == 0 {
		b := a.As4()
		copy(r[pcbOffFaddr+12:], b[:])
	} else {
		b := a.As16()
		copy(r[pcbOffFaddr:], b[:])
	}
	return r
}

func pcbList(recs ...[]byte) []byte {
	gen := make([]byte, xinpgenLen)
	binary.NativeEndian.PutUint32(gen, xinpgenLen)
	b := slices.Clone(gen)
	for _, r := range recs {
		b = append(b, r...)
	}
	return append(b, gen...)
}

func TestParsePCBList64(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	proxy, catcher := netip.MustParseAddrPort("127.0.0.1:3128"), netip.MustParseAddrPort("127.0.0.1:50123")
	proxy6, catcher6 := netip.MustParseAddrPort("[::1]:3128"), netip.MustParseAddrPort("[::1]:50124")
	raw := pcbList(
		pcbRecord(lo, 3128, 501, tcpsListen, inpIPv4),
		pcbConnRecord(proxy, catcher, 501, 4, inpIPv4), // established: not a listener
		pcbRecord(netip.IPv6Unspecified(), 8080, 0, tcpsListen, inpIPv4|inpIPv6),
		pcbRecord(netip.MustParseAddr("::1"), 3129, 300, tcpsListen, inpIPv6),
		pcbConnRecord(proxy6, catcher6, 502, 3, inpIPv6),
	)
	ls, conns, err := parsePCBList64(raw)
	if err != nil {
		t.Fatal(err)
	}
	wantConns := []pcbConn{{Local: proxy, Remote: catcher, UID: 501, State: 4}, {Local: proxy6, Remote: catcher6, UID: 502, State: 3}}
	if !slices.Equal(conns, wantConns) {
		t.Errorf("connections: got %+v\nwant %+v", conns, wantConns)
	}
	want := []pcbListener{
		{Addr: lo, V4: true, Port: 3128, UID: 501},
		{Addr: netip.IPv6Unspecified(), V4: true, V6: true, Port: 8080, UID: 0},
		{Addr: netip.MustParseAddr("::1"), V6: true, Port: 3129, UID: 300},
	}
	if !slices.Equal(ls, want) {
		t.Errorf("got %+v\nwant %+v", ls, want)
	}
	if _, _, err := parsePCBList64(pcbList()); !errors.Is(err, errPCBHidden) {
		t.Errorf("an empty list: %v, want errPCBHidden", err)
	}
	bad := pcbList(pcbRecord(lo, 1, 1, tcpsListen, inpIPv4))
	binary.NativeEndian.PutUint32(bad[xinpgenLen:], 400)
	if _, _, err := parsePCBList64(bad); err == nil {
		t.Error("a record of an unknown size was read")
	}
	if _, _, err := parsePCBList64(raw[:len(raw)-30]); err == nil {
		t.Error("a list cut short was read")
	}
	if _, _, err := parsePCBList64(nil); err == nil {
		t.Error("nothing was read as a list")
	}
}

// The catcher's token goes only into a connection whose other end, the
// proxy-side socket of that four-tuple, is the captured user's.
func TestProxyConnOwnedBy(t *testing.T) {
	proxy, catcher := netip.MustParseAddrPort("127.0.0.1:3128"), netip.MustParseAddrPort("127.0.0.1:50123")
	other := netip.MustParseAddrPort("127.0.0.1:50999")
	mine := pcbConn{Local: proxy, Remote: catcher, UID: 501, State: 4}
	for name, c := range map[string]struct {
		conns []pcbConn
		ok    bool
	}{
		"the user's socket":                        {[]pcbConn{mine}, true},
		"accepted, not yet established":            {[]pcbConn{{Local: proxy, Remote: catcher, UID: 501, State: 3}}, true},
		"another user's socket":                    {[]pcbConn{{Local: proxy, Remote: catcher, UID: 502, State: 4}}, false},
		"the user's, and another live one":         {[]pcbConn{mine, {Local: proxy, Remote: catcher, UID: 502, State: 4}}, false},
		"another's TIME_WAIT leftover is no one":   {[]pcbConn{mine, {Local: proxy, Remote: catcher, UID: 0, State: tcpsTimeWait}}, true},
		"only the user's TIME_WAIT: nobody's live": {[]pcbConn{{Local: proxy, Remote: catcher, UID: 501, State: tcpsTimeWait}}, false},
		"nothing":                             {nil, false},
		"the user's, but another connection":  {[]pcbConn{{Local: proxy, Remote: other, UID: 501, State: 4}}, false},
		"the catcher's own end doesn't count": {[]pcbConn{{Local: catcher, Remote: proxy, UID: 501, State: 4}}, false},
		"v4-mapped reads the same":            {[]pcbConn{{Local: netip.MustParseAddrPort("[::ffff:127.0.0.1]:3128"), Remote: netip.MustParseAddrPort("[::ffff:127.0.0.1]:50123"), UID: 501, State: 4}}, true},
	} {
		err := proxyConnOwnedBy(c.conns, catcher, proxy, 501)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if name == "nothing" && !errors.Is(err, errProxyConnNotFound) {
			t.Errorf("nothing: %v, want errProxyConnNotFound (looked for again)", err)
		}
	}
}

func TestProxyOwnedBy(t *testing.T) {
	lo, lo6 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")
	proxy := netip.MustParseAddrPort("127.0.0.1:3128")
	mine := pcbListener{Addr: lo, V4: true, Port: 3128, UID: 501}
	wild := pcbListener{Addr: netip.IPv4Unspecified(), V4: true, Port: 3128, UID: 502}
	wild6 := pcbListener{Addr: netip.IPv6Unspecified(), V6: true, Port: 3128, UID: 502}
	for name, c := range map[string]struct {
		ls []pcbListener
		ok bool
	}{
		"the user's own":                       {[]pcbListener{mine}, true},
		"exact wins over another's wildcard":   {[]pcbListener{mine, wild}, true},
		"another user's wildcard":              {[]pcbListener{wild}, false},
		"a v6-only wildcard doesn't take IPv4": {[]pcbListener{wild6}, false},
		"two on the address, one not the user": {[]pcbListener{mine, {Addr: lo, V4: true, Port: 3128, UID: 0}}, false},
		"nobody":                               {nil, false},
		"another port":                         {[]pcbListener{{Addr: lo, V4: true, Port: 3127, UID: 501}}, false},
		"another address":                      {[]pcbListener{{Addr: lo6, V6: true, Port: 3128, UID: 501}}, false},
	} {
		if err := proxyOwnedBy(c.ls, proxy, 501); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNatRequestCodec(t *testing.T) {
	a, b := netip.MustParseAddrPort("192.0.2.5:51000"), netip.MustParseAddrPort("[2001:db8::7]:443")
	req := natRequest('n', a, b)
	if len(req) != natReqLen || req[0] != 'n' {
		t.Fatalf("request %x", req)
	}
	if decodeAP(req[1:19]) != a || decodeAP(req[19:]) != b {
		t.Errorf("round trip: %s %s", decodeAP(req[1:19]), decodeAP(req[19:]))
	}
	if z := natRequest('o', netip.AddrPort{}, netip.AddrPort{}); len(z) != natReqLen {
		t.Errorf("an empty request is %d bytes", len(z))
	}
}

func TestFamilyProbeHysteresis(t *testing.T) {
	var f familyProbe
	steps := []struct {
		o       probeOutcome
		changed bool
		down    bool
	}{
		{probeOK, false, false},
		{probeFailed, false, false}, // one failure: not yet
		{probeOK, false, false},
		{probeFailed, false, false},
		{probeNoRoute, false, false}, // no route resets the count, decides nothing
		{probeFailed, false, false},
		{probeFailed, true, true}, // two in a row: out
		{probeFailed, false, true},
		{probeOK, false, true}, // one success: not yet back
		{probeNoRoute, false, true},
		{probeOK, false, true},
		{probeOK, true, false}, // two in a row: back
	}
	for i, s := range steps {
		if got := f.observe(s.o); got != s.changed || f.Down != s.down {
			t.Fatalf("step %d (%d): changed %v down %v, want %v %v", i, s.o, got, f.Down, s.changed, s.down)
		}
	}
}

func TestLaunchdPlist(t *testing.T) {
	p := launchdPlist("local.x", "/Library/PrivilegedHelperTools/x", "/etc/x.json", "-until", "123")
	d := xml.NewDecoder(strings.NewReader(p))
	d.Strict = true
	var strs []string
	inString := false
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("not XML: %v\n%s", err, p)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			inString = v.Name.Local == "string"
		case xml.CharData:
			if inString {
				strs = append(strs, string(v))
			}
		case xml.EndElement:
			inString = false
		}
	}
	want := []string{"/Library/PrivilegedHelperTools/x", "capture", "supervise", "-config", "/etc/x.json", "-until", "123"}
	if !slices.Contains(strs, "local.x") || !strings.Contains(strings.Join(strs, " "), strings.Join(want, " ")) {
		t.Errorf("plist strings %q", strs)
	}
	if !strings.Contains(p, "<key>SuccessfulExit</key><false/>") {
		t.Error("KeepAlive must restart a failed exit only")
	}
	if strings.Contains(launchdPlist("a&b", "/x", "/y"), "a&b") {
		t.Error("not escaped")
	}
}

func TestCaptureEventsDarwin(t *testing.T) {
	// The usage text lists every event a macOS hook can get.
	for _, e := range append(slices.Clone(captureEvents), captureMacEvents...) {
		if !strings.Contains(captureMacUsageEvents, e) {
			t.Errorf("%s missing from the macOS usage", e)
		}
	}
}

// The pf tables with an include: the built-in range split around it, this
// host's address inside it still listed (rdr has no uid match, so a
// connection to this host would go round the catcher), an exclude inside
// it listed too.
func TestPFRulesInclude(t *testing.T) {
	cfg := &Config{UID: 1000, Proxy: "127.0.0.1:3128", Port: 3129, Include: []string{"192.168.0.0/16", "fd00:1::/64"}, Exclude: []string{"192.168.7.0/24"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	own := []netip.Addr{netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("fd00:1::5")}
	r, err := pfRules(cfg, own, nil, pfFamilies{V4: true, V6: true, If4: "en0", If6: "en0"})
	if err != nil {
		t.Fatal(err)
	}
	want4 := "table <sp_local4> const { 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 224.0.0.0/3 192.168.7.0/24 192.168.1.5/32 }\n"
	if !strings.Contains(r, want4) {
		t.Errorf("sp_local4:\n%s\nwant:\n%s", r, want4)
	}
	for _, want := range []string{" fd00:1::5/128 ", " fd00:1:0:1::/64 ", " fd00::/32 ", " fc00::/8 "} {
		if !strings.Contains(r, want) {
			t.Errorf("sp_local6 lacks %q:\n%s", want, r)
		}
	}
	if strings.Contains(r, " fc00::/7 ") {
		t.Errorf("fc00::/7 not split:\n%s", r)
	}
	if _, err := pfRules(&Config{UID: 501, Port: 3129, Include: []string{"nope"}}, nil, nil, pfFamilies{}); err == nil {
		t.Error("a bad include was accepted")
	}
}

// An included range is often routed through an interface that isn't the
// default route's (a tailnet on a utun): its IPv4 is taken on the
// interfaces the include probe dials, by a table of the included ranges
// alone, less the excludes, this host's own addresses and what isn't a
// local range. Every address in that table is one the rdr rules take
// (route-to'd and not rdr'd would hang), and a family the probe took out,
// or with no default route, loses it; so does a config with no probe
// (nothing captured off the default route unproven).
func TestPFRulesIncludeAnyInterface(t *testing.T) {
	ip := netip.MustParseAddr
	utun := func(netip.AddrPort) string { return "utun4" }
	for _, tc := range []struct {
		name             string
		include, exclude []string
		own              []netip.Addr
		in, out          []string
	}{
		{
			name:    "a tailnet, a LAN, a public range and a ULA",
			include: []string{"100.64.0.0/10", "192.168.0.0/16", "8.8.8.0/24", "fd7a:115c:a1e0::/48"},
			exclude: []string{"192.168.7.0/24", "100.100.9.0/24"},
			own:     []netip.Addr{ip("100.100.0.2"), ip("192.168.1.5"), ip("fd7a:115c:a1e0::2")},
			in:      []string{"100.100.0.1", "100.64.0.1", "100.127.255.254", "192.168.1.6", "192.168.8.1"},
			out:     []string{"100.100.0.2", "192.168.1.5", "192.168.7.9", "100.100.9.1", "8.8.8.8", "10.0.0.1", "127.0.0.1"},
		},
		{
			name:    "wider than a built-in range",
			include: []string{"100.0.0.0/8"},
			in:      []string{"100.64.0.1", "100.127.0.1"},
			out:     []string{"100.1.0.1", "100.128.0.1"},
		},
		{
			name:    "spanning two built-in ranges",
			include: []string{"160.0.0.0/3"},
			in:      []string{"169.254.1.1", "172.16.0.1", "172.31.255.254"},
			out:     []string{"160.0.0.1", "173.0.0.1", "192.168.1.1"},
		},
		{
			name:    "an exclude wider than the include",
			include: []string{"192.168.1.0/24"},
			exclude: []string{"192.168.0.0/16"},
			out:     []string{"192.168.1.1"},
		},
		{
			name:    "this host's own address is the include",
			include: []string{"192.168.1.5/32"},
			own:     []netip.Addr{ip("192.168.1.5")},
			out:     []string{"192.168.1.5"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{UID: 1000, Proxy: "127.0.0.1:3128", Port: 3129, Include: tc.include, Exclude: tc.exclude}
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			probes, err := includeProbes(cfg, tc.own, "en0", utun)
			if err != nil {
				t.Fatal(err)
			}
			r, err := pfRules(cfg, tc.own, nil, pfFamilies{V4: true, V6: true, If4: "en0", If6: "en0", InclProbes: probes, ProbeGID: 249})
			if err != nil {
				t.Fatal(err)
			}
			checkPFIncl(t, r, tc.in, tc.out)
		})
	}

	cfg := &Config{UID: 1000, Port: 3129, Include: []string{"100.64.0.0/10"}}
	probes := []inclProbe{{"utun4", ip("100.127.255.254")}}
	for _, f := range []pfFamilies{
		{V6: true, If4: "en0", If6: "en0", InclProbes: probes, ProbeGID: 249},
		{V4: true, V6: true, If6: "en0", InclProbes: probes, ProbeGID: 249},
		{V4: true, V6: true, If4: "en0", If6: "en0"},
	} {
		if r, _ := pfRules(cfg, nil, nil, f); strings.Contains(r, "to <sp_incl") {
			t.Errorf("%+v: IPv4 taken out by the probe, without a default route or without an include probe, yet the included ranges are redirected:\n%s", f, r)
		}
	}
	if r, _ := pfRules(&Config{UID: 1000, Port: 3129}, nil, nil, pfFamilies{V4: true, If4: "en0", InclProbes: probes, ProbeGID: 249}); strings.Contains(r, "sp_incl") {
		t.Errorf("no include, yet an include rule:\n%s", r)
	}
}

func TestPFInclude6(t *testing.T) {
	for inc, want := range map[string]bool{"": false, "100.64.0.0/10": false, "100.64.0.0/10,fd7a:115c:a1e0::/48": true} {
		cfg := &Config{}
		if inc != "" {
			cfg.Include = strings.Split(inc, ",")
		}
		if got := pfInclude6(cfg); got != want {
			t.Errorf("%q: %v, want %v", inc, got, want)
		}
	}
}

// checkPFIncl: the IPv4 include rule is there exactly when there is
// something to include, the table holds in and not out, and none of it
// overlaps sp_local4.
func checkPFIncl(t *testing.T, r string, in, out []string) {
	t.Helper()
	if strings.Contains(r, "sp_incl6") {
		t.Errorf("IPv6 included ranges off the default route: no reply path proven there:\n%s", r)
	}
	if len(in) == 0 {
		if strings.Contains(r, "sp_incl4") {
			t.Errorf("nothing to include, yet an include table or rule:\n%s", r)
		}
		return
	}
	rule := "pass out quick on utun4 route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_incl4> port 443 user 1000 keep state\n"
	if !strings.Contains(r, rule) {
		t.Fatalf("no IPv4 rule for the included ranges off the default route:\n%s", r)
	}
	incl, local := pfTable(t, r, "sp_incl4"), pfTable(t, r, "sp_local4")
	has := func(a string) bool {
		return slices.ContainsFunc(incl, func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr(a)) })
	}
	for _, a := range in {
		if !has(a) {
			t.Errorf("%s is included, not in sp_incl4 %v", a, incl)
		}
	}
	for _, a := range out {
		if has(a) {
			t.Errorf("%s (own, excluded, not local or not included) is in sp_incl4 %v", a, incl)
		}
	}
	for _, p := range incl {
		for _, l := range local {
			if p.Overlaps(l) {
				t.Errorf("sp_incl4's %s overlaps sp_local4's %s: route-to'd there, rdr'd nowhere", p, l)
			}
		}
	}
}

// pfTable reads table <name>'s entries out of a ruleset.
func pfTable(t *testing.T, rules, name string) []netip.Prefix {
	t.Helper()
	_, rest, ok := strings.Cut(rules, "table <"+name+"> const { ")
	body, _, ok2 := strings.Cut(rest, " }\n")
	if !ok || !ok2 {
		t.Fatalf("no table <%s>:\n%s", name, rules)
	}
	var out []netip.Prefix
	for f := range strings.FieldsSeq(body) {
		out = append(out, netip.MustParsePrefix(f))
	}
	return out
}

// A failed or empty read of this host's addresses keeps the last good
// list, and with none yet is an error: rules without this host's
// addresses would send a connection to the host itself round the catcher.
func TestAddrCacheKeepsLastGood(t *testing.T) {
	a := []netip.Addr{netip.MustParseAddr("192.168.1.5")}
	var next []netip.Addr
	var nextErr error
	c := &addrCache{read: func() ([]netip.Addr, error) { return next, nextErr }}
	nextErr = errors.New("getifaddrs failed")
	if got, err := c.get(); err == nil || got != nil {
		t.Fatal("no list yet and a failed read: no error")
	}
	nextErr = nil
	if got, err := c.get(); err == nil || got != nil {
		t.Fatal("no list yet and an empty read: no error")
	}
	next = a
	if got, err := c.get(); err != nil || !slices.Equal(got, a) {
		t.Fatalf("a good read: %v %v", got, err)
	}
	next, nextErr = nil, errors.New("getifaddrs failed")
	if got, err := c.get(); !errors.Is(err, errAddrsStale) || !slices.Equal(got, a) {
		t.Fatalf("a failed read after a good one: %v %v", got, err)
	}
	nextErr = nil
	if got, err := c.get(); !errors.Is(err, errAddrsStale) || !slices.Equal(got, a) {
		t.Fatalf("an empty read after a good one: %v %v", got, err)
	}
	b := []netip.Addr{netip.MustParseAddr("10.0.0.7")}
	next = b
	if got, _ := c.get(); !slices.Equal(got, b) {
		t.Fatalf("a new good read: %v", got)
	}
}

// Within the ttl the list is not read again, unless invalidated (the
// network changed).
func TestAddrCacheTTL(t *testing.T) {
	reads := 0
	c := &addrCache{ttl: time.Hour, read: func() ([]netip.Addr, error) {
		reads++
		return []netip.Addr{netip.MustParseAddr("192.168.1.5")}, nil
	}}
	_, _ = c.get()
	_, _ = c.get()
	if reads != 1 {
		t.Fatalf("read %d times within the ttl", reads)
	}
	c.invalidate()
	_, _ = c.get()
	if reads != 2 {
		t.Fatalf("read %d times after invalidate, want 2", reads)
	}
	c.ttl = 0
	_, _ = c.get()
	if reads != 3 {
		t.Fatalf("read %d times past the ttl, want 3", reads)
	}
}

// The include probe dials one address per interface an included range
// leaves by off the default route: never the default route's interface
// (the family's probe proves that path), loopback, or a range with no
// route; never this host's own address, an excluded one, or a network or
// broadcast address.
func TestIncludeProbes(t *testing.T) {
	ifOf := func(ap netip.AddrPort) string {
		a := ap.Addr()
		switch {
		case netip.MustParsePrefix("100.64.0.0/10").Contains(a):
			return "utun4"
		case netip.MustParsePrefix("10.8.0.0/16").Contains(a):
			return "utun7"
		case netip.MustParsePrefix("10.9.0.0/16").Contains(a):
			return ""
		case netip.MustParsePrefix("10.10.0.0/16").Contains(a):
			return "lo0"
		}
		return "en0"
	}
	cfg := &Config{UID: 1000, Proxy: "127.0.0.1:3128", Port: 3129, Include: []string{"192.168.1.0/24", "100.64.0.0/10", "10.8.0.0/16", "10.9.0.0/16", "10.10.0.0/16"}, Exclude: []string{"100.127.0.0/16"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	own := []netip.Addr{netip.MustParseAddr("100.100.0.2")}
	got, err := includeProbes(cfg, own, "en0", ifOf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].If != "utun4" || ifOf(netip.AddrPortFrom(got[0].Addr, 443)) != "utun4" || got[1] != (inclProbe{"utun7", netip.MustParseAddr("10.8.255.254")}) {
		t.Fatalf("probes %v, want one on utun4 and 10.8.255.254 on utun7", got)
	}
	r, err := pfRules(cfg, own, nil, pfFamilies{V4: true, If4: "en0"})
	if err != nil {
		t.Fatal(err)
	}
	incl := pfTable(t, r, "sp_incl4")
	for _, p := range got {
		a := p.Addr
		if !slices.ContainsFunc(incl, func(p netip.Prefix) bool { return p.Contains(a) }) {
			t.Errorf("probe %s isn't in sp_incl4 %v: rdr wouldn't take it", a, incl)
		}
		if a == own[0] || netip.MustParsePrefix("100.127.0.0/16").Contains(a) {
			t.Errorf("probe %s is this host's or excluded", a)
		}
	}
	if got, _ := includeProbes(cfg, own, "utun4", ifOf); !slices.Equal(got, []inclProbe{{"en0", netip.MustParseAddr("192.168.1.254")}, {"utun7", netip.MustParseAddr("10.8.255.254")}}) {
		t.Errorf("with the default route on utun4 (an exit node): %v, want the LAN's and utun7's", got)
	}
	if got, _ := includeProbes(&Config{UID: 1000, Port: 3129}, own, "en0", ifOf); len(got) != 0 {
		t.Errorf("no include, yet probes %v", got)
	}
	for p, want := range map[string]string{"10.0.0.0/24": "10.0.0.254", "10.0.0.0/30": "10.0.0.2", "10.0.0.4/31": "10.0.0.5", "10.0.0.7/32": "10.0.0.7", "100.64.0.0/10": "100.127.255.254"} {
		if got := probeAddrIn(netip.MustParsePrefix(p)); got.String() != want {
			t.Errorf("probeAddrIn(%s) = %s, want %s", p, got, want)
		}
	}
}

// The included ranges are taken on the include probe's interfaces alone,
// and its addresses stay redirected for the probe alone (the catcher's
// group) whether the included ranges' rule is there or not; the probe
// failing (InclDown) takes that rule out, so those ranges go direct. A
// probe address outside the included ranges is refused (route-to'd but
// not rdr'd, it would hang), and so is one on the default route's
// interface or loopback.
func TestPFRulesIncludeProbe(t *testing.T) {
	cfg := &Config{UID: 1000, Port: 3129, Include: []string{"100.64.0.0/10", "192.168.5.0/24"}}
	probes := []inclProbe{{"utun4", netip.MustParseAddr("100.127.255.254")}, {"en7", netip.MustParseAddr("192.168.5.254")}}
	inclRule := "pass out quick on { utun4 en7 } route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_incl4> port 443 user 1000 keep state\n"
	probeRule := "pass out quick on { utun4 en7 } route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_inclprobe> port 443 user 1000 group 249 keep state\n"
	up, err := pfRules(cfg, nil, nil, pfFamilies{V4: true, If4: "en0", InclProbes: probes, ProbeGID: 249})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(up, "table <sp_inclprobe> const { 100.127.255.254 192.168.5.254 }\n") || !strings.Contains(up, probeRule) || !strings.Contains(up, inclRule) {
		t.Errorf("path up: want the probe's table and rule, and the included ranges' rule:\n%s", up)
	}
	one, _ := pfRules(cfg, nil, nil, pfFamilies{V4: true, If4: "en0", InclProbes: probes[:1], ProbeGID: 249})
	if !strings.Contains(one, "pass out quick on utun4 route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_incl4> port 443 user 1000 keep state\n") {
		t.Errorf("one interface: want it named alone:\n%s", one)
	}
	down, err := pfRules(cfg, nil, nil, pfFamilies{V4: true, If4: "en0", InclProbes: probes, ProbeGID: 249, InclDown: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(down, "to <sp_incl4>") || !strings.Contains(down, probeRule) {
		t.Errorf("path down: want the probe's rule alone:\n%s", down)
	}
	if r, _ := pfRules(cfg, nil, nil, pfFamilies{V4: true, If4: "en0", InclProbes: probes}); strings.Contains(r, "to <sp_incl") || strings.Contains(r, "sp_inclprobe") {
		t.Errorf("no probe group, yet an include rule (unproven, or taking the user's own connections to the probe's address):\n%s", r)
	}
	for _, bad := range [][]inclProbe{
		{{"utun4", netip.MustParseAddr("192.0.2.9")}},
		{{"en0", netip.MustParseAddr("100.127.255.254")}},
		{{"lo0", netip.MustParseAddr("100.127.255.254")}},
		{{"utun4 to any", netip.MustParseAddr("100.127.255.254")}},
	} {
		if _, err := pfRules(cfg, nil, nil, pfFamilies{V4: true, If4: "en0", InclProbes: bad, ProbeGID: 249}); err == nil {
			t.Errorf("include probe %v accepted", bad)
		}
	}
}
