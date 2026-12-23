package capture

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCaptureRules(t *testing.T) {
	cfg := &Config{UID: 1000, Proxy: "127.0.0.1:3128", Exclude: []string{"10.1.0.0/16", "203.0.113.7/24", "2001:db8:5::1/48"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	lines, err := captureRules(cfg, []netip.Prefix{netip.MustParsePrefix("2804:1:2:3::/64")}, true, "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"add table inet secret_proxy_capture { flags owner; }",
		"add set inet secret_proxy_capture local4 { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3, 10.1.0.0/16, 203.0.113.0/24 }; }",
		"add set inet secret_proxy_capture local6 { type ipv6_addr; flags interval; auto-merge; elements = { ::/127, fc00::/7, fe80::/10, ff00::/8, 2001:db8:5::/48, 2804:1:2:3::/64 }; }",
		"add chain inet secret_proxy_capture output { type nat hook output priority dstnat - 5; policy accept; }",
		"add rule inet secret_proxy_capture output fib daddr type { local, broadcast, multicast, anycast } accept",
		"add rule inet secret_proxy_capture output ip daddr @local4 accept",
		"add rule inet secret_proxy_capture output ip6 daddr @local6 accept",
		"add rule inet secret_proxy_capture output ip dscp 0x03 accept",
		"add rule inet secret_proxy_capture output ip6 dscp 0x03 accept",
		"add chain inet secret_proxy_capture unmark { type filter hook output priority filter; policy accept; }",
		"add rule inet secret_proxy_capture unmark ip dscp 0x03 ip dscp set cs0",
		"add rule inet secret_proxy_capture unmark ip6 dscp 0x03 ip6 dscp set cs0",
		"add rule inet secret_proxy_capture output meta skuid 1000 tcp dport 443 redirect to :3129 comment \"nonce-1\"",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("rules:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	for _, l := range lines {
		if strings.ContainsAny(l, "\n\r;") && !strings.Contains(l, "{") {
			t.Errorf("a rule spans lines or commands (they are sent as one `;`-joined line): %q", l)
		}
	}
	// No IPv6 listener: IPv6 isn't redirected to a port nobody (or
	// somebody else) holds.
	lines, _ = captureRules(cfg, nil, false, "n")
	if last := lines[len(lines)-1]; !strings.Contains(last, "output meta nfproto ipv4 meta skuid 1000 tcp dport 443 redirect") {
		t.Errorf("without an IPv6 listener: %s", last)
	}
}

func TestOnLinkGlobal6(t *testing.T) {
	routes := `28040001000200030000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000064 00000001 00000000 00000001   enp0s5
fdb22c26f4e400000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000064 00000001 00000000 00000001   enp0s5
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001   enp0s5
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003   enp0s5
20010db8000100000000000000000000 30 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003   enp0s5
20000000000000000000000000000000 03 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001      wg0
2a000000000000000000000000000000 0c 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001     ppp0
28040001000200030000000000000005 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo
garbage
`
	got := onLinkGlobal6(routes)
	if want := []netip.Prefix{netip.MustParsePrefix("2804:1:2:3::/64")}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v (the LAN's on-link global prefix only: not ULA, link-local, routes through a gateway, a tunnel's catch-all, or this host's own address)", got, want)
	}
}

func TestCaptureConfigValidate(t *testing.T) {
	ok := Config{UID: 1000, Proxy: "127.0.0.1:3128"}
	if err := ok.Validate(); err != nil || ok.Port != captureDefaultPort || ok.OnProxyDown != "direct" {
		t.Fatalf("defaults: %+v %v", ok, err)
	}
	for name, c := range map[string]Config{
		"root":             {UID: 0, Proxy: "127.0.0.1:3128"},
		"a system user":    {UID: 400, Proxy: "127.0.0.1:3128"}, // under 1000 (Linux) and 501 (macOS)
		"nobody":           {UID: 65534, Proxy: "127.0.0.1:3128"},
		"a remote proxy":   {UID: 1000, Proxy: "192.0.2.1:3128"},
		"a bad exclude":    {UID: 1000, Proxy: "127.0.0.1:3128", Exclude: []string{"10.0.0.1"}},
		"alert as root":    {UID: 1000, Proxy: "127.0.0.1:3128", Alert: []string{"/bin/true"}, AlertUser: "root"},
		"alert as nobody":  {UID: 1000, Proxy: "127.0.0.1:3128", Alert: []string{"/bin/true"}},
		"a low port":       {UID: 1000, Proxy: "127.0.0.1:3128", Port: 443},
		"an unknown mode":  {UID: 1000, Proxy: "127.0.0.1:3128", OnProxyDown: "block"},
		"alert as uid 0":   {UID: 1000, Proxy: "127.0.0.1:3128", Alert: []string{"/bin/true"}, AlertUser: "0"},
		"an empty alert":   {UID: 1000, Proxy: "127.0.0.1:3128", Alert: []string{""}, AlertUser: "ana"},
		"the proxy's port": {UID: 1000, Proxy: "127.0.0.1:3129"},
		"proxy port 0":     {UID: 1000, Proxy: "127.0.0.1:0"},
		"a huge uid":       {UID: 1 << 40, Proxy: "127.0.0.1:3128"},
		"exclude all v4":   {UID: 1000, Proxy: "127.0.0.1:3128", Exclude: []string{"0.0.0.0/0"}},
		"exclude all v6":   {UID: 1000, Proxy: "127.0.0.1:3128", Exclude: []string{"::/0"}},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	b, err := json.Marshal(ok)
	must(t, err)
	if strings.Contains(string(b), "secret") {
		t.Errorf("config: %s", b)
	}
}

// The config names a command root will run: a file others can write, or
// with anything after its object, is refused.
func TestCaptureConfigFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "capture.json")
	good := `{"uid":1000,"proxy":"127.0.0.1:3128"}`
	for name, tc := range map[string]struct {
		body string
		mode os.FileMode
		ok   bool
	}{
		"good":           {good, 0o644, true},
		"group-writable": {good, 0o664, false},
		"world-writable": {good, 0o646, false},
		"trailing data":  {good + `{"uid":0}`, 0o644, false},
		"unknown field":  {`{"uid":1000,"proxy":"127.0.0.1:3128","x":1}`, 0o644, false},
	} {
		os.Remove(p)
		if err := os.WriteFile(p, []byte(tc.body), tc.mode); err != nil {
			t.Fatal(err)
		}
		must(t, os.Chmod(p, tc.mode))
		if _, err := loadConfig(p); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

// The SNI goes into the CONNECT line: one that isn't a host name is
// never a bound host, whatever the patterns say.
func TestCatcherWantsOnlyHostNames(t *testing.T) {
	ct := NewCatcher(&Config{}, slog.New(slog.DiscardHandler), Options{StartHosts: []string{"*.example.com:443"}})
	for sni, want := range map[string]bool{
		"a.example.com": true, "a.example.com\r\nX: y": false, "a b.example.com": false, "": false, "other.test": false,
	} {
		if got := ct.Wants(sni, 443); got != want {
			t.Errorf("wants(%q, 443) = %v", sni, got)
		}
	}
}

// The include probe's connection (natlook says so) is answered at once,
// before the client sends a byte, and never dialed.
func TestCatcherAnswersIncludeProbe(t *testing.T) {
	dst := netip.MustParseAddrPort("100.127.255.254:443")
	ct := NewCatcher(&Config{}, slog.New(slog.DiscardHandler), Options{
		OrigDst: func(net.Conn) (netip.AddrPort, error) { return dst, errProbeConn },
		Dial: func(context.Context, string, string) (net.Conn, error) {
			t.Error("the catcher dialed the probe's address")
			return nil, errors.New("no")
		},
	})
	client, server := net.Pipe()
	defer client.Close()
	go ct.handle(server)
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, len(ProbeReply))
	if _, err := io.ReadFull(client, reply); err != nil || string(reply) != ProbeReply {
		t.Fatalf("reply %q, %v", reply, err)
	}
	if st := ct.Stats(); st.Probes != 1 {
		t.Errorf("stats %+v", st)
	}
}

// probePorts knows a probe's connection by its port and destination: a
// program's connection to the same address from another port is not it.
func TestProbePorts(t *testing.T) {
	var p probePorts
	a := netip.MustParseAddr("100.127.255.254")
	if !p.add(50000, a) || p.add(50000, a) {
		t.Fatal("add: a port twice")
	}
	src := netip.MustParseAddrPort("100.100.0.2:50000")
	for _, tc := range []struct {
		src, dst string
		want     bool
	}{
		{"100.100.0.2:50000", "100.127.255.254:443", true},
		{"100.100.0.2:50001", "100.127.255.254:443", false},
		{"100.100.0.2:50000", "100.127.255.253:443", false},
		{"100.100.0.2:50000", "100.127.255.254:8443", false},
	} {
		if got := p.is(netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst)); got != tc.want {
			t.Errorf("%s -> %s: %v", tc.src, tc.dst, got)
		}
	}
	p.remove(50000)
	if p.is(src, netip.AddrPortFrom(a, 443)) {
		t.Error("removed, still known")
	}
}

func TestListenerUIDs(t *testing.T) {
	// Listening: 127.0.0.1:3128 (1000), 127.0.0.2:3128 (1001), 0.0.0.0:22
	// (0), [::1]:3128 (1002), [::]:3128 (1003); and one connected socket.
	v4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0C38 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1009        0 2 1 0000000000000000 20 4 30 10 -1
   2: 0200007F:0C38 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 5 1 0000000000000000 100 0 0 10 0
   3: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 100 0 0 10 0
`
	v6 := `   0: 00000000000000000000000001000000:0C38 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1002        0 4 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000000000000:0C38 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1003        0 6 1 0000000000000000 100 0 0 10 0
`
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the fixture is a little-endian machine's /proc")
	}
	for _, tc := range []struct {
		name, proc, proxy string
		want              []int
	}{
		{"the proxy's own address only", v4, "127.0.0.1:3128", []int{1000}},
		{"another loopback address is someone else's business", v4, "127.0.0.3:3128", nil},
		{"v4 proxy: the v6 loopback doesn't count, the v6 wildcard may take it", v6, "127.0.0.1:3128", []int{1003}},
		{"v6 proxy: its own address beats the wildcard", v6, "[::1]:3128", []int{1002}},
		{"another port", v4, "127.0.0.1:22", []int{0}},
	} {
		got, err := listenerUIDs(tc.proc, netip.MustParseAddrPort(tc.proxy))
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v %v, want %v", tc.name, got, err, tc.want)
		}
	}
}

// A key given where a capture flag's value goes isn't quoted back, even
// one that doesn't look like a key.
func TestCaptureConfigValidateQuotesNothing(t *testing.T) {
	const key = "3f2a9c1e-7b4d-4e8a-9f1c-2d3e4f5a6b7c"
	for name, c := range map[string]Config{
		"proxy":         {UID: 1000, Proxy: key},
		"exclude":       {UID: 1000, Proxy: "127.0.0.1:3128", Exclude: []string{key}},
		"on-proxy-down": {UID: 1000, Proxy: "127.0.0.1:3128", OnProxyDown: key},
		"include":       {UID: 1000, Proxy: "127.0.0.1:3128", Include: []string{key}},
	} {
		if err := c.Validate(); err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// inRanges: a is in one of the CIDRs, i.e. capture leaves it alone.
func inRanges(ranges []string, a netip.Addr) bool {
	for _, r := range ranges {
		if netip.MustParsePrefix(r).Contains(a) {
			return true
		}
	}
	return false
}

// -include takes a range out of the built-in local ones (the LAN's IPv6
// prefix too); an -exclude inside it still wins, and so does this host's
// own address. The never ranges stay whatever the config says.
func TestLocalRangesInclude(t *testing.T) {
	cfg := &Config{
		Include: []string{"10.0.0.0/8", "100.64.0.0/10", "fd00:1::/64", "2804:1:2:3::/64", "127.0.0.0/8", "ff00::/8"}, // the last two unvalidated
		Exclude: []string{"10.9.0.0/16", "fd00:1::9/128"},
	}
	onLink := []netip.Prefix{netip.MustParsePrefix("2804:1:2:3::/64")}
	keep := []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")}
	v4, v6, err := localRanges(cfg, onLink, keep)
	if err != nil {
		t.Fatal(err)
	}
	all := append(slices.Clone(v4), v6...)
	for a, local := range map[string]bool{
		"10.20.30.40":    false, // included
		"10.255.255.255": false,
		"100.100.1.1":    false,
		"fd00:1::5":      false,
		"2804:1:2:3::5":  false, // the LAN's IPv6 prefix, included
		"10.9.1.1":       true,  // excluded inside an include: exclude wins
		"fd00:1::9":      true,
		"10.0.0.2":       true, // this host
		"192.168.1.1":    true, // not included
		"fd00:2::1":      true,
		"172.16.0.1":     true,
		"127.0.0.1":      true, // never, whatever the config says
		"ff02::1":        true,
		"0.0.0.1":        true,
		"224.0.0.1":      true,
		"203.0.113.9":    false, // the internet, as before
	} {
		if got := inRanges(all, netip.MustParseAddr(a)); got != local {
			t.Errorf("%s: left alone = %v, want %v\n%v", a, got, local, all)
		}
	}
	for _, r := range v4 {
		if !netip.MustParsePrefix(r).Addr().Is4() {
			t.Errorf("v6 range in the v4 list: %s", r)
		}
	}
	for _, r := range v6 {
		if netip.MustParsePrefix(r).Addr().Is4() {
			t.Errorf("v4 range in the v6 list: %s", r)
		}
	}
	if _, _, err := localRanges(&Config{Include: []string{"nope"}}, nil, nil); err == nil {
		t.Error("a bad include was accepted")
	}
}

// The nft text with an include: the built-in range split around it, the
// exclude listed as before, the rest of the ruleset unchanged.
func TestCaptureRulesInclude(t *testing.T) {
	cfg := &Config{UID: 1000, Proxy: "127.0.0.1:3128", Include: []string{"10.20.0.0/16", "100.64.0.0/10", "fd00:1::/64"}, Exclude: []string{"10.20.5.0/24"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	lines, err := captureRules(cfg, nil, true, "n")
	if err != nil {
		t.Fatal(err)
	}
	want4 := "add set inet secret_proxy_capture local4 { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, " +
		"10.128.0.0/9, 10.64.0.0/10, 10.32.0.0/11, 10.0.0.0/12, 10.24.0.0/13, 10.16.0.0/14, 10.22.0.0/15, 10.21.0.0/16, " +
		"127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3, 10.20.5.0/24 }; }"
	if lines[1] != want4 {
		t.Errorf("local4:\n%s\nwant:\n%s", lines[1], want4)
	}
	if !strings.Contains(lines[2], " fc00::/8, ") || !strings.Contains(lines[2], " fd00::/32, ") || strings.Contains(lines[2], "fc00::/7") || !strings.Contains(lines[2], "fd00:1:0:1::/64") {
		t.Errorf("local6 isn't fc00::/7 split around fd00:1::/64: %s", lines[2])
	}
	if last := lines[len(lines)-1]; last != "add rule inet secret_proxy_capture output meta skuid 1000 tcp dport 443 redirect to :3129 comment \"n\"" {
		t.Errorf("redirect: %s", last)
	}
}

func TestCaptureConfigValidateInclude(t *testing.T) {
	for _, inc := range []string{"10.0.0.0/8", "10.20.30.40/32", "172.16.0.0/12", "192.168.1.0/24", "100.64.0.0/10", "169.254.0.0/16", "fd00::/8", "fc00::/7", "203.0.113.0/24"} {
		c := Config{UID: 1000, Proxy: "127.0.0.1:3128", Include: []string{inc}}
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", inc, err)
		}
	}
	// Loopback, this network, multicast and reserved: the proxy and the
	// catcher live there. IPv6 link-local: the catcher keeps no zone, so
	// it couldn't dial one back. Anything that overlaps them, too.
	for _, inc := range []string{
		"127.0.0.0/8", "127.0.0.1/32", "0.0.0.0/8", "0.0.0.0/1", "0.0.0.0/0", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
		"::1/128", "::/127", "::/0", "fe80::/10", "fe80::/64", "ff02::/16", "::ffff:10.0.0.0/104", "10.0.0.1", "nope",
	} {
		c := Config{UID: 1000, Proxy: "127.0.0.1:3128", Include: []string{inc}}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", inc)
		}
	}
}

// What `capture on` keeps from the last run when a flag isn't given now,
// and says it kept; a flag given now wins, an empty one clears.
func TestKeepPrevious(t *testing.T) {
	prev := &Config{UID: 1000, Proxy: "127.0.0.1:4000", Exclude: []string{"203.0.113.0/24"}, Include: []string{"10.0.0.0/8", "fd00::/8"}, OnProxyDown: "refuse", Alert: []string{"/bin/sh", "-c", "x"}, AlertUser: "ana"}

	cfg := &Config{UID: 1000}
	kept := keepPrevious(cfg, prev, map[string]bool{})
	if cfg.Proxy != prev.Proxy || !slices.Equal(cfg.Include, prev.Include) || !slices.Equal(cfg.Exclude, prev.Exclude) || cfg.OnProxyDown != "refuse" || cfg.AlertUser != "ana" {
		t.Errorf("nothing given: %+v", cfg)
	}
	if !slices.Contains(kept, "-include 10.0.0.0/8,fd00::/8") || !slices.Contains(kept, "-exclude 203.0.113.0/24") {
		t.Errorf("kept: %q", kept)
	}

	cfg = &Config{UID: 1000, Include: []string{"192.168.1.0/24"}}
	kept = keepPrevious(cfg, prev, map[string]bool{"include": true})
	if !slices.Equal(cfg.Include, []string{"192.168.1.0/24"}) || slices.ContainsFunc(kept, func(k string) bool { return strings.HasPrefix(k, "-include") }) {
		t.Errorf("-include given: %+v, kept %q", cfg, kept)
	}
	cfg = &Config{UID: 1000}
	keepPrevious(cfg, prev, map[string]bool{"include": true}) // -include ''
	if len(cfg.Include) != 0 {
		t.Errorf("an empty -include didn't clear it: %v", cfg.Include)
	}
	cfg = &Config{UID: 1000}
	if kept := keepPrevious(cfg, &Config{UID: 1000, OnProxyDown: "direct"}, map[string]bool{}); len(kept) != 0 {
		t.Errorf("nothing to keep, yet: %q", kept)
	}
}

// Every start with includes, carried over or given, says what they do; a
// range that isn't local is called out as changing nothing.
func TestIncludeWarning(t *testing.T) {
	if w := includeWarning(&Config{}); w != "" {
		t.Errorf("no include: %q", w)
	}
	w := includeWarning(&Config{Include: []string{"10.0.0.0/8", "203.0.113.0/24", "fd00::/8"}})
	opens, rest, _ := strings.Cut(w, "\n")
	if !strings.Contains(opens, "10.0.0.0/8, fd00::/8") || strings.Contains(opens, "203.0.113.0/24") || !strings.Contains(rest, "203.0.113.0/24") || strings.Contains(rest, "10.0.0.0/8") {
		t.Errorf("warning: %q", w)
	}
	if opens, already := splitIncludes(&Config{Include: []string{"192.168.1.0/24", "100.64.0.0/10", "2001:db8::/32", "203.0.113.0/24"}}); !slices.Equal(opens, []string{"192.168.1.0/24", "100.64.0.0/10"}) || !slices.Equal(already, []string{"2001:db8::/32", "203.0.113.0/24"}) {
		t.Errorf("split: %v / %v", opens, already)
	}
	if l := includeStatus(&Config{Include: []string{"10.0.0.0/8"}}, ""); len(l) != 1 || !strings.Contains(l[0], "10.0.0.0/8") {
		t.Errorf("status: %q", l)
	}
}

// The command line of `capture on`: -include repeats and takes comma
// lists; an empty one is given, so the last run's doesn't come back.
func TestParseOnInclude(t *testing.T) {
	a, err := parseOn(false, []string{"-include", "10.0.0.0/8,fd00::/8", "-include", "192.168.1.0/24", "-exclude", "10.9.0.0/16"})
	if err != nil || !slices.Equal(a.cfg.Include, []string{"10.0.0.0/8", "fd00::/8", "192.168.1.0/24"}) || !slices.Equal(a.cfg.Exclude, []string{"10.9.0.0/16"}) || !a.set["include"] {
		t.Fatalf("%+v %v", a.cfg, err)
	}
	prev := &Config{UID: 1000, Include: []string{"10.0.0.0/8"}}
	a, err = parseOn(false, []string{"-include", ""})
	if err != nil {
		t.Fatal(err)
	}
	if keepPrevious(a.cfg, prev, a.set); len(a.cfg.Include) != 0 {
		t.Errorf("-include '' kept %v", a.cfg.Include)
	}
	a, _ = parseOn(false, nil)
	if keepPrevious(a.cfg, prev, a.set); !slices.Equal(a.cfg.Include, prev.Include) {
		t.Errorf("no -include: %v", a.cfg.Include)
	}
	if a, err := parseOn(true, nil); err != nil || a.wait != 5*time.Minute {
		t.Errorf("try: %v %v", a.wait, err)
	}
	for in, want := range map[string]time.Duration{"10m": 10 * time.Minute, "10s": 10 * time.Second, "24h": 24 * time.Hour} {
		if a, err := parseOn(true, []string{in}); err != nil || a.wait != want {
			t.Errorf("try %s: %v %v", in, a.wait, err)
		}
	}
	for name, args := range map[string][]string{
		"try 9s":           {"9s"},
		"try 25h":          {"25h"},
		"try soon":         {"soon"},
		"try 5m 10m":       {"5m", "10m"},
		"an unknown flag":  {"-bogus", "x"},
		"a flag's missing": {"-include"},
	} {
		if _, err := parseOn(true, args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseOn(false, []string{"10m"}); err == nil {
		t.Error("on with a duration: accepted")
	}
	a, err = parseOn(false, []string{"-alert", "x", "-proxy", "127.0.0.1:4000", "-on-proxy-down", "refuse"})
	if err != nil || a.alert != "x" || a.cfg.Proxy != "127.0.0.1:4000" || a.cfg.OnProxyDown != "refuse" {
		t.Fatalf("%+v %+v %v", a, a.cfg, err)
	}
	for _, f := range []string{"alert", "proxy", "on-proxy-down"} {
		if !a.set[f] {
			t.Errorf("-%s given but not in set: %v", f, a.set)
		}
	}
	if a.set["include"] || a.set["exclude"] {
		t.Errorf("not given, yet in set: %v", a.set)
	}
}

// leftOut answers from the same ranges the rules leave alone: a local
// address no -include opens is out and includable, an included one is
// captured, an excluded one is out for good (exclude wins), and so are
// loopback and the public internet's excludes; the LAN's IPv6 prefix is
// left out like a private range.
func TestLeftOut(t *testing.T) {
	cfg := &Config{Include: []string{"10.0.0.0/8"}, Exclude: []string{"10.9.0.0/16", "203.0.113.0/24"}}
	lan6 := []netip.Prefix{netip.MustParsePrefix("2001:db8:1:2::/64")}
	for addr, want := range map[string][2]bool{
		"10.20.30.40":          {false, false}, // included
		"10.9.1.1":             {true, false},  // excluded inside the include
		"192.168.1.10":         {true, true},   // private, not included
		"100.101.102.103":      {true, true},   // tailnet
		"::ffff:192.168.1.10":  {true, true},   // mapped: as IPv4
		"fd7a:115c:a1e0::1":    {true, true},   // ULA
		"127.0.0.1":            {true, false},  // never
		"8.8.8.8":              {false, false}, // the internet
		"203.0.113.9":          {true, false},  // excluded public
		"2606:4700:4700::1111": {false, false},
		"2001:db8:1:2::10":     {true, true},   // the LAN's IPv6 prefix
		"2001:db8:9::1":        {false, false}, // another global prefix
	} {
		out, incl := leftOut(cfg, lan6, netip.MustParseAddr(addr))
		if out != want[0] || incl != want[1] {
			t.Errorf("%s: out %v includable %v, want %v", addr, out, incl, want)
		}
	}
}

// tailIncl: 100.100.0.0/16 included, the daemon's include verdict and
// the interfaces its rule is on.
func tailIncl(verdict string, ifs ...string) *inclPath {
	if ifs == nil {
		ifs = []string{}
	}
	return &inclPath{ranges: []netip.Prefix{netip.MustParsePrefix("100.100.0.0/16")}, verdict: verdict, ifs: &ifs}
}

// On macOS a connection that leaves by another interface than its
// family's default route is direct, and no -include changes that but for
// a local IPv4 range: an IPv6 address on a tailnet, a public address
// behind a split-tunnel VPN, anything of a family with no default route.
// An included IPv4 range is taken off the default route only where the
// daemon says its include rule is. No route at all, or loopback, says
// nothing. Coverage asks
// only where the route matters (routeIf set: macOS).
func TestOffRoute(t *testing.T) {
	tailnet := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fd7a:115c:a1e0::/48"), netip.MustParsePrefix("198.51.100.0/24")}
	routes := func(def4, def6 string) func(netip.AddrPort) string {
		return func(ap netip.AddrPort) string {
			a := ap.Addr()
			switch {
			case slices.ContainsFunc(tailnet, func(p netip.Prefix) bool { return p.Contains(a) }):
				return "utun4"
			case a.IsLoopback():
				return "lo0"
			case netip.MustParsePrefix("10.99.0.0/16").Contains(a):
				return ""
			case a.Is4():
				return def4
			}
			return def6
		}
	}
	for _, tc := range []struct {
		def4, def6, addr string
		want             string // in the reason; "" none
		incl             *inclPath
	}{
		{"en0", "en0", "fd7a:115c:a1e0::1", "takes no IPv6", nil},      // tailnet IPv6: no include reaches it
		{"en0", "en0", "100.100.0.1", "", nil},                         // tailnet IPv4: an include takes it there
		{"en0", "en0", "198.51.100.7", "split-tunnel", nil},            // public IPv4 behind a split tunnel: no include for it
		{"en0", "en0", "::ffff:198.51.100.7", "split-tunnel", nil},     // mapped: as IPv4
		{"en0", "en0", "2606:4700::1", "", nil},                        // the default route
		{"en0", "en0", "8.8.8.8", "", nil},                             // the default route
		{"en0", "en0", "10.99.0.1", "", nil},                           // no route: nothing to say
		{"en0", "en0", "::1", "", nil},                                 // loopback
		{"en0", "", "fd7a:115c:a1e0::1", "no IPv6 default route", nil}, // nothing IPv6 is captured
		{"", "en0", "100.100.0.1", "no IPv4 default route", nil},       // nor IPv4
		{"utun4", "utun4", "fd7a:115c:a1e0::1", "", nil},               // an exit node: the default route is the tailnet's
		// Included: taken off the default route only on the interfaces
		// the daemon's include rule is on, and not while its probe finds
		// that path broken.
		{"en0", "en0", "100.100.0.1", "", tailIncl("captured", "utun4")},
		{"en0", "en0", "100.100.0.1", "", tailIncl("checking", "utun4")},                                    // the rule is loaded, its proof pending
		{"en0", "en0", "100.100.0.1", "probe finds that path broken", tailIncl("direct", "utun4")},          // the rule is out
		{"en0", "en0", "100.100.0.1", "doesn't take the included ranges on", tailIncl("captured", "utun7")}, // a more specific route elsewhere
		{"en0", "en0", "100.100.0.1", "doesn't take the included ranges on", tailIncl("none")},              // none found when the rules loaded
		{"en0", "en0", "100.100.0.1", "doesn't take the included ranges on", tailIncl("")},                  // IPv4 taken out: no include rule
		{"en0", "en0", "100.100.0.1", "", &inclPath{ranges: tailIncl("").ranges, verdict: "captured"}},      // a daemon that doesn't list them: its verdict alone
		{"en0", "en0", "100.100.0.1", "doesn't take the included ranges on", &inclPath{ranges: tailIncl("").ranges, verdict: "none"}},
		{"en0", "en0", "100.100.0.1", "probe finds that path broken", &inclPath{ranges: tailIncl("").ranges, verdict: "direct"}},
		{"en0", "en0", "100.100.0.1", "doesn't take the included ranges on", &inclPath{ranges: tailIncl("").ranges, v4: "direct"}}, // no verdict, IPv4 out: no include rule
		{"en0", "en0", "100.100.0.1", "", &inclPath{ranges: tailIncl("").ranges, v4: "captured"}},                                  // a daemon from before the include probe: taken everywhere
		{"en0", "en0", "100.101.0.1", "", tailIncl("direct", "utun4")},                                                             // not included: LeftOut names the -include
		{"en0", "en0", "8.8.8.8", "", tailIncl("direct", "utun4")},                                                                 // the default route's rule
		{"utun4", "utun4", "100.100.0.1", "", tailIncl("direct", "utun4")},                                                         // an exit node: the default route's rule takes it
	} {
		got := offRoute(netip.MustParseAddr(tc.addr), routes(tc.def4, tc.def6), "", tc.incl)
		if (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
			t.Errorf("default %s/%s, %s: off route %q, want %q", tc.def4, tc.def6, tc.addr, got, tc.want)
		}
	}
	// The family's verdict, whatever the interface: capture is on while
	// either family is captured, and a family sent direct takes nothing.
	for _, tc := range []struct {
		def4, def6, addr, verdict string
		want                      string // in the reason; "" none
		incl                      *inclPath
	}{
		{"en0", "en0", "8.8.8.8", "direct", "sends IPv4 direct", nil}, // the default route: IPv4 out, IPv6 captured
		{"en0", "en0", "::ffff:8.8.8.8", "direct", "sends IPv4 direct", nil},
		{"en0", "en0", "2606:4700::1", "direct", "sends IPv6 direct", nil},
		{"en0", "en0", "192.168.1.5", "direct", "sends IPv4 direct", nil},                           // a LAN address: no -include helps while IPv4 is out
		{"en0", "en0", "100.100.0.1", "direct", "sends IPv4 direct", tailIncl("captured", "utun4")}, // included, its rule rides with IPv4's
		{"en0", "", "fd7a:115c:a1e0::1", "no-route", "no IPv6 default route", nil},                  // reached by a tailnet, with no IPv6 default route
		{"en0", "", "2606:4700::1", "no-route", "", nil},                                            // no route at all: it fails anyway, nothing to say
		{"en0", "en0", "2606:4700::1", "no-route", "", nil},                                         // a route came back: the reloaded rule takes it, the verdict is stale
		{"en0", "en0", "8.8.8.8", "checking", "", nil},                                              // the rule is loaded, its proof pending
		{"en0", "en0", "8.8.8.8", "captured", "", nil},
		{"en0", "en0", "8.8.8.8", "", "", nil}, // the state unreadable: no word against it
	} {
		got := offRoute(netip.MustParseAddr(tc.addr), routes(tc.def4, tc.def6), tc.verdict, tc.incl)
		if (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
			t.Errorf("default %s/%s, %s, its family %q: off route %q, want %q", tc.def4, tc.def6, tc.addr, tc.verdict, got, tc.want)
		}
	}
	tail := &Config{Include: []string{"100.100.0.0/16"}}
	for verdict, want := range map[string]bool{"captured": false, "direct": true} {
		c := &Coverage{cfg: tail, routeIf: routes("en0", "en0"), state: func() daemonState {
			return daemonState{v4: "captured", v6: "captured", incl: verdict, inclIfs: &[]string{"utun4"}}
		}}
		if got := c.OffRoute(netip.MustParseAddr("100.100.0.1")); (got != "") != want {
			t.Errorf("Coverage, included and %s: off route %q", verdict, got)
		}
	}
	// Each address by its own family's verdict, with nothing included too.
	split := &Coverage{cfg: &Config{}, routeIf: routes("en0", "en0"), state: func() daemonState { return daemonState{v4: "direct", v6: "captured"} }}
	for addr, want := range map[string]bool{"8.8.8.8": true, "::ffff:8.8.8.8": true, "2606:4700::1": false} {
		if got := split.OffRoute(netip.MustParseAddr(addr)); (got != "") != want {
			t.Errorf("Coverage, IPv4 direct and IPv6 captured, %s: off route %q", addr, got)
		}
	}
	a := netip.MustParseAddr("fd7a:115c:a1e0::1")
	if (&Coverage{cfg: &Config{}, routeIf: routes("en0", "en0")}).OffRoute(a) == "" {
		t.Error("Coverage with a route lookup doesn't ask it")
	}
	if (&Coverage{cfg: &Config{}}).OffRoute(a) != "" {
		t.Error("Coverage without a route lookup (Linux) says off route")
	}
}
