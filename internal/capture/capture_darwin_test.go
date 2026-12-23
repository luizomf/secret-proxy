//go:build darwin

package capture

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/luizomf/secret-proxy/internal/cli"
)

// noExec fails the test on any system tool: these tests run on real Macs,
// where a pfctl or launchctl call would change the machine.
func noExec(t *testing.T) {
	t.Helper()
	old := sysExec
	sysExec = func(_ time.Duration, _, name string, args ...string) (string, error) {
		t.Errorf("ran %s %s", name, strings.Join(args, " "))
		return "", errors.New("no system tools in tests")
	}
	t.Cleanup(func() { sysExec = old })
}

func TestNatlookLayout(t *testing.T) {
	if n := unsafe.Sizeof(pfiocNatlook{}); n != 84 {
		t.Errorf("pfioc_natlook is %d bytes, XNU's is 84", n)
	}
	if diocNatlook != 0xc0544417 {
		t.Errorf("DIOCNATLOOK = %#x, measured 0xc0544417", diocNatlook)
	}
}

// The default build can't turn capture on: every root path refuses before
// it checks for root or runs anything.
func TestCaptureGateRefuses(t *testing.T) {
	noExec(t)
	old := captureGate
	captureGate = false
	t.Cleanup(func() { captureGate = old })
	for _, args := range [][]string{{"try"}, {"try", "1m"}, {"on"}, {"confirm"}, {"serve"}} {
		err := Run(args, noConfig)
		if err == nil || !strings.Contains(err.Error(), "-tags capturemac") {
			t.Errorf("capture %s: %v", strings.Join(args, " "), err)
		}
	}
	// Run by launchd, a gated binary exits 0 (no restart loop), having
	// run nothing.
	if err := Run([]string{"supervise"}, noConfig); err != nil {
		t.Errorf("capture supervise, gated: %v, want a clean exit", err)
	}
	if captureMacBuilt && !old {
		t.Error("the gate var doesn't follow the build")
	}
}

func TestCheckRunDir(t *testing.T) {
	// /var/run is root:daemon 775 on stock macOS: a directory of root's
	// inside it must pass. (/var/run/.. only stands in: any root dir.)
	if err := checkRunDir("/usr/bin"); err != nil {
		t.Errorf("/usr/bin: %v", err)
	}
	if err := checkRunDir(t.TempDir()); err == nil {
		t.Error("a user's directory passed")
	}
}

func TestCheckRootOnly(t *testing.T) {
	if err := checkRootOnly("/usr/bin"); err != nil {
		t.Errorf("/usr/bin: %v", err)
	}
	if err := checkRootOnly(t.TempDir()); err == nil {
		t.Error("a user's directory passed as root-only")
	}
	link := filepath.Join(t.TempDir(), "l")
	must(t, os.Symlink("/usr/bin", link))
	if err := checkRootOnly(link); err == nil {
		t.Error("a symlink passed")
	}
}

// The live socket list: as root it has our listener with our uid. An
// unprivileged process is shown nothing on macOS 27 (measured), which the
// parser reports as such, not as "nothing listens".
func TestPCBListLive(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw, err := sysctlRaw("net.inet.tcp.pcblist64")
	if err != nil {
		t.Fatal(err)
	}
	ls, _, err := parsePCBList64(raw)
	if errors.Is(err, errPCBHidden) {
		t.Skip("the kernel hides the socket list from this process (not root)")
	}
	if err != nil {
		t.Fatal(err)
	}
	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	if err := proxyOwnedBy(ls, ap, os.Getuid()); err != nil {
		t.Errorf("our own listener %s: %v", ap, err)
	}
}

// The live check behind the catcher's token, as root: a
// connection to a listener of another uid is that uid's from the moment
// the dial returns, before anyone accepts it, and never the dialer's.
func TestPCBConnLive(t *testing.T) {
	dial := func(ln net.Listener) (local, remote netip.AddrPort) {
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c.LocalAddr().(*net.TCPAddr).AddrPort(), c.RemoteAddr().(*net.TCPAddr).AddrPort()
	}
	own, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	l, r := dial(own)
	if err := proxyConnCheck(l, r, os.Getuid()); errors.Is(err, errPCBHidden) {
		t.Skip("the kernel hides the socket list from this process (not root)")
	} else if err != nil {
		t.Errorf("a connection to our own listener: %v", err)
	}
	if err := proxyConnCheck(l, r, os.Getuid()+1); err == nil {
		t.Error("our own listener passed as another uid's")
	}
	if os.Geteuid() != 0 {
		t.Skip("the rest makes a listener under another uid: root only")
	}
	// A listener made under nobody's euid belongs to nobody (so_uid is
	// the creator's), like a squatter's on the proxy's port.
	const nobody = 4294967294 // -2
	if err := syscall.Seteuid(nobody); err != nil {
		t.Fatal(err)
	}
	theirs, err := net.Listen("tcp4", "127.0.0.1:0")
	if err := syscall.Seteuid(0); err != nil {
		panic(err) // never go on as nobody
	}
	if err != nil {
		t.Fatal(err)
	}
	defer theirs.Close()
	l, r = dial(theirs) // never accepted
	if err := proxyConnCheck(l, r, nobody); err != nil {
		t.Errorf("not yet accepted, nobody's listener: %v", err)
	}
	if err := proxyConnCheck(l, r, 0); err == nil || errors.Is(err, errProxyConnNotFound) {
		t.Errorf("nobody's listener passed as root's: %v", err)
	}
}

// The supervisor's side of the token check: a yes only when the
// check proved the connection the user's, and only for the proxy's own
// address.
func TestNatlookConnCheck(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	mine, theirs := os.NewFile(uintptr(fds[0]), "catcher"), os.NewFile(uintptr(fds[1]), "supervisor")
	defer mine.Close()
	cfg := &Config{UID: 501, Proxy: "127.0.0.1:3128"}
	go func() {
		defer theirs.Close()
		serveNatlook(slog.New(slog.DiscardHandler), nil, theirs, cfg, &probePorts{})
	}()
	var mu sync.Mutex // the supervisor's goroutine reads what the test sets
	verdict := errors.New("held by uid 502")
	var asked []netip.AddrPort
	old := proxyConnCheck
	proxyConnCheck = func(catcher, proxy netip.AddrPort, uid int) error {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, catcher, proxy)
		if uid != 501 {
			t.Errorf("checked for uid %d", uid)
		}
		return verdict
	}
	t.Cleanup(func() { proxyConnCheck = old })
	ask := func(a, b netip.AddrPort) byte {
		mine.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := mine.Write(natRequest('p', a, b)); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, natRespLen)
		if _, err := io.ReadFull(mine, resp); err != nil {
			t.Fatal(err)
		}
		return resp[0]
	}
	catcher, proxy := netip.MustParseAddrPort("127.0.0.1:50123"), netip.MustParseAddrPort("127.0.0.1:3128")
	if got := ask(catcher, proxy); got != natNotOwner {
		t.Errorf("another's socket: %d, want natNotOwner", got)
	}
	mu.Lock()
	verdict = nil
	mu.Unlock()
	if got := ask(catcher, proxy); got != natOK {
		t.Errorf("the user's socket: %d, want natOK", got)
	}
	if got := ask(catcher, netip.MustParseAddrPort("127.0.0.1:22")); got != natError {
		t.Errorf("not the proxy's address: %d, want natError", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 4 || asked[0] != catcher || asked[1] != proxy {
		t.Errorf("checked %v", asked)
	}
}

// A family the probe finds broken loses its redirect (bar the probe's
// address) and alerts; two good probes put it back.
func TestSupervisorFamilyDrop(t *testing.T) {
	dir := t.TempDir()
	oldState, oldEvents := captureStatePath, captureEventLog
	captureStatePath, captureEventLog = filepath.Join(dir, "state.json"), filepath.Join(dir, "events.log")
	t.Cleanup(func() { captureStatePath, captureEventLog = oldState, oldEvents })
	var mu sync.Mutex
	var loads []string
	old := sysExec
	sysExec = func(_ time.Duration, stdin, name string, args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if name != pfctlPath || strings.Join(args, " ") != "-a "+pfAnchor+" -f -" {
			t.Errorf("ran %s %s", name, strings.Join(args, " "))
		}
		loads = append(loads, stdin)
		return "", nil
	}
	t.Cleanup(func() { sysExec = old })
	log := slog.New(slog.DiscardHandler)
	s := &supervisor{
		log: log, cfg: &Config{UID: 501, Proxy: "127.0.0.1:3128", Port: 3129}, alerts: &alerter{log: log, ch: make(chan string, 64)},
		routeIf: func(netip.AddrPort) string { return "en0" },
	}
	if again := s.applyProbe(familyRound{v4: probeOK, v6: probeFailed, incl: probeNoRoute}); !again {
		t.Error("one IPv6 failure should ask for another probe at once")
	}
	if len(loads) != 0 {
		t.Error("rules reloaded after one failure")
	}
	s.applyProbe(familyRound{v4: probeOK, v6: probeFailed, incl: probeNoRoute})
	if !s.fam6.Down || len(loads) != 1 || !strings.Contains(loads[0], "pass out quick on en0 route-to (lo0 ::1) inet6 proto tcp from any to 2001:db8::1 port 443 user 501") {
		t.Fatalf("after two failures: down %v, loads %q", s.fam6.Down, loads)
	}
	if ev := <-s.alerts.ch; ev != eventIPv6Direct {
		t.Errorf("event %s, want %s", ev, eventIPv6Direct)
	}
	st, _ := os.ReadFile(captureStatePath)
	if !strings.Contains(string(st), `"v6":"direct"`) || !strings.Contains(string(st), `"v4":"captured"`) || !strings.Contains(string(st), `"probed":true`) {
		t.Errorf("state %s", st)
	}
	if ds := hostDaemonState(); ds.v4 != "captured" || ds.v6 != "direct" {
		t.Errorf("doctor reads IPv4 %q, IPv6 %q", ds.v4, ds.v6)
	}
	s.applyProbe(familyRound{v4: probeOK, v6: probeOK, incl: probeNoRoute})
	s.applyProbe(familyRound{v4: probeOK, v6: probeOK, incl: probeNoRoute})
	if s.fam6.Down || len(loads) != 2 || !strings.Contains(loads[1], "inet6 proto tcp from any to ! <sp_local6> port 443") {
		t.Fatalf("after two successes: down %v, loads %q", s.fam6.Down, loads)
	}
	if ev := <-s.alerts.ch; ev != eventIPv6Back {
		t.Errorf("event %s, want %s", ev, eventIPv6Back)
	}
	if b, _ := os.ReadFile(captureEventLog); !strings.Contains(string(b), "ipv6-direct") || !strings.Contains(string(b), "ipv6-back") {
		t.Errorf("event log %s", b)
	}
}

// inclSupervisor is a supervisor with an include of a tailnet on utun9
// (the default route on en0), its rule loads recorded in *loads; *fail
// makes the next load fail.
func inclSupervisor(t *testing.T) (s *supervisor, loads *[]string, fail *bool) {
	t.Helper()
	dir := t.TempDir()
	oldState, oldEvents := captureStatePath, captureEventLog
	captureStatePath, captureEventLog = filepath.Join(dir, "state.json"), filepath.Join(dir, "events.log")
	t.Cleanup(func() { captureStatePath, captureEventLog = oldState, oldEvents })
	loads, fail = &[]string{}, new(bool)
	old := sysExec
	sysExec = func(_ time.Duration, stdin, name string, args ...string) (string, error) {
		if name != pfctlPath || strings.Join(args, " ") != "-a "+pfAnchor+" -f -" {
			t.Errorf("ran %s %s", name, strings.Join(args, " "))
		}
		if *fail {
			*fail = false
			return "timed out", errors.New("pfctl timed out")
		}
		*loads = append(*loads, stdin)
		return "", nil
	}
	t.Cleanup(func() { sysExec = old })
	log := slog.New(slog.DiscardHandler)
	tailnet := netip.MustParsePrefix("100.64.0.0/10")
	s = &supervisor{
		log: log, cfg: &Config{UID: 501, Proxy: "127.0.0.1:3128", Port: 3129, Include: []string{"100.64.0.0/10"}}, alerts: &alerter{log: log, ch: make(chan string, 64)},
		cgid: 249, ugid: 20,
		routeIf: func(ap netip.AddrPort) string {
			if tailnet.Contains(ap.Addr()) {
				return "utun9"
			}
			return "en0"
		},
	}
	if err := s.loadRules(true); err != nil {
		t.Fatal(err)
	}
	return s, loads, fail
}

const (
	inclRuleText  = "pass out quick on utun9 route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_incl4> port 443 user 501 keep state"
	probeRuleText = "pass out quick on utun9 route-to (lo0 127.0.0.1) inet proto tcp from any to <sp_inclprobe> port 443 user 501 group 249 keep state"
)

// inclRound is a round where IPv6 passed, dialed under the rules loaded.
func inclRound(s *supervisor, v4, incl probeOutcome) familyRound {
	return familyRound{v4: v4, v6: probeOK, incl: incl, inclOf: s.inclLive.Load()}
}

// The include probe finding the path off the default route broken takes
// the included ranges' rule out, keeps the probe's own, alerts and says
// so in the state; two good probes put the rule back. A round that IPv4's
// own probe failed, or dialed under rules since replaced, decides nothing
// for it.
func TestSupervisorIncludeDrop(t *testing.T) {
	s, loads, _ := inclSupervisor(t)
	p := s.inclLive.Load()
	if p == nil || len(*p) != 1 || (*p)[0].If != "utun9" || !strings.Contains((*loads)[0], inclRuleText) || !strings.Contains((*loads)[0], probeRuleText) {
		t.Fatalf("loaded: probes %v, rules %q", p, *loads)
	}
	if again := s.applyProbe(inclRound(s, probeOK, probeFailed)); !again {
		t.Error("one include failure should ask for another probe at once")
	}
	s.applyProbe(inclRound(s, probeFailed, probeFailed)) // IPv4's own probe failed too
	s.applyProbe(familyRound{v4: probeOK, v6: probeOK, incl: probeFailed, inclOf: &[]inclProbe{}})
	if s.famIncl.Down || len(*loads) != 1 {
		t.Fatalf("an unsure round took the include path out: down %v, loads %d", s.famIncl.Down, len(*loads))
	}
	s.applyProbe(inclRound(s, probeOK, probeFailed))
	if last := (*loads)[len(*loads)-1]; !s.famIncl.Down || len(*loads) != 2 || strings.Contains(last, "to <sp_incl4>") || !strings.Contains(last, probeRuleText) || s.inclLive.Load() == nil {
		t.Fatalf("after two failures: down %v, live %v, loads %q", s.famIncl.Down, s.inclLive.Load(), *loads)
	}
	if ev := <-s.alerts.ch; ev != eventIncludeDirect {
		t.Errorf("event %s, want %s", ev, eventIncludeDirect)
	}
	st, _ := os.ReadFile(captureStatePath)
	if !strings.Contains(string(st), `"incl":"direct"`) || !strings.Contains(string(st), `"v4":"captured"`) || !strings.Contains(string(st), `"incl_ifs":["utun9"]`) {
		t.Errorf("state %s", st)
	}
	if ds := hostDaemonState(); ds.incl != "direct" || ds.inclIfs == nil || !slices.Equal(*ds.inclIfs, []string{"utun9"}) {
		t.Errorf("doctor reads include %q on %v", ds.incl, ds.inclIfs)
	}
	s.applyProbe(inclRound(s, probeOK, probeOK))
	s.applyProbe(inclRound(s, probeOK, probeOK))
	if s.famIncl.Down || !strings.Contains((*loads)[len(*loads)-1], inclRuleText) {
		t.Fatalf("after two successes: down %v, loads %q", s.famIncl.Down, *loads)
	}
	if ev := <-s.alerts.ch; ev != eventIncludeBack {
		t.Errorf("event %s, want %s", ev, eventIncludeBack)
	}
	// IPv4 taken out: no include probe (its rule rides with IPv4's).
	s.applyProbe(inclRound(s, probeFailed, probeNoRoute))
	s.applyProbe(inclRound(s, probeFailed, probeNoRoute))
	if last := (*loads)[len(*loads)-1]; !s.fam4.Down || strings.Contains(last, "sp_inclprobe") || s.inclLive.Load() != nil {
		t.Errorf("IPv4 down: probes %v, rules %q", s.inclLive.Load(), last)
	}
	if ds := hostDaemonState(); ds.inclIfs == nil || len(*ds.inclIfs) != 0 || ds.v4 != "direct" {
		t.Errorf("IPv4 down: doctor reads IPv4 %q, the include rule on %v", ds.v4, ds.inclIfs)
	}
}

// The state lists the include rule's interfaces as soon as a reload
// moves it, with no probe round: doctor reads them.
func TestSupervisorStateFollowsRules(t *testing.T) {
	s, _, fail := inclSupervisor(t)
	s.routeIf = func(ap netip.AddrPort) string {
		if netip.MustParsePrefix("100.64.0.0/10").Contains(ap.Addr()) {
			return "utun7"
		}
		return "en0"
	}
	if err := s.loadRules(false); err != nil {
		t.Fatal(err)
	}
	if ifs := hostDaemonState().inclIfs; ifs == nil || !slices.Equal(*ifs, []string{"utun7"}) {
		t.Errorf("after the reload, doctor reads the include rule on %v, want utun7", ifs)
	}
	*fail = true
	if err := s.loadRules(true); err == nil {
		t.Fatal("the load didn't fail")
	}
	if ifs := hostDaemonState().inclIfs; ifs == nil || len(*ifs) != 0 {
		t.Errorf("after a failed load, doctor reads the include rule on %v, want none", ifs)
	}
}

// readState is the state file the supervisor under test wrote.
func readState(t *testing.T) (st captureState) {
	t.Helper()
	b, err := os.ReadFile(captureStatePath)
	must(t, err)
	must(t, json.Unmarshal(b, &st))
	return st
}

// pfCheck against a pf that is turned off, loses its main ruleset or loses
// our rules: rules missing from the anchor alone are loaded again without
// a word; while pf doesn't reach the anchor it is kept empty, with one
// alert (and one more per stretch of failing flushes); when pf is whole
// again the rules and an alert come back, once they load, and a probe
// round is due.
func TestSupervisorPFCheck(t *testing.T) {
	dir := t.TempDir()
	oldState, oldEvents, oldExec := captureStatePath, captureEventLog, sysExec
	captureStatePath, captureEventLog = filepath.Join(dir, "state.json"), filepath.Join(dir, "events.log")
	t.Cleanup(func() { captureStatePath, captureEventLog, sysExec = oldState, oldEvents, oldExec })
	const mainNat = `rdr-anchor "com.apple/*" all`
	enabled, nat, anchor, loads, fails, flushFails, loadFails := true, mainNat, "", 0, "", false, false
	sysExec = func(_ time.Duration, stdin, name string, args ...string) (string, error) {
		switch cmd := strings.Join(args, " "); {
		case name != pfctlPath:
			t.Errorf("ran %s %s", name, cmd)
		case cmd == fails:
			return "", errors.New("pfctl: timed out")
		case cmd == "-s info" && enabled:
			return "Status: Enabled for 0 days 00:01:00", nil
		case cmd == "-s info":
			return "Status: Disabled", nil
		case cmd == "-s nat":
			return nat, nil
		case cmd == "-a "+pfAnchor+" -s nat":
			return anchor, nil
		case cmd == "-a "+pfAnchor+" -s rules":
			return "", nil
		case cmd == "-a "+pfAnchor+" -f /dev/null" && flushFails:
			return "", errors.New("pfctl: busy")
		case cmd == "-a "+pfAnchor+" -f /dev/null":
			anchor = ""
		case cmd == "-a "+pfAnchor+" -f -" && loadFails:
			return "", errors.New("pfctl: busy")
		case cmd == "-a "+pfAnchor+" -f -":
			anchor = stdin
			loads++
		default:
			t.Errorf("ran pfctl %s", cmd)
		}
		return "", nil
	}
	beatR, beatW, err := os.Pipe()
	must(t, err)
	t.Cleanup(func() { beatR.Close(); beatW.Close() })
	log := slog.New(slog.DiscardHandler)
	s := &supervisor{
		log: log, cfg: &Config{UID: 501, Proxy: "127.0.0.1:3128", Port: 3129}, alerts: &alerter{log: log, ch: make(chan string, 64)},
		beat: beatW, routeIf: func(netip.AddrPort) string { return "en0" },
	}
	must(t, s.loadRules(true))
	alerts := func() (got []string) {
		for len(s.alerts.ch) > 0 {
			got = append(got, <-s.alerts.ch)
		}
		return got
	}
	// Each pfctl call is followed by a beat: without one, a slow pf would
	// have the flusher empty the anchor in the middle of a check.
	beats := func() int {
		must(t, beatR.SetReadDeadline(time.Now().Add(time.Second)))
		n, _ := beatR.Read(make([]byte, 64)) // 0: no beat
		return n
	}
	step := func(what string, lost, held bool, wantLoads, wantBeats int, events ...string) {
		t.Helper()
		if err := s.pfCheck(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if s.rulesLost != lost || (anchor != "") != held || loads != wantLoads {
			t.Errorf("%s: lost %v, rules held %v, %d loads; want lost %v, rules held %v, %d loads", what, s.rulesLost, anchor != "", loads, lost, held, wantLoads)
		}
		if n := beats(); n != wantBeats {
			t.Errorf("%s: %d beats, want %d", what, n, wantBeats)
		}
		if st := readState(t); st.RulesLost != lost {
			t.Errorf("%s: the state says rules lost %v, want %v", what, st.RulesLost, lost)
		}
		if got := alerts(); !slices.Equal(got, events) {
			t.Errorf("%s: alerts %q, want %q", what, got, events)
		}
	}
	step("all in place", false, true, 1, 3)
	anchor = ""
	step("the anchor alone lost its rules", false, true, 2, 4)
	for _, fails = range []string{"-s info", "-s nat", "-a " + pfAnchor + " -s nat"} {
		held := anchor
		if err := s.pfCheck(); err == nil || s.rulesLost || anchor != held || loads != 2 || beats() == 0 {
			t.Errorf("pfctl %s fails: err %v, lost %v, anchor changed %v, %d loads; want an error and nothing changed", fails, err, s.rulesLost, anchor != held, loads)
		}
		if got := alerts(); got != nil {
			t.Errorf("pfctl %s fails: alerts %q", fails, got)
		}
	}
	fails = ""

	enabled = false
	step("pf turned off", true, false, 2, 1, eventRulesLost)
	anchor, flushFails = "rdr pass on lo0", true // something loaded it meanwhile
	step("still off, the flush fails", true, true, 2, 2, eventFlushFailed)
	step("the flush fails again", true, true, 2, 2)
	flushFails = false
	step("the flush works", true, false, 2, 2)
	flushFails = true
	step("a new failing stretch", true, false, 2, 2, eventFlushFailed)
	flushFails = false
	step("the flush works again", true, false, 2, 2)
	enabled = true
	if s.rulesBack {
		t.Error("rules back before pf was")
	}
	// Rules a failed flush left behind don't take connections again while
	// capture counts as lost: nothing probes them then.
	loadFails = true
	for _, c := range []struct {
		what       string
		flushFails bool
		events     []string
	}{
		{"pf back, the load fails", false, nil},
		{"the load and the flush fail", true, []string{eventFlushFailed}},
		{"both fail again: the same stretch", true, nil},
	} {
		anchor, flushFails = "rdr pass on lo0", c.flushFails
		if err := s.pfCheck(); err == nil || !s.rulesLost || s.rulesBack || (anchor != "") != c.flushFails {
			t.Errorf("%s: err %v, lost %v, back %v, rules held %v; want an error, still lost, held %v", c.what, err, s.rulesLost, s.rulesBack, anchor != "", c.flushFails)
		}
		if n := beats(); n != 3 {
			t.Errorf("%s: %d beats, want 3", c.what, n)
		}
		if got := alerts(); !slices.Equal(got, c.events) || !readState(t).RulesLost || loads != 2 {
			t.Errorf("%s: alerts %q, %d loads; want %q, still lost, 2", c.what, got, loads, c.events)
		}
	}
	loadFails, flushFails = false, false
	step("pf back on", false, true, 3, 3, eventRulesBack)
	if !s.rulesBack {
		t.Error("no probe round due after the rules came back")
	}

	nat = "" // `pfctl -F nat`, or another main ruleset
	step("the main ruleset doesn't reach the anchor", true, false, 3, 2, eventRulesLost)
	nat = mainNat
	step("the main ruleset is back", false, true, 4, 3, eventRulesBack)

	nat, flushFails = "", true
	step("lost, and the flush fails at once", true, true, 4, 2, eventFlushFailed, eventRulesLost)
	step("that flush fails again: the same stretch", true, true, 4, 3)
}

// A load that fails leaves the rules unknown: the next one, even
// unforced, loads them again (pf may still hold the old ones).
func TestSupervisorLoadRetry(t *testing.T) {
	s, loads, fail := inclSupervisor(t)
	s.famIncl.Down = true
	*fail = true
	if err := s.loadRules(false); err == nil || s.loaded != "" || s.inclLive.Load() != nil {
		t.Fatalf("a failed load: err %v, loaded %q", err, s.loaded)
	}
	if err := s.loadRules(false); err != nil || len(*loads) != 2 || s.inclLive.Load() == nil {
		t.Fatalf("the retry: err %v, loads %d", err, len(*loads))
	}
}

// probeIncl dials every address with the catcher's group, from a port
// natlook knows while it runs; one failure fails the round, and nothing
// live is no route.
func TestProbeIncl(t *testing.T) {
	s, _, _ := inclSupervisor(t)
	var dialed []string
	s.runProbe = func(gid uint32, args ...string) probeOutcome {
		dialed = append(dialed, fmt.Sprint(gid, args))
		port, _ := strconv.Atoi(args[len(args)-1])
		src := netip.AddrPortFrom(netip.MustParseAddr("100.100.0.2"), uint16(port))
		if !s.probePorts.is(src, netip.AddrPortFrom(netip.MustParseAddr(args[1]), 443)) {
			t.Errorf("the probe's port isn't known to natlook while it runs: %v", args)
		}
		return probeFailed
	}
	if o, of := s.probeIncl(t.Context()); o != probeFailed || of != s.inclLive.Load() || len(dialed) != 1 || !strings.HasPrefix(dialed[0], "249 [-addr 100.") {
		t.Errorf("probeIncl: %v %v, dialed %q", o, of, dialed)
	}
	if len(s.probePorts.m) != 0 {
		t.Errorf("probe ports left after the round: %v", s.probePorts.m)
	}
	s.rulesGone()
	if o, _ := s.probeIncl(t.Context()); o != probeNoRoute || len(dialed) != 1 {
		t.Errorf("probeIncl with nothing live: %v, dialed %q", o, dialed)
	}
}

// The include probe's connection sends nothing: the far end that speaks
// first with ProbeReply passes it, one that stays silent (a real host
// there, when nothing redirected it) fails it with no byte received, and
// a port already taken is no verdict.
func TestProbeSilent(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	answer := make(chan bool, 4)
	got := make(chan int, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if <-answer {
				_, _ = io.WriteString(c, ProbeReply)
			}
			_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
			n, _ := io.Copy(io.Discard, c)
			got <- int(n)
			c.Close()
		}
	}()
	portOf := func(l net.Listener) int { return int(netip.MustParseAddrPort(l.Addr().String()).Port()) }
	addr := netip.MustParseAddrPort(ln.Addr().String())
	free := func() int {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return portOf(l)
	}
	// A port Listen found free may still be held by a TIME_WAIT (this
	// host's other tests leave many on loopback): Listen reuses it, a dial
	// from it doesn't. Another port then, as probeFrom does.
	probe := func() (probeOutcome, error) {
		for range 5 {
			if o, err := probeSilent(addr, free()); o != probeUnsure {
				return o, err
			}
		}
		return probeUnsure, nil
	}
	answer <- true
	if o, err := probe(); o != probeOK || <-got != 0 {
		t.Errorf("answered: %v %v", o, err)
	}
	answer <- false
	if o, _ := probe(); o != probeFailed || <-got != 0 {
		t.Errorf("silent far end: %v", o)
	}
	held, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if o, err := probeSilent(addr, portOf(held)); o != probeUnsure {
		t.Errorf("a taken port: %v %v", o, err)
	}
}

// No include, or no way to probe it (a catcher group shared with the
// captured user, no interface off the default route): no include rule,
// no probe; the state says "none" when there is an include.
func TestSupervisorNoIncludeProbe(t *testing.T) {
	s, loads, _ := inclSupervisor(t)
	shared := &supervisor{log: s.log, cfg: s.cfg, alerts: s.alerts, cgid: 20, ugid: 20, routeIf: s.routeIf}
	offline := &supervisor{log: s.log, cfg: s.cfg, alerts: s.alerts, cgid: 249, routeIf: func(netip.AddrPort) string { return "en0" }}
	none := &supervisor{log: s.log, cfg: &Config{UID: 501, Proxy: "127.0.0.1:3128", Port: 3129}, alerts: s.alerts, cgid: 249, routeIf: s.routeIf}
	for x, want := range map[*supervisor]string{shared: `"incl":"none"`, offline: `"incl":"none"`, none: ""} {
		if err := x.loadRules(true); err != nil {
			t.Fatal(err)
		}
		x.writeState()
		st, _ := os.ReadFile(captureStatePath)
		if last := (*loads)[len(*loads)-1]; strings.Contains(last, "to <sp_incl") || x.inclLive.Load() != nil {
			t.Errorf("no probe: probes %v, rules %q", x.inclLive.Load(), last)
		}
		if want == "" && strings.Contains(string(st), `"incl"`) || want != "" && !strings.Contains(string(st), want) {
			t.Errorf("state %s, want %q", st, want)
		}
	}
}

func TestTooManyStarts(t *testing.T) {
	old := captureStartsPath
	captureStartsPath = filepath.Join(t.TempDir(), "starts")
	t.Cleanup(func() { captureStartsPath = old })
	for i := range 5 {
		if tooManyStarts(slog.New(slog.DiscardHandler)) {
			t.Fatalf("gave up at start %d", i+1)
		}
	}
	if !tooManyStarts(slog.New(slog.DiscardHandler)) {
		t.Error("a sixth start in two minutes didn't give up")
	}
	if tooManyStarts(slog.New(slog.DiscardHandler)) {
		t.Error("the count didn't begin again after giving up")
	}
}

func TestOriginalDstLoopbackIsStatus(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := net.Dial("tcp4", ln.Addr().String())
		if c != nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// natConn is nil: asking the supervisor would crash the test.
	dst, err := originalDst(c)
	if err != nil || dst != c.LocalAddr().(*net.TCPAddr).AddrPort() {
		t.Errorf("a loopback client: %v %v, want its local address (the counters)", dst, err)
	}
}

// The alert's host must not follow the network. It is scutil's
// LocalHostName, with the kernel name only as the fallback.
func TestCaptureAlertHostIsLocalHostName(t *testing.T) {
	old := sysExec
	t.Cleanup(func() { sysExec = old })
	var run []string
	sysExec = func(_ time.Duration, _, name string, args ...string) (string, error) {
		run = append(run, name+" "+strings.Join(args, " "))
		return "Mac-de-teste\n", nil
	}
	if h := stableHostName(); h != "Mac-de-teste" || len(run) != 1 || run[0] != scutilPath+" --get LocalHostName" {
		t.Errorf("host %q after %q", h, run)
	}
	kernel, _ := os.Hostname()
	for _, c := range []struct {
		out string
		err error
	}{{"", errors.New("not set")}, {"scutil: LocalHostName: not set", errors.New("exit status 1")}, {"  \n", nil}} {
		sysExec = func(time.Duration, string, string, ...string) (string, error) { return c.out, c.err }
		if h := stableHostName(); h != kernel {
			t.Errorf("scutil %q, %v: host %q, want the kernel's %q", c.out, c.err, h, kernel)
		}
	}
}

// The wiring: runAlertDarwin hands the hook that name, not the kernel's.
func TestCaptureRunAlertPassesLocalHostName(t *testing.T) {
	u, err := user.Current()
	if err != nil || u.Uid == "0" {
		t.Skip("needs a non-root current user")
	}
	old := sysExec
	t.Cleanup(func() { sysExec = old })
	var argv string
	sysExec = func(_ time.Duration, _, name string, args ...string) (string, error) {
		if name == scutilPath {
			return "Mac-de-teste", nil
		}
		argv = name + " " + strings.Join(args, " ")
		return "", nil
	}
	cfg := &Config{AlertUser: u.Username, Alert: []string{"true"}}
	if err := runAlertDarwin(cfg, "ipv6-back"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(argv, "SECRET_PROXY_HOST=Mac-de-teste") || !strings.Contains(argv, "SECRET_PROXY_EVENT=ipv6-back") {
		t.Errorf("launchctl argv: %s", argv)
	}
}

// An unknown subcommand, a bad flag, or a key where try's duration goes,
// isn't quoted back.
func TestCaptureQuotesNoArgumentDarwin(t *testing.T) {
	noExec(t)
	const key = "sk-proj-" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr"
	err := Run([]string{key}, noConfig)
	if err == nil || strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "unknown capture command") {
		t.Errorf("capture KEY: %v", err)
	}
	if err := Run([]string{"probe", "-" + key}, noConfig); err == nil || strings.Contains(err.Error(), key) {
		t.Errorf("capture probe -KEY: %v", err)
	}
	if err := captureOnDarwin(true, []string{"3f2a9c1e-7b4d"}, noConfig); err == nil || strings.Contains(err.Error(), "3f2a9c1e") {
		t.Errorf("capture try KEY: %v", err)
	}
}

// A bare capture gets one line saying what it takes, not the whole usage.
// The flag errors are the same UsageError, past the root check
// (not reachable from a test).
func TestCaptureUsageOneLine(t *testing.T) {
	err := Run(nil, noConfig)
	if err == nil || !errors.As(err, new(cli.UsageError)) || strings.Count(err.Error(), "\n") > 1 {
		t.Errorf("%v", err)
	}
}

// No address list for this host: loadRules loads nothing (pfctl never
// runs) rather than rules that would send a connection to the host
// itself round the catcher.
func TestLoadRulesNeedsOwnAddrs(t *testing.T) {
	noExec(t)
	old := ownAddrs
	ownAddrs = &addrCache{read: func() ([]netip.Addr, error) { return nil, errors.New("getifaddrs failed") }}
	t.Cleanup(func() { ownAddrs = old })
	s := &supervisor{log: slog.New(slog.DiscardHandler), cfg: &Config{UID: 501, Port: 3129, Include: []string{"192.168.0.0/16"}}}
	if err := s.loadRules(true); err == nil {
		t.Fatal("rules loaded without this host's addresses")
	}
}

// A confirm that can't load the job says where capture stands, and leaves
// no job in /Library/LaunchDaemons to bring it back at the next boot. If
// launchd keeps the trial's job, deadline and all, nothing is loaded over
// it, and a second confirm can still keep it; if the trial went and the
// new job didn't come, capture is off, or `capture off` is named when its
// rules won't empty.
func TestCaptureConfirmLoadFails(t *testing.T) {
	dir := t.TempDir()
	for i, p := range []*string{&captureTryPlist, &captureOnPlist, &captureStatePath, &captureStartsPath, &pfTokenPath} {
		old := *p
		*p = filepath.Join(dir, strconv.Itoa(i)+filepath.Base(old)) // the two plists share a name
		t.Cleanup(func() { *p = old })
	}
	oldPoll := launchdPoll
	launchdPoll = time.Millisecond
	t.Cleanup(func() { launchdPoll = oldPoll })
	for _, tc := range []struct {
		name      string
		trialRun  bool // launchd keeps the trial's job after the bootout
		flushFail bool // emptying the rules fails
		want      string
		tryKept   bool
	}{
		{"launchd keeps the trial", true, false, "may be off already", true},
		{"trial gone, new job refused", false, false, "so it is off", false},
		{"and the rules won't empty", false, true, "capture off", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(captureTryPlist, []byte("trial"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(captureStatePath, []byte("{}"), 0o644); err != nil {
				t.Fatal(err)
			}
			old := sysExec
			sysExec = func(_ time.Duration, _, name string, args ...string) (string, error) {
				switch {
				case name == launchctlPath && args[0] == "print" && tc.trialRun:
					return "", nil
				case name == launchctlPath && args[0] == "print":
					return gonePrint, errors.New("exit status 113")
				case name == launchctlPath && args[0] == "bootout" && !tc.trialRun:
					return "", nil
				case name == launchctlPath && args[0] == "bootstrap" && tc.trialRun:
					t.Error("bootstrapped over a job launchd still has")
				case name == pfctlPath && !tc.flushFail:
					return "", nil
				}
				return "", errors.New("refused")
			}
			t.Cleanup(func() { sysExec = old })
			err := captureConfirm()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("confirm: %v, want %q", err, tc.want)
			}
			if _, err := os.Stat(captureOnPlist); err == nil {
				t.Error("the boot job stays after a failed confirm")
			}
			if _, err := os.Stat(captureTryPlist); (err == nil) != tc.tryKept {
				t.Errorf("trial plist kept: %v, want %v", err == nil, tc.tryKept)
			}
			if _, err := os.Stat(captureStatePath); tc.tryKept && err != nil {
				t.Error("the state file went while the trial runs on: status says off")
			}
		})
	}
}

// gonePrint is what launchctl print says of a job it doesn't have.
const gonePrint = "Bad request.\nCould not find service \"local.secret-proxy-capture\" in domain for system"

// launchd lets go of a job only when launchctl says it has no such job:
// a print that fails otherwise (it timed out, launchctl broke) keeps it,
// so nothing is loaded over a trial that may still run.
func TestLaunchdLoaded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		out    string
		err    error
		loaded bool
	}{
		{"has it", "system/local.secret-proxy-capture = {", nil, true},
		{"no such job", gonePrint, errors.New("exit status 113"), false},
		{"timed out", "", errors.New("launchctl print: timed out after 10s"), true},
		{"other failure", "Operation not permitted", errors.New("exit status 1"), true},
	} {
		old := sysExec
		sysExec = func(time.Duration, string, string, ...string) (string, error) { return tc.out, tc.err }
		if got := launchdLoaded(); got != tc.loaded {
			t.Errorf("%s: loaded %v, want %v", tc.name, got, tc.loaded)
		}
		sysExec = old
	}
}

// Every way capture on, try or confirm gives up turns capture off, and
// says "off" only when it is: a turn-off that fails (rules that won't
// empty, a job launchd keeps) names capture off instead.
func TestCaptureGivesUpTruthfully(t *testing.T) {
	dir := t.TempDir()
	for i, p := range []*string{&captureTryPlist, &captureOnPlist, &captureStatePath, &captureStartsPath, &pfTokenPath} {
		old := *p
		*p = filepath.Join(dir, strconv.Itoa(i)+filepath.Base(old))
		t.Cleanup(func() { *p = old })
	}
	oldPoll := launchdPoll
	launchdPoll = time.Millisecond
	t.Cleanup(func() { launchdPoll = oldPoll })
	for _, tc := range []struct {
		name      string
		flushFail bool
		jobKept   bool
		want      []string
		not       string
	}{
		{"off", false, false, []string{"didn't take", "so it is off"}, "capture off"},
		{"rules won't empty", true, false, []string{"didn't take", "emptied", "capture off"}, "so it is off"},
		{"job kept", false, true, []string{"didn't take", "didn't let go", "capture off"}, "so it is off"},
		{"both", true, true, []string{"didn't take", "didn't let go", "could not be emptied", "capture off"}, "so it is off"},
	} {
		old := sysExec
		sysExec = func(_ time.Duration, _, name string, args ...string) (string, error) {
			switch {
			case name == launchctlPath && args[0] == "print" && tc.jobKept:
				return "", nil
			case name == launchctlPath && args[0] == "print":
				return gonePrint, errors.New("exit status 113")
			case name == pfctlPath && tc.flushFail:
				return "", errors.New("refused")
			}
			return "", nil
		}
		err := gaveUp(errors.New("capture didn't take"), "")
		for _, w := range tc.want {
			if err == nil || !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %v, want %q", tc.name, err, w)
			}
		}
		if err != nil && strings.Contains(err.Error(), tc.not) {
			t.Errorf("%s: %v, don't want %q", tc.name, err, tc.not)
		}
		sysExec = old
	}
}

// `capture off` doesn't call capture off while launchd keeps its job,
// which would load the rules again.
func TestCaptureOffJobKept(t *testing.T) {
	dir := t.TempDir()
	for i, p := range []*string{&captureTryPlist, &captureOnPlist, &captureStatePath, &captureStartsPath, &pfTokenPath} {
		old := *p
		*p = filepath.Join(dir, strconv.Itoa(i)+filepath.Base(old))
		t.Cleanup(func() { *p = old })
	}
	oldPoll := launchdPoll
	launchdPoll = time.Millisecond
	t.Cleanup(func() { launchdPoll = oldPoll })
	old := sysExec
	sysExec = func(_ time.Duration, _, name string, args ...string) (string, error) {
		if name == launchctlPath && args[0] == "bootout" {
			return "", errors.New("refused")
		}
		return "", nil // print: still there; pfctl: emptied
	}
	t.Cleanup(func() { sysExec = old })
	if err := captureOffDarwin(); err == nil || !strings.Contains(err.Error(), "didn't let go") {
		t.Errorf("off with the job kept: %v", err)
	}
	if err := os.WriteFile(captureStatePath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := captureOffCmd(nil); err == nil || !strings.Contains(err.Error(), "didn't let go") || strings.Contains(err.Error(), "daemon is stopped") {
		t.Errorf("capture off with the job kept: %v", err)
	}
	if _, err := os.Stat(captureStatePath); err != nil {
		t.Error("the state file went with the job still running: status says off")
	}
}

// A launchctl that hangs costs launchdUnload its wait once, by the clock,
// not once per poll: capture off then empties the rules in seconds.
func TestLaunchdUnloadHung(t *testing.T) {
	oldPoll := launchdPoll
	launchdPoll = time.Millisecond
	t.Cleanup(func() { launchdPoll = oldPoll })
	prints := 0
	old := sysExec
	sysExec = func(_ time.Duration, _, _ string, args ...string) (string, error) {
		if args[0] == "print" {
			prints++
			time.Sleep(20 * time.Millisecond) // a print that times out, scaled down
		}
		return "", errors.New("launchctl print: timed out after 10s")
	}
	t.Cleanup(func() { sysExec = old })
	if launchdUnload() {
		t.Error("a launchctl that hangs let go of the job")
	}
	if prints > 20 {
		t.Errorf("%d prints: the wait counts polls, not time", prints)
	}
}

// The supervisor's own files are not worth stopping capture for (that
// sends traffic direct), but a write that fails says so in the log, with
// what it costs: once while it keeps failing.
func TestSupervisorFileWriteErrors(t *testing.T) {
	gone := filepath.Join(t.TempDir(), "gone", "file") // its folder doesn't exist
	for _, p := range []*string{&captureStatePath, &captureStartsPath} {
		old := *p
		*p = gone
		t.Cleanup(func() { *p = old })
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	s := &supervisor{log: log}
	s.writeState()
	s.writeState()
	if n := strings.Count(buf.String(), "capture status"); n != 1 {
		t.Errorf("state write failing twice logged %d times, want once: %s", n, buf.String())
	}
	// A good write ends the stretch: the next failure is logged again.
	captureStatePath = filepath.Join(t.TempDir(), "state.json")
	s.writeState()
	captureStatePath = gone
	s.writeState()
	if n := strings.Count(buf.String(), "capture status"); n != 2 {
		t.Errorf("a failure after a good write logged %d times in all, want twice: %s", n, buf.String())
	}
	buf.Reset()
	if tooManyStarts(log) {
		t.Error("gave up on the first start")
	}
	if !strings.Contains(buf.String(), "start count") {
		t.Errorf("start count write failure not logged: %q", buf.String())
	}
}

// `on`, `try` and `confirm` wait for the daemon's state: one that never
// wrote it (it failed to start, or can't write) is named, not taken for
// one that gave no verdict.
func TestWaitProbedNoState(t *testing.T) {
	noExec(t)
	old := captureStatePath
	captureStatePath = filepath.Join(t.TempDir(), "gone", "state.json")
	t.Cleanup(func() { captureStatePath = old })
	if _, err := waitProbed(time.Second); err == nil || !strings.Contains(err.Error(), "wrote no state") {
		t.Errorf("waitProbed: %v, want it to say the daemon wrote no state", err)
	}
}

// startFakes points capture's files into a temp dir and shortens the
// waits; sysExec answers as launchd and pf would, each bootstrap writing
// *state (nothing when empty) as the daemon would, and pfctl failing
// while *flushFail.
func startFakes(t *testing.T) (state *string, flushFail *bool) {
	t.Helper()
	dir := t.TempDir()
	for i, p := range []*string{&captureTryPlist, &captureOnPlist, &captureStatePath, &captureStartsPath, &pfTokenPath} {
		old := *p
		*p = filepath.Join(dir, strconv.Itoa(i)+filepath.Base(old)) // the two plists share a name
		t.Cleanup(func() { *p = old })
	}
	oldPoll, oldWait, oldState := launchdPoll, stateWait, statePoll
	launchdPoll, stateWait, statePoll = time.Millisecond, 200*time.Millisecond, 5*time.Millisecond
	t.Cleanup(func() { launchdPoll, stateWait, statePoll = oldPoll, oldWait, oldState })
	state, flushFail = new(string), new(bool)
	old := sysExec
	sysExec = func(_ time.Duration, _, name string, args ...string) (string, error) {
		switch {
		case name == launchctlPath && args[0] == "print":
			return gonePrint, errors.New("exit status 113")
		case name == launchctlPath && args[0] == "bootstrap" && *state == "refused":
			return "", errors.New("exit status 5")
		case name == launchctlPath && args[0] == "bootstrap" && *state != "":
			if err := os.WriteFile(captureStatePath, []byte(*state), 0o644); err != nil {
				t.Fatal(err)
			}
		case name == pfctlPath && *flushFail:
			return "", errors.New("refused")
		}
		return "", nil
	}
	t.Cleanup(func() { sysExec = old })
	return state, flushFail
}

// staleState is a verdict left by an earlier run: on, try and confirm
// must wait for the new job's own.
const staleState = `{"pid":1,"v4":"captured","v6":"captured","probed":true}`

// Each way on and try give up after loading the job goes through
// gaveUp: "so it is off" only when the turn-off worked, else capture off.
// A trial loads its own plist, with its deadline; on loads the boot job.
func TestCaptureStartGivesUp(t *testing.T) {
	state, flushFail := startFakes(t)
	for _, tc := range []struct {
		name, state, want string
	}{
		{"job refused", "refused", "didn't start"},
		{"no state", "", "wrote no state"},
		{"no verdict", `{"pid":1,"v4":"checking","v6":"checking"}`, "no verdict"},
		{"pf off", `{"pid":1,"rules_lost":true}`, "pf is off"},
		{"no family taken", `{"pid":1,"v4":"direct","v6":"no-route","probed":true}`, "didn't take a test connection as dev"},
	} {
		for _, fail := range []bool{false, true} {
			try := !fail // each give-up for on and try, without twice the runs
			if err := os.WriteFile(captureStatePath, []byte(staleState), 0o644); err != nil {
				t.Fatal(err)
			}
			*state, *flushFail = tc.state, fail
			err := startDarwin(try, time.Minute, "dev")
			want, not := []string{tc.want, "so it is off"}, "capture off"
			if fail {
				want, not = []string{tc.want, "could not be emptied", "capture off"}, "so it is off"
			}
			for _, w := range want {
				if err == nil || !strings.Contains(err.Error(), w) {
					t.Errorf("%s, try %v: %v, want %q", tc.name, try, err, w)
				}
			}
			if err != nil && strings.Contains(err.Error(), not) {
				t.Errorf("%s, try %v: %v, don't want %q", tc.name, try, err, not)
			}
			for _, p := range []string{captureTryPlist, captureOnPlist} {
				if _, err := os.Stat(p); err == nil {
					t.Errorf("%s: %s stays after giving up", tc.name, filepath.Base(p))
				}
			}
		}
	}
	for _, try := range []bool{true, false} {
		job, other := captureOnPlist, captureTryPlist
		if try {
			job, other = other, job
		}
		if err := os.WriteFile(other, []byte("left over"), 0o644); err != nil {
			t.Fatal(err)
		}
		*state, *flushFail = `{"pid":1,"v4":"captured","v6":"direct","probed":true}`, false
		if err := startDarwin(try, time.Minute, "dev"); err != nil {
			t.Errorf("try %v with IPv4 captured: %v", try, err)
		}
		b, err := os.ReadFile(job)
		if err != nil || strings.Contains(string(b), "-until") != try {
			t.Errorf("try %v: %s %v, its deadline in it %v", try, filepath.Base(job), err, strings.Contains(string(b), "-until"))
		}
		if _, after, ok := strings.Cut(string(b), "<string>-until</string>\n    <string>"); ok {
			v, _, _ := strings.Cut(after, "<")
			until, _ := strconv.ParseInt(v, 10, 64)
			if want := time.Now().Add(time.Minute).Unix(); until < want-5 || until > want {
				t.Errorf("the trial's deadline is %d, want a minute from now (%d)", until, want)
			}
		} else if try {
			t.Errorf("no deadline argument found in the trial's plist: %s", b)
		}
		if _, err := os.Stat(other); err == nil {
			t.Errorf("try %v: the other job's plist stays", try)
		}
		os.Remove(job)
	}
}

// A confirm whose job loaded keeps capture only when the job that came
// up has no deadline and takes a family; otherwise it gives up truthfully
// (gaveUp), saying which. Either way the trial's job is gone from
// /Library/LaunchDaemons.
func TestCaptureConfirmAfterLoad(t *testing.T) {
	state, flushFail := startFakes(t)
	for _, tc := range []struct {
		name, state, want string
		fail              bool
	}{
		{"kept", `{"pid":1,"v4":"captured","v6":"direct","probed":true}`, "", false},
		{"the deadline came back", `{"pid":1,"v4":"captured","v6":"captured","probed":true,"until":1}`, "still has the trial's deadline", false},
		{"and the rules won't empty", `{"pid":1,"v4":"captured","v6":"captured","probed":true,"until":1}`, "still has the trial's deadline", true},
		{"no family taken", `{"pid":1,"v4":"direct","v6":"direct","probed":true}`, "no test connection came back", false},
		{"pf off", `{"pid":1,"rules_lost":true}`, "pf is off", false},
		{"no state from the new job", "", "wrote no state", false},
	} {
		if err := os.WriteFile(captureTryPlist, []byte("trial"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(captureStatePath, []byte(staleState), 0o644); err != nil {
			t.Fatal(err)
		}
		*state, *flushFail = tc.state, tc.fail
		err := captureConfirm()
		if _, serr := os.Stat(captureTryPlist); serr == nil {
			t.Errorf("%s: the trial's plist stays", tc.name)
		}
		if tc.want == "" {
			if _, serr := os.Stat(captureOnPlist); err != nil || serr != nil {
				t.Errorf("%s: %v, boot job %v", tc.name, err, serr)
			}
			continue
		}
		want, not := []string{tc.want, "so it is off"}, "capture off"
		if tc.fail {
			want, not = []string{tc.want, "capture off"}, "so it is off"
		}
		for _, w := range want {
			if err == nil || !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %v, want %q", tc.name, err, w)
			}
		}
		if err != nil && strings.Contains(err.Error(), not) {
			t.Errorf("%s: %v, don't want %q", tc.name, err, not)
		}
		if _, serr := os.Stat(captureOnPlist); serr == nil {
			t.Errorf("%s: the boot job stays after giving up", tc.name)
		}
	}
}

// A pf token the daemon can't save costs only a -9's cleanup: logged.
func TestSupervisorPFTokenWriteError(t *testing.T) {
	old := pfTokenPath
	t.Cleanup(func() { pfTokenPath = old })
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	pfTokenPath = filepath.Join(t.TempDir(), "gone", "pftoken")
	savePFToken(log, "1234")
	if !strings.Contains(buf.String(), "pf token file") {
		t.Errorf("a failed pf token write isn't logged: %q", buf.String())
	}
	buf.Reset()
	pfTokenPath = filepath.Join(t.TempDir(), "pftoken")
	savePFToken(log, "1234")
	if b, err := os.ReadFile(pfTokenPath); err != nil || string(b) != "1234\n" || buf.Len() != 0 {
		t.Errorf("saved %q (%v), logged %q", b, err, buf.String())
	}
}
