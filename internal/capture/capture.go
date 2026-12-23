// Package capture is host capture: every program of one user reaches
// the proxy without opting in. A firewall rule (capture_linux.go) redirects that user's TCP
// 443 toward non-local addresses into the catcher below, a second, small
// process under its own system user, so its own connections are outside
// the rule. It holds no secret, no CA key and no store.
//
// Per connection the catcher finds the address the client dialed, reads
// the TLS ClientHello and decides by SNI:
//
//   - a host the proxy binds (GET /capture/hosts): CONNECT to the user's
//     proxy with the hello replayed, which intercepts as for an opted-in
//     client. The proxy answers "pass" for its own upstream connections,
//     which are captured like anyone's (the proxy's side: app's
//     capture_proxy.go; what both speak: capture_wire.go).
//   - anything else (another host, no SNI, not TLS, a protocol where the
//     server speaks first): the original address, byte for byte. Never
//     the SNI's name: a lying SNI reroutes nothing.
//
// It fails open. Catcher gone: the rule goes with it (the kernel removes
// the table when its owner exits) and traffic is direct. Proxy gone:
// bound hosts go direct too (a placeholder leaves unswapped: a 401, no
// leak) and an alert event is raised.
//
// The proxy imports this package for the wire protocol and the
// catcher's identity (User, On, TokenHeader); capture imports nothing of
// the proxy's. Run takes the one thing it reads from the proxy's side, a
// user's proxy address, as a function. The catcher's constructor and
// methods are exported for app's tests too, which run it in front of a
// real proxy (app's capture_test.go).
package capture

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/tunnel"
)

// Config is /etc/secret-proxy/capture.json, written by `capture
// on` and read by the catcher. It holds no values.
type Config struct {
	UID     int      `json:"uid"`              // the one user whose traffic is captured
	Proxy   string   `json:"proxy"`            // that user's proxy, e.g. 127.0.0.1:3128
	Port    int      `json:"port"`             // the catcher's loopback port
	Exclude []string `json:"exclude,omitzero"` // CIDRs never captured, on top of the built-in local ranges
	// Include: CIDRs captured though they sit in the built-in local ranges
	// (a LAN or tailnet server); never loopback (captureNever), and an
	// Exclude inside one still wins.
	Include []string `json:"include,omitzero"`
	// OnProxyDown: "direct" (default) sends bound hosts to their original
	// address while the proxy is unreachable; "refuse" resets them.
	OnProxyDown string `json:"on_proxy_down,omitzero"`
	// Alert is a command run as AlertUser with SECRET_PROXY_EVENT set
	// (captureEvents) when capture stops protecting or recovers.
	Alert     []string `json:"alert,omitzero"`
	AlertUser string   `json:"alert_user,omitzero"`
}

// ensureDir755 makes dir (and missing parents) and sets its permission
// bits to 0755, whatever the umask said: sudo keeps the caller's, and a
// 077 one left /etc/secret-proxy 0700, so the catcher, under its own
// user, couldn't read its config. A directory left that way by an
// earlier run is fixed too, and so is one others could write. The sticky
// bit stays (/Library/PrivilegedHelperTools has it).
func ensureDir755(dir string) error {
	const mode = 0o755
	if err := os.MkdirAll(dir, mode); err != nil { //nolint:gosec // G301: system folders others read: the catcher its config, launchd the helper
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s: not a directory (a symlink?); remove it and try again", dir)
	}
	if fi.Mode().Perm() == mode && fi.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0 {
		return nil
	}
	return os.Chmod(dir, fi.Mode()&os.ModeSticky|mode)
}

// checkConfigDir: the catcher's config folder is root's alone, so
// nobody else can rewrite the config the catcher trusts at every start.
// Every step from / down to dir is a folder or a link that belongs to
// root, folders writable by root only; a link's target is held to the
// same rule, links within it too (macOS's /etc is a link to
// private/etc). Only root can make a folder in /etc, so anything else
// means an earlier mistake or worse: refuse, and say how to put it right.
func checkConfigDir(dir string) error {
	return checkRootPath(dir, 0)
}

// preCheckConfigDir runs checkConfigDir on a config folder that is
// already there, before capture installs anything.
func preCheckConfigDir() error {
	dir := filepath.Dir(captureConfigPath)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return checkConfigDir(dir)
}

func checkRootPath(dir string, depth int) error {
	if depth > 8 {
		return fmt.Errorf("%s: too many links on the way", dir)
	}
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		owner, _ := files.Owner(fi)
		link := fi.Mode()&os.ModeSymlink != 0
		if owner != 0 || !link && (!fi.IsDir() || fi.Mode().Perm()&0o022 != 0) {
			return fmt.Errorf("%s (owner uid %d, mode %v): capture's config must sit where only root can write, or another user could rewrite what the catcher trusts. Check who made it, then: sudo chown -h root %s && sudo chmod go-w %s, and run this again", p, owner, fi.Mode(), p, p)
		}
		if link {
			to, err := os.Readlink(p)
			if err != nil {
				return err
			}
			if !filepath.IsAbs(to) {
				to = filepath.Join(filepath.Dir(p), to)
			}
			if err := checkRootPath(to, depth+1); err != nil {
				return err
			}
		}
		if p == "/" || p == "." {
			return nil
		}
	}
}

const (
	captureConfigPath = "/etc/secret-proxy/capture.json"
	// captureAlertConfigPath is the same config with the alert command,
	// for root's eyes only (hooks carry webhook URLs and tokens). The
	// catcher never reads it.
	captureAlertConfigPath = "/etc/secret-proxy/capture-alert.json"
	captureDefaultPort     = 3129
	// ProbeSNI is answered by the catcher itself, with ProbeReply:
	// `capture on` dials a documentation address with it to prove the
	// redirect works, with no third party involved.
	ProbeSNI = "probe.secret-proxy-capture.invalid"
	// ProbeReply is the catcher's answer to ProbeSNI.
	ProbeReply = "secret-proxy-capture ok\n"
)

// The alert events. File names in the spool and SECRET_PROXY_EVENT take
// only these: nothing a client chose ever reaches the hook.
const (
	EventProxyDown = "proxy-down" // bound hosts are going out unswapped (or refused)
	EventProxyUp   = "proxy-up"
	eventStopped   = "stopped" // the catcher died; systemd restarts it
	eventGaveUp    = "gave-up" // crash loop: capture is off until someone looks
)

var captureEvents = []string{EventProxyDown, EventProxyUp, eventStopped, eventGaveUp}

// writeConfigs writes cfg where root and the catcher read it: the alert
// command only in root's file; the catcher's copy, which anyone may read,
// goes without.
func writeConfigs(cfg *Config) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := files.WriteAtomic(captureAlertConfigPath, b, 0o600); err != nil {
		return err
	}
	public := *cfg
	public.Alert, public.AlertUser = nil, ""
	if b, err = json.MarshalIndent(&public, "", "  "); err != nil {
		return err
	}
	return files.WriteAtomic(captureConfigPath, b, 0o644)
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: capture's config, at a path capture itself sets; its owner and mode are checked next
	if err != nil {
		return nil, err
	}
	// Root runs the alert command this file names: it must be a file only
	// root (or whoever runs this) can write.
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if owner, ok := files.Owner(fi); fi.Mode().Perm()&0o022 != 0 || ok && owner != 0 && owner != os.Geteuid() {
		return nil, fmt.Errorf("%s: must belong to root and be writable by nobody else (mode 644)", path)
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: data after the JSON object", path)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Validate checks c and fills in its defaults.
func (c *Config) Validate() error {
	// Never root or a system account: their traffic (package manager,
	// resolver, VPN daemon) is what gets a broken host back on its feet.
	if c.UID < captureMinUID || c.UID == 65534 || int64(c.UID) >= 1<<32-1 {
		return fmt.Errorf("uid %d: capture takes one regular user (%d and up)", c.UID, captureMinUID)
	}
	if c.Port == 0 {
		c.Port = captureDefaultPort
	}
	if c.Port < 1024 || c.Port > 65535 {
		return fmt.Errorf("port %d: 1024-65535", c.Port)
	}
	ap, err := netip.ParseAddrPort(c.Proxy)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return errors.New("the proxy address (-proxy, else your config's listen) must be a loopback address and port, like 127.0.0.1:3128")
	}
	if int(ap.Port()) == c.Port {
		return fmt.Errorf("port %d is the proxy's: the catcher needs its own", c.Port)
	}
	for _, e := range c.Exclude {
		if p, err := netip.ParsePrefix(e); err != nil || p.Bits() == 0 {
			return errors.New("-exclude takes CIDRs, like 203.0.113.0/24 (and not everything: that is `capture off`)")
		}
	}
	for _, e := range c.Include {
		p, err := netip.ParsePrefix(e)
		if err != nil || p.Addr().Is4In6() {
			return errors.New("-include takes CIDRs, like 10.20.0.0/16 or fd00:1::/64 (an IPv4 range as IPv4)")
		}
		if slices.ContainsFunc(captureNever, func(n netip.Prefix) bool { return n.Overlaps(p) }) {
			return fmt.Errorf("-include %s reaches loopback, 0.0.0.0/8, multicast, reserved or IPv6 link-local addresses, which capture never takes: the proxy and the catcher live on loopback, and the catcher keeps no zone to dial a link-local address back", p)
		}
	}
	switch c.OnProxyDown {
	case "":
		c.OnProxyDown = "direct"
	case "direct", "refuse":
	default:
		return errors.New("-on-proxy-down takes direct or refuse")
	}
	if len(c.Alert) > 0 {
		// A name, so "0" can't stand for root; the uid is checked again
		// when the command runs.
		if c.Alert[0] == "" || c.AlertUser == "" || c.AlertUser == "root" || c.AlertUser[0] >= '0' && c.AlertUser[0] <= '9' {
			return errors.New("alert needs a command and alert_user, a user name, never root")
		}
	}
	return nil
}

// onArgs is what `capture on|try`'s command line asks for.
type onArgs struct {
	cfg   *Config // no UID yet; what wasn't given comes from the last run (keepPrevious)
	alert string  // the -alert command, for sh -c
	set   map[string]bool
	wait  time.Duration // try's, before it reverts
}

// parseOn reads `capture on|try`'s flags and try's one duration.
func parseOn(try bool, args []string) (onArgs, error) {
	name := "on"
	if try {
		name = "try"
	}
	fs := flag.NewFlagSet("capture "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	a := onArgs{cfg: &Config{}, set: map[string]bool{}, wait: 5 * time.Minute}
	fs.StringVar(&a.alert, "alert", "", "")
	fs.StringVar(&a.cfg.Proxy, "proxy", "", "")
	fs.StringVar(&a.cfg.OnProxyDown, "on-proxy-down", "", "")
	fs.Func("exclude", "", func(s string) error { a.cfg.Exclude = append(a.cfg.Exclude, cli.SplitList(s)...); return nil })
	fs.Func("include", "", func(s string) error { a.cfg.Include = append(a.cfg.Include, cli.SplitList(s)...); return nil })
	pos, err := cli.ParseArgs(fs, args)
	if err != nil || len(pos) > 1 || len(pos) == 1 && !try {
		// Never quoted: a key can land where a flag goes.
		return a, cli.UsageError{Cmd: "capture", Msg: "capture on and try take -alert, -on-proxy-down, -exclude, -include and -proxy; try also one duration (try 10m)"}
	}
	fs.Visit(func(f *flag.Flag) { a.set[f.Name] = true })
	if len(pos) == 1 {
		if a.wait, err = time.ParseDuration(pos[0]); err != nil || a.wait < 10*time.Second || a.wait > 24*time.Hour {
			return a, errors.New("try takes how long to wait for 'capture confirm': 10s to 24h, like 5m")
		}
	}
	return a, nil
}

// keepPrevious fills in what this run of `capture on` didn't set (set
// holds the flags given) from prev, the last run's config for the same
// user, and says what it kept besides the proxy: a flag given now wins,
// and an empty one clears.
func keepPrevious(cfg, prev *Config, set map[string]bool) (kept []string) {
	if !set["proxy"] {
		cfg.Proxy = prev.Proxy
	}
	if !set["exclude"] && len(prev.Exclude) > 0 {
		cfg.Exclude, kept = prev.Exclude, append(kept, "-exclude "+strings.Join(prev.Exclude, ","))
	}
	if !set["include"] && len(prev.Include) > 0 {
		cfg.Include, kept = prev.Include, append(kept, "-include "+strings.Join(prev.Include, ","))
	}
	if !set["on-proxy-down"] && prev.OnProxyDown != "" && prev.OnProxyDown != "direct" {
		cfg.OnProxyDown, kept = prev.OnProxyDown, append(kept, "-on-proxy-down "+prev.OnProxyDown)
	}
	if !set["alert"] && len(prev.Alert) > 0 {
		cfg.Alert, cfg.AlertUser, kept = prev.Alert, prev.AlertUser, append(kept, "-alert (the command set before)")
	}
	return kept
}

// splitIncludes parts cfg.Include into the ranges that open a built-in
// local one and the rest, for which -include changes nothing: capture
// takes them anyway (unless an -exclude says otherwise). The LAN's IPv6
// prefix is known only where the rules load, so an IPv6 range in the rest
// may still be it.
func splitIncludes(cfg *Config) (opens, already []string) {
	for _, e := range cfg.Include {
		p, err := netip.ParsePrefix(e)
		if err == nil && localOverlap(p) {
			opens = append(opens, e)
		} else {
			already = append(already, e)
		}
	}
	return opens, already
}

// localOverlap: p overlaps a built-in local range.
func localOverlap(p netip.Prefix) bool {
	for _, s := range append(slices.Clone(captureLocal4), captureLocal6...) {
		if netip.MustParsePrefix(s).Overlaps(p) {
			return true
		}
	}
	return false
}

// alreadyNote says -include changes nothing for these ranges.
func alreadyNote(already []string) string {
	note := ": -include changes nothing for it, it is not a local range"
	if len(already) > 1 {
		note = ": -include changes nothing for them, they are not local ranges"
	}
	if slices.ContainsFunc(already, func(e string) bool { return strings.Contains(e, ":") }) {
		note += " (unless one is the LAN's own IPv6 prefix)"
	}
	return strings.Join(already, ", ") + note
}

// includeWarning is what a start with -include says on stderr, or "".
func includeWarning(cfg *Config) string {
	opens, already := splitIncludes(cfg)
	var lines []string
	if len(opens) > 0 {
		lines = append(lines, fmt.Sprintf("warning: -include %s: your programs reach these ranges through the catcher, like the internet (a bound host there gets the swap, everything else passes through untouched)", strings.Join(opens, ", ")))
	}
	if len(already) > 0 {
		lines = append(lines, alreadyNote(already))
	}
	return strings.Join(lines, "\n")
}

// includeStatus is `capture status`'s lines on cfg.Include; where
// qualifies what is captured (macOS: IPv6 only by the default route).
func includeStatus(cfg *Config, where string) []string {
	opens, already := splitIncludes(cfg)
	var lines []string
	if len(opens) > 0 {
		lines = append(lines, fmt.Sprintf("  also captures (-include)%s: %s", where, strings.Join(opens, ", ")))
	}
	if len(already) > 0 {
		lines = append(lines, "  "+alreadyNote(already))
	}
	return lines
}

// Stats is what the catcher counts, and what it answers to a
// connection made straight to its port (`capture status`).
type Stats struct {
	Captured    int64 `json:"captured"`    // connections redirected in
	Passthrough int64 `json:"passthrough"` // sent to their original address untouched
	Intercepted int64 `json:"intercepted"` // handed to the proxy
	OwnPassed   int64 `json:"own_passed"`  // the proxy's own, handed back
	Fallback    int64 `json:"fallback"`    // bound, but the proxy was unreachable: direct
	Refused     int64 `json:"refused"`     // bound, proxy unreachable, on_proxy_down=refuse
	Failed      int64 `json:"failed"`      // the original address couldn't be reached
	Probes      int64 `json:"probes"`
	Open        int64 `json:"open"`
	ProxyUp     bool  `json:"proxy_up"`
	V6          bool  `json:"v6"`    // IPv6 is captured too
	Hosts       int   `json:"hosts"` // bound host patterns known
	UID         int   `json:"uid"`
}

// Catcher serves redirected connections.
type Catcher struct {
	cfg *Config
	log *slog.Logger

	opts      Options // as NewCatcher completed them
	checkMu   sync.Mutex
	checkedAt time.Time
	checkErr  error
	v6        bool // an IPv6 listener is up

	mu       sync.Mutex
	hosts    []string // nil until the proxy answered once
	gotHosts bool
	downAt   time.Time // zero: the proxy answered last time it was asked

	captured, passthrough, intercepted, ownPassed atomic.Int64
	fallback, refused, failed, probes, open       atomic.Int64
}

// Options is what the catcher's OS sets up for it (capture_linux.go,
// capture_darwin.go), and what a test replaces. A zero field takes the
// default NewCatcher gives it.
type Options struct {
	// OrigDst is the address a redirected connection's client dialed;
	// Dial reaches it.
	OrigDst func(c net.Conn) (netip.AddrPort, error)
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	// Event raises an alert event (captureEvents).
	Event func(name string)
	// Token vouches for the catcher on its CONNECTs (macOS: the proxy
	// checks it in app's peer.go).
	Token string
	// ConnCheck, when set, vets the other end of one dialed connection
	// (local, the catcher's end; remote, the proxy's address) before a
	// byte goes into it: the socket there belongs to the captured user.
	// ProxyCheck can't stand in for it: its answer is up to 250 ms old
	// and describes the port, not the socket this Dial reached, and a
	// port can change hands in between (a proxy restart). The
	// token goes only where ConnCheck said yes.
	ConnCheck func(local, remote netip.AddrPort) error
	// ProxyCheck, when set, vets whoever listens on the proxy's port
	// before anything is asked of it or sent to it (capture_linux.go).
	ProxyCheck func() error

	// PeekWait: how long the client may stay silent before the catcher
	// connects to the server anyway (a protocol where the server speaks
	// first). ProxyWait: how long connections to bound hosts wait for a
	// proxy that just stopped answering (a restart) before falling back.
	PeekWait, ProxyWait time.Duration
	// AlertAfter: how long the proxy must stay unreachable before an
	// alert. BootGrace: how long after start the catcher tolerates never
	// having seen it (at boot it starts before the user's proxy does).
	AlertAfter, BootGrace time.Duration

	// StartHosts, when set, is the bound-host list to start from, as if
	// the proxy had answered it; nil waits for the proxy's first answer.
	StartHosts []string
}

// NewCatcher is a catcher for cfg's user, set up by o.
func NewCatcher(cfg *Config, log *slog.Logger, o Options) *Catcher {
	if o.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
		o.Dial = d.DialContext
	}
	if o.Event == nil {
		o.Event = func(string) {}
	}
	o.PeekWait = cmp.Or(o.PeekWait, 300*time.Millisecond)
	o.ProxyWait = cmp.Or(o.ProxyWait, 3*time.Second)
	o.AlertAfter = cmp.Or(o.AlertAfter, 10*time.Second)
	o.BootGrace = cmp.Or(o.BootGrace, 2*time.Minute)
	hosts := o.StartHosts
	o.StartHosts = nil
	return &Catcher{cfg: cfg, log: log, opts: o, hosts: hosts, gotHosts: hosts != nil}
}

// Stats is what the catcher counted so far, and whether the proxy answers.
func (ct *Catcher) Stats() Stats {
	ct.mu.Lock()
	up, n := ct.gotHosts && ct.downAt.IsZero(), len(ct.hosts)
	ct.mu.Unlock()
	return Stats{
		Captured: ct.captured.Load(), Passthrough: ct.passthrough.Load(), Intercepted: ct.intercepted.Load(),
		OwnPassed: ct.ownPassed.Load(), Fallback: ct.fallback.Load(), Refused: ct.refused.Load(),
		Failed: ct.failed.Load(), Probes: ct.probes.Load(), Open: ct.open.Load(),
		ProxyUp: up, Hosts: n, UID: ct.cfg.UID, V6: ct.v6,
	}
}

// Serve accepts on ln until it closes.
func (ct *Catcher) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Out of descriptors, mostly. Dying would drop every open
			// connection; wait for some to close. A catcher that never
			// accepts again stops feeding the watchdog.
			ct.log.Warn("accept failed", "err", err.Error())
			time.Sleep(200 * time.Millisecond)
			continue
		}
		go func() {
			// One connection's bug must not take down every other one.
			defer func() {
				if r := recover(); r != nil {
					ct.log.Error("connection handler panicked", "panic", fmt.Sprint(r))
					c.Close()
				}
			}()
			ct.handle(c)
		}()
	}
}

// Wants reports whether sni:port is a host the proxy intercepts for
// capture.
func (ct *Catcher) Wants(sni string, port uint16) bool {
	if sni == "" || !hostname.Valid(sni) {
		return false
	}
	ct.mu.Lock()
	defer ct.mu.Unlock()
	p := strconv.Itoa(int(port))
	for _, h := range ct.hosts {
		if hostname.Match(h, sni, p) {
			return true
		}
	}
	return false
}

func (ct *Catcher) handle(c net.Conn) {
	dst, err := ct.opts.OrigDst(c)
	if errors.Is(err, errProbeConn) {
		// The include probe (macOS): it sends nothing until this answer,
		// so a probe that wasn't redirected gives a real host there no
		// data, and the catcher never dials it.
		ct.captured.Add(1)
		ct.probes.Add(1)
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second)) // best effort: it fails only on a closed conn, and so does the write
		_, _ = io.WriteString(c, ProbeReply)                    // best effort: the probe's own read reports a missing reply
		c.Close()
		return
	}
	if errors.Is(err, errOrigDstUnknown) {
		// Redirected, but where to is unknown (macOS: the supervisor that
		// answers couldn't): a reset, never a guess and never the counters.
		ct.failed.Add(1)
		reset(c)
		return
	}
	local, _ := c.LocalAddr().(*net.TCPAddr)
	if err != nil || !dst.IsValid() || dst.Addr().IsLoopback() || local != nil && dst == UnmapAddrPort(local.AddrPort()) {
		// Nothing redirected this one: someone dialed the port. Answer
		// the counters (status, the watchdog) and never dial anywhere:
		// forwarding it could only come back here.
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second)) // best effort: it fails only on a closed conn, and so does the write
		if b, err := json.Marshal(ct.Stats()); err == nil {
			_, _ = c.Write(append(b, '\n')) // best effort: Status's own read reports a missing answer
		}
		c.Close()
		return
	}
	ct.captured.Add(1)
	ct.open.Add(1)
	defer ct.open.Add(-1)

	p := ct.peek(c, dst)
	switch {
	case p.sni == ProbeSNI:
		ct.probes.Add(1)
		p.closeUpstream()
		_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second)) // best effort: it fails only on a closed conn, and so does the write
		_, _ = io.WriteString(c, ProbeReply)                    // best effort: the probe's own read reports a missing reply
		c.Close()
	case p.upstream == nil && ct.Wants(p.sni, dst.Port()):
		ct.intercept(c, dst, p)
	default:
		ct.pass(c, dst, p)
	}
}

// errProbeConn: a redirected connection that is the include probe's
// (macOS): answered at once with ProbeReply, never dialed.
var errProbeConn = errors.New("the include probe's connection")

// errOrigDstUnknown: a redirected connection whose destination can't be
// learned, or mustn't be dialed (this host's own address: a loop).
var errOrigDstUnknown = errors.New("original destination unknown")

// UnmapAddrPort is ap with an IPv4-mapped address unmapped and no zone,
// the form the kernel tables and the proxy compare.
func UnmapAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
}

// peeked is what the catcher learned before choosing a path.
type peeked struct {
	sni   string
	first []byte // every byte read from the client so far
	// upstream is set when the server was dialed before the client spoke;
	// upFirst is what it said. Then the choice is made: pass through.
	upstream net.Conn
	upFirst  []byte
}

func (p *peeked) closeUpstream() {
	if p.upstream != nil {
		p.upstream.Close()
		p.upstream = nil
	}
}

// peek reads the client's ClientHello. A client that stays silent may be
// waiting for the server (SMTP, SSH on 443), so after peekWait the
// catcher connects to the original address and relays what the server
// says, while it keeps reading the client: a hello that arrives before
// the server spoke is still judged by its SNI, so a slow client of a
// bound host is intercepted all the same.
func (ct *Catcher) peek(c net.Conn, dst netip.AddrPort) peeked {
	type hello struct {
		sni  string
		data []byte
	}
	helloCh := make(chan hello, 1)
	go func() {
		// No deadline: how long a client takes to speak decides nothing.
		// The server speaking, or either side closing, ends the wait.
		// One byte tells a TLS record from anything else: a short opener
		// of another protocol is passed on at once, not held for the
		// five bytes of a record header that will never come.
		first := make([]byte, 1)
		if n, _ := c.Read(first); n == 0 {
			helloCh <- hello{}
			return
		} else if first[0] != 0x16 {
			helloCh <- hello{data: first}
			return
		}
		sni, data, _ := tunnel.ReadHello(io.MultiReader(bytes.NewReader(first), c))
		helloCh <- hello{hostname.Norm(sni), data}
	}()
	wait := time.NewTimer(ct.opts.PeekWait)
	defer wait.Stop()
	select {
	case h := <-helloCh:
		return peeked{sni: h.sni, first: h.data}
	case <-wait.C:
	}
	// The client is silent. See what the server says; a hello that
	// arrives while the server is still being reached doesn't wait for it.
	type dialed struct {
		c   net.Conn
		err error
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialCh := make(chan dialed, 1)
	go func() {
		up, err := ct.opts.Dial(ctx, "tcp", dst.String())
		dialCh <- dialed{up, err}
	}()
	var up net.Conn
	select {
	case h := <-helloCh:
		cancel()
		go func() {
			if d := <-dialCh; d.c != nil {
				d.c.Close()
			}
		}()
		return peeked{sni: h.sni, first: h.data}
	case d := <-dialCh:
		if d.err != nil {
			// Unreachable, and the client still silent: give it a bounded
			// while to say who it wanted (a bound host goes by name through
			// the proxy); pass() dials again and reports the failure.
			stopRead(c, time.Now().Add(10*time.Second))
			h := <-helloCh
			_ = c.SetReadDeadline(time.Time{}) // best effort: it fails only on a closed conn, whose reads fail anyway
			return peeked{sni: h.sni, first: h.data}
		}
		up = d.c
	}
	type said struct{ data []byte }
	upCh := make(chan said, 1)
	go func() {
		buf := make([]byte, 16<<10)
		n, _ := up.Read(buf)
		upCh <- said{buf[:n]}
	}()
	select {
	case h := <-helloCh:
		// The client spoke first after all. Stop the read on the server
		// side; what it said in the same instant goes to the client.
		if stopRead(up, time.Now()) {
			// Closed to end the read: no use to pass(), which dials again
			// if the hello says pass.
			<-upCh
			return peeked{sni: h.sni, first: h.data}
		}
		s := <-upCh
		_ = up.SetReadDeadline(time.Time{}) // best effort: it fails only on a closed conn, whose reads fail anyway
		if len(s.data) == 0 && ct.Wants(h.sni, dst.Port()) {
			up.Close() // nothing was exchanged with it
			return peeked{sni: h.sni, first: h.data}
		}
		return peeked{sni: h.sni, first: h.data, upstream: up, upFirst: s.data}
	case s := <-upCh:
		// The server spoke (or hung up) first: this isn't a TLS client
		// waiting to be read. Stop the hello read, keep its bytes.
		stopRead(c, time.Now())
		h := <-helloCh
		_ = c.SetReadDeadline(time.Time{}) // best effort: it fails only on a closed conn, whose reads fail anyway
		return peeked{first: h.data, upstream: up, upFirst: s.data}
	}
}

// stopRead sets c's read deadline to t, so a read another goroutine is
// blocked in on c ends by then. If c won't take one it is closed instead,
// which ends that read too: the caller waits for it, and otherwise the
// peer (the client, or the server it dialed) would decide how long.
// closed says it did that, and c is of no further use.
func stopRead(c net.Conn, t time.Time) (closed bool) {
	if err := c.SetReadDeadline(t); err != nil {
		c.Close()
		return true
	}
	return false
}

// pass sends the connection to the address its client dialed.
func (ct *Catcher) pass(c net.Conn, dst netip.AddrPort, p peeked) {
	up := p.upstream
	if up == nil {
		var err error
		if up, err = ct.opts.Dial(context.Background(), "tcp", dst.String()); err != nil {
			ct.failed.Add(1)
			reset(c)
			return
		}
	}
	ct.passthrough.Add(1)
	if len(p.first) > 0 {
		if _, err := up.Write(p.first); err != nil {
			c.Close()
			up.Close()
			return
		}
	}
	if len(p.upFirst) > 0 {
		if _, err := c.Write(p.upFirst); err != nil {
			c.Close()
			up.Close()
			return
		}
	}
	tunnel.Copy(c, up, 0)
}

// reset closes c so its client sees a reset, as for a refused connection,
// not a clean end of stream.
func reset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0) // best effort: it fails only on a closed conn; the client sees the connection end either way
	}
	c.Close()
}

// errProxyPass: the proxy handed the connection back.
var errProxyPass = errors.New("proxy passed")

// intercept hands a connection to a bound host to the proxy, or passes
// it through when the proxy says so or can't be reached.
func (ct *Catcher) intercept(c net.Conn, dst netip.AddrPort, p peeked) {
	src := ""
	if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		src = UnmapAddrPort(ta.AddrPort()).String()
	}
	pc, err := ct.toProxy(net.JoinHostPort(p.sni, strconv.Itoa(int(dst.Port()))), src)
	switch {
	case err == nil:
		ct.intercepted.Add(1)
		if _, err := pc.Write(p.first); err != nil {
			c.Close()
			pc.Close()
			return
		}
		tunnel.Copy(c, pc, 0)
	case errors.Is(err, errProxyPass):
		ct.ownPassed.Add(1)
		ct.pass(c, dst, p)
	case errors.Is(err, errProxyRefused):
		// Not an outage: the client gets what it would without capture.
		ct.log.Warn("the proxy refused a captured connection: passed through", "err", err.Error())
		ct.pass(c, dst, p)
	case ct.cfg.OnProxyDown == "refuse":
		ct.refused.Add(1)
		reset(c)
	default:
		ct.fallback.Add(1)
		ct.pass(c, dst, p)
	}
}

// errProxyRefused: the proxy is there and said no to this connection.
var errProxyRefused = errors.New("proxy refused")

// toProxy opens the proxy's CONNECT for a captured connection. While the
// proxy doesn't answer it retries, for proxyWait at most and never past
// proxyWait from the first failure anyone saw: a restart costs its
// connections a pause, and once the proxy is known down nobody waits or
// even dials. Any HTTP answer is final: the proxy is there.
func (ct *Catcher) toProxy(target, src string) (net.Conn, error) {
	start := time.Now()
	for {
		ct.mu.Lock()
		down := ct.downAt
		ct.mu.Unlock()
		if !down.IsZero() && time.Since(down) >= ct.opts.ProxyWait {
			return nil, errors.New("proxy known down")
		}
		until := start.Add(ct.opts.ProxyWait)
		if !down.IsZero() && down.Add(ct.opts.ProxyWait).Before(until) {
			until = down.Add(ct.opts.ProxyWait)
		}
		// Never a byte to a port someone else holds: checkProxy turns
		// away a port known to be someone else's without a dial, and
		// connectProxy vets the very connection it made.
		var pc net.Conn
		err := ct.checkProxy()
		if err == nil {
			pc, err = ct.connectProxy(target, src, until)
		}
		if err == nil || errors.Is(err, errProxyPass) || errors.Is(err, errProxyRefused) {
			ct.mu.Lock()
			ct.downAt = time.Time{} // it answered
			ct.mu.Unlock()
			return pc, err
		}
		ct.mu.Lock()
		if ct.downAt.IsZero() {
			// Down since this call began, as far as anyone can tell: the
			// next connection doesn't pay the same wait again. watchProxy
			// says when it is back.
			ct.downAt = start
		}
		ct.mu.Unlock()
		left := time.Until(until)
		if left <= 0 {
			return nil, err
		}
		time.Sleep(min(100*time.Millisecond, left))
	}
}

// checkProxy is proxyCheck, asked at most every 250 ms.
func (ct *Catcher) checkProxy() error {
	if ct.opts.ProxyCheck == nil {
		return nil
	}
	ct.checkMu.Lock()
	defer ct.checkMu.Unlock()
	if time.Since(ct.checkedAt) >= 250*time.Millisecond {
		ct.checkErr, ct.checkedAt = ct.opts.ProxyCheck(), time.Now()
	}
	return ct.checkErr
}

// connectProxy makes one attempt, over by until (give or take a moment).
func (ct *Catcher) connectProxy(target, src string, until time.Time) (net.Conn, error) {
	if time.Until(until) < 200*time.Millisecond {
		until = time.Now().Add(200 * time.Millisecond)
	}
	d := net.Dialer{Deadline: until}
	pc, err := d.Dial("tcp", ct.cfg.Proxy)
	if err != nil {
		return nil, err
	}
	if err := pc.SetDeadline(until); err != nil {
		// Failing is right here, unlike the clear after the 200: nothing
		// has gone to the proxy yet, and without the deadline a proxy that
		// never answers holds this attempt for good. Failed like a dial:
		// toProxy retries or gives up.
		pc.Close()
		return nil, err
	}
	if err := ct.vetProxyConn(pc); err != nil {
		pc.Close()
		return nil, err
	}
	tok := ""
	if ct.opts.Token != "" {
		tok = TokenHeader + ": " + ct.opts.Token + "\r\n"
	}
	fmt.Fprintf(pc, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s: src=%s\r\n%s\r\n", target, target, Header, src, tok)
	br := bufio.NewReader(pc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect}) //nolint:bodyclose // a CONNECT answer: on 200 what follows is the tunnel, which nothing may read here; every other path closes pc
	if err != nil {
		pc.Close()
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusMisdirectedRequest && resp.Header.Get(Header) == Pass:
		pc.Close()
		return nil, errProxyPass
	case resp.StatusCode != http.StatusOK || br.Buffered() > 0:
		// It answered, so it is there, and it won't take this one (a
		// target it rejects, or it is not a proxy that knows capture).
		pc.Close()
		return nil, fmt.Errorf("%w: status %d", errProxyRefused, resp.StatusCode)
	}
	// Best effort, and never an error: the proxy said 200, and an error
	// here would read as the proxy down, which can pass the connection
	// direct. It fails only on a closed pc, so intercept's first write
	// fails and the client is closed.
	_ = pc.SetDeadline(time.Time{})
	return pc, nil
}

// vetProxyConn is connCheck for pc, asked afresh for every connection.
// A token with nothing to vet where it goes stays home.
func (ct *Catcher) vetProxyConn(pc net.Conn) error {
	if ct.opts.ConnCheck == nil {
		if ct.opts.Token != "" {
			return errors.New("nothing vets the proxy's end of this connection, so the catcher's token isn't sent")
		}
		return nil
	}
	l, ok1 := pc.LocalAddr().(*net.TCPAddr)
	r, ok2 := pc.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return errors.New("the proxy connection has no TCP addresses")
	}
	return ct.opts.ConnCheck(UnmapAddrPort(l.AddrPort()), UnmapAddrPort(r.AddrPort()))
}

// WatchProxy keeps the bound-host list in step with the proxy and raises
// proxy-down/proxy-up. It returns when ctx ends.
func (ct *Catcher) WatchProxy(ctx context.Context) {
	start := time.Now()
	var failingSince time.Time
	alerted := false
	// The host list is vetted like a CONNECT: a newcomer on the port
	// could otherwise hand the catcher an empty list (a review finding).
	dialer := &net.Dialer{}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		Proxy: nil, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if ct.opts.ConnCheck != nil {
				if err := ct.vetProxyConn(c); err != nil {
					c.Close()
					return nil, err
				}
			}
			return c, nil
		},
	}}
	for {
		var hosts []string
		err := ct.checkProxy()
		if err == nil {
			hosts, err = FetchHosts(ctx, client, ct.cfg.Proxy)
		}
		ct.mu.Lock()
		seen := ct.gotHosts
		if err == nil {
			ct.hosts, ct.gotHosts, ct.downAt = hosts, true, time.Time{}
		} else if ct.downAt.IsZero() {
			ct.downAt = time.Now()
		}
		ct.mu.Unlock()
		switch {
		case err == nil:
			if alerted {
				ct.log.Info("proxy answers again")
				ct.opts.Event(EventProxyUp)
			}
			failingSince, alerted = time.Time{}, false
		case failingSince.IsZero():
			failingSince = time.Now()
			ct.log.Warn("proxy doesn't answer", "proxy", ct.cfg.Proxy, "err", err.Error())
		case !alerted && time.Since(failingSince) >= ct.opts.AlertAfter && (seen || time.Since(start) >= ct.opts.BootGrace):
			alerted = true
			ct.log.Error("proxy unreachable: connections to bound hosts leave unswapped", "proxy", ct.cfg.Proxy, "on_proxy_down", ct.cfg.OnProxyDown)
			ct.opts.Event(EventProxyDown)
		}
		wait := 2 * time.Second
		if err != nil {
			wait = 500 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// FetchHosts asks the proxy at proxy (host:port) for the host patterns
// capture should hand it (HostsPath).
func FetchHosts(ctx context.Context, client *http.Client, proxy string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+proxy+HostsPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: status %d (a secret-proxy too old for capture?)", HostsPath, resp.StatusCode)
	}
	var h HostList
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&h); err != nil {
		return nil, err
	}
	if h.V != Version {
		return nil, fmt.Errorf("%s: version %d, this catcher speaks %d (run `sudo secret-proxy capture on` again to update it)", HostsPath, h.V, Version)
	}
	if h.Hosts == nil {
		h.Hosts = []string{}
	}
	return h.Hosts, nil
}

// Status asks a catcher on port for its counters.
func Status(port int) (*Stats, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, err // without it, a catcher that never answers would hang status
	}
	var s Stats
	if err := json.NewDecoder(c).Decode(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

// captureUnknownCmd never quotes the subcommand: a key pasted after
// `capture` would come back on stderr, into an agent's transcript.
const captureUnknownCmd = "unknown capture command (not repeated here): use on, try, confirm, off or status; the details: secret-proxy capture help"
