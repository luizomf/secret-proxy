package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/tunnel"
)

// Sandbox is one confined client (a container with no network of its
// own). It reaches the proxy only through its own Unix socket, so the
// socket names it: identity never comes from what the client says.
// Everything it may reach is listed; the rest is refused.
type Sandbox struct {
	Name string `json:"name"`
	// Allow: "host", "*.suffix", "host:port" (port 443 when absent), or
	// "*" / "*:port" for any public host on that port. Tunnels must be
	// TLS whose SNI names the CONNECT host.
	Allow []string `json:"allow,omitzero"`
	// Internal: hosts allowed even when they resolve to an internal
	// address (loopback, private, link-local, CGNAT, this host's own).
	// Exact names or addresses only; nothing else lifts that floor.
	Internal []string `json:"internal,omitzero"`
	// Raw: host:port tunnels with no TLS check, for protocols that
	// aren't TLS from the first byte (SSH, SMTP).
	Raw []string `json:"raw,omitzero"`
	// Secrets: the secrets this sandbox may use, "NAME" or "VAR=NAME"
	// to hand NAME's placeholder over as VAR (GH_TOKEN=SITE_GH_TOKEN).
	// Their hosts are allowed too; any other secret's placeholder is
	// refused.
	Secrets []string `json:"secrets,omitzero"`
	// AccessLog: this sandbox's own log rotation, over the config's.
	AccessLog *LogRotation `json:"access_log,omitzero"`
	// Deny: refused before anything allows them, a granted secret's
	// hosts included. Like allow, but no port means every port.
	Deny []string `json:"deny,omitzero"`
	// Profile: a built-in (open, closed) or the config's own profile,
	// whose lists come first; the sandbox's own lists add to them.
	// Any list entry may be "@FILE" (see policy.go).
	Profile string `json:"profile,omitzero"`
	// MaxConns: the most connections it may hold open at once (default
	// sandboxConns); IdleMinutes: how long a tunnel of its may carry no
	// byte either way before it is closed (default sandboxIdle).
	MaxConns    int `json:"max_conns,omitzero"`
	IdleMinutes int `json:"idle_minutes,omitzero"`

	pol policy // the effective lists, built by validate
	// listErr: a list file it names is broken, so pol is empty. closed:
	// it is refused everything (sandbox returns nil for it), unless
	// carryPolicies gave it the running proxy's last good pol.
	listErr error
	closed  bool
}

// Bounds of a sandbox's limits (0 or absent: the defaults).
const (
	maxConnsLimit    = 4096
	idleMinutesLimit = 24 * 60
)

// idleUnit is IdleMinutes' unit, a minute: tests shrink it.
var idleUnit = time.Minute

// sandboxDirName holds a sandbox's socket and a copy of bundle.pem: the
// container mounts this directory (never the state dir: ca.key is there).
const (
	sandboxSocket = "proxy.sock"
	sandboxMount  = "/run/secret-proxy" // where the recipe mounts it
)

func (c *Config) validateSandboxes() error {
	profiles, err := c.validateProfiles()
	if err != nil {
		return err
	}
	// The files read, even on an error: the proxy watches them.
	r := newListReader(c.dir)
	defer func() { c.files, c.stamps = r.files, r.stamps }()
	// Every profile must load, used or not, so a broken one shows now. A
	// broken list file closes the sandboxes using it (below), not the
	// config: an unused profile's is only reported.
	for i, pr := range c.Profiles {
		if _, err := buildPolicy(&Sandbox{Profile: pr.Name}, profiles, r); errors.As(err, new(listFileError)) {
			c.Profiles[i].listErr = err
		} else if err != nil {
			return err
		}
	}
	names := map[string]bool{}
	for i := range c.Sandboxes {
		sb := &c.Sandboxes[i]
		if !cli.IsSandboxName(sb.Name) {
			return fmt.Errorf("sandbox %d: bad name %q (lowercase letters, digits, '-' and '_'; 1-40 chars; not \"host\")", i, sb.Name)
		}
		if names[sb.Name] {
			return fmt.Errorf("sandbox %s: duplicate name", sb.Name)
		}
		names[sb.Name] = true
		// A broken list file closes this sandbox alone: the proxy, the
		// host's clients and the other sandboxes go on. Anything else
		// wrong is the config's, which fails as a whole.
		pol, err := buildPolicy(sb, profiles, r)
		switch {
		case errors.As(err, new(listFileError)):
			sb.listErr, sb.closed = err, true
		case err != nil:
			return fmt.Errorf("sandbox %s: %w", sb.Name, err)
		default:
			sb.pol = pol
		}
		if err := sb.AccessLog.validate("sandbox " + sb.Name + ": "); err != nil {
			return err
		}
		if err := sb.validateLimits(); err != nil {
			return err
		}
		vars := map[string]bool{}
		for _, g := range sb.Secrets {
			v, name := grantParts(g)
			if c.secret(name) == nil {
				return fmt.Errorf("sandbox %s: secret %s is not in the config", sb.Name, name)
			}
			if !isIdentifier(v) || reservedNames[v] || vars[v] {
				return fmt.Errorf("sandbox %s: bad or repeated variable name in %q", sb.Name, g)
			}
			vars[v] = true
		}
		if err := c.validateKafkaGrants(sb); err != nil {
			return err
		}
	}
	return nil
}

// parseAllowPattern is parseHostPattern plus "*" and "*:port": any host
// on that port (the address floor still applies).
func parseAllowPattern(a string) (string, error) {
	if a == "*" {
		return "*:443", nil
	}
	if rest, ok := strings.CutPrefix(a, "*:"); ok {
		if !validPort(rest) {
			return "", errors.New(`bad port in a "*:port" pattern (1-65535, no leading zeros)`)
		}
		return a, nil
	}
	return parseHostPattern(a)
}

// sandbox is the named sandbox, if its policy loaded: nil when it isn't
// in the config or is closed (a broken list file). A nil *Sandbox means
// the host to everything that takes one, so every caller refuses a
// client named on nil (sandboxRefusal says why), never serves it.
func (c *Config) sandbox(name string) *Sandbox {
	if sb := c.sandboxEntry(name); sb != nil && !sb.closed {
		return sb
	}
	return nil
}

// sandboxEntry is the named sandbox, closed or not: for what doesn't
// decide its traffic (its socket, its log, its env file).
func (c *Config) sandboxEntry(name string) *Sandbox {
	for i := range c.Sandboxes {
		if c.Sandboxes[i].Name == name {
			return &c.Sandboxes[i]
		}
	}
	return nil
}

// profileUsed reports whether a sandbox starts from profile name.
func (c *Config) profileUsed(name string) bool {
	return slices.ContainsFunc(c.Sandboxes, func(sb Sandbox) bool { return sb.Profile == name })
}

// sandboxRefusal is why sandbox(name) is nil.
func (c *Config) sandboxRefusal(name string) *blocked {
	if sb := c.sandboxEntry(name); sb != nil && sb.closed {
		return policyBroken(name)
	}
	return &blocked{reason: "sandbox not in the config"}
}

// policyBroken refuses everything from a closed sandbox. The text is
// fixed: it reaches the sandbox's client and the access log, so it never
// names the file or quotes a line (doctor and the proxy's log name the
// file and line).
func policyBroken(name string) *blocked {
	return &blocked{reason: "sandbox " + name + ": its policy didn't load (a list file is broken; secret-proxy doctor on the host names it), so all its traffic is refused"}
}

// carryPolicies gives each sandbox whose list file broke the policy it
// had in prev, the config a running proxy enforced until now, so a
// deny never lapses while a file is mid-edit or briefly gone. Only pure
// file breakage carries: a sandbox whose profile or inline lists (or
// its profile's) changed in this load stays closed, as does one prev
// didn't have or had closed, and every one when any secret's definition
// changed (a granted secret's hosts, or anything a grant leads to: a
// signing key, a token source, a database), so old lists never meet new
// grants or new bindings. A carried sandbox keeps only the grants both
// configs give it: one taken away goes at once, one added waits for the
// fix.
func (c *Config) carryPolicies(prev *Config) {
	if prev == nil || !sameSecrets(c, prev) {
		return
	}
	for i := range c.Sandboxes {
		sb := &c.Sandboxes[i]
		if !sb.closed {
			continue
		}
		old := prev.sandboxEntry(sb.Name)
		if old == nil || old.closed || !sameLists(sb, old) || !sameProfile(c.profile(sb.Profile), prev.profile(old.Profile)) {
			continue
		}
		sb.pol, sb.closed = old.pol, false
		sb.Secrets = slices.DeleteFunc(slices.Clone(sb.Secrets), func(g string) bool { return !slices.Contains(old.Secrets, g) })
	}
}

// sameSecrets reports whether two configs define the same secrets, as
// validated. The whole list, not a sandbox's grants alone: a secret
// reaches others by name (a SigV4 key its secret key, a token its
// source), and following each chain is a rule to get wrong.
func sameSecrets(a, b *Config) bool {
	ja, errA := json.Marshal(a.Secrets)
	jb, errB := json.Marshal(b.Secrets)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}

// sameLists reports whether two sandboxes name the same profile and
// inline lists, as written.
func sameLists(a, b *Sandbox) bool {
	return a.Profile == b.Profile && slices.Equal(a.Allow, b.Allow) && slices.Equal(a.Deny, b.Deny) &&
		slices.Equal(a.Internal, b.Internal) && slices.Equal(a.Raw, b.Raw)
}

// sameProfile reports whether two profiles (nil: none, or built in) hold
// the same lists, as written.
func sameProfile(a, b *Profile) bool {
	if a == nil || b == nil {
		return a == b
	}
	return slices.Equal(a.Allow, b.Allow) && slices.Equal(a.Deny, b.Deny) &&
		slices.Equal(a.Internal, b.Internal) && slices.Equal(a.Raw, b.Raw)
}

// profile is the config's own profile named name, or nil (none, or a
// built-in one, which never changes).
func (c *Config) profile(name string) *Profile {
	for i := range c.Profiles {
		if c.Profiles[i].Name == name {
			return &c.Profiles[i]
		}
	}
	return nil
}

// validateLimits checks max_conns and idle_minutes: 0 is the default.
func (sb *Sandbox) validateLimits() error {
	if sb.MaxConns < 0 || sb.MaxConns > maxConnsLimit {
		return fmt.Errorf("sandbox %s: max_conns: 1 to %d (0 or absent: %d)", sb.Name, maxConnsLimit, sandboxConns)
	}
	if sb.IdleMinutes < 0 || sb.IdleMinutes > idleMinutesLimit {
		return fmt.Errorf("sandbox %s: idle_minutes: 1 to %d (0 or absent: %d)", sb.Name, idleMinutesLimit, int(sandboxIdle/time.Minute))
	}
	return nil
}

// maxConns is how many connections sb may hold open (nil: the default).
func (sb *Sandbox) maxConns() int {
	if sb == nil || sb.MaxConns == 0 {
		return sandboxConns
	}
	return sb.MaxConns
}

// idle is how long sb's tunnel may carry no byte before it is closed.
func (sb *Sandbox) idle() time.Duration {
	if sb.IdleMinutes == 0 {
		return sandboxIdle
	}
	return time.Duration(sb.IdleMinutes) * idleUnit
}

// grantParts splits a grant into the variable the sandbox sees and the
// secret's name: "NAME" is both.
func grantParts(g string) (v, name string) {
	if v, name, ok := strings.Cut(g, "="); ok {
		return v, name
	}
	return g, g
}

// mayUse reports whether a client may use s: the host (sb == nil) every
// secret but the sandbox-only ones, a sandbox only those it lists.
func (sb *Sandbox) mayUse(s *Secret) bool {
	if sb == nil {
		return !s.SandboxOnly
	}
	return !sb.closed && sb.grants(s.Name)
}

// grants reports whether sb lists secret name.
func (sb *Sandbox) grants(name string) bool {
	return slices.ContainsFunc(sb.Secrets, func(g string) bool {
		_, n := grantParts(g)
		return n == name
	})
}

// allows reports whether anything allows sb to reach host:port; check
// puts the deny list before it.
func (sb *Sandbox) allows(c *Config, host, port string) bool {
	for _, list := range [][]string{sb.pol.allow, sb.pol.internal, sb.pol.raw} {
		for _, p := range list {
			if matchAllow(p, host, port) {
				return true
			}
		}
	}
	for _, g := range sb.Secrets {
		_, name := grantParts(g)
		if s := c.secret(name); s != nil && s.boundTo(host, port) {
			return true
		}
	}
	return false
}

// matchAllow is hostname.Match plus "*:port", which matches names only: an
// address literal must be listed as itself, and so must anything a
// resolver might read as one (16843009, 0x1010101, 1.1): the last label
// of a name "*" takes starts with a letter, as every TLD does.
func matchAllow(pattern, host, port string) bool {
	if rest, ok := strings.CutPrefix(pattern, "*:"); ok {
		return rest == port && starName(host)
	}
	return hostname.Match(pattern, host, port)
}

func (sb *Sandbox) internalOK(host, port string) bool {
	for _, p := range sb.pol.internal {
		if hostname.Match(p, host, port) {
			return true
		}
	}
	return false
}

func (sb *Sandbox) raw(host, port string) bool {
	for _, p := range sb.pol.raw {
		if hostname.Match(p, host, port) {
			return true
		}
	}
	return false
}

// interceptsFor: the proxy decrypts a connection only toward a host
// bound to a secret this client may use. The host's clients tunnel a
// sandbox-only secret's hosts untouched.
func (c *Config) interceptsFor(sb *Sandbox, host, port string) bool {
	for i := range c.Secrets {
		if sb.mayUse(&c.Secrets[i]) && (c.Secrets[i].boundTo(host, port) || c.Secrets[i].sealsHost(host, port)) {
			return true
		}
	}
	return false
}

// granting is the first sandbox that lists secret name, or nil.
func (c *Config) granting(name string) *Sandbox {
	for i := range c.Sandboxes {
		if c.Sandboxes[i].grants(name) {
			return &c.Sandboxes[i]
		}
	}
	return nil
}

// grantedTo names the sandboxes that list secret name.
func (c *Config) grantedTo(name string) []string {
	var out []string
	for _, sb := range c.Sandboxes {
		if sb.grants(name) {
			out = append(out, sb.Name)
		}
	}
	return out
}

// sandboxRoot is the directory holding one subdirectory per sandbox:
// sandbox_dir, else STATE/sandboxes. It follows the state (two proxies
// with their own states never share sockets) and nothing in the
// environment, so the service and whoever starts containers agree.
func sandboxRoot(c *Config, state string) string {
	if c.SandboxDir != "" {
		return files.ExpandHome(c.SandboxDir)
	}
	return filepath.Join(state, "sandboxes")
}

func starName(h string) bool {
	if _, err := netip.ParseAddr(h); err != nil && hostname.Valid(h) {
		tld := h[strings.LastIndexByte(h, '.')+1:]
		return tld[0] >= 'a' && tld[0] <= 'z'
	}
	return false
}

// blocked is a policy refusal: the client gets 403 and the access log
// says "blocked" with this reason. A quiet one (an internal address) is
// answered to a sandbox like a name that doesn't resolve, so "*" can't
// be used to find out which internal names exist.
type blocked struct {
	reason string
	quiet  bool
}

func (b *blocked) Error() string { return b.reason }

// reasonNotAllowed is the refusal of a host no allow entry (or granted
// secret) names. `log -hints` matches it exactly: it is the only refusal
// an allow line fixes, so keep every site on this constant.
const reasonNotAllowed = "not on the sandbox's allowlist"

// reasonInternal and reasonNotTLS are the refusals an internal and a raw
// entry fix; `log -hints` matches them exactly, in lines old and new, so
// their text stays as it is. The floor no longer writes reasonInternal
// (reasonInternalLAN and reasonLocal split it); older lines still hold it.
const (
	reasonInternal = "internal address (add the host to the sandbox's internal list to allow it)"
	reasonNotTLS   = "not TLS (a raw entry allows a non-TLS protocol)"
)

// reasonInternalLAN is the floor's refusal when no address it dropped
// is this machine or its link. Lines written before it say
// reasonInternal for any address, so `log -hints` treats those warily.
const reasonInternalLAN = "internal address off this machine (add the host to the sandbox's internal list to allow it)"

// reasonLocal is the floor's refusal when an address it dropped is this
// machine or its link (hereAddr): a name a sandbox picked may point
// there through DNS someone else runs, so it names no list to add the
// name to, and `log -hints` suggests no entry for it. A sandbox hears
// it as it hears reasonInternal: as a name that doesn't resolve.
const reasonLocal = "internal address on this machine or its link"

// internalPrefixes is the address floor: never dialed for a sandbox
// unless its internal list names the host.
var internalPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "::ffff:0:0/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// internalAddr reports whether a is on the floor: a reserved range
// (IPv4-mapped and -compatible IPv6 included: resolver answers are
// unmapped before they get here, so only a literal is still mapped), an
// IPv4 address wrapped in NAT64 or 6to4 that is, or an address on one of
// this host's own networks.
func internalAddr(a netip.Addr) bool {
	a = a.WithZone("")
	if v4, ok := embeddedIPv4(a); ok {
		return internalAddr(v4)
	}
	for _, p := range internalPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return ownAddr(a)
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour   = netip.MustParsePrefix("2002::/16")
)

// embeddedIPv4 is the IPv4 address a NAT64 or 6to4 address carries: a
// dial to one reaches that IPv4 host.
func embeddedIPv4(a netip.Addr) (netip.Addr, bool) {
	a = a.WithZone("")
	if !a.Is6() {
		return netip.Addr{}, false
	}
	b := a.As16()
	switch {
	case nat64Prefix.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// ownAddr: an address on one of this machine's networks is local, even a
// public one (an IPv6 LAN's SLAAC neighbours are global addresses): it
// reaches the host's own services or a device next to it.
func ownAddr(a netip.Addr) bool {
	addrs, err := interfaceAddrs()
	if err != nil {
		return true // can't tell: fail closed
	}
	for _, ia := range addrs {
		n, ok := ia.(*net.IPNet)
		if !ok {
			continue
		}
		b, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ones, bits := n.Mask.Size()
		switch {
		case bits == 32: // an IPv4 network, its address maybe in 16 bytes
			b = b.Unmap()
		case bits == 128 && b.Is4In6():
			b, ones = b.Unmap(), ones-96
		case bits != 128 || ones < 0:
			ones = b.BitLen() // a mask that isn't a prefix: the address alone
		}
		if ones >= 0 && netip.PrefixFrom(b, ones).Contains(a) {
			return true
		}
	}
	return false
}

// interfaceAddrs is net.InterfaceAddrs; tests give it other networks.
var interfaceAddrs = net.InterfaceAddrs

// resolveFor returns the addresses sb may dial for host: the proxy does
// every lookup (the sandbox has no resolver), and drops the floor's
// addresses unless sb's internal list names host:port. None left is a
// refusal.
func (p *Proxy) resolveFor(ctx context.Context, sb *Sandbox, host, port string) ([]netip.Addr, error) {
	if sb.closed {
		return nil, policyBroken(sb.Name) // not even a lookup
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		found, err := p.Resolve(ctx, host)
		if err != nil {
			return nil, &resolveError{err}
		}
		for _, a := range found {
			addrs = append(addrs, a.Unmap()) // Go may answer IPv4 as ::ffff:a.b.c.d
		}
	}
	// The floor first, then deny: a denied address is never dialed,
	// whichever name led to it, and deny beats internal too. An internal
	// address the floor drops is refused quietly even when a deny names
	// it, so a deny list can't tell a sandbox which internal names exist.
	internalOK := sb.internalOK(host, port)
	var out []netip.Addr
	denied, local := false, false
	for _, a := range addrs {
		switch {
		case !internalOK && internalAddr(a):
			local = local || hereAddr(a)
		case sb.deniesAddr(a, port):
			denied = true
		default:
			out = append(out, a)
		}
	}
	switch {
	case len(out) > 0:
		return out, nil
	case denied:
		return nil, &blocked{reason: reasonDenied}
	case len(addrs) == 0:
		return nil, &blocked{reason: "no address in the resolver's answer", quiet: true}
	case local:
		return nil, &blocked{reason: reasonLocal, quiet: true}
	}
	return nil, &blocked{reason: reasonInternalLAN, quiet: true}
}

// hereAddr: a is this machine or its link, which no list entry should
// open to a name someone else's DNS answers: a loopback, link-local or
// unspecified address (an IPv4 one inside IPv6 too: mapped, NAT64,
// 6to4), the IPv6 metadata address of some clouds, or an address of one
// of this machine's own interfaces (a container bridge's gateway, say).
func hereAddr(a netip.Addr) bool {
	a = a.WithZone("").Unmap()
	if v4, ok := embeddedIPv4(a); ok {
		a = v4
	}
	return a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() ||
		a == imdsV6 || interfaceIP(a)
}

// imdsV6 is the IPv6 address of a cloud's instance metadata service,
// link-local in all but its range.
var imdsV6 = netip.MustParseAddr("fd00:ec2::254")

// interfaceIP: a is the address of one of this machine's interfaces
// (the address itself, not its network, as ownAddr takes: a LAN
// neighbour is not this machine). Can't tell: true.
func interfaceIP(a netip.Addr) bool {
	addrs, err := interfaceAddrs()
	if err != nil {
		return true
	}
	for _, ia := range addrs {
		if n, ok := ia.(*net.IPNet); ok {
			if b, ok := netip.AddrFromSlice(n.IP); ok && b.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// dialFor connects sb to host:port through an address resolveFor
// vetted, trying each in turn. The name is never resolved again, so a
// rebinding answer can't swap in another address between check and dial.
func (p *Proxy) dialFor(ctx context.Context, sb *Sandbox, host, port string) (net.Conn, error) {
	addrs, err := p.resolveFor(ctx, sb, host, port)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, a := range addrs {
		c, err := p.dial(ctx, "tcp", net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func defaultResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// readClientHello reads the client's first TLS handshake message from r
// and returns its SNI along with every byte read, for replay upstream.
// The parser's answers (alerts) are discarded; the client sees nothing
// from it. deadline is the conn whose read deadline bounds the wait.
func readClientHello(r io.Reader, deadline net.Conn) (string, []byte, error) {
	// Without the deadline a silent client would hold the tunnel
	// forever. The reason is fixed: it lands in the access log.
	if err := deadline.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return "", nil, errors.New("client hello: can't set the read deadline")
	}
	defer deadline.SetReadDeadline(time.Time{}) //nolint:errcheck // only a closed conn refuses it, and the tunnel over it is over too
	sni, hello, err := tunnel.ReadHello(r)
	if errors.Is(err, tunnel.ErrNotTLS) {
		err = &blocked{reason: reasonNotTLS}
	}
	return sni, hello, err
}

// sniMatches: a tunnel to a name must say that name in its SNI; one to an
// address literal must say none (clients send no SNI for addresses). The
// reason never quotes the SNI: the access log holds nothing the client
// chose (the proxy's own log has it).
func sniMatches(sni, host string) error {
	sni = hostname.Norm(sni)
	isIP := net.ParseIP(host) != nil
	switch {
	case sni == host && !isIP, sni == "" && isIP:
		return nil
	case sni == "":
		return &blocked{reason: "TLS without SNI toward a name; send the CONNECT host as the SNI"}
	}
	// ECH puts an outer name in the SNI: the client must send this one.
	return &blocked{reason: "SNI differs from the CONNECT host; send the CONNECT host as the SNI (an ECH client: turn ECH off)"}
}

// sandboxEnv is what a process inside the sandbox needs: the bridge on
// its loopback as the proxy, NO_PROXY for loopback only (nothing else is
// reachable directly), the mounted bundle.pem, and the placeholders of
// the secrets granted to it, no others.
func sandboxEnv(cfg *Config, sb *Sandbox) [][2]string {
	const proxy = "http://127.0.0.1:3128"
	const noProxy = "localhost,127.0.0.1,::1"
	bundle := sandboxMount + "/bundle.pem"
	env := [][2]string{
		{"HTTPS_PROXY", proxy},
		{"https_proxy", proxy},
		{"HTTP_PROXY", proxy},
		{"http_proxy", proxy},
		{"NO_PROXY", noProxy},
		{"no_proxy", noProxy},
		{"SSL_CERT_FILE", bundle},
		{"REQUESTS_CA_BUNDLE", bundle},
		{"CURL_CA_BUNDLE", bundle},
		{"GIT_SSL_CAINFO", bundle},
		{"NODE_EXTRA_CA_CERTS", bundle},
		{"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", bundle},
		{"NODE_USE_ENV_PROXY", "1"},
	}
	for _, g := range sb.Secrets {
		v, name := grantParts(g)
		if s := cfg.secret(name); s.Placeholder != "" && !s.minting() { // a client cert may have none; minted: from its token endpoint
			env = append(env, [2]string{v, s.Placeholder})
		}
	}
	return env
}

// sandboxEnvFile prints sandboxEnv as a docker --env-file, after comments
// saying what to mount. A sandbox with a broken list file gets its file
// too (it holds no policy) and a warning on errw: a proxy starting now
// refuses all its traffic.
func sandboxEnvFile(w, errw io.Writer, state, cfgPath, name string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	sb := cfg.sandboxEntry(name)
	if sb == nil {
		return fmt.Errorf("that sandbox is not in %s", cfgPath)
	}
	if sb.listErr != nil {
		fmt.Fprintf(errw, "secret-proxy: warning: sandbox %s: %v; a proxy started now refuses all its traffic (a running one keeps its last good policy) until the file is fixed\n", sb.Name, sb.listErr)
	}
	dir := filepath.Join(sandboxRoot(cfg, state), sb.Name)
	fmt.Fprintf(w, "# secret-proxy sandbox %s: an --env-file for its container.\n", sb.Name)
	fmt.Fprintf(w, "# Mount %s at %s (read-only), give the container\n", dir, sandboxMount)
	fmt.Fprintf(w, "# no network (--network none), and run it under `secret-proxy bridge CMD...`.\n")
	for _, kv := range sandboxEnv(cfg, sb) {
		fmt.Fprintf(w, "%s=%s\n", kv[0], kv[1])
	}
	return nil
}

const bridgeUsage = `usage: secret-proxy bridge [-listen 127.0.0.1:3128] [-socket PATH] [CMD ARGS...]

Inside a sandbox (a container with --network none): serves the mounted
proxy socket (default ` + sandboxMount + `/` + sandboxSocket + `) on a loopback
TCP port, which the sandbox's HTTPS_PROXY names. With CMD, it listens
first, then runs CMD and exits with its status (an entrypoint wrapper);
without, it runs until killed.

-socket naming a Kafka relay's folder (` + sandboxMount + `/db/VAR) serves
each broker's kafka-PORT.sock there on 127.0.0.1:PORT, the address the
relay gives clients for that broker; -listen doesn't apply.`

// Bridge runs `secret-proxy bridge` inside a sandbox: its mounted proxy
// socket served on a local TCP port.
func Bridge(args []string) error {
	fs := flag.NewFlagSet("bridge", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "127.0.0.1:3128", "")
	sock := fs.String("socket", sandboxMount+"/"+sandboxSocket, "")
	// Flags end at CMD: its own flags are its own.
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Println(bridgeUsage)
		return nil
	} else if err != nil {
		return cli.UsageError{Cmd: "bridge", Msg: "bridge: bad arguments"}
	}
	if h, _, err := net.SplitHostPort(*listen); err != nil || !net.ParseIP(h).IsLoopback() {
		return errors.New("bridge: -listen must be a loopback address and port")
	}
	serve, err := bridgeListen(*listen, *sock)
	if err != nil {
		return err
	}
	cmd := fs.Args()
	if len(cmd) == 0 {
		return serve()
	}
	// CMD would run as this binary's child. On macOS the keychain-acl
	// store's helper answers exactly that, and bridge belongs inside a
	// Linux container anyway.
	if runtime.GOOS == "darwin" {
		return errors.New("bridge: running a command is for Linux sandboxes; on macOS start it yourself after `secret-proxy bridge`")
	}
	go serve()                            //nolint:errcheck // it returns only when a listener fails, and then CMD's connections fail too
	c := exec.Command(cmd[0], cmd[1:]...) //nolint:gosec // G204: the command line its user typed, run as they asked
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := c.Start(); err != nil {
		return err
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		for s := range sig {
			c.Process.Signal(s) //nolint:errcheck // best effort: the child may have exited already, and Wait reports how
		}
	}()
	err = c.Wait()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		os.Exit(exit.ExitCode())
	}
	return err
}

// bridgeListen opens bridge's ports: listen for sock, or for a folder of
// Kafka relay sockets (kafka-PORT.sock) 127.0.0.1:PORT for each. serve
// runs them until one fails.
func bridgeListen(listen, sock string) (serve func() error, err error) {
	fi, err := os.Stat(sock)
	if err != nil || !fi.IsDir() {
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", listen)
		if err != nil {
			return nil, err
		}
		return func() error {
			fmt.Fprintf(os.Stderr, "secret-proxy bridge: %s -> %s\n", ln.Addr(), sock)
			return bridge(ln, sock)
		}, nil
	}
	socks, _ := filepath.Glob(filepath.Join(sock, "kafka-*.sock"))
	var lns []net.Listener
	var paths []string
	for _, p := range socks {
		port, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "kafka-"), ".sock"))
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			return nil, err
		}
		lns, paths = append(lns, ln), append(paths, p)
	}
	if len(lns) == 0 {
		return nil, fmt.Errorf("bridge: %s is a folder without Kafka relay sockets (kafka-PORT.sock); name a socket, or the folder of a granted kafka secret", sock)
	}
	return func() error {
		errs := make(chan error, len(lns))
		for i, ln := range lns {
			fmt.Fprintf(os.Stderr, "secret-proxy bridge: %s -> %s\n", ln.Addr(), paths[i])
			go func() { errs <- bridge(ln, paths[i]) }()
		}
		return <-errs
	}, nil
}

// bridge copies each connection on ln to a new connection to sock.
func bridge(ln net.Listener, sock string) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			u, err := (&net.Dialer{}).DialContext(context.Background(), "unix", sock)
			if err != nil {
				c.Close()
				return
			}
			tunnel.Copy(c, u, 0)
		}()
	}
}
