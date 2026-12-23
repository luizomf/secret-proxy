package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// The proxy's side of host capture (the catcher is a separate process). A
// catcher that redirects a user's TCP 443 hands the connections whose SNI
// names a bound host to this listener with an ordinary CONNECT plus
// capture.Header. The proxy's own upstream connections are that user's too,
// so they get captured as well; the header carries each connection's source
// address, and the proxy answers "pass" for one of its own instead of
// intercepting it again, forever.
// capturable reports whether capture should hand host:port over for
// interception: a secret bound there that the host's clients may use and
// that isn't explicit-only.
func (c *Config) capturable(host, port string) bool {
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if !s.SandboxOnly && !s.ExplicitOnly && s.boundTo(host, port) {
			return true
		}
	}
	return false
}

// captureHostPatterns lists the host patterns capturable answers true for.
func (c *Config) captureHostPatterns() []string {
	out := []string{}
	for i := range c.Secrets {
		if s := &c.Secrets[i]; !s.SandboxOnly && !s.ExplicitOnly {
			out = append(out, s.Hosts...)
		}
	}
	return out
}

// loopbackHost: a request's Host is a loopback address literal. A page
// that rebinds its own DNS name to 127.0.0.1 doesn't get to read anything
// about this install, and neither does the network if `listen` is ever
// set off loopback.
func loopbackHost(hostport string) bool {
	h, _ := splitTarget(hostport, "")
	return net.ParseIP(h).IsLoopback()
}

// serveCaptureHosts answers capture.HostsPath. Names and patterns only; the
// config holds no values. Only a catcher asks, every 2 s: that is how the
// proxy knows capture is on (markOwn).
func (p *Proxy) serveCaptureHosts(w http.ResponseWriter) {
	p.catcherSeen.Store(time.Now().UnixNano())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	// A catcher that can't read the list keeps its last one and asks again.
	_ = json.NewEncoder(w).Encode(capture.HostList{V: capture.Version, Hosts: p.config().captureHostPatterns()}) //nolint:errchkjson // names and patterns always encode; a failed write is the catcher's to retry
}

// captureSource parses capture.Header's value on a CONNECT.
func captureSource(v string) (netip.AddrPort, bool) {
	s, ok := strings.CutPrefix(v, "src=")
	if !ok {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()), true
}

// capturePasses decides a captured CONNECT (one carrying capture.Header on
// the host's listener): true means the catcher must pass the connection
// through to its original address, because it is one of the proxy's own
// upstream connections or its host isn't one capture intercepts. With the
// header the proxy never tunnels by name: a captured connection goes to
// the address its client dialed, or is intercepted. (An invalid target or
// a proxy shutting down still answers 400 or 503; the catcher takes any
// answer but 200 as "not intercepted".) A pass writes no access-log line:
// the client never chose this proxy, and its connection is none of the
// log's business.
func (p *Proxy) capturePasses(cfg *Config, header, host, port string) bool {
	src, ok := captureSource(header)
	if !ok {
		return true // can't tell whose it is: never intercept on a guess
	}
	return p.isOwn(src) || !cfg.capturable(host, port)
}

// explicitOnlyUsed refuses a captured request that carries an
// explicit-only secret's placeholder: it reached an intercepted host only
// because another secret is bound there too, and its program never asked
// for the proxy.
func explicitOnlyUsed(swaps []swap) error {
	for _, sw := range swaps {
		if sw.secret.ExplicitOnly {
			n := sw.secret.Name
			// Only the fix that keeps capture out: the docs tell of the flag.
			return &refusal{fmt.Sprintf("%s is swapped only for programs that use the proxy on purpose, not under host capture: run the program with HTTPS_PROXY set (`secret-proxy env`) or from a sandbox", n), n + " is explicit-only"}
		}
	}
	return nil
}

func answerCapturePass(w http.ResponseWriter) {
	w.Header().Set(capture.Header, capture.Pass)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusMisdirectedRequest)
}

// localKey is c's local address as the catcher will see its source.
func localKey(c net.Conn) (netip.AddrPort, bool) {
	ta, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := ta.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port()), true
}

// dial is p.Dial, with the new connection's local address noted as one of
// the proxy's own until untrackOwn (or the ownConn wrapper's Close).
func (p *Proxy) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := p.Dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if k, ok := localKey(c); ok {
		p.ownMu.Lock()
		if p.own == nil {
			p.own = map[netip.AddrPort]int{}
		}
		p.own[k]++
		p.ownMu.Unlock()
	}
	return c, nil
}

// untrackOwn forgets a connection dial returned. Call it once, when the
// connection closes: a stale entry would make the proxy pass through a
// later, unrelated connection that reuses the port.
func (p *Proxy) untrackOwn(c net.Conn) {
	k, ok := localKey(c)
	if !ok {
		return
	}
	p.ownMu.Lock()
	if p.own[k] > 1 {
		p.own[k]--
	} else {
		delete(p.own, k)
	}
	p.ownMu.Unlock()
}

func (p *Proxy) isOwn(src netip.AddrPort) bool {
	p.ownMu.Lock()
	defer p.ownMu.Unlock()
	return p.own[src] > 0
}

// ownConn untracks itself when closed (the transports' connections; a
// tunnel keeps the raw conn for splice and untracks by hand).
type ownConn struct {
	net.Conn
	p    *Proxy
	once bool
}

func (c *ownConn) Close() error {
	// The transport closes a connection once; a second Close must not
	// untrack a newer connection on the same port.
	c.p.ownMu.Lock()
	first := !c.once
	c.once = true
	c.p.ownMu.Unlock()
	if first {
		c.p.untrackOwn(c.Conn)
	}
	return c.Conn.Close()
}

// tracked wraps a dial function for a transport: connections untrack
// themselves on Close.
func (p *Proxy) tracked(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &ownConn{Conn: c, p: p}, nil
	}
}

// errOwnCA: an upstream presented a chain ending in the proxy's own CA.
var errOwnCA = errors.New("upstream certificate chains to this proxy's own CA (a loop back into the proxy?)")

// errUnverified: an upstream connection whose certificate no chain
// verified (refuseOwnCA).
var errUnverified = errors.New("upstream certificate not verified")

// refuseOwnCA is the upstream TLS check that the proxy never accepts its
// own CA toward a server, whatever trust store that CA was installed in:
// with the CA in the system store, a connection looping back into the
// proxy would otherwise pass verification for every bound host and carry
// a real value into the loop.
//
// It also refuses a connection whose certificate went unverified, so a
// transport set up without verification (InsecureSkipVerify) can never
// carry a real value: the name verified is the dial's, which is always
// the CONNECT host the binding matched.
func (p *Proxy) refuseOwnCA(cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) == 0 {
		return errUnverified
	}
	ca := p.ca
	if p.ownCA != nil {
		var err error
		if ca, err = p.ownCA(); err != nil {
			return fmt.Errorf("the proxy's CA can't be read to refuse it: %w", err)
		}
	}
	if ca == nil { // smtp-relay before the proxy's first run: no CA yet
		return nil
	}
	own := ca.Certificate().RawSubjectPublicKeyInfo
	for _, chain := range cs.VerifiedChains {
		for _, c := range chain {
			if bytes.Equal(c.RawSubjectPublicKeyInfo, own) {
				return errOwnCA
			}
		}
	}
	return nil
}
