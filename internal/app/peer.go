package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// Who may use the host's listeners. A placeholder is derived from its
// secret's name, so anyone who can guess one and reach 127.0.0.1:3128
// (or a host database relay's port) could spend the real value. The
// host's TCP listeners therefore serve only:
//
//   - the user the proxy runs as (its owner);
//   - host capture's catcher, which carries that user's own traffic:
//     on Linux by its UID (the secret-proxy-capture user); on macOS, where
//     another user's sockets can't be seen, by a token its root supervisor
//     hands it and writes for the owner alone (catcherTokenOK). The
//     catcher sends it only into a connection whose other end the
//     supervisor, from the kernel's socket table, finds to be the
//     owner's (connCheck), so a port that changed hands in a
//     restart never receives it;
//   - uid 0 on Linux: the host's root, which can read the store anyway,
//     or a container's root on the host's network, which whoever runs
//     containers (root-equivalent) put there.
//
// Whatever a forwarder of yours carries (ssh -L, a container runtime's
// port forward) arrives as you: it is yours to point.
//
// A peer that is not local at all (a listen address off loopback, which
// the proxy warns about at start) is served as before. Sandboxes keep
// their own sockets: there the socket is the identity. Requests that use
// no secret (the capture host list, the CA's fingerprint) answer anyone.

var (
	// errPeerNotFound: no live socket in this host's table matches.
	errPeerNotFound = errors.New("no process here holds that connection")
	// errPeerHidden (macOS): not one of this user's processes, so another
	// user's, whose UID the kernel doesn't tell.
	errPeerHidden = errors.New("another user's process (macOS shows only this user's sockets)")
)

// Test hooks, swapped by swapPeer and swapCatcherToken. Atomic: a
// connection from an earlier step of a test may still be judging when the
// next step swaps them.
var (
	peerHook  atomic.Pointer[func(client, server netip.AddrPort) (int, error)]
	tokenHook atomic.Pointer[func(string) bool]
)

// lookupPeer is peerUID (peer_linux.go, peer_darwin.go) unless a test
// swapped it.
func lookupPeer(client, server netip.AddrPort) (int, error) {
	if f := peerHook.Load(); f != nil {
		return (*f)(client, server)
	}
	return peerUID(client, server)
}

// oldCatcherTokenHeader is what a catcher from before the vetted-token
// fix sent its token in, without vetting the connection: this proxy no
// longer accepts it and says to update it (`capture on`).
const oldCatcherTokenHeader = "Secret-Proxy-Catcher"

// peerResult is the answer for one connection.
type peerResult struct {
	ok     bool
	uid    int    // -1: unknown
	why    string // for a refusal: what the client and the log hear
	err    error  // a lookup that failed
	hidden bool   // macOS: another user's, the UID unknown
	stale  bool   // macOS: what looks like an older catcher (no token)
}

// peerVerdict is one connection's answer, worked out once.
type peerVerdict struct {
	once sync.Once
	peerResult
	caller *caller // the program behind an accepted one, for the log alone
}

type peerKey struct{}

// peerConnContext is the host server's ConnContext: one verdict per
// connection, worked out at its first request that needs it.
func peerConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, peerKey{}, &peerVerdict{})
}

// judgePeer decides for a connection from client to server.
func (p *Proxy) judgePeer(client, server netip.AddrPort) (v peerResult) {
	uid, err := lookupPeer(client, server)
	v.uid = uid
	switch {
	case err == nil && (uid == os.Getuid() || uid == 0 && runtime.GOOS == "linux" || isCatcherUID(uid)):
		v.ok = true
	case err == nil:
		v.why = fmt.Sprintf("this connection comes from uid %d", uid)
	case (errors.Is(err, errPeerNotFound) || errors.Is(err, errPeerHidden)) && !server.Addr().Unmap().IsLoopback() && !localAddr(client.Addr()):
		v.ok = true // from another machine: the listen address is off loopback, as warned at start
	case errors.Is(err, errPeerHidden):
		v.uid, v.hidden = -1, true
		v.why = "this connection comes from " + errPeerHidden.Error()
	case errors.Is(err, errPeerNotFound):
		// Mostly a client that closed before it was asked about.
		v.uid = -1
		v.why = "no process here holds this connection's other end any more (it closed?), so nothing vouches for it"
	default:
		v.uid = -1
		v.err = err
		v.why = "can't tell which user this connection comes from (" + err.Error() + "), so it is refused to be safe"
	}
	return v
}

// catcherTokenValid is catcherTokenOK unless a test swapped it.
func catcherTokenValid(tok string) bool {
	if f := tokenHook.Load(); f != nil {
		return (*f)(tok)
	}
	return catcherTokenOK(tok)
}

// peerAllowed reports whether a request on the host's listener may go
// on, and answers it with a 403 when not.
func (p *Proxy) peerAllowed(w http.ResponseWriter, r *http.Request) bool {
	token := r.Header.Get(capture.TokenHeader)
	r.Header.Del(capture.TokenHeader)
	r.Header.Del(oldCatcherTokenHeader) // never believed, never forwarded
	_, captured := r.Header[capture.Header]
	v, _ := r.Context().Value(peerKey{}).(*peerVerdict)
	if v == nil {
		v = &peerVerdict{} // a server without peerConnContext (tests): per request
	}
	v.once.Do(func() {
		client, err := netip.ParseAddrPort(r.RemoteAddr)
		la, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		ta, _ := la.(*net.TCPAddr)
		if err != nil || ta == nil {
			v.uid, v.why = -1, "can't tell which user this connection comes from (no TCP addresses), so it is refused to be safe"
			return
		}
		v.peerResult = p.judgePeer(client, ta.AddrPort())
		switch {
		case v.ok:
		case token != "" && catcherTokenValid(token):
			v.ok = true // macOS capture's catcher
		case captured && v.hidden:
			// What an older catcher sends: no token. Its connections
			// would go out unswapped, so say exactly what fixes it.
			v.stale = true
			v.why = "this looks like host capture's catcher without a valid token: it predates this proxy, or its supervisor couldn't write the token (its log says). Update it: sudo secret-proxy capture on"
		}
		if !v.ok {
			return
		}
		s, viaCatcher := capturedSocket(r)
		switch {
		case viaCatcher && !p.isOwn(s.local): // the proxy's own leave no line
			v.caller = findCaller(s) // not the catcher, which is who dialed the proxy
		case !viaCatcher && v.uid >= 0: // -1: another machine's
			v.caller = findCaller(clientSocket{local: client, remote: ta.AddrPort()})
		}
	})
	if v.ok {
		return true
	}
	p.refusePeer(r.Context(), r.Method, r.Host, &v.peerResult)
	setProxyStatus(w.Header(), "http_request_denied", "this proxy serves only the user it runs as")
	w.Header().Set("Connection", "close")
	http.Error(w, p.peerRefusal(&v.peerResult), http.StatusForbidden)
	return false
}

// peerRefusal is what a refused client hears, written for the agent that
// most likely reads it.
func (p *Proxy) peerRefusal(v *peerResult) string {
	if v.stale {
		return "secret-proxy: refused: " + v.why + "."
	}
	return fmt.Sprintf("secret-proxy: refused: this proxy serves only the user it runs as (uid %d) and host capture; %s. "+
		"Each user runs their own (`secret-proxy setup` as that user, docs/install.md); an agent kept apart from you gets a sandbox (docs/sandbox.md).",
		os.Getuid(), v.why)
}

// judgeConn decides for a TCP connection accepted on a host listener.
func (p *Proxy) judgeConn(c net.Conn) peerResult {
	ra, ok1 := c.RemoteAddr().(*net.TCPAddr)
	la, ok2 := c.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 {
		return peerResult{uid: -1, why: "can't tell which user this connection comes from (no TCP addresses), so it is refused to be safe"}
	}
	return p.judgePeer(ra.AddrPort(), la.AddrPort())
}

// refusePeer logs a refusal and writes it to the access log.
func (p *Proxy) refusePeer(ctx context.Context, method, target string, v *peerResult) {
	p.refusePeerLog(ctx, v)
	host, port := splitTarget(target, "443")
	ent := p.entry(ctx, "", method, host, port)
	p.access.write(ent.done(verdictBlocked, http.StatusForbidden, "another user"))
}

// refusePeerLog logs a refusal, at most a few lines a minute per kind.
func (p *Proxy) refusePeerLog(ctx context.Context, v *peerResult) {
	switch {
	case v.stale:
		p.logLimitedCtx(ctx, slog.LevelError, "refused host capture's catcher: no valid token", "stale",
			"fix", "sudo secret-proxy capture on (updates the catcher; until then captured connections go out unswapped)")
	case v.err != nil:
		p.logLimitedCtx(ctx, slog.LevelError, "refused a connection: can't tell its user", "err", "err", v.err.Error(),
			"fix", "this host's socket owner lookup failed, so the proxy serves nobody until it works: report this line (secret-proxy issue)")
	case v.uid >= 0:
		p.logLimitedCtx(ctx, slog.LevelWarn, "refused a connection from another user", strconv.Itoa(v.uid), "uid", v.uid, "owner_uid", os.Getuid(),
			"fix", "that user runs its own secret-proxy, or the client moves into a sandbox; nothing to change here if it isn't yours")
	default:
		p.logLimitedCtx(ctx, slog.LevelWarn, "refused a connection from another user", "unknown", "uid", "unknown", "why", v.why, "owner_uid", os.Getuid(),
			"fix", "that user runs its own secret-proxy, or the client moves into a sandbox; nothing to change here if it isn't yours")
	}
}

// catcherUIDs caches isCatcherUID's answers for a minute: `capture on`
// may create the user after the proxy started.
var catcherUIDs sync.Map // uid -> catcherUIDEntry

type catcherUIDEntry struct {
	is bool
	at time.Time
}

// isCatcherUID: uid is host capture's catcher's user (capture.User).
func isCatcherUID(uid int) bool {
	if uid < 0 || runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return false
	}
	if v, ok := catcherUIDs.Load(uid); ok {
		if e, _ := v.(catcherUIDEntry); time.Since(e.at) < time.Minute {
			return e.is
		}
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	is := err == nil && u.Username == capture.User
	catcherUIDs.Store(uid, catcherUIDEntry{is: is, at: time.Now()})
	return is
}

// localAddr: a is one of this host's addresses.
func localAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if a.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // unknown: treated as local, so checked
	}
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if b, ok := netip.AddrFromSlice(n.IP); ok && b.Unmap() == a {
				return true
			}
		}
	}
	return false
}

// peerSelfTest dials the host's listener and looks the connection up: it
// must come back as this user. It runs at start, so a host where the
// lookup can't work says so in the log at once rather than in the first
// refused request.
func peerSelfTest(addr net.Addr) error {
	c, err := net.DialTimeout("tcp", addr.String(), 2*time.Second) //nolint:noctx // serve's start has no context: a loopback dial, bounded by its timeout
	if err != nil {
		return err
	}
	defer c.Close()
	client := c.LocalAddr().(*net.TCPAddr).AddrPort()  //nolint:forcetypeassert // a tcp dial's addresses are TCPAddrs
	server := c.RemoteAddr().(*net.TCPAddr).AddrPort() //nolint:forcetypeassert // a tcp dial's addresses are TCPAddrs
	uid, err := lookupPeer(client, server)
	if err != nil {
		return err
	}
	if uid != os.Getuid() {
		return fmt.Errorf("a connection of its own came back as uid %d, not %d", uid, os.Getuid())
	}
	return nil
}
