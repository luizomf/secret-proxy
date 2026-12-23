package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/luizomf/secret-proxy/internal/relay"
	"github.com/luizomf/secret-proxy/internal/store"
)

// The store socket: how add and set store a value from a shell that can't
// write the store itself. The macOS login Keychain takes writes only from
// the GUI session: over SSH `security` gets "User interaction is not
// allowed", and a keychain-acl helper built before set stopped deleting
// could lose the stored value trying.
// The proxy runs in the GUI session (its LaunchAgent), so the commands
// hand it the value on STATE/store.sock and it stores it there.
//
//   - Who may write: the socket is mode 600 in the state dir, which only
//     its owner may write, and the proxy serves a connection only when the
//     kernel says its other end runs as the proxy's own user. The command
//     checks the same of the proxy before it sends a value. No network
//     port: nothing off this machine, or of another user, reaches it.
//   - What it does: "has" (yes or no) and "set". Nothing hands a value
//     back, so the socket can't leak one. A set replaces a stored value,
//     as the commands' own writes do: add asks "has" first and wants
//     -replace.
//   - Which store: the proxy's own, and only while it is the store the
//     command's config names (a Keychain one).
//   - Replay: nothing to replay. No token, no network, one request per
//     connection from a peer the kernel vouches for.
//
// The value is never logged, echoed or put in an argument: the log line
// names the secret and the peer's pid.

// storeSocket is the socket's name in the state dir.
const storeSocket = "store.sock"

// storeSockTimeout bounds one request on the proxy's side: a check
// before the write, the write (a keychain one waits up to 30 s on a
// dialog) and its read-back.
const storeSockTimeout = 75 * time.Second

// storeLockWait is how long a request waits behind another one before it
// gives up with nothing stored: a late write could replace a newer value.
var storeLockWait = 5 * time.Second

// storeReqMax caps a request: keychain-acl's helper takes 64 KiB, which
// base64 makes about 87 KiB.
const storeReqMax = 256 << 10

// storeViaProxy reports whether add and set hand spec's values to the
// running proxy: the macOS Keychain stores, which take writes only from
// the GUI session. Tests widen it.
var storeViaProxy = func(spec string) bool {
	return runtime.GOOS == "darwin" && (spec == "keychain" || spec == "keychain-acl")
}

// ownerHook stands for another user in tests (socketOwner).
var ownerHook atomic.Pointer[func() int]

// socketOwner is the user both ends must run as: this one, unless a test
// swapped it. Atomic: a handler from an earlier step may still be reading.
func socketOwner() int {
	if f := ownerHook.Load(); f != nil {
		return (*f)()
	}
	return os.Getuid()
}

// outsideGUI says why this process can't write the login Keychain (an SSH
// session, a session that isn't the GUI's), or "" when it can. The proxy
// then refuses the socket's requests, so a command writes the store
// itself instead of relying on a proxy that can't either (an older
// keychain-acl helper, refused there, could even lose the stored value).
func outsideGUI() string {
	if r := store.OutsideGUI(); r != "" {
		return "this proxy runs " + r
	}
	return ""
}

// storeReq is one request on the store socket.
type storeReq struct {
	Op    string `json:"op"`              // "hello", "has" or "set"
	Store string `json:"store"`           // the store the command's config names
	Name  string `json:"name,omitempty"`  // has, set
	Value []byte `json:"value,omitempty"` // set: base64 in JSON, so any bytes
}

// storeResp is the proxy's answer: never a value.
type storeResp struct {
	Stored bool   `json:"stored,omitempty"` // has
	Err    string `json:"err,omitempty"`
}

// listenStore serves the store socket at sock until the listener closes.
// A non-empty outside (outsideGUI) refuses every request with that reason.
func (p *Proxy) listenStore(sock, outside string) (net.Listener, error) {
	p.storeOutside = outside
	ln, err := relay.ListenPrivateUnix(sock)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				time.Sleep(100 * time.Millisecond) // out of descriptors, say: don't spin
				continue
			}
			go p.storeConn(c)
		}
	}()
	return ln, nil
}

// storeConn answers one request, from this user only.
func (p *Proxy) storeConn(c net.Conn) {
	defer c.Close()
	start := time.Now()
	if err := c.SetDeadline(start.Add(storeSockTimeout)); err != nil {
		return
	}
	// An answer that can't be written: the command says it got none.
	answer := func(r storeResp) { _ = json.NewEncoder(c).Encode(r) } //nolint:errchkjson // storeResp always encodes; a failed write is the command's to report
	uid, pid, err := unixPeer(c)
	if err != nil || uid != socketOwner() {
		why := fmt.Sprintf("uid %d", uid)
		if err != nil {
			why = err.Error()
		}
		p.log.Warn("store socket: refused a connection that isn't this user's", "peer", why)
		answer(storeResp{Err: "refused: the store socket serves only the proxy's own user"})
		return
	}
	var req storeReq
	if err := json.NewDecoder(io.LimitReader(c, storeReqMax)).Decode(&req); err != nil {
		answer(storeResp{Err: "unreadable request (or past 256 KiB); nothing stored"})
		return
	}
	answer(p.storeOp(req, pid, start))
}

// storeOp does one request, which arrived at start, against the proxy's
// own store.
func (p *Proxy) storeOp(req storeReq, pid int, start time.Time) storeResp {
	cfg, secrets := p.snapshot()
	switch {
	case p.storeOutside != "":
		return storeResp{Err: p.storeOutside + ", where the login Keychain takes no writes either; nothing stored"}
	case !storeViaProxy(cfg.Store):
		return storeResp{Err: fmt.Sprintf("this proxy's store is %s, which the command writes itself; nothing stored", cfg.Store)}
	case req.Store != cfg.Store:
		return storeResp{Err: fmt.Sprintf("this proxy uses the %s store but the command's config names %s (another config, or a migrate-store the proxy hasn't followed yet); nothing stored", cfg.Store, req.Store)}
	}
	if req.Op == "hello" {
		return storeResp{}
	}
	if req.Op != "has" && req.Op != "set" {
		return storeResp{Err: "unknown request; nothing stored"}
	}
	if !isIdentifier(req.Name) || len(req.Name) > 128 {
		return storeResp{Err: "bad NAME (letters, digits and _); nothing stored"}
	}
	for !p.storeMu.TryLock() {
		if time.Since(start) > storeLockWait {
			return storeResp{Err: "busy with another command's value; nothing stored, run this again"}
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer p.storeMu.Unlock()
	if req.Op == "has" {
		has, err := store.Stored(secrets.Store, req.Name)
		if err != nil {
			return storeResp{Err: err.Error()}
		}
		return storeResp{Stored: has}
	}
	if len(req.Value) == 0 {
		return storeResp{Err: "empty value; nothing stored"}
	}
	// The store must answer for the item first: a keychain-acl helper built
	// before set stopped deleting replaces an item it can't read (delete,
	// then add), and an add that then fails loses the value. A store that
	// can't tell is left alone.
	if _, err := store.Stored(secrets.Store, req.Name); err != nil {
		p.log.Error("store socket: the store can't tell whether it holds the item; left alone", "secret", req.Name, "pid", pid, "err", err.Error())
		return storeResp{Err: err.Error() + "; nothing stored"}
	}
	if err := secrets.Store.Set(req.Name, string(req.Value)); err != nil {
		p.log.Error("store socket: the store refused a value", "secret", req.Name, "pid", pid, "err", err.Error())
		return storeResp{Err: err.Error()}
	}
	secrets.Forget(req.Name) // the next request reads the new value
	p.log.Info("value stored for a command (store socket)", "secret", req.Name, "pid", pid)
	return storeResp{}
}

// errNoStoreSocket: no proxy answers on the store socket (none running,
// or one from before it had one).
var errNoStoreSocket = errors.New("no proxy answers on the store socket")

// proxyStore is the store as add and set reach it through the running
// proxy: they check (Has) and write (Set); nothing reads a value back.
type proxyStore struct{ sock, spec string }

func (s proxyStore) Get(string) (string, error) {
	return "", errors.New("the store socket never hands a value back")
}

func (s proxyStore) Delete(string) error {
	return errors.New("the store socket only checks and stores values")
}

// Has asks the proxy whether name is stored; no value moves.
func (s proxyStore) Has(name string) (bool, error) {
	r, err := s.call(storeReq{Op: "has", Name: name})
	return r.Stored, err
}

// Set hands the value to the proxy, which stores it.
func (s proxyStore) Set(name, value string) error {
	if value == "" {
		return store.ErrEmpty
	}
	if _, err := s.call(storeReq{Op: "set", Name: name, Value: []byte(value)}); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// call sends one request, once the kernel has vouched that the proxy on
// the other end runs as this user.
func (s proxyStore) call(req storeReq) (storeResp, error) {
	req.Store = s.spec
	ctx, cancel := context.WithTimeout(context.Background(), storeSockTimeout+10*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 2 * time.Second}
	nc, err := d.DialContext(ctx, "unix", s.sock)
	if err != nil {
		return storeResp{}, fmt.Errorf("%w (%s): %w; nothing sent", errNoStoreSocket, s.sock, err)
	}
	defer nc.Close()
	c, ok := nc.(*net.UnixConn)
	if !ok {
		return storeResp{}, errors.New("the store socket isn't a Unix socket; nothing sent")
	}
	if dl, ok := ctx.Deadline(); ok {
		if err := c.SetDeadline(dl); err != nil {
			return storeResp{}, fmt.Errorf("the store socket: %w; nothing sent", err)
		}
	}
	if uid, _, err := unixPeer(c); err != nil {
		return storeResp{}, fmt.Errorf("can't tell who serves %s (%w); nothing sent", s.sock, err)
	} else if uid != socketOwner() {
		return storeResp{}, fmt.Errorf("%s is served by uid %d, not this user; nothing sent", s.sock, uid)
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return storeResp{}, fmt.Errorf("the running proxy: %w", err)
	}
	if err := c.CloseWrite(); err != nil {
		return storeResp{}, fmt.Errorf("the running proxy: %w", err)
	}
	var r storeResp
	if err := json.NewDecoder(io.LimitReader(c, 64<<10)).Decode(&r); err != nil {
		what := "nothing stored"
		if req.Op == "set" {
			what = "the value may or may not be stored: run the same command again"
		}
		return storeResp{}, fmt.Errorf("the running proxy didn't answer (%w); %s", err, what)
	}
	if r.Err != "" {
		return storeResp{}, fmt.Errorf("the running proxy: %s", r.Err)
	}
	return r, nil
}

// writeStore is the store add and set write to. For a macOS Keychain
// store it is the running proxy's, through the store socket, whenever the
// proxy answers for it: that works from any session, SSH included. Else
// it is the store itself, whose errors say what to do outside the GUI
// session. note hears which, and why the proxy couldn't take it.
func writeStore(state, spec string, open func(string) (store.Store, error), note io.Writer) (store.Store, error) {
	st, err := open(spec)
	if err != nil || state == "" || !storeViaProxy(spec) {
		return st, err
	}
	ps := proxyStore{sock: filepath.Join(state, storeSocket), spec: spec}
	if _, err := ps.call(storeReq{Op: "hello"}); err != nil {
		if !errors.Is(err, errNoStoreSocket) {
			fmt.Fprintf(note, "note: %v; writing the %s store from this shell instead\n", err, spec)
		}
		return st, nil
	}
	fmt.Fprintf(note, "the running proxy stores the value (it writes the %s store from the GUI session)\n", spec)
	return ps, nil
}
