package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/files"
)

// sandboxListeners are the sandboxes' Unix sockets, kept in step with the
// config: ROOT/NAME/proxy.sock, next to a copy of bundle.pem. ROOT is
// 0700, so only this user (and root) reaches any socket on the host; a
// container gets one NAME directory mounted and reaches only its own.
type sandboxListeners struct {
	mu     sync.Mutex
	root   string
	m      map[string]*http.Server
	bundle []byte // last bundle.pem copied out
}

// syncSandboxes opens a socket for each sandbox in the config, closes
// those gone, and refreshes each directory's bundle.pem. Called at start
// and on every config check; errors name the sandbox and are retried.
func (p *Proxy) syncSandboxes() error {
	cfg := p.config()
	root := sandboxRoot(cfg, p.ca.Dir)
	p.mu.Lock()
	if p.listeners == nil {
		p.listeners = &sandboxListeners{m: map[string]*http.Server{}}
	}
	l := p.listeners
	p.mu.Unlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.root != root {
		l.closeAll()
		l.root = root
	}
	want := map[string]bool{}
	for _, sb := range cfg.Sandboxes {
		want[sb.Name] = true
	}
	for name, srv := range l.m {
		if !want[name] {
			srv.Close() // also removes the socket file
			delete(l.m, name)
			os.Remove(filepath.Join(root, name, "bundle.pem"))
			os.Remove(filepath.Join(root, name))
			p.log.Info("sandbox closed", "sandbox", name)
		}
	}
	if len(cfg.Sandboxes) == 0 {
		return nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(root, 0o700); err != nil { //nolint:gosec // G302: a directory, and 0700 keeps other users out
		return err
	}
	bundle, err := os.ReadFile(filepath.Join(p.ca.Dir, "bundle.pem"))
	if err != nil {
		return err
	}
	newBundle := !bytes.Equal(bundle, l.bundle)
	var errs []error
	for _, sb := range cfg.Sandboxes {
		dir := filepath.Join(root, sb.Name)
		if _, open := l.m[sb.Name]; open && !newBundle {
			continue
		}
		// 0755 whatever the umask: the container's user may be any uid.
		err := os.MkdirAll(dir, 0o755) //nolint:gosec // G301: the container's user may be any uid (sandbox_dir's 0700 keeps other users out)
		if err == nil {
			err = os.Chmod(dir, 0o755) //nolint:gosec // G302: a directory, 0755 for the same reason
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("sandbox %s: %w", sb.Name, err))
			continue
		}
		if err := files.WriteAtomic(filepath.Join(dir, "bundle.pem"), bundle, 0o644); err != nil {
			errs = append(errs, fmt.Errorf("sandbox %s: %w", sb.Name, err))
			continue
		}
		if _, open := l.m[sb.Name]; open {
			continue
		}
		srv, err := p.listenSandbox(sb.Name, filepath.Join(dir, sandboxSocket))
		if err != nil {
			errs = append(errs, fmt.Errorf("sandbox %s: %w", sb.Name, err))
			continue
		}
		l.m[sb.Name] = srv
		p.log.Info("sandbox listening", "sandbox", sb.Name, "socket", filepath.Join(dir, sandboxSocket))
	}
	if len(errs) == 0 {
		l.bundle = bundle
	}
	return errors.Join(errs...)
}

// listenSandbox serves the proxy on a Unix socket whose every connection
// is the named sandbox's.
func (p *Proxy) listenSandbox(name, sock string) (*http.Server, error) {
	if len(sock) > 100 { // sun_path: 104 bytes on macOS, 108 on Linux
		return nil, fmt.Errorf("socket path %s is too long for a Unix socket; set a shorter sandbox_dir", sock)
	}
	if fi, err := os.Lstat(sock); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", sock)
		}
		// Another proxy may serve it (two states sharing a sandbox_dir):
		// only a socket nobody answers on is ours to replace.
		c, err := net.DialTimeout("unix", sock, time.Second) //nolint:noctx // no context here: a local liveness probe, bounded by its timeout
		switch {
		case err == nil:
			c.Close()
			return nil, fmt.Errorf("%s is in use by another process (another secret-proxy with the same sandbox_dir?)", sock)
		case !errors.Is(err, syscall.ECONNREFUSED):
			// Slow to answer is not dead: leave it, try again next tick.
			return nil, fmt.Errorf("%s: can't tell whether another process serves it: %w", sock, err)
		}
		os.Remove(sock) // nobody listens: left by a proxy that didn't exit cleanly
	}
	l, err := net.Listen("unix", sock) //nolint:noctx // no context here: a listen doesn't block, and the sandbox's server closes it
	if err != nil {
		return nil, err
	}
	// Its max_conns as of each connection, so an edit applies to the
	// next one. The config as loaded: accepting doesn't load it.
	limit := func() int {
		p.mu.Lock()
		cfg := p.cfg
		p.mu.Unlock()
		if cfg == nil {
			return sandboxConns
		}
		return cfg.sandboxEntry(name).maxConns()
	}
	ln := &capListener{Listener: l, max: limit, full: func() {
		p.access.write(p.entry(context.Background(), name, "CONNECT", "", "0").done(verdictBlocked, http.StatusServiceUnavailable, "sandbox connection limit"))
	}}
	// The directory decides who reaches it; the container's user may be
	// any uid.
	if err := os.Chmod(sock, 0o666); err != nil { //nolint:gosec // G302: the socket; the directory decides who reaches it
		ln.Close()
		return nil, err
	}
	srv := &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute, // between plain http:// requests
		ErrorLog:          slogDiscard(),
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, sandboxKey{}, name)
		},
	}
	// Serve returns once the listener is closed (Accept's temporary
	// errors it retries itself), which is how the sandbox's server stops.
	go func() { _ = srv.Serve(ln) }()
	return srv, nil
}

// sandboxConns caps a sandbox's open connections, so one container can't
// take every file descriptor the proxy (and the host's clients) need;
// its max_conns overrides it.
var sandboxConns = 256

// capListener accepts at most max() open connections; one more is
// answered 503 and closed at once, and reported through full.
type capListener struct {
	net.Listener
	max  func() int
	full func()
	mu   sync.Mutex
	open int
}

func (l *capListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		limit := l.max()
		l.mu.Lock()
		ok := l.open < limit
		if ok {
			l.open++
		}
		l.mu.Unlock()
		if ok {
			return &capConn{Conn: c, l: l}, nil
		}
		// Best effort: the connection is closed either way.
		_ = c.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(c, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		c.Close()
		l.full()
	}
}

// take holds one more slot, if one is free; give returns it.
func (l *capListener) take() bool {
	limit := l.max()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= limit {
		return false
	}
	l.open++
	return true
}

func (l *capListener) give() {
	l.mu.Lock()
	l.open--
	l.mu.Unlock()
}

// capConn gives its slot back once, when closed.
type capConn struct {
	net.Conn
	l    *capListener
	once sync.Once
}

func (c *capConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		c.l.open--
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

// CloseWrite passes a half-close on (tunnel needs it).
func (c *capConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// closeSandboxes stops every sandbox listener (tests, shutdown).
func (p *Proxy) closeSandboxes() {
	p.mu.Lock()
	l := p.listeners
	p.mu.Unlock()
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closeAll()
}

func (l *sandboxListeners) closeAll() {
	for name, srv := range l.m {
		srv.Close()
		delete(l.m, name)
	}
	l.bundle = nil
}
