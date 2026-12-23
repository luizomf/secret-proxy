// Package tunnel is what the proxy and the capture catcher do with a
// raw TCP connection: peek at its TLS ClientHello for the server name,
// then copy bytes both ways.
package tunnel

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// Copy copies both ways until both sides finish, and returns the bytes
// sent each way. A clean EOF is passed on as a half-close (CloseWrite),
// so request/response protocols that shut down one direction first still
// work; an error tears down both.
func Copy(client, upstream net.Conn, idle time.Duration) (up, down int64) {
	var last atomic.Int64 // unix nanos of the last byte either way
	last.Store(time.Now().UnixNano())
	stop := make(chan struct{})
	defer close(stop)
	if idle > 0 {
		go func() {
			t := time.NewTicker(min(idle/4, 30*time.Second))
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					if time.Since(time.Unix(0, last.Load())) > idle {
						client.Close()
						upstream.Close()
						return
					}
				}
			}
		}()
	}
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn, n *int64) {
		var err error
		if idle > 0 {
			*n, err = io.Copy(dst, activityReader{src, &last})
		} else {
			*n, err = io.Copy(dst, src)
		}
		cw, ok := dst.(interface{ CloseWrite() error })
		if err != nil || !ok {
			client.Close()
			upstream.Close()
		} else {
			// A half-close fails only on a broken connection: the copy
			// the other way ends on it, and both close below.
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(upstream, client, &up)
	go cp(client, upstream, &down)
	<-done
	<-done
	client.Close()
	upstream.Close()
	return up, down
}

// activityReader notes the time of every read that brought bytes.
type activityReader struct {
	r    io.Reader
	last *atomic.Int64
}

func (a activityReader) Read(b []byte) (int, error) {
	n, err := a.r.Read(b)
	if n > 0 {
		a.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// maxHello bounds what ReadHello reads looking for a ClientHello (a
// post-quantum key share makes it bigger, not this big).
const maxHello = 64 << 10

// ErrNotTLS is ReadHello's error when the first bytes aren't a TLS
// ClientHello.
var ErrNotTLS = errors.New("not TLS")

// ReadHello reads a client's first TLS handshake message from r and
// returns its SNI along with every byte read, for replay upstream; with
// no deadline of its own (callers set one on the connection). The parser's answers
// (alerts) are discarded; the client sees nothing from it.
func ReadHello(r io.Reader) (string, []byte, error) {
	var buf bytes.Buffer
	var sni string
	got := false
	// Handshake always fails (errHelloRead stops it at the hello, or the
	// bytes aren't TLS): got says which.
	_ = tls.Server(helloConn{io.TeeReader(io.LimitReader(r, maxHello), &buf)}, &tls.Config{
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			sni, got = h.ServerName, true
			return nil, errHelloRead
		},
	}).Handshake() //nolint:noctx // reads only r; the caller bounds the wait (a read deadline, or closing the conn)
	if !got {
		return "", buf.Bytes(), ErrNotTLS
	}
	return sni, buf.Bytes(), nil
}

var errHelloRead = errors.New("hello read")

// helloConn is the read side of a connection for the ClientHello parser.
type helloConn struct{ r io.Reader }

func (c helloConn) Read(b []byte) (int, error)       { return c.r.Read(b) }
func (c helloConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c helloConn) Close() error                     { return nil }
func (c helloConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c helloConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c helloConn) SetDeadline(time.Time) error      { return nil }
func (c helloConn) SetReadDeadline(time.Time) error  { return nil }
func (c helloConn) SetWriteDeadline(time.Time) error { return nil }
