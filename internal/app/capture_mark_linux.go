package app

import (
	"syscall"
	"time"

	"github.com/luizomf/secret-proxy/internal/capture"
)

// catcherFresh: how recently a catcher must have asked for the list for
// the proxy to count capture as on.
const catcherFresh = 15 * time.Second

// capturing reports whether a catcher is polling this proxy.
func (p *Proxy) capturing() bool {
	seen := p.catcherSeen.Load()
	return seen != 0 && time.Since(time.Unix(0, seen)) < catcherFresh
}

// markOwn is the proxy dialer's Control hook.
func (p *Proxy) markOwn(network, _ string, c syscall.RawConn) error {
	if !p.capturing() {
		return nil
	}
	_ = c.Control(func(fd uintptr) {
		// Best effort: an unmarked connection is still recognized when the
		// catcher asks about it (capturePasses).
		switch network {
		case "tcp4":
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, capture.DSCP<<2)
		case "tcp6":
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, capture.DSCP<<2)
		}
	})
	return nil
}
