//go:build linux || darwin

package capture

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// captureProbe proves, as the captured user, that the redirect takes a
// connection: it dials documentation addresses on 443 with the name the
// catcher answers itself. No third party, and it works offline.
func captureProbe(w io.Writer) error {
	ok := 0
	var fails []string
	// Without an IPv6 loopback the catcher takes IPv4 only, and says so.
	v6 := true
	port := captureDefaultPort
	if cfg, err := loadConfig(captureConfigPath); err == nil {
		port = cfg.Port
	}
	if s, err := Status(port); err == nil {
		v6 = s.V6
	}
	for _, t := range []struct {
		net  string
		addr netip.AddrPort
	}{{"tcp4", probeAddr4}, {"tcp6", probeAddr6}} {
		if t.net == "tcp6" && !v6 {
			fmt.Fprintln(w, "tcp6: not captured (this host has no IPv6 loopback)")
			continue
		}
		switch out, err := probeFamily(t.net, t.addr); out {
		case probeNoRoute:
			fmt.Fprintf(w, "%s: no route (skipped)\n", t.net)
		case probeFailed:
			fails = append(fails, err.Error())
		default:
			fmt.Fprintf(w, "%s: captured\n", t.net)
			ok++
		}
	}
	if len(fails) > 0 || ok == 0 {
		if ok == 0 && len(fails) == 0 {
			fails = []string{"no route to the internet over IPv4 or IPv6, so there was nothing to test"}
		}
		return errors.New(strings.Join(fails, "\n"))
	}
	return nil
}

// probeFamily makes one probe connection over network ("tcp4" or "tcp6").
func probeFamily(network string, addr netip.AddrPort) (probeOutcome, error) {
	c, err := net.DialTimeout(network, addr.String(), 3*time.Second) //nolint:noctx // the probe command has no context: one dial, bounded by its timeout
	if err != nil {
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EAFNOSUPPORT) {
			return probeNoRoute, nil
		}
		return probeFailed, fmt.Errorf("%s: a connection to %s wasn't redirected (%w)", network, addr, err)
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		c.Close()
		return probeFailed, fmt.Errorf("%s: a connection to %s took no deadline (%w)", network, addr, err) // without it, a silent answer would hang the probe
	}
	go tls.Client(c, &tls.Config{ServerName: ProbeSNI}).Handshake() //nolint:errcheck,noctx // c's deadline bounds it; it fails by design: the ClientHello only carries ProbeSNI, and the catcher's plain ProbeReply is read from c below
	reply := make([]byte, len(ProbeReply))
	_, err = io.ReadFull(c, reply)
	c.Close()
	if err != nil || string(reply) != ProbeReply {
		return probeFailed, fmt.Errorf("%s: something other than the catcher answered on %s", network, addr)
	}
	return probeOK, nil
}
