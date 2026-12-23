//go:build !linux && !darwin

package capture

import (
	"errors"
	"net/netip"
)

// Run refuses: host capture needs Linux, or the macOS capturemac build.
func Run([]string, func(string) (string, error)) error {
	return errors.New("host capture works on Linux only so far; elsewhere programs opt in with `secret-proxy env` or `secret-proxy run`")
}

const captureMinUID = 1000

// User: no catcher, so no catcher user.
const User = ""

// On: no host capture on this system.
func On(int) (on, known bool) { return false, true }

// hostOnLink6: no capture rules here, so no prefix they leave alone.
func hostOnLink6() []netip.Prefix { return nil }

// hostRouteIf: no capture rules here, so no route they follow.
var hostRouteIf func(netip.AddrPort) string

// hostDaemonState: no capture daemon here.
var hostDaemonState func() daemonState
