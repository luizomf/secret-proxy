//go:build !linux && !darwin

package app

import (
	"errors"
	"net"
	"net/netip"
)

// No socket lookup here: the host's listeners refuse every local peer
// (peer.go), so run the proxy on Linux or macOS.
func peerUID(client, server netip.AddrPort) (int, error) {
	return -1, errors.New("this OS has no socket owner lookup in secret-proxy")
}

func socketProgram(clientSocket) (string, error) {
	return "", errors.New("this OS has no socket owner lookup in secret-proxy")
}

func catcherTokenOK(string) bool { return false }

// unixPeer: no peer credentials here, so the store socket trusts no one.
func unixPeer(net.Conn) (uid, pid int, err error) {
	return -1, -1, errors.New("this OS has no Unix socket peer lookup in secret-proxy")
}
