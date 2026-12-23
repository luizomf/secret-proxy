package app

import (
	"bufio"
	"strings"
	"testing"
)

// TestRigResponseHeaderCase: real servers' header names reach an
// HTTP/1.1 client through the proxy as the server sent them:
// Werkzeug's over HTTP/1.1 byte for byte, nginx's over HTTP/2 in
// lowercase, as RFC 9113 has them; the framing ones canonical.
func TestRigResponseHeaderCase(t *testing.T) {
	r := needRig(t, "flask", "nginx")
	for _, tc := range []struct {
		service, host string
		want          []string
	}{
		{"flask", "flask.rig.proxytest.invalid", []string{"\r\nx-amz-meta-sha256: abc", "\r\nX-lower-MIXED: v", "\r\nContent-Type: "}},
		{"nginx", "nginx.rig.proxytest.invalid", []string{"\r\nx-amz-meta-sha256: abc", "\r\nx-lower-mixed: v", "\r\nContent-Type: "}},
	} {
		t.Run(tc.service, func(t *testing.T) {
			e := newTestEnv(t)
			r.route(e, tc.host, tc.service)
			e.editConfig(t, func(c *Config) { c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, tc.host) })
			c := e.rawConnect(t, tc.host+":443", tc.host)
			head := clientHead(t, c, bufio.NewReader(c), tc.host, "/meta")
			for _, w := range tc.want {
				if !strings.Contains(head, w) {
					t.Errorf("no %q in\n%s", w, head)
				}
			}
		})
	}
}
