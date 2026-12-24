package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"testing"
)

// BenchmarkThroughput measures the proxy's own cost on loopback, where
// the network is not the bottleneck: 32 MiB per op over a new connection.
//
//	go test -run '^$' -bench Throughput
func BenchmarkThroughput(b *testing.B) {
	e := newTestEnv(b)
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	pool.AddCert(e.proxyCA.Certificate())
	direct := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, n, e.upstream.Listener.Addr().String())
		},
	}}
	cases := []struct {
		name, url, auth string
		c               *http.Client
	}{
		{"direct", "https://other.proxytest.invalid/big", "", direct},
		{"tunnel", "https://other.proxytest.invalid/big", "", e.client()},
		{"intercept", "https://" + apiHost + "/big", "", e.client()},
		{"intercept+swap+scrub", "https://" + apiHost + "/big", "Bearer " + ph, e.client()},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(32 << 20)
			for b.Loop() {
				req, _ := http.NewRequest(http.MethodGet, tc.url, nil)
				if tc.auth != "" {
					req.Header.Set("Authorization", tc.auth)
				}
				resp, err := tc.c.Do(req)
				if err != nil {
					b.Fatal(err)
				}
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if n != 32<<20 {
					b.Fatalf("got %d bytes", n)
				}
			}
		})
	}
}

// BenchmarkShortCalls measures many small calls, each on a connection of
// its own, as a shell loop of curl makes them: what the proxy does once per
// connection shows here.
//
//	go test -run '^$' -bench ShortCalls
func BenchmarkShortCalls(b *testing.B) {
	e := newTestEnv(b)
	for name, url := range map[string]string{"tunnel": "https://other.proxytest.invalid/x", "intercept": "https://" + apiHost + "/x"} {
		b.Run(name, func(b *testing.B) {
			c := e.client()
			c.Transport.(*http.Transport).DisableKeepAlives = true
			for b.Loop() {
				req, _ := http.NewRequest(http.MethodGet, url, nil)
				req.Header.Set("Authorization", "Bearer "+ph)
				resp, err := c.Do(req)
				if err != nil {
					b.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		})
	}
}
