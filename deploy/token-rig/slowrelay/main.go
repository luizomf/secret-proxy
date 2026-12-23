// slowrelay is the token rig's slow token endpoint: a TLS reverse proxy
// in front of Keycloak that forwards each token request at once (so
// Keycloak rotates the refresh token then) and holds the answer back for
// as many seconds as the delay file says. A stop that lands in that
// window must wait for the answer: it holds the only copy of the login.
//
//	slowrelay -listen 127.0.0.1:8443 -cert c.crt -key c.key -ca ca.crt \
//	  -to https://keycloak.rig.test:8443 -delay-file /work/slow.delay
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8443", "")
	cert := flag.String("cert", "", "")
	key := flag.String("key", "", "")
	ca := flag.String("ca", "", "")
	to := flag.String("to", "", "")
	delayFile := flag.String("delay-file", "", "")
	flag.Parse()
	target, err := url.Parse(*to)
	if err != nil {
		log.Fatal(err)
	}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	rp := &httputil.ReverseProxy{
		Rewrite:   func(pr *httputil.ProxyRequest) { pr.SetURL(target) },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}},
		ModifyResponse: func(resp *http.Response) error {
			if strings.HasSuffix(resp.Request.URL.Path, "/token") {
				b, _ := os.ReadFile(*delayFile)
				if s, err := strconv.ParseFloat(strings.TrimSpace(string(b)), 64); err == nil && s > 0 {
					log.Printf("holding a token answer %gs", s)
					time.Sleep(time.Duration(s * float64(time.Second)))
				}
			}
			return nil
		},
	}
	log.Fatal(http.ListenAndServeTLS(*listen, *cert, *key, rp))
}
