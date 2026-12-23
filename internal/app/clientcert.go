package app

import (
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
)

// Client certificates (mTLS). A secret with client_cert is a private key
// (its stored value) and the certificate file that goes with it, which
// is public and lives next to the config. The proxy presents them to the
// secret's hosts when they ask for a client certificate; the client
// holds neither (a kubeconfig with no user credentials, curl without
// --cert). Its placeholder, if any, only picks it among several (the
// Secret-Proxy-Cert header): every request a client that
// may use it sends to its hosts, within its scope, carries it, so it is
// never presented on a connection host capture brought in (one where the
// client never chose the proxy: a browser on a page that links there).

// loadClientCerts reads each client-cert secret's certificate file and
// watches it with the config's list files, so a renewed certificate
// applies without touching the config.
func (c *Config) loadClientCerts() error {
	if c.stamps == nil {
		c.stamps = fileStamps{}
	}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.ClientCert == "" {
			continue
		}
		b, err := c.readWatched(s.ClientCert)
		if err != nil {
			return fmt.Errorf("secret %s: client_cert: %w", s.Name, err)
		}
		if s.certChain, err = parseCertChain(b); err != nil {
			return fmt.Errorf("secret %s: client_cert %s: %w", s.Name, s.ClientCert, err)
		}
		if s.ServerCA == "" {
			continue
		}
		if s.serverCA, err = c.readWatched(s.ServerCA); err != nil {
			return fmt.Errorf("secret %s: server_ca: %w", s.Name, err)
		}
		if _, err := parseCertChain(s.serverCA); err != nil {
			return fmt.Errorf("secret %s: server_ca %s: %w", s.Name, s.ServerCA, err)
		}
	}
	return nil
}

// readWatched reads a file the config names (relative to its folder) and
// stamps it with the stat of the very file read, so a write after the
// read is seen as a change.
func (c *Config) readWatched(name string) ([]byte, error) {
	path := listPath(name, c.dir)
	c.files = append(c.files, path)
	f, err := os.Open(path) //nolint:gosec // G304: a list file the user's config names
	if err != nil {
		c.stamps[path] = fileStamp(os.Stat(path))
		return nil, err
	}
	defer f.Close()
	c.stamps[path] = fileStamp(f.Stat())
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

// parseCertChain reads the certificates of a PEM file, leaf first. A
// private key in it is refused: it belongs in the store, not in a file
// next to the config.
func parseCertChain(b []byte) ([][]byte, error) {
	var chain [][]byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		switch {
		case strings.Contains(blk.Type, "PRIVATE KEY"):
			return nil, errors.New("it holds a private key: store the key with `secret-proxy set NAME < FILE` and keep only the certificate in this file")
		case blk.Type == "CERTIFICATE":
			if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
				return nil, err
			}
			chain = append(chain, blk.Bytes)
		}
	}
	if len(chain) == 0 {
		return nil, errors.New("no PEM certificate in it")
	}
	return chain, nil
}

// clientKeyValue turns a private key as a user has it (PEM, from a file
// or a kubeconfig's client-key-data) into the one line the store keeps:
// base64 of its PKCS #8 DER. The key must match the secret's certificate.
func (s *Secret) clientKeyValue(in string) (string, error) {
	key, err := parseClientKey(in)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	v := base64.StdEncoding.EncodeToString(der)
	if _, err := s.clientCertificate(v); err != nil {
		return "", err
	}
	return v, nil
}

// parseClientKey reads a private key: PEM (PKCS #8, PKCS #1 or SEC 1),
// base64 of its DER (as the store keeps it) or base64 of its PEM (a
// kubeconfig's client-key-data). Errors never quote it.
func parseClientKey(v string) (crypto.PrivateKey, error) {
	var der []byte
	if blk, _ := pem.Decode([]byte(strings.TrimSpace(v))); blk != nil {
		// The first private key block: openssl writes EC PARAMETERS before
		// one, and a file may hold the certificate too.
		for rest := []byte(strings.TrimSpace(v)); blk != nil && !strings.HasSuffix(blk.Type, "PRIVATE KEY"); {
			blk, rest = pem.Decode(rest)
		}
		switch {
		case blk == nil:
			return nil, errors.New("no PEM private key in it")
		case blk.Type == "ENCRYPTED PRIVATE KEY" || blk.Headers["Proc-Type"] != "":
			return nil, errors.New("the PEM private key is encrypted: decrypt it first (openssl pkey -in KEY), straight into set")
		}
		der = blk.Bytes
	} else {
		var err error
		if der, err = base64.StdEncoding.DecodeString(strings.TrimSpace(v)); err != nil {
			return nil, errors.New("not a PEM private key, nor base64 of one")
		}
		if strings.HasPrefix(string(der), "-----BEGIN") { // a kubeconfig's client-key-data
			return parseClientKey(string(der))
		}
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, errors.New("a private key the proxy can't read (PKCS #8, PKCS #1 or SEC 1; RSA, ECDSA or Ed25519)")
}

// clientCertificate is the TLS certificate the proxy presents for s: its
// chain with the stored key, which must belong to the leaf.
func (s *Secret) clientCertificate(stored string) (*tls.Certificate, error) {
	if len(s.certChain) == 0 {
		return nil, errors.New(s.Name + ": client_cert not loaded")
	}
	key, err := parseClientKey(stored)
	if err != nil {
		return nil, fmt.Errorf("%s: stored value: %w", s.Name, err)
	}
	leaf, err := x509.ParseCertificate(s.certChain[0])
	if err != nil {
		return nil, err
	}
	pub, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil, fmt.Errorf("%s: stored key has no public half", s.Name)
	}
	if eq, ok := pub.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !eq.Equal(leaf.PublicKey) {
		return nil, fmt.Errorf("%s: the stored key doesn't belong to client_cert's certificate", s.Name)
	}
	return &tls.Certificate{Certificate: s.certChain, PrivateKey: key, Leaf: leaf}, nil
}

// presented is a client certificate a request goes upstream with, and
// the fingerprint of chain and key that keys its connection pool.
type presented struct {
	secret string
	fp     string
	cert   *tls.Certificate
	roots  *x509.CertPool // server_ca, when the secret names one
}

func newPresented(s *Secret, stored string) (*presented, error) {
	cert, err := s.clientCertificate(stored)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	for _, c := range cert.Certificate {
		h.Write(c)
	}
	h.Write([]byte{0})
	h.Write([]byte(stored))
	h.Write([]byte{0})
	h.Write(s.serverCA)
	cc := &presented{secret: s.Name, fp: hex.EncodeToString(h.Sum(nil)), cert: cert}
	if len(s.serverCA) > 0 {
		cc.roots = x509.NewCertPool()
		cc.roots.AppendCertsFromPEM(s.serverCA)
	}
	return cc, nil
}

// certHeader picks one of several client certificates bound to a host
// for a request: its value is that client_cert secret's placeholder. The
// proxy reads it and strips it; it never goes upstream.
const certHeader = "Secret-Proxy-Cert"

// clientCertFor is the client-cert secret a request presents upstream:
// the one its Secret-Proxy-Cert header names (marker: the header's
// values), else the one bound to host:port that the client (sb) may use
// and whose scope takes the path; never on a captured connection. Two
// of them and no header is a refusal, since nothing says which one the
// client meant; so is a header naming one that can't go here (no
// fallback to another), and a TLS handshake that didn't name the host,
// as for a swap.
func (c *Config) clientCertFor(sb *Sandbox, host, port string, captured bool, sni string, u *url.URL, marker []string) (*Secret, error) {
	var found []*Secret
	if len(marker) > 0 {
		if len(marker) > 1 {
			return nil, &refusal{"more than one " + certHeader + " header: send one, the placeholder of the client certificate to present", "several " + certHeader + " headers"}
		}
		var s *Secret
		for i := range c.Secrets {
			if cs := &c.Secrets[i]; cs.ClientCert != "" && cs.Placeholder != "" && cs.Placeholder == marker[0] {
				s = cs
			}
		}
		// Never quoted back: a key may sit there.
		switch {
		case s == nil:
			return nil, &refusal{certHeader + " names no client certificate: its value is the placeholder of a client_cert secret (`secret-proxy env` prints them)", certHeader + " names no client certificate"}
		case captured:
			return nil, &refusal{s.Name + " picked by " + certHeader + " on a connection host capture brought in: a client certificate goes only to programs that use the proxy on purpose (HTTPS_PROXY, a sandbox)", s.Name + " picked on a captured connection"}
		}
		if err := usable(s, sb, host, port, true, u); err != nil {
			return nil, err
		}
		found = []*Secret{s}
	} else {
		for i := range c.Secrets {
			s := &c.Secrets[i]
			if s.ClientCert != "" && !captured && sb.mayUse(s) && s.boundTo(host, port) && s.inScope(u.EscapedPath()) {
				found = append(found, s)
			}
		}
	}
	switch {
	case len(found) == 0:
		return nil, nil //nolint:nilnil // no client certificate applies here: the common case, not an error
	case len(found) > 1:
		return nil, &refusal{
			fmt.Sprintf("client certificates %s and %s both apply here; pick one with the header %s: %s, or %s", found[0].Name, found[1].Name, certHeader, certPick(found[0], sb), certPick(found[1], sb)),
			"two client certificates apply",
		}
	case sni != host && net.ParseIP(host) == nil:
		return nil, &blocked{reason: reasonNoSNI}
	}
	return found[0], nil
}

// certPick is what a client (sb; nil: the host) sends in certHeader to
// pick the client certificate s: the variable holding its placeholder,
// or, with none, how to give it one.
func certPick(s *Secret, sb *Sandbox) string {
	if s.Placeholder == "" {
		return s.Name + " (give it a placeholder in the config first: 16+ characters, like " + s.Name + "-proxymanaged-cert)"
	}
	v := s.Name // host: env exports it under its name
	if sb != nil {
		for _, g := range sb.Secrets {
			if gv, gn := grantParts(g); gn == s.Name {
				v = gv // the sandbox's own variable for it
			}
		}
	}
	return "$" + v
}
