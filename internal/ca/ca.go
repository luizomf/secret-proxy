// Package ca is the proxy's local certificate authority: it creates and
// loads the CA, mints a leaf certificate per host, and writes the bundle
// clients trust.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/luizomf/secret-proxy/internal/files"
)

// CA is the proxy's own certificate authority. It signs short-lived leaf
// certificates for bound hosts only, and its certificate says so: name
// constraints limit it to those hosts, so clients that trust it reject
// anything else it signs, even if the key leaks. The key lives in the
// state directory, mode 0600, and never leaves this process otherwise.
type CA struct {
	Dir     string
	key     *ecdsa.PrivateKey // nil when loaded by LoadCert
	leafKey *ecdsa.PrivateKey

	mu     sync.Mutex
	cert   *x509.Certificate
	leaves map[string]*tls.Certificate
}

// KeyFile and CertFile are the CA's files in its folder; leafLife is how
// long a leaf certificate lasts.
const (
	KeyFile  = "ca.key"
	CertFile = "ca.pem"
	leafLife = 7 * 24 * time.Hour
)

// LoadOrCreate reads the CA from dir, creating the key on first run. A
// missing certificate (first run, or a crash before it was written) is
// issued again for the same key, limited to no host at all until LimitTo
// names the bound ones.
func LoadOrCreate(dir string) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory, and 0700 keeps other users out
		return nil, err
	}
	keyPath, certPath := filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile)
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		if err := createKey(keyPath); err != nil {
			return nil, err
		}
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is mode %v; want 0600 (chmod 600 it)", keyPath, fi.Mode().Perm())
	}
	keyPEM, err := os.ReadFile(keyPath) //nolint:gosec // G304: the CA key in the state dir, its mode checked above
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, fmt.Errorf("bad PEM in %s", keyPath)
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ECDSA key", keyPath)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	ca := &CA{Dir: dir, key: key, leafKey: leafKey, leaves: map[string]*tls.Certificate{}}
	if certPEM, err := os.ReadFile(certPath); err == nil { //nolint:gosec // G304: the CA certificate in the state dir
		if cb, _ := pem.Decode(certPEM); cb != nil {
			if cert, err := x509.ParseCertificate(cb.Bytes); err == nil && key.PublicKey.Equal(cert.PublicKey) {
				ca.cert = cert
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if ca.cert == nil {
		if _, err := ca.LimitTo(nil); err != nil {
			return nil, err
		}
	}
	return ca, nil
}

// LoadCert is the CA's certificate alone (no key), for a process that
// only refuses it (smtp-relay); nil when the proxy hasn't made one yet.
func LoadCert(dir string) (*CA, error) {
	b, err := os.ReadFile(filepath.Join(dir, CertFile)) //nolint:gosec // G304: the CA certificate in the state dir
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil //nolint:nilnil // no CA made yet: nothing to refuse, as documented
	}
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(b)
	if cb == nil {
		return nil, fmt.Errorf("bad PEM in %s", filepath.Join(dir, CertFile))
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{Dir: dir, cert: cert}, nil
}

func createKey(keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	// O_EXCL: never overwrite an existing key.
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the CA key in the state dir, never overwritten
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: kder}); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// caTemplate is the CA certificate allowed to vouch only for hosts
// (config patterns: "name:port", "*.suffix:port", IP literals).
func caTemplate(hosts []string) *x509.Certificate {
	host, _ := os.Hostname()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          RandSerial(),
		Subject:               pkix.Name{CommonName: "secret-proxy CA " + host, Organization: []string{"secret-proxy"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,

		PermittedDNSDomainsCritical: true,
	}
	dns, ips := map[string]bool{}, map[string]*net.IPNet{}
	for _, h := range hosts {
		name := h
		if n, _, err := net.SplitHostPort(h); err == nil {
			name = n
		}
		// "x.com" as a constraint covers x.com and everything under it.
		name = strings.TrimPrefix(name, "*.")
		if ip := net.ParseIP(name); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			n := &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)}
			ips[n.String()] = n
		} else if name != "" {
			dns[name] = true
		}
	}
	// A constraint type left empty would allow every name of that type.
	if len(dns) == 0 {
		dns["invalid"] = true // the reserved TLD: no real host
	}
	tmpl.PermittedDNSDomains = append(tmpl.PermittedDNSDomains, slices.Sorted(maps.Keys(dns))...)
	for _, k := range slices.Sorted(maps.Keys(ips)) {
		tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, ips[k])
	}
	if len(ips) == 0 {
		_, v4, _ := net.ParseCIDR("0.0.0.0/0")
		_, v6, _ := net.ParseCIDR("::/0")
		tmpl.ExcludedIPRanges = []*net.IPNet{v4, v6}
	}
	return tmpl
}

func limits(c *x509.Certificate) string {
	return fmt.Sprint(c.PermittedDNSDomainsCritical, c.ExtKeyUsage, c.PermittedDNSDomains, c.ExcludedDNSDomains,
		netStrings(c.PermittedIPRanges), netStrings(c.ExcludedIPRanges))
}

func netStrings(ns []*net.IPNet) []string {
	var out []string
	for _, n := range ns {
		out = append(out, n.String())
	}
	return out
}

// LimitTo makes the CA certificate valid for exactly these hosts, issuing
// it again (same key) when the set changed. Clients must then read the new
// ca.pem/bundle.pem: a process that loaded the old one keeps the old set.
func (ca *CA) LimitTo(hosts []string) (changed bool, err error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	tmpl := caTemplate(hosts)
	if ca.cert != nil && limits(ca.cert) == limits(tmpl) {
		return false, nil
	}
	// Another process (add, remove) may have issued it already: take that
	// one, so ca.pem keeps the time it really changed (doctor reads it).
	if b, err := os.ReadFile(filepath.Join(ca.Dir, CertFile)); err == nil {
		if cb, _ := pem.Decode(b); cb != nil {
			if c, err := x509.ParseCertificate(cb.Bytes); err == nil && ca.key.PublicKey.Equal(c.PublicKey) && limits(c) == limits(tmpl) {
				ca.cert = c
				return true, nil
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ca.key.PublicKey, ca.key)
	if err != nil {
		return false, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return false, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := files.WriteAtomic(filepath.Join(ca.Dir, CertFile), certPEM, 0o644); err != nil {
		return false, err
	}
	ca.cert = cert
	return true, nil
}

// PrivateKey is the CA's signing key, nil for a CA loaded by LoadCert
// (its certificate only).
func (ca *CA) PrivateKey() *ecdsa.PrivateKey { return ca.key }

// Certificate is the current CA certificate.
func (ca *CA) Certificate() *x509.Certificate {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.cert
}

// Leaf returns a certificate for host, signed by the CA, cached until it
// gets close to expiry.
func (ca *CA) Leaf(host string) (*tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.leaves[host]; ok && time.Until(c.Leaf.NotAfter) > time.Hour {
		return c, nil
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: RandSerial(),
		Subject:      pkix.Name{Organization: []string{"secret-proxy leaf"}}, // the name is in the SAN
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &ca.leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ca.leafKey, Leaf: leaf}
	ca.leaves[host] = c
	return c, nil
}

// RandSerial is a random 127-bit certificate serial number.
func RandSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

// IDHeader carries ID on the proxy's own answer to a plain GET, so
// setup and doctor can tell this state's proxy from another one.
const IDHeader = "Secret-Proxy-Ca"

// ID names a CA key: the start of the SHA-256 of its public key. It
// stays the same when the certificate is issued again.
func ID(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:8])
}

// publicRootFiles are where each OS keeps its public CA bundle; the first
// one found wins.
var publicRootFiles = []string{
	"/etc/ssl/cert.pem", // macOS, Alpine; a link on Fedora
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // Fedora, RHEL
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Arch
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
	"/etc/pki/tls/certs/ca-bundle.crt",                  // older RHEL-family
}

// WriteBundle writes bundle.pem: public roots + extra roots + the proxy CA,
// for clients whose CA variable replaces their default roots.
func WriteBundle(dir string, extra []string) (string, error) {
	var out []byte
	found := false
	for _, f := range publicRootFiles {
		if b, err := os.ReadFile(f); err == nil { //nolint:gosec // G304: the system's fixed CA bundle paths
			out = append(out, b...)
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("no public root bundle found in %v", publicRootFiles)
	}
	for _, f := range append(extra, filepath.Join(dir, CertFile)) {
		b, err := os.ReadFile(files.ExpandHome(f))
		if err != nil {
			return "", err
		}
		out = append(out, '\n')
		out = append(out, b...)
	}
	path := filepath.Join(dir, "bundle.pem")
	return path, files.WriteAtomic(path, out, 0o644)
}
