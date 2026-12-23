package app

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// SCRAM (RFC 5802, RFC 7677), the client's side, for the Postgres and
// MongoDB relays. The server must prove it knows the password too (its
// signature is checked), and its iteration count is bounded: an
// impersonating server can't make a proof cheap to brute-force, nor
// make the relay spin.

const (
	scramMinIter = 4096
	scramMaxIter = 1 << 20
)

type scramClient struct {
	h        func() hash.Hash
	password string // already prepared (asciiPassword, Mongo's SHA-1 digest)
	gs2      string // "n,," or "p=tls-server-end-point,,"
	cbData   []byte // channel binding data, with gs2 "p=..."
	nonce    string
	first    string // client-first-message-bare
	sig      []byte // the server signature expected in server-final
}

// newSCRAM starts a SCRAM exchange as user ("" for Postgres, which takes
// the user from the startup message). cbData, if any, binds it to the
// TLS connection (tls-server-end-point).
func newSCRAM(h func() hash.Hash, user, password string, cbData []byte) *scramClient {
	b := make([]byte, 24)
	rand.Read(b)
	c := &scramClient{h: h, password: password, gs2: "n,,", nonce: base64.StdEncoding.EncodeToString(b)}
	if cbData != nil {
		c.gs2, c.cbData = "p=tls-server-end-point,,", cbData
	}
	c.first = "n=" + scramName(user) + ",r=" + c.nonce
	return c
}

// scramName escapes a SCRAM username ('=' and ',').
func scramName(u string) string {
	return strings.NewReplacer("=", "=3D", ",", "=2C").Replace(u)
}

// clientFirst is the client-first-message.
func (c *scramClient) clientFirst() string { return c.gs2 + c.first }

// clientFinal answers server-first-message with the client's proof.
func (c *scramClient) clientFinal(serverFirst string) (string, error) {
	attrs := strings.Split(serverFirst, ",")
	if len(attrs) < 3 || !strings.HasPrefix(attrs[0], "r=") || !strings.HasPrefix(attrs[1], "s=") || !strings.HasPrefix(attrs[2], "i=") {
		if strings.HasPrefix(serverFirst, "m=") {
			return "", errors.New("SCRAM: the server asks for an extension the relay doesn't know")
		}
		return "", errors.New("SCRAM: malformed server-first-message")
	}
	nonce := attrs[0][2:]
	if !strings.HasPrefix(nonce, c.nonce) || len(nonce) == len(c.nonce) {
		return "", errors.New("SCRAM: the server's nonce doesn't extend the relay's")
	}
	salt, err := base64.StdEncoding.DecodeString(attrs[1][2:])
	if err != nil || len(salt) == 0 {
		return "", errors.New("SCRAM: bad salt")
	}
	iter, err := strconv.Atoi(attrs[2][2:])
	if err != nil || iter < scramMinIter || iter > scramMaxIter {
		return "", fmt.Errorf("SCRAM: iteration count outside %d-%d", scramMinIter, scramMaxIter)
	}
	salted, err := pbkdf2.Key(c.h, c.password, salt, iter, c.h().Size())
	if err != nil {
		return "", err
	}
	clientKey := scramHMAC(c.h, salted, "Client Key")
	stored := c.h()
	stored.Write(clientKey)
	finalBare := "c=" + base64.StdEncoding.EncodeToString(append([]byte(c.gs2), c.cbData...)) + ",r=" + nonce
	auth := c.first + "," + serverFirst + "," + finalBare
	clientSig := scramHMAC(c.h, stored.Sum(nil), auth)
	proof := make([]byte, len(clientKey))
	for i := range proof {
		proof[i] = clientKey[i] ^ clientSig[i]
	}
	c.sig = scramHMAC(c.h, scramHMAC(c.h, salted, "Server Key"), auth)
	return finalBare + ",p=" + base64.StdEncoding.EncodeToString(proof), nil
}

// verify checks server-final-message: the server knew the password.
func (c *scramClient) verify(serverFinal string) error {
	if c.sig == nil {
		return errors.New("SCRAM: server-final before the proof")
	}
	if e, ok := strings.CutPrefix(serverFinal, "e="); ok {
		return fmt.Errorf("SCRAM: the server refused: %s", clip(e))
	}
	v, _, _ := strings.Cut(serverFinal, ",")
	v, ok := strings.CutPrefix(v, "v=")
	got, err := base64.StdEncoding.DecodeString(v)
	if !ok || err != nil || subtle.ConstantTimeCompare(got, c.sig) != 1 {
		return errors.New("SCRAM: the server's signature doesn't match (not the server that holds this password)")
	}
	return nil
}

func scramHMAC(h func() hash.Hash, key []byte, msg string) []byte {
	m := hmac.New(h, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// asciiPassword is SASLprep for the passwords the relay supports:
// printable ASCII is its own SASLprep. Anything else would need Unicode
// normalization the relay doesn't do, so it fails closed rather than
// send a proof of the wrong string.
func asciiPassword(pw string) (string, error) {
	for i := range len(pw) {
		if pw[i] < 0x20 || pw[i] > 0x7e {
			return "", errors.New("the stored password has characters outside printable ASCII, which this relay's SCRAM doesn't prepare (SASLprep)")
		}
	}
	return pw, nil
}

// tlsServerEndPoint is RFC 5929's channel binding data for cs: the
// server certificate's hash, with the hash of its signature (SHA-256 for
// MD5 and SHA-1). nil when the signature has no such hash (Ed25519):
// the exchange then goes without binding.
func tlsServerEndPoint(cs *tls.ConnectionState) []byte {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil
	}
	cert := cs.PeerCertificates[0]
	var h hash.Hash
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS:
		h = sha256.New()
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		h = sha512.New384()
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		h = sha512.New()
	default:
		return nil
	}
	h.Write(cert.Raw)
	return h.Sum(nil)
}
