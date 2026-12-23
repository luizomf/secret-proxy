package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// JWT makes a secret's stored value a private key, and its placeholder
// stand for a short-lived JWT the proxy signs with it: APIs
// that take a self-signed JWT as the credential itself (a GitHub App,
// APNs, App Store Connect, Google's self-signed JWT access, an Azure
// certificate assertion). The key never leaves the proxy; the agent
// holds a placeholder that never expires. One token is signed and reused
// until shortly before it expires (APNs refuses tokens renewed more often
// than every 20 minutes), as oauth's access tokens are (tokens.go).
type JWT struct {
	// Claims: the fixed claims (iss, aud, sub, scope...), as JSON. The
	// proxy adds iat and nbf (a minute back, for clock drift), exp and a
	// random jti; null leaves one of those out ("exp": null).
	Claims map[string]json.RawMessage `json:"claims,omitzero"`
	// Header: more header fields (kid, x5t#S256), strings. alg comes from
	// the key; typ is JWT unless set here.
	Header map[string]string `json:"header,omitzero"`
	// Alg: PS256 instead of RS256 for an RSA key (Entra wants it). Other
	// keys have one alg each.
	Alg string `json:"alg,omitzero"`
	// ExpiresIn: seconds from iat to exp (default 600, GitHub's most).
	ExpiresIn int `json:"expires_in,omitzero"`
	// SingleUse: a new token (a new jti) for every request, for servers
	// that take each assertion once (Okta, Keycloak). Otherwise one token
	// is reused until near its exp (APNs refuses one renewed more often
	// than every 20 minutes).
	SingleUse bool `json:"single_use,omitzero"`
}

const jwtDefaultLife = 600

// jwtSkew backdates iat: a server whose clock runs behind would refuse a
// token issued "in the future".
var jwtSkew = time.Minute

// jwtOwned are the claims the proxy writes; the config may only drop them.
var jwtOwned = []string{"iat", "nbf", "exp", "jti"}

func (j *JWT) validate() error {
	if j.ExpiresIn != 0 && (j.ExpiresIn < 120 || j.ExpiresIn > 24*3600) {
		return fmt.Errorf("jwt: expires_in %d: 120 to 86400 seconds (GitHub takes 600 at most, APNs wants 3000)", j.ExpiresIn)
	}
	if j.Alg != "" && j.Alg != "RS256" && j.Alg != "PS256" {
		return fmt.Errorf("jwt: alg %q: RS256 or PS256 (for an RSA key; other keys have one alg each)", j.Alg)
	}
	for k, v := range j.Header {
		switch {
		case k == "" || strings.EqualFold(k, "alg"):
			return fmt.Errorf(`jwt: header can't set %q (alg comes from the key, or "alg": "PS256" beside header)`, k)
		case k == "typ" && v == "":
			return errors.New("jwt: header typ is empty (leave it out for JWT)")
		case strings.ContainsFunc(v, isCtl):
			return fmt.Errorf("jwt: header %s has control characters", k)
		}
	}
	for k, v := range j.Claims {
		null := string(bytes.TrimSpace(v)) == "null"
		switch {
		case k == "":
			return errors.New("jwt: a claim with no name")
		case slices.Contains(jwtOwned, k) && !null:
			return fmt.Errorf(`jwt: claims can't set %q: the proxy writes iat, nbf, exp and jti per token ("%s": null leaves it out)`, k, k)
		case !slices.Contains(jwtOwned, k) && null:
			return fmt.Errorf(`jwt: claim %q is null: leave it out instead (null only drops iat, nbf, exp or jti)`, k)
		}
	}
	return nil
}

func (j *JWT) life() time.Duration {
	if j.ExpiresIn == 0 {
		return jwtDefaultLife * time.Second
	}
	return time.Duration(j.ExpiresIn) * time.Second
}

// jwtKey reads a signing key as a user has it (PEM: PKCS #8, PKCS #1 or
// SEC 1; or a service-account key file's JSON, for its private_key) or
// as the store keeps it (base64 of PKCS #8 DER), and checks it is one the
// proxy signs with. Errors never quote it.
func jwtKey(v string) (crypto.Signer, string, error) {
	if t := strings.TrimSpace(v); strings.HasPrefix(t, "{") {
		var f struct {
			PrivateKey string `json:"private_key"`
		}
		if json.Unmarshal([]byte(t), &f) != nil || f.PrivateKey == "" {
			return nil, "", errors.New(`JSON with no "private_key" (a service-account key file has one)`)
		}
		v = f.PrivateKey
	}
	k, err := parseClientKey(v)
	if err != nil {
		return nil, "", err
	}
	switch k := k.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, "", errors.New("an RSA key under 2048 bits")
		}
		return k, "RS256", nil
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return k, "ES256", nil
		case elliptic.P384():
			return k, "ES384", nil
		case elliptic.P521():
			return k, "ES512", nil
		}
		return nil, "", errors.New("an ECDSA key on a curve JWT doesn't name (P-256, P-384 or P-521)")
	case ed25519.PrivateKey:
		return k, "EdDSA", nil
	}
	return nil, "", errors.New("a key type JWT doesn't sign with (RSA, ECDSA or Ed25519)")
}

// jwtKeyValue turns a key as a user has it into the one line the store
// keeps: base64 of its PKCS #8 DER.
func jwtKeyValue(in string) (string, error) {
	k, _, err := jwtKey(in)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// sign makes a JWT with the stored key, issued at now, and returns it
// with how long it stays good from now.
func (j *JWT) sign(stored string, now time.Time) (string, time.Duration, error) {
	key, alg, err := jwtKey(stored)
	if err != nil {
		return "", 0, err
	}
	if j.Alg != "" && j.Alg != alg {
		if alg != "RS256" {
			return "", 0, fmt.Errorf("alg %s needs an RSA key, and this one signs %s", j.Alg, alg)
		}
		alg = j.Alg
	}
	hdr := map[string]string{"alg": alg, "typ": "JWT"}
	maps.Copy(hdr, j.Header)
	iat := now.Add(-jwtSkew)
	exp := iat.Add(j.life())
	jti := make([]byte, 16)
	rand.Read(jti)
	claims := map[string]json.RawMessage{
		"iat": json.RawMessage(fmt.Sprint(iat.Unix())),
		"nbf": json.RawMessage(fmt.Sprint(iat.Unix())),
		"exp": json.RawMessage(fmt.Sprint(exp.Unix())),
		"jti": json.RawMessage(`"` + base64.RawURLEncoding.EncodeToString(jti) + `"`),
	}
	for k, v := range j.Claims {
		if string(bytes.TrimSpace(v)) == "null" {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	h, err := json.Marshal(hdr)
	if err != nil {
		return "", 0, err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", 0, err
	}
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sig, err := jwtSignature(key, alg, []byte(signing))
	if err != nil {
		return "", 0, err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), exp.Sub(now), nil
}

// jwtSignature signs msg as alg names (RFC 7518): PKCS #1 v1.5 for RSA,
// R||S at the curve's fixed width for ECDSA (not DER), Ed25519 as is.
func jwtSignature(key crypto.Signer, alg string, msg []byte) ([]byte, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		sum := sha256.Sum256(msg)
		if alg == "PS256" {
			return rsa.SignPSS(rand.Reader, k, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
		return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	case *ecdsa.PrivateKey:
		var digest []byte
		switch alg {
		case "ES256":
			s := sha256.Sum256(msg)
			digest = s[:]
		case "ES384":
			s := sha512.Sum384(msg)
			digest = s[:]
		default:
			s := sha512.Sum512(msg)
			digest = s[:]
		}
		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			return nil, err
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out, nil
	case ed25519.PrivateKey:
		return ed25519.Sign(k, msg), nil
	}
	return nil, errors.New("unsupported key")
}

// signedJWT is s's current JWT: held, or signed now with the stored key
// (managed: one signing at a time, reused until shortly before exp).
func (p *Proxy) signedJWT(ctx context.Context, secrets *store.Cache, s *Secret) (string, error) {
	// A token is good for the key and the binding it came from: a new key
	// or other claims sign again.
	if s.JWT.SingleUse {
		stored, err := s.plain(p.current(secrets, s.Name, false)) //nolint:contextcheck // what current may start (the rotation retry loop) outlives the request, so it takes no request context
		if err != nil {
			return "", err
		}
		tok, _, err := s.JWT.sign(stored, time.Now())
		if err != nil {
			return "", &tokenEndpointError{fmt.Sprintf("%s: the stored key can't sign: %v (secret-proxy set %s < KEY_FILE)", s.Name, err, s.Name)}
		}
		return tok, nil
	}
	from := func(stored string) string { return digest(stored + "\x00" + s.binding()) }
	t, err := p.managed(ctx, s.Name, func(fresh bool) (string, error) { return s.plain(p.current(secrets, s.Name, fresh)) }, from, //nolint:contextcheck // what current may start (the rotation retry loop) outlives the request, so it takes no request context
		func(_ context.Context, stored string, now time.Time) (*managedToken, error) {
			tok, life, err := s.JWT.sign(stored, now)
			if err != nil {
				err = &tokenEndpointError{fmt.Sprintf("%s: the stored key can't sign: %v (secret-proxy set %s < KEY_FILE)", s.Name, err, s.Name)}
				return &managedToken{from: from(stored), failed: err, failUntil: now.Add(tokenRetry)}, err
			}
			// Wall clock, not monotonic: across a sleep the token's exp
			// passes while the monotonic clock stands still.
			return &managedToken{at: tok, renewAt: renewAt(now, life).Round(0), got: now.Round(0), from: from(stored)}, nil
		})
	if err != nil {
		return "", err
	}
	return t.at, nil
}
