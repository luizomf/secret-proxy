package app

import (
	"crypto"
	"crypto/md5" //nolint:gosec // G501: OCI's key fingerprint is MD5 by definition; no security use
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// OCI request signing (Oracle Cloud's HTTP Signatures, draft-cavage,
// rsa-sha256): an oci secret's value is the API key's RSA private key
// (PEM), and its placeholder is a throwaway RSA key the client signs
// with, written in one line (the base64 of its DER) so it fits where
// placeholders go. A request whose signature verifies with the
// placeholder's public key is signed again with the real key over the
// same headers; the keyId's fingerprint, when it is the placeholder
// key's, becomes the real key's. The body is covered by the
// x-content-sha256 header the client computed, so it streams through
// unread.

// OCI is a secret's OCI signing location. It has no fields yet: the
// binding's hosts say where it signs.
type OCI struct {
	// Tenancy and User: the OCIDs of the user the key is for, as the
	// SDK's config has them. Optional: `check` signs with them (the
	// keyId), and `add` writes the SDK config from them.
	Tenancy string `json:"tenancy,omitzero"`
	User    string `json:"user,omitzero"`
}

func (s *Secret) validateOCI() error {
	if s.OCI == nil {
		return nil
	}
	k, err := ociParseKey(s.Placeholder)
	if err != nil {
		return errors.New("an oci placeholder is an RSA private key in one line, the base64 of its DER (openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER | base64 | tr -d '\\n')")
	}
	s.ociKey = k
	return s.signerAlone("oci")
}

// ociParseKey reads an RSA private key: PEM (PKCS #1 or #8), or the
// base64 of its DER, as the store keeps it and placeholders are written.
// Errors never quote it.
func ociParseKey(v string) (*rsa.PrivateKey, error) {
	k, err := parseClientKey(v)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key (OCI API keys are RSA)")
	}
	return rk, nil
}

// ociKeyValue turns an API key as a user has it (PEM) into the one line
// the store keeps: base64 of its PKCS #8 DER.
func ociKeyValue(in string) (string, error) {
	k, err := ociParseKey(in)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(der), nil
}

// ociFingerprint is a key's fingerprint as OCI shows it: the MD5 of its
// public key's DER, in colon-separated hex.
func ociFingerprint(k *rsa.PrivateKey) string {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return ""
	}
	sum := md5.Sum(der) //nolint:gosec // G401: OCI's key fingerprint is MD5 by definition; no security use
	h := hex.EncodeToString(sum[:])
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// cavageParam is one parameter of a Signature header, in order.
type cavageParam struct{ k, v string }

// parseCavage reads `Signature k="v",k="v"`: every value quoted, no
// name twice.
func parseCavage(v string) ([]cavageParam, bool) {
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Signature") {
		return nil, false
	}
	var ps []cavageParam
	rest = strings.TrimSpace(rest)
	for rest != "" {
		k, after, ok := strings.Cut(rest, "=")
		k = strings.TrimSpace(k)
		if !ok || !isToken(k) || !strings.HasPrefix(after, `"`) {
			return nil, false
		}
		end := strings.IndexByte(after[1:], '"')
		if end < 0 {
			return nil, false
		}
		val := after[1 : 1+end]
		if strings.Contains(val, `\`) || slices.ContainsFunc(ps, func(p cavageParam) bool { return strings.EqualFold(p.k, k) }) {
			return nil, false
		}
		ps = append(ps, cavageParam{k, val})
		rest = strings.TrimSpace(after[2+end:])
		if rest != "" {
			if rest[0] != ',' {
				return nil, false
			}
			rest = strings.TrimSpace(rest[1:])
		}
	}
	return ps, true
}

func cavageGet(ps []cavageParam, k string) string {
	for _, p := range ps {
		if p.k == k {
			return p.v
		}
	}
	return ""
}

type ociJob struct {
	s            *Secret
	params       []cavageParam
	headers      []string
	client, ours string
}

func (j *ociJob) key() *Secret  { return j.s }
func (j *ociJob) pairs() []pair { return sigPairs(j.ours, j.client) }

// planOCI finds an OCI signature made with an oci secret's placeholder
// key.
func planOCI(c *Config, here func(*Secret) bool, _ http.ResponseWriter, r *http.Request, _ *reqBody) (resignJob, error) {
	auths := r.Header.Values("Authorization")
	if len(auths) == 0 {
		return nil, errNoJob
	}
	ps, ok := parseCavage(auths[0])
	if !ok {
		return nil, errNoJob
	}
	sig, err := base64.StdEncoding.DecodeString(cavageGet(ps, "signature"))
	if err != nil || len(sig) == 0 {
		return nil, errNoJob
	}
	hs := strings.Fields(strings.ToLower(cavageGet(ps, "headers")))
	if len(hs) == 0 {
		hs = []string{"date"} // draft-cavage's default
	}
	var mine *Secret
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.OCI == nil {
			continue
		}
		for _, h := range hs {
			if strings.HasPrefix(h, "(") && h != "(request-target)" && here(s) {
				// Not computed, so it couldn't verify either: said by name.
				return nil, resignRefusal(s, "an OCI signature over "+clip(h)+", which the proxy doesn't sign")
			}
		}
		if s.ociKey == nil { // a config not validated (tests)
			if s.ociKey, _ = ociParseKey(s.Placeholder); s.ociKey == nil {
				continue
			}
		}
		str, ok := ociSigningString(hs, r.Method, r.URL.RequestURI(), r.Host, r.Header, r.ContentLength)
		sum := sha256.Sum256([]byte(str))
		if ok && rsa.VerifyPKCS1v15(&s.ociKey.PublicKey, crypto.SHA256, sum[:], sig) == nil {
			j := &ociJob{s: s, params: ps, headers: hs, client: cavageGet(ps, "signature")}
			return j, j.check(r)
		}
		if here(s) {
			mine = s
		}
	}
	if mine != nil && cavageGet(ps, "keyId") != "" {
		return nil, resignRefusal(mine, "sign with the key `secret-proxy env` gives, never the real key: an OCI signature doesn't verify with its placeholder key (if it was, compare the signed headers as sent)")
	}
	return nil, errNoJob
}

// check holds the request to what the proxy signs again as it is.
func (j *ociJob) check(r *http.Request) error {
	if alg := cavageGet(j.params, "algorithm"); alg != "" && alg != "rsa-sha256" {
		return resignRefusal(j.s, "OCI signature algorithm "+clip(alg)+" (rsa-sha256 only)")
	}
	var dated bool
	for _, h := range j.headers {
		switch {
		case h == "(request-target)" || h == "host":
			continue
		case slices.Contains(sigv4Hop, h) || h == strings.ToLower(certHeader):
			return resignRefusal(j.s, "an OCI signature over "+h+", which doesn't reach the server as sent")
		case len(r.Header.Values(h)) == 0:
			return resignRefusal(j.s, "an OCI signature over "+clip(h)+", which the request lacks")
		case h == "date" || h == "x-date":
			if len(r.Header.Values(h)) != 1 {
				return resignRefusal(j.s, "an OCI signature over more than one "+h)
			}
			if err := checkDate(r.Header.Get(h)); err != nil {
				return resignRefusal(j.s, "OCI request with "+err.Error())
			}
			dated = true
		case h == "content-length":
			if cl := r.Header.Values("Content-Length"); len(cl) != 1 || cl[0] != strconv.FormatInt(r.ContentLength, 10) ||
				r.ContentLength <= 0 && !slices.Contains([]string{"POST", "PUT", "PATCH"}, r.Method) {
				return resignRefusal(j.s, "an OCI signature over a content-length Go would write differently")
			}
		}
	}
	if !dated {
		return resignRefusal(j.s, "an OCI signature that covers no date or x-date")
	}
	return nil
}

func (j *ociJob) sign(out *http.Request, value string, _ *outgoing) error {
	k, err := ociParseKey(value)
	if err != nil {
		return fmt.Errorf("oci: the stored key: %w", err)
	}
	str, ok := ociSigningString(j.headers, out.Method, out.URL.RequestURI(), outHost(out), out.Header, out.ContentLength)
	if !ok {
		return errors.New("oci: the outgoing request lost a signed header")
	}
	sum := sha256.Sum256([]byte(str))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	if err != nil {
		return err
	}
	j.ours = base64.StdEncoding.EncodeToString(sig)
	phFP, realFP := ociFingerprint(j.s.ociKey), ociFingerprint(k)
	var b strings.Builder
	b.WriteString("Signature ")
	for i, p := range j.params {
		v := p.v
		switch p.k {
		case "signature":
			v = j.ours
		case "keyId":
			if pre, ok := strings.CutSuffix(v, "/"+phFP); ok {
				v = pre + "/" + realFP
			}
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p.k + `="` + v + `"`)
	}
	out.Header.Set("Authorization", b.String())
	return nil
}

// ociSigningString is draft-cavage's signing string over headers:
// "name: value" lines, (request-target) the lowercase method and the
// request URI.
func ociSigningString(headers []string, method, requestURI, host string, h http.Header, length int64) (string, bool) {
	lines := make([]string, 0, len(headers))
	for _, n := range headers {
		var v string
		switch n {
		case "(request-target)":
			v = strings.ToLower(method) + " " + requestURI
		case "host":
			v = host
		case "content-length":
			v = strconv.FormatInt(max(length, 0), 10)
		default:
			vs := h.Values(n)
			if len(vs) == 0 {
				return "", false
			}
			v = strings.Join(vs, ", ")
		}
		lines = append(lines, n+": "+v)
	}
	return strings.Join(lines, "\n"), true
}
