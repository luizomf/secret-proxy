package app

import (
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
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

const phJWT = "jw-proxymanagedGHAPPJWT00000000"

// verifyJWT checks tok's signature with pub the way a server does and
// returns its header and claims.
func verifyJWT(t *testing.T, tok string, pub crypto.PublicKey) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %d parts", len(parts))
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatalf("not base64url: %v", err)
		}
		return b
	}
	var hdr, claims map[string]any
	if json.Unmarshal(dec(parts[0]), &hdr) != nil || json.Unmarshal(dec(parts[1]), &claims) != nil {
		t.Fatal("header or claims aren't JSON")
	}
	msg, sig := []byte(parts[0]+"."+parts[1]), dec(parts[2])
	ok := false
	switch k := pub.(type) {
	case *rsa.PublicKey:
		sum := sha256.Sum256(msg)
		switch hdr["alg"] {
		case "RS256":
			ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig) == nil
		case "PS256":
			ok = rsa.VerifyPSS(k, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
	case *ecdsa.PublicKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		var d []byte
		switch hdr["alg"] {
		case "ES256":
			s := sha256.Sum256(msg)
			d = s[:]
		case "ES384":
			s := sha512.Sum384(msg)
			d = s[:]
		case "ES512":
			s := sha512.Sum512(msg)
			d = s[:]
		}
		ok = len(sig) == 2*size && d != nil && ecdsa.Verify(k, d, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:]))
	case ed25519.PublicKey:
		ok = hdr["alg"] == "EdDSA" && ed25519.Verify(k, msg, sig)
	}
	if !ok {
		t.Fatalf("signature doesn't verify (alg %v)", hdr["alg"])
	}
	return hdr, claims
}

// jwtTestKeys are keys in the PEM forms users have them: a GitHub App's
// PKCS #1 RSA, an Apple .p8 (PKCS #8 P-256), openssl's SEC 1 P-384, and
// PKCS #8 Ed25519.
func jwtTestKeys(t *testing.T) map[string]struct {
	pem string
	pub crypto.PublicKey
	alg string
} {
	t.Helper()
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	edPub, edKey, _ := ed25519.GenerateKey(rand.Reader)
	pk8 := func(k any) string {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	sec1, _ := x509.MarshalECPrivateKey(p384)
	return map[string]struct {
		pem string
		pub crypto.PublicKey
		alg string
	}{
		"rsa-pkcs1": {string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})), &rk.PublicKey, "RS256"},
		"p256-p8":   {pk8(p256), &p256.PublicKey, "ES256"},
		"p384-sec1": {"-----BEGIN EC PARAMETERS-----\nBgUrgQQAIg==\n-----END EC PARAMETERS-----\n" + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})), &p384.PublicKey, "ES384"},
		"p521-p8":   {pk8(p521), &p521.PublicKey, "ES512"},
		"ed25519":   {pk8(edKey), edPub, "EdDSA"},
	}
}

func TestJWTSign(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for name, k := range jwtTestKeys(t) {
		t.Run(name, func(t *testing.T) {
			stored, err := jwtKeyValue(k.pem)
			if err != nil {
				t.Fatal(err)
			}
			if strings.ContainsAny(stored, "\r\n") {
				t.Fatal("stored value spans lines")
			}
			j := &JWT{
				Claims: map[string]json.RawMessage{"iss": json.RawMessage(`123456`), "aud": json.RawMessage(`"appstoreconnect-v1"`)},
				Header: map[string]string{"kid": "KEY1"}, ExpiresIn: 1200,
			}
			tok, life, err := j.sign(stored, now)
			if err != nil {
				t.Fatal(err)
			}
			hdr, cl := verifyJWT(t, tok, k.pub)
			if hdr["alg"] != k.alg || hdr["kid"] != "KEY1" || hdr["typ"] != "JWT" {
				t.Errorf("header %v", hdr)
			}
			iat := float64(now.Unix() - 60)
			if cl["iss"] != float64(123456) || cl["aud"] != "appstoreconnect-v1" || cl["iat"] != iat || cl["nbf"] != iat || cl["exp"] != iat+1200 || cl["jti"] == "" {
				t.Errorf("claims %v", cl)
			}
			if life != 1140*time.Second {
				t.Errorf("life %v", life)
			}
			// The PEM itself signs the same way (the cache only takes one
			// line, so set stores it as base64; doctor says so).
			if _, _, err := j.sign(k.pem, now); err != nil {
				t.Errorf("PEM: %v", err)
			}
			// PS256 is for RSA only.
			_, _, err = (&JWT{Alg: "PS256"}).sign(stored, now)
			if (err == nil) != (k.alg == "RS256") {
				t.Errorf("PS256 with %s: %v", k.alg, err)
			}
		})
	}
	k := jwtTestKeys(t)["p256-p8"]
	// null leaves a claim out; the claims are kept as written (a big id
	// isn't rounded through a float).
	j := &JWT{Claims: map[string]json.RawMessage{"exp": json.RawMessage(`null`), "jti": json.RawMessage(`null`), "nbf": json.RawMessage(`null`), "iss": json.RawMessage(`12345678901234567890`)}}
	tok, _, err := j.sign(k.pem, now)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if got := string(payload); got != `{"iat":1799999940,"iss":12345678901234567890}` {
		t.Errorf("claims %s", got)
	}
	// PS256 on an RSA key verifies as PSS.
	rk := jwtTestKeys(t)["rsa-pkcs1"]
	tok, _, err = (&JWT{Alg: "PS256"}).sign(rk.pem, now)
	if err != nil {
		t.Fatal(err)
	}
	if hdr, _ := verifyJWT(t, tok, rk.pub); hdr["alg"] != "PS256" {
		t.Errorf("alg %v", hdr["alg"])
	}
	// A service-account key file, as Google gives it.
	sa := mustJSON(t, map[string]string{"type": "service_account", "private_key": jwtTestKeys(t)["rsa-pkcs1"].pem, "client_email": "sa@x.iam"})
	if _, err := jwtKeyValue(string(sa)); err != nil {
		t.Errorf("key file: %v", err)
	}
}

func TestJWTKeyRefusals(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	der224, _ := x509.MarshalECPrivateKey(p224)
	for name, in := range map[string]string{
		"garbage":   "not a key",
		"rsa1024":   string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)})),
		"p224":      string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der224})),
		"encrypted": "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
		"json":      `{"client_email":"x"}`,
	} {
		_, err := jwtKeyValue(in)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "AAAA") || strings.Contains(err.Error(), "PRIVATE") && name != "encrypted" {
			t.Errorf("%s: the error quotes the input: %v", name, err)
		}
	}
}

func TestJWTConfigValidation(t *testing.T) {
	base := func(j *JWT) Secret {
		return Secret{Name: "GH_APP", Placeholder: phJWT, Hosts: []string{"api.github.com"}, Headers: []string{"Authorization"}, JWT: j}
	}
	ok := base(&JWT{Claims: map[string]json.RawMessage{"iss": json.RawMessage(`"Iv1.abc"`), "exp": json.RawMessage(`null`)}, Header: map[string]string{"kid": "k", "typ": "at+jwt"}})
	if err := (&Config{Secrets: []Secret{ok}}).validate(); err != nil {
		t.Fatalf("valid: %v", err)
	}
	for _, tc := range []struct {
		s    Secret
		want string
	}{
		{base(&JWT{Header: map[string]string{"alg": "none"}}), "alg comes from the key"},
		{base(&JWT{Header: map[string]string{"Alg": "none"}}), "alg comes from the key"},
		{base(&JWT{Header: map[string]string{"typ": ""}}), "typ is empty"},
		{base(&JWT{Alg: "HS256"}), "RS256 or PS256"},
		{base(&JWT{Claims: map[string]json.RawMessage{"iss": json.RawMessage(`null`)}}), `"iss" is null`},
		{base(&JWT{Claims: map[string]json.RawMessage{"iat": json.RawMessage(`1`)}}), `can't set "iat"`},
		{base(&JWT{Claims: map[string]json.RawMessage{"jti": json.RawMessage(`"fixed"`)}}), `can't set "jti"`},
		{base(&JWT{ExpiresIn: 30}), "120 to 86400"},
		{func() Secret { s := base(&JWT{}); s.Rotate = []string{"/x"}; return s }(), "don't go together"},
		{func() Secret { s := base(&JWT{}); s.Headers = nil; return s }(), "at least one location"},
		// The WebSocket swap writes the stored value: the key itself.
		{func() Secret { s := base(&JWT{}); s.WebSocket = []string{"/access_token"}; return s }(), "don't go with oauth"},
		{func() Secret {
			s := base(nil)
			s.OAuth = &OAuth{TokenURL: "https://oauth2.example.com/token", Grant: grantRefresh}
			s.WebSocket = []string{"/access_token"}
			return s
		}(), "don't go with oauth"},
	} {
		err := (&Config{Secrets: []Secret{tc.s}}).validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
	// A sigv4 key can't be a jwt secret.
	err := (&Config{Secrets: []Secret{
		{Name: "AK", Placeholder: "AKIAproxymanaged0000", Hosts: []string{"s3.example.com"}, SigV4: &SigV4{SecretKey: "SK"}},
		{Name: "SK", Placeholder: "sk-proxymanaged-000000000000", Hosts: []string{"s3.example.com"}, JWT: &JWT{}},
	}}).validate()
	if err == nil {
		t.Error("a jwt secret as a sigv4 secret_key: accepted")
	}
}

// TestJWTThroughProxy: the placeholder in Authorization goes out as a JWT
// signed with the stored key, reused across requests until near its exp,
// signed again for a new key or new claims; the JWT itself is scrubbed
// from what comes back; a key that can't sign fails closed.
func TestJWTThroughProxy(t *testing.T) {
	e := newTestEnv(t)
	k := jwtTestKeys(t)["p256-p8"]
	stored, _ := jwtKeyValue(k.pem)
	e.store(t, "GH_APP", stored)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "GH_APP", Placeholder: phJWT, Hosts: []string{apiHost}, Headers: []string{"Authorization"},
			JWT: &JWT{Claims: map[string]json.RawMessage{"iss": json.RawMessage(`"123"`)}, Header: map[string]string{"kid": "K"}},
		})
	})
	get := func() (string, string) {
		t.Helper()
		resp, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + phJWT}, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d: %s", resp.StatusCode, body)
		}
		seen := e.allSeen()
		return strings.TrimPrefix(seen[len(seen)-1].auth, "Bearer "), resp.Header.Get("X-Echo-Auth") + body
	}
	tok, back := get()
	_, cl := verifyJWT(t, tok, k.pub)
	if cl["iss"] != "123" {
		t.Errorf("claims %v", cl)
	}
	if strings.Contains(back, tok) || !strings.Contains(back, phJWT) {
		t.Errorf("the echo isn't scrubbed back to the placeholder: %q", back)
	}
	if again, _ := get(); again != tok {
		t.Error("signed again on the next request: a token is reused until near its exp")
	}
	// New claims: a new token.
	e.editConfig(t, func(c *Config) { c.secret("GH_APP").JWT.Claims["iss"] = json.RawMessage(`"456"`) })
	tok2, _ := get()
	if _, cl := verifyJWT(t, tok2, k.pub); cl["iss"] != "456" {
		t.Errorf("after the edit: claims %v", cl)
	}
	// A new key: a new token at once, no reset needed.
	k2 := jwtTestKeys(t)["ed25519"]
	stored2, _ := jwtKeyValue(k2.pem)
	e.store(t, "GH_APP", stored2)
	e.proxy.secrets.Forget("GH_APP")
	tok3, _ := get()
	verifyJWT(t, tok3, k2.pub)
	// single_use: a new token, its own jti, per request.
	e.editConfig(t, func(c *Config) { c.secret("GH_APP").JWT.SingleUse = true })
	a, _ := get()
	b, _ := get()
	if a == b {
		t.Error("single_use reused a token")
	}
	// A key that can't sign: 503 naming the fix, nothing sent.
	e.store(t, "GH_APP", base64.StdEncoding.EncodeToString([]byte("junk")))
	e.proxy.secrets.Forget("GH_APP") // past the store cache's minute
	n := e.seenCount()
	resp, body := e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + phJWT}, "")
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "secret-proxy set GH_APP < KEY_FILE") || e.seenCount() != n {
		t.Errorf("bad key: %d %q, sent %d", resp.StatusCode, body, e.seenCount()-n)
	}
}
