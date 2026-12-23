package app

import (
	"crypto/md5" //nolint:gosec // G501: HTTP Digest's MD5, when the server asks for it (RFC 7616)
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"strings"
)

// HTTP Digest (RFC 7616). A digest secret's value is a password, and its
// placeholder is the password the client's own Digest code (curl
// --digest, requests' HTTPDigestAuth) answers the server's challenge
// with. The proxy never sees the placeholder itself, only the response
// hashed from it: it hashes the placeholder the same way, and on a match
// writes the response the real password gives, as SigV4's stage signs a
// request again. The client does the 401 round trip; the proxy keeps no
// state between requests.
//
// Only a header for the secret's username is touched: any other Digest
// login goes out as it came (the client's own credentials). What the
// server may answer from the real password (an echo of the response,
// Authentication-Info's rspauth) reads as the placeholder's.

// Digest makes a secret's value an HTTP Digest password for Username.
type Digest struct {
	Username string `json:"username"`
}

func (s *Secret) validateDigest() error {
	if s.Digest == nil {
		return nil
	}
	switch u := s.Digest.Username; {
	case u == "":
		return errors.New("digest needs a username (the account the password is for)")
	case strings.ContainsAny(u, "\"\\:") || strings.ContainsFunc(u, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return errors.New("digest username: no quotes, backslashes, colons or control characters")
	}
	if len(s.Headers)+len(s.Query)+len(s.Path)+len(s.JSON)+len(s.JSONBase64)+len(s.Form)+len(s.Cookie)+len(s.WebSocket)+len(s.GRPC)+len(s.Seal) > 0 {
		// Anywhere else the placeholder would put the password itself on
		// the wire (Basic in Authorization), which Digest exists to avoid.
		return errors.New("a digest secret has no other location (headers, query, ...): the password only ever answers a Digest challenge")
	}
	if s.OAuth != nil || s.IssuedBy != nil || len(s.Rotate) > 0 || s.JWT != nil || s.SigV4 != nil || s.ClientCert != "" {
		return errors.New("digest goes only on a stored password (no oauth, issued_by, rotate, jwt, sigv4 or client_cert)")
	}
	return nil
}

// digestAlgs are the algorithms the proxy answers with (RFC 7616 3.3;
// absent is MD5). Names are matched case-insensitively.
var digestAlgs = map[string]func() hash.Hash{
	"MD5":         md5.New,
	"SHA-256":     sha256.New,
	"SHA-512-256": sha512.New512_256,
}

// digestAuth is a client's Digest credentials, parsed, with where the
// response's value sits in the header.
type digestAuth struct {
	params          map[string]string // lowercase names; values unquoted
	respStart, resp int               // the response value's span: v[respStart:resp]
	alg             func() hash.Hash
	sess            bool
}

// parseDigest reads `Digest k=v, k="v", ...`. Any doubt (a name twice, a
// bad quote, no response) is an error: a header the proxy can't read
// exactly goes out as it came.
func parseDigest(v string) (*digestAuth, error) { //nolint:gocognit // a hand-written lexer for auth-params: one pass over the header, index by index
	scheme, _, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Digest") {
		return nil, errors.New("not Digest")
	}
	d := &digestAuth{params: map[string]string{}, respStart: -1}
	i := len(scheme) + 1
	for i < len(v) {
		for i < len(v) && (v[i] == ' ' || v[i] == '\t' || v[i] == ',') {
			i++
		}
		if i == len(v) {
			break
		}
		j := i
		for j < len(v) && v[j] != '=' && v[j] != ' ' && v[j] != '\t' {
			j++
		}
		name := strings.ToLower(v[i:j])
		if !isToken(name) {
			return nil, errors.New("bad parameter name")
		}
		for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
			j++
		}
		if j == len(v) || v[j] != '=' {
			return nil, errors.New("parameter without a value")
		}
		j++
		for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
			j++
		}
		var val string
		var start, end int
		if j < len(v) && v[j] == '"' {
			var b strings.Builder
			start = j + 1
			k := start
			for ; k < len(v) && v[k] != '"'; k++ {
				if v[k] == '\\' {
					if k++; k == len(v) {
						return nil, errors.New("bad quoted string")
					}
				}
				b.WriteByte(v[k])
			}
			if k == len(v) {
				return nil, errors.New("unterminated quoted string")
			}
			val, end, i = b.String(), k, k+1
		} else {
			start = j
			k := j
			for k < len(v) && v[k] != ',' && v[k] != ' ' && v[k] != '\t' {
				k++
			}
			val, end, i = v[j:k], k, k
			if !isToken(val) {
				return nil, errors.New("an unquoted value that isn't a token")
			}
		}
		if _, dup := d.params[name]; dup {
			return nil, errors.New("a parameter twice")
		}
		d.params[name] = val
		if name == "response" {
			d.respStart, d.resp = start, end
		}
		for i < len(v) && (v[i] == ' ' || v[i] == '\t') {
			i++
		}
		if i < len(v) && v[i] != ',' {
			return nil, errors.New("parameters not separated by commas")
		}
	}
	if d.respStart < 0 || v[d.respStart:d.resp] != d.params["response"] || !isHexString(d.params["response"]) {
		return nil, errors.New("no plain hex response")
	}
	if _, ok := d.params["username*"]; ok {
		// RFC 7616 forbids it beside username; a server may read either.
		return nil, errors.New("username*")
	}
	return d, nil
}

func isHexString(s string) bool {
	_, err := hex.DecodeString(s)
	return s != "" && err == nil
}

// supported says why the proxy can't answer for these credentials (""
// when it can): the algorithm and qop it computes.
func (d *digestAuth) supported() string {
	alg := strings.ToUpper(d.params["algorithm"])
	if alg == "" {
		alg = "MD5"
	}
	base, sess := strings.CutSuffix(alg, "-SESS")
	h, ok := digestAlgs[base]
	switch {
	case !ok:
		return "Digest algorithm " + clip(d.params["algorithm"]) + ", which the proxy doesn't compute (MD5, SHA-256 and SHA-512-256, -sess or not)"
	case d.params["qop"] != "" && d.params["qop"] != "auth":
		return "Digest qop " + clip(d.params["qop"]) + ": the proxy answers qop auth only (auth-int hashes the body)"
	case d.params["qop"] == "auth" && (d.params["nc"] == "" || d.params["cnonce"] == ""):
		return "Digest qop auth without nc or cnonce"
	case sess && d.params["cnonce"] == "":
		return "Digest -sess algorithm without a cnonce"
	}
	d.alg, d.sess = h, sess
	return ""
}

func (d *digestAuth) h(s string) string {
	x := d.alg()
	x.Write([]byte(s))
	return hex.EncodeToString(x.Sum(nil))
}

// ha1 is H(username:realm:password), for -sess hashed again with the
// nonce and cnonce.
func (d *digestAuth) ha1(user, password string) string {
	a := d.h(user + ":" + d.params["realm"] + ":" + password)
	if d.sess {
		a = d.h(a + ":" + d.params["nonce"] + ":" + d.params["cnonce"])
	}
	return a
}

// response is the request-digest for password: the value the server
// checks. ha2 is H(method:uri) for a request, H(":uri") for the
// server's rspauth.
func (d *digestAuth) response(user, password, ha2 string) string {
	p := d.params
	if p["qop"] == "" {
		return d.h(d.ha1(user, password) + ":" + p["nonce"] + ":" + ha2)
	}
	return d.h(d.ha1(user, password) + ":" + p["nonce"] + ":" + p["nc"] + ":" + p["cnonce"] + ":" + p["qop"] + ":" + ha2)
}

// forUser reports whether the credentials name user: the username
// parameter, or with userhash=true its hash with the realm.
func (d *digestAuth) forUser(user string) bool {
	if strings.EqualFold(d.params["userhash"], "true") {
		return d.alg != nil && strings.EqualFold(d.params["username"], d.h(user+":"+d.params["realm"]))
	}
	return d.params["username"] == user
}

// planDigest finds the Digest responses a request carries that were
// hashed from a digest secret's placeholder, and swaps each for the one
// the real password gives. A header for another username, or hashed
// from another password, goes out as it came; one for a digest
// secret's username that the proxy can't compute is refused, saying
// why.
func planDigest(c *Config, sb *Sandbox, host, port string, tls, captured bool, h http.Header, method string, u *url.URL) ([]swap, error) { //nolint:gocognit // per Authorization header and digest secret, the refuse, skip or swap decision, each reason beside the case it covers
	var some bool
	for i := range c.Secrets {
		some = some || c.Secrets[i].Digest != nil
	}
	if !some {
		return nil, nil
	}
	// here: s could be swapped on this request, so a login as its user
	// that the proxy can't answer is its business; elsewhere it's the
	// client's own and goes out as it came.
	here := func(s *Secret) bool {
		return usable(s, sb, host, port, tls, u) == nil && !(captured && s.ExplicitOnly)
	}
	// One Authorization only: with two, servers differ on which they read.
	if auths := h["Authorization"]; len(auths) > 1 {
		for _, v := range auths {
			d, err := parseDigest(v)
			if err != nil {
				continue
			}
			for j := range c.Secrets {
				if s := &c.Secrets[j]; s.Digest != nil && d.params["username"] == s.Digest.Username && here(s) {
					return nil, &refusal{s.Name + ": a Digest login in one of several Authorization headers; send one; nothing sent", s.Name + " Digest login among several Authorization headers"}
				}
			}
		}
		return nil, nil
	}
	var swaps []swap
	for i, v := range h["Authorization"] {
		scheme, _, _ := strings.Cut(v, " ")
		if !strings.EqualFold(scheme, "Digest") {
			continue
		}
		d, err := parseDigest(v)
		if err != nil {
			continue
		}
		why := d.supported()
		for j := range c.Secrets {
			s := &c.Secrets[j]
			if s.Digest == nil {
				continue
			}
			if why != "" {
				// Without the algorithm, a userhash can't be checked:
				// the plain username decides.
				if d.params["username"] == s.Digest.Username && here(s) {
					return nil, &refusal{s.Name + ": " + why + "; nothing sent", s.Name + " Digest login the proxy can't answer"}
				}
				continue
			}
			ha2 := d.h(method + ":" + d.params["uri"])
			if !d.forUser(s.Digest.Username) || !strings.EqualFold(d.params["response"], d.response(s.Digest.Username, s.Placeholder, ha2)) {
				continue
			}
			if err := usable(s, sb, host, port, tls, u); err != nil {
				return nil, err
			}
			if d.params["uri"] != u.RequestURI() {
				// The answer covers uri, not the request: it must be this
				// request's target, or scope means nothing.
				return nil, &refusal{s.Name + ": the Digest uri isn't this request's target (path and query as sent); nothing sent", s.Name + " Digest uri not the request's"}
			}
			user, dd := s.Digest.Username, d
			swaps = append(swaps, swap{
				secret: s, part: partHeader, header: "Authorization", index: i, form: "digest", digest: d,
				start: d.respStart, end: d.resp, enc: plainEnc, put: func(value string) string {
					return dd.response(user, value, ha2)
				},
			})
			break
		}
	}
	return swaps, nil
}

// digestPairs map what a server may answer from the real password to
// the placeholder's: the response itself (an echo) and rspauth, its
// proof in Authentication-Info; in lower and upper case.
func (sw swap) digestPairs(value string) []pair {
	d, user, ph := sw.digest, sw.secret.Digest.Username, sw.secret.Placeholder
	ha2 := d.h(":" + d.params["uri"])
	ps := []pair{{sw.put(value), strings.ToLower(d.params["response"])}, {d.response(user, value, ha2), d.response(user, ph, ha2)}}
	for _, p := range ps[:2] {
		ps = append(ps, pair{strings.ToUpper(p.old), strings.ToUpper(p.new)})
	}
	return ps
}

// digestAuthorization answers a server's Digest challenges (each a
// WWW-Authenticate value) for a request, as a client would: the
// strongest algorithm offered, qop auth when offered. check uses it
// with the placeholder as the password, through the proxy.
func digestAuthorization(challenges []string, method, uri, user, password string) (string, error) {
	var best *digestAuth
	why := errors.New("none")
	rank := map[string]int{"MD5": 1, "SHA-256": 2, "SHA-512-256": 3}
	for _, c := range challenges {
		if scheme, _, _ := strings.Cut(c, " "); !strings.EqualFold(scheme, "Digest") {
			continue
		}
		ch, err := parseChallenge(c)
		if err != nil {
			why = err
			continue
		}
		if best == nil || rank[ch.params["algorithm"]] > rank[best.params["algorithm"]] {
			best = ch
		}
	}
	if best == nil {
		return "", fmt.Errorf("no Digest challenge check can answer (MD5, SHA-256 or SHA-512-256; qop auth or none; no userhash): %w", why)
	}
	p := best.params
	cn := make([]byte, 16)
	rand.Read(cn)
	q := func(s string) string {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
	}
	out := fmt.Sprintf("Digest username=%s, realm=%s, nonce=%s, uri=%s", q(user), q(p["realm"]), q(p["nonce"]), q(uri))
	if best.params["algorithm"] != "" {
		out += ", algorithm=" + best.params["algorithm"]
	}
	if p["qop"] == "auth" {
		p["nc"], p["cnonce"] = "00000001", hex.EncodeToString(cn)
		out += ", qop=auth, nc=00000001, cnonce=" + q(p["cnonce"])
	}
	if o, ok := p["opaque"]; ok {
		out += ", opaque=" + q(o)
	}
	best.params["uri"] = uri
	return out + `, response="` + best.response(user, password, best.h(method+":"+uri)) + `"`, nil
}

// parseChallenge reads one WWW-Authenticate Digest challenge, its qop
// narrowed to auth (or none) and its algorithm to one the proxy computes.
func parseChallenge(v string) (*digestAuth, error) {
	d, err := parseDigest(v + `, response="00"`)
	if err != nil {
		return nil, errors.New("a challenge check can't read (one Digest challenge per WWW-Authenticate line)")
	}
	delete(d.params, "response")
	if qop, ok := d.params["qop"]; ok {
		d.params["qop"] = ""
		for o := range strings.SplitSeq(qop, ",") {
			if strings.TrimSpace(o) == "auth" {
				d.params["qop"] = "auth"
			}
		}
		if d.params["qop"] == "" {
			return nil, errors.New("qop auth-int only, which check doesn't answer")
		}
	}
	alg := strings.ToUpper(d.params["algorithm"])
	if strings.HasSuffix(alg, "-SESS") {
		return nil, errors.New("a -sess algorithm, which check doesn't answer (the proxy does, for other clients)")
	}
	if alg == "" {
		alg = "MD5"
	}
	h, ok := digestAlgs[alg]
	switch {
	case !ok:
		return nil, errors.New("an algorithm the proxy doesn't compute")
	case strings.EqualFold(d.params["userhash"], "true"):
		return nil, errors.New("userhash, which check doesn't answer (the proxy does, for other clients)")
	}
	d.alg, d.params["algorithm"] = h, alg
	return d, nil
}
