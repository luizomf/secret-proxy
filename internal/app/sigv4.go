package app

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SigV4: AWS Signature Version 4 (S3, R2, MinIO, Bedrock, any AWS-style
// API). The client signs with placeholders; the proxy checks that
// signature with the placeholder secret, then signs the request as it
// goes upstream with the real access key id and secret access key. The
// secret access key never travels: only signatures made with it do.
//
// The binding is on the access key id, the value that travels (in the
// Credential of the Authorization header, or X-Amz-Credential of a
// presigned URL); it names the secret holding the secret access key,
// which declares no location. A session token is an ordinary binding
// (header and query X-Amz-Security-Token): it is swapped before the
// request is signed, so the signature covers the real one.
//
// The payload hash a request declares in x-amz-content-sha256 is signed
// as it is (the server checks a hex hash against the body), so a large
// upload streams through unread. Chunk-signed uploads (aws-chunked) get
// each chunk's signature checked and made again on the way, one chunk
// in memory at a time. A request that declares no hash (most non-S3
// APIs) has its body read whole, up to signBodyCap (bodies.sign_mb), and hashed.

// SigV4 is a binding's SigV4 location: its placeholder is an access key
// id, and the proxy signs with the secret access key in SecretKey.
type SigV4 struct {
	SecretKey string `json:"secret_key"`       // the secret holding the secret access key
	Region    string `json:"region,omitzero"`  // the only credential scope region signed ("": any)
	Service   string `json:"service,omitzero"` // the only credential scope service signed ("": any)
	// AssumeRole: the stored pair is a long-term key the proxy uses only
	// to ask STS for temporary credentials, and those sign (sts.go).
	AssumeRole *AssumeRole `json:"assume_role,omitzero"`
}

const (
	partSign = "sign" // the secret access key: signs, never written into the request
	formSig  = "sigv4"

	sigAlgorithm  = "AWS4-HMAC-SHA256"
	amzDateLayout = "20060102T150405Z"
	emptySHA256   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	payloadUnsigned        = "UNSIGNED-PAYLOAD"
	payloadStreamUnsigned  = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	payloadStreamSigned    = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	payloadStreamSignedTrl = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
)

// signBodyCap is the most body the proxy reads to hash a SigV4 request
// that declares no payload hash, or to sign one whose signature covers
// it (a declared HMAC with {body}), unless bodies.sign_mb says otherwise
// (Config.signCap). Bigger ones are refused: S3 clients declare the hash
// (or UNSIGNED-PAYLOAD), so this is the non-S3 APIs' (Bedrock and the
// like), whose bodies are JSON. Bodies a scheme covers by a declared
// hash (OCI's x-content-sha256, Azure's Content-MD5) stream through
// unread.
var signBodyCap int64 = 32 << 20

// sigv4BodyReadTimeout bounds reading such a body (before any dial).
var sigv4BodyReadTimeout = 2 * time.Minute

// sigv4Now and sigv4Skew bound the X-Amz-Date the proxy signs (tests
// set the clock).
var (
	sigv4Now  = time.Now
	sigv4Skew = 15 * time.Minute
)

// sigv4ChunkCap is the biggest aws-chunked chunk the proxy holds while
// signing it (SDKs send 64 KiB to 8 MiB).
var sigv4ChunkCap = 16 << 20

// validateSigV4 checks s's SigV4 location against the whole config: the
// secret it names holds a secret access key and nothing else.
func (c *Config) validateSigV4() error {
	signers := map[string]string{}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.SigV4 == nil {
			continue
		}
		v := s.SigV4
		if !urlSafe(s.Placeholder) {
			return fmt.Errorf("secret %s: a sigv4 placeholder (an access key id) takes letters, digits and -._~ only", s.Name)
		}
		k := c.secret(v.SecretKey)
		switch {
		case s.sigTokenish() || len(s.GRPC) > 0 || k != nil && (k.sigTokenish() || len(k.GRPC) > 0 || k.Placeholder == ""):
			return fmt.Errorf("secret %s: sigv4 keys take no oauth, issued_by (but store), rotate, jwt, client_cert, websocket or grpc, and both need a placeholder", s.Name)
		case v.AssumeRole != nil && (s.IssuedBy != nil || k != nil && k.IssuedBy != nil):
			return fmt.Errorf("secret %s: a sigv4 key that assumes a role takes no issued_by", s.Name)
		case k != nil && !sameIssuer(s.IssuedBy, k.IssuedBy):
			// One answer creates both halves (IAM CreateAccessKey): stored
			// together or not at all (storeCreated), so a working pair is
			// never half replaced.
			return fmt.Errorf("secret %s: a sigv4 pair an API creates is stored together: give %s and %s the same issued_by url, method and answer, or neither an issued_by", s.Name, s.Name, v.SecretKey)
		case v.SecretKey == "":
			return fmt.Errorf("secret %s: sigv4 needs secret_key: the secret holding the secret access key", s.Name)
		case k == nil:
			return fmt.Errorf("secret %s: sigv4 secret_key %s is not a secret in the config", s.Name, v.SecretKey)
		case k == s || k.SigV4 != nil || k.located():
			return fmt.Errorf("secret %s: sigv4 secret_key %s must be a secret of its own with no location (it only signs, never travels)", s.Name, v.SecretKey)
		case signers[v.SecretKey] != "":
			return fmt.Errorf("secret %s: sigv4 secret_key %s already signs for %s", s.Name, v.SecretKey, signers[v.SecretKey])
		case !scopeToken(v.Region) || !scopeToken(v.Service):
			return fmt.Errorf("secret %s: bad sigv4 region or service (lowercase letters, digits and -)", s.Name)
		}
		if ar := v.AssumeRole; ar != nil {
			if len(s.Headers)+len(s.Query)+len(s.Path)+len(s.JSON)+len(s.JSONBase64)+len(s.Form)+len(s.Cookie) > 0 {
				// The stored key id is the long-term one: it goes to STS only.
				return fmt.Errorf("secret %s: a sigv4 binding with assume_role has no other location", s.Name)
			}
			if err := ar.validate(); err != nil {
				return fmt.Errorf("secret %s: sigv4 assume_role: %w", s.Name, err)
			}
		}
		signers[v.SecretKey] = s.Name
	}
	return nil
}

// tokenish: s is a token, a certificate key or a WebSocket value, none
// of which a SigV4 key can be.
func (s *Secret) tokenish() bool {
	return s.OAuth != nil || s.IssuedBy != nil || len(s.Rotate) > 0 || s.JWT != nil || s.ClientCert != "" || len(s.WebSocket) > 0
}

// sameIssuer: a and b are both unset, or the same endpoints (url,
// method, answer, store; also included).
func sameIssuer(a, b *IssuedBy) bool {
	if a == nil || b == nil {
		return a == b
	}
	ea, eb := a.endpoints(), b.endpoints()
	return slices.EqualFunc(ea, eb, func(x, y IssuedBy) bool {
		return x.URL == y.URL && x.Method == y.Method && x.Answer == y.Answer && x.Store == y.Store
	})
}

// sigTokenish: s is tokenish other than a stored issued_by, which a SigV4
// pair takes (IAM CreateAccessKey answers both halves of a new key).
func (s *Secret) sigTokenish() bool {
	return s.tokenish() && (s.IssuedBy == nil || !s.IssuedBy.Store)
}

// signsFor is the access key id binding whose sigv4 secret_key is name,
// or nil.
func (c *Config) signsFor(name string) *Secret {
	for i := range c.Secrets {
		if v := c.Secrets[i].SigV4; v != nil && v.SecretKey == name {
			return &c.Secrets[i]
		}
	}
	return nil
}

func scopeToken(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// sigAuth is a SigV4 signature as a request carries it.
type sigAuth struct {
	keyID, date, region, service string // the Credential
	signed                       []string
	signature                    string
}

func (a sigAuth) scope() string {
	return a.date + "/" + a.region + "/" + a.service + "/aws4_request"
}

// parseSigV4Credential splits "KEYID/yyyymmdd/region/service/aws4_request".
func parseSigV4Credential(cred string, a *sigAuth) error {
	parts := strings.Split(cred, "/")
	if len(parts) != 5 || parts[4] != "aws4_request" || len(parts[1]) != 8 || strings.Trim(parts[1], "0123456789") != "" ||
		parts[0] == "" || !credToken(parts[2]) || !credToken(parts[3]) {
		return errors.New("malformed SigV4 credential")
	}
	a.keyID, a.date, a.region, a.service = parts[0], parts[1], parts[2], parts[3]
	return nil
}

// credToken: a region or service as a client may name one (MinIO takes
// custom regions): letters, digits, -, _ and dot.
func credToken(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_.", r)) {
			return false
		}
	}
	return s != ""
}

// parseSignedHeaders checks a SignedHeaders list: lowercase names,
// sorted, each once, host among them.
func parseSignedHeaders(v string) ([]string, error) {
	hs := strings.Split(v, ";")
	for i, h := range hs {
		if !isToken(h) || strings.ToLower(h) != h || i > 0 && hs[i-1] >= h {
			return nil, errors.New("malformed SigV4 SignedHeaders")
		}
	}
	if !slices.Contains(hs, "host") {
		return nil, errors.New("SigV4 SignedHeaders lacks host")
	}
	return hs, nil
}

func isSigHex(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// parseAuthHeader reads a SigV4 Authorization header. ok is false for a
// header of another scheme; err is a SigV4 one the proxy won't sign.
func parseAuthHeader(v string) (a sigAuth, ok bool, err error) {
	scheme, rest, _ := strings.Cut(v, " ")
	switch {
	case strings.HasPrefix(scheme, "AWS4-ECDSA"):
		return a, true, errors.New("SigV4a (AWS4-ECDSA-P256-SHA256) is not supported; sign with SigV4 (AWS4-HMAC-SHA256): for an S3 multi-region access point, address a bucket's regional endpoint instead")
	case scheme != sigAlgorithm:
		return a, false, nil
	}
	seen := map[string]string{}
	for f := range strings.SplitSeq(rest, ",") {
		k, val, found := strings.Cut(strings.TrimSpace(f), "=")
		if !found || seen[k] != "" || val == "" {
			return a, true, errors.New("malformed SigV4 Authorization header")
		}
		seen[k] = val
	}
	if len(seen) != 3 || seen["Credential"] == "" || seen["SignedHeaders"] == "" || !isSigHex(seen["Signature"]) {
		return a, true, errors.New("malformed SigV4 Authorization header")
	}
	if err := parseSigV4Credential(seen["Credential"], &a); err != nil {
		return a, true, err
	}
	if a.signed, err = parseSignedHeaders(seen["SignedHeaders"]); err != nil {
		return a, true, err
	}
	a.signature = seen["Signature"]
	return a, true, nil
}

// presignParams are a presigned URL's SigV4 parameters.
var presignParams = []string{"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-SignedHeaders", "X-Amz-Signature"}

// queryValues decodes a raw query's pairs in order; ok is false for one
// the proxy can't read the way a server would.
func queryValues(raw string) (kv [][2]string, ok bool) {
	for piece := range strings.SplitSeq(raw, "&") {
		if piece == "" {
			continue
		}
		k, v, _ := strings.Cut(piece, "=")
		dk, err1 := url.QueryUnescape(k)
		dv, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			return nil, false
		}
		kv = append(kv, [2]string{dk, dv})
	}
	return kv, true
}

// parsePresigned reads a presigned URL's SigV4 parameters, each of which
// must appear once (in any case).
func parsePresigned(raw string) (a sigAuth, amzDate string, err error) {
	kv, ok := queryValues(raw)
	if !ok {
		return a, "", errors.New("presigned URL with a query the proxy can't read")
	}
	got := map[string]string{}
	count := map[string]int{}
	for _, p := range kv {
		count[strings.ToLower(p[0])]++
		got[p[0]] = p[1]
	}
	for _, n := range presignParams {
		if count[strings.ToLower(n)] != 1 || got[n] == "" {
			return a, "", errors.New("presigned URL without exactly one " + n)
		}
	}
	if count["x-amz-content-sha256"] > 0 {
		return a, "", errors.New("presigned URL with X-Amz-Content-Sha256 in the query is not supported")
	}
	switch alg := got["X-Amz-Algorithm"]; {
	case strings.HasPrefix(alg, "AWS4-ECDSA"):
		return a, "", errors.New("SigV4a (AWS4-ECDSA-P256-SHA256) is not supported; sign with SigV4 (AWS4-HMAC-SHA256)")
	case alg != sigAlgorithm:
		return a, "", errors.New("presigned URL with an unknown X-Amz-Algorithm")
	}
	if err := parseSigV4Credential(got["X-Amz-Credential"], &a); err != nil {
		return a, "", err
	}
	if a.signed, err = parseSignedHeaders(got["X-Amz-SignedHeaders"]); err != nil {
		return a, "", err
	}
	if !isSigHex(got["X-Amz-Signature"]) {
		return a, "", errors.New("malformed X-Amz-Signature")
	}
	a.signature = got["X-Amz-Signature"]
	return a, got["X-Amz-Date"], nil
}

// findSigV4Header finds s's placeholder as the access key id of a SigV4
// Authorization header value v: the site is the placeholder's bytes.
func findSigV4Header(s *Secret, v string) (site, error) {
	a, ok, err := parseAuthHeader(v)
	if ok && err != nil && strings.Contains(v, s.Placeholder) {
		return site{}, err // SigV4a or a malformed one: refused by name
	}
	if !ok || err != nil || a.keyID != s.Placeholder {
		return site{}, errNoSite
	}
	i := strings.Index(v, "Credential="+s.Placeholder+"/")
	if i < 0 || strings.Count(v, s.Placeholder) != 1 {
		return site{}, errNoSite
	}
	i += len("Credential=")
	return site{start: i, end: i + len(s.Placeholder), put: plainEnc, enc: plainEnc}, nil
}

// findSigV4Query finds s's placeholder as the access key id in a raw
// query's one X-Amz-Credential parameter.
func findSigV4Query(s *Secret, raw string) []site {
	var out []site
	n, pos := 0, 0
	for piece := range strings.SplitSeq(raw, "&") {
		start := pos
		pos += len(piece) + 1
		k, v, _ := strings.Cut(piece, "=")
		if name, err := url.QueryUnescape(k); err != nil || !strings.EqualFold(name, "X-Amz-Credential") {
			continue
		}
		n++
		if k == "X-Amz-Credential" && strings.HasPrefix(v, s.Placeholder) {
			if rest, _ := url.QueryUnescape(v[len(s.Placeholder):]); strings.HasPrefix(rest, "/") {
				vs := start + len(k) + 1
				out = append(out, site{start: vs, end: vs + len(s.Placeholder), put: queryEnc, enc: queryEnc})
			}
		}
	}
	if n != 1 {
		return nil
	}
	return out
}

var errNoSite = errors.New("no site")

// queryCount is how often a raw query names name, in any case.
func queryCount(raw, name string) int {
	n := 0
	for piece := range strings.SplitSeq(raw, "&") {
		k, _, _ := strings.Cut(piece, "=")
		if dk, err := url.QueryUnescape(k); err == nil && strings.EqualFold(dk, name) {
			n++
		}
	}
	return n
}

// sigv2Refusal: SigV2 (Authorization "AWS id:sig", or a presigned URL's
// AWSAccessKeyId) is refused by name. boto3 still presigns with it unless
// told otherwise.
func sigv2Refusal(s *Secret) error {
	return &refusal{s.Name + " signs SigV2, which the proxy doesn't; sign with SigV4 (boto3: Config(signature_version=\"s3v4\"))", s.Name + " SigV2 request refused"}
}

// sigSwaps are the swaps one SigV4 credential site brings: the access
// key id written there, and the secret access key that signs (no site).
func sigSwaps(c *Config, s *Secret, part string, st site) []swap {
	return []swap{
		{secret: s, part: part, site: st, form: formSig},
		{secret: c.secret(s.SigV4.SecretKey), part: partSign},
	}
}

// sigJob is one request the proxy signs: what the client's signature
// says, checked, and what the upstream's must cover.
type sigJob struct {
	key, signer *Secret // the access key id's binding; the secret access key
	query       bool    // a presigned URL (else the Authorization header)
	auth        sigAuth
	amzDate     string
	payload     string // the payload hash, as signed
	client      string // the client's signature (the scrub maps ours to it)
	sig         string // ours, once sign ran
	token       string // an STS session's token, which sign adds (sts.go)
	bodySwap    bool   // a body location is swapped: sign hashes the body sent (sigv4_body.go)
	bodyCap     int64  // the most body settlePayload reads to hash it
}

// sigv4Hop are headers that don't reach the upstream as the client sent
// them: a signature over one can't hold.
var sigv4Hop = []string{
	"connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate",
	"te", "trailer", "transfer-encoding", "upgrade", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
}

// planSigV4 is the signing job for a request whose plan holds a SigV4
// credential site, nil for none: the client's signature parsed, its
// scope held to the binding's, its payload hash settled (reading and
// hashing the body when the request declares none) and the signature
// checked with the placeholder secret. A mismatch means the client and
// the proxy read the request differently; signing it would only earn a
// SignatureDoesNotMatch, so it is refused with that reason. body is the
// body planRequest read (nil: none); bodyCap, the most body it hashes
// (Config.signCap).
func planSigV4(w http.ResponseWriter, swaps []swap, r *http.Request, body *reqBody, bodyCap int64) (*sigJob, error) { //nolint:gocognit // SigV4's refusals in the order each relies on the last (credential, date, scope, signed headers, signature), each with its own reason
	var j *sigJob
	for _, sw := range swaps {
		switch {
		case sw.form == formSig && j != nil:
			return nil, &refusal{"more than one SigV4 credential in the request", "more than one SigV4 credential"}
		case sw.form == formSig:
			j = &sigJob{key: sw.secret, query: sw.part == partQuery, bodyCap: bodyCap}
		}
	}
	if j == nil {
		return nil, nil //nolint:nilnil // no SigV4 credential site: nothing to sign, the common case
	}
	if err := j.takeSwaps(swaps, body); err != nil {
		return nil, err
	}
	// The reverse proxy drops what it can't parse from a query before
	// the request leaves: the proxy would verify one query and sign
	// another.
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		return nil, j.refuse("SigV4 request with a query the proxy can't keep as it is (\";\" or a bad escape)")
	}
	var err error
	if j.query {
		if _, ok := r.Header["Authorization"]; ok {
			return nil, j.refuse("presigned URL with an Authorization header too")
		}
		if _, ok := replaceParam(r.URL.RawQuery, "X-Amz-Signature", ""); !ok {
			return nil, j.refuse("presigned URL whose X-Amz-Signature is escaped (the proxy writes its own there)")
		}
		j.auth, j.amzDate, err = parsePresigned(r.URL.RawQuery)
	} else {
		if queryCount(r.URL.RawQuery, "X-Amz-Credential") > 0 || len(r.Header.Values("Authorization")) != 1 {
			return nil, j.refuse("more than one SigV4 credential in the request")
		}
		j.auth, _, err = parseAuthHeader(r.Header.Get("Authorization"))
		if ds := r.Header.Values("X-Amz-Date"); len(ds) == 1 {
			j.amzDate = ds[0]
		}
	}
	if err != nil {
		return nil, j.refuse(err.Error())
	}
	t, err := time.Parse(amzDateLayout, j.amzDate)
	if err != nil || t.Format(amzDateLayout) != j.amzDate || j.amzDate[:8] != j.auth.date {
		return nil, j.refuse("SigV4 request needs one X-Amz-Date (yyyymmddThhmmssZ) on its credential's day")
	}
	// The proxy signs only what is due now, as AWS accepts it: a header
	// signature within 15 minutes of the clock, a presigned URL dated no
	// later and valid at most 7 days. A signature that ever got out would
	// otherwise outlive the request it was made for.
	now := sigv4Now()
	if t.After(now.Add(sigv4Skew)) || !j.query && t.Before(now.Add(-sigv4Skew)) {
		return nil, j.refuse("SigV4 X-Amz-Date more than 15 minutes off the proxy's clock: check the client's and this host's clocks (never the real key)")
	}
	if j.query {
		exp, err := strconv.Atoi(r.URL.Query().Get("X-Amz-Expires"))
		if err != nil || exp < 1 || exp > 7*24*3600 || queryCount(r.URL.RawQuery, "X-Amz-Expires") != 1 {
			return nil, j.refuse("presigned URL needs one X-Amz-Expires of 1 to 604800 seconds")
		}
		if t.Add(time.Duration(exp) * time.Second).Before(now) {
			return nil, j.refuse("presigned URL expired")
		}
	}
	if j.key.SigV4.AssumeRole != nil && (len(r.Header.Values("X-Amz-Security-Token")) > 0 || queryCount(r.URL.RawQuery, "X-Amz-Security-Token") > 0) {
		return nil, j.refuse(j.key.Name + " assumes a role: the proxy adds the session token itself (unset AWS_SESSION_TOKEN)")
	}
	if b := j.key.SigV4; b.Region != "" && b.Region != j.auth.region || b.Service != "" && b.Service != j.auth.service {
		return nil, j.refuse(fmt.Sprintf("SigV4 scope %s/%s; the binding signs only %s/%s", j.auth.service, j.auth.region, or(b.Service, "*"), or(b.Region, "*")))
	}
	conn := map[string]bool{}
	for _, v := range r.Header.Values("Connection") {
		for f := range strings.SplitSeq(v, ",") {
			conn[strings.ToLower(strings.TrimSpace(f))] = true
		}
	}
	for _, h := range j.auth.signed {
		if slices.Contains(sigv4Hop, h) || conn[h] || strings.HasPrefix(h, "proxy-") || h == strings.ToLower(certHeader) {
			return nil, j.refuse("SigV4 signs " + h + ", which doesn't reach the server as sent: leave it out of the signed headers" + sigNotKey)
		}
		if _, ok := r.Header[http.CanonicalHeaderKey(h)]; !ok && h != "host" {
			return nil, j.refuse("SigV4 signs " + h + ", which the request lacks: send it, or leave it out of the signed headers" + sigNotKey)
		}
	}
	if j.signsHeader("Content-Length") && r.ContentLength <= 0 && !slices.Contains([]string{"POST", "PUT", "PATCH"}, r.Method) {
		// Go sends no Content-Length on a bodiless GET, HEAD or DELETE:
		// the server would see a signed header missing.
		return nil, j.refuse("SigV4 signs content-length on a request without a body: leave it out of the signed headers" + sigNotKey)
	}
	// Go writes these from its own fields, not as the client sent them: a
	// signature over another spelling holds here and fails upstream.
	if cl := r.Header.Values("Content-Length"); j.signsHeader("Content-Length") && len(cl) > 0 &&
		(len(cl) != 1 || cl[0] != strconv.FormatInt(r.ContentLength, 10)) {
		return nil, j.refuse("SigV4 signs a content-length Go would write differently: sign the plain decimal length, once" + sigNotKey)
	}
	if j.signsHeader("Sec-Websocket-Extensions") && isWebSocket(r.Header) {
		// The proxy offers no extension on an upgrade (websocket.go).
		return nil, j.refuse("SigV4 signs sec-websocket-extensions, which the proxy drops from an upgrade: leave it out of the signed headers" + sigNotKey)
	}
	if ua := r.Header.Values("User-Agent"); j.signsHeader("User-Agent") && (len(ua) != 1 || ua[0] == "") {
		return nil, j.refuse("SigV4 signs a user-agent Go won't send as it is (one non-empty value goes out): send one, or leave it out of the signed headers" + sigNotKey)
	}
	if err := j.settle(w, r, body); err != nil {
		return nil, err
	}
	want := j.signature(deriveKey(j.signer.Placeholder, j.auth), r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.Host)
	if want == "" || !hmac.Equal([]byte(want), []byte(j.auth.signature)) {
		return nil, j.refuse(fmt.Sprintf("sign with the placeholders `secret-proxy env` gives, never the real key: the SigV4 signature doesn't verify with %s's (if it was, compare the signed headers, path and query as sent)", j.signer.Name))
	}
	j.client = j.auth.signature
	return j, nil
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// sigNotKey ends a refusal of what a client signed: the fix is in what
// it signs, never in signing with the real key.
const sigNotKey = " (the client signs with the placeholder, never the real key)"

func (j *sigJob) refuse(why string) error {
	return &refusal{why, j.key.Name + " SigV4 request refused"}
}

// settlePayload sets the payload hash the signature covers: the one the
// request declares, UNSIGNED-PAYLOAD for a presigned S3 URL, or the
// body's, read here.
func (j *sigJob) settlePayload(w http.ResponseWriter, r *http.Request) error {
	hs := r.Header.Values("X-Amz-Content-Sha256")
	switch {
	case len(hs) > 1:
		return j.refuse("more than one x-amz-content-sha256")
	case len(hs) == 1:
		switch p := hs[0]; {
		case isSigHex(p), p == payloadUnsigned, p == payloadStreamUnsigned:
		case (p == payloadStreamSigned || p == payloadStreamSignedTrl) && !j.query:
			if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
				return j.refuse("chunk-signed SigV4 request without a body")
			}
		default:
			return j.refuse("x-amz-content-sha256 " + clip(p) + " is not supported (hex hash, UNSIGNED-PAYLOAD and the STREAMING-AWS4-HMAC-SHA256-PAYLOAD and STREAMING-UNSIGNED-PAYLOAD-TRAILER forms are)")
		}
		j.payload = hs[0]
		return nil
	case j.query && isS3(j.auth.service):
		j.payload = payloadUnsigned
		return nil
	}
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		j.payload = emptySHA256
		return nil
	}
	overCap := fmt.Sprintf("SigV4 request body over %d MiB without x-amz-content-sha256: the proxy would have to hold it to hash it (bodies.sign_mb in the config raises it)", j.bodyCap/mib)
	if r.ContentLength > j.bodyCap {
		return j.refuse(overCap)
	}
	rc := http.NewResponseController(w)
	// The proxy's own servers support read deadlines, so neither call fails.
	_ = rc.SetReadDeadline(time.Now().Add(sigv4BodyReadTimeout))
	raw, err := io.ReadAll(io.LimitReader(r.Body, j.bodyCap+1))
	if err != nil {
		return errBodyRead // the deadline stays, as in planRequest
	}
	_ = rc.SetReadDeadline(time.Time{})
	if int64(len(raw)) > j.bodyCap {
		return j.refuse(overCap)
	}
	r.Body = readCloser{bytes.NewReader(raw), r.Body}
	sum := sha256.Sum256(raw)
	j.payload = hex.EncodeToString(sum[:])
	return nil
}

// signsHeader reports whether the client's signature covers header h.
func (j *sigJob) signsHeader(h string) bool {
	return j != nil && slices.Contains(j.auth.signed, strings.ToLower(h))
}

// sign signs out, the request as it goes upstream (its access key id
// already the real one), with secret: our signature replaces the
// client's where it stood, and an aws-chunked body gets its chunks
// signed on the way.
func (j *sigJob) sign(out *http.Request, secret string) error {
	host := out.Host
	if host == "" {
		host = out.URL.Host
	}
	key := deriveKey(secret, j.auth)
	signer := *j
	if j.token != "" {
		// An STS session's token goes out signed: a header the signature
		// lists, or a query parameter (which every presigned one covers).
		if j.query {
			out.URL.RawQuery += "&X-Amz-Security-Token=" + uriEncode(j.token, false)
		} else {
			out.Header.Set("X-Amz-Security-Token", j.token)
			signer.auth.signed = append(slices.Clone(j.auth.signed), "x-amz-security-token")
			slices.Sort(signer.auth.signed)
		}
	}
	if err := signer.hashSwappedBody(out); err != nil {
		return err
	}
	sig := signer.signature(key, out.Method, out.URL.EscapedPath(), out.URL.RawQuery, out.Header, host)
	if sig == "" {
		return errors.New("SigV4: the outgoing request lost a signed header")
	}
	j.sig = sig
	switch {
	case j.token != "" && !j.query:
		// The key id written is the session's (the site's swap); the list
		// of signed headers gained the token.
		cred, ok := authCredential(out.Header.Values("Authorization"))
		if !ok {
			return errors.New("SigV4: no Credential to keep")
		}
		out.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s, SignedHeaders=%s, Signature=%s",
			sigAlgorithm, cred, strings.Join(signer.auth.signed, ";"), sig))
	case j.query:
		q, ok := replaceParam(out.URL.RawQuery, "X-Amz-Signature", sig)
		if !ok {
			return errors.New("SigV4: no X-Amz-Signature to replace")
		}
		out.URL.RawQuery = q
	default:
		v := out.Header.Get("Authorization")
		i := strings.LastIndex(v, "Signature=")
		if len(out.Header.Values("Authorization")) != 1 || i < 0 || len(v) < i+len("Signature=")+64 {
			return errors.New("SigV4: no Signature to replace")
		}
		i += len("Signature=")
		out.Header.Set("Authorization", v[:i]+sig+v[i+64:])
	}
	if j.payload == payloadStreamSigned || j.payload == payloadStreamSignedTrl {
		if out.Body == nil || out.Body == http.NoBody {
			return errors.New("SigV4: chunk-signed request without a body")
		}
		out.Body = &chunkSigner{
			src: bufio.NewReaderSize(out.Body, 64<<10), body: out.Body,
			trailer: j.payload == payloadStreamSignedTrl,
			head:    j.amzDate + "\n" + j.auth.scope() + "\n",
			inKey:   deriveKey(j.signer.Placeholder, j.auth), outKey: key,
			inPrev: j.client, outPrev: sig,
		}
		out.GetBody = nil
	}
	return nil
}

// authCredential is the Credential of the one SigV4 Authorization header
// in vs, as it stands.
func authCredential(vs []string) (string, bool) {
	if len(vs) != 1 {
		return "", false
	}
	a, ok, err := parseAuthHeader(vs[0])
	if !ok || err != nil {
		return "", false
	}
	return a.keyID + "/" + a.scope(), true
}

// replaceParam writes v as the raw value of the one parameter named name.
func replaceParam(raw, name, v string) (string, bool) {
	pos := 0
	for piece := range strings.SplitSeq(raw, "&") {
		k, _, _ := strings.Cut(piece, "=")
		if k == name {
			vs := pos + len(k) + 1
			return raw[:vs] + v + raw[pos+len(piece):], true
		}
		pos += len(piece) + 1
	}
	return raw, false
}

// deriveKey is SigV4's signing key for a's scope.
func deriveKey(secret string, a sigAuth) []byte {
	h := hmacSHA256([]byte("AWS4"+secret), a.date)
	h = hmacSHA256(h, a.region)
	h = hmacSHA256(h, a.service)
	return hmacSHA256(h, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// hexDump is v as S3 error bodies dump bytes: two lowercase hex digits
// each, space-separated.
func hexDump(v string) string {
	var b strings.Builder
	for i := range len(v) {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%02x", v[i])
	}
	return b.String()
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// signature is the request's SigV4 signature with key ("" when a signed
// header is missing).
func (j *sigJob) signature(key []byte, method, escPath, rawQuery string, h http.Header, host string) string {
	creq, ok := canonicalRequest(method, escPath, rawQuery, h, host, j.auth.signed, j.payload, j.auth.service, j.query)
	if !ok {
		return ""
	}
	sts := sigAlgorithm + "\n" + j.amzDate + "\n" + j.auth.scope() + "\n" + sha256Hex([]byte(creq))
	return hex.EncodeToString(hmacSHA256(key, sts))
}

func isS3(service string) bool {
	return service == "s3" || strings.HasPrefix(service, "s3-") || service == "s3express"
}

// canonicalRequest is SigV4's canonical request. S3 signs the path as is
// (decoded, then encoded once); every other service normalizes it and
// encodes it twice. A presigned URL's X-Amz-Signature is left out.
func canonicalRequest(method, escPath, rawQuery string, h http.Header, host string, signed []string, payload, service string, presigned bool) (string, bool) {
	var b strings.Builder
	b.WriteString(method + "\n")
	path, ok := canonicalURI(escPath, service)
	if !ok {
		return "", false
	}
	b.WriteString(path + "\n")
	kv, ok := queryValues(rawQuery)
	if !ok {
		return "", false
	}
	var pairs []string
	for _, p := range kv {
		if presigned && p[0] == "X-Amz-Signature" {
			continue
		}
		pairs = append(pairs, uriEncode(p[0], false)+"="+uriEncode(p[1], false))
	}
	slices.SortFunc(pairs, func(a, b string) int {
		ak, av, _ := strings.Cut(a, "=")
		bk, bv, _ := strings.Cut(b, "=")
		if c := strings.Compare(ak, bk); c != 0 {
			return c
		}
		return strings.Compare(av, bv)
	})
	b.WriteString(strings.Join(pairs, "&") + "\n")
	for _, name := range signed {
		var vals []string
		if name == "host" {
			vals = []string{host}
		} else {
			vals = h.Values(name)
			if len(vals) == 0 {
				return "", false
			}
		}
		for i, v := range vals {
			vals[i] = strings.Join(strings.Fields(v), " ")
		}
		b.WriteString(name + ":" + strings.Join(vals, ",") + "\n")
	}
	b.WriteString("\n" + strings.Join(signed, ";") + "\n" + payload)
	return b.String(), true
}

func canonicalURI(esc, service string) (string, bool) {
	if esc == "" {
		esc = "/"
	}
	if isS3(service) {
		dec, err := url.PathUnescape(esc)
		if err != nil {
			return "", false
		}
		return uriEncode(dec, true), true
	}
	var segs []string
	for sg := range strings.SplitSeq(esc, "/") {
		switch sg {
		case "", ".":
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, sg)
		}
	}
	p := "/" + strings.Join(segs, "/")
	if len(segs) > 0 && strings.HasSuffix(esc, "/") {
		p += "/"
	}
	return uriEncode(p, true), true
}

// uriEncode is SigV4's URI encoding: every byte but A-Z a-z 0-9 - _ . ~
// (and "/" when slash) as %XX.
func uriEncode(s string, slash bool) string {
	var b strings.Builder
	for i := range len(s) {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' || c == '/' && slash {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// chunkSigner re-signs an aws-chunked body on its way upstream. Each
// chunk ("<hex size>;chunk-signature=<sig>\r\n<data>\r\n") is read
// whole, its signature checked with the placeholder key and chained from
// the client's previous one, and written out with ours, chained from our
// previous one: the same length, so Content-Length holds. With trailer,
// the final chunk is followed by trailing headers and their signature.
// Any framing it doesn't expect fails the body, so the upstream gets a
// truncated request, never a wrongly signed one.
type chunkSigner struct {
	src             *bufio.Reader
	body            io.Closer
	trailer         bool
	head            string // date and scope lines of every string to sign
	inKey, outKey   []byte // the placeholder's signing key; the real one's
	inPrev, outPrev string
	buf             []byte
	done            bool
	err             error
}

func (c *chunkSigner) Close() error { return c.body.Close() }

func (c *chunkSigner) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		if c.done {
			if _, err := c.src.ReadByte(); err != io.EOF {
				c.err = errors.New("aws-chunked: data after the final chunk")
				continue
			}
			c.err = io.EOF
			continue
		}
		if err := c.next(); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			c.err = err
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// line reads one CRLF-terminated line (without it), 4 KiB at most.
func (c *chunkSigner) line() (string, error) {
	var b []byte
	for {
		frag, err := c.src.ReadSlice('\n')
		b = append(b, frag...)
		if len(b) > 4096 {
			return "", errors.New("aws-chunked: line too long")
		}
		if err == nil {
			break
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
	}
	if !bytes.HasSuffix(b, []byte("\r\n")) {
		return "", errors.New("aws-chunked: line without CRLF")
	}
	return string(b[:len(b)-2]), nil
}

func (c *chunkSigner) sign(kind string, key []byte, prev, hash string) string {
	return hex.EncodeToString(hmacSHA256(key, kind+"\n"+c.head+prev+"\n"+hash))
}

func (c *chunkSigner) next() error {
	l, err := c.line()
	if err != nil {
		return err
	}
	size, sig, ok := strings.Cut(l, ";chunk-signature=")
	n, perr := strconv.ParseUint(size, 16, 32)
	if !ok || perr != nil || size == "" || len(size) > 8 || !isSigHex(sig) || n > uint64(sigv4ChunkCap) { //nolint:gosec // G115: sigv4ChunkCap is a positive cap (16 MiB)
		return errors.New("aws-chunked: malformed chunk header")
	}
	data := make([]byte, n+2)
	if n == 0 && c.trailer {
		data = data[:0]
	}
	if _, err := io.ReadFull(c.src, data); err != nil {
		return err
	}
	if len(data) >= 2 && string(data[n:]) != "\r\n" {
		return errors.New("aws-chunked: chunk without CRLF")
	}
	hash := sha256Hex(data[:n])
	want := c.sign("AWS4-HMAC-SHA256-PAYLOAD", c.inKey, c.inPrev, emptySHA256+"\n"+hash)
	if !hmac.Equal([]byte(want), []byte(sig)) {
		return errors.New("aws-chunked: a chunk signature doesn't verify with the placeholder")
	}
	ours := c.sign("AWS4-HMAC-SHA256-PAYLOAD", c.outKey, c.outPrev, emptySHA256+"\n"+hash)
	c.inPrev, c.outPrev = sig, ours
	c.buf = append(append([]byte(size+";chunk-signature="+ours+"\r\n"), data...), c.buf...)
	if n > 0 {
		return nil
	}
	c.done = true
	if c.trailer {
		return c.trailers()
	}
	return nil
}

// trailers reads the trailing headers after the final chunk, then
// their signature line and the empty line that ends the body. Clients
// differ in line ends (AWS's SDKs end each line with CRLF; minio-go ends
// trailing headers with LF and puts an empty line before the signature),
// so lines end with LF, a CR before it dropped, and empty lines before
// the signature are passed on. Every byte goes out as it came but the
// signature: a server that reads the trailers otherwise only rejects
// the request.
func (c *chunkSigner) trailers() error {
	var canon, raw strings.Builder
	for {
		frag, err := c.src.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				err = errors.New("aws-chunked: trailer line too long")
			}
			return err
		}
		raw.Write(frag)
		if raw.Len() > 16<<10 {
			return errors.New("aws-chunked: trailers too long")
		}
		l := strings.TrimSuffix(strings.TrimSuffix(string(frag), "\n"), "\r")
		if l == "" {
			continue
		}
		name, val, ok := strings.Cut(l, ":")
		if !ok || !isToken(name) {
			return errors.New("aws-chunked: malformed trailer")
		}
		if !strings.EqualFold(name, "x-amz-trailer-signature") {
			canon.WriteString(strings.ToLower(name) + ":" + val + "\n")
			continue
		}
		if !isSigHex(val) {
			return errors.New("aws-chunked: malformed trailer signature")
		}
		hash := sha256Hex([]byte(canon.String()))
		want := c.sign("AWS4-HMAC-SHA256-TRAILER", c.inKey, c.inPrev, hash)
		if !hmac.Equal([]byte(want), []byte(val)) {
			return errors.New("aws-chunked: the trailer signature doesn't verify with the placeholder")
		}
		ours := c.sign("AWS4-HMAC-SHA256-TRAILER", c.outKey, c.outPrev, hash)
		end, err := c.line()
		if err != nil || end != "" {
			return errors.New("aws-chunked: no empty line after the trailer signature")
		}
		out := raw.String()
		i := strings.LastIndex(out, val)
		c.buf = append(c.buf, out[:i]+ours+out[i+len(val):]+"\r\n"...)
		return nil
	}
}
