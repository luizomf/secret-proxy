package app

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// STS: a SigV4 binding whose stored pair is a long-term key, used for
// one thing: asking STS AssumeRole for temporary credentials. Those sign
// the client's requests, and the proxy adds their session token itself
// (X-Amz-Security-Token), so the client holds the same two placeholders
// as for a long-term key and never a session token of its own. Like an
// oauth access token (tokens.go), the temporary credentials live in
// memory only and are renewed before they expire, one renewal per
// binding at a time; nothing is written to the store, since AssumeRole
// retires nothing.

// AssumeRole is where and how the proxy gets a binding's temporary
// credentials.
type AssumeRole struct {
	URL     string `json:"url"`      // the STS endpoint: https://sts.us-east-1.amazonaws.com/
	RoleARN string `json:"role_arn"` // the role to assume
	// Region signs the STS call (default: the URL's sts.REGION.amazonaws.com,
	// else us-east-1).
	Region string `json:"region,omitzero"`
	// DurationSeconds: how long each set lasts, 900 to 43200 (default
	// 3600); above the role's maximum session duration STS refuses.
	DurationSeconds int `json:"duration_seconds,omitzero"`
	// Policy: a session policy (a JSON object) that narrows what the
	// role allows these credentials.
	Policy json.RawMessage `json:"policy,omitzero"`
}

const (
	stsDefaultDuration = 3600
	stsSessionName     = "secret-proxy"
	// stsTokenMark stands in for the session token in what a client
	// receives (S3 echoes the canonical request): the client sent none.
	stsTokenMark = "secret-proxy-session-token"
)

func (ar *AssumeRole) validate() error {
	u, err := url.Parse(ar.URL)
	// Never quoted: a key pasted into it would come back in a log.
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("url: STS's endpoint, https://host/ with no query, user or fragment")
	}
	if hp, err := parseHostPattern(u.Host); err != nil || strings.HasPrefix(hp, "*.") {
		return errors.New("url: one host, not a pattern (https://host/)")
	}
	if len(ar.RoleARN) < 20 || len(ar.RoleARN) > 2048 || strings.ContainsFunc(ar.RoleARN, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return errors.New("role_arn: the role's ARN (arn:aws:iam::ACCOUNT:role/NAME)")
	}
	if !scopeToken(ar.Region) {
		return errors.New("bad region (lowercase letters, digits and -)")
	}
	if d := ar.DurationSeconds; d != 0 && (d < 900 || d > 43200) {
		return errors.New("duration_seconds: 900 to 43200")
	}
	if len(ar.Policy) > 0 {
		var m map[string]any
		var b bytes.Buffer
		if json.Unmarshal(ar.Policy, &m) != nil || m == nil || json.Compact(&b, ar.Policy) != nil {
			return errors.New("policy: a JSON object (a session policy)")
		}
		if b.Len() > 2048 {
			return errors.New("policy: over 2048 characters compacted (STS's limit)")
		}
	}
	return nil
}

// region is the region the STS call is signed for.
func (ar *AssumeRole) region() string {
	if ar.Region != "" {
		return ar.Region
	}
	u, _ := url.Parse(ar.URL)
	parts := strings.Split(u.Hostname(), ".")
	if len(parts) >= 4 && (parts[0] == "sts" || parts[0] == "sts-fips") && parts[2] == "amazonaws" {
		return parts[1]
	}
	return "us-east-1"
}

func (ar *AssumeRole) duration() int {
	if ar.DurationSeconds == 0 {
		return stsDefaultDuration
	}
	return ar.DurationSeconds
}

// awsSession is a set of temporary credentials.
type awsSession struct {
	keyID, secret, token string
}

// stsSession is the temporary credentials binding k (whose signing key is
// signer) signs with now: held, or got from STS with the stored long-term
// pair.
func (p *Proxy) stsSession(ctx context.Context, secrets *store.Cache, k, signer *Secret) (*managedToken, error) {
	load := func(bool) (string, error) {
		id, err := k.plain(secrets.Get(k.Name))
		if err != nil {
			return "", err
		}
		sec, err := signer.plain(secrets.Get(signer.Name))
		if err != nil {
			return "", err
		}
		return id + "\n" + sec, nil
	}
	from := func(pair string) string { return digest(pair + "\x00" + k.binding()) }
	return p.managed(ctx, k.Name, load, from, func(ctx context.Context, pair string, now time.Time) (*managedToken, error) {
		id, sec, _ := strings.Cut(pair, "\n")
		s, life, err := p.assumeRole(ctx, k, id, sec, now)
		if err != nil {
			return &managedToken{from: from(pair), failed: err, failUntil: now.Add(tokenRetry)}, err
		}
		p.log.Info("STS session renewed", "secret", k.Name, "for", life.Round(time.Second).String())
		return &managedToken{at: s.keyID, aws: s, renewAt: renewAt(now, life), got: now, from: from(pair)}, nil
	})
}

// stsResponse is the part of an AssumeRole answer the proxy reads.
type stsResponse struct {
	Creds struct {
		AccessKeyID     string `xml:"AccessKeyId"`
		SecretAccessKey string `xml:"SecretAccessKey"`
		SessionToken    string `xml:"SessionToken"`
		Expiration      string `xml:"Expiration"`
	} `xml:"AssumeRoleResult>Credentials"`
}

type stsError struct {
	Code string `xml:"Error>Code"`
}

// assumeRole asks k's STS endpoint for temporary credentials with the
// long-term pair (id, secret), over the host's upstream transport
// (verified, never through the proxy's own CA). Its errors name the
// STS error code at most, never a value.
func (p *Proxy) assumeRole(ctx context.Context, k *Secret, id, secret string, now time.Time) (*awsSession, time.Duration, error) {
	ar := k.SigV4.AssumeRole
	fail := func(f string, a ...any) error { return &tokenEndpointError{k.Name + ": " + fmt.Sprintf(f, a...)} }
	form := url.Values{
		"Action": {"AssumeRole"}, "Version": {"2011-06-15"},
		"RoleArn": {ar.RoleARN}, "RoleSessionName": {stsSessionName},
		"DurationSeconds": {strconv.Itoa(ar.duration())},
	}
	if len(ar.Policy) > 0 {
		// validate compacted it already; a failure here would send an
		// empty Policy, which narrows nothing, so it stops the request.
		var b bytes.Buffer
		if err := json.Compact(&b, ar.Policy); err != nil {
			return nil, 0, fail("assume_role policy: %v", err)
		}
		form.Set("Policy", b.String())
	}
	body := form.Encode()
	pairs := []pair{{id, "<access key id>"}, {secret, "<secret access key>"}}
	ctx, cancel := context.WithTimeout(ctx, tokenTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ar.URL, strings.NewReader(body))
	if err != nil {
		return nil, 0, fail("bad STS url")
	}
	req.Header.Set("Accept-Encoding", "identity") // read as XML; the transport decodes nothing
	if err := signSTS(req, id, secret, ar.region(), body, now); err != nil {
		return nil, 0, fail("%v", err)
	}
	resp, err := p.transportFor(nil, nil).RoundTrip(req)
	if err != nil {
		return nil, 0, fail("STS unreachable: %s", scrubString(err.Error(), pairs))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, bodyCap+1))
	if err != nil || int64(len(b)) > bodyCap {
		return nil, 0, fail("STS answer unreadable")
	}
	if resp.StatusCode/100 != 2 {
		return nil, 0, fail("STS answered %d (%s)", resp.StatusCode, stsCode(b, pairs))
	}
	var r stsResponse
	if err := xml.Unmarshal(b, &r); err != nil {
		return nil, 0, fail("STS answer unreadable")
	}
	c := r.Creds
	ctl := func(s string) bool {
		return s == "" || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
	}
	switch {
	case c.AccessKeyID == "" || !urlSafe(c.AccessKeyID):
		return nil, 0, fail("STS answered no usable access key id")
	case ctl(c.SecretAccessKey) || ctl(c.SessionToken):
		return nil, 0, fail("STS answered no usable secret or session token")
	}
	life := time.Duration(ar.duration()) * time.Second
	if exp, err := time.Parse(time.RFC3339, c.Expiration); err == nil {
		if left := exp.Sub(now); left < life {
			life = left
		}
	}
	if life < time.Minute {
		return nil, 0, fail("STS answered credentials that expire within a minute (clock off?)")
	}
	return &awsSession{c.AccessKeyID, c.SecretAccessKey, c.SessionToken}, life, nil
}

// sessionCodes are the AWS error codes for credentials a server no
// longer takes (expired, revoked, unknown), as opposed to a denial.
var sessionCodes = []string{
	"ExpiredToken", "ExpiredTokenException", "InvalidToken", "InvalidAccessKeyId",
	"InvalidClientTokenId", "UnrecognizedClientException", "TokenRefreshRequired",
}

// awsErrorCode calls done with the error code of an AWS error answer:
// x-amzn-ErrorType (JSON APIs) at once, else the code the body names at
// its top level, XML (S3's <Error><Code>, STS's
// <ErrorResponse><Error><Code>, EC2's <Response><Errors><Error><Code>)
// or JSON (__type, code), once the body has gone by: its first 64 KiB
// are kept as they stream to the client, never held back. A namespace
// ("...#Code") and a ":suffix" are dropped; "" when none is found.
func awsErrorCode(resp *http.Response, done func(code string)) {
	if c := normCode(resp.Header.Get("X-Amzn-Errortype")); c != "" {
		done(c)
		return
	}
	if resp.Body == nil || resp.Body == http.NoBody {
		done("")
		return
	}
	resp.Body = &codeSniffer{ReadCloser: resp.Body, done: done}
}

func normCode(c string) string {
	if i := strings.LastIndex(c, "#"); i >= 0 {
		c = c[i+1:]
	}
	c, _, _ = strings.Cut(c, ":")
	return strings.TrimSpace(c)
}

// bodyCode is the top-level error code of an XML or JSON error body,
// chosen by its first byte: XML's decoder would find an element echoed
// inside a JSON string.
func bodyCode(b []byte) string {
	var x struct {
		Code  string `xml:"Code"`
		Error struct {
			Code string `xml:"Code"`
		} `xml:"Error"`
		Errors struct {
			Error struct {
				Code string `xml:"Code"`
			} `xml:"Error"`
		} `xml:"Errors"`
	}
	var j map[string]any
	switch t := bytes.TrimSpace(b); {
	case bytes.HasPrefix(t, []byte("<")):
		d := xml.NewDecoder(bytes.NewReader(t))
		d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // codes are ASCII
		if d.Decode(&x) == nil {
			return normCode(x.Code + x.Error.Code + x.Errors.Error.Code)
		}
	case bytes.HasPrefix(t, []byte("{")) && json.Unmarshal(t, &j) == nil:
		for _, k := range []string{"__type", "code", "Code"} {
			if c, ok := j[k].(string); ok && c != "" {
				return normCode(c)
			}
		}
	}
	return ""
}

// codeSniffer passes a body through, keeping its first 64 KiB, and calls
// done with the code they name at the end (EOF or Close), once.
type codeSniffer struct {
	io.ReadCloser
	head []byte
	done func(string)
	once sync.Once
}

func (c *codeSniffer) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if room := 64<<10 - len(c.head); room > 0 {
		c.head = append(c.head, p[:min(n, room)]...)
	}
	if err == io.EOF {
		c.finish()
	}
	return n, err
}

func (c *codeSniffer) Close() error {
	c.finish()
	return c.ReadCloser.Close()
}

func (c *codeSniffer) finish() { c.once.Do(func() { c.done(bodyCode(c.head)) }) }

// stsCode is what an STS error answer's code shows: letters and dots
// only, scrubbed of pairs (a hostile endpoint could answer a value as
// its "code").
func stsCode(b []byte, pairs []pair) string {
	var e stsError
	if xml.Unmarshal(b, &e) != nil || e.Code == "" || len(e.Code) > 64 ||
		strings.Trim(e.Code, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.") != "" {
		return "no credentials"
	}
	return scrubString(e.Code, pairs)
}

// sessionDenyAge: a denial (AccessDenied) renews a session at least this
// old. IAM's "revoke active sessions" answers that way, and the next
// session works; a client asking for denials gets 4 renewals an hour.
var sessionDenyAge = 15 * time.Minute

// signSTS signs an STS call (a form POST) with SigV4 for service sts.
func signSTS(req *http.Request, id, secret, region, body string, now time.Time) error {
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	if err := signV4(req, id, secret, region, "sts", body, now); err != nil {
		return errors.New("can't sign the STS call")
	}
	return nil
}

// signV4 signs req as a SigV4 client does, in the Authorization header,
// over its host, X-Amz-Date and whichever of Content-Type,
// X-Amz-Content-Sha256 and X-Amz-Security-Token it has; body is what it
// sends.
func signV4(req *http.Request, id, secret, region, service, body string, now time.Time) error {
	amz := now.UTC().Format(amzDateLayout)
	req.Header.Set("X-Amz-Date", amz)
	var signed []string
	for _, h := range []string{"content-type", "host", "x-amz-content-sha256", "x-amz-date", "x-amz-security-token"} {
		if h == "host" || req.Header.Get(h) != "" {
			signed = append(signed, h)
		}
	}
	j := sigJob{
		auth:    sigAuth{keyID: id, date: amz[:8], region: region, service: service, signed: signed},
		amzDate: amz, payload: sha256Hex([]byte(body)),
	}
	sig := j.signature(deriveKey(secret, j.auth), req.Method, req.URL.EscapedPath(), req.URL.RawQuery, req.Header, req.URL.Host)
	if sig == "" {
		return errors.New("can't sign the request")
	}
	req.Header.Set("Authorization", fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigAlgorithm, id, j.auth.scope(), strings.Join(j.auth.signed, ";"), sig))
	return nil
}
