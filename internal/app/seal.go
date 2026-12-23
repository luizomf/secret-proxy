package app

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/store"

	"golang.org/x/crypto/nacl/box"
)

// Seal: a secret set as a GitHub secret (Actions, Dependabot,
// Codespaces, an environment's or an organization's) without the agent
// holding it. GitHub takes a value only sealed (libsodium's
// crypto_box_seal) to the public key at the sibling path `public-key`,
// in the PUT's `encrypted_value`, with that key's `key_id`. A placeholder
// sealed by the client can't be swapped, so the proxy does the sealing:
//
//   - The response to a GET of `public-key`, where a seal URL applies,
//     carries a key of the proxy's own instead of GitHub's (derived from
//     GitHub's key and the CA key: the same across restarts). A client
//     (`gh secret set`) seals to it as usual.
//   - On the PUT, the proxy fetches GitHub's key itself (with the
//     request's own, swapped, headers), opens the client's box with its
//     key, swaps a placeholder that is the whole value for the real
//     one, and seals the result to GitHub's key. A placeholder sent in
//     clear as `encrypted_value` is sealed the same way.
//   - At a seal URL, a box the proxy's key doesn't open, a key_id that
//     isn't GitHub's current one, a body it can't read, or another
//     spelling of the URL is refused: what GitHub gets there is sealed
//     by the proxy. Elsewhere nothing changes (a seal URL's host is
//     decrypted for the clients that may use the secret, so seal alone
//     is enough).

const (
	sealPointer = "/encrypted_value"
	sealKeyID   = "/key_id"
	sealKeyPath = "public-key"
)

// validateSeal checks a secret's seal URLs: https://host/path templates
// of the PUT that sets the secret: .../secrets/NAME or .../secrets/*.
func (s *Secret) validateSeal() error {
	if len(s.Seal) == 0 {
		return nil
	}
	if s.OAuth != nil || s.IssuedBy != nil || len(s.Rotate) > 0 || s.JWT != nil || s.ClientCert != "" || s.SigV4 != nil {
		return errors.New("seal takes a stored value: not with oauth, issued_by, rotate, jwt, client_cert or sigv4")
	}
	if !urlSafe(s.Placeholder) {
		return errors.New("a placeholder used in seal takes letters, digits and -._~ only")
	}
	for i, u := range s.Seal {
		_, tmpl, err := tokenURL(u, true)
		if err != nil {
			return fmt.Errorf("seal %d: %w", i+1, err)
		}
		segs := strings.Split(strings.TrimPrefix(tmpl, "/"), "/")
		if n := len(segs); n < 2 || !strings.EqualFold(segs[n-2], "secrets") || segs[n-1] == "**" || segs[n-1] == "" || segs[n-1] == sealKeyPath || slices.Contains(segs, "**") {
			return fmt.Errorf("seal %d: the URL of the PUT that sets the secret, ending in /secrets/ and its name or * (https://api.github.com/repos/OWNER/REPO/actions/secrets/*)", i+1)
		}
	}
	return nil
}

// sealHosts is the hosts of s's seal URLs, spelled as in hosts: the
// proxy decrypts them (for the clients that may use s) and the CA
// covers them.
func (s *Secret) sealHosts() []string {
	var out []string
	for _, u := range s.Seal {
		if hp, _, err := tokenURL(u, true); err == nil {
			out = append(out, strings.TrimSuffix(hp, ":443"))
		}
	}
	return out
}

func (s *Secret) sealsHost(host, port string) bool {
	return slices.ContainsFunc(s.sealHosts(), func(p string) bool { return hostname.Match(p, host, port) })
}

// sealMatch reports whether a seal URL of s names the escaped path esc
// on host:port (its last segment dropped, when dir: the folder of
// public-key): exactly, in any case (GitHub's owner and repo names take
// any), or near: only once dot segments, doubled or trailing slashes and
// escapes are undone, which GitHub may still read as the same path.
func (s *Secret) sealMatch(host, port, esc string, dir bool) (exact, near bool) {
	match := func(p, t string) bool {
		segs, ok := pathSegments(p)
		if !ok {
			return false
		}
		for i := range segs {
			segs[i].text = strings.ToLower(segs[i].text)
		}
		_, ok = matchTemplate(segs, t, "")
		return ok
	}
	for _, u := range s.Seal {
		hp, tmpl, err := tokenURL(u, true)
		if err != nil || hp != net.JoinHostPort(host, port) {
			continue
		}
		t := strings.ToLower(tmpl)
		if dir {
			t = t[:strings.LastIndex(t, "/")]
		}
		if match(esc, t) {
			return true, false
		}
		near = near || match(nearPath(esc), nearPath(t))
	}
	return false, near
}

// sealable is the secrets a client (sb) may seal with a PUT to esc on
// host:port (dir: the folder of public-key, esc); captured: host capture
// brought the connection in. near: esc is only another spelling of a
// seal URL.
func (c *Config) sealable(sb *Sandbox, host, port, esc string, dir, captured bool) (out []*Secret, near bool) {
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if len(s.Seal) == 0 || !sb.mayUse(s) || captured && s.ExplicitOnly {
			continue
		}
		ex, nr := s.sealMatch(host, port, esc, dir)
		if ex {
			out = append(out, s)
		}
		near = near || nr
	}
	return out, near && len(out) == 0
}

// explicitSealCaptured refuses a seal URL of an explicit_only secret (or
// its public-key, dir), in any spelling, on a connection host capture
// brought in: the proxy doesn't seal for it there, and GitHub's own key
// would let the client seal the placeholder for GitHub to store.
func (c *Config) explicitSealCaptured(sb *Sandbox, host, port, esc string, dir bool) error {
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if len(s.Seal) == 0 || !s.ExplicitOnly || !sb.mayUse(s) {
			continue
		}
		if ex, nr := s.sealMatch(host, port, esc, dir); ex || nr {
			// Only the fix that keeps capture out: the docs tell of the flag.
			return &refusal{s.Name + "'s seal URL on a connection host capture brought in: run the program with HTTPS_PROXY set (`secret-proxy env`) or from a sandbox, where the proxy seals; nothing sent", s.Name + " seal URL on a captured connection"}
		}
	}
	return nil
}

// errSealSpelling refuses another spelling of a seal URL: its answer or
// PUT would skip the proxy's sealing.
var errSealSpelling = &refusal{"this path is another spelling of a seal URL (dot segments, doubled or trailing slashes, escapes): send it as the seal URL spells it", "seal: another spelling of a seal URL"}

// sealKeyFor reports whether a GET of esc on host:port is a public-key
// request whose answer the proxy rewrites: esc ends in /public-key in a
// folder a seal URL the client may use names. Another spelling of one
// is refused.
func (c *Config) sealKeyFor(sb *Sandbox, method, host, port, esc string, captured bool) (bool, error) {
	if method != http.MethodGet {
		return false, nil
	}
	if captured {
		for _, p := range []string{esc, nearPath(esc)} {
			if dir, ok := strings.CutSuffix(p, "/"+sealKeyPath); ok {
				if err := c.explicitSealCaptured(sb, host, port, dir, true); err != nil {
					return false, err
				}
			}
		}
	}
	if dir, ok := strings.CutSuffix(esc, "/"+sealKeyPath); ok {
		if s, _ := c.sealable(sb, host, port, dir, true, captured); len(s) > 0 {
			return true, nil
		}
	}
	if dir, ok := strings.CutSuffix(nearPath(esc), "/"+sealKeyPath); ok {
		if s, near := c.sealable(sb, host, port, dir, true, captured); len(s) > 0 || near {
			return false, errSealSpelling
		}
	}
	return false, nil
}

// wantsSealBody: a PUT to a seal URL is read whole, whatever its
// Content-Type (GitHub may read JSON under any).
func (c *Config) wantsSealBody(sb *Sandbox, method, host, port, esc string, captured bool) bool {
	s, _ := c.sealable(sb, host, port, esc, false, captured)
	return method == http.MethodPut && len(s) > 0
}

// sealJob is a PUT the proxy seals before it goes: the encrypted_value
// string's place in the decoded body, what the client put there, and
// the key_id it names.
type sealJob struct {
	secrets    []*Secret
	start, end int
	value      string
	keyID      string
	keyURL     string
	used       *Secret   // the secret whose real value was sealed (nil: the client's own value)
	keyStatus  int       // the status of the proxy's own GET of public-key (0: none came)
	keyStart   time.Time // when that GET was sent (zero: never)
}

// planSeal finds the seal a PUT to a seal URL needs, or nil when none
// applies (the body goes as it came).
func planSeal(cfg *Config, sb *Sandbox, host, port string, captured bool, r *http.Request, body *reqBody) (*sealJob, error) {
	if r.Method != http.MethodPut {
		return nil, nil //nolint:nilnil // not a PUT: no seal applies, the body goes as it came
	}
	esc := r.URL.EscapedPath()
	if captured {
		if err := cfg.explicitSealCaptured(sb, host, port, esc, false); err != nil {
			return nil, err
		}
	}
	cands, near := cfg.sealable(sb, host, port, esc, false, captured)
	if near {
		return nil, errSealSpelling
	}
	if len(cands) == 0 {
		return nil, nil //nolint:nilnil // no sealed secret here: no seal applies, the body goes as it came
	}
	unread := &refusal{"a PUT that sets a sealed secret needs one JSON object as its body (plain, gzip or deflate, at most 1 MiB)", "seal: unreadable PUT body"}
	if body == nil || body.spooled != nil {
		return nil, unread
	}
	vals, err := jsonStrings(body.plain, []string{sealPointer, sealKeyID})
	if err != nil {
		return nil, unread
	}
	scheme, target := upstreamURL(host, port, true)
	job := &sealJob{secrets: cands, keyURL: scheme + "://" + target + esc[:strings.LastIndex(esc, "/")+1] + sealKeyPath}
	var nv, nk int
	for _, v := range vals {
		switch {
		case v.path == sealPointer && v.str:
			nv++
			job.start, job.end, job.value = v.start, v.end, v.val
		case v.path == sealKeyID && v.str:
			nk++
			job.keyID = v.val
		case v.path == sealPointer || v.path == sealKeyID:
			nv += 2 // not a string: as bad as two
		}
	}
	if nv == 0 {
		return nil, nil //nolint:nilnil // no encrypted_value: no seal applies, the body goes as it came
	}
	if nv > 1 || nk != 1 {
		return nil, &refusal{"a PUT that seals a secret takes one encrypted_value and one key_id, both strings", "seal: malformed PUT"}
	}
	return job, nil
}

// sealKey is the proxy's own X25519 key standing in for GitHub's public
// key pub: derived from the CA key, so it is the same after a restart
// (a client that fetched it before can still seal to it), and a new one
// for each GitHub key.
func (p *Proxy) sealKey(pub []byte) (*ecdh.PrivateKey, error) {
	der, err := x509.MarshalECPrivateKey(p.ca.PrivateKey())
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, der)
	m.Write([]byte("secret-proxy seal key v1\x00"))
	m.Write(pub)
	return ecdh.X25519().NewPrivateKey(m.Sum(nil))
}

// sealError is a PUT the proxy couldn't seal; it answers 502 and sends
// nothing. Its text names no value.
type sealError struct{ msg string }

func (e *sealError) Error() string { return "seal: " + e.msg }

// sealKeyDrop is the request headers a public-key fetch leaves out: the
// body's, the connection's, and conditionals (a 304 would revalidate a
// copy of GitHub's key cached before seal applied).
var sealKeyDrop = []string{
	"Transfer-Encoding", "Accept-Encoding", "Expect", "Connection", "Upgrade", "Te", "Trailer", "Keep-Alive",
	"If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "If-Range", "Range", "Cache-Control", "Pragma",
}

// githubKey fetches the public key the PUT's secret is sealed to, with
// the request's outgoing headers (its credentials swapped).
func (p *Proxy) githubKey(ctx context.Context, t http.RoundTripper, job *sealJob, hdr http.Header) (id string, key []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, tokenTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, job.keyURL, nil)
	if err != nil {
		return "", nil, &sealError{"bad public-key URL"}
	}
	for k, vs := range hdr {
		switch k = http.CanonicalHeaderKey(k); {
		case slices.Contains(sealKeyDrop, k), strings.HasPrefix(k, "Content-"), strings.HasPrefix(k, "Proxy-"):
			continue
		}
		req.Header[k] = slices.Clone(vs)
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Accept-Encoding", "identity") // read as JSON below
	job.keyStart = time.Now()
	resp, err := t.RoundTrip(req)
	if err != nil {
		return "", nil, &sealError{"the public key couldn't be fetched"}
	}
	defer resp.Body.Close()
	job.keyStatus = resp.StatusCode
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK || err != nil {
		return "", nil, &sealError{"GET " + sealKeyPath + " answered " + strconv.Itoa(resp.StatusCode)}
	}
	vals, err := jsonStrings(b, []string{sealKeyID, "/key"})
	var k64 string
	var n int
	for _, v := range vals {
		if v.str && v.path == sealKeyID {
			id, n = v.val, n+1
		} else if v.str {
			k64, n = v.val, n+10
		}
	}
	if err != nil || n != 11 || id == "" {
		return "", nil, &sealError{"the public key answer isn't one {key_id, key}"}
	}
	if key, err = base64.StdEncoding.DecodeString(k64); err != nil || len(key) != 32 {
		return "", nil, &sealError{"the public key isn't 32 bytes of base64"}
	}
	return id, key, nil
}

// realFor maps a plaintext the client sealed (or sent in clear) to what
// GitHub should get: a candidate's placeholder, whole (a trailing
// newline allowed: `echo $X | gh secret set`), becomes its real value;
// a placeholder anywhere else in it is refused; anything else is the
// client's own value.
func (p *Proxy) realFor(ctx context.Context, cfg *Config, secrets *store.Cache, job *sealJob, plain string) (string, error) {
	whole := strings.TrimSuffix(strings.TrimSuffix(plain, "\n"), "\r")
	for _, s := range job.secrets {
		if whole == s.Placeholder {
			v, err := p.valueOf(ctx, secrets, nil, s)
			if err != nil {
				return "", err
			}
			job.used = s
			return v, nil
		}
	}
	if s := placeholderIn(cfg, plain); s != nil {
		if slices.Contains(job.secrets, s) {
			return "", &refusal{s.Name + "'s placeholder must be the whole secret value to be sealed", s.Name + " placeholder not whole in a sealed value"}
		}
		return "", &refusal{s.Name + " may not be sealed at this URL (its seal URLs don't name it): if it should be, add the URL to " + s.Name + "'s \"seal\" list in the config", s.Name + " sealed at a URL it isn't bound to"}
	}
	return plain, nil
}

// seal seals the PUT's value to GitHub's key in out's body, or returns
// why it can't (a refusal: 403; else 502). out.header holds the
// request's swapped headers.
func (p *Proxy) seal(ctx context.Context, cfg *Config, secrets *store.Cache, t http.RoundTripper, job *sealJob, body *reqBody, out *outgoing) error {
	if out.bodyRewritten {
		return &refusal{"a PUT that seals a secret can't carry other body swaps", "seal: other body swaps"}
	}
	id, pub, err := p.githubKey(ctx, t, job, out.header)
	if err != nil {
		return err
	}
	if job.keyID != id {
		return &refusal{"key_id " + clip(job.keyID) + " isn't the current public key's (" + clip(id) + "): fetch " + sealKeyPath + " again", "seal: stale key_id"}
	}
	var plain string
	if slices.ContainsFunc(job.secrets, func(s *Secret) bool { return job.value == s.Placeholder }) {
		plain = job.value // in clear
	} else {
		// Only the proxy's key: a box sealed to GitHub's own may hold a
		// placeholder, which GitHub would store as the value.
		notMine := &refusal{"encrypted_value isn't sealed to the key the proxy answers for " + sealKeyPath + " (a key cached from before, or fetched elsewhere): fetch " + sealKeyPath + " again through the proxy and seal to it, or send the placeholder in clear", "seal: a box the proxy can't open"}
		boxed, err := base64.StdEncoding.DecodeString(job.value)
		if err != nil || len(boxed) < box.AnonymousOverhead {
			return notMine
		}
		mine, err := p.sealKey(pub)
		if err != nil {
			return err
		}
		var myPub, myPriv [32]byte
		copy(myPub[:], mine.PublicKey().Bytes())
		copy(myPriv[:], mine.Bytes())
		opened, ok := box.OpenAnonymous(nil, boxed, &myPub, &myPriv)
		if !ok {
			return notMine
		}
		plain = string(opened)
	}
	v, err := p.realFor(ctx, cfg, secrets, job, plain)
	if err != nil {
		return err
	}
	var to [32]byte
	copy(to[:], pub)
	sealed, err := box.SealAnonymous(nil, []byte(v), &to, rand.Reader)
	if err != nil {
		return &sealError{"sealing failed"}
	}
	b := bytes.Clone(body.plain[:job.start])
	b = append(b, '"')
	b = append(b, base64.StdEncoding.EncodeToString(sealed)...)
	b = append(b, '"')
	b = append(b, body.plain[job.end:]...)
	if out.body, err = body.encode(b); err != nil {
		return err
	}
	out.bodyRewritten = true
	return nil
}

// sealKeyResponse rewrites a public-key answer: GitHub's key becomes the
// proxy's own for it. A 2xx it can't rewrite never reaches the client
// (sealed to GitHub's key, a placeholder would be stored as the value).
func (p *Proxy) sealKeyResponse(resp *http.Response) error {
	if resp.StatusCode/100 != 2 || resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	if len(contentCodings(resp.Header)) > 0 {
		return &sealError{"the public key came compressed in a coding the proxy doesn't decode"}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	resp.Body.Close()
	if err != nil || len(b) > 64<<10 {
		return &sealError{"the public key answer is unreadable or too big"}
	}
	vals, err := jsonStrings(b, []string{"/key"})
	if err != nil || len(vals) != 1 || !vals[0].str {
		return &sealError{"the public key answer has no one key"}
	}
	pub, err := base64.StdEncoding.DecodeString(vals[0].val)
	if err != nil || len(pub) != 32 {
		return &sealError{"the public key isn't 32 bytes of base64"}
	}
	mine, err := p.sealKey(pub)
	if err != nil {
		return err
	}
	nb := bytes.Clone(b[:vals[0].start])
	nb = append(nb, '"')
	nb = append(nb, base64.StdEncoding.EncodeToString(mine.PublicKey().Bytes())...)
	nb = append(nb, '"')
	nb = append(nb, b[vals[0].end:]...)
	resp.Body = io.NopCloser(bytes.NewReader(nb))
	resp.ContentLength = int64(len(nb))
	resp.Header.Set("Content-Length", strconv.Itoa(len(nb)))
	resp.Header.Del("ETag") // another body than the one tagged
	resp.Header.Del("Last-Modified")
	resp.Header.Set("Cache-Control", "no-store")
	return nil
}
