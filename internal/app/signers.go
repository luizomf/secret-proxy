package app

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Request signing other than SigV4: Azure Storage Shared Key
// (azure.go), OCI's HTTP signatures (oci.go) and a declared HMAC
// (hmac.go). The secret's value is the signing key; its placeholder is
// the key the client signs with. That key never travels, so a request
// is the binding's when its signature verifies with the placeholder; the
// proxy then signs the request again, as it leaves, with the real key,
// as SigV4's stage does. The client's dates go out as they came, so the
// signature the server checks is as fresh as the client's; the proxy
// signs only what is due (resignSkew).
//
// Planning finds the job and adds a swap without a site for its secret
// (partSign), so the grant, scope and explicit-only checks, the value
// read and the access log treat it like any swap. sign runs on the
// request as it goes upstream (the reverse proxy's Rewrite), after every
// other swap and the proxy's own edits, so the signature covers what the
// server gets.

// resignJob is one request a signer signs again.
type resignJob interface {
	// key is the binding whose value signs.
	key() *Secret
	// sign signs out, the request as it goes upstream, with real; o says
	// whether a body swap rewrote the body.
	sign(out *http.Request, value string, o *outgoing) error
	// pairs map the signature made with the real key, in the forms a
	// server may echo, to the client's (after sign).
	pairs() []pair
}

const formResign = "resign"

// resignSkew bounds the client's date: the proxy signs only a request
// dated within it of its clock (Azure and AWS allow 15 minutes; OCI 5).
var resignSkew = 15 * time.Minute

// resignNow is the proxy's clock for resignSkew (tests set it).
var resignNow = time.Now

// resignBodyReadTimeout bounds reading such a body (before any dial).
var resignBodyReadTimeout = 2 * time.Minute

// planResign finds the request's signer job, nil for none: a signature
// that verifies with a bound signing secret's placeholder. A signature
// in a binding's form that verifies with none of the placeholders that
// could apply here is refused, saying so; one for another account (the
// client's own key) goes out as it came. swaps are the request's other
// swaps; more are the swaps the job adds.
func planResign(w http.ResponseWriter, c *Config, sb *Sandbox, host, port string, tls, captured bool, swaps []swap, body *reqBody, r *http.Request) (resignJob, []swap, error) {
	var some bool
	for i := range c.Secrets {
		s := &c.Secrets[i]
		some = some || s.Azure != nil || s.OCI != nil || s.HMAC != nil || s.NTLM != nil
	}
	// A connection logged in still speaks as its login (ntlmCarry), even
	// once the config holds no signer.
	if !some && !ntlmLoggedIn(r) {
		return nil, nil, nil
	}
	// here: s could sign this request, so a signature in its form that
	// doesn't verify is its business; elsewhere it's the client's own.
	here := func(s *Secret) bool {
		return usable(s, sb, host, port, tls, r.URL) == nil && (!captured || !s.ExplicitOnly)
	}
	ntlm := func(c *Config, here func(*Secret) bool, _ http.ResponseWriter, r *http.Request, _ *reqBody) (resignJob, error) {
		return planNTLM(c, here, tls, r)
	}
	var jobs []resignJob
	for _, find := range []func(*Config, func(*Secret) bool, http.ResponseWriter, *http.Request, *reqBody) (resignJob, error){planAzure, planAzureSAS, planOCI, planHMAC, ntlm} {
		switch j, err := find(c, here, w, r, body); {
		case err == nil:
			jobs = append(jobs, j)
		case !errors.Is(err, errNoJob):
			return nil, nil, err
		}
	}
	if len(jobs) == 0 {
		return nil, nil, nil
	}
	if len(jobs) > 1 {
		return nil, nil, &refusal{"more than one request signature for the proxy to sign again (" + jobs[0].key().Name + ", " + jobs[1].key().Name + "); nothing sent", "more than one request signature"}
	}
	j := jobs[0]
	s := j.key()
	if err := usable(s, sb, host, port, tls, r.URL); err != nil {
		return nil, nil, err
	}
	for _, sw := range swaps {
		switch {
		case sw.form == formSig:
			return nil, nil, &refusal{s.Name + ": a request signed twice (SigV4 and " + s.Name + "'s); nothing sent", s.Name + " signed request refused"}
		case sw.part == partBody && signsBody(j):
			// Content-MD5 and x-content-sha256 are the client's: a
			// changed body would fail them.
			return nil, nil, &refusal{s.Name + ": leave " + sw.secret.Name + "'s placeholder out of this body, or drop its body location from its binding: a signed request can't carry a body swap too (its hash would change); nothing sent", s.Name + " signed request refused"}
		}
	}
	if len(r.Header.Values("Authorization")) > 1 {
		return nil, nil, &refusal{s.Name + ": a signed request with several Authorization headers (servers differ on which they read); nothing sent", s.Name + " signed request refused"}
	}
	// The reverse proxy drops what it can't parse from a query: the
	// proxy would verify one query and sign another.
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		return nil, nil, &refusal{s.Name + ": a signed request with a query the proxy can't keep as it is (\";\" or a bad escape); nothing sent", s.Name + " signed request refused"}
	}
	return j, []swap{{secret: s, part: partSign, form: formResign}}, nil
}

// errNoJob: a request a signer has nothing to do with (no signature in
// its form, another account's, another key's where it can't sign).
var errNoJob = errors.New("no signature for this signer")

// resignRefusal is a request signed in s's form that the proxy won't
// sign again.
func resignRefusal(s *Secret, why string) error {
	return &refusal{s.Name + ": " + why + "; nothing sent", s.Name + " signed request refused"}
}

// checkDate holds a request's date (RFC 1123, as HTTP's Date header and
// x-ms-date write it, or Unix seconds or milliseconds, or RFC 3339) to
// resignSkew of the proxy's clock.
func checkDate(v string) error {
	t, ok := parseStamp(v)
	if !ok {
		return fmt.Errorf("a date the proxy can't read (%s)", clip(v))
	}
	if d := resignNow().Sub(t); d > resignSkew || d < -resignSkew {
		return fmt.Errorf("a date more than %d minutes off the proxy's clock (check both clocks)", int(resignSkew/time.Minute))
	}
	return nil
}

// parseStamp reads a timestamp: an HTTP date, RFC 3339, or Unix time in
// seconds, milliseconds or microseconds (told apart by size).
func parseStamp(v string) (time.Time, bool) {
	if v != "" && strings.Trim(v, "0123456789") == "" && len(v) <= 19 {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return time.Time{}, false
		}
		switch {
		case n < 1e11:
			return time.Unix(n, 0), true
		case n < 1e14:
			return time.UnixMilli(n), true
		default:
			return time.UnixMicro(n), true
		}
	}
	if t, err := http.ParseTime(v); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// readSignedBody reads r's body whole for a signature over it (the one
// already read for a body swap when there is one), up to bodyCap
// (Config.signCap), and puts it back.
func readSignedBody(w http.ResponseWriter, r *http.Request, body *reqBody, bodyCap int64) ([]byte, error) {
	if body != nil && body.spooled != nil {
		return nil, errBodySpooled
	}
	if body != nil {
		return body.raw, nil
	}
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil, nil
	}
	if r.ContentLength > bodyCap {
		return nil, errBodyCap
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(resignBodyReadTimeout)) // unsupported: the read just has no deadline
	raw, err := io.ReadAll(io.LimitReader(r.Body, bodyCap+1))
	if err != nil {
		return nil, errBodyRead // the deadline stays, as in planRequest
	}
	_ = rc.SetReadDeadline(time.Time{})
	if int64(len(raw)) > bodyCap {
		// Too big to sign; it still goes upstream whole.
		r.Body = readCloser{io.MultiReader(bytes.NewReader(raw), r.Body), r.Body}
		return nil, errBodyCap
	}
	r.Body = readCloser{bytes.NewReader(raw), r.Body}
	return raw, nil
}

var errBodyCap = errors.New("body over the cap")

// errBodySpooled is a body read for a swap past bodyMax: it is on disk,
// and the proxy signs only a body held in memory, whatever sign_mb says.
var errBodySpooled = errors.New("body spooled to disk")

// outBody is the body as it goes upstream: the swapped one, or the one
// the client sent. Never a spooled one: readSignedBody refuses those.
func outBody(o *outgoing, sent []byte) []byte {
	if o != nil && o.bodyRewritten {
		return o.body
	}
	return sent
}

// outHost is the Host the upstream gets.
func outHost(out *http.Request) string {
	if out.Host != "" {
		return out.Host
	}
	return out.URL.Host
}

// sigForms are the forms a signature takes where a server may echo it:
// as it is, percent-encoded (+ or %20 for a space) and in a JSON string.
func sigForms(v string) []string {
	q := url.QueryEscape(v)
	return []string{v, q, strings.ReplaceAll(q, "+", "%20"), lowerHex(q), jsonEnc(v), strings.ReplaceAll(jsonEnc(v), "/", `\/`)}
}

// sigPairs maps each form of ours to the same form of the client's.
func sigPairs(ours, client string) []pair {
	if ours == "" || ours == client {
		return nil
	}
	o, c := sigForms(ours), sigForms(client)
	var ps []pair
	seen := map[string]bool{}
	for i := range o {
		if o[i] != "" && !seen[o[i]] {
			seen[o[i]] = true
			ps = append(ps, pair{o[i], c[i]})
		}
	}
	return ps
}

// resignMisfit says why real can't sign for s ("": it can).
func resignMisfit(s *Secret, value string) string {
	var err error
	switch {
	case s.Azure != nil:
		_, err = base64.StdEncoding.DecodeString(value)
	case s.OCI != nil:
		_, err = ociParseKey(value)
	case s.HMAC != nil:
		_, err = hmacKey(s.HMAC, value)
	}
	if err != nil {
		return s.Name + " value isn't a key it can sign with (" + map[bool]string{true: "an RSA private key, PEM", false: "base64 or hex, as declared"}[s.OCI != nil] + "): run `secret-proxy set " + s.Name + "`"
	}
	return ""
}

// validateKinds runs the checks of a secret's kinds: seal, and the
// signers'.
func (s *Secret) validateKinds() error {
	for _, v := range []func() error{s.validateSeal, s.validateAzure, s.validateOCI, s.validateHMAC, s.validateNTLM, s.validateSignerCheck} {
		if err := v(); err != nil {
			return err
		}
	}
	return nil
}

// signOut signs out for the request's signer, if it has one: SigV4's
// job or another scheme's. echo maps each form of the proxy's signature
// to the client's, for a server that sends it back.
func signOut(out *http.Request, job *sigJob, rj resignJob, vals map[*Secret]string, o *outgoing) (echo []pair, err error) {
	switch {
	case job != nil:
		if err := job.sign(out, vals[job.signer]); err != nil {
			return nil, err
		}
		return []pair{{job.sig, job.client}, {hexDump(job.sig), hexDump(job.client)}}, nil
	case rj != nil:
		if err := rj.sign(out, vals[rj.key()], o); err != nil {
			return nil, err
		}
		return rj.pairs(), nil
	}
	return nil, nil
}

// storedAsIs: a request whose upstream serves bodies as stored, so the
// proxy asks for no coding (Azure Storage, as S3).
func storedAsIs(rj resignJob) bool {
	return rj != nil && rj.key().Azure != nil
}

// signsBody: j's signature covers the body (its length or hash), so a
// body swap would break it.
func signsBody(j resignJob) bool {
	switch j.(type) {
	case *azureJob, *ociJob:
		return true
	}
	return false
}
