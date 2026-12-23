package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: HMAC-SHA1 is what some APIs sign with; it is no collision use
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// A declared HMAC: APIs that sign each request with a shared secret in
// a shape of their own (crypto exchanges, outbound webhooks a receiver
// checks). The hmac secret's value is that secret, its placeholder the
// one the client signs with; the binding declares what is signed (a
// template over the request), how, and where the signature goes (a
// header, or a parameter in the query or a form body). A request whose signature there
// verifies with the placeholder is signed again with the real secret,
// over the request as it leaves (other swaps included: an API key
// header the message covers is the real one upstream).

// HMAC declares a request signature.
type HMAC struct {
	// Header or Param: where the signature goes (one of them). A param
	// is in the query, or in a form-encoded body (Binance's clients put
	// it in the query of a GET and the body of a POST).
	Header string `json:"header,omitzero"`
	Param  string `json:"param,omitzero"`
	// Prefix: what precedes the signature in the header ("sha256=").
	Prefix string `json:"prefix,omitzero"`
	// Message: what is signed, text with fields: {method}, {host},
	// {path} (as sent, escaped), {query} (the raw query without the
	// signature param), {uri} ({path}, then ?{query} when there is
	// one), {body} (as sent, without the signature param when that is
	// in it), {header:NAME} (its one value, "" when absent). {{ and }}
	// are literal braces.
	Message string `json:"message"`
	// Alg: sha256 (default), sha384, sha512 or sha1.
	Alg string `json:"alg,omitzero"`
	// Key: how the value is the key: raw bytes (default), base64 or hex.
	Key string `json:"key,omitzero"`
	// Encoding: of the signature: hex (default), base64 or base64url.
	Encoding string `json:"encoding,omitzero"`
	// Timestamp: "header:NAME" or "param:NAME" (query or form body), a
	// time the message covers; the proxy signs only a request dated
	// within 15 minutes.
	Timestamp string `json:"timestamp,omitzero"`
	// TimestampFormat: how `check` writes the timestamp: unix_ms
	// (default), unix or iso (RFC 3339 with milliseconds, UTC). The
	// proxy reads any of them.
	TimestampFormat string `json:"timestamp_format,omitzero"`

	parts []hmacPart
}

// hmacPart is one piece of the message: literal text, or a field (and
// its header name).
type hmacPart struct{ lit, field, arg string }

var hmacAlgs = map[string]func() hash.Hash{"sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New, "sha1": sha1.New}

func (s *Secret) validateHMAC() error {
	h := s.HMAC
	if h == nil {
		return nil
	}
	switch {
	case (h.Header == "") == (h.Param == ""):
		return errors.New("hmac needs header or param (one): where the signature goes")
	case h.Header != "" && !isToken(h.Header):
		return fmt.Errorf("hmac: bad header name %q", h.Header)
	case h.Param != "" && (!isToken(h.Param) || url.QueryEscape(h.Param) != h.Param):
		return fmt.Errorf("hmac: param %q: a parameter name with nothing to escape", h.Param)
	case h.Prefix != "" && h.Header == "":
		return errors.New("hmac: prefix goes with header")
	case strings.ContainsFunc(h.Prefix, isCtl):
		return errors.New("hmac: prefix has control characters")
	case h.Alg != "" && hmacAlgs[h.Alg] == nil:
		return fmt.Errorf("hmac: alg %q: sha256, sha384, sha512 or sha1", h.Alg)
	case h.Key != "" && h.Key != "raw" && h.Key != "base64" && h.Key != "hex":
		return fmt.Errorf("hmac: key %q: raw, base64 or hex (how the stored value is the key)", h.Key)
	case h.Encoding != "" && h.Encoding != "hex" && h.Encoding != "base64" && h.Encoding != "base64url":
		return fmt.Errorf("hmac: encoding %q: hex, base64 or base64url", h.Encoding)
	}
	if h.Header != "" {
		h.Header = http.CanonicalHeaderKey(h.Header)
	}
	parts, err := parseHMACMessage(h.Message)
	if err != nil {
		return fmt.Errorf("hmac message: %w", err)
	}
	h.parts = parts
	for _, p := range parts {
		if p.field == "header" && http.CanonicalHeaderKey(p.arg) == h.Header {
			return errors.New("hmac message: the signature's own header can't be signed")
		}
	}
	if h.Timestamp != "" {
		kind, name, _ := strings.Cut(h.Timestamp, ":")
		covered := false
		for _, p := range parts {
			covered = covered || kind == "header" && p.field == "header" && http.CanonicalHeaderKey(p.arg) == http.CanonicalHeaderKey(name) ||
				kind == "param" && (p.field == "query" || p.field == "uri" || p.field == "body")
		}
		switch {
		case kind != "header" && kind != "param" || name == "":
			return errors.New(`hmac timestamp: "header:NAME" or "param:NAME"`)
		case kind == "param" && name == h.Param:
			return errors.New("hmac timestamp: that is the signature's parameter")
		case !covered:
			return errors.New("hmac timestamp: the message must cover it ({header:NAME}; for a param, {query} or {uri}, or {body} for one in a form body)")
		}
	}
	if _, err := hmacKey(h, s.Placeholder); err != nil {
		return fmt.Errorf("an hmac placeholder must be a %s key, as the value is", h.Key)
	}
	return s.signerAlone("hmac")
}

// parseHMACMessage splits a message template into its parts.
func parseHMACMessage(m string) ([]hmacPart, error) {
	if m == "" {
		return nil, errors.New("empty: say what is signed")
	}
	var parts []hmacPart
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, hmacPart{lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(m); i++ {
		switch c := m[i]; {
		case c == '{' && i+1 < len(m) && m[i+1] == '{', c == '}' && i+1 < len(m) && m[i+1] == '}':
			lit.WriteByte(c)
			i++
		case c == '}':
			return nil, errors.New("a } without its {; write }} for a literal one")
		case c == '{':
			end := strings.IndexByte(m[i:], '}')
			if end < 0 {
				return nil, errors.New("a { without its }; write {{ for a literal one")
			}
			f := m[i+1 : i+end]
			name, arg, hasArg := strings.Cut(f, ":")
			switch {
			case name == "header" && hasArg && isToken(arg):
			case !hasArg && (name == "method" || name == "host" || name == "path" || name == "query" || name == "uri" || name == "body"):
			default:
				return nil, fmt.Errorf("unknown field {%s}: {method}, {host}, {path}, {query}, {uri}, {body} or {header:NAME}", f)
			}
			flush()
			parts = append(parts, hmacPart{field: name, arg: arg})
			i += end
		default:
			lit.WriteByte(c)
		}
	}
	flush()
	return parts, nil
}

func (h *HMAC) covers(field string) bool {
	parts := h.parts
	if parts == nil {
		parts, _ = parseHMACMessage(h.Message)
	}
	for _, p := range parts {
		if p.field == field {
			return true
		}
	}
	return false
}

// hmacKey is v as h's key.
func hmacKey(h *HMAC, v string) ([]byte, error) {
	switch h.Key {
	case "base64":
		return base64.StdEncoding.DecodeString(v)
	case "hex":
		return hex.DecodeString(v)
	}
	return []byte(v), nil
}

// hmacView is a request as a message reads it. form: the body is
// form-encoded (a signature param may be in it).
type hmacView struct {
	method, host, escPath, rawQuery string
	header                          http.Header
	body                            []byte
	form                            bool
}

// withoutParam is raw (a query or form body) without name's pieces, the
// rest as written.
func withoutParam(raw, name string) string {
	var keep []string
	for piece := range strings.SplitSeq(raw, "&") {
		if k, _, _ := strings.Cut(piece, "="); piece != "" && k != name {
			keep = append(keep, piece)
		}
	}
	return strings.Join(keep, "&")
}

// isForm: a header set whose body is form-encoded.
func isForm(h http.Header) bool {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && mt == "application/x-www-form-urlencoded" && len(h.Values("Content-Type")) == 1 && h.Get("Content-Encoding") == ""
}

// message is h's message over v ("" and false for a header it signs
// that v has twice).
func (h *HMAC) message(v hmacView) (string, bool) {
	q, body := v.rawQuery, v.body
	if h.Param != "" {
		q = withoutParam(q, h.Param)
		if v.form {
			body = []byte(withoutParam(string(body), h.Param))
		}
	}
	parts := h.parts
	if parts == nil { // a config not validated (tests)
		parts, _ = parseHMACMessage(h.Message)
	}
	var b strings.Builder
	for _, p := range parts {
		switch p.field {
		case "":
			b.WriteString(p.lit)
		case "method":
			b.WriteString(v.method)
		case "host":
			b.WriteString(v.host)
		case "path":
			b.WriteString(v.escPath)
		case "query":
			b.WriteString(q)
		case "uri":
			b.WriteString(v.escPath)
			if q != "" {
				b.WriteString("?" + q)
			}
		case "body":
			b.Write(body)
		case "header":
			vs := v.header.Values(p.arg)
			if len(vs) > 1 {
				return "", false
			}
			if len(vs) == 1 {
				b.WriteString(vs[0])
			}
		}
	}
	return b.String(), true
}

func (h *HMAC) mac(key []byte, msg string) []byte {
	newHash := hmacAlgs[h.Alg]
	if newHash == nil {
		newHash = sha256.New
	}
	m := hmac.New(newHash, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// decodeSig reads a signature in h's encoding.
func (h *HMAC) decodeSig(s string) ([]byte, bool) {
	var b []byte
	var err error
	switch h.Encoding {
	case "base64":
		b, err = base64.StdEncoding.DecodeString(s)
	case "base64url":
		b, err = base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	default:
		b, err = hex.DecodeString(s)
	}
	return b, err == nil && len(b) > 0
}

// encodeSig writes mac as the client wrote its signature (hex in its
// case, base64url padded or not).
func (h *HMAC) encodeSig(mac []byte, client string) string {
	switch h.Encoding {
	case "base64":
		return base64.StdEncoding.EncodeToString(mac)
	case "base64url":
		if strings.HasSuffix(client, "=") {
			return base64.URLEncoding.EncodeToString(mac)
		}
		return base64.RawURLEncoding.EncodeToString(mac)
	}
	if client != strings.ToLower(client) {
		return strings.ToUpper(hex.EncodeToString(mac))
	}
	return hex.EncodeToString(mac)
}

type hmacJob struct {
	s            *Secret
	body         []byte // the body as the client sent it (read when the message covers it or may hold the signature)
	form, inBody bool   // a form body; the signature is in it
	client, ours string
}

func (j *hmacJob) key() *Secret  { return j.s }
func (j *hmacJob) pairs() []pair { return sigPairs(j.ours, j.client) }

// hmacSig is where a request carries h's signature: its text, whether
// it is in the body, and false when it carries none. err is a
// signature there the proxy can't read as one. body is read when h
// has a param and the request a form body.
func hmacSig(h *HMAC, r *http.Request, body []byte, form bool) (sig string, inBody, found bool, err error) {
	if h.Header != "" {
		vs := r.Header.Values(h.Header)
		switch {
		case len(vs) == 0:
			return "", false, false, nil
		case len(vs) > 1:
			return "", false, true, errors.New("its signature header twice")
		}
		sig, ok := strings.CutPrefix(vs[0], h.Prefix)
		if !ok {
			return "", false, true, errors.New("a signature header without " + clip(h.Prefix))
		}
		return sig, false, true, nil
	}
	inQuery, inForm := queryCount(r.URL.RawQuery, h.Param), 0
	if form {
		inForm = queryCount(string(body), h.Param)
	}
	switch {
	case inQuery+inForm == 0:
		return "", false, false, nil
	case inQuery+inForm > 1:
		return "", false, true, errors.New("its signature param twice")
	}
	raw := r.URL.RawQuery
	if inForm == 1 {
		raw = string(body)
	}
	for piece := range strings.SplitSeq(raw, "&") {
		if k, v, _ := strings.Cut(piece, "="); k == h.Param {
			sig, err := url.QueryUnescape(v)
			if err != nil {
				break
			}
			return sig, inForm == 1, true, nil
		}
	}
	return "", false, true, errors.New("its signature param escaped (the proxy writes its own there)")
}

// planHMAC finds a declared HMAC signature made with the placeholder of
// an hmac secret that may sign here.
func planHMAC(c *Config, here func(*Secret) bool, w http.ResponseWriter, r *http.Request, body *reqBody) (resignJob, error) {
	var mine *Secret
	var jobs []*hmacJob
	rb := &signedBody{w: w, r: r, body: body, cap: c.signCap()}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.HMAC == nil || !here(s) {
			continue
		}
		j, err := hmacTry(s, r, rb)
		switch {
		case errors.Is(err, errHMACMismatch):
			mine = s
		case errors.Is(err, errNoJob):
		case err != nil:
			return nil, err
		default:
			jobs = append(jobs, j)
		}
	}
	switch {
	case len(jobs) > 1: // one signs per request: the other would go out with its placeholder's
		return nil, resignRefusal(jobs[0].s, "a request signed with the placeholders of both "+jobs[0].s.Name+" and "+jobs[1].s.Name+", where the proxy signs one per request; sign it with one")
	case len(jobs) == 1:
		return jobs[0], nil
	}
	if mine != nil {
		return nil, resignRefusal(mine, "sign with the placeholder `secret-proxy env` gives, never the real key: an HMAC signature doesn't verify with it (if it was, the proxy reads the request differently; its message is "+mine.HMAC.Message+")")
	}
	return nil, errNoJob
}

var errHMACMismatch = errors.New("an HMAC signature that doesn't verify")

// signedBody reads a request's body once, for every signer that needs it.
type signedBody struct {
	w    http.ResponseWriter
	r    *http.Request
	body *reqBody
	cap  int64 // Config.signCap
	raw  []byte
	err  error
	read bool
}

func (b *signedBody) get() ([]byte, error) {
	if !b.read {
		b.read = true
		b.raw, b.err = readSignedBody(b.w, b.r, b.body, b.cap)
	}
	return b.raw, b.err
}

// hmacTry is s's job for r: errNoJob for no signature where s's goes,
// errHMACMismatch for one that doesn't verify with its placeholder.
func hmacTry(s *Secret, r *http.Request, rb *signedBody) (*hmacJob, error) {
	h := s.HMAC
	form := h.Param != "" && isForm(r.Header)
	if !form && !hmacSigPresent(h, r) {
		return nil, errNoJob // not signed: the body streams through unread
	}
	var raw []byte
	if h.covers("body") || form {
		var err error
		raw, err = rb.get()
		switch {
		case errors.Is(err, errBodyCap) && h.covers("body"):
			return nil, resignRefusal(s, fmt.Sprintf("an HMAC over a body of more than %d MiB, which the proxy would have to hold to sign (bodies.sign_mb in the config raises it)", rb.cap/mib))
		case errors.Is(err, errBodySpooled) && h.covers("body"):
			return nil, resignRefusal(s, fmt.Sprintf("an HMAC over a body of more than %d MiB that the proxy spooled to disk to look for a placeholder in it (a json or form location for its media type on this host); a spooled body can't be signed", bodyMax>>20))
		case errors.Is(err, errBodyCap), errors.Is(err, errBodySpooled):
			raw, form = nil, false // too big to look in: the signature is elsewhere or nowhere
		case err != nil:
			return nil, err
		}
	}
	sig, inBody, found, err := hmacSig(h, r, raw, form)
	if !found {
		return nil, errNoJob
	}
	if err != nil {
		return nil, resignRefusal(s, "a request with "+err.Error())
	}
	got, ok := h.decodeSig(sig)
	key, _ := hmacKey(h, s.Placeholder)
	msg, ok2 := h.message(hmacView{r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, raw, form})
	if !ok || !ok2 || !hmac.Equal(got, h.mac(key, msg)) {
		return nil, errHMACMismatch
	}
	if err := hmacTimestamp(h, r, raw, form); err != nil {
		return nil, resignRefusal(s, err.Error())
	}
	j := &hmacJob{s: s, client: sig, form: form, inBody: inBody}
	if h.covers("body") || inBody {
		j.body = raw
	}
	return j, nil
}

// hmacSigPresent: r has something where h's signature goes, outside a
// form body (which needs reading to tell).
func hmacSigPresent(h *HMAC, r *http.Request) bool {
	if h.Header != "" {
		return len(r.Header.Values(h.Header)) > 0
	}
	return queryCount(r.URL.RawQuery, h.Param) > 0
}

// hmacTimestamp holds r's timestamp, where h declares it, to the
// proxy's clock. A parameter is read only where the message signs it.
func hmacTimestamp(h *HMAC, r *http.Request, raw []byte, form bool) error {
	if h.Timestamp == "" {
		return nil
	}
	kind, name, _ := strings.Cut(h.Timestamp, ":")
	ts := r.Header.Values(name)
	if kind != "header" {
		ts = nil
		var srcs []string
		if h.covers("query") || h.covers("uri") {
			srcs = append(srcs, r.URL.RawQuery)
		}
		if form && h.covers("body") {
			srcs = append(srcs, string(raw))
		}
		for _, src := range srcs {
			kv, _ := queryValues(src)
			for _, p := range kv {
				if p[0] == name {
					ts = append(ts, p[1])
				}
			}
		}
	}
	if len(ts) != 1 {
		return errors.New("an HMAC request without one " + h.Timestamp)
	}
	if err := checkDate(ts[0]); err != nil {
		return fmt.Errorf("an HMAC request with %w", err)
	}
	return nil
}

func (j *hmacJob) sign(out *http.Request, value string, o *outgoing) error {
	h := j.s.HMAC
	key, err := hmacKey(h, value)
	if err != nil {
		return errors.New("hmac: the stored value isn't a " + h.Key + " key")
	}
	body := outBody(o, j.body)
	msg, ok := h.message(hmacView{out.Method, outHost(out), out.URL.EscapedPath(), out.URL.RawQuery, out.Header, body, j.form})
	if !ok {
		return errors.New("hmac: the outgoing request has a signed header twice")
	}
	j.ours = h.encodeSig(h.mac(key, msg), j.client)
	switch {
	case h.Header != "":
		out.Header.Set(h.Header, h.Prefix+j.ours)
	case j.inBody:
		nb, ok := replaceParam(string(body), h.Param, url.QueryEscape(j.ours))
		if !ok {
			return errors.New("hmac: no signature param in the body to replace")
		}
		b := []byte(nb)
		out.Body = io.NopCloser(bytes.NewReader(b))
		out.ContentLength = int64(len(b))
		out.TransferEncoding = nil
		out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	default:
		q, ok := replaceParam(out.URL.RawQuery, h.Param, url.QueryEscape(j.ours))
		if !ok {
			return errors.New("hmac: no signature param to replace")
		}
		out.URL.RawQuery = q
	}
	return nil
}
