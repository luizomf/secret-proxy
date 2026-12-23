package app

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

// Request parts a swap rewrites.
const (
	partHeader = "header" // one value of one header
	partQuery  = "query"  // the raw query
	partPath   = "path"   // the escaped path
	partBody   = "body"   // the (decoded) body
	partGRPC   = "grpc"   // a gRPC request's messages: read before the dial, swapped after (grpc.go)
)

// formMultipart is a body swap's form in a multipart form's text field,
// which takes the value raw.
const formMultipart = "multipart"

// swap is one placeholder the proxy will replace with the real value:
// the site's bytes in one part of the request. Header swaps keep their
// form (exact, scheme, basic, basic-user) for the Basic scrub and fit.
type swap struct {
	secret *Secret
	part   string
	header string // partHeader: the header's name
	index  int    // partHeader: position among its values
	site
	form   string      // headers: exact | scheme (Bearer, SSWS...) | scheme-param | scheme-quoted | basic | basic-user; cookie
	prefix string      // "Bearer ", "Token token=" or `Token token="` (the closing quote follows the value); the other half of Basic credentials
	digest *digestAuth // form "digest": the client's Digest credentials (digest.go)
}

// refusal is a request the proxy answers itself with 403. reason is for
// the client and the proxy's log; fixed, for the access log, names
// nothing the client chose (a header name, the host it typed).
type refusal struct{ reason, fixed string }

func (r *refusal) Error() string { return r.reason }

// plan decides, from the request's headers and URL alone, which values
// to swap. host and port are the CONNECT target, never the Host header.
// tls is false for plain-HTTP proxying, where only a secret with
// dangerously_allow_plaintext is swapped (swapsOn). sb is
// the sandbox asking (nil for the host): a placeholder of a secret it may
// not use (not granted; sandbox-only, for the host) is refused.
//
// Rules: a known placeholder may appear in a header only as a whole header
// value, "<scheme> <p>" or "<scheme> name=<p>" (quoted or not) for a scheme
// that carries a token (Bearer, token, SSWS...), or the whole password or
// whole username of Basic credentials, in a header its secret allows; or as
// the whole value of a cookie its secret names. In the URL only as the whole
// value of a query parameter, or the placeholder segment of a path template,
// its secret declares. Only toward its bound hosts. Any other appearance in
// a header or the URL is refused. The body is planBody's.
//
// Its complexity stays in the lint baseline, not behind a nolint: the
// baseline is a ceiling, so what decides where real keys go can only get
// simpler.
func plan(c *Config, sb *Sandbox, host, port string, tls bool, h http.Header, u *url.URL) ([]swap, error) {
	swaps, err := planURL(c, sb, host, port, tls, u)
	if err != nil {
		return nil, err
	}
	for name, values := range h {
		if tls && name == certHeader { // any other spelling is refused below
			continue // which client certificate to present (clientCertFor)
		}
		for i, v := range values {
			s := placeholderIn(c, v, basicDecoded(v))
			if s == nil {
				continue
			}
			if err := usable(s, sb, host, port, tls, u); err != nil {
				return nil, err
			}
			var found []swap
			if s.allowsHeader(name) {
				sw, ok := matchForm(s, v, http.CanonicalHeaderKey(name) == "Authorization")
				if ok && placeholderIn(c, sw.prefix) != nil {
					ok = false // the scheme, a parameter's name or Basic's other half carries a placeholder too
				}
				if ok {
					sw.site = site{start: 0, end: len(v), put: sw.value, enc: plainEnc}
					found = append(found, sw)
				}
			}
			var signs []swap
			if found == nil && s.SigV4 != nil && http.CanonicalHeaderKey(name) == "Authorization" {
				st, err := findSigV4Header(s, v)
				if err != nil && !errors.Is(err, errNoSite) {
					return nil, &refusal{err.Error(), s.Name + " SigV4 request refused"}
				}
				if err == nil {
					sws := sigSwaps(c, s, partHeader, st)
					for _, sw := range sws {
						if err := usable(sw.secret, sb, host, port, tls, u); err != nil {
							return nil, err
						}
					}
					found, signs = sws[:1], sws[1:]
				}
			}
			if found == nil && http.CanonicalHeaderKey(name) == "Cookie" {
				for j := range c.Secrets {
					cs := &c.Secrets[j]
					for _, st := range findCookies(v, values, cs.Cookie, cs.Placeholder) {
						if err := usable(cs, sb, host, port, tls, u); err != nil {
							return nil, err
						}
						found = append(found, swap{secret: cs, site: st, form: "cookie"})
					}
				}
			}
			if left := placeholderIn(c, masked(v, found)); left != nil || found == nil {
				if left == nil {
					left = s
				}
				if left.SigV4 != nil && http.CanonicalHeaderKey(name) == "Authorization" && strings.HasPrefix(v, "AWS "+left.Placeholder+":") {
					return nil, sigv2Refusal(left)
				}
				if scheme, _, _ := strings.Cut(v, " "); left.Digest != nil && strings.EqualFold(scheme, "Digest") {
					return nil, &refusal{fmt.Sprintf("%s placeholder in a Digest header: give it to the client as the password (curl --digest -u %s:$%s), and the proxy answers from its hash", left.Name, left.Digest.Username, left.Name), left.Name + " placeholder in an unsupported form"}
				}
				if !left.allowsHeader(name) && !(len(left.Cookie) > 0 && http.CanonicalHeaderKey(name) == "Cookie") {
					return nil, notAllowedHeader(left, name)
				}
				return nil, &refusal{fmt.Sprintf("%s placeholder in header %s in an unsupported form", left.Name, name), left.Name + " placeholder in an unsupported form"}
			}
			for k := range found {
				found[k].part, found[k].header, found[k].index = partHeader, name, i
			}
			swaps = append(append(swaps, found...), signs...)
		}
	}
	return swaps, nil
}

// notAllowedHeader refuses s's placeholder in header name, which s
// doesn't declare, naming the config key that would declare it.
func notAllowedHeader(s *Secret, name string) error {
	h := http.CanonicalHeaderKey(name)
	fix := fmt.Sprintf("if %s should carry it, add %q to %s's \"headers\" in the config", h, h, s.Name)
	if h == "Cookie" {
		fix = fmt.Sprintf("if a cookie should carry it, add the cookie's name to %s's \"cookie\" in the config", s.Name)
	}
	return &refusal{fmt.Sprintf("%s placeholder in header %s, not allowed for it: %s", s.Name, h, fix), s.Name + " placeholder in a header not allowed for it"}
}

// planURL finds the query and path swaps, and refuses a placeholder
// anywhere else in the URL.
func planURL(c *Config, sb *Sandbox, host, port string, tls bool, u *url.URL) ([]swap, error) {
	if u == nil || placeholderIn(c, urlForms(u)...) == nil {
		return nil, nil
	}
	rawQ, esc := u.RawQuery, u.EscapedPath()
	var swaps, qs, ps, signs []swap
	for i := range c.Secrets {
		s := &c.Secrets[i]
		for _, st := range findParams(rawQ, s.Query, s.Placeholder) {
			qs = append(qs, swap{secret: s, part: partQuery, site: st})
		}
		for _, st := range findPath(esc, s.Path, s.Placeholder) {
			ps = append(ps, swap{secret: s, part: partPath, site: st})
		}
		if s.SigV4 != nil {
			for _, st := range findSigV4Query(s, rawQ) {
				sws := sigSwaps(c, s, partQuery, st)
				qs, signs = append(qs, sws[0]), append(signs, sws[1:]...)
			}
		}
	}
	m := *u
	m.RawQuery = masked(rawQ, qs)
	if len(ps) > 0 {
		m.RawPath = masked(esc, ps)
		m.Path, _ = url.PathUnescape(m.RawPath)
	}
	if s := placeholderIn(c, urlForms(&m)...); s != nil {
		if s.SigV4 != nil && len(findParams(rawQ, []string{"AWSAccessKeyId"}, s.Placeholder)) > 0 {
			return nil, sigv2Refusal(s)
		}
		if len(s.Query)+len(s.Path) == 0 && s.SigV4 == nil {
			return nil, &refusal{fmt.Sprintf("%s placeholder in the URL; it goes only in a header: to send it in the URL, name the query parameter in its \"query\" or the path template in its \"path\" in the config", s.Name), s.Name + " placeholder in the URL"}
		}
		return nil, &refusal{fmt.Sprintf("%s placeholder in the URL outside the query parameters and path templates it declares: add the parameter to its \"query\" or the template to its \"path\" in the config", s.Name), s.Name + " placeholder in the URL"}
	}
	if len(qs) > 0 {
		// The reverse proxy rewrites a query it can't parse (";", a bad
		// escape); only one it keeps byte for byte can be spliced.
		if _, err := url.ParseQuery(rawQ); err != nil {
			return nil, &refusal{qs[0].secret.Name + " placeholder in a query the proxy can't rewrite in place (\";\" or a bad escape)", qs[0].secret.Name + " placeholder in the URL"}
		}
	}
	swaps = append(append(qs, ps...), signs...)
	for _, sw := range swaps {
		if err := usable(sw.secret, sb, host, port, tls, u); err != nil {
			return nil, err
		}
	}
	return swaps, nil
}

// planBody finds the swaps in a request body to u: placeholders at the
// JSON pointers or form fields of the secrets bound to host:port and
// scoped to u's path, by the body's media type ("json", "form" or
// "multipart", whose boundary is given; a form or multipart body must
// read strictly, and a multipart one is searched in its text fields
// only). Anything else in a body goes
// out as it came: servers echo bodies (an issue, a gist, a search), so a
// swap anywhere but a declared location would publish the real value.
func planBody(c *Config, sb *Sandbox, host, port string, u *url.URL, media, boundary string, body []byte) ([]swap, error) {
	swaps, _, err := planBodyAt(c, sb, host, port, true, u, media, boundary, memAt(body), int64(len(body)))
	return swaps, err
}

// planBodyAt is planBody on a body of size bytes read from body, held in
// memory or spooled, over TLS or (tls false) plain http. unread is why a
// placeholder in it may have gone unswapped (one of the unread* tokens;
// "" for none).
func planBodyAt(c *Config, sb *Sandbox, host, port string, tls bool, u *url.URL, media, boundary string, body io.ReaderAt, size int64) (swaps []swap, unread string, err error) {
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if !sb.mayUse(s) || !s.swapsOn(host, port, tls) || !s.inScope(u.EscapedPath()) {
			continue // a placeholder it can't swap goes out as it came, like any in a body
		}
		sites, why, err := bodySites(s, u, media, boundary, body, size)
		if err != nil {
			return nil, "", err
		}
		if unread == "" && mayHold(body, s) {
			unread = why
		}
		if len(sites) > 0 && media == mediaKubeProto && len(swaps) > 0 {
			// Its one site is the whole body (kubeproto.go).
			return nil, "", &refusal{"placeholders of more than one secret in one Kubernetes Secret sent as protobuf: create it in parts, or send it as JSON", "two secrets in one protobuf Secret"}
		}
		for _, st := range sites {
			if err := usable(s, sb, host, port, tls, u); err != nil {
				return nil, "", err
			}
			swaps = append(swaps, swap{secret: s, part: partBody, site: st.site, form: st.form})
		}
	}
	return swaps, unread, nil
}

// mayHold reports whether a body may hold s's placeholder (in base64
// too, for a json_base64 binding): one held in memory is searched, so a
// body without one gets no note; a spooled one is not read again for it.
func mayHold(body io.ReaderAt, s *Secret) bool {
	mem, ok := body.(memAt)
	if !ok {
		return true
	}
	return bytes.Contains(mem, []byte(s.Placeholder)) || len(s.JSONBase64) > 0 && b64Holds(mem, s.Placeholder)
}

// b64Holds reports whether mem may hold ph inside a base64 value: the
// characters ph alone decides, at each of the three alignments, in the
// standard and URL alphabets.
func b64Holds(mem []byte, ph string) bool {
	for k := range 3 {
		in := append(make([]byte, k), ph...)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			out := enc.EncodeToString(in)
			if from, to := (8*k+5)/6, 8*len(in)/6; from < to && bytes.Contains(mem, []byte(out[from:to])) {
				return true
			}
		}
	}
	return false
}

// bodySites is where s's placeholder stands in a body of media type
// media to u (body, size: decoded): its json and json_base64 locations
// in a JSON body, its form fields in a form or multipart one (boundary),
// and its Kubernetes protobuf Secret entries. A multipart body has no
// json_base64 site: only its text fields are read, as form fields. The
// json_base64 and protobuf finders read a body held in memory (memAt):
// a spooled one, past bodyMax, goes out with those unswapped, as any
// body past a limit does.
func bodySites(s *Secret, u *url.URL, media, boundary string, body io.ReaderAt, size int64) (sites []b64Site, unread string, err error) {
	mem, inMem := body.(memAt)
	var found []site
	switch media {
	case "json":
		found, unread = findJSON(io.NewSectionReader(body, 0, size), s.JSON, s.Placeholder)
		for _, st := range found {
			sites = append(sites, b64Site{site: st})
		}
		if !inMem {
			return sites, unread, nil
		}
		if len(s.JSON) == 0 && len(s.JSONBase64) > 0 {
			// Only json_base64 here: findJSON read nothing, so the same
			// strict read says whether the body is JSON at all.
			if _, why := findJSON(bytes.NewReader(mem), s.JSONBase64, s.Placeholder); why == unreadInvalidJSON {
				unread = why
			}
		}
		bs, err := findJSONBase64(mem, s.JSONBase64, s.Name, s.Placeholder)
		return append(sites, bs...), unread, err
	case "form":
		found, unread = findFormWhy(io.NewSectionReader(body, 0, size), notInQuery(s.Form, u.RawQuery), s.Placeholder)
		for _, st := range found {
			sites = append(sites, b64Site{site: st})
		}
	case "multipart":
		found, unread = findMultipartWhy(body, size, boundary, notInQuery(s.Form, u.RawQuery), s.Placeholder)
		for _, st := range found {
			sites = append(sites, b64Site{st, formMultipart})
		}
	case mediaKubeProto:
		if inMem {
			sites, err := findKubeProto(mem, s)
			return sites, "", err
		}
	}
	return sites, unread, nil
}

// notInQuery is the form fields of names the raw query doesn't also
// name (in any case, escaped or not): servers that merge the two (the
// servlet API, Flask's values) read the query's first.
func notInQuery(names []string, rawQuery string) []string {
	inQuery := map[string]bool{}
	// ";" too: some servers still split a query on it.
	for _, piece := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		k, _, _ := strings.Cut(piece, "=")
		if n, err := url.QueryUnescape(k); err == nil {
			k = n
		}
		inQuery[sameName(k)] = true
	}
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return inQuery[sameName(n)] })
}

// Why a body a binding declares a location in went unread, in the
// "request body not inspected" note (Proxy-Status, the log): fixed
// tokens, so nothing the client sent is ever echoed in them.
const (
	unreadInvalidJSON        = "invalid-json"        // not exactly one strict JSON value
	unreadDuplicateKey       = "duplicate-key"       // a JSON key twice on the way to a declared pointer
	unreadMalformedForm      = "malformed-form"      // not strictly form-encoded
	unreadMalformedMultipart = "malformed-multipart" // not strictly multipart, or a boundary it doesn't take
	unreadDuplicateField     = "duplicate-field"     // a declared form field name twice
	unreadMediaType          = "unread-media-type"   // a Content-Type it reads no body of (or none, or two)
	unreadCharset            = "unread-charset"      // a charset other than UTF-8
)

// unreadMedia is why a body with these Content-Type values, which
// bodyMedia names no kind for, isn't read, and the kind it would have
// been read as ("" for none: a media type no location is read in).
func unreadMedia(contentType []string) (why, kind string) {
	if len(contentType) != 1 {
		return unreadMediaType, ""
	}
	mt, params, err := mime.ParseMediaType(contentType[0])
	switch {
	case err != nil:
		return unreadMediaType, ""
	case mt == "multipart/form-data":
		return unreadMalformedMultipart, "multipart"
	case bodyMedia([]string{mt}) != "" && params["charset"] != "":
		return unreadCharset, bodyMedia([]string{mt})
	}
	return unreadMediaType, ""
}

// unreadMediaNote is why a body with these Content-Type values, of no
// kind bodyMedia reads, is noted as not inspected: only toward a binding
// here that declares a body location, and for a kind it would have been
// read as (a charset, a multipart boundary), one that declares a
// location of that kind. "" for no note.
func (c *Config) unreadMediaNote(sb *Sandbox, host, port string, tls bool, u *url.URL, contentType []string) string {
	why, kind := unreadMedia(contentType)
	if !c.declaresBody(sb, host, port, tls, u) || kind != "" && !c.wantsBody(sb, host, port, tls, kind) {
		return ""
	}
	return why
}

// declaresBody reports whether a secret the client (sb) may use, that
// swaps on host:port over this connection (tls) and is scoped to u's
// path, declares a body location (a grpc one, for u's method): only
// then does a body it couldn't read get a note.
func (c *Config) declaresBody(sb *Sandbox, host, port string, tls bool, u *url.URL) bool {
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if sb.mayUse(s) && s.swapsOn(host, port, tls) && s.inScope(u.EscapedPath()) && len(s.JSON)+len(s.JSONBase64)+len(s.Form) > 0 {
			return true
		}
	}
	return c.declaresGRPC(sb, host, port, u)
}

// bodyMedia is the body kind a request's Content-Type values name, ""
// for one no binding can declare. Two Content-Type headers name none: a
// server might read either. Neither does a charset other than UTF-8
// (Tomcat decodes a form in the charset it names) or a value that
// doesn't parse. A multipart form needs a boundary multipartBoundary
// takes.
func bodyMedia(contentType []string) string {
	if len(contentType) != 1 {
		return ""
	}
	if multipartBoundary(contentType) != "" {
		return "multipart"
	}
	mt, params, err := mime.ParseMediaType(contentType[0])
	if cs, ok := params["charset"]; err != nil || ok && !strings.EqualFold(cs, "utf-8") && !strings.EqualFold(cs, "utf8") {
		return ""
	}
	switch {
	case mt == "application/json" || strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"),
		mt == "application/x-amz-json-1.0" || mt == "application/x-amz-json-1.1": // AWS's JSON protocols (KMS, Secrets Manager)
		return "json"
	case mt == "application/x-www-form-urlencoded":
		return "form"
	case mt == kubeProtoMedia:
		return mediaKubeProto
	case isGRPCProto(mt):
		return mediaGRPC
	}
	return ""
}

// wantsBody reports whether a secret the client (sb) may use, that
// swaps on host:port over this connection (tls), declares a location in
// a body of this media type, or a form body may name the action of an
// issued_by that reads XML there: only then is the body read.
func (c *Config) wantsBody(sb *Sandbox, host, port string, tls bool, media string) bool {
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if sb.mayUse(s) && s.swapsOn(host, port, tls) && ((media == "json" || media == mediaKubeProto) && len(s.JSON)+len(s.JSONBase64) > 0 || (media == "form" || media == "multipart") && len(s.Form) > 0) {
			return true
		}
	}
	return media == "form" && c.readsXMLAt(host, port)
}

// usable refuses a secret's placeholder the client may not use here: a
// sandbox it isn't granted to (or the host, for a sandbox-only one), an
// unbound host, plain http (but to a host:port the secret is bound to,
// when it has dangerously_allow_plaintext), or a path outside the
// secret's scope.
func usable(s *Secret, sb *Sandbox, host, port string, tls bool, u *url.URL) error {
	if !sb.mayUse(s) {
		if sb == nil {
			// Only the fix that keeps it confined: the docs tell of the flag.
			return &refusal{fmt.Sprintf("%s is sandbox-only; the host's clients can't use it: run the program from a sandbox that lists %s in its \"secrets\"", s.Name, s.Name), s.Name + " is sandbox-only"}
		}
		return &refusal{fmt.Sprintf("%s is not granted to sandbox %s: add %q to that sandbox's \"secrets\" in the config", s.Name, sb.Name, s.Name), s.Name + " not granted to this sandbox"}
	}
	if !tls && !s.swapsOn(host, port, false) && (s.boundTo(host, port) || s.boundTo(host, "443")) {
		return &refusal{fmt.Sprintf("%s placeholder over plain http: the proxy swaps only on https, by design (a key on plain http crosses the network readable): use https://%s (a server with a private CA: give its CA in extra_roots)", s.Name, host), s.Name + " placeholder over plain http"}
	}
	if !s.swapsOn(host, port, tls) {
		// A host that resolves but is mistyped in the config lands here:
		// say where to look.
		return &refusal{fmt.Sprintf("%s placeholder toward %s, which it is not bound to; if %s should go there, its hosts in the config may be mistyped (`secret-proxy list` shows them)", s.Name, host, s.Name), s.Name + " placeholder toward a host it is not bound to"}
	}
	if u != nil && !s.inScope(u.EscapedPath()) {
		if _, ok := pathSegments(u.EscapedPath()); !ok {
			return &refusal{fmt.Sprintf("%s placeholder on a path that isn't normalized (dot or empty segments, an escaped slash, ; parameters, control bytes), so outside its scope: send the normalized path", s.Name), s.Name + " placeholder outside its scope"}
		}
		return &refusal{fmt.Sprintf("%s placeholder on a path outside its scope", s.Name), s.Name + " placeholder outside its scope"}
	}
	return nil
}

// masked is v with each swap's site blanked by a NUL, which no
// placeholder holds: what's left must hold no placeholder.
func masked(v string, swaps []swap) string {
	if len(swaps) == 0 {
		return v
	}
	ss := slices.Clone(swaps)
	slices.SortFunc(ss, func(a, b swap) int { return b.start - a.start })
	for _, sw := range ss {
		v = v[:sw.start] + "\x00" + v[sw.end:]
	}
	return v
}

// splice writes each swap's real value over its site in v. The sites
// must not overlap (each finder returns disjoint ones; overlap is a bug
// and fails).
func splice(v string, swaps []swap, realOf func(*Secret) string) (string, error) {
	ss := slices.Clone(swaps)
	slices.SortFunc(ss, func(a, b swap) int { return b.start - a.start })
	end := len(v)
	for _, sw := range ss {
		if sw.start < 0 || sw.end > end || sw.start > sw.end {
			return "", fmt.Errorf("overlapping or out-of-range swap sites")
		}
		v = v[:sw.start] + sw.put(realOf(sw.secret)) + v[sw.end:]
		end = sw.start
	}
	return v, nil
}

// spliceBytes is splice on a body: one copy, of the size it ends up.
func spliceBytes(v []byte, swaps []swap, value func(*Secret) string) ([]byte, error) {
	ss := slices.Clone(swaps)
	slices.SortFunc(ss, func(a, b swap) int { return a.start - b.start })
	puts := make([]string, len(ss))
	n, prev := len(v), 0
	for i, sw := range ss {
		if sw.start < prev || sw.end > len(v) || sw.start > sw.end {
			return nil, fmt.Errorf("overlapping or out-of-range swap sites")
		}
		puts[i] = sw.put(value(sw.secret))
		n += len(puts[i]) - (sw.end - sw.start)
		prev = sw.end
	}
	out := make([]byte, 0, n)
	prev = 0
	for i, sw := range ss {
		out = append(append(out, v[prev:sw.start]...), puts[i]...)
		prev = sw.end
	}
	return append(out, v[prev:]...), nil
}

// placeholderIn returns the secret whose placeholder occurs in any of vals.
func placeholderIn(c *Config, vals ...string) *Secret {
	for i := range c.Secrets {
		for _, v := range vals {
			if v != "" && c.Secrets[i].Placeholder != "" && strings.Contains(v, c.Secrets[i].Placeholder) {
				return &c.Secrets[i]
			}
		}
	}
	return nil
}

func urlForms(u *url.URL) []string {
	if u == nil {
		return nil
	}
	raw := u.String()
	forms := []string{raw}
	if d, err := url.QueryUnescape(raw); err == nil {
		forms = append(forms, d)
	}
	return forms
}

// basicDecoded returns "user:password" for a Basic header, else "".
func basicDecoded(v string) string {
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return ""
	}
	return string(b)
}

// matchForm checks that v carries s's placeholder in one of the strict
// forms and nothing else.
func matchForm(s *Secret, v string, auth bool) (swap, bool) {
	p := s.Placeholder
	if v == p {
		return swap{secret: s, form: "exact"}, true
	}
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok {
		return swap{}, false
	}
	switch {
	case !strings.EqualFold(scheme, "Basic") && plainAuthScheme(scheme):
		// Bearer and token, in any header the secret allows; in
		// Authorization, any scheme that just carries a token (SSWS,
		// ApiKey, DeepL-Auth-Key...): the whole rest, or one parameter
		// (Token token=<p>, Token token="<p>").
		classic := strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "token")
		if rest == p && (classic || auth) {
			return swap{secret: s, form: "scheme", prefix: scheme + " "}, true
		}
		if !auth {
			break
		}
		name, val, ok := strings.Cut(rest, "=")
		switch {
		case ok && isToken(name) && val == p:
			return swap{secret: s, form: "scheme-param", prefix: scheme + " " + name + "="}, true
		case ok && isToken(name) && val == `"`+p+`"`:
			return swap{secret: s, form: "scheme-quoted", prefix: scheme + " " + name + `="`}, true
		}
	case strings.EqualFold(scheme, "Basic"):
		// git sends whatever the credential helper or URL gave it: the
		// token as the password (x-access-token:<p>) or as the username
		// (<p>: or <p>:x-oauth-basic).
		user, pass, ok := strings.Cut(basicDecoded(v), ":")
		switch {
		case ok && pass == p && !strings.Contains(user, p):
			return swap{secret: s, form: "basic", prefix: user}, true
		case ok && user == p && !strings.Contains(pass, p):
			return swap{secret: s, form: "basic-user", prefix: pass}, true
		}
	}
	return swap{}, false
}

// scrubPairs maps what the upstream may echo back to what the client
// sent: the real value, the form it took at its location (escaped for a
// query, path or JSON string), and for Basic the base64 token that
// carries it (with or without its scheme).
func (sw swap) scrubPairs(val string) []pair {
	if sw.secret.TOTP != nil {
		return totpScrubPairs(val, sw.secret.Placeholder)
	}
	var ps []pair
	switch sw.form {
	case "digest":
		// First: a short password could sit inside the real response's
		// hex, and the password's pair would break it up.
		ps = sw.digestPairs(val)
	case formBase64, formCRC32C, formKubeString:
		// What an API that stores the bytes hands back (a Kubernetes
		// create answers with the Secret). No pair for the checksum: a
		// short decimal would be rewritten wherever it occurs.
		ps = base64Pairs(val, sw.secret.Placeholder)
	}
	for _, f := range echoForms(val) {
		ps = append(ps, pair{f, sw.secret.Placeholder}) // the same in every form
	}
	if sw.form == "basic" || sw.form == "basic-user" {
		ps = append(ps, pair{sw.basicToken(val), sw.basicToken(sw.secret.Placeholder)})
	}
	return ps
}

// basicToken is the base64 credentials with v in the placeholder's half.
func (sw swap) basicToken(v string) string {
	creds := sw.prefix + ":" + v
	if sw.form == "basic-user" {
		creds = v + ":" + sw.prefix
	}
	return base64.StdEncoding.EncodeToString([]byte(creds))
}

// record adds sw's secret to the access line's names, once. A gRPC
// message's value is read before the dial but may never be swapped: its
// job adds it when a message takes it.
func (sw swap) record(names []string) []string {
	if sw.part == partGRPC || slices.Contains(names, sw.secret.Name) {
		return names
	}
	return append(names, sw.secret.Name)
}

// misfit says why val, the real value, can't stand where the
// placeholder was ("": it can): a colon in a Basic username would move
// the split between user and password; a cookie value takes cookie
// characters only.
func (sw swap) misfit(val string) string {
	switch {
	case sw.form == "basic-user" && strings.Contains(val, ":"):
		return sw.secret.Name + " value has a colon; it can't be a Basic username (send the placeholder as the password)"
	case (sw.form == "scheme-param" || sw.form == "scheme-quoted") && strings.ContainsAny(val, " \t,;\"\\"):
		// Parsers split parameters on these, quoted or not (Rails does).
		return sw.secret.Name + " value has a space, tab, comma, semicolon, quote or backslash; it can't stand as an Authorization parameter"
	case sw.form == "cookie" && !cookieSafe(val):
		return sw.secret.Name + " value has characters a cookie can't carry (space, quote, comma, semicolon, backslash)"
	case sw.form == formResign:
		return resignMisfit(sw.secret, val)
	case sw.form == formSig && !urlSafe(val):
		return sw.secret.Name + " value doesn't look like an access key id (letters, digits and -._~)"
	case sw.form == formMultipart && strings.ContainsAny(val, "\r\n"):
		// A line end could start a delimiter of the client's choosing.
		return fmt.Sprintf("%s value has a line break; it can't stand in a multipart form field (if the stored value shouldn't have one, store it again: `secret-proxy set %s`)", sw.secret.Name, sw.secret.Name)
	case sw.part == partBody && sw.form != formBase64 && sw.form != formCRC32C && !utf8.ValidString(val):
		return sw.secret.Name + " value isn't valid UTF-8; it can't go in a JSON or form body as is"
	case sw.part == partPath && (strings.ContainsAny(val, `/\`) || val == "." || val == ".."):
		// Escaped, a "/" still splits the segment on some servers (nginx,
		// Werkzeug) and gets a 400 on others (Tomcat).
		return sw.secret.Name + " value has a / or a backslash (or is a dot segment); it can't stand in a path segment"
	}
	return ""
}

// value is the header value carrying the real secret.
func (sw swap) value(val string) string {
	switch sw.form {
	case "scheme", "scheme-param":
		return sw.prefix + val
	case "scheme-quoted":
		return sw.prefix + val + `"`
	case "basic", "basic-user":
		return "Basic " + sw.basicToken(val)
	}
	return val
}

// outgoing is a request's parts after its swaps: the whole header (the
// client's own values where nothing was swapped), and the query, path
// and body only when a swap rewrote them.
type outgoing struct {
	header        http.Header
	query, path   *string
	body          []byte
	bodyRewritten bool
	// A spooled body, swapped: opened for each send (body is nil).
	stream    func() io.Reader
	streamLen int64
}

// applySwaps writes each swap's real value (vals) into a copy of r's
// parts. r itself keeps what the client sent: the logs read its URL.
func applySwaps(swaps []swap, vals map[*Secret]string, r *http.Request, body *reqBody) (*outgoing, error) {
	out := &outgoing{header: r.Header.Clone()}
	realOf := func(s *Secret) string { return vals[s] }
	type key struct {
		part, header string
		index        int
	}
	groups := map[key][]swap{}
	var order []key
	for _, sw := range swaps {
		k := key{sw.part, sw.header, sw.index}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], sw)
	}
	for _, k := range order {
		g := groups[k]
		switch k.part {
		case partHeader:
			v, err := splice(out.header[k.header][k.index], g, realOf)
			if err != nil {
				return nil, err
			}
			out.header[k.header][k.index] = v
		case partQuery:
			v, err := splice(r.URL.RawQuery, g, realOf)
			if err != nil {
				return nil, err
			}
			out.query = &v
		case partPath:
			v, err := splice(r.URL.EscapedPath(), g, realOf)
			if err != nil {
				return nil, err
			}
			out.path = &v
		case partSign:
			// The secret access key: sigJob.sign uses it on the way out.
		case partBody:
			// Decoded, not coded again: a server that ignores the
			// coding and echoes the bytes it got would hand the client
			// the real value inside a stream the scrub can't read
			// (TestCodedEchoScrubbed). Plain, an echo is scrubbed.
			out.header.Del("Content-Encoding")
			out.bodyRewritten = true
			if body.spooled != nil {
				var err error
				if out.stream, out.streamLen, err = body.spooled.swappedStream(g, realOf); err != nil {
					return nil, err
				}
				continue
			}
			v, err := spliceBytes(body.plain, g, realOf)
			if err != nil {
				return nil, err
			}
			out.body = v
		}
	}
	return out, nil
}

// rewrite sets the swapped URL parts and body on the request that goes
// upstream (the reverse proxy's copy), with the body's new length.
func (o *outgoing) rewrite(req *http.Request) {
	if o.query != nil {
		req.URL.RawQuery = *o.query
	}
	if o.path != nil {
		req.URL.RawPath = *o.path
		req.URL.Path, _ = url.PathUnescape(*o.path)
	}
	if o.bodyRewritten && o.stream != nil {
		req.Body = io.NopCloser(o.stream())
		req.ContentLength = o.streamLen
		req.TransferEncoding = nil
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(o.stream()), nil }
	} else if o.bodyRewritten {
		req.Body = io.NopCloser(bytes.NewReader(o.body))
		req.ContentLength = int64(len(o.body))
		req.TransferEncoding = nil
		b := o.body
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	}
}

// plainAuthScheme: an HTTP auth-scheme name (RFC 9110's token) whose
// credentials are a token the client already holds. Challenge-response
// and signature schemes are not: their credentials answer the server or
// sign the request, so a placeholder standing for them is a mistake the
// proxy refuses.
func plainAuthScheme(scheme string) bool {
	if !isToken(scheme) {
		return false
	}
	switch strings.ToLower(scheme) {
	case "digest", "negotiate", "ntlm", "kerberos", "mutual", "hoba", "scram-sha-1", "scram-sha-256", "vapid", "privatetoken", "concealed", "aws4-hmac-sha256", "oauth":
		return false
	}
	return true
}

// spooledSkip is why a spooled body (past bodyMax) went out with the
// json_base64 or protobuf locations of a secret that swaps here unread,
// which only a body held in memory has (bodySites); "" when none
// applies.
func spooledSkip(c *Config, sb *Sandbox, host, port string, tls bool, u *url.URL, media string, body io.ReaderAt) string {
	if _, inMem := body.(memAt); inMem {
		return ""
	}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if !sb.mayUse(s) || !s.swapsOn(host, port, tls) || !s.inScope(u.EscapedPath()) {
			continue
		}
		if media == "json" && len(s.JSONBase64) > 0 || media == mediaKubeProto && len(s.JSON)+len(s.JSONBase64) > 0 {
			return fmt.Sprintf("past the %d MiB held in memory, so its json_base64 and protobuf locations went unread", bodyMax>>20)
		}
	}
	return ""
}
