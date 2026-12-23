package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
)

// Locations: where in a request a binding lets the proxy put a secret's
// real value. Each kind finds the placeholder, whole, at the places its
// binding declares, and returns sites: byte ranges of one part of the
// request (a header value, the raw query, the escaped path, the body)
// with how the real value is written there. swap.go decides what is
// allowed and what is refused; proxy.go splices the sites.
//
// Adding a kind: a field on Secret, its check in validateLocations, a
// finder returning sites, and its call in plan (header or URL kinds:
// strict, a placeholder elsewhere is refused) or planBody (body kinds:
// lenient, a placeholder elsewhere goes out unswapped).

// site is a placeholder found whole at a declared location: the bytes
// [start, end) of a request part, which put(real) replaces, and enc, the
// encoding a value takes there (for the response scrub).
type site struct {
	start, end int
	put        func(value string) string
	enc        func(v string) string
}

// located reports whether s declares at least one location.
func (s *Secret) located() bool {
	return len(s.Headers)+len(s.Query)+len(s.Path)+len(s.JSON)+len(s.JSONBase64)+len(s.Form)+len(s.Cookie)+len(s.WebSocket)+len(s.GRPC) > 0 || s.ClientCert != "" || s.SigV4 != nil || s.Digest != nil || s.Azure != nil || s.OCI != nil || s.HMAC != nil || s.NTLM != nil
}

// urlSafe: a placeholder in a URL, body or cookie is written as is, so it
// is found the same raw and decoded (unreserved characters only).
func urlSafe(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r)) {
			return false
		}
	}
	return true
}

func (s *Secret) validateLocations() error {
	if err := s.validatePlaces(); err != nil {
		return err
	}
	return s.validateGRPC()
}

// validatePlaces checks the locations but grpc's (validateGRPC).
func (s *Secret) validatePlaces() error {
	if len(s.Query)+len(s.Path)+len(s.JSON)+len(s.JSONBase64)+len(s.Form)+len(s.Cookie)+len(s.WebSocket)+len(s.GRPC) > 0 && !urlSafe(s.Placeholder) {
		return errors.New("a placeholder used in a query, path, body, cookie, WebSocket or gRPC message takes letters, digits and -._~ only")
	}
	for _, n := range s.Query {
		if n == "" || strings.ContainsFunc(n, isCtl) {
			return fmt.Errorf("bad query parameter %q", n)
		}
	}
	for _, n := range s.Form {
		if n == "" || strings.ContainsFunc(n, isCtl) {
			return fmt.Errorf("bad form field %q", n)
		}
	}
	for _, n := range s.Cookie {
		if !isToken(n) {
			return fmt.Errorf("bad cookie name %q", n)
		}
	}
	if s.WebSocketEvery && len(s.WebSocket) == 0 {
		return errors.New(`websocket_every needs websocket pointers: "websocket": ["/access_token"]`)
	}
	for _, p := range slices.Concat(s.JSON, s.JSONBase64, s.WebSocket) {
		if err := checkPointer(p); err != nil {
			return err
		}
	}
	for _, t := range s.Path {
		if err := checkPathTemplate(t); err != nil {
			return err
		}
	}
	for _, t := range s.Scope {
		if err := checkTemplate(t, 0); err != nil {
			return err
		}
	}
	if s.CheckURL != "" && len(s.Headers)+len(s.Query)+len(s.Cookie) == 0 && s.ClientCert == "" && s.Digest == nil && s.SigV4 == nil && !s.signer() {
		return errors.New("check_url needs a header, query, cookie, digest, sigv4, client_cert or signing (azure, oci, hmac, ntlm) location: check sends a request with the placeholder there")
	}
	if err := s.validateCheckRequest(); err != nil {
		return err
	}
	if u, err := url.Parse(s.CheckURL); s.CheckURL != "" && len(s.Scope) > 0 && (err != nil || !s.inScope(u.EscapedPath())) {
		return errors.New("check_url is outside the secret's scope: check would only get a refusal")
	}
	return s.validateAnswer() // where in a token answer issued_by reads (respond_formats.go)
}

func isCtl(r rune) bool { return r < 0x20 || r == 0x7f }

func nonEmpty(v string) []string {
	if v == "" {
		return nil
	}
	return []string{v}
}

// locations lists s's locations for `list` and `add`: header names as
// they are, the other kinds as kind:value.
func (s *Secret) locations() []string {
	out := slices.Clone(s.Headers)
	for _, k := range []struct {
		kind string
		vals []string
	}{{"query", s.Query}, {"path", s.Path}, {"json", s.JSON}, {"json_base64", s.JSONBase64}, {"form", s.Form}, {"cookie", s.Cookie}, {"websocket", s.WebSocket}, {"grpc", s.GRPC}, {"client_cert", nonEmpty(s.ClientCert)}, {"scope", s.Scope}, {"seal", s.Seal}} {
		for _, v := range k.vals {
			out = append(out, k.kind+":"+v)
		}
	}
	if s.WebSocketEvery {
		out = append(out, "websocket_every")
	}
	if s.Digest != nil {
		out = append(out, "digest:"+s.Digest.Username)
	}
	if s.SigV4 != nil {
		w := "sigv4:" + s.SigV4.SecretKey
		if s.SigV4.AssumeRole != nil {
			w += "+assume_role" // signs with STS sessions (sts.go)
		}
		out = append(out, w)
	}
	switch {
	case s.Azure != nil:
		out = append(out, "azure:"+s.Azure.Account)
	case s.OCI != nil:
		out = append(out, "oci")
	case s.HMAC != nil:
		out = append(out, "hmac:"+or(s.HMAC.Header, "?"+s.HMAC.Param))
	case s.NTLM != nil:
		out = append(out, "ntlm:"+s.NTLM.account())
	}
	if d := s.Database; d != nil {
		who := d.Address
		if d.User != "" {
			who = d.User + "@" + who
		}
		out = append(out, d.Protocol+":"+who)
	}
	return append(out, s.tokenKinds()...)
}

// Encoders: how a value is written at each kind of location.
func queryEnc(v string) string { return url.QueryEscape(v) }
func pathEnc(v string) string  { return url.PathEscape(v) }
func plainEnc(v string) string { return v }

// jsonEnc is v as the inside of a JSON string, without the quotes.
func jsonEnc(v string) string { return jsonEncHTML(v, false) }

func jsonEncHTML(v string, html bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(html)
	_ = enc.Encode(v) //nolint:errchkjson // a string into a bytes.Buffer: it can't fail
	out := b.Bytes()
	return string(out[1 : len(out)-2]) // `"`...`"` and the newline
}

// echoForms are the ways a server may write v back: raw, percent-encoded
// (query and path rules, either hex case, space as + or %20), and as a
// JSON string (HTML-escaped or not, "/" as "\/", and with the \u escapes
// of encoders that escape more than Go's: uEscForms). The response scrub
// maps each back; a placeholder (unreserved characters only) is the same
// in all of them.
func echoForms(v string) []string {
	q, pth, j := url.QueryEscape(v), url.PathEscape(v), jsonEnc(v)
	forms := []string{
		v, q, strings.ReplaceAll(q, "+", "%20"), pth, j,
		jsonEncHTML(v, true), strings.ReplaceAll(j, "/", `\/`),
	}
	for _, f := range forms[1:4] {
		forms = append(forms, lowerHex(f))
	}
	forms = append(forms, uEscForms(v, j)...)
	var out []string
	for _, f := range forms {
		if f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// uEscSets are the characters JSON encoders other than Go's write as \u
// escapes: + or = alone (a base64-ish key), both, Gson's HTML-safe set
// and those with + too; each in lowercase and uppercase hex.
var uEscSets = []string{"+", "=", "+=", "<>&='", "+<>&'`", "+=<>&'`"}

// uEscForms are v as a JSON string (j: Go's) with the \u escapes of
// other encoders: each of uEscSets over j; non-ASCII in lowercase hex
// (asciiJSON, tokens.go), as Python's json.dumps and Newtonsoft's
// EscapeNonAscii write it, and with "/" as "\/", as PHP's json_encode
// does; and .NET's System.Text.Json default (dotnetJSON). Only those
// that differ from j cost a pair.
func uEscForms(v, j string) []string {
	var out []string
	for _, set := range uEscSets {
		out = append(out, jsonUEsc(set, false)(j), jsonUEsc(set, true)(j))
	}
	a := asciiJSON(j)
	return append(out, a, strings.ReplaceAll(a, "/", `\/`), dotnetJSON(v))
}

// dotnetJSON is v as .NET's System.Text.Json writes it by default
// (JavaScriptEncoder.Default): " as \u0022, the HTML-sensitive +<>&'`
// and every non-ASCII character (as UTF-16) as \u escapes in uppercase
// hex, control characters as \n, \r, \t, \b, \f or \u00XX.
func dotnetJSON(v string) string {
	var b strings.Builder
	short := map[rune]string{'\\': `\\`, '\n': `\n`, '\r': `\r`, '\t': `\t`, '\b': `\b`, '\f': `\f`}
	for _, r := range v {
		switch {
		case short[r] != "":
			b.WriteString(short[r])
		case r < 0x20 || r == 0x7f || r > 0x7e || strings.ContainsRune("\"+<>&'`", r):
			for _, u := range utf16.Encode([]rune{r}) {
				fmt.Fprintf(&b, `\u%04X`, u)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// lowerHex is s with every %XX escape in lowercase hex.
func lowerHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1], b[i+2] = lower(b[i+1]), lower(b[i+2])
			i += 2
		}
	}
	return string(b)
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// sameName folds a parameter or cookie name the way a lenient server
// might (case, surrounding spaces), for counting duplicates only.
func sameName(n string) string { return strings.ToLower(strings.TrimSpace(n)) }

// findParams finds name=placeholder in an &-separated, form-encoded list
// (a raw query, or a form body): the value's raw bytes, when its name is
// one of names, written exactly as declared or as url.QueryEscape writes
// it ("api+key", "filter%5Bkey%5D"; nginx matches names without
// unescaping them, so k%65y is not key there; other spellings, such as
// %20 or lowercase hex, swap nothing either), and its unescaped value is
// exactly ph. A declared name given more than once
// (in any case, escaped or not) swaps nothing: the server and the proxy
// might read different ones.
func findParams(raw string, names []string, ph string) []site {
	if len(names) == 0 {
		return nil
	}
	count := map[string]int{}
	type cand struct {
		name string
		s    site
	}
	var cands []cand
	pos := 0
	for piece := range strings.SplitSeq(raw, "&") {
		start := pos
		pos += len(piece) + 1
		k, v, hasValue := strings.Cut(piece, "=")
		name, err := url.QueryUnescape(k)
		if err != nil {
			name = k
		}
		count[sameName(name)]++
		if err != nil || !hasValue || !slices.Contains(names, name) || k != name && k != url.QueryEscape(name) {
			continue
		}
		if val, err := url.QueryUnescape(v); err == nil && val == ph {
			vs := start + len(k) + 1
			cands = append(cands, cand{name, site{start: vs, end: vs + len(v), put: queryEnc, enc: queryEnc}})
		}
	}
	var out []site
	for _, c := range cands {
		if count[sameName(c.name)] == 1 {
			out = append(out, c.s)
		}
	}
	return out
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// findCookies finds name=placeholder among a Cookie header value's
// pairs, for a declared name that occurs once in it: with two, the server
// and the proxy might read different ones. all is every Cookie line of
// the request (nil: v alone); more than one swaps nothing, since a server
// may join them with "," (Werkzeug does, making the next line's cookies
// part of the last value before it). A value with a quote swaps nothing:
// a parser that honours quoted strings reads "a; session=<p>" as one
// cookie; one with a tab neither (nginx doesn't skip a tab after ";"),
// nor one with a space inside or at the end of a pair (the standard
// library's SimpleCookie reads "a=1 session=x" as two cookies).
func findCookies(v string, all []string, names []string, ph string) []site {
	if all == nil {
		all = []string{v}
	}
	if len(names) == 0 || len(all) != 1 || strings.ContainsAny(v, "\"\t") {
		return nil
	}
	// Spaces only lead a pair: one inside or before the ";" is read
	// differently (nginx keeps it in the value, Tomcat over HTTP/2
	// rejects the request). A name without "=" still counts (Werkzeug
	// reads it as an empty cookie of that name).
	count := map[string]int{}
	for piece := range strings.SplitSeq(v, ";") {
		if strings.Contains(strings.TrimLeft(piece, " "), " ") {
			return nil
		}
		name, _, _ := strings.Cut(piece, "=")
		count[sameName(name)]++
	}
	var out []site
	pos := 0
	for piece := range strings.SplitSeq(v, ";") {
		start := pos
		pos += len(piece) + 1
		lead := len(piece) - len(strings.TrimLeft(piece, " "))
		name, val, ok := strings.Cut(piece[lead:], "=")
		if ok && val == ph && count[sameName(name)] == 1 && slices.Contains(names, name) {
			vs := start + lead + len(name) + 1
			out = append(out, site{start: vs, end: vs + len(val), put: plainEnc, enc: plainEnc})
		}
	}
	return out
}

// cookieSafe: a real value that can stand as a cookie value as is
// (RFC 6265 cookie-octets).
func cookieSafe(v string) bool {
	for i := range len(v) {
		c := v[i]
		if c < 0x21 || c > 0x7e || c == '"' || c == ',' || c == ';' || c == '\\' {
			return false
		}
	}
	return v != ""
}

// Path templates: "/"-separated segments, matched against the request's
// escaped path segment by segment (each unescaped before comparing).
// "*" is any one segment, "**" (last only) any rest. In a location,
// exactly one segment holds "{}": the placeholder, whole, with that
// segment's literal text around it ("bot{}" for /bot<token>/...); a
// scope has none. Anything else is literal.
func checkPathTemplate(t string) error { return checkTemplate(t, 1) }

// Its errors never quote t: a config path may hold a pasted key.
func checkTemplate(t string, wantHoles int) error {
	if !strings.HasPrefix(t, "/") {
		return fmt.Errorf("bad path template: starts with /")
	}
	segs := strings.Split(t[1:], "/")
	holes := 0
	for i, sg := range segs {
		switch {
		case strings.ContainsFunc(sg, isCtl) || strings.ContainsAny(sg, `?#\`) || sg == "." || sg == "..":
			return fmt.Errorf("bad path template: no control characters, ?, #, \\, . or .. segments")
		case sg == "**" && i != len(segs)-1:
			return fmt.Errorf("bad path template: ** only as the last segment")
		case strings.Count(sg, "{}") == 1 && strings.Count(sg, "{") == 1 && strings.Count(sg, "}") == 1:
			holes++
		case strings.ContainsAny(sg, "{}"):
			return fmt.Errorf("bad path template: {} once, alone in its braces")
		}
	}
	if holes != wantHoles {
		if wantHoles == 0 {
			return fmt.Errorf("bad scope: a path template without {}")
		}
		return fmt.Errorf("bad path template: exactly one {} for the placeholder")
	}
	return nil
}

// pathSeg is one segment of an escaped path: its raw bytes, where they
// sit, and their unescaped text.
type pathSeg struct {
	raw, text  string
	start, end int
}

// pathSegments splits an escaped path into segments, or fails for a path
// a server might resolve differently than it reads: a dot segment (".",
// "..", escaped or not), an empty segment before the last, an escaped
// "/" or "\", a dot segment behind ";" parameters or spaces (servers
// that strip them first read "..;" as ".."), a segment that is only ";"
// parameters (Tomcat drops it: /a/;x/b is /a/b there), a control byte,
// or a bad escape. A swap (or a scope) never rides on such a path.
func pathSegments(esc string) ([]pathSeg, bool) {
	if !strings.HasPrefix(esc, "/") {
		return nil, false
	}
	var segs []pathSeg
	pos := 1
	raws := strings.Split(esc[1:], "/")
	for i, raw := range raws {
		text, err := url.PathUnescape(raw)
		dots, _, _ := strings.Cut(text, ";")
		dots = strings.TrimSpace(dots)
		if err != nil || dots == "." || dots == ".." || strings.ContainsAny(text, `/\`) || strings.ContainsFunc(text, isCtl) ||
			text == "" && i != len(raws)-1 || dots == "" && text != "" {
			return nil, false
		}
		segs = append(segs, pathSeg{raw, text, pos, pos + len(raw)})
		pos += len(raw) + 1
	}
	return segs, true
}

// matchTemplate matches segs against template t; for a template with a
// hole, hole is the index of the segment that must hold ph whole.
func matchTemplate(segs []pathSeg, t, ph string) (hole int, ok bool) {
	tsegs := strings.Split(t[1:], "/")
	hole = -1
	for i, ts := range tsegs {
		if ts == "**" {
			return hole, true
		}
		if i >= len(segs) {
			return -1, false
		}
		if ts == "*" {
			continue
		}
		if pre, suf, isHole := strings.Cut(ts, "{}"); isHole {
			if segs[i].text != pre+ph+suf {
				return -1, false
			}
			hole = i
			continue
		}
		if segs[i].text != ts {
			return -1, false
		}
	}
	return hole, len(segs) == len(tsegs)
}

// findPath matches the escaped path against each template and returns
// the segment holding ph, for each template that matches.
func findPath(esc string, templates []string, ph string) []site {
	if len(templates) == 0 {
		return nil
	}
	segs, ok := pathSegments(esc)
	if !ok {
		return nil
	}
	var out []site
	for _, t := range templates {
		i, ok := matchTemplate(segs, t, ph)
		if !ok || i < 0 || slices.ContainsFunc(out, func(s site) bool { return s.start == segs[i].start }) {
			continue
		}
		pre, suf, _ := strings.Cut(strings.Split(t[1:], "/")[i], "{}")
		out = append(out, site{
			start: segs[i].start, end: segs[i].end,
			put: func(value string) string { return pathEnc(pre + value + suf) }, enc: pathEnc,
		})
	}
	return out
}

// inScope reports whether a request to the escaped path esc may carry
// s's real value: always when s has no scope, else when the path matches
// one of its templates.
func (s *Secret) inScope(esc string) bool {
	if len(s.Scope) == 0 {
		return true
	}
	segs, ok := pathSegments(esc)
	if !ok {
		return false
	}
	return slices.ContainsFunc(s.Scope, func(t string) bool { _, ok := matchTemplate(segs, t, ""); return ok })
}

// foldKey maps each rune of a JSON path to the smallest rune it folds
// with (Unicode simple folding, as encoding/json matches keys), so keys
// that differ only in case compare equal.
func foldKey(p string) string {
	return strings.Map(func(r rune) rune {
		low := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			low = min(low, f)
		}
		return low
	}, p)
}

// checkPointer validates a JSON pointer (RFC 6901) that names a member
// or element, not the whole document.
func checkPointer(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("bad JSON pointer %q: starts with /", p)
	}
	for i := range len(p) {
		if p[i] == '~' && (i+1 >= len(p) || p[i+1] != '0' && p[i+1] != '1') {
			return fmt.Errorf("bad JSON pointer %q: ~ is written ~0, / inside a name ~1", p)
		}
	}
	if strings.ContainsFunc(p, isCtl) {
		return fmt.Errorf("bad JSON pointer %q", p)
	}
	return nil
}

// findJSON walks the body r yields, which must be exactly one JSON value, and returns the
// string at each of pointers that is exactly ph and written without escapes.
// It reads strictly (jsonScanner), keeping no more of the body than the
// strings it compares, so a body of any size costs a buffer.
// A pointer one of whose prefixes names more than one value (a duplicate key
// on the way, in any case: Go's encoding/json binds "Client_Secret" to a
// client_secret field) swaps nothing. Invalid JSON swaps nothing. Only paths
// along a declared pointer are tracked, so the walk is linear however deep
// or wide the document is. The string is why a placeholder there may have
// gone unswapped: unreadInvalidJSON for a body that isn't exactly one JSON
// value, unreadDuplicateKey when ph stood at a pointer a duplicate key made
// ambiguous; "" otherwise.
func findJSON(r io.Reader, pointers []string, ph string) ([]site, string) { //nolint:gocognit // a token-by-token JSON walk whose frame stack and next() share one loop's state, then the duplicate-key verdict on what it counted
	if len(pointers) == 0 {
		return nil, ""
	}
	prefixes := map[string]bool{}
	longest := 0
	for _, p := range pointers {
		for i := 1; i <= len(p); i++ {
			if i == len(p) || p[i] == '/' {
				prefixes[foldKey(p[:i])] = true
			}
		}
		longest = max(longest, len(p))
	}
	// A container's frame: live when its own path is a declared prefix
	// (base), so its members' paths are worth building (cur, curOK).
	type frame struct {
		obj, wantKey, live, curOK bool
		base, cur                 string
		idx                       int
	}
	var stack []frame
	esc := strings.NewReplacer("~", "~0", "/", "~1")
	next := func() { // a value ended: the container moves on
		if n := len(stack); n > 0 {
			f := &stack[n-1]
			if f.obj {
				f.wantKey = true
			} else if f.idx++; f.live {
				f.cur = f.base + "/" + strconv.Itoa(f.idx)
				f.curOK = prefixes[foldKey(f.cur)]
			}
		}
	}
	count := map[string]int{}
	cands := map[string][]site{}
	dec := newJSONScanner(r, max(4*longest, len(ph)))
	roots := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, unreadInvalidJSON
		}
		if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].wantKey {
			f := &stack[n-1]
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:n-1]
				next()
				continue
			}
			f.wantKey, f.curOK = false, false
			if k, ok := tok.(string); ok && f.live && len(k) <= 4*longest {
				f.cur = f.base + "/" + esc.Replace(k)
				f.curOK = prefixes[foldKey(f.cur)]
			}
			continue
		}
		if len(stack) == 0 {
			if roots++; roots > 1 {
				return nil, unreadInvalidJSON // more than one document
			}
		}
		if d, ok := tok.(json.Delim); ok && (d == ']' || d == '}') {
			stack = stack[:len(stack)-1]
			next()
			continue
		}
		path, tracked := "", len(stack) == 0
		if n := len(stack); n > 0 && stack[n-1].curOK {
			path, tracked = stack[n-1].cur, true
		}
		if tracked && path != "" {
			count[foldKey(path)]++
			if s, ok := tok.(string); ok && s == ph && !dec.quoted && slices.Contains(pointers, path) {
				end := int(dec.InputOffset())
				cands[path] = append(cands[path], site{start: end - len(ph) - 1, end: end - 1, put: jsonEnc, enc: jsonEnc})
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, frame{obj: true, wantKey: true, live: tracked, base: path})
		case json.Delim('['):
			f := frame{live: tracked, base: path}
			if tracked {
				f.cur = path + "/0"
				f.curOK = prefixes[foldKey(f.cur)]
			}
			stack = append(stack, f)
		default:
			next()
		}
	}
	if len(stack) != 0 || roots != 1 {
		return nil, unreadInvalidJSON
	}
	var out []site
	why := ""
	for p, cs := range cands {
		ok, fp := true, foldKey(p)
		for q := range prefixes {
			if strings.HasPrefix(fp, q) && (len(q) == len(fp) || fp[len(q)] == '/') && count[q] != 1 {
				ok = false
			}
		}
		if ok {
			out = append(out, cs...)
		} else {
			why = unreadDuplicateKey
		}
	}
	return out, why
}

// jsonAt is one value at a declared pointer of a JSON document: its
// token (a string, json.Number, bool or nil; a container as its opening
// json.Delim), the bytes [start, end) of a scalar's token, quotes
// included, and single: no prefix of its path (itself included) names
// more than one value, in any case.
type jsonAt struct {
	path       string
	tok        json.Token
	start, end int
	single     bool
}

// walkJSON walks body, which must be exactly one JSON value, and returns
// every value at one of pointers, each occurrence (ok false: invalid
// JSON, or more than one document). Only paths along a declared pointer
// are tracked, so the walk is linear however deep or wide the document
// is. Keys compare folded (foldKey) for counting duplicates only.
func walkJSON(body []byte, pointers []string) (vals []jsonAt, ok bool) {
	if len(pointers) == 0 {
		return nil, true
	}
	w := newJSONWalk(body, pointers)
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	for {
		prev := int(dec.InputOffset())
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || !w.step(tok, prev, int(dec.InputOffset())) {
			return nil, false
		}
	}
	if len(w.stack) != 0 || w.roots != 1 {
		return nil, false
	}
	w.markSingle()
	return w.vals, true
}

// jsonFrame is a container on walkJSON's way: live when its own path is
// a declared prefix (base), so its members' paths are worth building
// (cur, curOK).
type jsonFrame struct {
	obj, wantKey, live, curOK bool
	base, cur                 string
	idx                       int
}

// jsonWalk is walkJSON's state.
type jsonWalk struct {
	body     []byte
	pointers []string
	prefixes map[string]bool
	longest  int
	stack    []jsonFrame
	count    map[string]int
	roots    int
	vals     []jsonAt
}

var pointerEsc = strings.NewReplacer("~", "~0", "/", "~1")

func newJSONWalk(body []byte, pointers []string) *jsonWalk {
	w := &jsonWalk{body: body, pointers: pointers, prefixes: map[string]bool{}, count: map[string]int{}}
	for _, p := range pointers {
		for i := 1; i <= len(p); i++ {
			if i == len(p) || p[i] == '/' {
				w.prefixes[foldKey(p[:i])] = true
			}
		}
		w.longest = max(w.longest, len(p))
	}
	return w
}

// next moves the innermost container on: a value in it ended.
func (w *jsonWalk) next() {
	if n := len(w.stack); n > 0 {
		f := &w.stack[n-1]
		if f.obj {
			f.wantKey = true
		} else if f.idx++; f.live {
			f.cur = f.base + "/" + strconv.Itoa(f.idx)
			f.curOK = w.prefixes[foldKey(f.cur)]
		}
	}
}

// step takes one token, whose bytes end at end (prev: where the last
// one ended); false for one that can't stand there.
func (w *jsonWalk) step(tok json.Token, prev, end int) bool {
	if n := len(w.stack); n > 0 && w.stack[n-1].obj && w.stack[n-1].wantKey {
		return w.key(tok)
	}
	if len(w.stack) == 0 {
		if w.roots++; w.roots > 1 {
			return false // more than one document
		}
	}
	if d, ok := tok.(json.Delim); ok && (d == ']' || d == '}') {
		w.stack = w.stack[:len(w.stack)-1]
		w.next()
		return true
	}
	path, tracked := "", len(w.stack) == 0
	if n := len(w.stack); n > 0 && w.stack[n-1].curOK {
		path, tracked = w.stack[n-1].cur, true
	}
	if tracked && path != "" {
		w.count[foldKey(path)]++
		if slices.Contains(w.pointers, path) {
			// The token's bytes: what follows the separators before it.
			start := prev + len(w.body[prev:end]) - len(bytes.TrimLeft(w.body[prev:end], " \t\r\n,:"))
			w.vals = append(w.vals, jsonAt{path: path, tok: tok, start: start, end: end})
		}
	}
	switch tok {
	case json.Delim('{'):
		w.stack = append(w.stack, jsonFrame{obj: true, wantKey: true, live: tracked, base: path})
	case json.Delim('['):
		f := jsonFrame{live: tracked, base: path}
		if tracked {
			f.cur = path + "/0"
			f.curOK = w.prefixes[foldKey(f.cur)]
		}
		w.stack = append(w.stack, f)
	default:
		w.next()
	}
	return true
}

// key takes a token where an object wants a key (or its end).
func (w *jsonWalk) key(tok json.Token) bool {
	f := &w.stack[len(w.stack)-1]
	if d, ok := tok.(json.Delim); ok && d == '}' {
		w.stack = w.stack[:len(w.stack)-1]
		w.next()
		return true
	}
	k, ok := tok.(string)
	if !ok {
		return false
	}
	f.wantKey, f.curOK = false, false
	if f.live && len(k) <= 4*w.longest {
		f.cur = f.base + "/" + pointerEsc.Replace(k)
		f.curOK = w.prefixes[foldKey(f.cur)]
	}
	return true
}

// markSingle sets each value's single: no prefix of its path names more
// than one value.
func (w *jsonWalk) markSingle() {
	for i := range w.vals {
		fp := foldKey(w.vals[i].path)
		w.vals[i].single = true
		for q := range w.prefixes {
			if strings.HasPrefix(fp, q) && (len(q) == len(fp) || fp[len(q)] == '/') && w.count[q] != 1 {
				w.vals[i].single = false
			}
		}
	}
}
