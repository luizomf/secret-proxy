package app

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Token answers in other formats than JSON. The pointers of issued_by and
// rotate (and the token names a token host is held to) read a token
// answer by its Content-Type:
//
//   - form-encoded (GitHub's OAuth token endpoint without Accept: JSON):
//     /access_token is the field access_token; only top-level pointers
//     name anything.
//   - XML (AWS's query APIs: IAM CreateAccessKey): the path of element
//     names from the root, namespaces aside:
//     /CreateAccessKeyResponse/CreateAccessKeyResult/AccessKey/SecretAccessKey.
//   - anything else is read as JSON, as before.
//
// An issued_by endpoint that answers XML says so ("answer": "xml"). Its
// root names the operation, and AWS answers every action of an API at
// POST /, in XML or (for another API on the same host) JSON: such a
// binding applies only to XML answers under the root its pointers start
// with, but a 2xx to a request that names its action (the root less
// "Response") must be that XML: the API may answer the key in JSON. Any
// other binding is held to every answer at its URL, as before: one in
// XML fails it closed.
//
// A value is found only as written plainly (no escapes, entities or
// CDATA, which would make what is written differ from what is read);
// one that isn't fails the answer as JSON escapes do not, since there is
// no way to write a placeholder back in their place.

const (
	answerJSON = "json"
	answerForm = "form"
	answerXML  = "xml"
)

// answerKind is how a token answer with header h is read.
func answerKind(h http.Header) string {
	mt, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	switch {
	case err != nil:
		return answerJSON
	case mt == "application/x-www-form-urlencoded":
		return answerForm
	case mt == "application/xml" || mt == "text/xml" || strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+xml"):
		return answerXML
	}
	return answerJSON
}

// answerKind is how rr reads an answer with header h. XML only when one
// of its bindings reads XML (or one the path is near to: a GET of
// another action at AWS's /): elsewhere an XML answer is read as JSON,
// as it always was, and at a token endpoint fails closed as not JSON.
func (rr *respRules) answerKind(h http.Header) string {
	k := answerKind(h)
	if k == answerXML && !rr.nearXML && !slices.ContainsFunc(rr.issued, func(s *Secret) bool { return s.IssuedBy.Answer == answerXML }) {
		return answerJSON
	}
	return k
}

// askedXML fails a 2xx answer closed when the request asked an XML
// binding's action (or may have, unread) and the answer isn't the XML
// that binding reads (another format, or another root): the API may
// have answered the created key in JSON, which no binding reads.
func (rr *respRules) askedXML(kind, root string, ok2xx bool) error {
	if !ok2xx {
		return nil
	}
	for _, s := range rr.issued {
		if s.IssuedBy.Answer != answerXML || len(issuedFor([]*Secret{s}, kind, root)) == 1 {
			continue
		}
		for _, a := range xmlActions(s) {
			if rr.actionUnknown || slices.ContainsFunc(rr.actions, func(b string) bool { return strings.EqualFold(a, b) }) {
				return &tokenResponseError{"the request asked " + a + ", and the answer isn't the XML " + s.Name + "'s issued_by reads"}
			}
		}
	}
	return nil
}

// xmlActions are the AWS query Actions an XML binding's answers name:
// each pointer's root, less "Response" (CreateAccessKeyResponse answers
// CreateAccessKey).
func xmlActions(s *Secret) []string {
	var out []string
	for _, p := range s.IssuedBy.JSON {
		root, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		if a, ok := strings.CutSuffix(root, "Response"); ok && a != "" && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// requestActions are the AWS query Actions r names, in its query or a
// form body (body: as read, nil when it wasn't), the parameter's name in
// any case (a lenient server may read action= too), and whether it may
// name one unread: a form body not read (or spooled to disk, past
// bodyMax: no CreateAccessKey is that big), or not strictly form-encoded,
// whatever its other headers say (a query API ignores X-Amz-Target),
// and any other body but AWS's JSON protocol's (X-Amz-Target), which
// may carry Action where a server finds it.
func requestActions(r *http.Request, body *reqBody) ([]string, bool) {
	actions := actionParams(r.URL.RawQuery)
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return actions, false
	}
	form := slices.ContainsFunc(r.Header.Values("Content-Type"), func(v string) bool {
		mt, _, err := mime.ParseMediaType(v)
		return err == nil && mt == "application/x-www-form-urlencoded" // any charset
	})
	switch {
	case !form:
		return actions, r.Header.Get("X-Amz-Target") == ""
	case body == nil || body.spooled != nil || !formAnswer(body.plain):
		return actions, true
	}
	return append(actions, actionParams(string(body.plain))...), false
}

// actionParams are the values of every Action parameter in a query or
// form, the name compared without case; a piece that doesn't unescape
// is read as it is.
func actionParams(raw string) []string {
	var out []string
	for piece := range strings.SplitSeq(raw, "&") {
		k, v, _ := strings.Cut(piece, "=")
		if u, err := url.QueryUnescape(k); err == nil {
			k = u
		}
		if u, err := url.QueryUnescape(v); err == nil {
			v = u
		}
		if strings.EqualFold(strings.TrimSpace(k), "Action") {
			out = append(out, v)
		}
	}
	return out
}

// readsXMLAt reports whether an issued_by binding that reads XML answers
// has its endpoint on host:port: a form body there is read, for the
// Action it names (askedXML).
func (c *Config) readsXMLAt(host, port string) bool {
	return slices.ContainsFunc(c.Secrets, func(s Secret) bool {
		if s.IssuedBy == nil {
			return false
		}
		return slices.ContainsFunc(s.IssuedBy.endpoints(), func(ep IssuedBy) bool {
			hp, _, err := tokenURL(ep.URL, true)
			return ep.Answer == answerXML && err == nil && hp == net.JoinHostPort(host, port)
		})
	})
}

// answerStrings is jsonStrings for an answer of kind, and for XML its
// root element's name.
func answerStrings(kind string, body []byte, pointers []string) (vals []jsonStr, root string, err error) {
	switch kind {
	case answerForm:
		vals, err = formStrings(body, pointers)
		return vals, "", err
	case answerXML:
		return xmlStrings(body, pointers)
	}
	vals, err = jsonStrings(body, pointers)
	return vals, "", err
}

// answerValue is ph as written in place of a value in an answer of kind.
func answerValue(kind, ph string) string {
	switch kind {
	case answerForm:
		return url.QueryEscape(ph)
	case answerXML:
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(ph)) // a Builder takes every write
		return b.String()
	}
	return `"` + ph + `"`
}

// answerExpiresIn is the answer's top-level expires_in, as JSON would
// decode it (a form's is a string, which lifetime reads the same).
func answerExpiresIn(kind string, body []byte) any {
	switch kind {
	case answerForm:
		if q, err := url.ParseQuery(string(body)); err == nil && q.Has("expires_in") {
			return q.Get("expires_in")
		}
		return nil
	case answerXML:
		return nil
	}
	var top struct {
		ExpiresIn any `json:"expires_in"`
	}
	if json.Unmarshal(body, &top) != nil {
		return nil
	}
	return top.ExpiresIn
}

// validateAnswer checks the answer of each of issued_by's endpoints
// (also included): unset, or xml with element paths for pointers (no ~
// escapes: an element name holds no "/").
func (s *Secret) validateAnswer() error {
	if s.IssuedBy == nil {
		return nil
	}
	for _, ep := range s.IssuedBy.endpoints() {
		switch {
		case ep.Answer == "":
		case ep.Answer != answerXML:
			return errors.New(`issued_by: answer is "xml" or unset (JSON or form)`)
		case slices.ContainsFunc(ep.JSON, func(p string) bool { return strings.Contains(p, "~") }):
			return errors.New(`issued_by: an XML answer's pointers are element paths from the root (/CreateAccessKeyResponse/CreateAccessKeyResult/AccessKey/SecretAccessKey)`)
		}
	}
	return nil
}

// issuedFor drops from issued the bindings an answer isn't for: an XML
// binding's, unless the answer is XML under the root one of its pointers
// starts with.
func issuedFor(issued []*Secret, kind, root string) []*Secret {
	return slices.DeleteFunc(slices.Clone(issued), func(s *Secret) bool {
		return s.IssuedBy.Answer == answerXML && (kind != answerXML || !slices.ContainsFunc(s.IssuedBy.JSON, func(p string) bool {
			first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
			return first == root
		}))
	})
}

// formStrings finds the fields at top-level pointers in a form-encoded
// answer, each occurrence, with the place of its raw value.
func formStrings(body []byte, pointers []string) ([]jsonStr, error) {
	if !formAnswer(body) {
		return nil, errors.New("not form-encoded")
	}
	esc := strings.NewReplacer("~", "~0", "/", "~1")
	var out []jsonStr
	pos := 0
	for piece := range strings.SplitSeq(string(body), "&") {
		start := pos
		pos += len(piece) + 1
		k, v, _ := strings.Cut(piece, "=")
		name, err := url.QueryUnescape(k)
		if err != nil {
			return nil, errors.New("not form-encoded")
		}
		val, err := url.QueryUnescape(v)
		if err != nil {
			return nil, errors.New("not form-encoded")
		}
		if p := "/" + esc.Replace(name); slices.Contains(pointers, p) {
			vs := start + len(k) + 1
			if len(k) == len(piece) {
				vs = start + len(piece) // a name without "="
			}
			out = append(out, jsonStr{p, vs, start + len(piece), val, true})
		}
	}
	return out, nil
}

// formAnswer reports whether an answer is strictly application/x-www-
// form-urlencoded: only the characters a form encoder writes, every
// escape whole (findFormFrom's rule, on an answer held whole).
func formAnswer(body []byte) bool {
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.IndexByte("-._~*+&=", c) >= 0:
		case c == '%' && i+2 < len(body) && isHex(body[i+1]) && isHex(body[i+2]):
			i += 2
		default:
			return false
		}
	}
	return true
}

// xmlStrings finds the elements at pointers (paths of local names from
// the root) in an XML answer, each occurrence: the place and text of one
// holding only text, written plainly; one holding elements is no string.
// A DOCTYPE or an entity, CDATA or comment inside a value fails it.
func xmlStrings(body []byte, pointers []string) ([]jsonStr, string, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = true
	w := &xmlWalk{body: body, pointers: pointers}
	for {
		prev := int(dec.InputOffset())
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", errors.New("not XML")
		}
		if err := w.step(tok, prev, int(dec.InputOffset())); err != nil {
			return nil, "", err
		}
	}
	if w.root == "" || len(w.stack) != 0 {
		return nil, "", errors.New("not XML")
	}
	return w.out, w.root, nil
}

// xmlWalk is xmlStrings' state: the element names open, and the element
// at a pointer being read (cur, at depth), with how many pieces of text
// it has and whether any isn't written as read (mixed).
type xmlWalk struct {
	body     []byte
	pointers []string
	stack    []string
	root     string
	out      []jsonStr
	cur      *jsonStr
	depth    int
	pieces   int
	mixed    bool
}

func (w *xmlWalk) step(tok xml.Token, prev, end int) error {
	switch t := tok.(type) {
	case xml.StartElement:
		return w.start(t.Name.Local, end)
	case xml.EndElement:
		return w.end()
	case xml.CharData:
		if w.cur != nil && len(w.stack) == w.depth {
			w.pieces++
			if w.pieces > 1 || string(w.body[prev:end]) != string(t) {
				w.mixed = true
			}
			w.cur.start, w.cur.end, w.cur.val = prev, end, string(t)
		}
	case xml.Comment, xml.ProcInst:
		w.mixed = w.mixed || w.cur != nil
	case xml.Directive:
		return errors.New("an XML DOCTYPE or other directive")
	}
	return nil
}

func (w *xmlWalk) start(name string, end int) error {
	if len(w.stack) == 0 {
		if w.root != "" {
			return errors.New("more than one XML root")
		}
		w.root = name
	}
	w.stack = append(w.stack, name)
	if w.cur != nil {
		w.cur.str = false
		return nil
	}
	if p := "/" + strings.Join(w.stack, "/"); slices.Contains(w.pointers, p) {
		w.cur = &jsonStr{path: p, str: true, start: end, end: end}
		w.depth, w.pieces, w.mixed = len(w.stack), 0, false
	}
	return nil
}

func (w *xmlWalk) end() error {
	if w.cur != nil && len(w.stack) == w.depth {
		switch {
		case !w.cur.str:
			w.out = append(w.out, jsonStr{path: w.cur.path})
		case w.mixed:
			return errors.New(w.cur.path + " is written with entities, CDATA or comments")
		default:
			w.out = append(w.out, *w.cur)
		}
		w.cur = nil
	}
	w.stack = w.stack[:len(w.stack)-1]
	return nil
}
