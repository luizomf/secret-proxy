package app

import (
	"bufio"
	"errors"
	"io"
	"net/url"
	"slices"
)

// formNameMax is the longest raw field name findFormFrom reads in a
// form body: one longer makes the body unreadable to it (swaps nothing),
// since a lenient server could trim or fold it into a declared name.
const formNameMax = 1024

// findFormFrom finds, in a form body read from r, each field named one
// of names (written as declared, or escaped) whose decoded value is ph,
// for a name no other field carries in any case (findParams' rule for a
// query). The body must be strictly form-encoded: only the characters a
// form encoder writes, every escape whole. A JSON document (or anything
// a lenient server might parse as something else) is not, so a form
// field is never found inside it. It holds none of the body but the
// names and the values that could be ph, and counts only declared
// names, so a body of any size or field count costs a buffer.
func findFormFrom(r io.Reader, names []string, ph string) []site {
	sites, _ := findFormWhy(r, names, ph)
	return sites
}

// findFormWhy is findFormFrom, and why a placeholder there may have gone
// unswapped: unreadMalformedForm for a body that isn't strictly
// form-encoded, unreadDuplicateField when ph stood in a field another
// field shares the name of; "" otherwise.
func findFormWhy(r io.Reader, names []string, ph string) ([]site, string) {
	if len(names) == 0 {
		return nil, ""
	}
	f := &formScan{names: names, ph: ph, declared: map[string]bool{}, count: map[string]int{}}
	for _, n := range names {
		f.declared[sameName(n)] = true
	}
	br := bufio.NewReaderSize(r, 64<<10)
	var tok [3]byte
	for {
		n, err := formToken(br, &tok)
		if errors.Is(err, io.EOF) {
			f.end()
			break
		}
		if err != nil && !errors.Is(err, errFormSyntax) {
			return nil, "" // the spool file failed, not the body
		}
		if err != nil || !f.add(tok[:n]) {
			return nil, unreadMalformedForm
		}
	}
	var out []site
	why := ""
	for _, c := range f.cands {
		if f.count[sameName(c.name)] == 1 {
			out = append(out, c.s)
		} else {
			why = unreadDuplicateField
		}
	}
	return out, why
}

// formToken reads one character of a form body into tok, an escape
// whole, and says how many bytes it took; errFormSyntax for anything a
// form encoder doesn't write.
func formToken(br *bufio.Reader, tok *[3]byte) (int, error) {
	c, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	tok[0] = c
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
	case c == '-' || c == '.' || c == '_' || c == '~' || c == '*' || c == '+' || c == '&' || c == '=':
	case c == '%':
		h, err := br.Peek(2)
		if err != nil || !isHex(h[0]) || !isHex(h[1]) {
			return 0, errFormSyntax
		}
		tok[1], tok[2] = h[0], h[1]
		_, _ = br.Discard(2)
		return 3, nil
	default:
		return 0, errFormSyntax
	}
	return 1, nil
}

var errFormSyntax = errors.New("not strictly form-encoded")

// formScan is findFormFrom's state: the field being read and what it
// found so far.
type formScan struct {
	names    []string
	ph       string
	declared map[string]bool
	count    map[string]int
	cands    []formCand

	key, val         []byte
	pos, valStart    int
	inValue, longVal bool
}

type formCand struct {
	name string
	s    site
}

// add takes one character (formToken's); false if the body can't be read.
func (f *formScan) add(raw []byte) bool {
	switch {
	case raw[0] == '&':
		f.end()
	case raw[0] == '=' && !f.inValue:
		f.inValue, f.valStart = true, f.pos+1
	case f.inValue:
		if !f.longVal {
			f.val = append(f.val, raw...)
			f.longVal = len(f.val) > 3*len(f.ph) // escaped, ph is at most 3 times longer
		}
	default:
		if f.key = append(f.key, raw...); len(f.key) > formNameMax {
			return false
		}
	}
	f.pos += len(raw)
	return true
}

// end closes the field being read.
func (f *formScan) end() {
	k, v := string(f.key), string(f.val)
	name, err := url.QueryUnescape(k)
	if err != nil {
		name = k
	}
	if sn := sameName(name); f.declared[sn] {
		f.count[sn]++
	}
	if err == nil && f.inValue && !f.longVal && slices.Contains(f.names, name) && (k == name || k == url.QueryEscape(name)) {
		if dv, err := url.QueryUnescape(v); err == nil && dv == f.ph {
			f.cands = append(f.cands, formCand{name, site{start: f.valStart, end: f.valStart + len(v), put: queryEnc, enc: queryEnc}})
		}
	}
	f.key, f.val = f.key[:0], f.val[:0]
	f.inValue, f.longVal = false, false
}
