package app

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"slices"
	"strings"
)

// Multipart form bodies (multipart/form-data, RFC 7578): a binding's form
// fields are also found in a multipart body's text fields. Parsers differ
// on everything RFC 7578 leaves loose (bare LF line ends, a preamble,
// folded or repeated headers, quoted or encoded names, what a filename
// makes a part), so a body is read strictly or not at all: one deviation
// anywhere and nothing in it is swapped, as a form body that isn't
// strictly form-encoded swaps nothing.
//
// A file part (one with a filename) is never a location: its content is
// a file the server keeps, and servers hand files back (an attachment, an
// upload's preview), so a real value written there would be published,
// the echo every body location guards against. A placeholder in a file
// goes out as it came, and the file's field name still counts against a
// text field of the same name.

// multipartBoundary is the boundary a Content-Type names when it is
// strictly multipart/form-data with nothing but an unquoted boundary of
// letters, digits and '+-._ (what browsers, curl and the common client
// libraries write), "" for anything else. A quoted boundary or another
// parameter is left to parsers that might read it differently.
func multipartBoundary(contentType []string) string {
	if len(contentType) != 1 {
		return ""
	}
	mt, params, err := mime.ParseMediaType(contentType[0])
	b := params["boundary"]
	if err != nil || mt != "multipart/form-data" || len(params) != 1 || b == "" || len(b) > 70 ||
		!strings.Contains(contentType[0], "boundary="+b) || strings.ContainsFunc(b, notBoundaryChar) {
		return ""
	}
	return b
}

func notBoundaryChar(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("'+-._", r)
}

// mpPart is one part of a strictly read multipart body: its field name,
// whether it is a file, whether its Content-Type lets it be a text field
// the proxy swaps in, and where its content lies in the body.
type mpPart struct {
	name       string
	file, text bool
	start, end int
}

// mpMaxParts is the most parts findMultipart reads in a body (Werkzeug's
// default max_form_parts): a body with more swaps nothing, and holding
// its parts' places costs little whatever its size.
const mpMaxParts = 1000

// findMultipart finds, in a multipart/form-data body with boundary, each
// text field named exactly one of names whose whole content is ph. A
// declared name that more than one part carries (in any case, a file's
// included) swaps nothing; a body that doesn't read strictly swaps
// nothing at all.
func findMultipart(body []byte, boundary string, names []string, ph string) []site {
	return findMultipartAt(bytes.NewReader(body), int64(len(body)), boundary, names, ph)
}

// findMultipartAt is findMultipart on a body of size bytes read from r,
// held in memory or spooled: it reads the body through once, then only
// part headers and the contents that could be ph.
func findMultipartAt(r io.ReaderAt, size int64, boundary string, names []string, ph string) []site {
	sites, _ := findMultipartWhy(r, size, boundary, names, ph)
	return sites
}

// findMultipartWhy is findMultipartAt, and why a placeholder there may
// have gone unswapped: unreadMalformedMultipart for a body that doesn't
// read strictly, unreadDuplicateField when ph filled a text field
// another part shares the name of; "" otherwise.
func findMultipartWhy(r io.ReaderAt, size int64, boundary string, names []string, ph string) ([]site, string) {
	if len(names) == 0 || boundary == "" {
		return nil, ""
	}
	parts, ok := readMultipart(r, size, boundary)
	if !ok {
		return nil, unreadMalformedMultipart
	}
	count := map[string]int{}
	for _, p := range parts {
		count[sameName(p.name)]++
	}
	var out []site
	why := ""
	for _, p := range parts {
		if !p.file && p.text && slices.Contains(names, p.name) && p.end-p.start == len(ph) && readAtString(r, int64(p.start), len(ph)) == ph {
			if count[sameName(p.name)] != 1 {
				why = unreadDuplicateField
				continue
			}
			out = append(out, site{start: p.start, end: p.end, put: plainEnc, enc: plainEnc})
		}
	}
	return out, why
}

// readAtString is n bytes of r at off ("" if they can't be read).
func readAtString(r io.ReaderAt, off int64, n int) string {
	b := make([]byte, n)
	if _, err := r.ReadAt(b, off); err != nil && (!errors.Is(err, io.EOF) || n != 0) {
		return ""
	}
	return string(b)
}

// readMultipart splits a body into its parts, or reports false when it
// isn't strictly a multipart body: the first delimiter at byte 0, CRLF
// line ends, every "--boundary" in the body a delimiter (a parser that
// also takes LF or nothing before one would split elsewhere), nothing
// after a delimiter but CRLF or the closing "--", and nothing after that
// but one optional CRLF. Each part has unfolded headers, one
// Content-Disposition (readDisposition) and at most one Content-Type,
// and no other header (Content-Transfer-Encoding asks some parsers to
// decode the content).
func readMultipart(r io.ReaderAt, size int64, boundary string) ([]mpPart, bool) {
	dash := "--" + boundary
	occ, ok := occurrencesIn(io.NewSectionReader(r, 0, size), []byte(dash), mpMaxParts+1)
	if !ok || len(occ) == 0 || occ[0] != 0 {
		return nil, false
	}
	var parts []mpPart
	for i, at := range occ {
		after := at + int64(len(dash))
		if i == len(occ)-1 {
			// The closing delimiter, and at most a CRLF after it.
			tail := size - after - 2
			if readAtString(r, after, 2) != "--" || tail != 0 && (tail != 2 || readAtString(r, after+2, 2) != "\r\n") {
				return nil, false
			}
			return parts, true
		}
		next := occ[i+1] - 2 // where the next delimiter's CRLF starts
		if readAtString(r, after, 2) != "\r\n" || next < after+2 || readAtString(r, next, 2) != "\r\n" {
			return nil, false
		}
		hdrStart := after + 2
		head := readAtString(r, hdrStart, int(min(next-hdrStart, 8<<10+4)))
		hdrEnd := strings.Index(head, "\r\n\r\n")
		if hdrEnd < 0 || hdrEnd > 8<<10 {
			return nil, false
		}
		p, ok := readPartHeader(head[:hdrEnd])
		if !ok {
			return nil, false
		}
		p.start, p.end = int(hdrStart)+hdrEnd+4, int(next)
		parts = append(parts, p)
	}
	return nil, false
}

// occurrencesIn lists where sub occurs in what r yields, overlapping
// occurrences too (a boundary such as "a--a" can overlap itself); false
// if there are more than limit.
func occurrencesIn(r io.Reader, sub []byte, limit int) ([]int64, bool) {
	var out []int64
	buf := make([]byte, 0, 64<<10+len(sub))
	var base int64 // the offset of buf[0]
	for {
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		for from := 0; ; {
			i := bytes.Index(buf[from:], sub)
			if i < 0 {
				break
			}
			if out = append(out, base+int64(from+i)); len(out) > limit {
				return nil, false
			}
			from += i + 1
		}
		if err == io.EOF {
			return out, true
		}
		if err != nil {
			return nil, false
		}
		// Keep what could start an occurrence the next read completes.
		keep := min(len(buf), len(sub)-1)
		base += int64(len(buf) - keep)
		buf = append(buf[:0], buf[len(buf)-keep:]...)
	}
}

// readPartHeader reads a part's header block (its lines without the
// blank line that ends it).
func readPartHeader(block string) (mpPart, bool) {
	var p mpPart
	var disp, ctype int
	p.text = true
	for line := range strings.SplitSeq(block, "\r\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || !isToken(k) || strings.ContainsFunc(v, func(r rune) bool { return isCtl(r) && r != '\t' }) {
			return p, false // a folded line starts with a space: no token before its colon
		}
		v = strings.Trim(v, " \t")
		switch strings.ToLower(k) {
		case "content-disposition":
			disp++
			if p.name, p.file, ok = readDisposition(v); !ok {
				return p, false
			}
		case "content-type":
			ctype++
			mt, params, err := mime.ParseMediaType(v)
			if err != nil || strings.HasPrefix(mt, "multipart/") {
				return p, false // a nested multipart: read by few, differently
			}
			// A text field is plain UTF-8 text, as RFC 7578 has it.
			cs, hasCS := params["charset"]
			p.text = mt == "text/plain" && (len(params) == 0 || len(params) == 1 && hasCS && strings.EqualFold(cs, "utf-8"))
		default:
			return p, false
		}
	}
	return p, disp == 1 && ctype <= 1
}

// readDisposition reads a part's Content-Disposition, which must be
// exactly `form-data; name="N"` or `form-data; name="N"; filename="F"`
// (what clients write), with no quote, backslash or control character
// or semicolon inside the quotes: parsers disagree on escapes, on RFC 2231's name*
// and filename*, on unquoted values and on repeated parameters, so any
// of those makes the whole body unreadable to the proxy.
func readDisposition(v string) (name string, file, ok bool) {
	rest, ok := strings.CutPrefix(v, `form-data; name="`)
	if !ok {
		return "", false, false
	}
	name, rest, ok = strings.Cut(rest, `"`)
	if !ok || !dispSafe(name) {
		return "", false, false
	}
	if rest == "" {
		return name, false, true
	}
	fn, ok := strings.CutPrefix(rest, `; filename="`)
	if !ok || !strings.HasSuffix(fn, `"`) || !dispSafe(fn[:len(fn)-1]) {
		return "", false, false
	}
	return name, true, true
}

// dispSafe: a quoted Content-Disposition value every parser reads alike.
func dispSafe(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return isCtl(r) || r == '"' || r == '\\' || r == ';' })
}
