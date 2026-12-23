package app

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
)

// The in-memory multipart reader as it was: the oracle readMultipart (on
// an io.ReaderAt, for spooled bodies too) is held to.
func findMultipartStd(body []byte, boundary string, names []string, ph string) []site {
	if len(names) == 0 || boundary == "" {
		return nil
	}
	parts, ok := readMultipartStd(body, boundary)
	if !ok {
		return nil
	}
	count := map[string]int{}
	for _, p := range parts {
		count[sameName(p.name)]++
	}
	var out []site
	for _, p := range parts {
		if !p.file && p.text && count[sameName(p.name)] == 1 && slices.Contains(names, p.name) && string(body[p.start:p.end]) == ph {
			out = append(out, site{start: p.start, end: p.end, put: plainEnc, enc: plainEnc})
		}
	}
	return out
}

func readMultipartStd(body []byte, boundary string) ([]mpPart, bool) {
	dash := []byte("--" + boundary)
	delim := []byte("\r\n--" + boundary)
	if !bytes.HasPrefix(body, dash) {
		return nil, false
	}
	pos := len(dash)
	var parts []mpPart
	for {
		rest := body[pos:]
		switch {
		case bytes.HasPrefix(rest, []byte("--")):
			// The closing delimiter: every "--boundary" accounted for.
			tail := rest[2:]
			if len(tail) != 0 && string(tail) != "\r\n" || occurrencesStd(body, dash) != len(parts)+1 {
				return nil, false
			}
			return parts, true
		case !bytes.HasPrefix(rest, []byte("\r\n")):
			return nil, false
		}
		pos += 2
		hdrEnd := bytes.Index(body[pos:], []byte("\r\n\r\n"))
		if hdrEnd < 0 || hdrEnd > 8<<10 {
			return nil, false
		}
		p, ok := readPartHeader(string(body[pos : pos+hdrEnd]))
		if !ok {
			return nil, false
		}
		p.start = pos + hdrEnd + 4
		n := bytes.Index(body[p.start:], delim)
		if n < 0 {
			return nil, false
		}
		p.end = p.start + n
		parts = append(parts, p)
		pos = p.end + len(delim)
	}
}

func occurrencesStd(b, sub []byte) int {
	n := 0
	for i := bytes.Index(b, sub); i >= 0; n++ {
		b = b[i+1:]
		i = bytes.Index(b, sub)
	}
	return n
}

func checkMultipartAgainstStd(t *testing.T, body string) {
	t.Helper()
	key := func(ss []site) []string {
		var out []string
		for _, s := range ss {
			out = append(out, strconv.Itoa(s.start)+":"+strconv.Itoa(s.end))
		}
		return out
	}
	got := key(findMultipart([]byte(body), "b", []string{"token"}, "PH-proxymanaged-1"))
	want := key(findMultipartStd([]byte(body), "b", []string{"token"}, "PH-proxymanaged-1"))
	if !slices.Equal(got, want) && strings.Count(body, "--b") <= mpMaxParts {
		t.Fatalf("%q: sites %v, the in-memory reader %v", body, got, want)
	}
}

func FuzzFindMultipart(f *testing.F) {
	const ph = "PH-proxymanaged-1"
	for _, s := range []string{
		"--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n" + ph + "\r\n--b--\r\n",
		"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n" + ph + "\r\n--b--",
		"--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n\r\n--b--\r\n",
		"--b\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n--b--\r\n",
		"--b\nContent-Disposition: form-data; name=\"token\"\n\n" + ph + "\n--b--\n",
		"--b--", "--b--\r\n", "--b--x", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) { checkMultipartAgainstStd(t, body) })
}

// occurrencesIn finds an occurrence a read boundary cuts in two.
func TestOccurrencesAcrossReads(t *testing.T) {
	body := strings.Repeat("x", 70000) + "--a--a--a" + strings.Repeat("y", 3) + "--a--a"
	occ, ok := occurrencesIn(iotest.OneByteReader(strings.NewReader(body)), []byte("--a--a"), 10)
	want, _ := occurrencesIn(bytes.NewReader([]byte(body)), []byte("--a--a"), 10)
	if !ok || len(occ) != 3 || !slices.Equal(occ, want) {
		t.Errorf("found %v, %v in big reads", occ, want)
	}
	if _, ok := occurrencesIn(strings.NewReader(strings.Repeat("--a", 20)), []byte("--a"), 10); ok {
		t.Error("past the limit, yet ok")
	}
}
