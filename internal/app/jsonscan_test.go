package app

import (
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"
)

var loneSurrogateish = regexp.MustCompile(`\\u[dD][89a-fA-F]`)

// checkTokensAgainstStd holds jsonScanner to encoding/json's Decoder on
// doc: a document the scanner reads, the Decoder reads into the same
// tokens, each string ending at the same offset and marked quoted
// exactly when its raw text isn't the string itself. The scanner may
// refuse more only for invalid UTF-8 or a surrogate escape, which the
// Decoder replaces.
func checkTokensAgainstStd(t *testing.T, doc string) {
	t.Helper()
	sc := newJSONScanner(strings.NewReader(doc), 64)
	dec := json.NewDecoder(strings.NewReader(doc))
	dec.UseNumber()
	for {
		got, gerr := sc.Token()
		if errors.Is(gerr, io.EOF) {
			if _, err := dec.Token(); !errors.Is(err, io.EOF) || !json.Valid([]byte(doc)) {
				t.Fatalf("%q: the scanner ended, the Decoder didn't (%v)", doc, err)
			}
			return
		}
		if gerr != nil {
			if json.Valid([]byte(doc)) && utf8.ValidString(doc) && !loneSurrogateish.MatchString(doc) {
				t.Fatalf("%q: refused (%v), yet valid UTF-8 JSON", doc, gerr)
			}
			return
		}
		want, err := dec.Token()
		if err != nil {
			t.Fatalf("%q: the scanner gave %v, the Decoder %v", doc, got, err)
		}
		checkToken(t, doc, sc, dec, got, want)
	}
}

// checkToken compares one token, the scanner's got and the Decoder's
// want, at where each stands.
func checkToken(t *testing.T, doc string, sc *jsonScanner, dec *json.Decoder, got, want any) {
	t.Helper()
	switch g := got.(type) {
	case json.Delim:
		if want != g {
			t.Fatalf("%q: %v, the Decoder %v", doc, g, want)
		}
	case jsonScalar:
		switch want.(type) {
		case json.Number, bool, nil:
		default:
			t.Fatalf("%q: a scalar, the Decoder %v", doc, want)
		}
	case string, jsonLong:
		w, ok := want.(string)
		if !ok || g != w && g != (jsonLong{}) || g == (jsonLong{}) && len(w) <= 64 {
			t.Fatalf("%q: %q, the Decoder %v", doc, g, want)
		}
		end := int(sc.InputOffset())
		if end != int(dec.InputOffset()) {
			t.Fatalf("%q: %q ends at %d, the Decoder %d", doc, w, end, dec.InputOffset())
		}
		raw := end-len(w)-2 >= 0 && doc[end-len(w)-2:end] == `"`+w+`"`
		if sc.quoted == raw {
			t.Fatalf("%q: %q quoted %v", doc, w, sc.quoted)
		}
	}
}

func jsonSeeds() []string {
	q := `"` + ph + `"`
	return []string{
		`{"client_secret":` + q + `}`,
		`{"a":{"b":[1,{"c":` + q + `}]}}`,
		`{"client_secret":` + q + `,"client_secret":` + q + `}`,
		`{"client_secret":` + strings.Replace(q, "t", `\u0074`, 1) + `}`,
		`[` + q + `]`,
		`{"x":[` + q + `],"client_secret":` + q + `}`,
		`{"client_\u0073ecret":"x","client_secret":` + q + `}`,
		`{"client_secret":` + q + `,"n":-0.5e+10,"t":true,"f":false,"z":null,"e":[],"o":{}}`,
		` {"client_secret":` + q + "}\n",
		`{"client_secret":` + q + `,"k":"\ud83d\ude00 é \"\\\/\b\f\n\r\t"}`,
		`{"client_secret":` + q + `,"k":"` + "\xff" + `"}`,
		`{"client_secret":` + q + `,"k":"\ud800"}`,
		`{"client_secret":` + q + `,"n":01}`,
		`{"client_secret":` + q + `,"n":1.}`,
		`{"client_secret":` + q + `,"n":-}`,
		`{"client_secret":` + q + `,}`,
		`{"client_secret" ` + q + `}`,
		`{"client_secret":` + q + `,"k":"a` + "\t" + `b"}`,
		"\ufeff" + `{"client_secret":` + q + `}`,
		`{"client_secret":` + q + `,"k":tru}`,
		`{"client_secret":` + q + `]`,
		`[1,]`, `[,1]`, `{"a" : 1 , "client_secret" : ` + q + ` }`,
	}
}

func TestJSONScannerAgainstStd(t *testing.T) {
	for _, b := range jsonSeeds() {
		checkTokensAgainstStd(t, b)
	}
	checkTokensAgainstStd(t, `["`+strings.Repeat("y", 100)+`"]`)
}

func FuzzJSONScanner(f *testing.F) {
	for _, b := range jsonSeeds() {
		f.Add(b)
	}
	f.Fuzz(checkTokensAgainstStd)
}

// The scanner takes nothing encoding/json refuses, and refuses what a
// parser could read otherwise (bad UTF-8, an unpaired surrogate).
func TestJSONScannerStrict(t *testing.T) {
	valid := func(doc string) bool {
		sc := newJSONScanner(strings.NewReader(doc), 64)
		for {
			if _, err := sc.Token(); errors.Is(err, io.EOF) {
				return true
			} else if err != nil {
				return false
			}
		}
	}
	for _, doc := range jsonSeeds() {
		if valid(doc) && !json.Valid([]byte(doc)) {
			t.Errorf("%q: the scanner takes what encoding/json refuses", doc)
		}
	}
	for _, doc := range []string{`"` + "\xff" + `"`, `"\ud800"`, `"\udc00\ud800"`, `"\ud800\u0041"`, `"` + "\xed\xa0\x80" + `"`, `"` + "\xc0\xaf" + `"`} {
		if valid(doc) {
			t.Errorf("%q: taken", doc)
		}
	}
	for _, doc := range []string{`"\ufffd"`, `"` + "\uFFFD" + `"`, `"\ud83d\ude00"`, `1`, `-0`, `0.0e0`, `[[[]]]`, `{"":""}`} {
		if !valid(doc) {
			t.Errorf("%q: refused", doc)
		}
	}
	if valid(strings.Repeat("[", jsonMaxDepth+1) + strings.Repeat("]", jsonMaxDepth+1)) {
		t.Error("deeper than encoding/json's limit, taken")
	}
}

// findJSON holds little of a big body: a 64 MiB member before the
// declared one costs a buffer, not the member.
func TestFindJSONStreams(t *testing.T) {
	const big = 64 << 20
	r := io.MultiReader(strings.NewReader(`{"blob":"`), io.LimitReader(repeatReader('A'), big), strings.NewReader(`","client_secret":"`+ph+`"}`))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	sites, _ := findJSON(r, []string{"/client_secret"}, ph)
	runtime.ReadMemStats(&after)
	if len(sites) != 1 || sites[0].start != big+len(`{"blob":"","client_secret":"`) {
		t.Fatalf("sites %v", sites)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 8<<20 {
		t.Errorf("allocated %d bytes reading a 64 MiB member", grew)
	}
}

type repeatReader byte

func (b repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}
