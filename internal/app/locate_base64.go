package app

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/luizomf/secret-proxy/internal/store"
)

// Base64 locations (json_base64): a JSON string that is the base64 of the
// placeholder, as APIs that take bytes write them (Kubernetes Secret
// data, Google Secret Manager payload.data, AWS KMS Plaintext, Pulumi's
// encrypt). The decoded value must be exactly the placeholder, or the
// placeholder and one "\n" (echo adds it): the swap writes the base64 of
// the real value (with that newline) in the client's alphabet and
// padding. A placeholder anywhere else in the decoded value is refused:
// the server would store the placeholder as the value, and nothing would
// tell the user. A value that holds no placeholder, or isn't base64, goes
// out as it came (it is someone's own data).
//
// Google's APIs send a CRC32C of the decoded bytes beside them
// (payload.dataCrc32c, plaintextCrc32c): a sibling member named after the
// value with Crc32c (or _crc32c) appended, written as a number or a
// decimal string. When it holds the placeholder's checksum, the swap
// writes the real value's in the same form; any other checksum is
// refused, as the server would refuse the request.

const (
	formBase64 = "base64" // a swap at a json_base64 pointer
	formCRC32C = "crc32c" // the checksum beside one, recomputed
	// A Kubernetes protobuf Secret with a stringData entry swapped
	// (kubeproto.go): text, so the value must be UTF-8.
	formKubeString = "kubestring"
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// b64Encodings are the base64 alphabets and paddings a client may write,
// the one assumed when a value fits several first (standard, padded: what
// Go, Python and protobuf's JSON write).
var b64Encodings = []*base64.Encoding{
	base64.StdEncoding.Strict(), base64.RawStdEncoding.Strict(),
	base64.URLEncoding.Strict(), base64.RawURLEncoding.Strict(),
}

// decodeB64 decodes s in the first encoding that writes it back byte for
// byte (no line breaks, no stray bits), and returns that encoding.
func decodeB64(s string) ([]byte, *base64.Encoding, bool) {
	for _, enc := range b64Encodings {
		if b, err := enc.DecodeString(s); err == nil && enc.EncodeToString(b) == s {
			return b, enc, true
		}
	}
	return nil, nil, false
}

// looseB64Holds reports whether s, read as leniently as some servers do
// (line breaks and spaces dropped, padding optional, either alphabet),
// decodes to something holding ph.
func looseB64Holds(s, ph string) bool {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(" \t\r\n", r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimRight(s, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && strings.Contains(string(b), ph) {
			return true
		}
	}
	return false
}

// b64Site is a site at a json_base64 pointer, or the checksum beside it,
// with the swap form it takes.
type b64Site struct {
	site
	form string
}

// crcSiblings are the members that may carry the CRC32C of the value at
// pointer p: the same name with Crc32c or _crc32c appended (protobuf's
// JSON takes both spellings).
func crcSiblings(p string) []string {
	return []string{p + "Crc32c", p + "_crc32c"}
}

// findJSONBase64 finds the placeholder of secret name (ph) as the base64
// value at pointers in body, and the checksums beside each. A refusal is
// a value that holds ph but can't be swapped whole.
func findJSONBase64(body []byte, pointers []string, name, ph string) ([]b64Site, error) {
	if len(pointers) == 0 {
		return nil, nil
	}
	all := slices.Clone(pointers)
	for _, p := range pointers {
		all = append(all, crcSiblings(p)...)
	}
	// Strict first, as findJSON reads: a body encoding/json takes but
	// jsonScanner doesn't (invalid UTF-8, a lone surrogate) swaps at
	// neither location.
	if !strictJSON(body) {
		return nil, nil
	}
	vals, ok := walkJSON(body, all)
	if !ok {
		return nil, nil // not JSON: the server reads no value either
	}
	refuse := func(why string) error {
		return &refusal{fmt.Sprintf("%s placeholder in the base64 at a json_base64 pointer, %s; nothing sent", name, why), name + " placeholder in a json_base64 value it can't swap"}
	}
	var out []b64Site
	for _, v := range vals {
		s, isStr := v.tok.(string)
		if !isStr || !slices.Contains(pointers, v.path) {
			continue
		}
		raw, enc, ok := decodeB64(s)
		if !ok && looseB64Holds(s, ph) {
			return nil, refuse("in base64 the proxy can't write back as it came (line breaks, spaces or stray bits): send it on one line (base64 -w0)")
		}
		if !ok || !strings.Contains(string(raw), ph) {
			continue
		}
		nl := ""
		switch {
		case string(raw) == ph+"\n":
			nl = "\n"
		case string(raw) != ph:
			return nil, refuse("not the whole decoded value: send the placeholder alone (printf %s \"$" + name + "\" | base64), an echo's trailing newline allowed")
		}
		if !v.single || string(body[v.start:v.end]) != `"`+s+`"` {
			return nil, refuse("written with escapes, or a key on the way given twice")
		}
		out = append(out, b64Site{site{
			start: v.start + 1, end: v.end - 1,
			put: func(val string) string { return enc.EncodeToString([]byte(val + nl)) },
			enc: func(val string) string { return enc.EncodeToString([]byte(val)) },
		}, formBase64})
		c, err := crcSite(body, vals, v.path, raw, nl)
		if err != nil {
			return nil, refuse(err.Error())
		}
		out = append(out, c...)
	}
	return out, nil
}

// crcSite is the CRC32C beside the value at path (decoded: raw), which
// the swap writes again for the real value and nl: one site, or none. Its
// error says why it can't be.
func crcSite(body []byte, vals []jsonAt, path string, raw []byte, nl string) ([]b64Site, error) {
	var crcs []jsonAt
	for _, c := range vals {
		if slices.Contains(crcSiblings(path), c.path) {
			crcs = append(crcs, c)
		}
	}
	if len(crcs) == 0 {
		return nil, nil
	}
	c := crcs[0]
	quoted := false
	digits := ""
	switch t := c.tok.(type) {
	case json.Number:
		digits = string(t)
	case string:
		digits, quoted = t, true
	}
	n, err := strconv.ParseUint(digits, 10, 32)
	switch {
	case len(crcs) > 1 || !c.single:
		return nil, errors.New("with its CRC32C given twice")
	case err != nil || strconv.FormatUint(n, 10) != digits || quoted && string(body[c.start:c.end]) != `"`+digits+`"`:
		return nil, errors.New("with a CRC32C beside it that isn't a plain decimal number")
	case uint32(n) != crc32.Checksum(raw, castagnoli):
		return nil, errors.New("with a CRC32C beside it that isn't the decoded value's (the server would refuse it too)")
	}
	st := site{start: c.start, end: c.end, enc: plainEnc}
	if quoted {
		st.start, st.end = c.start+1, c.end-1
	}
	st.put = func(val string) string {
		return strconv.FormatUint(uint64(crc32.Checksum([]byte(val+nl), castagnoli)), 10)
	}
	return []b64Site{{st, formCRC32C}}, nil
}

// base64Pairs maps the base64 of val (with and without a trailing
// newline, in either alphabet, padded or not) back to that of ph: what an
// API that stores bytes hands back (a Kubernetes Secret's data). Each
// form also as a server may escape it (b64Escapes), on both sides alike.
// Longest first, so a shorter form never breaks up a longer one.
//
// Base64 that an answer wraps over several lines (MIME's 76 columns) is
// not mapped: where the breaks fall depends on what comes before it.
// The APIs that store bytes write it on one line.
func base64Pairs(val, ph string) []pair {
	var ps []pair
	for _, nl := range []string{"\n", ""} {
		for _, enc := range b64Encodings {
			old, nw := enc.EncodeToString([]byte(val+nl)), enc.EncodeToString([]byte(ph+nl))
			for _, esc := range b64Escapes {
				o := esc(old)
				if !slices.ContainsFunc(ps, func(p pair) bool { return p.old == o }) {
					ps = append(ps, pair{o, esc(nw)})
				}
			}
		}
	}
	slices.SortStableFunc(ps, func(a, b pair) int { return cmp.Compare(len(b.old), len(a.old)) })
	return ps
}

// b64Escapes are the ways a server may write a base64 string ("+", "/"
// and "=" aside, it is letters, digits, "-" and "_") back: as is;
// percent-encoded by query or path rules, either hex case; with "/" as
// "\/" (PHP's json_encode); with "+" or "=" (or both) as JSON \u
// escapes, either hex case (.NET's encoder escapes "+", Gson "=").
var b64Escapes = []func(string) string{
	func(s string) string { return s },
	func(s string) string { return strings.ReplaceAll(s, "/", `\/`) },
	url.QueryEscape,
	func(s string) string { return lowerHex(url.QueryEscape(s)) },
	url.PathEscape,
	func(s string) string { return lowerHex(url.PathEscape(s)) },
	jsonUEsc("+", false), jsonUEsc("+", true),
	jsonUEsc("=", false), jsonUEsc("=", true),
	jsonUEsc("+=", false), jsonUEsc("+=", true),
}

// jsonUEsc writes each of chars in s as a JSON \u escape, its hex in
// upper or lower case.
func jsonUEsc(chars string, upper bool) func(string) string {
	format := `\u%04x`
	if upper {
		format = `\u%04X`
	}
	return func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if strings.ContainsRune(chars, r) {
				fmt.Fprintf(&b, format, r)
				continue
			}
			b.WriteRune(r)
		}
		return b.String()
	}
}

// answerValues reads, before the request goes, the values its answer's
// scrub needs beyond the swapped ones (vals), and returns their pairs: a
// WebSocket's (ws, scrubbed from the stream from the start; each read
// is added to vals) and stored bytes (storedBytesPairs). An error names
// the secret whose value can't be read: the request must not go.
func (p *Proxy) answerValues(cfg *Config, secrets *store.Cache, ws []*Secret, host, port string, vals map[*Secret]string) ([]pair, *Secret, error) {
	var ps []pair
	for _, s := range ws {
		if _, ok := vals[s]; ok {
			continue
		}
		v, err := s.plain(secrets.Get(s.Name))
		if err != nil {
			return nil, s, err
		}
		vals[s] = v
		ps = append(ps, swap{secret: s}.scrubPairs(v)...)
	}
	stored, unread, err := p.storedBytesPairs(cfg, secrets, host, port, vals)
	return append(ps, stored...), unread, err
}

// storedBytesPairs: a secret put into an API that stores bytes and hands
// them back (a Kubernetes Secret, read again with kubectl get -o yaml)
// reads as its placeholder, base64 or not, in every answer from its
// hosts, not only the one to the request that sent it. That's a secret
// with a json_base64 location or a json one in a Secret's stringData
// (the apiserver answers its create with the value in data, base64).
// Its value is the one the request swapped (vals), else the stored one
// (an issued_by store's too); a token the proxy mints or fetches is
// never stored, so it has none unless swapped. A store that can't say
// (locked, unreadable) is an error, naming the secret: the answer can't
// be scrubbed, so the request must not go.
func (p *Proxy) storedBytesPairs(cfg *Config, secrets *store.Cache, host, port string, vals map[*Secret]string) ([]pair, *Secret, error) {
	var ps []pair
	for i := range cfg.Secrets {
		s := &cfg.Secrets[i]
		if !s.storesBytes() || !s.boundTo(host, port) {
			continue
		}
		v, ok := vals[s]
		if !ok {
			if s.sigTokenish() || cfg.secret(s.Name) != s {
				continue // nothing stored (a minted token's copy included)
			}
			var err error
			v, err = p.storedValue(secrets, s.Name)
			switch {
			case errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrEmpty):
				continue
			case err != nil:
				return nil, s, err
			}
		}
		if v != "" {
			ps = append(append(ps, base64Pairs(v, s.Placeholder)...), echoPairs(v, s.Placeholder)...)
		}
	}
	return ps, nil, nil
}

// storedValue is name's value: one created or rotated but not yet
// written first (current's, without its fresh read), else the store's.
func (p *Proxy) storedValue(secrets *store.Cache, name string) (string, error) {
	if w, ok := p.rot.get(name); ok {
		return w.to, nil
	}
	return secrets.Get(name)
}

// storesBytes: s may be put into an API that stores bytes, by a
// json_base64 location, a json one in a Kubernetes Secret's stringData,
// or a grpc one (Secret Manager, KMS: read back over REST, base64).
func (s *Secret) storesBytes() bool {
	return len(s.JSONBase64)+len(s.GRPC) > 0 || slices.ContainsFunc(s.JSON, func(p string) bool { return mapKey(p, "stringData") != "" })
}

// strictJSON: body is one document jsonScanner takes.
func strictJSON(body []byte) bool {
	dec := newJSONScanner(bytes.NewReader(body), 0)
	for {
		_, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return true
		}
		if err != nil {
			return false
		}
	}
}
