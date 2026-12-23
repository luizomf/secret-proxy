package app

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// jsonScanner reads one JSON document as a stream of tokens, holding
// none of it: a body of any size costs a bufio buffer and the strings it
// is asked to keep. findJSON reads bodies with it, spooled ones too (an
// encoding/json Decoder keeps each string token whole, so a 500 MiB
// base64 member would land on the heap).
//
// It is stricter than encoding/json, never looser, so a document it
// takes reads the same in any parser: RFC 8259's grammar, UTF-8 only
// (no invalid byte, no unpaired surrogate escape), no control byte in a
// string, one value, at most 10000 levels deep (encoding/json's limit).
type jsonScanner struct {
	r      *bufio.Reader
	off    int64 // bytes consumed: the end of the last token
	keep   int   // strings longer than this, decoded, come back as jsonLong
	stack  []byte
	state  byte // what may come next: see the js* constants
	quoted bool // the last string had an escape in it
}

// What a scanner may read next.
const (
	jsValue      = iota // a value (the document's, or after ':' or '[' or ',' in an array)
	jsValueOrEnd        // a value or ']' (just after '[')
	jsKeyOrEnd          // a key or '}' (just after '{')
	jsKey               // a key (after ',' in an object)
	jsColon             // ':'
	jsNext              // ',' or the container's end
	jsDone              // the document ended: only whitespace
)

// jsonLong is a string longer than the scanner keeps.
type jsonLong struct{}

// jsonScalar is a number, true, false or null.
type jsonScalar struct{}

const jsonMaxDepth = 10000

var errJSONSyntax = errors.New("not strict JSON")

func newJSONScanner(r io.Reader, keep int) *jsonScanner {
	return &jsonScanner{r: bufio.NewReaderSize(r, 64<<10), keep: keep}
}

// InputOffset is where the last token ended.
func (s *jsonScanner) InputOffset() int64 { return s.off }

func (s *jsonScanner) next() (byte, error) {
	c, err := s.r.ReadByte()
	if err == nil {
		s.off++
	}
	return c, err
}

func (s *jsonScanner) skipSpace() (byte, error) {
	for {
		c, err := s.next()
		if err != nil {
			return 0, err
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			return c, nil
		}
	}
}

// Token returns the next token: a json.Delim, a string (or jsonLong), or
// a jsonScalar; io.EOF after the document's whole end; errJSONSyntax for
// anything not strictly JSON.
func (s *jsonScanner) Token() (any, error) {
	for {
		c, err := s.skipSpace()
		if errors.Is(err, io.EOF) {
			if s.state == jsDone {
				return nil, io.EOF
			}
			return nil, errJSONSyntax
		}
		if err != nil {
			return nil, err
		}
		switch s.state {
		case jsDone:
			return nil, errJSONSyntax // more than one document
		case jsColon:
			if c != ':' {
				return nil, errJSONSyntax
			}
			s.state = jsValue
			continue
		case jsNext:
			switch {
			case c == ',' && s.top() == '{':
				s.state = jsKey
				continue
			case c == ',' && s.top() == '[':
				s.state = jsValue
				continue
			case c == '}' && s.top() == '{', c == ']' && s.top() == '[':
				return s.close(c), nil
			}
			return nil, errJSONSyntax
		case jsKeyOrEnd, jsKey:
			if c == '}' && s.state == jsKeyOrEnd {
				return s.close(c), nil
			}
			if c != '"' {
				return nil, errJSONSyntax
			}
			s.state = jsColon
			return s.str()
		case jsValueOrEnd:
			if c == ']' {
				return s.close(c), nil
			}
		}
		return s.value(c)
	}
}

func (s *jsonScanner) top() byte {
	if len(s.stack) == 0 {
		return 0
	}
	return s.stack[len(s.stack)-1]
}

func (s *jsonScanner) close(c byte) json.Delim {
	s.stack = s.stack[:len(s.stack)-1]
	s.ended()
	return json.Delim(c)
}

// ended moves on after a value.
func (s *jsonScanner) ended() {
	if len(s.stack) == 0 {
		s.state = jsDone
	} else {
		s.state = jsNext
	}
}

func (s *jsonScanner) value(c byte) (any, error) {
	switch {
	case c == '{' || c == '[':
		if len(s.stack) >= jsonMaxDepth {
			return nil, errJSONSyntax
		}
		s.stack = append(s.stack, c)
		s.state = jsKeyOrEnd
		if c == '[' {
			s.state = jsValueOrEnd
		}
		return json.Delim(c), nil
	case c == '"':
		s.ended()
		return s.str()
	case c == 't':
		return s.literal("true")
	case c == 'f':
		return s.literal("false")
	case c == 'n':
		return s.literal("null")
	case c == '-' || c >= '0' && c <= '9':
		return s.number(c)
	}
	return nil, errJSONSyntax
}

// literal reads the rest of word, its first byte read.
func (s *jsonScanner) literal(word string) (any, error) {
	for i := 1; i < len(word); i++ {
		if c, err := s.next(); err != nil || c != word[i] {
			return nil, errJSONSyntax
		}
	}
	s.ended()
	return jsonScalar{}, nil
}

// number reads -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?; the byte
// after it is left for the next token.
func (s *jsonScanner) number(c byte) (any, error) {
	// peek consumes the next byte if it is one of set.
	peek := func(set string) bool {
		b, err := s.r.Peek(1)
		if err != nil || strings.IndexByte(set, b[0]) < 0 {
			return false
		}
		_, _ = s.next()
		return true
	}
	digits := func() int {
		n := 0
		for peek("0123456789") {
			n++
		}
		return n
	}
	if c == '-' {
		var err error
		if c, err = s.next(); err != nil || c < '0' || c > '9' {
			return nil, errJSONSyntax
		}
	}
	if c != '0' {
		digits()
	}
	if peek(".") && digits() == 0 {
		return nil, errJSONSyntax
	}
	if peek("eE") {
		peek("+-")
		if digits() == 0 {
			return nil, errJSONSyntax
		}
	}
	s.ended()
	return jsonScalar{}, nil
}

// str reads a string after its opening quote, decoding what it keeps.
func (s *jsonScanner) str() (any, error) {
	var out []byte
	long := false
	s.quoted = false
	keep := func(b ...byte) {
		if !long {
			out = append(out, b...)
			long = len(out) > s.keep
		}
	}
	for {
		c, err := s.next()
		if err != nil {
			return nil, errJSONSyntax
		}
		switch {
		case c == '"':
			if long {
				return jsonLong{}, nil
			}
			return string(out), nil
		case c < 0x20:
			return nil, errJSONSyntax
		case c == '\\':
			s.quoted = true
			r, err := s.escape()
			if err != nil {
				return nil, err
			}
			keep(utf8.AppendRune(nil, r)...)
		case c < utf8.RuneSelf:
			keep(c)
		default:
			// A multi-byte sequence, checked whole.
			n := 2
			switch {
			case c >= 0xf0:
				n = 4
			case c >= 0xe0:
				n = 3
			}
			buf := []byte{c}
			for range n - 1 {
				b, err := s.next()
				if err != nil {
					return nil, errJSONSyntax
				}
				buf = append(buf, b)
			}
			if r, size := utf8.DecodeRune(buf); r == utf8.RuneError && size == 1 || size != n {
				return nil, errJSONSyntax
			}
			keep(buf...)
		}
	}
}

// escape reads an escape after its backslash; a \u surrogate must come
// paired.
func (s *jsonScanner) escape() (rune, error) {
	c, err := s.next()
	if err != nil {
		return 0, errJSONSyntax
	}
	switch c {
	case '"', '\\', '/':
		return rune(c), nil
	case 'b':
		return '\b', nil
	case 'f':
		return '\f', nil
	case 'n':
		return '\n', nil
	case 'r':
		return '\r', nil
	case 't':
		return '\t', nil
	case 'u':
	default:
		return 0, errJSONSyntax
	}
	r, err := s.hex4()
	if err != nil {
		return 0, err
	}
	if !utf16.IsSurrogate(r) {
		return r, nil
	}
	if r >= 0xdc00 {
		return 0, errJSONSyntax // a low surrogate first
	}
	if a, err := s.next(); err != nil || a != '\\' {
		return 0, errJSONSyntax
	}
	if b, err := s.next(); err != nil || b != 'u' {
		return 0, errJSONSyntax
	}
	lo, err := s.hex4()
	if err != nil {
		return 0, err
	}
	if p := utf16.DecodeRune(r, lo); p != utf8.RuneError {
		return p, nil
	}
	return 0, errJSONSyntax
}

func (s *jsonScanner) hex4() (rune, error) {
	var r rune
	for range 4 {
		c, err := s.next()
		if err != nil {
			return 0, errJSONSyntax
		}
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, errJSONSyntax
		}
	}
	return r, nil
}
