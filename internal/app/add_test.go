package app

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

// Made-up key shapes, none of them real, each written in two pieces: whole
// in the source, GitHub's push protection could take one for a live token and
// refuse the push (just check refuses them too). known: the vendor tag kept
// without asking; guess: the start only ever offered on a terminal.
var addValues = []struct{ v, known, guess string }{
	{"tvly-dev-Q7wErT5yUi9oPa3sDf1gHjKlZx", "tvly-dev-", "tvly-"},
	{"tvly-Q7wErT5yUi9oPa3sDf1gHjKlZxCv", "tvly-", "tvly-"},
	{"hf_" + "QwErTyUiOpAsDfGhJkLzXcVbNm123456", "hf_", "hf_"},
	{"ctx7sk-1b2c3d4e-5f60-4a1b-9c2d-3e4f5a6b7c8d", "ctx7sk-", ""},
	{"ghp_" + "Zq9Wv8Xu7Ts6Rp5On4Ml3Kj2Ih1Gf0EdCbA9", "ghp_", "ghp_"},
	{"github_pat_" + "11ABCDEFG0123_HhIiJjKkLlMmNnOoPpQqRr", "github_pat_", "github_"},
	{"sk-proj-" + "Ab3_Cd4-Ef5Gh6Ij7Kl8Mn9Op0Qr", "sk-proj-", "sk-"},
	{"sk-ant-api03-" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1", "sk-ant-api03-", "sk-"},
	{"sk-Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp", "sk-", "sk-"},
	{"xoxb-" + "1234567890-0987654321-AbCdEfGhIjKlMn", "xoxb-", "xoxb-"},
	{"glpat-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7", "glpat-", "glpat-"},
	// No vendor tag: nothing kept without asking.
	{"qwer-tyui-opas-dfgh-jklz-xcvb", "", "qwer-"},       // random, dashed
	{"horse-battery-staple-correct-zebra", "", "horse-"}, // passphrase
	{"user_p4ssw0rdQwErTyUiOpAs", "", "user_"},           // password-ish
	{"550e8400-e29b-41d4-a716-446655440000", "", ""},     // UUID
	{"deadbeef_0123456789abcdef0123456789", "", ""},      // hex, a-f start
	{"face-0123456789abcdef0123456789abcd", "", ""},      // hex word, a-f only
	{"aB3_xYz9-QwErTyUiOpAsDfGhJk", "", ""},              // base64url, mixed case
	{"x_QwErTyUiOpAsDfGhJkLzXcVbNm", "", ""},             // one letter
	{"abcdefgh-QwErTyUiOpAsDfGhJkLzXc", "", ""},          // segment too long
	{"AKIA" + "QWERTYZXCVB7ASDFGHJKLP", "", ""},          // no separator
	{"0123456789012345678901234567", "", ""},             // digits only
	{"Zq9Wv8Xu7Ts6Rp5On4Ml3Kj2Ih1Gf0EdCbA", "", ""},      // plain random
	{"hf_ab", "", ""}, // too short: at most half of a value is kept
}

func TestPrefixes(t *testing.T) {
	for _, tt := range addValues {
		if got := knownPrefix(tt.v); got != tt.known {
			t.Errorf("knownPrefix(%q) = %q, want %q", tt.v, got, tt.known)
		}
		if got := guessPrefix(tt.v); got != tt.guess {
			t.Errorf("guessPrefix(%q) = %q, want %q", tt.v, got, tt.guess)
		}
	}
}

// classOf names a character's class: what a placeholder may mirror.
func classOf(r rune) string {
	switch {
	case r >= 'a' && r <= 'z':
		return "lower"
	case r >= 'A' && r <= 'Z':
		return "upper"
	case r >= '0' && r <= '9':
		return "digit"
	}
	return "other"
}

func TestPlaceholderShape(t *testing.T) {
	for _, tt := range addValues {
		v, p := tt.v, tt.known
		ph := makePlaceholder("EXAMPLE_API_KEY", p, shapeOf(v[len(p):]))
		if !strings.HasPrefix(ph, p) || !strings.Contains(strings.ToLower(ph), placeholderMark) {
			t.Errorf("%q -> %q: want prefix %q and the mark", v, ph, p)
		}
		if want := max(len(v), len(p)+len(placeholderMark)+2, 16); len(ph) != want {
			t.Errorf("%q -> %q: length %d, want %d", v, ph, len(ph), want)
		}
		if err := (&Config{Secrets: []Secret{{Name: "A", Placeholder: ph, Hosts: []string{"a.example"}, Headers: []string{"Authorization"}}}}).validate(); err != nil {
			t.Errorf("%q -> %q: %v", v, ph, err)
		}
		// Every class in the placeholder's body occurs in the value's body,
		// except the letters of the mark when the value has none.
		classes := map[string]bool{}
		for _, r := range v[len(p):] {
			classes[classOf(r)] = true
		}
		for _, r := range ph[len(p):] {
			if c := classOf(r); !classes[c] && !(c == "lower" && !classes["lower"] && !classes["upper"]) {
				t.Errorf("%q -> %q: %q is %s, not in the value", v, ph, r, c)
				break
			}
		}
		noLeak(t, ph, ph, v, p)
	}
}

// The placeholder depends on the value's shape only: two different values
// of the same shape give the same one. Deterministic on purpose: nothing
// random to test around, and adding a key again gives the same placeholder.
func TestPlaceholderIgnoresValueContent(t *testing.T) {
	pairs := [][2]string{
		{"hf_" + "QwErTyUiOpAsDfGhJkLzXcVbNm123456", "hf_" + "MnBvCxZlKjHgFdSaPoIuYtReWq987654"},
		{"ctx7sk-1b2c3d4e-5f60-4a1b-9c2d-3e4f5a6b7c8d", "ctx7sk-9f8e7d6c-5b4a-3f2e-1d0c-9b8a7f6e5d4c"},
	}
	for _, pr := range pairs {
		a, b := pr[0], pr[1]
		pa, pb := knownPrefix(a), knownPrefix(b)
		if pa != pb {
			t.Fatalf("prefixes differ: %q %q", pa, pb)
		}
		x := makePlaceholder("K", pa, shapeOf(a[len(pa):]))
		y := makePlaceholder("K", pb, shapeOf(b[len(pb):]))
		if x != y {
			t.Errorf("same shape, different placeholders: %q %q", x, y)
		}
	}
	if makePlaceholder("A_KEY", "hf_", shape{n: 30, lower: true}) == makePlaceholder("B_KEY", "hf_", shape{n: 30, lower: true}) {
		t.Error("different names, same placeholder")
	}
}

// Names that truncate alike get distinct placeholders, not an error.
func TestPlaceholderCollisionsVary(t *testing.T) {
	cases := []struct{ a, b, va, vb string }{
		{"CLOUDFLARE_API_TOKEN", "CLOUDFLARE_API_KEY", "Qw9ErTy8UiOp7AsDf6GhJk5L", "Zx1CvBn2MqWe3RtYu4IoPa5S"},
		{"KEY_1", "KEY_2", "QwErTyUiOpAsDfGhJkLzXcVb", "MnBvCxZlKjHgFdSaPoIuYtRe"},
	}
	for _, c := range cases {
		f := newAddFixture(t)
		if _, _, _, err := f.run(t, c.va, false, "-host", "a.example", c.a); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := f.run(t, c.vb, false, "-host", "b.example", c.b); err != nil {
			t.Fatalf("%s after %s: %v", c.b, c.a, err)
		}
		cfg, err := loadConfig(f.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		pa, pb := cfg.secret(c.a).Placeholder, cfg.secret(c.b).Placeholder
		if len(pb) != len(c.vb) || !strings.Contains(pb, placeholderMark) {
			t.Errorf("%s: %q", c.b, pb)
		}
		noLeak(t, "placeholder", pa+pb, c.va, "")
		noLeak(t, "placeholder", pa+pb, c.vb, "")
	}
}

// addFixture is a temp state dir with a dir: store and one existing
// secret whose fields are written the way a person would (no port, lower
// case header, explicit empty no_proxy).
type addFixture struct {
	dir, cfgPath, storeDir string
	before                 []byte
	resolve                func(host string) error // nil: no lookups
}

func newAddFixture(t *testing.T) *addFixture {
	t.Helper()
	f := &addFixture{dir: t.TempDir()}
	f.storeDir = filepath.Join(f.dir, "store")
	f.cfgPath = filepath.Join(f.dir, "config.json")
	f.before = []byte(`{"store": "dir:` + f.storeDir + `", "no_proxy": [], "secrets": [
  {"name": "OLD_KEY", "placeholder": "old-proxymanagedOLDKEY0000", "hosts": ["api.old.example"], "headers": ["authorization"]}
]}`)
	if err := os.WriteFile(f.cfgPath, f.before, 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

// run calls runAdd with input on a non-terminal stdin, or on a fake
// terminal when tty.
func (f *addFixture) run(t *testing.T, input string, tty bool, args ...string) (stdout, stderr string, echo []bool, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	var src io.Reader = strings.NewReader(input)
	if tty {
		src = &typedLines{rest: input}
	}
	err = runAdd(f.cfgPath, args, addEnv{
		in: bufio.NewReader(src), tty: tty,
		echo: func(on bool) error { echo = append(echo, on); return nil },
		out:  &out, err: &errOut, newStore: store.New, resolve: f.resolve,
	})
	return out.String(), errOut.String(), echo, err
}

// typedLines hands its input over a line per read, as a person types it
// at a terminal (a paste comes in one read).
type typedLines struct{ rest string }

func (r *typedLines) Read(p []byte) (int, error) {
	if r.rest == "" {
		return 0, io.EOF
	}
	line := r.rest
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i+1]
	}
	n := copy(p, line)
	r.rest = r.rest[n:]
	return n, nil
}

// unchanged fails unless the config and store are as the fixture left them.
func (f *addFixture) unchanged(t *testing.T) {
	t.Helper()
	if b, _ := os.ReadFile(f.cfgPath); !bytes.Equal(b, f.before) {
		t.Errorf("config changed:\n%s", b)
	}
	if _, err := os.Stat(f.storeDir); !errors.Is(err, os.ErrNotExist) {
		t.Error("something was stored")
	}
}

// tempRandom matches the random digits t.TempDir puts at the end of the
// directory it makes right under the temp dir (also as /private/var on
// macOS): TestName3581255700/. Only those digits are masked; the rest
// of the path, and anything glued to it, stays checked.
var tempRandom = func() *regexp.Regexp {
	dirs := []string{regexp.QuoteMeta(filepath.Clean(os.TempDir()))}
	if r, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		dirs = append(dirs, regexp.QuoteMeta(filepath.Clean(r)))
	}
	return regexp.MustCompile(`((?:` + strings.Join(dirs, "|") + `)/[^/\s"']*?)[0-9]+/`)
}()

// noLeak fails if any 4-character run of value past the prefix the test
// expects to be kept shows in s (runs of '0' aside: that is padding).
func noLeak(t *testing.T, where, s, value, kept string) {
	t.Helper()
	if w := leakIn(s, value, kept); w != "" {
		t.Errorf("%s holds %q from the value", where, w)
	}
}

// leakIn is noLeak's check: the first 4-character run of value past kept
// that shows in s, or "".
func leakIn(s, value, kept string) string {
	body := value[len(kept):]
	// t.TempDir's random digits go first: they hold any four digits now
	// and then (a value ending 123456 once "leaked" through a printed
	// config path).
	s = tempRandom.ReplaceAllString(s, "${1}RAND/")
	for i := 0; i+4 <= len(body); i++ {
		if w := body[i : i+4]; strings.Contains(s, w) && strings.Trim(w, "0") != "" {
			return w
		}
	}
	return ""
}

func TestAddWritesConfigAndStore(t *testing.T) {
	f := newAddFixture(t)
	const v = "tvly-dev-Q7wErT5yUi9oPa3sDf1gHjKlZx"
	stdout, stderr, _, err := f.run(t, v+"\n", false, "-host", "api.example.com,*.cdn.example.com", "EXAMPLE_API_KEY", "-check", "https://api.example.com/v1/me")
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	noLeak(t, "stdout", stdout, v, "tvly-dev-")
	noLeak(t, "stderr", stderr, v, "tvly-dev-")
	noLeak(t, "config", string(b), v, "tvly-dev-")
	if got, _ := (store.DirStore{Dir: f.storeDir}).Get("EXAMPLE_API_KEY"); got != v {
		t.Error("value not stored")
	}
	if fi, _ := os.Stat(f.cfgPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("config mode %v, want 0600", fi.Mode().Perm())
	}
	if tmp, _ := filepath.Glob(filepath.Join(f.dir, ".tmp-*")); len(tmp) > 0 {
		t.Errorf("temp files left: %v", tmp)
	}
	if !strings.Contains(stderr, "*.cdn.example.com sends the key to every subdomain") {
		t.Errorf("no wildcard note:\n%s", stderr)
	}

	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.secret("EXAMPLE_API_KEY")
	if s == nil || !strings.HasPrefix(s.Placeholder, "tvly-dev-proxymanaged") || len(s.Placeholder) != len(v) ||
		s.Headers[0] != "Authorization" || s.CheckURL != "https://api.example.com/v1/me" ||
		!s.boundTo("api.example.com", "443") || !s.boundTo("x.cdn.example.com", "443") {
		t.Errorf("new entry: %+v", s)
	}
	if !strings.Contains(stdout, s.Placeholder) || !strings.Contains(stdout, "secret-proxy check EXAMPLE_API_KEY") ||
		!strings.Contains(stdout, "Restart programs") || !strings.Contains(stdout, "secret-proxy env") {
		t.Errorf("next steps missing:\n%s", stdout)
	}

	// The existing entry and top-level fields come back as written.
	old, _ := decodeConfig(f.before)
	now, _ := decodeConfig(b)
	if !reflect.DeepEqual(now.Secrets[0], old.Secrets[0]) || now.NoProxy == nil || len(now.NoProxy) != 0 || now.Listen != "" {
		t.Errorf("existing fields changed: %+v", now)
	}
}

// Without a terminal only a known vendor tag is kept: a start that merely
// looks like one may be part of a random key or a passphrase.
func TestAddPipedKeepsNoGuessedPrefix(t *testing.T) {
	for _, tt := range addValues {
		if tt.guess == "" || tt.known != "" {
			continue
		}
		f := newAddFixture(t)
		stdout, stderr, _, err := f.run(t, tt.v, false, "-host", "a.example", "SOME_KEY")
		if err != nil {
			t.Fatalf("%q: %v", tt.v, err)
		}
		b, _ := os.ReadFile(f.cfgPath)
		noLeak(t, "config", string(b), tt.v, "")
		noLeak(t, "output", stdout+stderr, tt.v, "")
	}
}

func TestAddInteractive(t *testing.T) {
	f := newAddFixture(t)
	const v = "hf_" + "QwErTyUiOpAsDfGhJkLzXcVbNm123456"
	// A URL where a host goes is refused and asked again.
	input := "https://api.example.com/v1\napi.example.com\n\nhttps://api.example.com/whoami\n" + v + "\n\n"
	stdout, stderr, echo, err := f.run(t, input, true, "HF_TOKEN")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if fmt.Sprint(echo) != "[false true]" {
		t.Errorf("echo calls %v: the value must be read with echo off", echo)
	}
	if !strings.Contains(stderr, "give the host only") || !strings.Contains(stderr, `Keep "hf_"`) {
		t.Errorf("prompts:\n%s", stderr)
	}
	noLeak(t, "stdout", stdout, v, "hf_")
	noLeak(t, "stderr", stderr, v, "hf_")
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.secret("HF_TOKEN"); s == nil || !strings.HasPrefix(s.Placeholder, "hf_proxymanagedHFTOKEN") || s.Headers[0] != "Authorization" {
		t.Errorf("entry: %+v", s)
	}

	// Answering no to the prefix keeps none of the value.
	f = newAddFixture(t)
	if _, _, _, err := f.run(t, "api.example.com\nX-Api-Key\n\n"+v+"\nn\n", true, "HF_TOKEN"); err != nil {
		t.Fatal(err)
	}
	cfg, _ = loadConfig(f.cfgPath)
	if s := cfg.secret("HF_TOKEN"); s == nil || !strings.HasPrefix(s.Placeholder, placeholderMark) || s.Headers[0] != "X-Api-Key" {
		t.Errorf("entry: %+v", s)
	}

	// A guessed start is offered with default no; only "y" keeps it.
	const g = "acme_QwErTyUiOpAsDfGhJkLzXc"
	for answer, want := range map[string]string{"": placeholderMark, "y": "acme_" + placeholderMark} {
		f = newAddFixture(t)
		_, stderr, _, err := f.run(t, "api.example.com\n\n\n"+g+"\n"+answer+"\n", true, "ACME_KEY")
		if err != nil {
			t.Fatal(err)
		}
		cfg, _ = loadConfig(f.cfgPath)
		if s := cfg.secret("ACME_KEY"); s == nil || !strings.HasPrefix(s.Placeholder, want) || !strings.Contains(stderr, "[y/N]") {
			t.Errorf("answer %q: entry %+v\n%s", answer, s, stderr)
		}
	}
}

func TestAddRefusals(t *testing.T) {
	const v = "sk-proj-" + "Ab3_Cd4-Ef5Gh6Ij7Kl8Mn9Op0Qr"
	tests := []struct {
		name    string
		input   string
		args    []string
		wantErr string
	}{
		{"duplicate", v, []string{"-host", "api.example.com", "OLD_KEY"}, "already in"},
		{"url as host", v, []string{"-host", "https://api.example.com/v1", "K"}, "host only"},
		{"path in host", v, []string{"-host", "api.example.com/v1", "K"}, "bad host"},
		{"space in host", v, []string{"-host", "api example.com", "K"}, "bad host"},
		{"bare wildcard", v, []string{"-host", "*.com", "K"}, "bad host"},
		{"bad port", v, []string{"-host", "api.example.com:99999", "K"}, "bad port"},
		{"space in header", v, []string{"-host", "a.example", "-header", "X Api", "K"}, "bad header"},
		{"colon in header", v, []string{"-host", "a.example", "-header", "X-Api:", "K"}, "bad header"},
		{"check off the hosts", v, []string{"-host", "a.example", "-check", "https://b.example/me", "K"}, "not on the hosts"},
		{"check over http", v, []string{"-host", "a.example", "-check", "http://a.example/me", "K"}, "https"},
		{"no hosts without a terminal", v, []string{"K"}, "add -host HOST to this same command"},
		{"empty value", "", []string{"-host", "a.example", "K"}, "empty"},
		{"placeholder as value", "old-proxymanagedOLDKEY0000", []string{"-host", "a.example", "K"}, "placeholder"},
		{"placeholder in capitals", "PROXYMANAGEDQWERTYUIOP", []string{"-host", "a.example", "K"}, "placeholder"},
		{"bearer pasted", "Bearer " + v, []string{"-host", "a.example", "K"}, "paste only the key"},
		{"quoted value", `"` + v + `"`, []string{"-host", "a.example", "K"}, "paste only the key"},
		{"prefix not the start", v, []string{"-host", "a.example", "-prefix", "sk-x", "K"}, "-prefix"},
		{"prefix too long", v, []string{"-host", "a.example", "-prefix", v[:20], "K"}, "-prefix"},
		{"prefix not at a separator", v, []string{"-host", "a.example", "-prefix", "sk-pr", "K"}, "nothing stored"},
		{"value as argument", v, []string{"-host", "a.example", "K", v}, "never an argument"},
		{"value looks like a flag", v, []string{"-host", "a.example", "K", "-" + v}, "unknown flag"},
		{"value as name", v, []string{"-host", "a.example", v}, "bad NAME"},
		{"identifier-shaped value as name", v, []string{"-host", "a.example", "hf_" + "QwErTyUiOpAsDf"}, "bad NAME"},
		{"reserved name", v, []string{"-host", "a.example", "PATH"}, "pick another"},
		{"name env sets", v, []string{"-host", "a.example", "HTTPS_PROXY"}, "pick another"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newAddFixture(t)
			stdout, stderr, _, err := f.run(t, tt.input, false, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if len(tt.input) > 12 {
				noLeak(t, "error", err.Error(), tt.input, "sk-proj-")
				noLeak(t, "output", stdout+stderr, tt.input, "sk-proj-")
			}
			if strings.Contains(err.Error(), "QwErTyUiOpAsDf") {
				t.Error("the NAME argument is quoted back")
			}
			f.unchanged(t)
		})
	}
}

func TestAddHelp(t *testing.T) {
	f := newAddFixture(t)
	stdout, _, _, err := f.run(t, "", false, "-h")
	if err != nil || !strings.Contains(stdout, "-host HOST") || !strings.Contains(stdout, "secret-proxy set NAME") {
		t.Errorf("err=%v\n%s", err, stdout)
	}
	f.unchanged(t)
}

// A value already in the store (the Keychain's -U would overwrite it
// silently) needs -replace, or a yes on a terminal.
func TestAddKeepsStoredValue(t *testing.T) {
	const v = "hf_" + "QwErTyUiOpAsDfGhJkLzXcVbNm123456"
	f := newAddFixture(t)
	must(t, (store.DirStore{Dir: f.storeDir}).Set("HF_TOKEN", "hf_"+"OldOldOldOldOldOldOld"))
	if _, _, _, err := f.run(t, v, false, "-host", "a.example", "HF_TOKEN"); err == nil || !strings.Contains(err.Error(), "-replace") {
		t.Fatalf("err = %v", err)
	}
	if got, _ := (store.DirStore{Dir: f.storeDir}).Get("HF_TOKEN"); got != "hf_"+"OldOldOldOldOldOldOld" {
		t.Error("stored value replaced")
	}
	if _, _, _, err := f.run(t, "a.example\n\n\nn\n", true, "HF_TOKEN"); err == nil {
		t.Error("a no on the terminal went ahead")
	}
	if _, _, _, err := f.run(t, v, false, "-host", "a.example", "-replace", "HF_TOKEN"); err != nil {
		t.Fatal(err)
	}
	if got, _ := (store.DirStore{Dir: f.storeDir}).Get("HF_TOKEN"); got != v {
		t.Error("-replace did not store")
	}
}

// A config is created only at the default path; a mistyped -config or a
// dangling symlink is refused, so nothing lands in a store by accident.
func TestAddConfigPath(t *testing.T) {
	dir := t.TempDir()
	fake := mapStore{}
	env := func(input string, mayCreate bool) (addEnv, *bytes.Buffer) {
		var errOut bytes.Buffer
		return addEnv{
			in: bufio.NewReader(strings.NewReader(input)), echo: func(bool) error { return nil },
			out: &bytes.Buffer{}, err: &errOut, mayCreate: mayCreate,
			newStore: func(string) (store.Store, error) { return fake, nil },
		}, &errOut
	}
	const v = "ghp_" + "Zq9Wv8Xu7Ts6Rp5On4Ml3Kj2Ih1Gf0EdCbA9"
	missing := filepath.Join(dir, "typo", "config.json")
	e, _ := env(v, false)
	if err := runAdd(missing, []string{"-host", "a.example", "GH_TOKEN"}, e); err == nil || !strings.Contains(err.Error(), "no config at") {
		t.Errorf("missing -config: %v", err)
	}
	dangling := filepath.Join(dir, "link.json")
	must(t, os.Symlink(filepath.Join(dir, "gone.json"), dangling))
	e, _ = env(v, true)
	if err := runAdd(dangling, []string{"-host", "a.example", "GH_TOKEN"}, e); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("dangling symlink: %v", err)
	}
	if len(fake) != 0 {
		t.Fatal("stored before refusing")
	}

	cfgPath := filepath.Join(dir, "state", "config.json")
	e, errOut := env(v, true)
	if err := runAdd(cfgPath, []string{"-host", "api.github.example", "GH_TOKEN"}, e); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "creating new config at") {
		t.Errorf("no notice:\n%s", errOut)
	}
	if fi, err := os.Stat(cfgPath); err != nil || fi.Mode().Perm() != 0o600 || fake["GH_TOKEN"] != v {
		t.Fatalf("config: %v %v", fi, err)
	}

	// A symlinked config stays a symlink: its target is written.
	target := filepath.Join(dir, "dotfiles.json")
	must(t, os.Rename(cfgPath, target))
	if err := os.Symlink(target, cfgPath); err != nil {
		t.Fatal(err)
	}
	e, _ = env("hf_"+"QwErTyUiOpAsDfGhJkLzXcVbNm123456", true)
	if err := runAdd(cfgPath, []string{"-host", "hf.example", "HF_TOKEN"}, e); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(cfgPath); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the symlink was replaced by a file")
	}
	if c, err := loadConfig(target); err != nil || len(c.Secrets) != 2 {
		t.Errorf("target: %v %v", c, err)
	}
}

// Only the real default location may get a fresh config, however it is
// spelled; a custom -state or -config with no file is refused.
func TestMayCreateConfig(t *testing.T) {
	if !MayCreateConfig(defaultConfig()) || !MayCreateConfig(DefaultState()+"/./config.json") {
		t.Error("default refused")
	}
	if MayCreateConfig(filepath.Join(t.TempDir(), "config.json")) || MayCreateConfig(DefaultState()+"/other.json") {
		t.Error("custom -state or -config may create a config")
	}
}

type mapStore map[string]string

func (m mapStore) Get(n string) (string, error) {
	if v, ok := m[n]; ok {
		return v, nil
	}
	return "", store.ErrNotFound
}
func (m mapStore) Set(n, v string) error { m[n] = v; return nil }
func (m mapStore) Delete(n string) error {
	if _, ok := m[n]; !ok {
		return store.ErrNotFound
	}
	delete(m, n)
	return nil
}

// editingStore edits the config while `add` stores the value, like
// another editor during the prompts.
type editingStore struct {
	mapStore
	path string
}

func (s editingStore) Set(n, v string) error {
	if err := os.WriteFile(s.path, []byte(`{"secrets": []}`), 0o600); err != nil {
		return err
	}
	return s.mapStore.Set(n, v)
}

func TestAddLostUpdate(t *testing.T) {
	f := newAddFixture(t)
	err := runAdd(f.cfgPath, []string{"-host", "a.example", "HF_TOKEN"}, addEnv{
		in: bufio.NewReader(strings.NewReader("hf_" + "QwErTyUiOpAsDfGhJkLzXcVbNm123456")), echo: func(bool) error { return nil },
		out: &bytes.Buffer{}, err: &bytes.Buffer{},
		newStore: func(string) (store.Store, error) { return editingStore{mapStore{}, f.cfgPath}, nil },
	})
	if err == nil || !strings.Contains(err.Error(), "changed while this command ran") || strings.Contains(err.Error(), "run add again") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(f.cfgPath); string(b) != `{"secrets": []}` {
		t.Errorf("the other edit was overwritten:\n%s", b)
	}
}

// Every variable `env` exports itself is reserved as a secret name.
func TestReservedNamesCoverOptInEnv(t *testing.T) {
	f := newAddFixture(t)
	env, err := optInEnv(f.dir, f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range env {
		if kv[0] != "OLD_KEY" && !reservedNames[kv[0]] {
			t.Errorf("%s is exported by env but not reserved", kv[0])
		}
	}
}

// `set` on a name the config lacks names both ways forward, and never
// quotes the argument back (it may be a key in the wrong place).
func TestSetUnknownNamePointsToAdd(t *testing.T) {
	f := newAddFixture(t)
	for _, arg := range []string{"R2_ACCESS_KEY_ID", "hf_" + "QwErTyUiOpAsDfGhJk", "sk-proj-" + "Ab3_Cd4-Ef5Gh6Ij7"} {
		err := Set("", f.cfgPath, []string{arg})
		if err == nil || !strings.Contains(err.Error(), "secret-proxy add NAME") || strings.Contains(err.Error(), arg) {
			t.Errorf("%s: err = %v", arg, err)
			continue
		}
		// The Keychain tip only where there is a Keychain.
		if tip := strings.Contains(err.Error(), "security add-generic-password"); tip != onMac {
			t.Errorf("%s: Keychain tip on macOS=%v: %v", arg, onMac, tip)
		}
	}
}

// The real binary, value on stdin: it never shows in the output, the
// config or anywhere in the state dir except the store's own file.
func TestAddBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("-short")
	}
	f := newAddFixture(t)
	bin := filepath.Join(t.TempDir(), "secret-proxy")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/luizomf/secret-proxy/cmd/secret-proxy").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	run := func(stdin string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	const v = "ctx7sk-1b2c3d4e-5f60-4a1b-9c2d-3e4f5a6b7c8d"
	out, err := run(v, "-state", f.dir, "-config", f.cfgPath, "add", "-host", "api.example.com", "EXAMPLE_API_KEY")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	noLeak(t, "output", out, v, "ctx7sk-")
	must(t, filepath.WalkDir(f.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == filepath.Join(f.storeDir, "EXAMPLE_API_KEY") {
			return err
		}
		b, _ := os.ReadFile(p)
		noLeak(t, p, string(b), v, "ctx7sk-")
		return nil
	}))
	var c Config
	b, _ := os.ReadFile(f.cfgPath)
	if err := json.Unmarshal(b, &c); err != nil || len(c.Secrets) != 2 {
		t.Errorf("config: %v %s", err, b)
	}

	// Help is complete and exits 0, top level and for add.
	for _, tc := range []struct{ args []string }{{[]string{"help"}}, {[]string{"-h"}}, {[]string{"add", "-h"}}} {
		out, err := run("", tc.args...)
		want := "add NAME"
		if tc.args[0] == "add" {
			want = "-host HOST"
		}
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("%v: %v\n%s", tc.args, err, out)
		}
	}
	if out, _ := run("", "help"); !strings.Contains(out, "secret-proxy check NAME") || !strings.Contains(out, "GUIDE.md") {
		t.Errorf("help lacks the 401/403 steps:\n%s", out)
	}
}

// N1: the guessed start of a key is described, never shown: it may be
// part of a random key. Whatever the answer, stderr holds none of it.
func TestAddGuessPromptShowsNoKey(t *testing.T) {
	var prompts string
	for _, tt := range addValues {
		if tt.guess == "" || tt.known != "" {
			continue
		}
		for _, answer := range []string{"", "y"} {
			f := newAddFixture(t)
			_, stderr, _, err := f.run(t, "a.example\n\n\n"+tt.v+"\n"+answer+"\n", true, "SOME_KEY")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(stderr, "like a vendor tag") {
				t.Errorf("%q: no prefix question:\n%s", tt.v, stderr)
			}
			noLeak(t, "stderr", stderr, tt.v, "")
			// Not even its length or separator: the prompts are the same
			// for every key.
			if prompts == "" {
				prompts = stderr
			} else if stderr != prompts {
				t.Errorf("%q: prompts differ from another key's:\n%s\n---\n%s", tt.v, stderr, prompts)
			}
		}
	}
}

// N2: only "not found" means nothing is stored. A store that can't tell
// (locked Keychain, timeout, systemd-creds outside its unit) stops add
// before anything is read or written.
func TestAddFailsClosedOnStoreErrors(t *testing.T) {
	f := newAddFixture(t)
	var out, errOut bytes.Buffer
	err := runAdd(f.cfgPath, []string{"-host", "a.example", "NEW_KEY"}, addEnv{
		in: bufio.NewReader(strings.NewReader(realVal)), echo: func(bool) error { return nil }, out: &out, err: &errOut,
		newStore: func(string) (store.Store, error) { return lockedStore{}, nil },
	})
	if err == nil || !strings.Contains(err.Error(), "can't tell whether the store") || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("err = %v", err)
	}
	f.unchanged(t)
	noValue(t, "add", err.Error()+out.String()+errOut.String())
}

func TestStoreNotFound(t *testing.T) {
	notFound := exec.Command("/bin/sh", "-c", "exit 44").Run()
	locked := exec.Command("/bin/sh", "-c", "exit 36").Run()
	if err := store.KeychainErr("K", notFound, ""); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("exit 44: %v", err)
	}
	if err := store.KeychainErr("K", locked, "User interaction is not allowed."); errors.Is(err, store.ErrNotFound) || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("exit 36: %v", err)
	}
	d := store.DirStore{Dir: t.TempDir()}
	if has, err := store.Stored(d, "K"); has || err != nil {
		t.Errorf("missing file: %v %v", has, err)
	}
	if err := d.Delete("K"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("delete missing: %v", err)
	}
	must(t, d.Set("K", "v"))
	if has, err := store.Stored(d, "K"); !has || err != nil {
		t.Errorf("stored file: %v %v", has, err)
	}
	if has, err := store.Stored(lockedStore{}, "K"); has || err == nil {
		t.Errorf("locked: %v %v", has, err)
	}
	// systemd-creds: the file decides, without decrypting it.
	cs := store.SystemdCredsStore{Dir: t.TempDir(), Decrypt: func(string, string) (string, error) { return "", errors.New("not here") }}
	if has, err := store.Stored(cs, "K"); has || err != nil {
		t.Errorf("no file: %v %v", has, err)
	}
	must(t, os.WriteFile(cs.File("K"), []byte("x"), 0o600))
	if has, err := store.Stored(cs, "K"); !has || err != nil {
		t.Errorf("file: %v %v", has, err)
	}
}

// A key pasted where a host goes is refused, never echoed and never
// written to the config; -host takes no host without a dot other than
// localhost and IPs (a dotless LAN name: TestAddHostLiteralDotless).
func TestAddHostShapedKey(t *testing.T) {
	for _, h := range []string{
		"sk-abc123def456ghi789jkl", "ghp_" + "0123456789abcdefghij0123456789abcd",
		"eyjhbgcioijiuzi1niis.eyjzdwiioiixmjm0nty3odkwiiwibmftzsi6.sflkxwrjsmekkf2qt4fwpmejf36pok6yjv",
	} {
		f := newAddFixture(t)
		_, stderr, _, err := f.run(t, realVal, false, "-host", h, "SOME_KEY")
		if err == nil || !strings.Contains(err.Error(), "looks like a key") || strings.Contains(err.Error()+stderr, h) {
			t.Errorf("%s: err = %v", h, err)
		}
		f.unchanged(t)
	}
	for _, h := range []string{"localhost:8443", "127.0.0.1:8443", "api.example.com", "ec2-3-120-45-67.compute.amazonaws.com"} {
		if err := checkHosts([]string{h}, nil); err != nil {
			t.Errorf("%s refused: %v", h, err)
		}
	}
}

// Key-shaped values in any argument are refused and never echoed or
// written: in -host (bare, in a URL, JWT-shaped), in -header, and inside
// -check.
func TestAddKeyShapedArgs(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
	ant := "sk-ant-api03-" + "AbCdEfGh1234IjKlMnOp5678QrStUvWx-yz_0123456789AbCd"
	live := "sk-live-AbC123dEf456GhI789jKl0"
	for _, args := range [][]string{
		{"-host", jwt},
		{"-host", ant},
		{"-host", "https://" + ant + "/v1"},
		{"-host", "https://" + live},
		{"-host", "api.example.com", "-header", live},
		{"-host", "api.example.com", "-check", "https://api.example.com/v1/me?key=" + live},
		{"-host", "api.example.com", "-check", "https://api.example.com/" + jwt},
		{"-host", "api.example.com", "-check", "https://api.example.com/me?k=deadbeef00aa"},
		{"-host", "api.example.com", "-check", "https://api.example.com/me#deadbeef00aa"},
	} {
		f := newAddFixture(t)
		stdout, stderr, _, err := f.run(t, realVal, false, append(args, "SOME_KEY")...)
		all := stdout + stderr
		if err != nil {
			all += err.Error()
		}
		if err == nil {
			t.Errorf("%v accepted", args)
		}
		for _, k := range []string{jwt, ant, live, "AbCdEfGh1234", "SflKxwRJ", "AbC123dEf", "deadbeef00aa"} {
			if strings.Contains(all, k) {
				t.Errorf("%v: output echoes the key:\n%s", args, all)
			}
		}
		f.unchanged(t)
	}
	for _, h := range []string{"X-Api-Key", "Authorization", "Ocp-Apim-Subscription-Key", "DD-API-KEY", "x-goog-api-key"} {
		if err := checkHeader(h); err != nil {
			t.Errorf("%s refused: %v", h, err)
		}
	}
	for _, u := range []string{"https://api.example.com/v1/me", "https://api.example.com/users/123e4567-e89b-12d3-a456-426614174000"} {
		if err := checkCheckURL(u, []string{"api.example.com"}); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	if err := checkHosts([]string{"my-load-balancer-1234567890.us-west-2.elb.amazonaws.com"}, nil); err != nil {
		t.Errorf("ELB host refused: %v", err)
	}
}

// N5: an all-capitals key where NAME goes is refused and not echoed;
// ordinary names pass.
func TestEnvNames(t *testing.T) {
	for _, n := range []string{"GH_TOKEN", "KEY_1", "OPENAI_API_KEY", "CONTEXT7_API_KEY", "TOKEN", "AWS_ACCESS_KEY_ID", "R2_KEY_2024"} {
		if !isEnvName(n) {
			t.Errorf("%s refused", n)
		}
	}
	for _, n := range []string{
		"AKIA" + "QWERTYZXCVB7ASDFGHJKLP", "AKIA" + "IOSFODNN7EXAMPLE", "QWERTYUIOPASDFGHJK", "ABC1234XYZ", "hf_QwErTy",
		"CANARY_AA11BB22CC33DD44", "MY_AKIA" + "IOSFODNN7EXAMPLE", "K_QWERTYUIOPASDFGHJKLZ", "SK_LIVE_ABCDEFGHIJKLMNOP",
	} {
		if isEnvName(n) {
			t.Errorf("%s accepted", n)
		}
		f := newAddFixture(t)
		_, _, _, err := f.run(t, realVal, false, "-host", "a.example", n)
		if err == nil || strings.Contains(err.Error(), n) {
			t.Errorf("%s: err = %v", n, err)
		}
		f.unchanged(t)
	}
}

// noLeak looks past temp paths, whose random names hold digits, and
// nowhere else.
func TestNoLeakSkipsTempPaths(t *testing.T) {
	const v = "sk-test-Zq123456"
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	// The random digits of t.TempDir are no leak, even when they hold a
	// run of the value.
	fake := strings.TrimRight(filepath.Dir(dir), "0123456789") + "1234567/" + filepath.Base(dir)
	if w := leakIn("wrote "+fake+"/config.json ok", v, "sk-test-"); w != "" {
		t.Errorf("random digits counted as a leak: %q", w)
	}
	// A value next to a path, or glued to it, still is.
	for _, s := range []string{
		"wrote " + p + " key Zq123456",
		"wrote " + p + "Zq12",
		"wrote " + filepath.Join(dir, "x3456", "config.json"),
	} {
		if leakIn(s, v, "sk-test-") == "" {
			t.Errorf("missed the leak in %q", s)
		}
	}
}

// add's location flags: without -header the key goes only where they
// say (no default Authorization); with it, both. A bad location stops
// add before anything is stored.
func TestAddLocations(t *testing.T) {
	const v = "tvly-dev-Q7wErT5yUi9oPa3sDf1gHjKlZx"
	f := newAddFixture(t)
	stdout, _, _, err := f.run(t, v+"\n", false, "-host", "api.example.com", "-query", "key", "-json", "/client_secret",
		"-form", "client_secret", "-path", "/bot{}/**", "-cookie", "session", "-scope", "/oauth/token", "EXAMPLE_API_KEY")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.secret("EXAMPLE_API_KEY")
	if s == nil || len(s.Headers) != 0 || fmt.Sprint(s.Query, s.JSON, s.Form, s.Path, s.Cookie, s.Scope) != "[key] [/client_secret] [client_secret] [/bot{}/**] [session] [/oauth/token]" {
		t.Fatalf("entry: %+v", s)
	}
	if !strings.Contains(stdout, "where:       query:key, path:/bot{}/**, json:/client_secret, form:client_secret, cookie:session, scope:/oauth/token") {
		t.Errorf("add output:\n%s", stdout)
	}
	b, _ := os.ReadFile(f.cfgPath)
	if bytes.Contains(b, []byte(`"headers": null`)) {
		t.Errorf("config writes a null header list:\n%s", b)
	}

	f = newAddFixture(t)
	if _, _, _, err := f.run(t, v+"\n", false, "-host", "api.example.com", "-header", "X-Api-Key", "-query", "key", "EXAMPLE_API_KEY"); err != nil {
		t.Fatal(err)
	}
	cfg, _ = loadConfig(f.cfgPath)
	if s := cfg.secret("EXAMPLE_API_KEY"); fmt.Sprint(s.Headers, s.Query) != "[X-Api-Key] [key]" {
		t.Errorf("entry: %+v", s)
	}

	f = newAddFixture(t)
	stdout, _, _, err = f.run(t, v+"\n", false, "-host", "api.example.com", "-websocket", "/access_token", "-websocket-every", "EXAMPLE_API_KEY")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ = loadConfig(f.cfgPath)
	if s := cfg.secret("EXAMPLE_API_KEY"); fmt.Sprint(s.WebSocket, s.WebSocketEvery) != "[/access_token] true" {
		t.Errorf("entry: %+v", s)
	}
	if !strings.Contains(stdout, "websocket:/access_token, websocket_every") {
		t.Errorf("add output:\n%s", stdout)
	}

	for _, bad := range [][]string{{"-path", "/no-hole"}, {"-json", "client_secret"}, {"-cookie", "a b"}, {"-query", "k", "-scope", "/a/{}"}, {"-query", "k", "-websocket-every"}} {
		f = newAddFixture(t)
		args := append(append([]string{"-host", "api.example.com"}, bad...), "EXAMPLE_API_KEY")
		if _, _, _, err := f.run(t, v+"\n", false, args...); err == nil {
			t.Errorf("%v: accepted", bad)
		}
		f.unchanged(t)
	}
}

// add -sigv4 stores the key id and the secret access key under two names
// and writes both entries, with no hand edit; -assume-role makes the pair
// long-term, for STS only.
func TestAddSigV4(t *testing.T) {
	const id, secret = "AKIA" + "QWERTYZXCVB7ASDF", "wJalrXUtnFEMIK7MDENGbPxRfiCYzz/QWERTY+asdf"
	f := newAddFixture(t)
	stdout, stderr, _, err := f.run(t, id+"\n"+secret+"\n", false, "-host", "s3.us-east-1.amazonaws.com,*.s3.us-east-1.amazonaws.com",
		"-sigv4", "AWS_SECRET_ACCESS_KEY", "-region", "us-east-1", "-service", "s3", "AWS_ACCESS_KEY_ID")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.cfgPath)
	for _, v := range []string{id, secret} {
		noLeak(t, "stdout", stdout, v, "")
		noLeak(t, "stderr", stderr, v, "")
		noLeak(t, "config", string(b), v, "")
	}
	st := store.DirStore{Dir: f.storeDir}
	if got, _ := st.Get("AWS_ACCESS_KEY_ID"); got != id {
		t.Error("key id not stored")
	}
	if got, _ := st.Get("AWS_SECRET_ACCESS_KEY"); got != secret {
		t.Error("secret not stored")
	}
	cfg, err := loadConfig(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	k, s := cfg.secret("AWS_ACCESS_KEY_ID"), cfg.secret("AWS_SECRET_ACCESS_KEY")
	if k == nil || s == nil || k.SigV4 == nil || *k.SigV4 != (SigV4{SecretKey: "AWS_SECRET_ACCESS_KEY", Region: "us-east-1", Service: "s3"}) ||
		len(k.Headers) != 0 || s.located() || !urlSafe(k.Placeholder) || len(k.Placeholder) != len(id) || len(s.Hosts) != 2 {
		t.Fatalf("entries: %+v %+v", k, s)
	}
	if !strings.Contains(stdout, s.Placeholder) || !strings.Contains(stdout, k.Placeholder) || !strings.Contains(stdout, "sigv4:AWS_SECRET_ACCESS_KEY") {
		t.Errorf("add output:\n%s", stdout)
	}

	// On a terminal: two hidden prompts.
	f = newAddFixture(t)
	_, _, echo, err := f.run(t, id+"\n"+secret+"\n", true, "-host", "r2.example.com", "-sigv4", "R2_SECRET", "R2_KEY_ID")
	if err != nil || fmt.Sprint(echo) != "[false true false true]" {
		t.Fatalf("err %v, echo %v", err, echo)
	}
	if v, _ := (store.DirStore{Dir: f.storeDir}).Get("R2_SECRET"); v != secret {
		t.Error("secret not stored from the second prompt")
	}

	// -assume-role: STS's endpoint defaults to the global one.
	f = newAddFixture(t)
	stdout, _, _, err = f.run(t, id+"\n"+secret+"\n", false, "-host", "s3.amazonaws.com", "-sigv4", "AWS_SECRET_ACCESS_KEY",
		"-assume-role", "arn:aws:iam::123456789012:role/agent", "AWS_ACCESS_KEY_ID")
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ = loadConfig(f.cfgPath)
	if ar := cfg.secret("AWS_ACCESS_KEY_ID").SigV4.AssumeRole; ar == nil || ar.URL != "https://sts.amazonaws.com/" || ar.RoleARN != "arn:aws:iam::123456789012:role/agent" {
		t.Errorf("assume_role: %+v", ar)
	}
	if !strings.Contains(stdout, "sends no session token") {
		t.Errorf("add output:\n%s", stdout)
	}

	for _, tc := range []struct {
		input string
		args  []string
	}{
		{id + "\n", nil}, // one line
		{id + "\n" + secret + "\nmore\n", nil},
		{id + "\n" + id + "\n", nil},
		{"wJalrXUtnFEMIK7MDENGbPxRfiCYzzQWERTYasdf\n" + id + "\n", nil}, // swapped, a secret without / or +
		{"AKIA/BAD+ID\n" + secret + "\n", nil},
		{id + "\n" + secret + "\n", []string{"-header", "X-Key"}},
		{id + "\n" + secret + "\n", []string{"-prefix", ""}},
		{id + "\n" + secret + "\n", []string{"-sts", "https://sts.example.com/"}},
		{id + "\n" + secret + "\n", []string{"-region", "US EAST"}},
	} {
		f = newAddFixture(t)
		args := append(append([]string{"-host", "s3.example.com", "-sigv4", "AWS_SECRET_ACCESS_KEY"}, tc.args...), "AWS_ACCESS_KEY_ID")
		if _, _, _, err := f.run(t, tc.input, false, args...); err == nil {
			t.Errorf("%q %v: accepted", tc.input, tc.args)
		}
		f.unchanged(t)
	}
	for _, args := range [][]string{
		{"-sigv4", "OLD_KEY"}, {"-sigv4", "AWS_ACCESS_KEY_ID"}, {"-sigv4", "lower"}, {"-region", "us-east-1"}, {"-assume-role", stsRole},
	} {
		f = newAddFixture(t)
		if _, _, _, err := f.run(t, id+"\n"+secret+"\n", false, append(append([]string{"-host", "s3.example.com"}, args...), "AWS_ACCESS_KEY_ID")...); err == nil {
			t.Errorf("%v: accepted", args)
		}
		f.unchanged(t)
	}
	// A key id longer than its secret (GCS HMAC keys): fine.
	f = newAddFixture(t)
	if _, _, _, err := f.run(t, "GOOG1E"+strings.Repeat("A1B2C3D4E5", 5)+"XYZ12\n"+secret+"\n", false, "-host", "storage.googleapis.com", "-sigv4", "GCS_SECRET", "GCS_ACCESS_ID"); err != nil {
		t.Errorf("long key id: %v", err)
	}
	// A bad entry is refused before any value is asked for.
	f = newAddFixture(t)
	if _, _, echo, err := f.run(t, id+"\n"+secret+"\n", true, "-host", "s3.example.com", "-sigv4", "AWS_SECRET_ACCESS_KEY", "-region", "US EAST", "AWS_ACCESS_KEY_ID"); err == nil || len(echo) > 0 {
		t.Errorf("err %v, prompts %v", err, echo)
	}
	// A secret name the store already holds: kept unless -replace.
	f = newAddFixture(t)
	if err := (store.DirStore{Dir: f.storeDir}).Set("AWS_SECRET_ACCESS_KEY", "earlier"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.run(t, id+"\n"+secret+"\n", false, "-host", "s3.example.com", "-sigv4", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID"); err == nil || !strings.Contains(err.Error(), "-replace") {
		t.Errorf("err %v", err)
	}
	if v, _ := (store.DirStore{Dir: f.storeDir}).Get("AWS_SECRET_ACCESS_KEY"); v != "earlier" {
		t.Error("stored value replaced")
	}
	if _, err := (store.DirStore{Dir: f.storeDir}).Get("AWS_ACCESS_KEY_ID"); err == nil {
		t.Error("key id stored")
	}
}

// The way add's refusal of a spaced value names: add with a stand-in,
// then set, which stores the value as given.
func TestSpacedValueThroughSet(t *testing.T) {
	const spaced = "correct horse battery staple"
	f := newAddFixture(t)
	if _, _, _, err := f.run(t, spaced, false, "-host", "a.example", "SOME_KEY"); err == nil {
		t.Fatal("add took a spaced value")
	}
	if _, _, _, err := f.run(t, "stand-in", false, "-host", "a.example", "SOME_KEY"); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(f.dir, "in")
	if err := os.WriteFile(in, []byte(spaced+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	was := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = was }()
	if err := Set("", f.cfgPath, []string{"SOME_KEY"}); err != nil {
		t.Fatal(err)
	}
	if v, err := (store.DirStore{Dir: f.storeDir}).Get("SOME_KEY"); err != nil || v != spaced {
		t.Errorf("set stored something else (err %v)", err)
	}
}
