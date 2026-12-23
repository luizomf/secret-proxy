package app

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/store"
)

// runErr is run for its error alone.
func (f *addFixture) runErr(t *testing.T, input string, tty bool, args ...string) error {
	t.Helper()
	_, _, _, err := f.run(t, input, tty, args...) //nolint:dogsled // run's other results are what other tests read; this helper is the one place that drops them
	return err
}

// Fresh-user stumbles found in an audit, each answered where it happens.
func TestAddInputMessages(t *testing.T) {
	f := newAddFixture(t)

	// Piped, but empty: say so, not "cannot turn off terminal echo".
	err := f.runErr(t, "", false, "-host", "a.example.com", "EMPTY_KEY")
	if err == nil || !strings.Contains(err.Error(), "no value on stdin (it was empty)") {
		t.Errorf("empty stdin: %v", err)
	}

	// No hosts and no terminal: one line with the command that works.
	err = f.runErr(t, "abcdefghijklmnop0123", false, "NOHOST_KEY")
	var ue cli.UsageError
	if !errors.As(err, &ue) || strings.Contains(err.Error(), "usage:") ||
		!strings.Contains(err.Error(), `| secret-proxy add -host api.example.com NOHOST_KEY`) {
		t.Errorf("no hosts: %v", err)
	}

	// -prefix 'Bearer ': the scheme needs no prefix; the argument is never
	// quoted back.
	for _, p := range []string{"Bearer ", "bearer", "Token"} {
		_, _, _, err = f.run(t, "abcdefghijklmnop0123", false, "-host", "a.example.com", "-prefix", p, "PREFIX_KEY")
		if err == nil || !strings.Contains(err.Error(), `If you meant an auth scheme such as "Bearer ", leave -prefix out`) {
			t.Errorf("-prefix %q: %v", p, err)
		}
	}
	err = f.runErr(t, "abcdefghijklmnop0123", false, "-host", "a.example.com", "-prefix", "zz_", "PREFIX_KEY")
	if err == nil || strings.Contains(err.Error(), "auth scheme") {
		t.Errorf("-prefix zz_: %v", err)
	}
}

// A host that doesn't resolve is stored all the same, with a warning at
// the end of the output naming it and how to fix it. Wildcards and
// addresses aren't looked up, nor is a key-shaped host refused earlier.
func TestAddWarnsUnresolvedHost(t *testing.T) {
	f := newAddFixture(t)
	var asked []string
	var mu sync.Mutex
	var out, errOut bytes.Buffer
	err := runAdd(f.cfgPath, []string{"-host", "postman-ecoh.com,api.example.com,*.wild.example,10.0.0.5:8443", "TYPO_KEY"}, addEnv{
		in: bufio.NewReader(strings.NewReader("abcdefghijklmnop0123")), out: &out, err: &errOut, newStore: store.New,
		resolve: func(h string) error { // the lookups run together
			mu.Lock()
			asked = append(asked, h)
			mu.Unlock()
			switch h {
			case "postman-ecoh.com":
				return &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
			case "api.example.com": // offline: says nothing about the name
				return &net.DNSError{Err: "i/o timeout", Name: h, IsTimeout: true}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(errOut.String()), "\n")
	if last := lines[len(lines)-1]; !strings.HasPrefix(last, "warning: postman-ecoh.com doesn't resolve from here (a typo?)") ||
		!strings.Contains(last, `edit "hosts" of TYPO_KEY in `+f.cfgPath) || strings.Contains(last, "api.example.com") {
		t.Errorf("stderr:\n%s", errOut.String())
	}

	slices.Sort(asked)
	if strings.Join(asked, ",") != "api.example.com,postman-ecoh.com" {
		t.Errorf("looked up %q", asked)
	}

	// A key typed where the host goes is refused before any lookup.
	asked = nil
	err = runAdd(f.cfgPath, []string{"-host", "sk-proj-" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr.example.com", "KEYHOST_KEY"}, addEnv{
		in: bufio.NewReader(strings.NewReader("abcdefghijklmnop0123")), out: &out, err: &errOut, newStore: store.New,
		resolve: func(h string) error { asked = append(asked, h); return nil },
	})
	if err == nil || len(asked) > 0 {
		t.Errorf("key-shaped host: err %v, looked up %q", err, asked)
	}
}

// remove without a terminal keeps the value, says why and what a later
// add of the same name needs.
func TestRemoveNoTerminalSaysKept(t *testing.T) {
	f, s := manageFixture(t)
	if err := Remove(f.dir, f.cfgPath, []string{"NEW_KEY"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if out := s.out.String(); !strings.Contains(out, "not asked, stdin isn't a terminal: -delete-value deletes it") ||
		!strings.Contains(out, "Adding NEW_KEY again needs add -replace") {
		t.Errorf("output:\n%s", out)
	}
}

// isTerminal asks the kernel: /dev/null and a pipe aren't terminals; the
// controlling terminal, when the test has one, is.
func TestIsTerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(r) || isTerminal(mustOpen(t, os.DevNull)) {
		t.Error("a pipe or /dev/null taken for a terminal")
	}
	tty, err := os.Open("/dev/tty")
	if err != nil {
		t.Skip("no controlling terminal here")
	}
	defer tty.Close()
	if !isTerminal(tty) {
		t.Error("/dev/tty not taken for a terminal")
	}
}

// A value over maxValue is refused whole, never cut and stored:
// piped, typed (the prompt reads the overlong line to its end, so none of
// it spills into the shell) and for -sigv4's two lines. Nothing quotes it.
func TestAddRefusesOverlongValue(t *testing.T) {
	long := strings.Repeat("a", maxValue+1)
	for _, c := range []struct {
		name, input string
		tty         bool
		args        []string
	}{
		{"piped", long, false, []string{"-host", "a.example.com", "BIG_KEY"}},
		{"typed", long + "\n", true, []string{"-host", "a.example.com", "BIG_KEY"}},
		{
			"sigv4 piped", "AKIA" + "EXAMPLEKEYID0001\n" + long + "\n", false,
			[]string{"-host", "s3.amazonaws.com", "-sigv4", "BIG_SECRET", "-region", "us-east-1", "-service", "s3", "BIG_ID"},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newAddFixture(t)
			stdout, stderr, _, err := f.run(t, c.input, c.tty, c.args...)
			if !errors.Is(err, errValueTooLong) {
				t.Fatalf("err = %v, want errValueTooLong", err)
			}
			if strings.Contains(stdout+stderr+err.Error(), "aaaa") {
				t.Error("the value was quoted back")
			}
			f.unchanged(t)
		})
	}
	// Exactly maxValue still goes in.
	f := newAddFixture(t)
	if _, _, _, err := f.run(t, strings.Repeat("a", maxValue-1)+"Z", false, "-host", "a.example.com", "FULL_KEY"); err != nil {
		t.Fatalf("a value of maxValue bytes: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(f.storeDir, "FULL_KEY")); err != nil || len(b) != maxValue {
		t.Errorf("stored %d bytes (%v), want %d", len(b), err, maxValue)
	}
}

// The prompt's own line reading: erase keys, ^U, ^D, and the rest of the
// input left for the next read.
func TestReadPromptLine(t *testing.T) {
	for _, c := range []struct{ in, want, rest string }{
		{"value\n", "value", ""},
		{"value\r", "value", ""},
		{"vxx\x7f\x7falue\n", "value", ""},
		{"vá\x08alue\n", "value", ""},
		{"junk\x15value\n", "value", ""},
		{"value\x04", "value", ""},
		{"value", "value", ""},
		{"first\nsecond\n", "first", "second\n"},
		{"\x7f\x7fvalue\n", "value", ""},
	} {
		r := bufio.NewReader(strings.NewReader(c.in))
		got, err := readPromptLine(r)
		rest, _ := io.ReadAll(r)
		if err != nil || got != c.want || string(rest) != c.rest {
			t.Errorf("%q: got %q, %v, rest %q; want %q, rest %q", c.in, got, err, rest, c.want, c.rest)
		}
	}
	r := bufio.NewReader(strings.NewReader(strings.Repeat("k", 3*maxValue) + "\nnext\n"))
	if _, err := readPromptLine(r); !errors.Is(err, errValueTooLong) {
		t.Errorf("overlong line: %v", err)
	}
	if rest, _ := io.ReadAll(r); string(rest) != "next\n" {
		t.Errorf("after an overlong line, %d bytes left; want the next line only", len(rest))
	}
}

// The real prompt on a real terminal: a value past the kernel's line
// cap (4095 bytes on Linux, 1024 on macOS) is stored whole, an overlong
// one or a multi-line paste is refused, nothing is echoed, and echo and
// canonical mode are back on afterwards. The fake terminals of the other
// tests can't show any of that.
func TestPromptOnRealTerminal(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("stty and a pty: macOS and Linux")
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3 to drive the pty")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "secret-proxy")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/luizomf/secret-proxy/cmd/secret-proxy").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	store := filepath.Join(dir, "store")
	cfg := filepath.Join(dir, "config.json")
	must(t, os.WriteFile(cfg, []byte(`{"store": "dir:`+store+`", "no_proxy": [], "secrets": [
  {"name": "TYPED_KEY", "placeholder": "ty-proxymanagedTYPEDKEY00000000", "hosts": ["api.example.com"], "headers": ["authorization"]}
]}`), 0o600))
	echoOff := regexp.MustCompile(`(^|\s)-(echo|icanon)(\s|$)`)
	for _, c := range []struct {
		name, paste string
		stored      int // bytes stored; 0: refused
		says        string
	}{
		{"past the line cap", strings.Repeat("k", 4999) + "Z\r", 5000, "exit=0"},
		{"over maxValue", strings.Repeat("k", maxValue+10) + "\r", 0, "over 64 KiB"},
		{"two lines", "kkkkkkkkkkkkkkkkkkkkZ\rsecond-line\r", 0, "more than one line"},
	} {
		t.Run(c.name, func(t *testing.T) {
			os.RemoveAll(store)
			paste := filepath.Join(dir, "paste")
			must(t, os.WriteFile(paste, []byte(c.paste), 0o600))
			out, err := exec.Command(py, "-I", "testdata/pty/type.py", bin, cfg, "TYPED_KEY", paste).CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			b, _ := os.ReadFile(filepath.Join(store, "TYPED_KEY"))
			if len(b) != c.stored || !strings.Contains(string(out), c.says) {
				t.Errorf("stored %d bytes, want %d; output:\n%.2000s", len(b), c.stored, out)
			}
			if strings.Contains(string(out), "kkkk") || strings.Contains(string(out), "second-line") {
				t.Error("the value showed on the terminal")
			}
			_, sttyOut, _ := strings.Cut(string(out), "exit=")
			if sttyOut == "" || echoOff.MatchString(sttyOut) || !strings.Contains(sttyOut, "time = 3") {
				t.Errorf("terminal not restored:\n%s", sttyOut)
			}
		})
	}
}

// A multi-line paste at a prompt that takes one line is refused whole, and
// what came after the first line is discarded, not left for the shell. A
// CRLF paste's blank line is fine.
func TestPromptRefusesMoreLines(t *testing.T) {
	noEcho := func(bool) error { return nil }
	in := bufio.NewReader(strings.NewReader("abcdefghij0123456789\nsecond line\n"))
	if _, err := readValue("X", in, true, noEcho); !errors.Is(err, errMoreLines) || in.Buffered() != 0 {
		t.Errorf("two lines: %v, %d bytes left", err, in.Buffered())
	}
	if v, err := readValue("X", bufio.NewReader(strings.NewReader("abcdefghij0123456789\n\n")), true, noEcho); err != nil || v != "abcdefghij0123456789" {
		t.Errorf("a CRLF paste: %q, %v", v, err)
	}
	f := newAddFixture(t)
	err := runAdd(f.cfgPath, []string{"-host", "a.example.com", "PASTED_KEY"}, addEnv{
		in: bufio.NewReader(strings.NewReader("abcdefghij0123456789\nsecond line\n")), tty: true, echo: noEcho,
		out: io.Discard, err: io.Discard, newStore: store.New, resolve: func(string) error { return nil },
	})
	if !errors.Is(err, errMoreLines) {
		t.Errorf("add: %v", err)
	}
	f.unchanged(t)
}
