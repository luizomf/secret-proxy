package relay

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	gripSign = "1111111111111111111111111111111111111111"
	gripDec  = "2222222222222222222222222222222222222222"
	gripNone = "3333333333333333333333333333333333333333"
)

// fakeGPGAgent speaks enough Assuan to stand in for gpg-agent; it
// records every line it gets. inquireOnSign makes PKSIGN ask for a
// passphrase first, as loopback mode would.
type fakeGPGAgent struct {
	mu            sync.Mutex
	lines         []string
	inquireOnSign bool
	failDecrypt   bool
}

func (f *fakeGPGAgent) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			br := bufio.NewReader(c)
			say := func(s ...string) { c.Write([]byte(strings.Join(s, "\n") + "\n")) }
			say("OK Pleased to meet you, process 1")
			for {
				l, err := readAssuanLine(br)
				if err != nil {
					return
				}
				f.mu.Lock()
				f.lines = append(f.lines, l)
				f.mu.Unlock()
				cmd, _, _ := strings.Cut(l, " ")
				switch cmd {
				case "GETINFO":
					say("D 2.5.0", "OK")
				case "HAVEKEY":
					if strings.HasPrefix(l, "HAVEKEY --list") {
						raw, _ := hex.DecodeString(gripSign + gripNone + gripDec)
						say("D "+assuanEscape(raw), "OK")
					} else {
						say("OK")
					}
				case "KEYINFO":
					say("S KEYINFO "+strings.Fields(l)[1]+" D - - - C - - -", "OK")
				case "PKSIGN":
					if f.inquireOnSign {
						say("INQUIRE PASSPHRASE")
						if a, _ := readAssuanLine(br); a != "CAN" {
							say("ERR 1 want CAN, got " + a)
							continue
						}
						say("ERR 67108963 Operation cancelled")
						continue
					}
					say("D (7:sig-val(5:eddsa(1:r1:\x00)(1:s1:y)))", "OK") // libassuan leaves NUL raw
				case "PKDECRYPT":
					say("S INQUIRE_MAXLEN 4096", "INQUIRE CIPHERTEXT")
					var got []string
					for {
						a, err := readAssuanLine(br)
						if err != nil {
							return
						}
						if a == "END" {
							break
						}
						got = append(got, a)
					}
					f.mu.Lock()
					f.lines = append(f.lines, got...)
					f.mu.Unlock()
					if f.failDecrypt {
						say("ERR 1 Line passed to IPC too long")
						continue
					}
					say("D (5:value3:key)", "OK")
				default:
					say("OK")
				}
			}
		}()
	}
}

func (f *fakeGPGAgent) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.lines)
}

func startGPGRelay(t *testing.T, f *fakeGPGAgent, sign, decrypt []string) (string, *syncBuffer, *gpgRelay) {
	t.Helper()
	dir := shortDir(t)
	upSock := filepath.Join(dir, "up")
	up, err := net.Listen("unix", upSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	go f.serve(up)
	sock := filepath.Join(dir, "relay")
	ln, err := ListenPrivateUnix(sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	log := &syncBuffer{}
	r := &gpgRelay{
		upstream: upSock, sign: map[string]bool{}, decrypt: map[string]bool{}, now: time.Now,
		log: &Log{Name: "vm1", W: log, Now: time.Now, PerMin: gpgOpsPerMin},
	}
	for _, g := range sign {
		r.sign[g] = true
	}
	for _, g := range decrypt {
		r.decrypt[g] = true
	}
	go func() { _ = r.serve(ln) }() // ends when ln closes
	return sock, log, r
}

// gpgClient is one Assuan connection to the relay.
type gpgClient struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

func dialGPG(t *testing.T, sock string) *gpgClient {
	t.Helper()
	c := dialRelay(t, sock)
	g := &gpgClient{t, c, bufio.NewReader(c)}
	if l := g.read(); !strings.HasPrefix(l, "OK") {
		t.Fatalf("greeting %q", l)
	}
	return g
}

func (g *gpgClient) read() string {
	g.t.Helper()
	g.c.SetDeadline(time.Now().Add(5 * time.Second))
	l, err := readAssuanLine(g.br)
	if err != nil {
		g.t.Fatalf("read: %v", err)
	}
	return l
}

// ask sends line and returns every answer line up to OK/ERR/INQUIRE.
func (g *gpgClient) ask(line string) []string {
	g.t.Helper()
	g.c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := g.c.Write([]byte(line + "\n")); err != nil {
		g.t.Fatal(err)
	}
	var out []string
	for {
		l := g.read()
		out = append(out, l)
		if l == "OK" || strings.HasPrefix(l, "OK ") || strings.HasPrefix(l, "ERR ") || strings.HasPrefix(l, "INQUIRE ") {
			return out
		}
	}
}

func last(s []string) string { return s[len(s)-1] }

func TestGPGRelaySign(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, log, _ := startGPGRelay(t, f, []string{gripSign}, []string{gripDec})
	g := dialGPG(t, sock)
	for _, l := range []string{
		"RESET", "GETINFO version", "OPTION allow-pinentry-notify", "OPTION agent-awareness=2.1.0",
		"OPTION ttyname=/dev/pts/0", "OPTION display=:0", "OPTION putenv GPG_TTY=/dev/pts/0", "HAVEKEY " + gripSign + " " + gripNone,
		"KEYINFO " + strings.ToLower(gripSign), "RESET", "sigkey  " + strings.ToLower(gripSign),
		"SETKEYDESC Please+enter+your+login+password", "SETHASH 10 " + strings.Repeat("ab", 64),
	} {
		if a := g.ask(l); !strings.HasPrefix(last(a), "OK") {
			t.Fatalf("%s: %q", l, a)
		}
	}
	if a := g.ask("PKSIGN"); len(a) != 2 || a[0] != "D (7:sig-val(5:eddsa(1:r1:\x00)(1:s1:y)))" {
		t.Fatalf("PKSIGN: %q", a)
	}
	want := []string{
		"RESET", "GETINFO version", "OPTION agent-awareness=2.1.0", "HAVEKEY " + gripSign,
		"KEYINFO " + gripSign, "RESET", "SIGKEY " + gripSign, "SETHASH 10 " + strings.Repeat("AB", 64), "PKSIGN",
	}
	if got := f.seen(); !slices.Equal(got, want) {
		t.Errorf("the agent saw\n%q\nwant\n%q", got, want)
	}
	if out := log.String(); !strings.Contains(out, `"relay":"vm1","event":"sign","key":"`+gripSign+`"`) {
		t.Errorf("no sign line:\n%s", out)
	}
}

func TestGPGRelayGrants(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, log, _ := startGPGRelay(t, f, []string{gripSign}, []string{gripDec})
	g := dialGPG(t, sock)
	steps := []struct{ line, want string }{
		{"PKSIGN", "ERR 67109115"},                    // no key set
		{"HAVEKEY " + gripNone, "ERR 67108881"},       // not granted: no such key
		{"KEYINFO " + gripNone, "ERR 67108881"},       //
		{"SIGKEY " + gripNone, "ERR 67108881"},        // never reaches the agent
		{"SIGKEY " + gripDec, "OK"},                   // granted, for decrypting only
		{"PKSIGN", "ERR 67109115"},                    // so no signature
		{"SIGKEY " + gripSign, "OK"},                  //
		{"PKDECRYPT", "ERR 67109115"},                 // a signing key doesn't decrypt
		{"SIGKEY " + gripNone, "ERR 67108881"},        // the agent still holds gripSign,
		{"PKSIGN", "ERR 67109115"},                    // but the relay forgot it: refused
		{"SIGKEY " + gripSign, "OK"},                  //
		{"RESET", "OK"},                               // a reset forgets it too
		{"PKSIGN", "ERR 67109115"},                    //
		{"SIGKEY " + gripSign + " x", "ERR 67109115"}, // one grip, nothing after
		{"PKSIGN --hash=sha1", "ERR 67109115"},        //
	}
	for _, s := range steps {
		if a := g.ask(s.line); !strings.HasPrefix(last(a), s.want) {
			t.Errorf("%s: %q, want %s", s.line, a, s.want)
		}
	}
	for _, l := range f.seen() {
		if strings.Contains(l, gripNone) || strings.HasPrefix(l, "PK") {
			t.Errorf("the agent saw %q", l)
		}
	}
	if out := log.String(); strings.Contains(out, `"event":"sign"`) || strings.Count(out, `"event":"refused"`) < 7 {
		t.Errorf("log:\n%s", out)
	}
}

func TestGPGRelayDecrypt(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, log, _ := startGPGRelay(t, f, nil, []string{gripDec})
	g := dialGPG(t, sock)
	g.ask("SETKEY " + gripDec)
	a := g.ask("PKDECRYPT --kem=PGP")
	if !slices.Equal(a, []string{"S INQUIRE_MAXLEN 4096", "INQUIRE CIPHERTEXT"}) {
		t.Fatalf("PKDECRYPT: %q", a)
	}
	g.c.Write([]byte("D (7:enc-val%0A\nD m\x00re\nEND\n"))
	if a := g.ask("NOP"); a[0] != "D (5:value3:key)" || last(a) != "OK" {
		// the answer to PKDECRYPT comes first, then NOP's own OK
		t.Fatalf("after END: %q", a)
	}
	if a := []string{g.read()}; a[0] != "OK" {
		t.Fatalf("NOP: %q", a)
	}
	seen := f.seen()
	if !slices.Contains(seen, "PKDECRYPT --kem=PGP") || !slices.Contains(seen, "D (7:enc-val%0A") || !slices.Contains(seen, "D m%00re") {
		t.Errorf("the agent saw %q", seen)
	}
	if !strings.Contains(log.String(), `"event":"decrypt","key":"`+gripDec+`"`) {
		t.Errorf("no decrypt line:\n%s", log)
	}
	// Data outside an inquiry is no command.
	for _, l := range []string{"D x", "END", "CAN"} {
		if a := g.ask(l); !strings.HasPrefix(last(a), "ERR 67109115") {
			t.Errorf("%s: %q", l, a)
		}
	}
}

func TestGPGRelayRefuses(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, _, _ := startGPGRelay(t, f, []string{gripSign}, []string{gripDec})
	g := dialGPG(t, sock)
	for _, l := range []string{
		"EXPORT_KEY " + gripSign, "IMPORT_KEY", "KEYWRAP_KEY --export", "GENKEY", "DELETE_KEY " + gripSign,
		"PASSWD " + gripSign, "PRESET_PASSPHRASE " + gripSign + " -1 41", "GET_PASSPHRASE x", "CLEAR_PASSPHRASE x",
		"SCD SERIALNO", "LEARN", "READKEY " + gripSign, "KEYTOCARD", "PUTVAL x", "GETVAL x", "UPDATESTARTUPTTY",
		"KILLAGENT", "RELOADAGENT", "GETINFO std_session_env", "GETINFO socket_name", "KEYINFO --list",
		"KEYINFO --ssh-list " + gripSign, "OPTION pinentry-mode=loopback", "OPTION pinentry-mode loopback", "OPTION --pinentry-mode=LOOPBACK", "OPTION pinentry-mode = loopback", "OPTION pretend-request-origin=local",
		"SETHASH --inquire", "SETHASH 10 xyz", "SETHASH 10 " + strings.Repeat("a", 300),
		"HAVEKEY --list=99999999", "PKDECRYPT --foo", "\x7f",
	} {
		if a := g.ask(l); !strings.HasPrefix(last(a), "ERR ") {
			t.Errorf("%q: %q, want ERR", l, a)
		}
	}
	if seen := f.seen(); len(seen) != 0 {
		t.Errorf("the agent saw %q", seen)
	}
}

// TestGPGRelayLongInquiry: a near-limit data line full of raw NULs (as
// libassuan sends them) reaches the agent whole, in lines within its
// limit once escaped. This was agent command injection, not only a
// failed decryption: inside an inquiry, gpg-agent fails an overlong line
// and reads its tail as its next command (KEYINFO --list, EXPORT_KEY...).
func TestGPGRelayLongInquiry(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, _, _ := startGPGRelay(t, f, nil, []string{gripDec})
	g := dialGPG(t, sock)
	g.ask("SETKEY " + gripDec)
	g.ask("PKDECRYPT")
	data := []byte(strings.Repeat("\x00ab", 330)) // 990 bytes, 330 NULs
	g.c.Write(append(append([]byte("D "), data...), "\nEND\n"...))
	if a := g.ask("NOP"); last(a) != "OK" {
		t.Fatalf("%q", a)
	}
	var got []byte
	for _, l := range f.seen() {
		if strings.HasPrefix(l, "D ") {
			if len(l)+1 > assuanMaxLine {
				t.Errorf("a %d-byte line to the agent", len(l)+1)
			}
			b, _ := assuanUnescape(l[2:])
			got = append(got, b...)
		}
	}
	if string(got) != string(data) {
		t.Errorf("the agent got %d bytes, want the %d sent", len(got), len(data))
	}
}

// TestGPGRelayInquiryErrorCloses: an inquiry the agent fails ends the
// session, so answers can never run a command behind; and no line over
// the agent's limit is ever written.
func TestGPGRelayInquiryErrorCloses(t *testing.T) {
	f := &fakeGPGAgent{failDecrypt: true}
	sock, _, _ := startGPGRelay(t, f, nil, []string{gripDec})
	g := dialGPG(t, sock)
	g.ask("SETKEY " + gripDec)
	g.ask("PKDECRYPT")
	g.c.Write([]byte("D x\nEND\n"))
	if l := g.read(); !strings.HasPrefix(l, "ERR 1 ") {
		t.Fatalf("got %q", l)
	}
	g.c.SetDeadline(time.Now().Add(5 * time.Second))
	if l, err := readAssuanLine(g.br); err == nil {
		t.Errorf("then %q, want the connection closed", l)
	}
	if agentLine(io.Discard, strings.Repeat("A", assuanMaxLine)) == nil || agentLine(io.Discard, "D a\nKILLAGENT") == nil {
		t.Error("agentLine wrote an overlong or broken line")
	}
}

func TestGPGRelayListFilter(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, _, _ := startGPGRelay(t, f, []string{gripSign}, []string{gripDec})
	g := dialGPG(t, sock)
	a := g.ask("HAVEKEY --list=1000")
	if len(a) != 2 || last(a) != "OK" {
		t.Fatalf("%q", a)
	}
	b, err := assuanUnescape(strings.TrimPrefix(a[0], "D "))
	if err != nil || strings.ToUpper(hex.EncodeToString(b)) != gripSign+gripDec {
		t.Errorf("listed %x, want the two granted grips only", b)
	}
}

func TestGPGRelayCancelsOtherInquiries(t *testing.T) {
	f := &fakeGPGAgent{inquireOnSign: true}
	sock, log, _ := startGPGRelay(t, f, []string{gripSign}, nil)
	g := dialGPG(t, sock)
	g.ask("SIGKEY " + gripSign)
	if a := g.ask("PKSIGN"); !slices.Equal(a, []string{"ERR 67108963 Operation cancelled"}) {
		t.Errorf("PKSIGN: %q (the inquiry must not reach the client)", a)
	}
	// The failure line follows the client's answer.
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(log.String(), `"event":"sign-failed"`) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if out := log.String(); !strings.Contains(out, `"event":"sign-failed"`) || !strings.Contains(out, "inquired") {
		t.Errorf("log:\n%s", out)
	}
}

func TestGPGRelayNoLogNoSignature(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, _, r := startGPGRelay(t, f, []string{gripSign}, nil)
	r.log.W = failWriter{}
	g := dialGPG(t, sock)
	g.ask("SIGKEY " + gripSign)
	if a := g.ask("PKSIGN"); !strings.HasPrefix(last(a), "ERR ") {
		t.Errorf("PKSIGN with the log failing: %q", a)
	}
	if slices.Contains(f.seen(), "PKSIGN") {
		t.Error("the agent signed with no log line")
	}
}

func TestGPGRelayRate(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, _, r := startGPGRelay(t, f, []string{gripSign}, nil)
	now := time.Now()
	r.log.Now = func() time.Time { return now }
	g := dialGPG(t, sock)
	g.ask("SIGKEY " + gripSign)
	for i := range gpgOpsPerMin + 1 {
		a := g.ask("PKSIGN")
		if ok := last(a) == "OK"; ok != (i < gpgOpsPerMin) {
			t.Fatalf("signature %d: %q", i+1, a)
		}
	}
}

func TestGPGRelayBadLines(t *testing.T) {
	f := &fakeGPGAgent{}
	sock, _, _ := startGPGRelay(t, f, []string{gripSign}, nil)
	for _, raw := range []string{strings.Repeat("A", 1200) + "\n", "RESET\r\n", "RES\x00ET\n"} {
		g := dialGPG(t, sock)
		g.c.Write([]byte(raw))
		g.c.SetDeadline(time.Now().Add(5 * time.Second))
		if l, err := readAssuanLine(g.br); err == nil {
			t.Errorf("%q: answered %q, want the connection closed", raw[:min(len(raw), 12)], l)
		}
	}
	if len(f.seen()) != 0 {
		t.Errorf("the agent saw %q", f.seen())
	}
}

func TestAssuanEscape(t *testing.T) {
	b := []byte("a%\r\n\x00b\xff")
	got, err := assuanUnescape(assuanEscape(b))
	if err != nil || string(got) != string(b) {
		t.Errorf("round trip: %q %v", got, err)
	}
	for _, bad := range []string{"%", "%4", "%zz"} {
		if _, err := assuanUnescape(bad); err == nil {
			t.Errorf("%q decoded", bad)
		}
	}
}

func TestParseGPGRelay(t *testing.T) {
	own := func(string) bool { return true }
	notOwn := func(string) bool { return false }
	base := []string{"-listen", "/x/relay", "-agent", "/x/agent", "-sign", gripSign}

	// Your own agent: refused, naming only the safe fix.
	_, err := parseGPGRelay(base, own)
	if err == nil || strings.Contains(err.Error(), "allow-own-agent") {
		t.Errorf("own agent without -allow-own-agent: %v", err)
	}
	cfg, err := parseGPGRelay(append(base, "-allow-own-agent"), own)
	if err != nil {
		t.Fatalf("-allow-own-agent: %v", err)
	}
	if len(cfg.warnings) != 1 || !strings.Contains(cfg.warnings[0], "-allow-own-agent") {
		t.Errorf("-allow-own-agent warnings: %q", cfg.warnings)
	}
	// The grants still filter, and are still required.
	if !cfg.relay.sign[gripSign] || len(cfg.relay.sign)+len(cfg.relay.decrypt) != 1 {
		t.Errorf("grants: %v %v", cfg.relay.sign, cfg.relay.decrypt)
	}
	if _, err := parseGPGRelay([]string{"-listen", "/x/r", "-agent", "/x/a", "-allow-own-agent"}, own); err == nil {
		t.Error("-allow-own-agent without a grant accepted")
	}

	cfg, err = parseGPGRelay(base, notOwn)
	if err != nil || len(cfg.warnings) != 0 {
		t.Errorf("dedicated agent: %v %q", err, cfg.warnings)
	}
	if _, err := parseGPGRelay([]string{"--help"}, notOwn); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("--help: %v", err)
	}
}

// The warning reaches the log file and stderr before the relay serves.
func TestGPGRelayStartWarns(t *testing.T) {
	dir := shortDir(t)
	logPath := filepath.Join(dir, "log")
	cfg, err := parseGPGRelay([]string{
		"-listen", filepath.Join(dir, "r"), "-agent", filepath.Join(dir, "a"),
		"-sign", gripSign, "-log", logPath, "-allow-own-agent",
	}, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	ln, closeLog, err := cfg.start(&stderr)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	closeLog()
	log, _ := os.ReadFile(logPath)
	if !strings.Contains(string(log), `"event":"warning","reason":"-allow-own-agent`) {
		t.Errorf("no warning line in the log:\n%s", log)
	}
	if !strings.HasPrefix(stderr.String(), "gpg-relay: warning: -allow-own-agent") {
		t.Errorf("stderr: %q", stderr.String())
	}
}
