package app

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"

	"filippo.io/edwards25519"
)

// A fake MySQL server: greets with plugin, checks the relay's answer
// with password, then behaves as mode says.
type fakeMy struct {
	ln             net.Listener
	user, password string
	plugin, mode   string      // mode: ok, fast, full, clear, old, switch-native, ed25519, parsec, parsec-bare, parsec-shift4
	tlsCfg         *tls.Config // set: it offers TLS and takes it on an SSL request

	mu      sync.Mutex
	got     bytes.Buffer // every byte received
	cmds    []byte       // command bytes after login
	logins  int
	login   *myLogin // the last login parsed
	answers [][]byte // switch-twice: the answer to each switch
	active  int      // parsec-slow: logins between the signature and OK
	most    int      // the most at once
}

func startFakeMy(t *testing.T, password, plugin, mode string) *fakeMy {
	t.Helper()
	return startFakeMyTLS(t, "app", password, plugin, mode, nil)
}

func startFakeMyTLS(t *testing.T, user, password, plugin, mode string, tlsCfg *tls.Config) *fakeMy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMy{ln: ln, user: user, password: password, plugin: plugin, mode: mode, tlsCfg: tlsCfg}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeMy) setPassword(pw string) {
	f.mu.Lock()
	f.password = pw
	f.mu.Unlock()
}

func (f *fakeMy) loginCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins
}

func (f *fakeMy) saw(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return bytes.Contains(f.got.Bytes(), []byte(s))
}

func (f *fakeMy) commands() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.cmds...)
}

type myRec struct {
	net.Conn
	f *fakeMy
}

func (r myRec) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.f.mu.Lock()
	r.f.got.Write(b[:n])
	r.f.mu.Unlock()
	return n, err
}

var fakeScramble = []byte("ABCDEFGHIJKLMNOPQRST")

// ed25519's and parsec's nonce: 32 bytes ending in NUL, which the relay
// must not trim as it does a scramble's.
var myTestNonce = []byte("0123456789abcdef0123456789abcde\x00")

var myTestSalt = []byte("0123456789abcdefgh")

// myTestEdPub is the client_ed25519 public key MariaDB stores for
// password: the base point times the clamped first half of SHA-512(pw).
func myTestEdPub(password string) ed25519.PublicKey {
	h := sha512.Sum512([]byte(password))
	s, _ := edwards25519.NewScalar().SetBytesWithClamping(h[:32])
	return new(edwards25519.Point).ScalarBaseMult(s).Bytes()
}

// switch-twice's nonces: a new one each time, so a decline that answered
// the second with the password's scramble would show.
var switchNonces = []string{"01234567890123456789", "abcdefghijklmnopqrst"}

func (f *fakeMy) greeting() []byte {
	g := &myGreeting{version: "8.4.0-fake", connID: 7, caps: myProtocol41 | mySecureConn | myPluginAuth | myLongPassword | myConnectWithDB |
		myPluginAuthLenenc | myConnectAttrs | myLocalFiles | myCompress, charset: 255, status: 2}
	if f.tlsCfg != nil {
		g.caps |= mySSL
		g.charset = 45 // not the test client's: the login after TLS must keep the SSL request's
	}
	return g.encode(g.caps, fakeScramble, f.plugin)
}

func (f *fakeMy) serve(raw net.Conn) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	c := myRec{raw, f}
	r := bufio.NewReader(c)
	c.Write(myPacket(0, f.greeting()))
	ls, p, err := readMyPacket(r, 1<<16)
	if err != nil {
		return
	}
	if f.tlsCfg != nil && len(p) == 32 && binary.LittleEndian.Uint32(p)&mySSL != 0 {
		// The ClientHello may already sit in r's buffer, read along
		// with the SSL request: TLS starts from there.
		pending, _ := r.Peek(r.Buffered())
		tc := tls.Server(&bufferedConn{Conn: raw, r: bufio.NewReader(io.MultiReader(bytes.NewReader(bytes.Clone(pending)), raw))}, f.tlsCfg)
		if tc.Handshake() != nil {
			return
		}
		c = myRec{tc, f}
		r = bufio.NewReader(c)
		ssl := p
		if ls, p, err = readMyPacket(r, 1<<16); err != nil || len(p) < 32 {
			return
		}
		// MySQL holds the login to the SSL request's header (caps, max
		// packet, character set): "Bad handshake" otherwise.
		if !bytes.Equal(p[:9], ssl[:9]) {
			c.Write(myPacket(ls+1, append([]byte{0xff, 0x13, 0x04, '#'}, "08S01Bad handshake"...)))
			return
		}
		binary.LittleEndian.PutUint32(p, binary.LittleEndian.Uint32(p)&^mySSL) // the login after TLS says SSL too
	}
	l, err := parseMyLogin(p)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.logins++
	f.login = l
	password := f.password // setPassword may change it: a rotation on the server
	f.mu.Unlock()
	if f.mode == "stall" { // never answers the login
		time.Sleep(3 * time.Second)
		return
	}
	want, _ := myScramble(f.plugin, password, fakeScramble)
	errPkt := append([]byte{0xff, 0x15, 0x04, '#'}, "28000Access denied for user '"+l.user+"'"...)
	// MariaDB doesn't look at the first answer when the account's plugin
	// isn't the greeting's: it switches.
	switches := strings.HasPrefix(f.mode, "ed25519") || strings.HasPrefix(f.mode, "parsec")
	if l.user != f.user || !switches && !bytes.Equal(l.auth, want) || l.caps&(myCompress|myLocalFiles) != 0 {
		c.Write(myPacket(ls+1, errPkt))
		return
	}
	seq := ls + 1
	switch f.mode {
	case "fast":
		c.Write(myPacket(seq, []byte{1, 3}))
		seq++
	case "full":
		c.Write(myPacket(seq, []byte{1, 4}))
		if _, p, err := readMyPacket(r, 1<<16); err != nil || string(p) != password+"\x00" {
			return
		}
		seq += 2
	case "clear":
		c.Write(myPacket(seq, append([]byte{0xfe}, myClear+"\x00"...)))
		_, _, _ = readMyPacket(r, 1<<16)
		seq += 2
	case "old":
		c.Write(myPacket(seq, []byte{0xfe}))
		_, _, _ = readMyPacket(r, 1<<16)
		seq += 2
	case "switch-twice":
		for _, nonce := range switchNonces {
			c.Write(myPacket(seq, append(append([]byte{0xfe}, myNative+"\x00"...), nonce+"\x00"...)))
			_, p, err := readMyPacket(r, 1<<16)
			if err != nil {
				return
			}
			f.mu.Lock()
			f.answers = append(f.answers, p)
			f.mu.Unlock()
			seq += 2
		}
	case "ed25519":
		c.Write(myPacket(seq, append(append([]byte{0xfe}, myEd25519+"\x00"...), myTestNonce...)))
		_, p, err := readMyPacket(r, 1<<16)
		f.mu.Lock()
		f.answers = append(f.answers, p)
		f.mu.Unlock()
		if err != nil || !ed25519.Verify(myTestEdPub(password), myTestNonce, p) {
			c.Write(myPacket(seq+2, errPkt))
			return
		}
		seq += 2
	case "parsec", "parsec-bare", "parsec-shift4", "parsec-1049", "parsec-slow":
		c.Write(myPacket(seq, append(append([]byte{0xfe}, myParsec+"\x00"...), myTestNonce...)))
		if _, p, err := readMyPacket(r, 1<<16); err != nil || len(p) != 0 { // the salt request
			c.Write(myPacket(seq+2, errPkt))
			return
		}
		shift := byte(0)
		if f.mode == "parsec-shift4" {
			shift = 4
		}
		params := append([]byte{'P', shift}, myTestSalt...)
		if f.mode != "parsec-bare" {
			params = append([]byte{0x01}, params...)
		}
		c.Write(myPacket(seq+2, params))
		_, p, err := readMyPacket(r, 1<<16)
		f.mu.Lock()
		f.answers = append(f.answers, p)
		f.mu.Unlock()
		if f.mode == "parsec-slow" { // a login that takes a while, refused or not: how many run at once
			f.mu.Lock()
			f.active++
			f.most = max(f.most, f.active)
			f.mu.Unlock()
			time.Sleep(150 * time.Millisecond)
			f.mu.Lock()
			f.active--
			f.mu.Unlock()
		}
		seed, _ := pbkdf2.Key(sha512.New, password, myTestSalt, 1024, ed25519.SeedSize)
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if err != nil || len(p) != 96 || !ed25519.Verify(pub, append(bytes.Clone(myTestNonce), p[:32]...), p[32:]) {
			c.Write(myPacket(seq+4, errPkt))
			return
		}
		if f.mode == "parsec-1049" { // signed right, then a database the account can't use
			c.Write(myPacket(seq+4, append([]byte{0xff, 0x19, 0x04, '#'}, "42000Unknown database 'nope'"...)))
			return
		}
		seq += 4
	case "switch-native":
		c.Write(myPacket(seq, append(append([]byte{0xfe}, myNative+"\x00"...), "01234567890123456789\x00"...)))
		_, p, err := readMyPacket(r, 1<<16)
		want, _ := myScramble(myNative, password, []byte("01234567890123456789"))
		if err != nil || !bytes.Equal(p, want) {
			c.Write(myPacket(seq+2, errPkt))
			return
		}
		seq += 2
	}
	c.Write(myPacket(seq, []byte{0, 0, 0, 2, 0, 0, 0}))
	for {
		s, p, err := readMyPacket(r, 1<<24)
		if err != nil {
			return
		}
		if s == 0 && len(p) > 0 {
			f.mu.Lock()
			f.cmds = append(f.cmds, p[0])
			f.mu.Unlock()
			if p[0] == 1 { // COM_QUIT
				return
			}
			c.Write(myPacket(1, []byte{0, 0, 0, 2, 0, 0, 0}))
		}
	}
}

// myClientLogin answers the relay's greeting as user (with a
// caching_sha2 answer to it) and returns the packets up to OK or ERR.
func myClientLogin(t *testing.T, c net.Conn, user, pw string, caps uint32) (*bufio.Reader, string) {
	t.Helper()
	r := bufio.NewReader(c)
	seq, p, err := readMyPacket(r, 1<<16)
	if err != nil {
		return r, "EOF"
	}
	if p[0] == 0xff {
		return r, "ERR " + myErrText(p)
	}
	g, err := parseMyGreeting(p)
	if err != nil || seq != 0 {
		t.Fatalf("greeting: %v", err)
	}
	if bytes.Equal(g.scramble, fakeScramble) {
		t.Error("the relay passed the server's scramble on")
	}
	if g.caps&(mySSL|myCompress|myLocalFiles) != 0 {
		t.Errorf("the relay offers TLS, compression or LOCAL INFILE: %x", g.caps)
	}
	if caps == 0 {
		caps = g.caps
	}
	auth := []byte{0} // libmysql's answer with no password
	if pw != "" {
		auth, _ = myScramble(g.plugin, pw, g.scramble)
	}
	l := &myLogin{caps: caps, maxPkt: 1 << 24, charset: 255, user: user, auth: auth, db: "app", plugin: g.plugin}
	login := l.encode(caps, user, auth, g.plugin)
	if caps&mySSL != 0 {
		login = l.sslRequest(caps)
	}
	c.Write(myPacket(1, login))
	var types []string
	for {
		s, p, err := readMyPacket(r, 1<<16)
		if err != nil {
			return r, strings.Join(types, " ") + " EOF"
		}
		switch {
		case p[0] == 0:
			if s != 2 && s != 3 {
				t.Errorf("OK with sequence %d", s)
			}
			return r, strings.Join(append(types, "OK"), " ")
		case p[0] == 0xff:
			return r, "ERR " + myErrText(p)
		case p[0] == 1 && len(p) == 2 && p[1] == 3:
			types = append(types, "fast")
		default:
			t.Fatalf("unexpected packet %x", p)
		}
	}
}

// myDB is the secret MY: the MySQL at addr, signed in to as "app".
func myDB(addr string) Secret {
	return Secret{Name: "MY", SandboxOnly: true, Database: &Database{Protocol: dbMySQL, Address: addr, User: "app", TLS: "off"}}
}

func TestDBMySQL(t *testing.T) {
	cases := []struct {
		plugin, mode string
		want         string
	}{
		{myCaching, "fast", "fast OK"},
		{myNative, "ok", "OK"},
		{myCaching, "switch-native", "fast OK"},
		{myCaching, "full", "needs tls"}, // plain: the password itself is never sent
		{myNative, "clear", "allow_cleartext is off"},
		{myCaching, "switch-twice", "second authentication method"},
		{myNative, "old", "pre-4.1"},
		{myNative, "ed25519", "OK"},
		{myNative, "parsec", "OK"},
		{myCaching, "parsec-bare", "fast OK"}, // MariaDB before 11.4.9 and 11.8.4: the salt without 0x01
		{myNative, "parsec-shift4", "malformed parsec parameters"},
	}
	for _, tc := range cases {
		t.Run(tc.plugin+"-"+tc.mode, func(t *testing.T) {
			e := newDBEnv(t, []Secret{myDB("my.proxytest.invalid:3306")}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
			e.set(t, "MY", dbPass)
			f := startFakeMy(t, dbPass, tc.plugin, tc.mode)
			e.route("93.184.215.14:3306", f.ln)
			c := dialSock(t, e.sock("bot", "MY", dbMySQL))
			_, got := myClientLogin(t, c, "app", "placeholder", 0)
			if !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if tc.want == "fast OK" { // no password: OK, no fast-auth packet
				if _, got := myClientLogin(t, dialSock(t, e.sock("bot", "MY", dbMySQL)), "app", "", 0); got != "OK" {
					t.Errorf("no password: got %q", got)
				}
			}
			if f.saw(dbPass) {
				t.Error("the server got the password itself")
			}
			// Declined, not aborted: the server got an empty answer and
			// ends the login with ERR (no handshake error for the host).
			if tc.mode == "full" && !f.saw("\x01\x00\x00\x03\x00") {
				t.Error("full authentication over plain: no empty answer to the server")
			}
			if tc.mode == "parsec-shift4" { // declined: zeros of the answer's shape (the shift is checked before PBKDF2)
				f.mu.Lock()
				if len(f.answers) != 1 || !bytes.Equal(f.answers[0], make([]byte, 96)) {
					t.Errorf("answer to a shift of 4: %x", f.answers)
				}
				f.mu.Unlock()
			}
		})
	}
}

func TestDBMySQLRefusals(t *testing.T) {
	e := newDBEnv(t, []Secret{myDB("my.proxytest.invalid:3306")}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
	e.set(t, "MY", dbPass)
	f := startFakeMy(t, dbPass, myCaching, "fast")
	e.route("93.184.215.14:3306", f.ln)
	sock := e.sock("bot", "MY", dbMySQL)

	if _, got := myClientLogin(t, dialSock(t, sock), "root", "placeholder", 0); !strings.Contains(got, "1045") || !strings.Contains(got, "logs in as 'app'") {
		t.Errorf("another user: %q", got)
	}
	if _, got := myClientLogin(t, dialSock(t, sock), "app", "placeholder", myProtocol41|mySecureConn|myPluginAuth|mySSL); !strings.Contains(got, "TLS") {
		t.Errorf("client TLS: %q", got)
	}
	// After the login: commands pass; COM_CHANGE_USER closes the
	// connection unsent, even after a 16 MiB command's continuation.
	c := dialSock(t, sock)
	r, got := myClientLogin(t, c, "app", "placeholder", 0)
	if got != "fast OK" {
		t.Fatalf("login: %q", got)
	}
	c.Write(myPacket(0, []byte{3, 's', 'e', 'l'}))
	if _, p, err := readMyPacket(r, 64); err != nil || p[0] != 0 {
		t.Fatalf("query: %v", err)
	}
	big := append([]byte{3}, bytes.Repeat([]byte{myComChangeUser}, myMaxPacket-1)...)
	hdr := []byte{0xff, 0xff, 0xff, 0}
	c.Write(hdr)
	c.Write(big)
	c.Write(myPacket(1, []byte{myComChangeUser, 'x'})) // a continuation starting with 0x11
	if _, _, err := readMyPacket(r, 64); err != nil {
		t.Fatalf("a 16 MiB command: %v", err)
	}
	c.Write(myPacket(0, append([]byte{myComChangeUser}, "root\x00"...)))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if b, err := io.ReadAll(c); len(b) != 0 || err != nil {
		t.Errorf("COM_CHANGE_USER: got %q %v, want a close", b, err)
	}
	// Two queries; the refused logins' handshakes were quit (0x01).
	if cmds := bytes.ReplaceAll(f.commands(), []byte{1}, nil); !bytes.Equal(cmds, []byte{3, 3}) {
		t.Errorf("server saw commands %x", cmds)
	}
}

// Before the greeting (no password stored, the server unreachable) the
// client gets a pre-4.1 ERR: no SQL state, which it would show as text.
func TestDBMySQLEarlyError(t *testing.T) {
	e := newDBEnv(t, []Secret{myDB("my.proxytest.invalid:3306")}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
	c := dialSock(t, e.sock("bot", "MY", dbMySQL))
	seq, p, err := readMyPacket(bufio.NewReader(c), 1<<16)
	if err != nil || seq != 0 || p[0] != 0xff || p[3] == '#' || !strings.HasPrefix(string(p[3:]), "secret-proxy: ") {
		t.Fatalf("seq %d %q %v", seq, p, err)
	}
}

// COM_MULTI (MariaDB 10.2-10.5) could carry COM_CHANGE_USER: refused.
// A handshake the client leaves unfinished is finished by the relay and
// quit, so the server never counts it against the proxy's host.
func TestDBMySQLMultiAndAbandon(t *testing.T) {
	// Set before the relay runs, restored after it stops (cleanups run
	// last-registered first).
	myClientWait = 300 * time.Millisecond
	t.Cleanup(func() { myClientWait = 5 * time.Second })
	e := newDBEnv(t, []Secret{myDB("my.proxytest.invalid:3306")}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
	e.set(t, "MY", dbPass)
	f := startFakeMy(t, dbPass, myNative, "ok")
	e.route("93.184.215.14:3306", f.ln)
	sock := e.sock("bot", "MY", dbMySQL)

	c := dialSock(t, sock)
	if _, got := myClientLogin(t, c, "app", "placeholder", 0); got != "OK" {
		t.Fatalf("login: %q", got)
	}
	sub := append([]byte{myComChangeUser}, "root\x00\x00"...)
	c.Write(myPacket(0, append([]byte{myComMulti, byte(len(sub))}, sub...)))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if b, err := io.ReadAll(c); len(b) != 0 || err != nil {
		t.Errorf("COM_MULTI: got %q %v, want a close", b, err)
	}

	// Another user, a client gone right after the greeting, one that
	// stalls past the relay's wait.
	myClientLogin(t, dialSock(t, sock), "root", "placeholder", 0)
	c = dialSock(t, sock)
	if _, _, err := readMyPacket(bufio.NewReader(c), 1<<16); err != nil {
		t.Fatal(err)
	}
	c.Close()
	stalled := dialSock(t, sock)
	if _, _, err := readMyPacket(bufio.NewReader(stalled), 1<<16); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		f.mu.Lock()
		logins, quits := f.logins, bytes.Count(f.cmds, []byte{1})
		f.mu.Unlock()
		if logins == 4 && quits == 3 {
			break
		}
		if i > 300 {
			t.Fatalf("server saw %d logins, %d quits; want 4 and 3", logins, quits)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A verify binding to a server that offers no TLS: the relay sends a
// login with the user alone and ends it with the server's ERR (not a
// hang-up the server would count against the proxy's host).
func TestDBMySQLNoTLSDeclined(t *testing.T) {
	e := newDBEnv(t, []Secret{{Name: "MY", SandboxOnly: true, Database: &Database{Protocol: dbMySQL, Address: "my.proxytest.invalid:3306", User: "app"}}},
		[]Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
	e.set(t, "MY", dbPass)
	f := startFakeMy(t, dbPass, myNative, "ok")
	e.route("93.184.215.14:3306", f.ln)
	if _, got := myClientLogin(t, dialSock(t, e.sock("bot", "MY", dbMySQL)), "app", "placeholder", 0); !strings.Contains(got, "refused TLS") {
		t.Fatalf("got %q", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.logins != 1 || bytes.Contains(f.got.Bytes(), []byte(dbPass)) {
		t.Errorf("server saw %d logins (want the relay's declined one)", f.logins)
	}
	// The user alone: no answer to the scramble (a server without TLS may
	// be anyone), no database, no attributes.
	l := f.login
	if l == nil || len(l.auth) != 0 || l.db != "" || l.hasAttrs || l.user != "app" {
		t.Fatalf("login sent: %+v", l)
	}
	for _, plugin := range []string{myNative, myCaching} {
		if s, _ := myScramble(plugin, dbPass, fakeScramble); bytes.Contains(f.got.Bytes(), s) {
			t.Errorf("the server got the password's %s scramble", plugin)
		}
	}
}

// The server says OK to a declined login's wrong answer: the client still
// gets ERR and a closed connection, and no command reaches the server.
// switch-twice: the first switch gets the password's scramble, the second
// (declined) only zeros, never a scramble over the new nonce.
func TestDBMySQLOKAfterDecline(t *testing.T) {
	for _, tc := range []struct{ plugin, mode string }{{myNative, "clear"}, {myNative, "old"}, {myCaching, "switch-twice"}} {
		t.Run(tc.mode, func(t *testing.T) {
			e := newDBEnv(t, []Secret{myDB("my.proxytest.invalid:3306")}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
			e.set(t, "MY", dbPass)
			f := startFakeMy(t, dbPass, tc.plugin, tc.mode)
			e.route("93.184.215.14:3306", f.ln)
			c := dialSock(t, e.sock("bot", "MY", dbMySQL))
			r, got := myClientLogin(t, c, "app", "placeholder", 0)
			if !strings.HasPrefix(got, "ERR") {
				t.Errorf("got %q", got)
			}
			c.Write(myPacket(0, []byte{3, 's'}))
			c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if b, _ := io.ReadAll(r); len(b) != 0 {
				t.Errorf("the client got %d bytes after ERR", len(b))
			}
			time.Sleep(50 * time.Millisecond)
			if cmds := f.commands(); len(cmds) != 0 {
				t.Errorf("the server got commands %x", cmds)
			}
			if tc.mode != "switch-twice" {
				return
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			want0, _ := myScramble(myNative, dbPass, []byte(switchNonces[0]))
			if len(f.answers) != 2 || !bytes.Equal(f.answers[0], want0) || !bytes.Equal(f.answers[1], make([]byte, 20)) {
				t.Errorf("answers to the switches: %x", f.answers)
			}
		})
	}
}

// myDecline answers each request with a wrong answer of its plugin's
// shape (zeros, nothing of the password), waits on fast auth, stops at
// OK or ERR, and gives up after 4 answers.
func TestDBMySQLDecline(t *testing.T) {
	sw := func(plugin string) []byte {
		return append(append([]byte{0xfe}, plugin+"\x00"...), "01234567890123456789\x00"...)
	}
	z := func(n int) []byte { return make([]byte, n) }
	ok, errPkt, fast, full := []byte{0, 0, 0, 2, 0, 0, 0}, []byte{0xff, 0x15, 0x04}, []byte{1, 3}, []byte{1, 4}
	endless := [][]byte{sw("x"), sw("x"), sw("x"), sw("x"), sw("x"), sw("x")}
	salt := append([]byte{1, 'P', 0}, myTestSalt...)
	for _, tc := range []struct {
		name   string
		plugin string   // the login's plugin so far
		srv    [][]byte // the server's packets; the first is the one declined
		want   [][]byte // the relay's answers
	}{
		{"native", myNative, [][]byte{sw(myNative), errPkt}, [][]byte{z(20)}},
		{"caching then full", myNative, [][]byte{sw(myCaching), full, ok}, [][]byte{z(32), {0}}},
		{"ed25519", myNative, [][]byte{sw(myEd25519), errPkt}, [][]byte{z(64)}},
		// Not empty (the salt request): parsec's uncounted plugin error.
		{"parsec", myNative, [][]byte{sw(myParsec), errPkt}, [][]byte{{0}}},
		{"parsec salt", myParsec, [][]byte{salt, errPkt}, [][]byte{z(96)}},
		{"parsec bare salt", myParsec, [][]byte{salt[1:], errPkt}, [][]byte{z(96)}},
		{"clear", myNative, [][]byte{sw(myClear), errPkt}, [][]byte{{0}}},
		{"old", myNative, [][]byte{{0xfe}, errPkt}, [][]byte{{0}}},
		{"fast auth: waits", myCaching, [][]byte{fast, errPkt}, nil},
		{"OK", myNative, [][]byte{ok}, nil},
		{"ERR", myNative, [][]byte{errPkt}, nil},
		{"endless: 4 answers", myNative, endless, [][]byte{{0}, {0}, {0}, {0}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay, srv := net.Pipe()
			defer relay.Close()
			got := make(chan [][]byte, 1)
			go func() { // the server: sends each packet after the relay's answer, if one is due
				defer srv.Close()
				var answers [][]byte
				r := bufio.NewReader(srv)
				srv.SetDeadline(time.Now().Add(3 * time.Second))
				seq := byte(2)
				for i, p := range tc.srv {
					if i > 0 {
						if _, err := srv.Write(myPacket(seq, p)); err != nil {
							break
						}
					}
					if p[0] == 0 || p[0] == 0xff || bytes.Equal(p, fast) {
						seq++
						continue
					}
					s, a, err := readMyPacket(r, 1<<16)
					if err != nil || s != seq+1 {
						break
					}
					answers = append(answers, a)
					seq = s + 1
				}
				got <- answers
			}()
			myDecline(relay, bufio.NewReader(relay), 2, tc.srv[0], tc.plugin)
			relay.Close()
			answers := <-got
			if len(answers) != len(tc.want) {
				t.Fatalf("answers %x, want %x", answers, tc.want)
			}
			for i := range answers {
				if !bytes.Equal(answers[i], tc.want[i]) {
					t.Errorf("answer %d: %x, want %x", i, answers[i], tc.want[i])
				}
			}
		})
	}
}

// heldConn sends held in front of the first Write: one segment for two
// writes, as a loaded host can deliver them.
type heldConn struct {
	net.Conn
	held []byte
}

func (c *heldConn) Write(b []byte) (int, error) {
	if c.held != nil {
		_, err := c.Conn.Write(append(c.held, b...))
		c.held = nil
		return len(b), err
	}
	return c.Conn.Write(b)
}

// The SSL request and the ClientHello right behind it can arrive in one
// read: the fake must start TLS from what it already buffered, or it
// waits out its deadline and TestDBMySQLTLSCertFailDeclined flakes.
func TestFakeMyTLSCoalescedClientHello(t *testing.T) {
	ca, err := ca.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := startFakeMyTLS(t, "app", dbPass, myNative, "ok",
		&tls.Config{Certificates: []tls.Certificate{multiLeaf(t, ca, []string{"db.proxytest.invalid"})}})
	c, err := net.Dial("tcp", f.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	_, p, err := readMyPacket(bufio.NewReader(c), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	g, err := parseMyGreeting(p)
	if err != nil {
		t.Fatal(err)
	}
	l := &myLogin{maxPkt: 1 << 24, charset: 255}
	tc := tls.Client(&heldConn{Conn: c, held: myPacket(1, l.sslRequest(g.caps))}, &tls.Config{InsecureSkipVerify: true})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS after a coalesced SSL request: %v", err)
	}
}

// A server whose certificate fails the check (another CA, another name,
// expired, the proxy's own CA): the relay finishes the TLS handshake
// anyway and logs in as myTLSFailedUser with no password, so the server
// answers ERR (an authentication error) instead of counting a broken
// handshake against the proxy's host (max_connect_errors). Nothing of
// the binding's goes over that connection, and the verdict is the one
// crypto/tls's own check gives. A good certificate logs in over TLS.
func TestDBMySQLTLSCertFailDeclined(t *testing.T) {
	e := newDBEnv(t, []Secret{{Name: "MY", SandboxOnly: true, Database: &Database{Protocol: dbMySQL, Address: "db.proxytest.invalid:3306", User: "app"}}},
		[]Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
	e.set(t, "MY", dbPass)
	other, err := ca.LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	expired := multiLeaf(t, e.upCA, []string{"db.proxytest.invalid"})
	{
		leaf, _ := x509.ParseCertificate(expired.Certificate[0])
		tmpl := *leaf
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, e.upCA.Certificate(), leaf.PublicKey, e.upCA.PrivateKey())
		if err != nil {
			t.Fatal(err)
		}
		expired.Certificate = [][]byte{der}
	}
	caFile := func(ca *ca.CA) string {
		f := filepath.Join(t.TempDir(), "ca.pem")
		must(t, os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0o644))
		return f
	}
	tests := []struct {
		name     string
		leaf     tls.Certificate
		serverCA string
		ok       bool
	}{
		{"good", multiLeaf(t, e.upCA, []string{"db.proxytest.invalid"}), caFile(e.upCA), true},
		{"another CA", multiLeaf(t, other, []string{"db.proxytest.invalid"}), caFile(e.upCA), false},
		{"another name", multiLeaf(t, e.upCA, []string{"other.proxytest.invalid"}), caFile(e.upCA), false},
		{"expired", expired, caFile(e.upCA), false},
		{"the proxy's own CA", multiLeaf(t, e.proxyCA, []string{"db.proxytest.invalid"}), caFile(e.proxyCA), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e.editConfig(t, func(c *Config) {
				for i := range c.Secrets {
					if c.Secrets[i].Name == "MY" {
						c.Secrets[i].Database.ServerCA = tt.serverCA
					}
				}
			})
			e.sync(t)
			f := startFakeMyTLS(t, "app", dbPass, myNative, "ok", &tls.Config{Certificates: []tls.Certificate{tt.leaf}})
			e.route("93.184.215.14:3306", f.ln)
			logAt := len(e.logBuf.String())
			_, got := myClientLogin(t, dialSock(t, e.sock("bot", "MY", dbMySQL)), "app", "placeholder", 0)
			if !tt.ok {
				// A client as another user: the relay's own login to quit
				// (mysqlQuit) meets the same certificate and declines too.
				myClientLogin(t, dialSock(t, e.sock("bot", "MY", dbMySQL)), "nobody", "", 0)
				f.mu.Lock()
				if f.logins != 2 || f.login == nil || f.login.user != myTLSFailedUser || len(f.login.auth) != 0 {
					t.Errorf("quit path: logins %d, last %+v", f.logins, f.login)
				}
				f.logins = 1
				f.mu.Unlock()
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if tt.ok {
				if strings.Contains(got, "\xff") || f.logins != 1 || f.login.user != "app" {
					t.Fatalf("good certificate: %q, logins %d", got, f.logins)
				}
				return
			}
			if !strings.Contains(got, "TLS to the database failed") {
				t.Fatalf("client got %q", got)
			}
			// One login, the decline: another user, no password, no
			// database or attributes, and the server's ERR came back.
			l := f.login
			if f.logins != 1 || l == nil || l.user != myTLSFailedUser || len(l.auth) != 0 || l.db != "" || len(l.attrs) > 1 { // attributes, if named, empty
				t.Fatalf("logins %d, login sent: %+v", f.logins, l)
			}
			if bytes.Contains(f.got.Bytes(), []byte(dbPass)) || bytes.Contains(f.got.Bytes(), []byte("app\x00")) {
				t.Error("the binding's password or user went over the unchecked connection")
			}
			for _, plugin := range []string{myNative, myCaching} {
				if sc, _ := myScramble(plugin, dbPass, fakeScramble); bytes.Contains(f.got.Bytes(), sc) {
					t.Errorf("the server got the password's %s scramble", plugin)
				}
			}
			// The verdict crypto/tls's own check gives for this certificate.
			pool := x509.NewCertPool()
			b, _ := os.ReadFile(tt.serverCA)
			pool.AppendCertsFromPEM(b)
			ln, err := tls.Listen("tcp", "127.0.0.1:0", f.tlsCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if c, err := ln.Accept(); err == nil {
					c.SetDeadline(time.Now().Add(5 * time.Second))
					_ = c.(*tls.Conn).Handshake() // the client's verdict is what the test reads
					c.Close()
				}
			}()
			_, serr := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(),
				&tls.Config{ServerName: "db.proxytest.invalid", RootCAs: pool, MinVersion: tls.VersionTLS12, VerifyConnection: e.proxy.refuseOwnCA})
			if serr == nil {
				t.Fatal("crypto/tls accepts this certificate")
			}
			if want := classify(serr, false).reason; !strings.Contains(e.logBuf.String()[logAt:], want) {
				t.Errorf("log doesn't say %q:\n%s", want, e.logBuf.String()[logAt:])
			}
		})
	}
}

// MariaDB's own: the ed25519 public keys its ed25519_password() gives
// (mysql-test/suite/plugins/r/auth_ed25519.result), checked with
// crypto/ed25519; and a parsec key for "secret", the salt
// "0123456789abcdefgh" and 8192 rounds (go-sql-driver's test vector).
func TestMyEd25519ParsecKnownAnswers(t *testing.T) {
	for pw, pub := range map[string]string{
		"foo":     "vubFBzIrapbfHct1/J72dnUryz5VS7lA6XHH8sIx4TI",
		"foobar":  "qv2mG6HWCuy32Slb5xhV4THStewNz2VINVPbgk+XAJ8",
		"foo bar": "Y5fV74JAVRMOK2cdnUsYS+WW9sXaaL/o+6WGKOgqnzc",
	} {
		key, _ := base64.RawStdEncoding.DecodeString(pub)
		if !ed25519.Verify(key, myTestNonce, myEd25519Sign(pw, myTestNonce)) {
			t.Errorf("ed25519 %q: the signature doesn't verify with MariaDB's key", pw)
		}
		if !bytes.Equal(myTestEdPub(pw), key) {
			t.Errorf("ed25519 %q: the test's key derivation is off", pw)
		}
	}
	key, _ := hex.DecodeString("8ee83e3378590a471e45106351302b09aa23e35a3c932e5233033336a05431c2")
	a, err := myParsecAnswer("secret", myTestNonce, append([]byte{'P', 3}, myTestSalt...))
	if err != nil || len(a) != 96 || !ed25519.Verify(key, append(bytes.Clone(myTestNonce), a[:32]...), a[32:]) {
		t.Errorf("parsec: %x, %v", a, err)
	}
	if b, _ := myParsecAnswer("secret", myTestNonce, append([]byte{'P', 3}, myTestSalt...)); bytes.Equal(a[:32], b[:32]) {
		t.Error("parsec: the same client nonce twice")
	}
	for name, params := range map[string][]byte{
		"shift 4":    append([]byte{'P', 4}, myTestSalt...),
		"shift 255":  append([]byte{'P', 255}, myTestSalt...),
		"not P":      append([]byte{'Q', 0}, myTestSalt...),
		"short salt": append([]byte{'P', 0}, myTestSalt[1:]...),
		"long salt":  append(append([]byte{'P', 0}, myTestSalt...), 0),
		"empty":      nil,
	} {
		if _, err := myParsecAnswer("secret", myTestNonce, params); err == nil {
			t.Errorf("parsec %s: no error", name)
		}
	}
}

// ed25519 and parsec switches with a nonce of another length are declined.
func TestDBMySQLNonceLength(t *testing.T) {
	for _, plugin := range []string{myEd25519, myParsec} {
		for _, n := range []int{31, 33} {
			relay, srv := net.Pipe()
			go func() {
				srv.Write(myPacket(2, append(append([]byte{0xfe}, plugin+"\x00"...), make([]byte, n)...)))
				r := bufio.NewReader(srv)
				_, _, _ = readMyPacket(r, 1<<16) // the decline
				srv.Write(myPacket(4, []byte{0xff, 0x15, 0x04}))
			}()
			ss := &dbSession{db: &Database{}, s: &Secret{Name: "NONCE"}}
			_, err := mysqlAuth(ss, relay, bufio.NewReader(relay), 2, myNative, dbPass)
			if err == nil || !strings.Contains(err.Error(), "malformed auth switch") {
				t.Errorf("%s, %d bytes: %v", plugin, n, err)
			}
			relay.Close()
			srv.Close()
		}
	}
}

// Fixed vectors, byte for byte, from other implementations: ed25519 by
// go-sql-driver's client_ed25519 code, parsec by Python's
// hashlib.pbkdf2_hmac and OpenSSL's Ed25519 (whose public key is the
// one in TestMyEd25519ParsecKnownAnswers).
func TestMyEd25519ParsecVectors(t *testing.T) {
	want, _ := hex.DecodeString("edd36c12f921b1aec360106bc10e0909820e3b9605711659ff74b3a4af191125" +
		"eb36a7f72f5f1c4e836328ade981067862d97cd37a2114a6e75d1fce1ff2d00c")
	if got := myEd25519Sign("foo", myTestNonce); !bytes.Equal(got, want) {
		t.Errorf("ed25519: %x", got)
	}
	mine := make([]byte, 32)
	for i := range mine {
		mine[i] = byte(i)
	}
	sig, _ := hex.DecodeString("80773965f432082e7969401fc8fd812714fccc5a349ee1a383c23cb99b08c775" +
		"b7f6a43f178583b6f6cffcd717ecb987765b581ae351d6b54dcf313a06e5610a")
	got, err := myParsecSign("secret", myTestNonce, mine, append([]byte{'P', 3}, myTestSalt...))
	if err != nil || !bytes.Equal(got, append(bytes.Clone(mine), sig...)) {
		t.Errorf("parsec: %x, %v", got, err)
	}
}

// parsecEnv is a binding MY (auth_plugin pin, if any) to a fake server.
func parsecEnv(t *testing.T, pin, serverPassword, mode string) (*dbEnv, *fakeMy) {
	t.Helper()
	sec := myDB("my.proxytest.invalid:3306")
	sec.Database.AuthPlugin = pin
	e := newDBEnv(t, []Secret{sec}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}, {Name: "bot2", Secrets: []string{"MY"}}})
	e.set(t, "MY", dbPass)
	if err := writeSetStamp(e.proxy.cfgPath, "MY"); err != nil { // as `secret-proxy set` does
		t.Fatal(err)
	}
	f := startFakeMy(t, serverPassword, myNative, mode)
	e.route("93.184.215.14:3306", f.ln)
	return e, f
}

func (e *dbEnv) myLogin(t *testing.T) string {
	t.Helper()
	_, got := myClientLogin(t, dialSock(t, e.sock("bot", "MY", dbMySQL)), "app", "", 0)
	return got
}

// burst logs n clients in at once and returns what each got.
func (e *dbEnv) myBurst(t *testing.T, n int) []string {
	t.Helper()
	got := make(chan string, n)
	for range n {
		go func() { got <- e.myLogin(t) }()
	}
	out := make([]string, n)
	for i := range out {
		out[i] = <-got
	}
	return out
}

func countWith(gots []string, s string) int {
	n := 0
	for _, g := range gots {
		if strings.Contains(g, s) {
			n++
		}
	}
	return n
}

// A stored password the server no longer takes, on a binding seen
// switching to parsec: one probe answers a burst, the second refusal
// holds the binding; the client hears it's held, the host log how to
// fix it; a set of the same value releases it.
func TestDBMySQLParsecHold(t *testing.T) {
	e, f := parsecEnv(t, "", "rotated-on-the-server", "parsec")
	if got := e.myLogin(t); !strings.Contains(got, "Access denied") { // not known as parsec yet: no gate
		t.Fatalf("first: %q", got)
	}
	gots := e.myBurst(t, 10)
	if n := countWith(gots, "on hold"); n != 10 || f.loginCount() != 2 {
		t.Errorf("held %d of 10, server logins %d (want 2): %q", n, f.loginCount(), gots)
	}
	if strings.Contains(gots[0], "MY") {
		t.Errorf("the client heard the secret's name: %q", gots[0])
	}
	if l := e.logBuf.String(); !strings.Contains(l, "secret-proxy set MY") || !strings.Contains(l, "mariadb-admin flush-hosts") ||
		!strings.Contains(l, "proxy restart") {
		t.Error("the host log lacks the fix")
	}
	if got := e.myLogin(t); !strings.Contains(got, "on hold") || f.loginCount() != 2 { // no cool-down
		t.Errorf("later: %q, %d logins", got, f.loginCount())
	}
	// Rotated back on the server; the same value set again releases it.
	f.setPassword(dbPass)
	e.set(t, "MY", dbPass)
	if err := writeSetStamp(e.proxy.cfgPath, "MY"); err != nil {
		t.Fatal(err)
	}
	if got := e.myLogin(t); got != "OK" {
		t.Errorf("after set: %q", got)
	}
}

// Only "access denied" counts: another error after the parsec answer
// (an unknown database, a limit, a locked account) comes after a login
// that worked, and a sandbox could hold the binding for everyone.
func TestDBMySQLParsecOtherErrors(t *testing.T) {
	e, _ := parsecEnv(t, "", dbPass, "parsec-1049")
	for i := range myParsecTrip + 2 {
		if got := e.myLogin(t); !strings.Contains(got, "1049") {
			t.Fatalf("login %d: %q", i+1, got)
		}
	}
}

// Native and ed25519 bindings never pass through the gate: a burst
// reaches the server whole, refused or not.
func TestDBMySQLNotGated(t *testing.T) {
	for _, mode := range []string{"ok", "ed25519"} {
		t.Run(mode, func(t *testing.T) {
			e, f := parsecEnv(t, "", "rotated-on-the-server", mode)
			gots := e.myBurst(t, 10)
			if n := countWith(gots, "Access denied"); n != 10 || f.loginCount() != 10 {
				t.Errorf("denied %d, server logins %d: %q", n, f.loginCount(), gots)
			}
			b := e.proxy.myHolds.get(myHoldKey(&e.proxy.config().Secrets[len(e.proxy.config().Secrets)-1]))
			e.proxy.myHolds.mu.Lock()
			defer e.proxy.myHolds.mu.Unlock()
			if b.parsec || b.n != 0 || len(b.slots) != 0 {
				t.Errorf("state: %+v", b)
			}
		})
	}
}

// A proven value runs logins concurrently, at most myParsecSlots.
func TestDBMySQLParsecSlots(t *testing.T) {
	old := myParsecSlots
	myParsecSlots = 2
	t.Cleanup(func() { myParsecSlots = old })
	e, f := parsecEnv(t, "parsec", dbPass, "parsec-slow")
	gots := e.myBurst(t, 6)
	f.mu.Lock()
	defer f.mu.Unlock()
	if countWith(gots, "OK") != 6 || f.most != 2 || f.logins != 7 { // 6 and the probe
		t.Errorf("got %q; at most %d at once (want 2), %d logins", gots, f.most, f.logins)
	}
}

// One sandbox stalling its logins takes at most myParsecSandboxSlots
// of the binding's slots: another sandbox still logs in at once.
func TestDBMySQLParsecSandboxSlots(t *testing.T) {
	oldAll, oldShare := myParsecSlots, myParsecSandboxSlots
	myParsecSlots, myParsecSandboxSlots = 3, 2
	t.Cleanup(func() { myParsecSlots, myParsecSandboxSlots = oldAll, oldShare })
	e, _ := parsecEnv(t, "parsec", dbPass, "parsec")
	if got := e.myLogin(t); got != "OK" { // proven
		t.Fatal(got)
	}
	greeted := make(chan bool, 3)
	for range 3 { // greeted, then silent: each holds its slots
		c := dialSock(t, e.sock("bot", "MY", dbMySQL))
		go func() {
			_, _, err := readMyPacket(bufio.NewReader(c), 1<<16)
			greeted <- err == nil
		}()
	}
	for range 2 {
		select {
		case <-greeted:
		case <-time.After(3 * time.Second):
			t.Fatal("bot's logins weren't greeted")
		}
	}
	start := time.Now()
	_, got := myClientLogin(t, dialSock(t, e.sock("bot2", "MY", dbMySQL)), "app", "", 0)
	if d := time.Since(start); got != "OK" || d > 2*time.Second {
		t.Errorf("bot2: %q after %v", got, d)
	}
	if len(greeted) != 0 {
		t.Error("bot had a third login running")
	}
}

// A login that times out waiting for the binding's slot gives its
// sandbox's share back: four such would lock the sandbox out.
func TestDBMySQLParsecShareReleased(t *testing.T) {
	oldAll, oldShare, oldWait := myParsecSlots, myParsecSandboxSlots, myProbeWait
	myParsecSlots, myParsecSandboxSlots, myProbeWait = 1, 2, time.Second
	t.Cleanup(func() { myParsecSlots, myParsecSandboxSlots, myProbeWait = oldAll, oldShare, oldWait })
	e, _ := parsecEnv(t, "parsec", dbPass, "parsec")
	if got := e.myLogin(t); got != "OK" { // proven
		t.Fatal(got)
	}
	stalled := dialSock(t, e.sock("bot2", "MY", dbMySQL)) // holds the binding's one slot
	if _, _, err := readMyPacket(bufio.NewReader(stalled), 1<<16); err != nil {
		t.Fatal(err)
	}
	for i, got := range e.myBurst(t, 2) {
		if !strings.Contains(got, "too many logins") {
			t.Errorf("login %d: %q", i+1, got)
		}
	}
	b := e.proxy.myHolds.get(myHoldKey(&e.proxy.config().Secrets[len(e.proxy.config().Secrets)-1]))
	e.proxy.myHolds.mu.Lock()
	defer e.proxy.myHolds.mu.Unlock()
	if n := len(b.shares["bot"]); n != 0 {
		t.Errorf("bot's share kept %d", n)
	}
}

// A refusal on a proven value (a rotation on the server) unproves it:
// the next client waits on a probe, whose refusal holds the binding.
func TestDBMySQLParsecRotated(t *testing.T) {
	e, f := parsecEnv(t, "parsec", dbPass, "parsec")
	if got := e.myLogin(t); got != "OK" || f.loginCount() != 2 { // the probe, then the client
		t.Fatalf("%q, %d logins", got, f.loginCount())
	}
	if got := e.myLogin(t); got != "OK" || f.loginCount() != 3 { // proven: no probe
		t.Fatalf("%q, %d logins", got, f.loginCount())
	}
	f.setPassword("rotated-on-the-server")
	if got := e.myLogin(t); !strings.Contains(got, "Access denied") || f.loginCount() != 4 {
		t.Fatalf("rotated: %q, %d logins", got, f.loginCount())
	}
	if got := e.myLogin(t); !strings.Contains(got, "on hold") || f.loginCount() != 5 { // the probe's refusal is the second
		t.Fatalf("then: %q, %d logins", got, f.loginCount())
	}
}

// A burst on a proven value when the server rotates: logins waiting for
// a slot check again, so only the one in flight and one probe reach the
// server, not the whole burst.
func TestDBMySQLParsecRotationBurst(t *testing.T) {
	old := myParsecSlots
	myParsecSlots = 1
	t.Cleanup(func() { myParsecSlots = old })
	e, f := parsecEnv(t, "parsec", dbPass, "parsec-slow")
	if got := e.myLogin(t); got != "OK" {
		t.Fatal(got)
	}
	f.setPassword("rotated-on-the-server")
	before := f.loginCount()
	gots := e.myBurst(t, 6)
	if n := f.loginCount() - before; n != 2 || countWith(gots, "Access denied") != 1 || countWith(gots, "on hold") != 5 {
		t.Errorf("%d server logins (want 2): %q", n, gots)
	}
}

// A binding seen on parsec whose account moved to another plugin: the
// probe's OK proves the value; it isn't stuck unproven.
func TestDBMySQLParsecMovedOff(t *testing.T) {
	e, _ := parsecEnv(t, "", dbPass, "parsec")
	if got := e.myLogin(t); got != "OK" { // seen switching to parsec
		t.Fatal(got)
	}
	e.proxy.myHolds.prune(nil) // as after a restart, but still known as parsec:
	myParsecSeen(&dbSession{p: e.proxy, s: &e.proxy.config().Secrets[len(e.proxy.config().Secrets)-1]})
	f := startFakeMy(t, dbPass, myNative, "ok")
	e.route("93.184.215.14:3306", f.ln)
	for i := range 2 {
		if got := e.myLogin(t); got != "OK" {
			t.Fatalf("login %d: %q", i+1, got)
		}
	}
}

// Logins of the old value still in flight when a set lands don't count
// against the new one: the fresh set isn't held by their refusals.
func TestDBMySQLParsecInFlightAfterSet(t *testing.T) {
	e, f := parsecEnv(t, "parsec", dbPass, "parsec-slow")
	if got := e.myLogin(t); got != "OK" {
		t.Fatal(got)
	}
	f.setPassword(dbPass2) // rotated on the server
	old := make(chan string, 3)
	for range 3 {
		go func() { old <- e.myLogin(t) }()
	}
	time.Sleep(50 * time.Millisecond) // in flight, refused at 150 ms
	e.set(t, "MY", dbPass2)
	if err := writeSetStamp(e.proxy.cfgPath, "MY"); err != nil {
		t.Fatal(err)
	}
	if got := e.myLogin(t); got != "OK" {
		t.Errorf("after the set: %q", got)
	}
	for range 3 {
		if got := <-old; !strings.Contains(got, "Access denied") {
			t.Errorf("in flight: %q", got)
		}
	}
	if got := e.myLogin(t); got != "OK" {
		t.Errorf("then: %q", got)
	}
}

// A probe that panics answers its clients and the next login probes
// again; the proxy stays up.
func TestDBMySQLParsecProbePanic(t *testing.T) {
	e, _ := parsecEnv(t, "parsec", dbPass, "parsec")
	boom := func(*dbSession, string) error { panic("boom") }
	myProbeHook.Store(&boom)
	t.Cleanup(func() { myProbeHook.Store(nil) })
	if got := e.myLogin(t); !strings.Contains(got, "checking the stored password failed") {
		t.Errorf("got %q", got)
	}
	myProbeHook.Store(nil)
	if got := e.myLogin(t); got != "OK" {
		t.Errorf("then: %q", got)
	}
	if !strings.Contains(e.logBuf.String(), "database relay panic") {
		t.Error("the panic isn't logged")
	}
}

// myFront stands before a fake server: it turns away the first drop
// connections (a hang-up before the greeting, or with tooMany an ERR
// 1040 in its place; the first after a pause, so a burst joins that
// probe), passes the rest through, and counts them all.
type myFront struct {
	ln       net.Listener
	tooMany  bool
	accepted atomic.Int32
}

func startMyFront(t *testing.T, to net.Listener, drop int32, tooMany bool) *myFront {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	fr := &myFront{ln: ln, tooMany: tooMany}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if n := fr.accepted.Add(1); n <= drop {
				go func() {
					defer c.Close()
					if n == 1 {
						time.Sleep(300 * time.Millisecond)
					}
					if fr.tooMany {
						_, _ = c.Write(myPacket(0, append([]byte{0xff, 0x10, 0x04}, "Too many connections"...)))
					}
				}()
				continue
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", to.Addr().String())
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return fr
}

// A probe the server never greeted says nothing about the password: its
// waiters run one more probe instead of all failing.
func TestDBMySQLParsecProbeEarlyRetried(t *testing.T) {
	for _, tooMany := range []bool{false, true} {
		t.Run(fmt.Sprint("tooMany=", tooMany), func(t *testing.T) {
			e, f := parsecEnv(t, "parsec", dbPass, "parsec")
			fr := startMyFront(t, f.ln, 1, tooMany)
			e.route("93.184.215.14:3306", fr.ln)
			gots := e.myBurst(t, 5)
			if countWith(gots, "OK") != 5 || f.loginCount() != 6 { // the second probe and the 5
				t.Errorf("got %q, %d server logins, %d connections", gots, f.loginCount(), fr.accepted.Load())
			}
		})
	}
}

// A server that keeps turning the probe away: the burst runs one retry,
// not one per waiter, then hears why.
func TestDBMySQLParsecProbeEarlyBounded(t *testing.T) {
	e, f := parsecEnv(t, "parsec", dbPass, "parsec")
	fr := startMyFront(t, f.ln, 1<<30, true)
	e.route("93.184.215.14:3306", fr.ln)
	start := time.Now()
	gots := e.myBurst(t, 5)
	if countWith(gots, "Too many connections") != 5 || fr.accepted.Load() != 2 {
		t.Errorf("got %q after %d probes (want 2)", gots, fr.accepted.Load())
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

// A probe its own sandbox's policy blocked answers that sandbox alone:
// other sandboxes' logins waiting on it probe as themselves.
func TestDBMySQLParsecProbeBlockedElsewhere(t *testing.T) {
	sec := myDB("internal-db.proxytest.invalid:3306")
	sec.Database.AuthPlugin = "parsec"
	e := newDBEnv(t, []Secret{sec}, []Sandbox{
		{Name: "bot", Secrets: []string{"MY"}, Internal: []string{"internal-db.proxytest.invalid:3306"}},
		{Name: "walled", Secrets: []string{"MY"}}, // no internal entry: its dial is refused
	})
	e.set(t, "MY", dbPass)
	f := startFakeMy(t, dbPass, myNative, "parsec")
	e.route("10.1.2.3:3306", f.ln)
	var mu sync.Mutex
	var by []string
	slow := func(ss *dbSession, pw string) error {
		mu.Lock()
		by = append(by, ss.sb.Name)
		mu.Unlock()
		if ss.sb.Name == "walled" {
			time.Sleep(500 * time.Millisecond) // bot's logins join this probe
		}
		return myProbe(ss, pw)
	}
	myProbeHook.Store(&slow)
	t.Cleanup(func() { myProbeHook.Store(nil) })
	walled := make(chan string, 1)
	go func() {
		_, got := myClientLogin(t, dialSock(t, e.sock("walled", "MY", dbMySQL)), "app", "", 0)
		walled <- got
	}()
	time.Sleep(100 * time.Millisecond)
	if gots := e.myBurst(t, 4); countWith(gots, "OK") != 4 {
		t.Errorf("bot: %q", gots)
	}
	if got := <-walled; !strings.Contains(got, "from this sandbox") {
		t.Errorf("walled: %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(by) != 2 || by[0] != "walled" { // walled's, then one of bot's
		t.Errorf("probes by %q", by)
	}
}

// The gate's fresh value is what the error scrub hides.
func TestDBMySQLParsecGatePassword(t *testing.T) {
	e, _ := parsecEnv(t, "parsec", dbPass, "parsec")
	if got := e.myLogin(t); got != "OK" { // proven: the gate doesn't probe
		t.Fatal(got)
	}
	ss := &dbSession{p: e.proxy, s: &e.proxy.config().Secrets[len(e.proxy.config().Secrets)-1]}
	ss.db = ss.s.Database
	ss.password = "stale"
	pw, release, de := myParsecGate(ss, "stale")
	if de != nil {
		t.Fatal(de)
	}
	release()
	if pw != dbPass || ss.password != dbPass {
		t.Error("the gate's value isn't the session's")
	}
}

// The stamp is replaced, never written through a link, and a stamp that
// isn't a regular file reads as no change, logged.
func TestSetStampFile(t *testing.T) {
	e, _ := parsecEnv(t, "parsec", dbPass, "parsec")
	path := mySetStampPath(e.proxy.cfgPath, "MY")
	target := filepath.Join(t.TempDir(), "elsewhere")
	must(t, os.WriteFile(target, []byte("keep"), 0o600))
	os.Remove(path)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, read := mySetStamp(e.proxy, "MY"); read || !strings.Contains(e.logBuf.String(), "set stamp unreadable") {
		t.Error("a link read as a stamp")
	}
	if err := writeSetStamp(e.proxy.cfgPath, "MY"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Error("written through the link")
	}
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		t.Error("the stamp isn't a regular file")
	}
	if st, read := mySetStamp(e.proxy, "MY"); !read || st == "" {
		t.Error("the new stamp doesn't read")
	}
}

// A client that stalls mid-login never holds the probe, and a proven
// value's other logins don't wait on it.
func TestDBMySQLParsecStalledClient(t *testing.T) {
	e, _ := parsecEnv(t, "parsec", dbPass, "parsec")
	stalled := dialSock(t, e.sock("bot", "MY", dbMySQL))
	if _, _, err := readMyPacket(bufio.NewReader(stalled), 1<<16); err != nil { // greeted, after the probe; then silent
		t.Fatal(err)
	}
	start := time.Now()
	if got := e.myLogin(t); got != "OK" {
		t.Errorf("got %q", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %v behind the stalled client", d)
	}
}

// A probe the server doesn't answer: clients wait myProbeWait, then
// hear why.
func TestDBMySQLParsecProbeTimeout(t *testing.T) {
	old := myProbeWait
	myProbeWait = 300 * time.Millisecond
	t.Cleanup(func() { myProbeWait = old })
	e, _ := parsecEnv(t, "parsec", dbPass, "stall")
	start := time.Now()
	if got := e.myLogin(t); !strings.Contains(got, "still checking") {
		t.Errorf("got %q", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %v", d)
	}
}

// State goes with its binding.
func TestDBMySQLParsecPrune(t *testing.T) {
	var h myHolds
	h.get("a").n = 1
	h.get("b").n = 1
	h.prune(map[string]bool{"a": true})
	if h.get("a").n != 1 || h.get("b").n != 0 {
		t.Error("prune kept the wrong state")
	}
}

// auth_plugin: the first answer is empty (no scramble of the greeting's
// plugin, a fast hash of the password), the pinned plugin logs in, and
// a switch to another is refused without an answer that holds anything
// of the password.
func TestDBMySQLAuthPluginPinned(t *testing.T) {
	for _, tc := range []struct{ pin, mode, want string }{
		{"parsec", "parsec", "OK"},
		{"ed25519", "ed25519", "OK"},
		{"parsec", "ed25519", "another method than the binding's auth_plugin"},
		{"ed25519", "parsec", "another method than the binding's auth_plugin"},
	} {
		t.Run(tc.pin+"-"+tc.mode, func(t *testing.T) {
			sec := myDB("my.proxytest.invalid:3306")
			sec.Database.AuthPlugin = tc.pin
			e := newDBEnv(t, []Secret{sec}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
			e.set(t, "MY", dbPass)
			f := startFakeMy(t, dbPass, myNative, tc.mode)
			e.route("93.184.215.14:3306", f.ln)
			if _, got := myClientLogin(t, dialSock(t, e.sock("bot", "MY", dbMySQL)), "app", "", 0); !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.login == nil || len(f.login.auth) != 0 {
				t.Errorf("first answer: %+v", f.login)
			}
			for _, plugin := range []string{myNative, myCaching} {
				for _, nonce := range [][]byte{fakeScramble, []byte("01234567890123456789")} {
					if sc, _ := myScramble(plugin, dbPass, nonce); bytes.Contains(f.got.Bytes(), sc) {
						t.Errorf("the server got the password's %s scramble", plugin)
					}
				}
			}
		})
	}
	for _, bad := range []string{
		`{"protocol":"mysql","address":"db.example.com:3306","user":"u","auth_plugin":"caching_sha2_password"}`,
		`{"protocol":"postgres","address":"db.example.com:5432","user":"u","auth_plugin":"parsec"}`,
	} {
		if _, err := parseConfig([]byte(`{"store":"dir:/x","secrets":[{"name":"D","sandbox_only":true,"database":`+bad+`}]}`), "c"); err == nil ||
			!strings.Contains(err.Error(), "auth_plugin") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
