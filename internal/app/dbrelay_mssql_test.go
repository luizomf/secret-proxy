package app

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The MSSQL relay against a fake SQL Server. The real one (SQL Server
// 2025, with sqlcmd, go-mssqldb, pymssql and pyodbc with MARS) is in
// deploy/db-rig.

// fakeMSSQL answers PRELOGIN (encryption on, or not supported in mode
// "notls"), runs TLS inside PRELOGIN packets (or first, when strict),
// checks the LOGIN7's user and password, and answers each packet after
// the login with a DONE.
type fakeMSSQL struct {
	ln     net.Listener
	tlsCfg *tls.Config
	strict bool
	mode   string // "", "notls", "echo" (its refusal quotes the password it got), "tls13" (in-band TLS 1.3 too)
	mu     sync.Mutex
	tlsVer uint16 // the TLS version of the last session
	conns  int
	plain  bytes.Buffer // bytes before TLS
	logins []fakeLogin
	after  []byte // packet types after the login
}

type fakeLogin struct {
	user, password, server, db string
	feature                    []byte
}

func startFakeMSSQL(t *testing.T, e *dbEnv, strict bool, mode string) *fakeMSSQL {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	leaf := multiLeaf(t, e.upCA, []string{"sql.proxytest.invalid"})
	f := &fakeMSSQL{ln: ln, tlsCfg: &tls.Config{Certificates: []tls.Certificate{leaf}, MaxVersion: tls.VersionTLS12}, strict: strict, mode: mode}
	if mode == "tls13" {
		f.tlsCfg.MaxVersion = 0
	}
	if strict {
		f.tlsCfg.MaxVersion = 0
		f.tlsCfg.NextProtos = []string{"tds/8.0"}
	}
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

type teeConn struct {
	net.Conn
	f *fakeMSSQL
}

func (c teeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.f.mu.Lock()
	c.f.plain.Write(b[:n])
	c.f.mu.Unlock()
	return n, err
}

// plainBytes copies what the server read before TLS, under the lock its
// goroutine writes with.
func (f *fakeMSSQL) plainBytes() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return bytes.Clone(f.plain.Bytes())
}

func (f *fakeMSSQL) serve(raw net.Conn) {
	defer raw.Close()
	f.mu.Lock()
	f.conns++
	f.mu.Unlock()
	var c net.Conn = teeConn{raw, f}
	if f.strict {
		tc := tls.Server(raw, f.tlsCfg)
		if tc.Handshake() != nil {
			return
		}
		c = tc
	}
	typ, body, _, err := readTDS(c, 1<<16)
	if err != nil || typ != tdsPrelogin {
		return
	}
	opts, _ := parsePrelogin(body)
	enc := byte(tdsEncryptOn)
	if f.mode == "notls" {
		enc = tdsEncryptNot
	}
	_ = writeTDS(c, tdsReply, buildPrelogin(map[byte][]byte{tdsOptVersion: {16, 0, 0, 0, 0, 0}, tdsOptEncrypt: {enc}, tdsOptInstance: {0}, tdsOptMARS: opts[tdsOptMARS]}))
	if !f.strict && f.mode != "notls" {
		hs := &tdsHandshake{Conn: raw, inband: true}
		tc := tls.Server(hs, f.tlsCfg)
		if tc.Handshake() != nil || hs.done() != nil {
			return
		}
		c = tc
	}
	if tc, ok := c.(*tls.Conn); ok {
		f.mu.Lock()
		f.tlsVer = tc.ConnectionState().Version
		f.mu.Unlock()
	}
	r := bufio.NewReader(c)
	typ, body, _, err = readTDS(r, 1<<17)
	if err != nil || typ != tdsLogin7 {
		return
	}
	str := func(at int) string {
		ib, n := int(binary.LittleEndian.Uint16(body[at:])), int(binary.LittleEndian.Uint16(body[at+2:]))
		return fromUCS2(body[ib : ib+2*n])
	}
	ib, n := int(binary.LittleEndian.Uint16(body[44:])), int(binary.LittleEndian.Uint16(body[46:]))
	pw := make([]byte, 2*n)
	for i, x := range body[ib : ib+2*n] {
		x ^= 0xa5
		pw[i] = x<<4 | x>>4
	}
	l := fakeLogin{user: str(40), password: fromUCS2(pw), server: str(52), db: str(68)}
	if body[27]&0x10 != 0 {
		ext := int(binary.LittleEndian.Uint16(body[56:]))
		l.feature = body[binary.LittleEndian.Uint32(body[ext:]):]
	}
	f.mu.Lock()
	f.logins = append(f.logins, l)
	f.mu.Unlock()
	if l.user != "app" || l.password != dbPass {
		msg := "Login failed for user '" + l.user + "'."
		if f.mode == "echo" {
			msg += " Password: " + l.password
		}
		b := mssqlError(msg)
		_ = writeTDS(c, tdsReply, b)
		return
	}
	ack := append([]byte{0xad, 10, 0}, 1, 4, 0, 0, 0x74, 0, 0, 0, 0, 0) // LOGINACK (shortened body)
	done := append([]byte{0xfd}, make([]byte, 12)...)
	_ = writeTDS(c, tdsReply, append(ack, done...))
	for {
		if b, err := r.Peek(1); err == nil && b[0] == smpID {
			if f.readSMP(r) != nil {
				return
			}
			continue
		}
		typ, _, _, err := readTDS(r, 1<<20)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.after = append(f.after, typ)
		f.mu.Unlock()
		_ = writeTDS(c, tdsReply, done)
	}
}

// readSMP reads a MARS frame and records it, then its TDS type.
func (f *fakeMSSQL) readSMP(r *bufio.Reader) error {
	h := make([]byte, smpHeader)
	if _, err := io.ReadFull(r, h); err != nil {
		return err
	}
	body := make([]byte, max(0, int(binary.LittleEndian.Uint32(h[4:]))-smpHeader))
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.after = append(f.after, smpID)
	if len(body) > 0 {
		f.after = append(f.after, body[0])
	}
	return nil
}

func (f *fakeMSSQL) state() (int, []fakeLogin, []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns, append([]fakeLogin(nil), f.logins...), append([]byte(nil), f.after...)
}

func newMSSQLEnv(t *testing.T, mut ...func(*Database)) *dbEnv {
	t.Helper()
	e := newDBEnv(t, nil, nil)
	caFile := filepath.Join(e.dir, "sql-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.upCA.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Database{Protocol: dbMSSQL, Address: "sql.proxytest.invalid:1433", User: "app", ServerCA: caFile}
	for _, m := range mut {
		m(d)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "SQL_APP", SandboxOnly: true, Database: d})
		c.Sandboxes = append(c.Sandboxes, Sandbox{Name: "bot", Secrets: []string{"SQL=SQL_APP"}})
	})
	e.sync(t)
	e.set(t, "SQL_APP", dbPass)
	return e
}

// testLogin is a client's LOGIN7, laid out here on its own.
type testLogin struct {
	user, password, chpw string
	flags2, flags3       byte
	feature              []byte // FeatureExt, terminator included
	sspi                 []byte
	host, atch           string       // HostName ("host" when empty), AttachDBFilename
	mars                 bool         // asks for MARS in PRELOGIN
	edit                 func([]byte) // changes the finished packet
}

func (tl testLogin) bytes() []byte {
	host := cmp.Or(tl.host, "host")
	fields := [][]byte{ucs2(host), ucs2(tl.user), tdsScramble(ucs2(tl.password)), ucs2("test"), ucs2("127.0.0.1"), nil, ucs2("go"), nil, ucs2("app")}
	flags3 := tl.flags3
	if tl.feature != nil {
		fields[5] = make([]byte, 4)
		flags3 |= 0x10
	}
	b := make([]byte, tdsLoginHeader)
	binary.LittleEndian.PutUint32(b[4:], 0x74000004)
	binary.LittleEndian.PutUint32(b[8:], 4096)
	b[25], b[27] = tl.flags2, flags3
	var data []byte
	at := tdsLoginHeader
	slot := func(off int, v []byte, chars bool) {
		n := len(v)
		if chars {
			n /= 2
		}
		binary.LittleEndian.PutUint16(b[off:], uint16(at))
		binary.LittleEndian.PutUint16(b[off+2:], uint16(n))
		data = append(data, v...)
		at += len(v)
	}
	ext := 0
	for i, v := range fields {
		if i == 5 {
			ext = at
		}
		slot(36+4*i, v, i != 5)
	}
	slot(78, tl.sspi, false)
	slot(82, ucs2(tl.atch), true)
	slot(86, ucs2(tl.chpw), true)
	if tl.feature != nil {
		binary.LittleEndian.PutUint32(data[ext-tdsLoginHeader:], uint32(at))
		data = append(data, tl.feature...)
	}
	binary.LittleEndian.PutUint32(b, uint32(tdsLoginHeader+len(data)))
	out := slices.Concat(b, data)
	if tl.edit != nil {
		tl.edit(out)
	}
	return out
}

// mssqlClient runs PRELOGIN and LOGIN7 on c: the relay's PRELOGIN
// answer and the login's answer.
func mssqlClient(t *testing.T, c net.Conn, l testLogin) (*bufio.Reader, map[byte][]byte, []byte) {
	t.Helper()
	mars := byte(0)
	if l.mars {
		mars = 1
	}
	_ = writeTDS(c, tdsPrelogin, buildPrelogin(map[byte][]byte{tdsOptVersion: {1, 0, 0, 0, 0, 0}, tdsOptEncrypt: {0}, tdsOptInstance: []byte("MSSQLSERVER\x00"), tdsOptMARS: {mars}}))
	r := bufio.NewReader(c)
	typ, body, _, err := readTDS(r, 1<<16)
	if err != nil || typ != tdsReply {
		t.Fatalf("PRELOGIN answer: %v %#x", err, typ)
	}
	opts, err := parsePrelogin(body)
	if err != nil {
		t.Fatal(err)
	}
	_ = writeTDS(c, tdsLogin7, l.bytes())
	typ, body, _, err = readTDS(r, 1<<20)
	if err != nil || typ != tdsReply {
		return r, opts, nil
	}
	return r, opts, body
}

// tdsErrorText is the first ERROR token's message in a login answer.
func tdsErrorText(b []byte) string {
	ack, msg, _, err := mssqlLoginReply(b)
	if ack || err != nil {
		return ""
	}
	return msg
}

func TestDBMSSQL(t *testing.T) {
	e := newMSSQLEnv(t)
	f := startFakeMSSQL(t, e, false, "")
	e.route("93.184.215.14:1433", f.ln)
	c := dialSock(t, e.sock("bot", "SQL", dbMSSQL))
	utf8 := []byte{0x0a, 1, 0, 0, 0, 1, 0xff} // UTF8_SUPPORT, then the terminator
	r, opts, reply := mssqlClient(t, c, testLogin{user: "APP", password: "proxymanaged-placeholder", feature: utf8})
	if v := opts[tdsOptEncrypt]; len(v) != 1 || v[0] != tdsEncryptNot {
		t.Errorf("the relay's PRELOGIN answer: encryption %x", v)
	}
	if ack, msg, _, err := mssqlLoginReply(reply); !ack || err != nil {
		t.Fatalf("login: %q %v", msg, err)
	}
	_, logins, _ := f.state()
	if len(logins) != 1 || !reflect.DeepEqual(logins[0], fakeLogin{user: "app", password: dbPass, server: "sql.proxytest.invalid", db: "app", feature: utf8}) {
		t.Errorf("the server got %+v", logins)
	}
	// A batch passes; a second LOGIN7 ends the session.
	_ = writeTDS(c, tdsBatch, ucs2("select 1"))
	if typ, _, _, err := readTDS(r, 1<<16); err != nil || typ != tdsReply {
		t.Fatalf("batch: %v", err)
	}
	_ = writeTDS(c, tdsLogin7, testLogin{user: "sa", password: "x"}.bytes())
	if _, _, _, err := readTDS(r, 1<<16); err == nil {
		t.Error("a second login was answered")
	}
	_, _, after := f.state()
	if !bytes.Equal(after, []byte{tdsBatch}) {
		t.Errorf("after the login the server got % x", after)
	}
	if bytes.Contains(f.plainBytes(), ucs2("app")) {
		t.Error("the login crossed before TLS")
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "bot" && a.Method == "MSSQL" && a.Event == "close" && a.Host == "sql.proxytest.invalid:1433"
	})
}

func TestDBMSSQLRefusals(t *testing.T) {
	cases := []struct {
		name   string
		login  testLogin
		mode   string
		want   string
		dialed bool
	}{
		{name: "another user", login: testLogin{user: "sa"}, want: "logs in as 'app'"},
		{name: "windows auth", login: testLogin{user: "app", flags2: 0x80, sspi: []byte("NTLMSSP")}, want: "Windows authentication"},
		{name: "password change", login: testLogin{user: "app", flags3: 0x01, chpw: "new-password"}, want: "password change"},
		{name: "fedauth", login: testLogin{user: "app", feature: []byte{0x02, 1, 0, 0, 0, 0x02, 0xff}}, want: "Entra ID"},
		{name: "attach a database file", login: testLogin{user: "app", atch: "/tmp/x.mdf"}, want: "AttachDBFilename"},
		{name: "a field over its limit", login: testLogin{user: "app", host: strings.Repeat("h", 129)}, want: "HostName over 128 characters"},
		{name: "overlapping fields", login: testLogin{user: "app", edit: func(b []byte) { copy(b[48:50], b[36:38]) }}, want: "fields overlap"},
		{name: "server without TLS", login: testLogin{user: "app"}, mode: "notls", want: "won't encrypt", dialed: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newMSSQLEnv(t)
			f := startFakeMSSQL(t, e, false, tc.mode)
			e.route("93.184.215.14:1433", f.ln)
			_, _, reply := mssqlClient(t, dialSock(t, e.sock("bot", "SQL", dbMSSQL)), tc.login)
			if ack, _, _, _ := mssqlLoginReply(reply); ack || !strings.Contains(tdsErrorText(reply), tc.want) {
				t.Errorf("got %q, want an error with %q", tdsErrorText(reply), tc.want)
			}
			n, logins, _ := f.state()
			if (n > 0) != tc.dialed || len(logins) != 0 {
				t.Errorf("server dialed %d times, %d logins", n, len(logins))
			}
			if bytes.Contains(f.plainBytes(), ucs2(dbPass)) || bytes.Contains(f.plainBytes(), tdsScramble(ucs2(dbPass))) {
				t.Error("the password crossed in plain")
			}
		})
	}
}

func TestDBMSSQLServerAnswers(t *testing.T) {
	t.Run("wrong stored password: the server's refusal", func(t *testing.T) {
		e := newMSSQLEnv(t)
		f := startFakeMSSQL(t, e, false, "")
		e.route("93.184.215.14:1433", f.ln)
		e.set(t, "SQL_APP", dbPass2)
		_, _, reply := mssqlClient(t, dialSock(t, e.sock("bot", "SQL", dbMSSQL)), testLogin{user: "app"})
		if msg := tdsErrorText(reply); msg != "Login failed for user 'app'." {
			t.Errorf("got %q", msg)
		}
	})
	t.Run("a refusal quoting the password", func(t *testing.T) {
		e := newMSSQLEnv(t)
		f := startFakeMSSQL(t, e, false, "echo")
		e.route("93.184.215.14:1433", f.ln)
		e.set(t, "SQL_APP", dbPass2)
		_, _, reply := mssqlClient(t, dialSock(t, e.sock("bot", "SQL", dbMSSQL)), testLogin{user: "app"})
		if msg := tdsErrorText(reply); strings.Contains(msg, dbPass2) || !strings.Contains(msg, "refused the login") {
			t.Errorf("got %q", msg)
		}
	})
	t.Run("tls implicit (TDS 8 strict)", func(t *testing.T) {
		e := newMSSQLEnv(t, func(d *Database) { d.TLS = "implicit" })
		f := startFakeMSSQL(t, e, true, "")
		e.route("93.184.215.14:1433", f.ln)
		_, _, reply := mssqlClient(t, dialSock(t, e.sock("bot", "SQL", dbMSSQL)), testLogin{user: "app"})
		if ack, msg, _, _ := mssqlLoginReply(reply); !ack {
			t.Errorf("strict login: %q", msg)
		}
	})
	// TLS 1.3 inside PRELOGIN: the server's post-handshake messages
	// (session tickets) don't confuse the switch to plain TLS records.
	t.Run("in-band TLS 1.3", func(t *testing.T) {
		e := newMSSQLEnv(t)
		f := startFakeMSSQL(t, e, false, "tls13")
		e.route("93.184.215.14:1433", f.ln)
		c := dialSock(t, e.sock("bot", "SQL", dbMSSQL))
		r, _, reply := mssqlClient(t, c, testLogin{user: "app"})
		if ack, msg, _, _ := mssqlLoginReply(reply); !ack {
			t.Fatalf("login: %q", msg)
		}
		_ = writeTDS(c, tdsBatch, ucs2("select 1"))
		if typ, _, _, err := readTDS(r, 1<<16); err != nil || typ != tdsReply {
			t.Errorf("batch: %v", err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.tlsVer != tls.VersionTLS13 {
			t.Errorf("TLS version %#x", f.tlsVer)
		}
	})
	t.Run("a client starting TLS on the socket", func(t *testing.T) {
		e := newMSSQLEnv(t)
		f := startFakeMSSQL(t, e, false, "")
		e.route("93.184.215.14:1433", f.ln)
		c := dialSock(t, e.sock("bot", "SQL", dbMSSQL))
		_, _ = c.Write([]byte{0x16, 3, 1, 0, 1, 1})
		if n, _ := c.Read(make([]byte, 16)); n != 0 {
			t.Errorf("answered %d bytes", n)
		}
		if n, _, _ := f.state(); n != 0 {
			t.Error("dialed the server")
		}
	})
	t.Run("no stored value: told after the PRELOGIN", func(t *testing.T) {
		e := newMSSQLEnv(t)
		os.Remove(filepath.Join(e.storeDir, "SQL_APP"))
		e.set(t, "OTHER", "x") // drops the cache
		_, _, reply := mssqlClient(t, dialSock(t, e.sock("bot", "SQL", dbMSSQL)), testLogin{user: "app"})
		if msg := tdsErrorText(reply); !strings.Contains(msg, "isn't available") {
			t.Errorf("got %q", msg)
		}
	})
}

// The access log names the TLS version the relay and the server
// agreed on, on the session's open and close lines: what the rig reads
// to record a real SQL Server's choice for each binding.
func TestDBMSSQLAccessTLS(t *testing.T) {
	for _, tc := range []struct {
		name, mode, want string
		strict           bool
	}{
		{name: "in-band, a server that stops at 1.2", want: "1.2"},
		{name: "in-band TLS 1.3", mode: "tls13", want: "1.3"},
		{name: "strict (TDS 8)", strict: true, want: "1.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newMSSQLEnv(t, func(d *Database) {
				if tc.strict {
					d.TLS = "implicit"
				}
			})
			f := startFakeMSSQL(t, e, tc.strict, tc.mode)
			e.route("93.184.215.14:1433", f.ln)
			c := dialSock(t, e.sock("bot", "SQL", dbMSSQL))
			if _, _, reply := mssqlClient(t, c, testLogin{user: "app"}); !mssqlAcked(reply) {
				t.Fatalf("login: %q", tdsErrorText(reply))
			}
			if a := e.expectAccess(t, func(a access) bool { return a.Method == "MSSQL" && a.Event == "open" }); a.TLS != tc.want {
				t.Errorf("open line: tls %q, want %q", a.TLS, tc.want)
			}
			c.Close()
			if a := e.expectAccess(t, func(a access) bool { return a.Method == "MSSQL" && a.Event == "close" }); a.TLS != tc.want {
				t.Errorf("close line: tls %q, want %q", a.TLS, tc.want)
			}
		})
	}
}

func mssqlAcked(reply []byte) bool {
	ack, _, _, err := mssqlLoginReply(reply)
	return ack && err == nil
}

// Fields past TDS's limits, overlapping ones and a login the relay
// would rebuild past 64 KiB are refused, never a panic in build.
func TestLogin7Limits(t *testing.T) {
	big := func(n int) []byte { // FeatureExt of n bytes: one unknown feature
		f := make([]byte, n)
		f[0] = 0x0a
		binary.LittleEndian.PutUint32(f[1:], uint32(n-6))
		f[n-1] = 0xff
		return f
	}
	for _, tc := range []struct {
		name string
		l    testLogin
		want string
	}{
		{"host name", testLogin{user: "app", host: strings.Repeat("h", 129)}, "HostName over 128"},
		{"user name", testLogin{user: strings.Repeat("u", 129)}, "UserName over 128"},
		{"attach file", testLogin{user: "app", atch: strings.Repeat("f", 261)}, "AttachDBFilename over 260"},
		{"user over the host name", testLogin{user: "app", edit: func(b []byte) { copy(b[40:42], b[36:38]) }}, "fields overlap"},
		{"user name over the feature ext", testLogin{user: "app", feature: []byte{0x0a, 1, 0, 0, 0, 1, 0xff}, edit: func(b []byte) {
			ext := int(binary.LittleEndian.Uint16(b[56:])) // Extension: FeatureExt's offset
			copy(b[40:42], b[ext:ext+2])                   // UserName there
		}}, "fields overlap"},
		{"over 64 KiB rebuilt", testLogin{user: "app", feature: big(70000)}, "64 KiB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseLogin7(tc.l.bytes())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	// Every field at its limit still builds.
	l, err := parseLogin7(testLogin{user: strings.Repeat("u", 128), host: strings.Repeat("h", 128), feature: big(60000)}.bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.build(strings.Repeat("u", 128), strings.Repeat("p", 128), strings.Repeat("s", 120)); err != nil {
		t.Error(err)
	}
}

func TestLogin7RoundTrip(t *testing.T) {
	in := testLogin{user: "app", password: "p", feature: []byte{0x0a, 1, 0, 0, 0, 1, 0xff}}.bytes()
	l, err := parseLogin7(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := l.build("app", "pässwörd-☃", "sql.example")
	if err != nil {
		t.Fatal(err)
	}
	l2, err := parseLogin7(out)
	if err != nil {
		t.Fatal(err)
	}
	if fromUCS2(l2.fields[l7User]) != "app" || fromUCS2(l2.fields[l7Server]) != "sql.example" || !bytes.Equal(l2.featureExt, l.featureExt) ||
		!bytes.Equal(l2.fields[l7Pass], tdsScramble(ucs2("pässwörd-☃"))) || fromUCS2(l2.fields[8]) != "app" {
		t.Errorf("rebuilt: %+v", l2)
	}
	if _, err := l.build("app", strings.Repeat("p", 129), "sql.example"); err == nil || !strings.Contains(err.Error(), "128") {
		t.Errorf("a 129-character password: %v", err)
	}
	if _, err := l.build("app", "p", strings.Repeat("s", 129)+".example"); err == nil {
		t.Error("a 137-character server name built")
	}
	for _, bad := range [][]byte{in[:50], append(in[:len(in)-1:len(in)-1], 0)} {
		if _, err := parseLogin7(bad); err == nil {
			t.Errorf("accepted %d bytes", len(bad))
		}
	}
}

// A panic in a relay goroutine (login or pipe) fails that session: the
// client hears it, the access log gets its line, and the stack is
// logged once for the binding and site, not on every attempt.
func TestDBRelayPanic(t *testing.T) {
	e := newMSSQLEnv(t)
	f := startFakeMSSQL(t, e, false, "")
	e.route("93.184.215.14:1433", f.ln)
	var stage atomic.Value // read by the relay's goroutines
	stage.Store("")
	boom := func(s string) { // two panic sites: each gets its stack once
		switch {
		case s != stage.Load():
		case s == "login":
			panic("boom at login")
		default:
			panic("boom at " + s)
		}
	}
	dbPanicHook.Store(&boom)
	t.Cleanup(func() { dbPanicHook.Store(nil) })
	reasons := func(event string) []string {
		var out []string
		for _, a := range e.accessEntries(t) {
			if a.Method == "MSSQL" && a.Event == event {
				out = append(out, a.Reason)
			}
		}
		return out
	}

	stage.Store("login")
	for range 2 {
		_, _, reply := mssqlClient(t, dialSock(t, e.sock("bot", "SQL", dbMSSQL)), testLogin{user: "app"})
		if got := tdsErrorText(reply); !strings.Contains(got, "the relay failed") {
			t.Errorf("login panic: client got %q", got)
		}
	}
	waitFor(t, "two login lines", func() bool { return len(reasons("")) == 2 })
	if got := reasons(""); got[0] != "relay panic" || got[1] != "relay panic" {
		t.Errorf("access reasons: %q", got)
	}

	stage.Store("pipe")
	c := dialSock(t, e.sock("bot", "SQL", dbMSSQL))
	if _, _, reply := mssqlClient(t, c, testLogin{user: "app"}); tdsErrorText(reply) != "" {
		t.Fatalf("login: %q", tdsErrorText(reply))
	}
	waitFor(t, "the close line", func() bool { return len(reasons("close")) == 1 })
	if got := reasons("close"); got[0] != "relay panic" {
		t.Errorf("pipe panic: close reason %q", got)
	}
	if n := strings.Count(e.logBuf.String(), `"stack"`); n != 2 {
		t.Errorf("%d stacks in the log, want 2 (one a site)", n)
	}
	if n := strings.Count(e.logBuf.String(), "boom at"); n != 3 {
		t.Errorf("%d panics logged, want 3", n)
	}
}

// smpFrame is a MARS frame (MC-SMP): header, then payload.
func smpFrame(flags byte, payload []byte) []byte {
	h := make([]byte, smpHeader, smpHeader+len(payload))
	h[0], h[1] = smpID, flags
	binary.LittleEndian.PutUint32(h[4:], uint32(smpHeader+len(payload)))
	binary.LittleEndian.PutUint32(h[12:], 4) // window
	return append(h, payload...)
}

// MARS frames pass only when MARS was agreed, and the TDS packet in a
// DATA frame follows a bare packet's rules: a LOGIN7 in one ends the
// session.
func TestDBMSSQLMARS(t *testing.T) {
	batch := slices.Concat(tdsHeader(tdsBatch, true, 16, 1), ucs2("select 1"))
	session := func(t *testing.T, mars bool) (net.Conn, *fakeMSSQL) {
		t.Helper()
		e := newMSSQLEnv(t)
		f := startFakeMSSQL(t, e, false, "")
		e.route("93.184.215.14:1433", f.ln)
		c := dialSock(t, e.sock("bot", "SQL", dbMSSQL))
		if _, opts, reply := mssqlClient(t, c, testLogin{user: "app", mars: mars}); tdsErrorText(reply) != "" || !bytes.Equal(opts[tdsOptMARS], []byte{map[bool]byte{false: 0, true: 1}[mars]}) {
			t.Fatalf("login: %q, MARS %x", tdsErrorText(reply), opts[tdsOptMARS])
		}
		return c, f
	}
	closed := func(t *testing.T, c net.Conn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("session still open: %v", err)
		}
	}
	t.Run("without MARS", func(t *testing.T) {
		c, f := session(t, false)
		_, _ = c.Write(smpFrame(smpSYN, nil))
		closed(t, c)
		if _, _, after := f.state(); len(after) != 0 {
			t.Errorf("the server got % x", after)
		}
	})
	t.Run("with MARS", func(t *testing.T) {
		c, f := session(t, true)
		_, _ = c.Write(smpFrame(smpSYN, nil))
		_, _ = c.Write(smpFrame(smpData, batch))
		waitFor(t, "the frames", func() bool { _, _, after := f.state(); return len(after) == 3 })
		_, _ = c.Write(smpFrame(smpData, testLogin{user: "sa"}.bytes()[:40])) // a LOGIN7's start: refused on its type
		closed(t, c)
		if _, _, after := f.state(); !bytes.Equal(after, []byte{smpID, smpID, tdsBatch}) {
			t.Errorf("the server got % x", after)
		}
	})
	for name, frame := range map[string][]byte{
		"a DATA frame's TDS length wrong": smpFrame(smpData, slices.Concat(tdsHeader(tdsBatch, true, 92, 1), ucs2("select 1"))),
		"a SYN with a payload":            smpFrame(smpSYN, batch),
		"unknown flags":                   smpFrame(0x10, nil),
	} {
		t.Run(name, func(t *testing.T) {
			c, f := session(t, true)
			_, _ = c.Write(frame)
			closed(t, c)
			if _, _, after := f.state(); len(after) != 0 {
				t.Errorf("the server got % x", after)
			}
		})
	}
}

// panicSite names the line that panicked, not the recover's.
func TestPanicSite(t *testing.T) {
	var site string
	func() {
		defer func() { site = newDBPanic(recover(), debug.Stack()).site }()
		panic("here") // the site
	}()
	if !strings.Contains(site, "dbrelay_mssql_test.go:") {
		t.Errorf("site %q", site)
	}
}
