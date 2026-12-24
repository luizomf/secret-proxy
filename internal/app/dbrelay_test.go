package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// Database relays against fake servers that misbehave on purpose. The
// real servers and clients are in deploy/db-rig.

const (
	dbPass  = "db-REALPASSWORD-0123456789abcdef"
	dbPass2 = "db-OTHERPASSWORD-9876543210fedcba"
)

// dbEnv is a test proxy with database secrets and a sandbox granted some.
type dbEnv struct {
	*testEnv
	root string
}

func newDBEnv(t *testing.T, secrets []Secret, sbs []Sandbox) *dbEnv {
	t.Helper()
	e := newTestEnv(t)
	e.proxy.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "internal-db.proxytest.invalid" {
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		}
		return []netip.Addr{netip.MustParseAddr(publicIP)}, nil
	}
	root := shortDir(t)
	e.editConfig(t, func(c *Config) {
		c.SandboxDir = root
		c.Secrets = append(c.Secrets, secrets...)
		c.Sandboxes = append(c.Sandboxes, sbs...)
	})
	e.ensureBundle(t)
	d := &dbEnv{e, root}
	d.sync(t)
	t.Cleanup(func() {
		// No log holds a database password, in any of its forms.
		files, _ := filepath.Glob(filepath.Join(e.proxyCA.Dir, "access*.log*"))
		all := e.logBuf.String()
		for _, f := range files {
			b, _ := os.ReadFile(f)
			all += string(b)
		}
		for _, v := range []string{dbPass, dbPass2, base64.StdEncoding.EncodeToString([]byte(dbPass))} {
			if strings.Contains(all, v) {
				t.Errorf("a log holds a database password")
			}
		}
	})
	return d
}

func (d *dbEnv) sync(t *testing.T) {
	t.Helper()
	if err := errors.Join(d.proxy.syncDBRelays(), d.proxy.syncSandboxes()); err != nil {
		t.Fatal(err)
	}
}

func (d *dbEnv) set(t *testing.T, name, v string) {
	t.Helper()
	if err := (store.DirStore{Dir: d.storeDir}).Set(name, v); err != nil {
		t.Fatal(err)
	}
	d.proxy.config()
	_, c := d.proxy.snapshot()
	c.Forget(name)
}

// route sends the proxy's dials to addr to a local listener.
func (d *dbEnv) route(addr string, ln net.Listener) {
	d.mu.Lock()
	if d.routes == nil {
		d.routes = map[string]string{}
	}
	d.routes[addr] = ln.Addr().String()
	d.mu.Unlock()
}

func (d *dbEnv) sock(sandbox, as, proto string) string {
	return filepath.Join(d.root, sandbox, "db", as, dbSocketName[proto])
}

func dialSock(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

// ---- a fake Postgres server ----

type fakePG struct {
	t        *testing.T
	ln       net.Listener
	user     string
	password string
	mode     string // scram (default), md5, cleartext, badsig, lowiter, skipfinal, thenmd5, nossl
	tlsCfg   *tls.Config

	mu      sync.Mutex
	got     bytes.Buffer // every byte any client sent
	conns   int
	cancels int
	params  map[string]string
	cbUsed  string // the gs2 header of the last SCRAM exchange
}

func startFakePG(t *testing.T, user, password, mode string, tlsCfg *tls.Config) *fakePG {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakePG{t: t, ln: ln, user: user, password: password, mode: mode, tlsCfg: tlsCfg}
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

type recConn struct {
	net.Conn
	f *fakePG
}

func (r recConn) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.f.mu.Lock()
	r.f.got.Write(b[:n])
	r.f.mu.Unlock()
	return n, err
}

// state is what the server saw so far: connections, the last startup's
// parameters, the last SCRAM mechanism and gs2 header.
func (f *fakePG) state() (int, map[string]string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns, f.params, f.cbUsed
}

func (f *fakePG) setMode(m string) {
	f.mu.Lock()
	f.mode = m
	f.mu.Unlock()
}

func (f *fakePG) saw(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return bytes.Contains(f.got.Bytes(), []byte(s))
}

func (f *fakePG) serve(raw net.Conn) {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	f.mu.Lock()
	f.conns++
	mode := f.mode
	f.mu.Unlock()
	c := raw
	r := bufio.NewReader(c)
	var body []byte
	var cs *tls.ConnectionState
	for {
		b, err := readPGStartup(r)
		if err != nil {
			return
		}
		code := binary.BigEndian.Uint32(b)
		if code == pgSSLRequest {
			if f.tlsCfg == nil || mode == "nossl" {
				c.Write([]byte{'N'})
				continue
			}
			c.Write([]byte{'S'})
			tc := tls.Server(raw, f.tlsCfg)
			if tc.Handshake() != nil {
				return
			}
			st := tc.ConnectionState()
			cs = &st
			c = recConn{tc, f}
			r = bufio.NewReader(c)
			continue
		}
		if code == pgCancelRequest {
			f.mu.Lock()
			f.cancels++
			f.mu.Unlock()
			return
		}
		body = b
		break
	}
	if cs == nil {
		c = recConn{raw, f}
		f.mu.Lock()
		f.got.Write(body) // read before the recorder: keep it too
		f.mu.Unlock()
	}
	params, _ := parsePGParams(body[4:])
	f.mu.Lock()
	f.params = map[string]string{}
	for _, p := range params {
		f.params[p.k] = p.v
	}
	f.mu.Unlock()
	fail := func(code, msg string) {
		var b []byte
		for _, x := range []string{"SFATAL", "C" + code, "M" + msg} {
			b = append(append(b, x...), 0)
		}
		c.Write(pgMsg('E', append(b, 0)))
	}
	auth := func(code uint32, data []byte) {
		c.Write(pgMsg('R', append(binary.BigEndian.AppendUint32(nil, code), data...)))
	}
	readP := func() []byte {
		t, m, err := readPGMsg(r, 1<<16)
		if err != nil || t != 'p' {
			return nil
		}
		return m
	}
	switch mode {
	case "cleartext":
		auth(3, nil)
		m := readP()
		if string(m) != f.password+"\x00" {
			fail("28P01", "password authentication failed")
			return
		}
	case "md5":
		salt := []byte{1, 2, 3, 4}
		auth(5, salt)
		m := readP()
		inner := md5.Sum([]byte(f.password + f.user))
		outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), salt...))
		if string(m) != "md5"+hex.EncodeToString(outer[:])+"\x00" {
			fail("28P01", "password authentication failed")
			return
		}
	default: // SCRAM-SHA-256, with -PLUS over TLS
		mechs := "SCRAM-SHA-256\x00"
		if cs != nil {
			mechs = "SCRAM-SHA-256-PLUS\x00" + mechs
		}
		auth(10, []byte(mechs+"\x00"))
		m := readP()
		mech, rest, _ := bytes.Cut(m, []byte{0})
		if len(rest) < 4 {
			return
		}
		first := string(rest[4:])
		parts := strings.SplitN(first, ",", 3) // gs2 cb flag, authzid, bare
		if len(parts) != 3 {
			return
		}
		gs2 := parts[0] + "," + parts[1] + ","
		f.mu.Lock()
		f.cbUsed = string(mech) + " " + gs2
		f.mu.Unlock()
		bare := parts[2]
		cnonce := bare[strings.Index(bare, "r=")+2:]
		salt := []byte("saltsaltsalt")
		iter := 4096
		if mode == "lowiter" {
			iter = 100
		}
		sfirst := fmt.Sprintf("r=%sSERVERNONCE,s=%s,i=%d", cnonce, base64.StdEncoding.EncodeToString(salt), iter)
		auth(11, []byte(sfirst))
		final := string(readP())
		finalBare, proof64, ok := strings.CutLast(final, ",p=")
		if !ok {
			return
		}
		var cb []byte
		if strings.HasPrefix(gs2, "p=") { // the hash of the server's own certificate
			leaf, _ := x509.ParseCertificate(f.tlsCfg.Certificates[0].Certificate[0])
			cb = tlsServerEndPoint(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
		}
		if !strings.HasPrefix(finalBare, "c="+base64.StdEncoding.EncodeToString(append([]byte(gs2), cb...))+",") {
			fail("08P01", "channel binding mismatch")
			return
		}
		salted, _ := pbkdf2.Key(sha256.New, f.password, salt, iter, 32)
		mac := func(k []byte, s string) []byte { h := hmac.New(sha256.New, k); h.Write([]byte(s)); return h.Sum(nil) }
		ck := mac(salted, "Client Key")
		stored := sha256.Sum256(ck)
		authMsg := bare + "," + sfirst + "," + finalBare
		proof, _ := base64.StdEncoding.DecodeString(proof64)
		sig := mac(stored[:], authMsg)
		if len(proof) != len(sig) {
			return
		}
		key := make([]byte, len(sig))
		for i := range sig {
			key[i] = proof[i] ^ sig[i]
		}
		if sha256.Sum256(key) != stored {
			fail("28P01", "password authentication failed for user \""+f.user+"\"")
			return
		}
		ssig := mac(mac(salted, "Server Key"), authMsg)
		if mode == "badsig" {
			ssig[0] ^= 1
		}
		if mode != "skipfinal" {
			auth(12, []byte("v="+base64.StdEncoding.EncodeToString(ssig)))
		}
		if mode == "thenmd5" { // a second method after SCRAM
			auth(5, []byte{1, 2, 3, 4})
			_, _, _ = readPGMsg(r, 1<<10)
		}
	}
	auth(0, nil)
	c.Write(pgMsg('S', []byte("server_version\x0017.0\x00")))
	c.Write(pgMsg('K', []byte{0, 0, 0, 42, 0, 0, 0, 7}))
	c.Write(pgMsg('Z', []byte{'I'}))
	for {
		t, m, err := readPGMsg(r, 1<<20)
		if err != nil || t == 'X' {
			return
		}
		if t == 'Q' {
			c.Write(pgMsg('C', append([]byte("SELECT 1 "+strings.TrimRight(string(m), "\x00")), 0)))
			c.Write(pgMsg('Z', []byte{'I'}))
		}
	}
}

// pgClient logs in through the relay and returns the messages up to the
// first ReadyForQuery (or the error).
func pgClient(t *testing.T, c net.Conn, user string, extra ...string) (*bufio.Reader, []byte, string) {
	t.Helper()
	body := binary.BigEndian.AppendUint32(nil, 3<<16)
	kv := append([]string{"user", user, "database", "app"}, extra...)
	for _, s := range kv {
		body = append(append(body, s...), 0)
	}
	body = append(body, 0)
	// libpq's order: SSLRequest first, then the startup.
	c.Write(pgStartupPacket(binary.BigEndian.AppendUint32(nil, pgSSLRequest)))
	var one [1]byte
	if _, err := io.ReadFull(c, one[:]); err != nil || one[0] != 'N' {
		t.Fatalf("SSLRequest answer %q %v", one, err)
	}
	c.Write(pgStartupPacket(body))
	r := bufio.NewReader(c)
	var types []byte
	for {
		typ, m, err := readPGMsg(r, 1<<20)
		if err != nil {
			return r, types, "EOF"
		}
		types = append(types, typ)
		if typ == 'E' {
			return r, types, pgErrorText(m)
		}
		if typ == 'R' && binary.BigEndian.Uint32(m) != 0 {
			t.Fatalf("the relay passed an authentication request on: %d", binary.BigEndian.Uint32(m))
		}
		if typ == 'Z' {
			return r, types, ""
		}
	}
}

func pgDB(name, addr, user string, mut ...func(*Database)) Secret {
	d := &Database{Protocol: dbPostgres, Address: addr, User: user, TLS: "off"}
	for _, m := range mut {
		m(d)
	}
	return Secret{Name: name, SandboxOnly: true, Database: d}
}

func TestDBPostgresLogin(t *testing.T) {
	e := newDBEnv(t, []Secret{pgDB("PG_APP", "db.proxytest.invalid:5432", "app")},
		[]Sandbox{{Name: "bot", Secrets: []string{"PG=PG_APP"}}})
	e.set(t, "PG_APP", dbPass)
	f := startFakePG(t, "app", dbPass, "scram", nil)
	e.route("93.184.215.14:5432", f.ln)

	c := dialSock(t, e.sock("bot", "PG", dbPostgres))
	r, types, errText := pgClient(t, c, "app")
	if errText != "" || string(types) != "RSKZ" {
		t.Fatalf("login: %q %q", types, errText)
	}
	c.Write(pgMsg('Q', []byte("select current_user\x00")))
	typ, m, _ := readPGMsg(r, 1<<20)
	if typ != 'C' || !strings.Contains(string(m), "select current_user") {
		t.Fatalf("query: %c %q", typ, m)
	}
	if _, params, _ := f.state(); params["user"] != "app" || params["database"] != "app" {
		t.Errorf("server saw %v", params)
	}
	if f.saw(dbPass) {
		t.Error("the password crossed the wire (SCRAM sends a proof only)")
	}
	c.Close()
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "bot" && a.Method == "POSTGRES" && a.Event == "close" && a.Verdict == verdictSwapped && a.Host == "db.proxytest.invalid:5432"
	})

	// A wrong stored password: the client hears the server's refusal.
	e.set(t, "PG_APP", dbPass2)
	_, _, errText = pgClient(t, dialSock(t, e.sock("bot", "PG", dbPostgres)), "app")
	if !strings.Contains(errText, "28P01") {
		t.Errorf("wrong password: %q", errText)
	}
}

func TestDBPostgresRefusals(t *testing.T) {
	cases := []struct {
		mode, user string
		db         func(*Database)
		extra      []string
		want       string // in the client's error
		dialed     bool   // the server was reached
		sentPass   bool   // ...and may have seen the password (no: never)
	}{
		{mode: "scram", user: "postgres", want: `logs in as "app"`},
		{mode: "scram", user: "app", extra: []string{"replication", "database"}, want: "replication"},
		{mode: "cleartext", user: "app", want: "08001", dialed: true},
		{mode: "md5", user: "app", want: "08001", dialed: true},
		{mode: "badsig", user: "app", want: "08001", dialed: true},
		{mode: "skipfinal", user: "app", want: "08001", dialed: true},
		{mode: "thenmd5", user: "app", want: "second authentication method", dialed: true},
		{mode: "lowiter", user: "app", want: "08001", dialed: true},
	}
	for _, tc := range cases {
		t.Run(tc.mode+"-"+tc.user+strings.Join(tc.extra, ""), func(t *testing.T) {
			e := newDBEnv(t, []Secret{pgDB("PG_APP", "db.proxytest.invalid:5432", "app")},
				[]Sandbox{{Name: "bot", Secrets: []string{"PG_APP"}}})
			e.set(t, "PG_APP", dbPass)
			f := startFakePG(t, "app", dbPass, tc.mode, nil)
			e.route("93.184.215.14:5432", f.ln)
			_, types, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), tc.user, tc.extra...)
			if !strings.Contains(errText, tc.want) || bytes.Contains(types, []byte{'Z'}) {
				t.Errorf("got %q %q, want an error with %q", types, errText, tc.want)
			}
			if n, _, _ := f.state(); (n > 0) != tc.dialed {
				t.Errorf("server dialed: %v", n > 0)
			}
			if f.saw(dbPass) {
				t.Error("the server got the password")
			}
		})
	}
}

func TestDBPostgresMD5Allowed(t *testing.T) {
	e := newDBEnv(t, []Secret{pgDB("PG_APP", "db.proxytest.invalid:5432", "app", func(d *Database) { d.AllowMD5 = true })},
		[]Sandbox{{Name: "bot", Secrets: []string{"PG_APP"}}})
	e.set(t, "PG_APP", dbPass)
	f := startFakePG(t, "app", dbPass, "md5", nil)
	e.route("93.184.215.14:5432", f.ln)
	if _, types, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); errText != "" || string(types) != "RSKZ" {
		t.Fatalf("md5 login: %q %q", types, errText)
	}
}

func TestDBPostgresTLS(t *testing.T) {
	newE := func(t *testing.T, mode string, ca bool) (*dbEnv, *fakePG) {
		t.Helper()
		e := newDBEnv(t, nil, nil)
		caFile := filepath.Join(e.dir, "db-ca.pem")
		must(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.upCA.Certificate().Raw}), 0o644))
		e.editConfig(t, func(c *Config) {
			c.Secrets = append(c.Secrets, pgDB("PG_APP", "db.proxytest.invalid:5432", "app", func(d *Database) {
				d.TLS = "verify"
				d.AllowCleartext = mode == "cleartext"
				if ca {
					d.ServerCA = caFile
				}
			}))
			c.Sandboxes = append(c.Sandboxes, Sandbox{Name: "bot", Secrets: []string{"PG_APP"}})
		})
		e.sync(t)
		e.set(t, "PG_APP", dbPass)
		leaf := multiLeaf(t, e.upCA, []string{"db.proxytest.invalid"})
		f := startFakePG(t, "app", dbPass, mode, &tls.Config{Certificates: []tls.Certificate{leaf}})
		e.route("93.184.215.14:5432", f.ln)
		return e, f
	}
	t.Run("plus", func(t *testing.T) {
		e, f := newE(t, "cleartext", true)
		if _, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); errText != "" {
			t.Fatalf("cleartext over checked TLS: %q", errText)
		}
		e.editConfig(t, func(c *Config) { c.Secrets[len(c.Secrets)-1].Database.AllowCleartext = false })
		e.sync(t)
		if _, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); !strings.Contains(errText, "allow_cleartext is off") {
			t.Fatalf("cleartext without allow_cleartext: %q", errText)
		}
		f.setMode("scram")
		if _, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); errText != "" {
			t.Fatalf("scram over TLS: %q", errText)
		}
		if _, _, cb := f.state(); cb != "SCRAM-SHA-256-PLUS p=tls-server-end-point,," {
			t.Errorf("channel binding: %q", cb)
		}
	})
	t.Run("server says no", func(t *testing.T) {
		e, f := newE(t, "nossl", true)
		_, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app")
		if !strings.Contains(errText, "refused TLS") || f.saw("user\x00app") {
			t.Errorf("no TLS: %q (startup sent in plain: %v)", errText, f.saw("user\x00app"))
		}
	})
	t.Run("server_ca alone", func(t *testing.T) {
		e, _ := newE(t, "scram", true)
		e.proxy.mu.Lock()
		e.proxy.RootCAs = x509.NewCertPool() // trusts nothing: server_ca must vouch
		e.proxy.mu.Unlock()
		if _, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); errText != "" {
			t.Errorf("server_ca: %q", errText)
		}
		// The shared TLS path names its version in the access log too.
		if a := e.expectAccess(t, func(a access) bool { return a.Method == "POSTGRES" && a.Event == "open" }); a.TLS != "1.3" {
			t.Errorf("open line: tls %q, want 1.3", a.TLS)
		}
	})
	t.Run("unknown CA", func(t *testing.T) {
		// Not server_ca: the test proxy's roots know the fake's CA, so
		// take them away to stand for "signed by someone else".
		e, f := newE(t, "scram", false)
		e.proxy.mu.Lock()
		e.proxy.RootCAs = nil
		e.proxy.mu.Unlock()
		_, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app")
		if !strings.Contains(errText, "TLS") || f.saw("user\x00app") {
			t.Errorf("unknown CA: %q", errText)
		}
	})
}

func TestDBPostgresCancel(t *testing.T) {
	e := newDBEnv(t, []Secret{pgDB("PG_APP", "db.proxytest.invalid:5432", "app")},
		[]Sandbox{{Name: "bot", Secrets: []string{"PG_APP"}}})
	e.set(t, "PG_APP", dbPass)
	f := startFakePG(t, "app", dbPass, "scram", nil)
	e.route("93.184.215.14:5432", f.ln)
	c := dialSock(t, e.sock("bot", "PG_APP", dbPostgres))
	c.Write(pgStartupPacket(append(binary.BigEndian.AppendUint32(nil, pgCancelRequest), 0, 0, 0, 42, 0, 0, 0, 7)))
	io.Copy(io.Discard, c)
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		f.mu.Lock()
		n := f.cancels
		f.mu.Unlock()
		if n == 1 {
			return
		}
	}
	t.Error("the cancel request didn't reach the server")
}

// Sockets follow the grants: each sandbox reaches only its own servers,
// a revoked grant closes the socket and its open sessions, and the host
// gets a loopback port only with listen.
func TestDBRelaySockets(t *testing.T) {
	e := newDBEnv(t, []Secret{
		pgDB("PG_A", "a.proxytest.invalid:5432", "app"),
		pgDB("PG_B", "b.proxytest.invalid:5433", "bob"),
	}, []Sandbox{
		{Name: "one", Secrets: []string{"PG_A"}},
		{Name: "two", Secrets: []string{"PG_B"}},
	})
	e.set(t, "PG_A", dbPass)
	e.set(t, "PG_B", dbPass2)
	fa := startFakePG(t, "app", dbPass, "scram", nil)
	fb := startFakePG(t, "bob", dbPass2, "scram", nil)
	e.route("93.184.215.14:5432", fa.ln)
	e.route("93.184.215.14:5433", fb.ln)
	if _, err := os.Stat(e.sock("one", "PG_B", dbPostgres)); err == nil {
		t.Fatal("sandbox one has a socket for PG_B")
	}
	c := dialSock(t, e.sock("one", "PG_A", dbPostgres))
	if _, _, errText := pgClient(t, c, "app"); errText != "" {
		t.Fatal(errText)
	}
	if _, _, errText := pgClient(t, dialSock(t, e.sock("two", "PG_B", dbPostgres)), "bob"); errText != "" {
		t.Fatal(errText)
	}
	if na, _, _ := fa.state(); na != 1 {
		t.Errorf("connections to a: %d", na)
	}
	if nb, _, _ := fb.state(); nb != 1 {
		t.Errorf("connections to b: %d", nb)
	}
	// Revoke one's grant: its socket goes, and so does the open session.
	e.editConfig(t, func(c *Config) { c.Sandboxes[0].Secrets = nil })
	e.sync(t)
	if _, err := os.Stat(e.sock("one", "PG_A", dbPostgres)); err == nil {
		t.Error("the socket outlived its grant")
	}
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the open session outlived its grant: %v", err)
	}
	// The host: only with listen, on loopback.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	e.editConfig(t, func(c *Config) {
		s := c.secret("PG_A")
		s.SandboxOnly = false
		s.Database.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	})
	e.sync(t)
	e.route("a.proxytest.invalid:5432", fa.ln) // the host's dials go by name
	hc, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	hc.SetDeadline(time.Now().Add(10 * time.Second))
	if _, _, errText := pgClient(t, hc, "app"); errText != "" {
		t.Fatal(errText)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "host" && a.Method == "POSTGRES" && a.Event == "open" && a.Program == me(t)
	})
	// Another user's connection to the host's port: refused, in the
	// protocol's own words (peer.go).
	swapPeer(t, func(_, _ netip.AddrPort) (int, error) { return 4242, nil })
	oc, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Close()
	oc.SetDeadline(time.Now().Add(10 * time.Second))
	if _, _, errText := pgClient(t, oc, "app"); !strings.Contains(errText, "uid 4242") {
		t.Errorf("another user's login: %q", errText)
	}
	if na, _, _ := fa.state(); na != 2 {
		t.Errorf("connections to a: %d, want 2 (none for the refused one)", na)
	}
}

// A sandbox reaches an internal server only through its internal list,
// as it would any host.
func TestDBRelayAddressFloor(t *testing.T) {
	e := newDBEnv(t, []Secret{pgDB("PG_APP", "internal-db.proxytest.invalid:5432", "app")},
		[]Sandbox{{Name: "bot", Secrets: []string{"PG_APP"}}})
	e.set(t, "PG_APP", dbPass)
	f := startFakePG(t, "app", dbPass, "scram", nil)
	e.route("10.1.2.3:5432", f.ln)
	if _, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); !strings.Contains(errText, "can't reach") || f.saw("user") {
		t.Fatalf("internal address without internal: %q", errText)
	}
	e.editConfig(t, func(c *Config) { c.Sandboxes[0].Internal = []string{"internal-db.proxytest.invalid:5432"} })
	if _, _, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); errText != "" {
		t.Fatalf("with internal: %q", errText)
	}
}

func TestDBConfigValidate(t *testing.T) {
	base := func(mut func(*Secret)) []byte {
		s := Secret{Name: "DB", Database: &Database{Protocol: "postgres", Address: "db.example.com:5432", User: "app"}}
		mut(&s)
		b, _ := jsonMarshal(Config{Store: "dir:/x", Secrets: []Secret{s}})
		return b
	}
	bad := map[string]func(*Secret){
		"placeholder":  func(s *Secret) { s.Placeholder = "proxymanaged-xxxxxxxxxxxxx" },
		"hosts":        func(s *Secret) { s.Hosts = []string{"db.example.com"} },
		"headers":      func(s *Secret) { s.Headers = []string{"Authorization"} },
		"protocol":     func(s *Secret) { s.Database.Protocol = "oracle" },
		"no port":      func(s *Secret) { s.Database.Address = "db.example.com" },
		"wildcard":     func(s *Secret) { s.Database.Address = "*.example.com:5432" },
		"no user":      func(s *Secret) { s.Database.User = "" },
		"tls":          func(s *Secret) { s.Database.TLS = "prefer" },
		"ca with off":  func(s *Secret) { s.Database.TLS, s.Database.ServerCA = "off", "ca.pem" },
		"md5 redis":    func(s *Secret) { s.Database.Protocol, s.Database.AllowMD5 = "redis", true },
		"listen wide":  func(s *Secret) { s.Database.Listen = "0.0.0.0:15432" },
		"listen name":  func(s *Secret) { s.Database.Listen = "localhost:15432" },
		"listen sbx":   func(s *Secret) { s.Database.Listen, s.SandboxOnly = "127.0.0.1:15432", true },
		"user control": func(s *Secret) { s.Database.User = "a\nb" },
		"clear redis":  func(s *Secret) { s.Database.Protocol, s.Database.User, s.Database.AllowCleartext = "redis", "", true },
		"clear off":    func(s *Secret) { s.Database.TLS, s.Database.AllowCleartext = "off", true },
		"listen self":  func(s *Secret) { s.Database.Address, s.Database.Listen = "localhost:5432", "127.0.0.1:5432" },
	}
	for name, mut := range bad {
		if _, err := parseConfig(base(mut), "c.json"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := parseConfig(base(func(s *Secret) { s.Database.Protocol, s.Database.User = "redis", "" }), "c.json")
	if err != nil {
		t.Fatal(err)
	}
	if d := c.Secrets[0].Database; d.TLS != "verify" || d.Address != "db.example.com:5432" {
		t.Errorf("defaults: %+v", d)
	}
	if c.intercepts("db.example.com", "5432") || len(c.boundHosts()) != 0 {
		t.Error("a database secret binds a host for HTTP")
	}
}

// ---- a fake Redis server ----

type fakeRedis struct {
	ln       net.Listener
	user, pw string
	mu       sync.Mutex
	cmds     [][]string
	raw      bytes.Buffer
	closed   int // connections the relay closed
}

func (f *fakeRedis) closedConns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func startFakeRedis(t *testing.T, user, pw string) *fakeRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRedis{ln: ln, user: user, pw: pw}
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

func (f *fakeRedis) serve(c net.Conn) {
	defer func() {
		c.Close()
		f.mu.Lock()
		f.closed++
		f.mu.Unlock()
	}()
	r := bufio.NewReader(c)
	authed := false
	for {
		line, err := readRESPLine(r, 64)
		if err != nil || !strings.HasPrefix(line, "*") {
			return
		}
		var n int
		if _, err := fmt.Sscanf(line[1:], "%d", &n); err != nil {
			return
		}
		var args []string
		for range n {
			size, err := redisBulkLen(r)
			if err != nil {
				return
			}
			b, err := readBulk(r, size)
			if err != nil {
				return
			}
			args = append(args, string(b))
		}
		f.mu.Lock()
		f.cmds = append(f.cmds, args)
		f.raw.WriteString(strings.Join(args, " ") + "\n")
		f.mu.Unlock()
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			u, p := "default", args[len(args)-1]
			if len(args) == 3 {
				u = args[1]
			}
			if u == f.user && p == f.pw {
				authed = true
				c.Write([]byte("+OK\r\n"))
			} else {
				c.Write([]byte("-WRONGPASS invalid username-password pair or user is disabled.\r\n"))
			}
		case "HELLO":
			c.Write([]byte("%1\r\n$6\r\nserver\r\n$5\r\nredis\r\n"))
		case "PING":
			if !authed {
				c.Write([]byte("-NOAUTH Authentication required.\r\n"))
				continue
			}
			c.Write([]byte("+PONG\r\n"))
		default:
			fmt.Fprintf(c, "$%d\r\n%s\r\n", len(args[len(args)-1]), args[len(args)-1])
		}
	}
}

func (f *fakeRedis) commands() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.cmds...)
}

func redisDB(name, addr, user string) Secret {
	return Secret{Name: name, SandboxOnly: true, Database: &Database{Protocol: dbRedis, Address: addr, User: user, TLS: "off"}}
}

func redisCall(t *testing.T, c net.Conn, r *bufio.Reader, args ...string) string {
	t.Helper()
	var bs [][]byte
	for _, a := range args {
		bs = append(bs, []byte(a))
	}
	c.Write(respArray(bs))
	line, err := readRESPLine(r, 1<<20)
	if err != nil {
		return "EOF"
	}
	if strings.HasPrefix(line, "$") || strings.HasPrefix(line, "%") {
		var n int
		if _, err := fmt.Sscanf(line[1:], "%d", &n); err != nil {
			return "EOF"
		}
		if line[0] == '$' {
			b := make([]byte, n+2)
			if _, err := io.ReadFull(r, b); err != nil {
				return "EOF"
			}
			return string(b[:n])
		}
		for range 2 * n {
			if _, err := readRESPLine(r, 1<<20); err != nil {
				return "EOF"
			}
			if _, err := readRESPLine(r, 1<<20); err != nil {
				return "EOF"
			}
		}
	}
	return line
}

func TestDBRedis(t *testing.T) {
	e := newDBEnv(t, []Secret{redisDB("REDIS_APP", "redis.proxytest.invalid:6379", "app")},
		[]Sandbox{{Name: "bot", Secrets: []string{"REDIS=REDIS_APP"}}})
	e.set(t, "REDIS_APP", dbPass)
	f := startFakeRedis(t, "app", dbPass)
	e.route("93.184.215.14:6379", f.ln)
	sock := e.sock("bot", "REDIS", dbRedis)

	c := dialSock(t, sock)
	r := bufio.NewReader(c)
	if got := redisCall(t, c, r, "PING"); got != "+PONG" {
		t.Fatalf("PING with no AUTH: %q", got)
	}
	// The client's AUTH and HELLO AUTH carry the binding's user and the
	// real password upstream, whatever the client put there.
	if got := redisCall(t, c, r, "AUTH", "placeholder-anything"); got != "+OK" {
		t.Errorf("AUTH: %q", got)
	}
	if got := redisCall(t, c, r, "auth", "root", "x"); got != "+OK" {
		t.Errorf("AUTH user pass: %q", got)
	}
	redisCall(t, c, r, "HELLO", "3", "AUTH", "default", "nope", "SETNAME", "me")
	big := strings.Repeat("v", 1<<20)
	if got := redisCall(t, c, r, "SET", "k", big); got != big {
		t.Errorf("a 1 MiB argument came back %d bytes", len(got))
	}
	// Pipelined: three commands in one write, three answers in order.
	c.Write([]byte("*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nAUTH\r\n$1\r\nx\r\n*2\r\n$4\r\nECHO\r\n$2\r\nhi\r\n"))
	for _, want := range []string{"+PONG", "+OK", "$2"} {
		if got, _ := readRESPLine(r, 64); got != want {
			t.Errorf("pipelined: %q, want %q", got, want)
		}
	}
	_, _ = readRESPLine(r, 64) // ECHO's "hi"
	if got := redisCall(t, c, r, "acl", "whoami"); got == "EOF" {
		t.Errorf("ACL WHOAMI: %q", got)
	}
	cmds := f.commands()
	want := [][]string{
		{"AUTH", "app", dbPass},
		{"PING"},
		{"AUTH", "app", dbPass},
		{"auth", "app", dbPass},
		{"HELLO", "3", "SETNAME", "me"},
	}
	for i, w := range want {
		if i >= len(cmds) || strings.Join(cmds[i], " ") != strings.Join(w, " ") {
			t.Fatalf("server saw %q, want %q", cmds[:min(len(cmds), len(want))], want)
		}
	}
	// A client hanging up ends the session: the relay closes upstream.
	before := f.closedConns()
	c.Close()
	for i := 0; f.closedConns() == before; i++ {
		if i > 300 {
			t.Fatal("the session outlived its client")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// What closes the connection, unsent: RESET (logs out), CONFIG (can
	// read requirepass), REPLICAOF (the server logs in elsewhere), ACL
	// that reads or changes users, a name Redis would read up to a NUL
	// or one too long to check, a HELLO option the relay doesn't know
	// (Redis also reads options up to a NUL, and Unicode case folding
	// isn't Redis's), an inline command, a malformed frame.
	for name, raw := range map[string]string{
		"reset":        "*1\r\n$5\r\nRESET\r\n",
		"config":       "*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$11\r\nrequirepass\r\n",
		"config nul":   "*3\r\n$8\r\nCONFIG\x00n\r\n$3\r\nGET\r\n$11\r\nrequirepass\r\n",
		"auth nul":     "*2\r\n$6\r\nAUTH\x00n\r\n$1\r\nx\r\n",
		"long name":    "*1\r\n$70\r\n" + strings.Repeat("C", 70) + "\r\n",
		"replicaof":    "*3\r\n$9\r\nREPLICAOF\r\n$4\r\nhost\r\n$4\r\n6379\r\n",
		"slaveof":      "*3\r\n$7\r\nslaveof\r\n$4\r\nhost\r\n$4\r\n6379\r\n",
		"cluster meet": respString("CLUSTER", "meet", "10.9.9.9", "6379"),
		"acl setuser":  "*3\r\n$3\r\nACL\r\n$7\r\nSETUSER\r\n$7\r\ndefault\r\n",
		"acl list":     "*2\r\n$3\r\nacl\r\n$4\r\nlist\r\n",
		"hello nul":    respString("HELLO", "3", "AUTH\x00x", "AUTH", "a", "b"),
		"hello odd":    respString("HELLO", "3", "AUTH", "a"),
		"hello fold":   respString("HELLO", "3", "\u017fETNAME", "x"),
		"hello ver":    respString("HELLO", "AUTH", "a", "b"),
		"inline":       "AUTH x\r\n",
		"frame":        "*1\r\n$4\r\nPINGXX\r\n",
	} {
		before := len(f.commands())
		c := dialSock(t, sock)
		c.Write([]byte(raw))
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if b, err := io.ReadAll(c); len(b) != 0 || err != nil {
			t.Errorf("%s: got %q %v, want a close", name, b, err)
		}
		if n := len(f.commands()); n != before+1 { // the relay's own AUTH only
			t.Errorf("%s reached the server", name)
		}
	}
	// A wrong stored password: the client hears why.
	e.set(t, "REDIS_APP", dbPass2)
	c = dialSock(t, sock)
	r = bufio.NewReader(c)
	if got := redisCall(t, c, r, "PING"); !strings.Contains(got, "WRONGPASS") || strings.Contains(got, dbPass2) {
		t.Errorf("wrong password: %q", got)
	}
}

func respString(args ...string) string {
	var bs [][]byte
	for _, a := range args {
		bs = append(bs, []byte(a))
	}
	return string(respArray(bs))
}

// A server that echoes the password in its refusal: the client and the
// log get the relay's words instead. The relay's own words are never
// rewritten, even when the password is one of them.
func TestDBErrorScrub(t *testing.T) {
	e := &dbError{reason: "the server refused the login", server: []byte("bad password " + dbPass), raw: []byte("x " + dbPass), err: errors.New("said")}
	e.scrub(dbPass)
	if e.server != nil || strings.Contains(e.tell+e.Error(), dbPass) || e.tell != "secret-proxy: the server refused the login" {
		t.Errorf("%+v", e)
	}
	e = refuseDB("another database user", `secret-proxy: this relay logs in as "postgres"`)
	e.scrub("postgres")
	if e.tell != `secret-proxy: this relay logs in as "postgres"` {
		t.Errorf("relay text rewritten: %q", e.tell)
	}
}

// A symlink in a sandbox folder (one mounted writable) doesn't take the
// relay's socket, or its chmod, elsewhere.
func TestDBSocketSymlink(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "sp") //nolint:usetesting // short: a socket path has ~100 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	elsewhere := t.TempDir()
	must(t, os.Chmod(elsewhere, 0o700))
	must(t, os.MkdirAll(filepath.Join(root, "bot"), 0o755))
	if err := os.Symlink(elsewhere, filepath.Join(root, "bot", "db")); err != nil {
		t.Fatal(err)
	}
	if ln, err := listenSandboxDB(filepath.Join(root, "bot", "db", "PG", ".s.PGSQL.5432"), root); err == nil {
		ln.Close()
		t.Fatal("listened through a symlink")
	}
	if fi, _ := os.Stat(elsewhere); fi.Mode().Perm() != 0o700 {
		t.Errorf("the symlink's target became %v", fi.Mode().Perm())
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Errorf("the relay wrote through the symlink: %v", ents)
	}
}
