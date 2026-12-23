package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The LDAP relay against a fake directory. The real one (OpenLDAP, with
// ldapsearch and ldap3) is in deploy/db-rig.

const ldapDN = "cn=app,ou=svc,dc=rig,dc=test"

// fakeLDAP takes StartTLS (or TLS from the first byte), checks simple
// binds against one DN and password, answers searches with one entry
// that holds a userPassword, and records every message after StartTLS.
type fakeLDAP struct {
	ln       net.Listener
	tlsCfg   *tls.Config
	implicit bool
	mode     string // "", "notls" (refuses StartTLS), "echo" (puts the password it got in its refusal), "plain" (no TLS at all: binds in clear)
	dn, pw   string
	mu       sync.Mutex
	msgs     []*ldapMsg
	plain    bytes.Buffer // what came before TLS
	conns    int
}

func startFakeLDAP(t *testing.T, e *dbEnv, implicit bool, mode string) *fakeLDAP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	leaf := multiLeaf(t, e.upCA, []string{"ldap.proxytest.invalid"})
	f := &fakeLDAP{ln: ln, tlsCfg: &tls.Config{Certificates: []tls.Certificate{leaf}}, implicit: implicit, mode: mode, dn: ldapDN, pw: dbPass}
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

func (f *fakeLDAP) serve(c net.Conn) {
	defer c.Close()
	f.mu.Lock()
	f.conns++
	f.mu.Unlock()
	if !f.implicit && f.mode != "plain" {
		raw, err := readLDAP(c, 1<<16)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.plain.Write(raw)
		f.mu.Unlock()
		m, _ := parseLDAP(raw)
		if m == nil || m.op != 0x77 || f.mode == "notls" {
			_, _ = c.Write(ldapMessage(m.id, 0x78, ldapResult(ldapProtocolError, "no TLS here"), nil))
			if f.mode == "notls" { // a server that would take a bind in plain
				if raw, err := readLDAP(c, 1<<16); err == nil {
					f.mu.Lock()
					f.plain.Write(raw)
					f.mu.Unlock()
				}
			}
			return
		}
		_, _ = c.Write(ldapMessage(m.id, 0x78, ldapResult(0, ""), nil))
	}
	tc := c
	if f.mode != "plain" {
		tc = tls.Server(c, f.tlsCfg)
	}
	r := bufio.NewReader(tc)
	for {
		raw, err := readLDAP(r, 1<<20)
		if err != nil {
			return
		}
		m, err := parseLDAP(raw)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.msgs = append(f.msgs, m)
		f.mu.Unlock()
		switch m.op {
		case 0x60:
			b, err := parseLDAPBind(m.body)
			switch {
			case err == nil && b.simple && b.name == f.dn && string(ldapBindPassword(m.body)) == f.pw:
				_, _ = tc.Write(ldapMessage(m.id, 0x61, ldapResult(0, ""), nil))
			case f.mode == "echo":
				_, _ = tc.Write(ldapMessage(m.id, 0x61, ldapResult(ldapInvalidCreds, "bad password "+string(ldapBindPassword(m.body))), nil))
			default:
				_, _ = tc.Write(ldapMessage(m.id, 0x61, ldapResult(ldapInvalidCreds, "invalid credentials"), nil))
			}
		case 0x63:
			attr := func(typ, v string) []byte {
				return berAppend(nil, 0x30, berAppend(berAppend(nil, 0x04, []byte(typ)), 0x31, berAppend(nil, 0x04, []byte(v))))
			}
			attrs := append(append(attr("cn", "app"), attr("userPassword", "{SSHA}hashhashhash")...), attr("authPassword;x", "x")...)
			entry := berAppend(berAppend(nil, 0x04, []byte(f.dn)), 0x30, attrs)
			_, _ = tc.Write(ldapMessage(m.id, 0x64, entry, nil))
			_, _ = tc.Write(ldapMessage(m.id, 0x65, ldapResult(0, ""), nil))
		case 0x77:
			_, _ = tc.Write(ldapMessage(m.id, 0x78, ldapResult(0, ""), nil))
		case 0x42:
			return
		}
	}
}

// ldapBindPassword is a simple bind's password.
func ldapBindPassword(body []byte) []byte {
	var v []byte
	for range 3 { // version, name, then the password
		_, v, body, _ = berNext(body)
	}
	return v
}

func (f *fakeLDAP) binds() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, m := range f.msgs {
		if m.op == 0x60 {
			b, _ := parseLDAPBind(m.body)
			out = append(out, b.name+":"+string(ldapBindPassword(m.body)))
		}
	}
	return out
}

// extended is the names of the extended operations the server got.
func (f *fakeLDAP) extended() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, m := range f.msgs {
		if name, err := parseLDAPExtended(m.body); m.op == 0x77 && err == nil {
			out = append(out, name)
		}
	}
	return out
}

func (f *fakeLDAP) ops() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []byte
	for _, m := range f.msgs {
		out = append(out, m.op)
	}
	return out
}

// newLDAPEnv: a sandbox granted LDAP_APP, the fake's CA as server_ca.
func newLDAPEnv(t *testing.T, addr string, mut ...func(*Database)) *dbEnv {
	t.Helper()
	e := newDBEnv(t, nil, nil)
	caFile := filepath.Join(e.dir, "ldap-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.upCA.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	d := &Database{Protocol: dbLDAP, Address: addr, User: ldapDN, ServerCA: caFile}
	for _, m := range mut {
		m(d)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LDAP_APP", SandboxOnly: true, Database: d})
		c.Sandboxes = append(c.Sandboxes, Sandbox{Name: "bot", Secrets: []string{"LDAP=LDAP_APP"}})
	})
	e.sync(t)
	e.set(t, "LDAP_APP", dbPass)
	return e
}

// ldapCall sends one message and reads answers up to the one tagged
// done (or the first, when done is 0).
func ldapCall(t *testing.T, c net.Conn, r *bufio.Reader, msg []byte, done byte) []*ldapMsg {
	t.Helper()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	var out []*ldapMsg
	for {
		m, err := ldapReadParsed(r, 1<<20)
		if err != nil {
			t.Fatalf("reading the answer: %v", err)
		}
		out = append(out, m)
		if done == 0 || m.op == done {
			return out
		}
	}
}

func ldapCode(t *testing.T, m *ldapMsg) (int, string) {
	t.Helper()
	code, diag, err := ldapResultOf(m.body)
	if err != nil {
		t.Fatalf("result: %v", err)
	}
	return code, diag
}

func saslBind(id byte, dn, mech string, creds []byte) []byte {
	sasl := berAppend(nil, 0x04, []byte(mech))
	if creds != nil {
		sasl = berAppend(sasl, 0x04, creds)
	}
	b := berAppend(berAppend(berAppend(nil, 0x02, []byte{3}), 0x04, []byte(dn)), 0xa3, sasl)
	return ldapMessage([]byte{id}, 0x60, b, nil)
}

func ldapSearch(id byte, controls []byte) []byte {
	b := berAppend(nil, 0x04, []byte(ldapDN))
	b = berAppend(b, 0x0a, []byte{0})
	b = berAppend(b, 0x0a, []byte{0})
	b = berAppend(b, 0x02, []byte{0})
	b = berAppend(b, 0x02, []byte{0})
	b = berAppend(b, 0x01, []byte{0})
	b = berAppend(b, 0x87, []byte("objectClass"))
	b = berAppend(b, 0x30, berAppend(nil, 0x04, []byte("*")))
	return ldapMessage([]byte{id}, 0x63, b, controls)
}

func ldapExtended(id byte, oid string, val []byte) []byte {
	b := berAppend(nil, 0x80, []byte(oid))
	if val != nil {
		b = berAppend(b, 0x81, val)
	}
	return ldapMessage([]byte{id}, 0x77, b, nil)
}

func TestDBLDAP(t *testing.T) {
	e := newLDAPEnv(t, "ldap.proxytest.invalid:389")
	f := startFakeLDAP(t, e, false, "")
	e.route("93.184.215.14:389", f.ln)
	c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
	r := bufio.NewReader(c)

	// Binds with no DN, or the binding's in another spelling, become the
	// relay's own; the server checks the real password.
	for i, dn := range []string{"", "CN=App, OU=svc,dc=rig , dc=test"} {
		m := ldapCall(t, c, r, ldapSimpleBind([]byte{byte(i + 1)}, dn, "proxymanaged-placeholder"), 0)[0]
		if code, diag := ldapCode(t, m); m.op != 0x61 || code != 0 {
			t.Errorf("bind %q: %d %s", dn, code, diag)
		}
	}
	if m := ldapCall(t, c, r, saslBind(3, "", "EXTERNAL", nil), 0)[0]; m.op != 0x61 {
		t.Errorf("SASL EXTERNAL: %#x", m.op)
	} else if code, diag := ldapCode(t, m); code != 0 {
		t.Errorf("SASL EXTERNAL: %d %s", code, diag)
	}
	before := len(f.binds())
	// Another DN is refused by the relay and goes nowhere: an app
	// checking a user's password this way must not get a yes.
	for _, tc := range []struct {
		msg  []byte
		code int
		want string
	}{
		{ldapSimpleBind([]byte{4}, "uid=alice,dc=rig,dc=test", "alices-guess"), ldapInvalidCreds, "binds as " + ldapDN},
		{saslBind(5, "", "DIGEST-MD5", nil), ldapAuthNotSupported, "ldapsearch -x"},
		{saslBind(6, "", "EXTERNAL", []byte("dn:uid=root")), ldapAuthNotSupported, "isn't relayed"},
		{ldapExtended(7, ldapStartTLS, nil), ldapProtocolError, "no StartTLS"},
		{ldapExtended(8, ldapPasswdMod, nil), ldapUnwilling, "break the stored password"},
		{ldapExtended(9, ldapPasswdMod, berAppend(nil, 0x30, berAppend(nil, 0x80, []byte("dn:cn=APP,ou=svc,dc=rig,dc=test")))), ldapUnwilling, "Password Modify"},
		// Every Password Modify, whatever the target's spelling: the
		// server may know the binding by any of them, and with no
		// newPasswd it answers with a generated password.
		{ldapExtended(14, ldapPasswdMod, berAppend(nil, 0x30, berAppend(nil, 0x80, []byte(`cn=\61pp,ou=svc,dc=rig,dc=test`)))), ldapUnwilling, "Password Modify"},
		{ldapExtended(15, ldapPasswdMod, berAppend(nil, 0x30, berAppend(nil, 0x80, []byte("2.5.4.3=app,ou=svc,dc=rig,dc=test")))), ldapUnwilling, "Password Modify"},
		{ldapExtended(16, ldapPasswdMod, berAppend(nil, 0x30, berAppend(nil, 0x80, []byte("dn:commonName=app;ou=svc;dc=rig;dc=test")))), ldapUnwilling, "Password Modify"},
		{ldapExtended(17, ldapPasswdMod, berAppend(nil, 0x30, berAppend(nil, 0x80, []byte("uid=alice,dc=rig,dc=test")))), ldapUnwilling, "Password Modify"},
		{ldapSearch(10, berAppend(nil, 0x30, berAppend(nil, 0x04, []byte("1.3.6.1.1.13.2")))), ldapUnwilling, "1.3.6.1.1.13.2"},
	} {
		m := ldapCall(t, c, r, tc.msg, 0)[0]
		code, diag := ldapCode(t, m)
		if code != tc.code || !strings.Contains(diag, tc.want) || m.id[0] != tc.msg[4] {
			t.Errorf("message %d: %d %q, want %d with %q", tc.msg[4], code, diag, tc.code, tc.want)
		}
	}
	if got := f.binds(); len(got) != before {
		t.Errorf("refused binds reached the server: %q", got[before:])
	}
	// Other extended operations are the server's business.
	m := ldapCall(t, c, r, ldapExtended(11, "1.3.6.1.4.1.4203.1.11.3", nil), 0)[0] // Who am I?
	if code, _ := ldapCode(t, m); code != 0 {
		t.Errorf("who am I: %d", code)
	}
	if got := f.extended(); slices.Contains(got, ldapPasswdMod) {
		t.Errorf("a Password Modify reached the server: %q", got)
	}
	// Entries come without the password attributes.
	got := ldapCall(t, c, r, ldapSearch(12, nil), 0x65)
	if len(got) != 2 || got[0].op != 0x64 {
		t.Fatalf("search: %d messages", len(got))
	}
	if b := got[0].raw; !bytes.Contains(b, []byte("cn")) || bytes.Contains(b, []byte("userPassword")) || bytes.Contains(b, []byte("hashhash")) || bytes.Contains(b, []byte("authPassword")) {
		t.Errorf("entry: %q", b)
	}
	_, _ = c.Write(ldapMessage([]byte{13}, 0x42, nil, nil)) // unbind
	c.Close()

	for _, b := range f.binds() {
		if b != ldapDN+":"+dbPass {
			t.Errorf("a bind reached the server as %q", strings.ReplaceAll(b, dbPass, "<password>"))
		}
	}
	if ops := f.ops(); !bytes.Equal(ops[:4], []byte{0x60, 0x60, 0x60, 0x60}) {
		t.Errorf("server's messages: % x", ops)
	}
	if bytes.Contains(f.plain.Bytes(), []byte(dbPass)) {
		t.Error("the password crossed before TLS")
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "bot" && a.Method == "LDAP" && a.Event == "close" && a.Host == "ldap.proxytest.invalid:389"
	})
}

func TestDBLDAPLoginFailures(t *testing.T) {
	t.Run("implicit on 636", func(t *testing.T) {
		e := newLDAPEnv(t, "ldap.proxytest.invalid:636")
		f := startFakeLDAP(t, e, true, "")
		e.route("93.184.215.14:636", f.ln)
		c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
		m := ldapCall(t, c, bufio.NewReader(c), ldapExtended(1, "1.3.6.1.4.1.4203.1.11.3", nil), 0)[0]
		if code, diag := ldapCode(t, m); code != 0 {
			t.Errorf("whoami over LDAPS: %d %s", code, diag)
		}
	})
	t.Run("tls implicit, another port", func(t *testing.T) {
		e := newLDAPEnv(t, "ldap.proxytest.invalid:1636", func(d *Database) { d.TLS = "implicit" })
		f := startFakeLDAP(t, e, true, "")
		e.route("93.184.215.14:1636", f.ln)
		c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
		m := ldapCall(t, c, bufio.NewReader(c), ldapSimpleBind([]byte{1}, "", ""), 0)[0]
		if code, diag := ldapCode(t, m); code != 0 {
			t.Errorf("bind over LDAPS: %d %s", code, diag)
		}
	})
	t.Run("server refuses StartTLS", func(t *testing.T) {
		e := newLDAPEnv(t, "ldap.proxytest.invalid:389")
		f := startFakeLDAP(t, e, false, "notls")
		e.route("93.184.215.14:389", f.ln)
		c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
		m := ldapCall(t, c, bufio.NewReader(c), ldapSearch(7, nil), 0)[0]
		code, diag := ldapCode(t, m)
		if m.op != 0x65 || m.id[0] != 7 || code != ldapUnavailable || !strings.Contains(diag, "refused StartTLS") {
			t.Errorf("got %#x %d %q", m.op, code, diag)
		}
		if f.plain.Len() == 0 || bytes.Contains(f.plain.Bytes(), []byte(dbPass)) {
			t.Errorf("before TLS the server got %q", f.plain.Bytes())
		}
	})
	t.Run("wrong stored password", func(t *testing.T) {
		e := newLDAPEnv(t, "ldap.proxytest.invalid:389")
		f := startFakeLDAP(t, e, false, "")
		e.route("93.184.215.14:389", f.ln)
		e.set(t, "LDAP_APP", dbPass2)
		c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
		m := ldapCall(t, c, bufio.NewReader(c), ldapSimpleBind([]byte{3}, "", "x"), 0)[0]
		if code, diag := ldapCode(t, m); code != ldapInvalidCreds || !strings.Contains(diag, "refused the relay's bind") {
			t.Errorf("got %d %q", code, diag)
		}
	})
	t.Run("a refusal echoing the password", func(t *testing.T) {
		e := newLDAPEnv(t, "ldap.proxytest.invalid:389")
		f := startFakeLDAP(t, e, false, "echo")
		e.route("93.184.215.14:389", f.ln)
		e.set(t, "LDAP_APP", dbPass2)
		c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
		r := bufio.NewReader(c)
		_, _ = c.Write(ldapSimpleBind([]byte{3}, "", "x"))
		all, _ := readLDAP(r, 1<<16)
		if bytes.Contains(all, []byte(dbPass2)) || !bytes.Contains(all, []byte("refused the login")) {
			t.Errorf("client heard %q", all)
		}
	})
	t.Run("empty stored password", func(t *testing.T) {
		e := newLDAPEnv(t, "ldap.proxytest.invalid:389")
		f := startFakeLDAP(t, e, false, "")
		e.route("93.184.215.14:389", f.ln)
		e.set(t, "LDAP_APP", "")
		c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
		m := ldapCall(t, c, bufio.NewReader(c), ldapSimpleBind([]byte{1}, "", ""), 0)[0]
		// The store refuses an empty value; the relay checks it again.
		if code, diag := ldapCode(t, m); code == 0 || !strings.Contains(diag, "anonymous") && !strings.Contains(diag, "isn't available") {
			t.Errorf("got %d %q", code, diag)
		}
		if len(f.binds()) != 0 {
			t.Error("the relay bound with an empty password")
		}
	})
}

func TestLDAPSecretAttr(t *testing.T) {
	for _, a := range []string{
		"userPassword", "userPassword;binary", "OID.2.5.4.35", "olcRootPW", "pwdHistory",
		"msDS-ManagedPassword", "ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword", "msLAPS-EncryptedDSRMPassword",
		"msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPasswordHistory", "unicodePwd", "sambaNTPassword",
	} {
		if !ldapSecretAttr(a) {
			t.Errorf("%s isn't stripped", a)
		}
	}
	for _, a := range []string{"cn", "pwdChangedTime", "msLAPS-PasswordExpirationTime", "ms-Mcs-AdmPwdExpirationTime"} {
		if ldapSecretAttr(a) {
			t.Errorf("%s is stripped", a)
		}
	}
}

func TestLDAPNormDN(t *testing.T) {
	same := [][2]string{
		{"cn=App,dc=x", "CN=app, DC=X"},
		{"cn = a , dc = x", "cn=a,dc=x"},
		{`cn=a\ ,dc=x`, `cn=a\ , dc=x`},
	}
	for _, p := range same {
		if !ldapSameDN(p[0], p[1]) {
			t.Errorf("%q and %q differ", p[0], p[1])
		}
	}
	differ := [][2]string{
		{"cn=a,dc=x", "cn=b,dc=x"},
		{`cn=a\, b,dc=x`, `cn=a\,b,dc=x`},
		{`cn=a\ ,dc=x`, `cn=a,dc=x`},
		{`cn=a\\ ,dc=x`, `cn=a\\\ ,dc=x`},
		{"cn=a,dc=x", "cn=a,dc=x,dc=y"},
	}
	for _, p := range differ {
		if ldapSameDN(p[0], p[1]) {
			t.Errorf("%q and %q match", p[0], p[1])
		}
	}
}

func TestDBConfigLDAPMSSQL(t *testing.T) {
	parse := func(d Database) error {
		b, _ := jsonMarshal(Config{Store: "dir:/x", Secrets: []Secret{{Name: "DB", Database: &d}}})
		_, err := parseConfig(b, "c.json")
		return err
	}
	longDN := "cn=" + strings.Repeat("x", 300) + ",dc=example,dc=com"
	for _, d := range []Database{
		{Protocol: dbLDAP, Address: "ldap.example.com:389", User: longDN},
		{Protocol: dbLDAP, Address: "ldap.example.com:3269", User: "cn=a", TLS: "implicit"},
		{Protocol: dbMSSQL, Address: "sql.example.com:1433", User: "app", TLS: "implicit"},
	} {
		if err := parse(d); err != nil {
			t.Errorf("%+v: %v", d, err)
		}
	}
	for name, d := range map[string]Database{
		"ldap plain":        {Protocol: dbLDAP, Address: "ldap.example.com:389", User: "cn=a", TLS: "off"},
		"mssql plain":       {Protocol: dbMSSQL, Address: "sql.example.com:1433", User: "app", TLS: "off"},
		"postgres implicit": {Protocol: dbPostgres, Address: "db.example.com:5432", User: "app", TLS: "implicit"},
		"mssql no user":     {Protocol: dbMSSQL, Address: "sql.example.com:1433"},
		"ldap no user":      {Protocol: dbLDAP, Address: "ldap.example.com:389"},
	} {
		if err := parse(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
