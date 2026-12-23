package app

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The LDAP relay. LDAP has no greeting: the relay waits for the client's
// first message, then logs in upstream (LDAPS on port 636 or with tls
// implicit, else StartTLS, which the server must accept; plain only
// with tls off, for a secret with dangerously_allow_plaintext)
// with a simple bind as the binding's DN and the stored password, then
// reads every client message. A bind with no DN or the binding's own
// (simple, or SASL EXTERNAL: the socket is the identity) becomes the
// relay's bind again, whatever password it carried; a bind as any other
// DN, or another SASL mechanism, is answered by the relay with an error
// and goes nowhere (apps check a user's password by binding as them: a
// rewrite would make every password right). A client's StartTLS, a
// Password Modify of the binding's own entry, and controls that return
// entries in a response are answered with an error too. The server's
// entries lose the attributes that hold a password or its hash.

const (
	ldapMaxMsg    = 16 << 20 // a client's message (OpenLDAP takes 4 MiB once bound)
	ldapMaxReply  = 64 << 20 // a server's message: an entry with photos
	ldapMaxLogin  = 64 << 10 // the server's answers at login
	ldapStartTLS  = "1.3.6.1.4.1.1466.20037"
	ldapPasswdMod = "1.3.6.1.4.1.4203.1.11.1"
)

// LDAP result codes the relay answers with.
const (
	ldapProtocolError    = 2
	ldapAuthNotSupported = 7
	ldapInvalidCreds     = 49
	ldapInsufficient     = 50
	ldapUnavailable      = 52
	ldapUnwilling        = 53
)

// ldapProtocol is the relay's side of LDAP (dbProtocols).
var ldapProtocol = &dbProtocol{login: ldapLogin, pipe: ldapPipe, tell: ldapTell}

// ldapResponse is the response's tag for each request that has one.
var ldapResponse = map[byte]byte{
	0x60: 0x61, // bind
	0x63: 0x65, // search: SearchResultDone
	0x66: 0x67, // modify
	0x68: 0x69, // add
	0x4a: 0x6b, // delete
	0x6c: 0x6d, // modify DN
	0x6e: 0x6f, // compare
	0x77: 0x78, // extended
}

// ldapSecretAttrs hold a password or something as good as one (a hash
// to crack offline, an NT hash to pass): stripped from every entry the
// server sends. Names and OIDs, lower case, options aside.
var ldapSecretAttrs = []string{
	"userpassword", "2.5.4.35", "authpassword", "1.3.6.1.4.1.4203.1.3.4",
	"sambantpassword", "1.3.6.1.4.1.7165.2.1.25", "sambalmpassword", "1.3.6.1.4.1.7165.2.1.24",
	"unicodepwd", "1.2.840.113556.1.4.90", "krbprincipalkey",
	"olcrootpw", "pwdhistory", // OpenLDAP: cn=config's root password, ppolicy's old hashes
	"msds-managedpassword", // AD: a gMSA's current password
	// LAPS: a local administrator's password, legacy and Windows LAPS
	"ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "mslaps-encryptedpasswordhistory",
	"mslaps-encrypteddsrmpassword", "mslaps-encrypteddsrmpasswordhistory",
}

// ldapEntryControls return an entry (its attributes, passwords too) in
// a response's controls, past the entry filter: pre-read, post-read,
// dereference.
var ldapEntryControls = []string{"1.3.6.1.1.13.1", "1.3.6.1.1.13.2", "1.3.6.1.4.1.4203.666.5.16"}

var errLDAPFrame = refuseDB("malformed ldap message", "")

func ldapLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbHandshakeTimeout)
	defer cancel()
	// The first message stays in cr for the pipe (and for ldapTell,
	// which answers it when the login fails).
	if _, _, err := ldapPeek(ss.cr); err != nil {
		return nil, nil, errLDAPFrame
	}
	up, err := ss.dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			up.Close()
		}
	}()
	if password == "" {
		return nil, nil, &dbError{
			verdict: verdictFailed, status: http.StatusServiceUnavailable, reason: "empty stored password",
			tell: "secret-proxy: the stored password is empty, and an LDAP bind without one is anonymous: set it with `secret-proxy set " + ss.s.Name + "` on the host",
		}
	}
	if deadline, has := ctx.Deadline(); has {
		_ = up.SetDeadline(deadline)
	}
	_, port, _ := net.SplitHostPort(ss.db.Address)
	if !ss.plainOptedIn() { // tls off with dangerously_allow_plaintext binds in clear
		if ss.db.TLS != "implicit" && port != "636" {
			if err := ldapAskTLS(up); err != nil {
				return nil, nil, err
			}
		}
		tc, err := ss.startTLS(ctx, up)
		if err != nil {
			return nil, nil, err
		}
		up = tc
	}
	if _, err := up.Write(ldapSimpleBind([]byte{1}, ss.db.User, password)); err != nil {
		return nil, nil, failDB("server went away", err)
	}
	ur := bufio.NewReader(up)
	m, err := ldapReadParsed(ur, ldapMaxLogin)
	if err != nil {
		return nil, nil, failDB("server went away during login", err)
	}
	if m.op != 0x61 {
		return nil, nil, failDB("unexpected answer to the relay's bind", fmt.Errorf("message %#x", m.op))
	}
	code, diag, err := ldapResultOf(m.body)
	if err != nil {
		return nil, nil, failDB("malformed bind response", err)
	}
	if code != 0 {
		msg := fmt.Sprintf("%s (%d)", diag, code)
		return nil, nil, &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the login",
			tell:   "secret-proxy: the server refused the relay's bind as " + ss.db.User + ": " + clip(msg),
			server: m.body, raw: []byte(diag), err: errors.New(clip(msg)),
		}
	}
	ok = true
	return up, bufio.NewReader(&ldapReplies{r: ur}), nil
}

// ldapAskTLS sends StartTLS and reads the answer byte by byte (nothing
// read past it: TLS follows); anything but success is a failure, never
// a plain bind.
func ldapAskTLS(up net.Conn) error {
	req := berAppend(nil, 0x80, []byte(ldapStartTLS))
	if _, err := up.Write(ldapMessage([]byte{1}, 0x77, req, nil)); err != nil {
		return failDB("server went away", err)
	}
	raw, err := readLDAP(up, ldapMaxLogin)
	if err != nil {
		return failDB("server went away during StartTLS", err)
	}
	m, err := parseLDAP(raw)
	if err != nil || m.op != 0x78 {
		return failDB("unexpected answer to StartTLS", err)
	}
	code, diag, err := ldapResultOf(m.body)
	if err != nil || code != 0 {
		return &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused TLS",
			tell: "secret-proxy: the server refused StartTLS, and the relay never binds over a plain connection: " +
				"give the server a certificate, or set tls implicit for LDAPS on another port than 636",
			raw: []byte(diag), err: fmt.Errorf("StartTLS: %s (%d)", clip(diag), code),
		}
	}
	return nil
}

// ldapPipe reads the client's messages one at a time and passes them on,
// a bind rewritten; the ones the relay won't pass get its own answer.
func ldapPipe(ss *dbSession, w io.Writer, r *bufio.Reader) error {
	for {
		raw, err := readLDAP(r, ldapMaxMsg)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil // the client hung up between messages
			}
			return errLDAPFrame
		}
		m, err := parseLDAP(raw)
		if err != nil {
			return errLDAPFrame
		}
		out, reply, why := ldapFilter(m, ss.db.User, ss.password)
		if reply != nil {
			ss.p.logLimited(slog.LevelWarn, "database relay", ss.ent.Sandbox, "sandbox", sandboxLabel(ss.ent.Sandbox), "secret", ss.s.Name, "refused", why)
			// One Write per message: ldapReplies writes the server's
			// whole messages too, so the two never interleave.
			if _, err := ss.client.Write(reply); err != nil {
				return err
			}
			continue
		}
		if _, err := w.Write(out); err != nil {
			return err
		}
	}
}

// ldapFilter decides one client message: out goes to the server, or
// reply to the client (with why, for the log).
func ldapFilter(m *ldapMsg, dn, password string) (out, reply []byte, why string) {
	refuse := func(code byte, why, tell string) ([]byte, []byte, string) {
		resp, ok := ldapResponse[m.op]
		if !ok { // abandon, unbind: no answer to give, so nothing is sent
			return nil, []byte{}, why
		}
		return nil, ldapMessage(m.id, resp, ldapResult(code, "secret-proxy: "+tell), nil), why
	}
	if typ := ldapEntryControl(m.controls); typ != "" {
		return refuse(ldapUnwilling, "ldap control "+typ, "the control "+typ+" returns entries past the relay's password filter; it isn't relayed")
	}
	switch m.op {
	case 0x60:
		b, err := parseLDAPBind(m.body)
		if err != nil {
			return refuse(ldapProtocolError, "malformed ldap bind", "malformed bind request")
		}
		if b.version != 3 {
			return refuse(ldapProtocolError, "ldap bind version", "the relay speaks LDAPv3")
		}
		switch {
		case b.simple && (b.name == "" || ldapSameDN(b.name, dn)):
		case b.simple:
			return refuse(ldapInvalidCreds, "ldap bind as another DN",
				"this socket binds as "+dn+" (with the stored password): bind with that DN or none; another DN isn't relayed")
		case b.mech == "EXTERNAL" && len(b.creds) == 0:
		default:
			return refuse(ldapAuthNotSupported, "ldap SASL "+clip(b.mech),
				"this socket binds as "+dn+": use a simple bind (ldapsearch -x) or SASL EXTERNAL; "+clip(b.mech)+" isn't relayed")
		}
		return ldapSimpleBind(m.id, dn, password), nil, ""
	case 0x77:
		name, err := parseLDAPExtended(m.body)
		if err != nil {
			return refuse(ldapProtocolError, "malformed ldap extended request", "malformed extended request")
		}
		switch name {
		case ldapStartTLS:
			return refuse(ldapProtocolError, "ldap StartTLS from the client",
				"no StartTLS on this socket: it's local, and the relay already uses TLS to the server (drop -Z / start_tls)")
		case ldapPasswdMod:
			// Every one: the server may know the binding by spellings
			// the relay can't match, and with no new password it
			// answers with one it generated.
			return refuse(ldapUnwilling, "ldap password modify",
				"Password Modify isn't relayed: on "+dn+" it would break the stored password; change passwords on the server, and `secret-proxy set` the binding's on the host")
		}
	}
	return m.raw, nil, ""
}

// ldapTell answers the client's first message (still unread) with an
// error of its own type: the server's result code when it refused the
// bind, else unavailable (52) or insufficientAccessRights (50).
func ldapTell(ss *dbSession, e *dbError) {
	_ = ss.client.SetReadDeadline(time.Now().Add(2 * time.Second))
	id, op, err := ldapPeek(ss.cr)
	if err != nil {
		return
	}
	resp, ok := ldapResponse[op]
	if !ok {
		return
	}
	code := byte(ldapUnavailable)
	if e.verdict == verdictBlocked {
		code = ldapInsufficient
	}
	if e.server != nil {
		if c, _, err := ldapResultOf(e.server); err == nil && c > 0 && c < 0x80 {
			code = byte(c)
		}
	}
	_, _ = ss.client.Write(ldapMessage(id, resp, ldapResult(code, e.tell), nil)) // best effort, as every tell
}

// ldapReplies is the server's side after the login: whole messages, an
// entry without its password attributes.
type ldapReplies struct {
	r   *bufio.Reader
	buf []byte
}

func (f *ldapReplies) next() ([]byte, error) {
	raw, err := readLDAP(f.r, ldapMaxReply)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, fmt.Errorf("server message: %w", err)
	}
	m, err := parseLDAP(raw)
	if err != nil {
		return nil, fmt.Errorf("server message: %w", err)
	}
	if m.op != 0x64 { // SearchResultEntry
		return raw, nil
	}
	body, err := ldapStripEntry(m.body)
	if err != nil {
		return nil, fmt.Errorf("server entry: %w", err)
	}
	return ldapMessage(m.id, m.op, body, m.controls), nil
}

func (f *ldapReplies) Read(p []byte) (int, error) {
	for len(f.buf) == 0 {
		msg, err := f.next()
		if err != nil {
			return 0, err
		}
		f.buf = msg
	}
	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	return n, nil
}

// WriteTo writes each message in one Write (io.Copy takes this path,
// through the bufio.Reader around it).
func (f *ldapReplies) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for {
		msg := f.buf
		f.buf = nil
		if len(msg) == 0 {
			var err error
			if msg, err = f.next(); err != nil {
				if errors.Is(err, io.EOF) {
					return total, nil
				}
				return total, err
			}
		}
		n, err := w.Write(msg)
		total += int64(n)
		if err != nil {
			return total, err
		}
	}
}

// ldapStripEntry drops the password attributes from a SearchResultEntry.
func ldapStripEntry(body []byte) ([]byte, error) {
	t, dn, rest, err := berNext(body)
	if err != nil || t != 0x04 {
		return nil, errBER
	}
	t, attrs, rest, err := berNext(rest)
	if err != nil || t != 0x30 || len(rest) != 0 {
		return nil, errBER
	}
	var keep []byte
	stripped := false
	for len(attrs) > 0 {
		var pa []byte
		t, pa, attrs, err = berNext(attrs)
		if err != nil || t != 0x30 {
			return nil, errBER
		}
		tt, typ, _, err := berNext(pa)
		if err != nil || tt != 0x04 {
			return nil, errBER
		}
		if ldapSecretAttr(string(typ)) {
			stripped = true
			continue
		}
		keep = berAppend(keep, 0x30, pa)
	}
	if !stripped {
		return body, nil
	}
	return berAppend(berAppend(nil, 0x04, dn), 0x30, keep), nil
}

func ldapSecretAttr(typ string) bool {
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(typ)), ";")
	return slices.Contains(ldapSecretAttrs, strings.TrimPrefix(base, "oid."))
}

// ldapEntryControl is the first of ldapEntryControls among a message's
// controls, or "".
func ldapEntryControl(controls []byte) string {
	for len(controls) > 0 {
		t, c, rest, err := berNext(controls)
		if err != nil || t != 0x30 {
			return "(malformed)"
		}
		controls = rest
		if tt, typ, _, err := berNext(c); err != nil || tt != 0x04 {
			return "(malformed)"
		} else if slices.Contains(ldapEntryControls, string(typ)) {
			return string(typ)
		}
	}
	return ""
}

// ldapBind is a client's BindRequest.
type ldapBind struct {
	version int
	name    string
	simple  bool   // simple authentication (its password ignored)
	mech    string // else SASL: its mechanism and credentials
	creds   []byte
}

func parseLDAPBind(body []byte) (*ldapBind, error) {
	t, v, rest, err := berNext(body)
	if err != nil || t != 0x02 || len(v) != 1 {
		return nil, errBER
	}
	b := &ldapBind{version: int(v[0])}
	t, name, rest, err := berNext(rest)
	if err != nil || t != 0x04 {
		return nil, errBER
	}
	b.name = string(name)
	t, auth, rest, err := berNext(rest)
	if err != nil || len(rest) != 0 {
		return nil, errBER
	}
	switch t {
	case 0x80:
		b.simple = true
	case 0xa3:
		t, mech, more, err := berNext(auth)
		if err != nil || t != 0x04 {
			return nil, errBER
		}
		b.mech = string(mech)
		if len(more) > 0 {
			if t, b.creds, more, err = berNext(more); err != nil || t != 0x04 || len(more) != 0 {
				return nil, errBER
			}
		}
	default:
		return nil, errBER
	}
	return b, nil
}

// parseLDAPExtended reads an ExtendedRequest's OID (and checks its
// value's framing).
func parseLDAPExtended(body []byte) (string, error) {
	t, name, rest, err := berNext(body)
	if err != nil || t != 0x80 {
		return "", errBER
	}
	if len(rest) == 0 {
		return string(name), nil
	}
	t, _, rest, err = berNext(rest)
	if err != nil || t != 0x81 || len(rest) != 0 {
		return "", errBER
	}
	return string(name), nil
}

// ldapSameDN compares two DNs as LDAP would for the common case: case
// aside, and without the spaces around unescaped separators.
func ldapSameDN(a, b string) bool { return ldapNormDN(a) == ldapNormDN(b) }

func ldapNormDN(dn string) string {
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(dn); i++ {
		c := dn[i]
		switch {
		case c == '\\' && i+1 < len(dn):
			cur.WriteByte(c)
			cur.WriteByte(dn[i+1])
			i++
		case c == ',' || c == '+' || c == '=' || c == ';':
			parts = append(parts, ldapTrimDN(cur.String()), string(c))
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	parts = append(parts, ldapTrimDN(cur.String()))
	return strings.ToLower(strings.Join(parts, ""))
}

// ldapTrimDN trims a DN part's spaces, but keeps an escaped last one.
func ldapTrimDN(s string) string {
	s = strings.TrimLeft(s, " ")
	t := strings.TrimRight(s, " ")
	if len(t) < len(s) {
		n := len(t) - len(strings.TrimRight(t, "\\"))
		if n%2 == 1 {
			t += " "
		}
	}
	return t
}

// ldapMsg is one LDAPMessage.
type ldapMsg struct {
	id       []byte // messageID's INTEGER value, as sent
	op       byte   // protocolOp's tag
	body     []byte // protocolOp's value
	controls []byte // [0] Controls' value; nil when absent
	raw      []byte
}

func parseLDAP(raw []byte) (*ldapMsg, error) {
	t, v, rest, err := berNext(raw)
	if err != nil || t != 0x30 || len(rest) != 0 {
		return nil, errBER
	}
	m := &ldapMsg{raw: raw}
	if t, m.id, v, err = berNext(v); err != nil || t != 0x02 || len(m.id) == 0 || len(m.id) > 4 || m.id[0]&0x80 != 0 {
		return nil, errBER
	}
	if m.op, m.body, v, err = berNext(v); err != nil {
		return nil, errBER
	}
	if len(v) > 0 {
		if t, m.controls, v, err = berNext(v); err != nil || t != 0xa0 || len(v) != 0 {
			return nil, errBER
		}
	}
	return m, nil
}

func ldapReadParsed(r io.Reader, limit int) (*ldapMsg, error) {
	raw, err := readLDAP(r, limit)
	if err != nil {
		return nil, err
	}
	return parseLDAP(raw)
}

// ldapPeek reads, without consuming, the first message's ID and
// operation tag.
func ldapPeek(r *bufio.Reader) ([]byte, byte, error) {
	b, err := r.Peek(2)
	if err != nil || b[0] != 0x30 {
		return nil, 0, errBER
	}
	hl := 2
	if b[1] >= 0x80 {
		k := int(b[1] & 0x7f)
		if k == 0 || k > 4 {
			return nil, 0, errBER
		}
		hl += k
	}
	if b, err = r.Peek(hl + 2); err != nil || b[hl] != 0x02 || b[hl+1] == 0 || b[hl+1] > 4 {
		return nil, 0, errBER
	}
	n := int(b[hl+1])
	if b, err = r.Peek(hl + 2 + n + 1); err != nil {
		return nil, 0, errBER
	}
	return slices.Clone(b[hl+2 : hl+2+n]), b[hl+2+n], nil
}

// readLDAP reads one whole LDAPMessage of at most limit bytes, without
// reading past it. io.EOF only before its first byte.
func readLDAP(r io.Reader, limit int) ([]byte, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:2]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	if hdr[0] != 0x30 {
		return nil, errBER
	}
	hl := 2
	if hdr[1] >= 0x80 {
		k := int(hdr[1] & 0x7f)
		if k == 0 || k > 4 {
			return nil, errBER
		}
		if _, err := io.ReadFull(r, hdr[2:2+k]); err != nil {
			return nil, io.ErrUnexpectedEOF
		}
		hl += k
	}
	n, _, err := berLength(hdr[1:hl])
	if err != nil || n > limit-hl {
		return nil, errors.New("ldap message too large")
	}
	msg := make([]byte, hl+n)
	copy(msg, hdr[:hl])
	if _, err := io.ReadFull(r, msg[hl:]); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return msg, nil
}

func ldapMessage(id []byte, op byte, body, controls []byte) []byte {
	inner := berAppend(nil, 0x02, id)
	inner = berAppend(inner, op, body)
	if controls != nil {
		inner = berAppend(inner, 0xa0, controls)
	}
	return berAppend(nil, 0x30, inner)
}

func ldapSimpleBind(id []byte, dn, password string) []byte {
	b := berAppend(nil, 0x02, []byte{3})
	b = berAppend(b, 0x04, []byte(dn))
	b = berAppend(b, 0x80, []byte(password))
	return ldapMessage(id, 0x60, b, nil)
}

// ldapResult is an LDAPResult's components: code, no matched DN, diag.
func ldapResult(code byte, diag string) []byte {
	b := berAppend(nil, 0x0a, []byte{code})
	b = berAppend(b, 0x04, nil)
	return berAppend(b, 0x04, []byte(diag))
}

// ldapResultOf reads an LDAPResult's code and diagnostic message.
func ldapResultOf(body []byte) (int, string, error) {
	t, code, rest, err := berNext(body)
	if err != nil || t != 0x0a || len(code) == 0 || len(code) > 4 {
		return 0, "", errBER
	}
	n := 0
	for _, c := range code {
		n = n<<8 | int(c)
	}
	if t, _, rest, err = berNext(rest); err != nil || t != 0x04 {
		return 0, "", errBER
	}
	t, diag, _, err := berNext(rest)
	if err != nil || t != 0x04 {
		return 0, "", errBER
	}
	return n, string(diag), nil
}

// ---- BER, as far as LDAP uses it: one-byte tags, definite lengths ----

var errBER = errors.New("malformed BER")

func berAppend(b []byte, tag byte, v []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], checkedU32(len(v)))
	k := 0 // leading zero bytes
	for k < 3 && l[k] == 0 {
		k++
	}
	if len(v) < 0x80 {
		b = append(b, tag, l[3])
	} else {
		b = append(b, tag, [4]byte{0x84, 0x83, 0x82, 0x81}[k])
		b = append(b, l[k:]...)
	}
	return append(b, v...)
}

// checkedU32 is n as a uint32: a length the caller bounded far below.
func checkedU32(n int) uint32 {
	if n < 0 || n > math.MaxUint32 {
		panic("length out of range")
	}
	return uint32(n)
}

// checkedU16 is n as a uint16, for lengths bounded by TDS's own limits.
func checkedU16(n int) uint16 {
	if n < 0 || n > math.MaxUint16 {
		panic("length out of range")
	}
	return uint16(n)
}

// berNext splits off b's first element: its tag, its value, what
// follows.
func berNext(b []byte) (byte, []byte, []byte, error) {
	if len(b) < 2 || b[0]&0x1f == 0x1f {
		return 0, nil, nil, errBER
	}
	n, hl, err := berLength(b[1:])
	if err != nil || n > len(b)-1-hl {
		return 0, nil, nil, errBER
	}
	return b[0], b[1+hl : 1+hl+n], b[1+hl+n:], nil
}

// berLength reads a definite length: its value and its size in bytes.
func berLength(b []byte) (int, int, error) {
	if len(b) == 0 {
		return 0, 0, errBER
	}
	if b[0] < 0x80 {
		return int(b[0]), 1, nil
	}
	k := int(b[0] & 0x7f)
	if k == 0 || k > 4 || len(b) < 1+k { // 0: indefinite, which LDAP forbids
		return 0, 0, errBER
	}
	n := 0
	for _, c := range b[1 : 1+k] {
		n = n<<8 | int(c)
	}
	return n, 1 + k, nil
}
