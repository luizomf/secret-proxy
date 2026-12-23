package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
)

// The MSSQL relay (TDS, SQL Server authentication). The client's side:
// its PRELOGIN is answered by the relay with encryption not supported
// (the local hop is a socket on this machine), then its LOGIN7 must name
// the binding's user (case aside, as SQL Server compares logins) and
// ask for nothing the relay won't do for it: Windows authentication,
// Entra ID (FEDAUTH), a password change, a database file to attach.
// Upstream: TLS (inside PRELOGIN packets as TDS 7.x does it, or with
// tls implicit from the first byte, TDS 8 strict; none with tls off, for
// a secret with dangerously_allow_plaintext), then the client's LOGIN7
// rebuilt with the binding's user and the stored password (TDS only
// XOR-scrambles it: in clear but with tls off). The server's
// login answer goes to the client as is; after it, whole packets pass
// on, and a second login, SSPI or PRELOGIN packet closes the session.

const (
	tdsBatch     = 0x01
	tdsRPC       = 0x03
	tdsReply     = 0x04
	tdsAttention = 0x06
	tdsBulk      = 0x07
	tdsTM        = 0x0e
	tdsLogin7    = 0x10
	tdsSSPI      = 0x11
	tdsPrelogin  = 0x12

	tdsPacket      = 4096      // packets the relay sends before the login settles a size
	tdsMaxPrelogin = 64 << 10  // a PRELOGIN message
	tdsMaxLogin    = 128 << 10 // a LOGIN7 message
	tdsMaxReply    = 1 << 20   // the server's login answer
	tdsMaxFrame    = 128 << 10 // a packet (or MARS SMP frame) after the login

	// PRELOGIN options and ENCRYPTION values.
	tdsOptVersion  = 0x00
	tdsOptEncrypt  = 0x01
	tdsOptInstance = 0x02
	tdsOptThread   = 0x03
	tdsOptMARS     = 0x04
	tdsOptTraceID  = 0x05
	tdsEncryptOff  = 0x00
	tdsEncryptOn   = 0x01
	tdsEncryptNot  = 0x02
	tdsEncryptReq  = 0x03
	tdsEncryptStr  = 0x04

	tdsLoginHeader = 94 // LOGIN7's fixed part, TDS 7.2 and later
)

// mssqlProtocol is the relay's side of TDS (dbProtocols).
var mssqlProtocol = &dbProtocol{login: mssqlLogin, pipe: mssqlPipe, tell: mssqlTell}

var errTDSFrame = refuseDB("malformed tds message", "")

func mssqlLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbHandshakeTimeout)
	defer cancel()
	mars, wantsTLS, err := mssqlGreet(ss)
	if err != nil {
		return nil, nil, err
	}
	typ, body, _, err := readTDS(ss.cr, tdsMaxLogin)
	if err != nil {
		if wantsTLS {
			return nil, nil, refuseDB("mssql client wants TLS on the local hop (set its encrypt option to optional or disable: the relay does TLS upstream)", "")
		}
		return nil, nil, errTDSFrame
	}
	if typ != tdsLogin7 {
		return nil, nil, refuseDB("mssql: no LOGIN7 after PRELOGIN", "secret-proxy: expected a login (SQL Server authentication)")
	}
	l, err := parseLogin7(body)
	if err != nil {
		why := "malformed"
		if le, ok := errors.AsType[login7Error](err); ok {
			why = string(le)
		}
		return nil, nil, refuseDB("malformed mssql login: "+why,
			"secret-proxy: malformed login (LOGIN7) packet: "+why+"; this relay speaks TDS 7.2 and later")
	}
	if err := l.check(ss.db.User); err != nil {
		return nil, nil, err
	}
	host, _, _ := net.SplitHostPort(ss.db.Address)
	login, err := l.build(ss.db.User, password, host)
	if err != nil {
		return nil, nil, failDB("the login doesn't fit TDS", err).
			withTell("secret-proxy: " + err.Error() + ": SQL Server takes at most 128 characters there")
	}
	up, err := mssqlUpstream(ctx, ss, mars)
	if err != nil {
		return nil, nil, err
	}
	ss.mars = mars == 1 // the server agreed (mssqlUpstream checks)
	ok := false
	defer func() {
		if !ok {
			up.Close()
		}
	}()
	if err := writeTDS(up, tdsLogin7, login); err != nil {
		return nil, nil, failDB("server went away", err)
	}
	ur := bufio.NewReader(up)
	typ, reply, raw, err := readTDS(ur, tdsMaxReply)
	if err != nil || typ != tdsReply {
		return nil, nil, failDB("server went away during login", err)
	}
	ack, msg, routed, err := mssqlLoginReply(reply)
	switch {
	case err != nil:
		return nil, nil, failDB("malformed login answer", err)
	case routed:
		return nil, nil, failDB("the server redirects the login to another server",
			errors.New("ENVCHANGE routing (an Azure SQL gateway on the Redirect policy, or a read-only routing list)")).withTell(
			"secret-proxy: the server sends logins to another server, which the relay doesn't follow: use the Proxy connection policy (Azure SQL) or the listener's own address")
	case !ack:
		e := &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the login",
			server: raw, raw: []byte(msg), err: errors.New(clip(msg)),
			tell: "secret-proxy: the server refused the login: " + clip(msg),
		}
		if password != "" && bytes.Contains(raw, ucs2(password)) {
			e.raw = []byte(password) // scrub drops the server's words
		}
		return nil, nil, e
	}
	if _, err := ss.client.Write(raw); err != nil {
		return nil, nil, refuseDB("client went away", "")
	}
	ok = true
	return up, ur, nil
}

func (e *dbError) withTell(tell string) *dbError {
	e.tell = tell
	return e
}

// mssqlGreet reads the client's PRELOGIN and answers it: no encryption
// (the hop is local), the client's MARS choice (the server must agree).
// wantsTLS: the client said it needs encryption, so it will hang up.
func mssqlGreet(ss *dbSession) (mars byte, wantsTLS bool, err error) {
	b, err := ss.cr.Peek(1)
	if err != nil {
		return 0, false, refuseDB("client went away", "")
	}
	if b[0] == 0x16 { // a TLS ClientHello: TDS 8 strict
		return 0, false, refuseDB("mssql client starts TLS on the local hop (encrypt=strict): set its encrypt option to optional or disable; the relay does TLS upstream", "")
	}
	typ, body, _, err := readTDS(ss.cr, tdsMaxPrelogin)
	if err != nil || typ != tdsPrelogin {
		return 0, false, errTDSFrame
	}
	opts, err := parsePrelogin(body)
	if err != nil {
		return 0, false, errTDSFrame
	}
	if v := opts[tdsOptMARS]; len(v) == 1 && v[0] == 1 {
		mars = 1
	}
	if v := opts[tdsOptEncrypt]; len(v) == 1 && (v[0]&0x0f == tdsEncryptOn || v[0]&0x0f == tdsEncryptReq || v[0]&0x0f == tdsEncryptStr) {
		wantsTLS = true
	}
	answer := buildPrelogin(map[byte][]byte{
		tdsOptVersion:  {16, 0, 0, 0, 0, 0},
		tdsOptEncrypt:  {tdsEncryptNot},
		tdsOptInstance: {0},
		tdsOptMARS:     {mars},
	})
	if err := writeTDS(ss.client, tdsReply, answer); err != nil {
		return 0, false, refuseDB("client went away", "")
	}
	ss.greeted = true
	return mars, wantsTLS, nil
}

// mssqlUpstream dials the server, exchanges PRELOGIN and runs TLS: from
// the first byte with tls implicit (TDS 8, ALPN tds/8.0), else inside
// PRELOGIN packets after the server agreed to encrypt everything.
func mssqlUpstream(ctx context.Context, ss *dbSession, mars byte) (net.Conn, error) {
	up, err := ss.dial(ctx)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			up.Close()
		}
	}()
	if deadline, has := ctx.Deadline(); has {
		_ = up.SetDeadline(deadline)
	}
	strict := ss.db.TLS == "implicit"
	hs := &tdsHandshake{Conn: up}
	conn := up
	if strict {
		tc, err := mssqlTLS(ctx, ss, hs, true)
		if err != nil {
			return nil, err
		}
		conn = tc
	}
	// tls off (a secret with dangerously_allow_plaintext): encryption
	// not supported, so no TLS at all. ENCRYPT_OFF would still wrap the
	// login in TLS, then drop it: not plain, and a server without a
	// certificate refuses it anyway.
	plain := ss.plainOptedIn()
	enc := byte(tdsEncryptOn)
	switch {
	case strict:
		enc = tdsEncryptStr
	case plain:
		enc = tdsEncryptNot
	}
	pre := buildPrelogin(map[byte][]byte{
		tdsOptVersion:  {16, 0, 0, 0, 0, 0},
		tdsOptEncrypt:  {enc},
		tdsOptInstance: {0},
		tdsOptThread:   {0, 0, 0, 0},
		tdsOptMARS:     {mars},
	})
	if err := writeTDS(conn, tdsPrelogin, pre); err != nil {
		return nil, failDB("server went away", err)
	}
	typ, body, _, err := readTDS(conn, tdsMaxPrelogin) // whole packets: nothing read past them
	if err != nil || typ != tdsReply {
		return nil, failDB("server went away during PRELOGIN", err)
	}
	opts, err := parsePrelogin(body)
	if err != nil {
		return nil, failDB("malformed PRELOGIN answer", err)
	}
	if plain {
		// The server's own setting: off or not supported goes plain; on
		// or required means it hangs up on a plain login.
		if v := opts[tdsOptEncrypt]; len(v) != 1 || v[0] != tdsEncryptOff && v[0] != tdsEncryptNot {
			return nil, &dbError{
				verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server requires TLS",
				tell: `secret-proxy: the server requires an encrypted connection: use tls "verify" (server_ca names a private CA)`,
				err:  fmt.Errorf("PRELOGIN encryption %x", v),
			}
		}
	} else if !strict {
		if v := opts[tdsOptEncrypt]; len(v) != 1 || v[0] != tdsEncryptOn && v[0] != tdsEncryptReq {
			return nil, &dbError{
				verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused TLS",
				tell: "secret-proxy: the server won't encrypt the connection, and the relay never logs in over a plain one: give SQL Server a certificate (mssql-conf set network.tlscert)",
				err:  fmt.Errorf("PRELOGIN encryption %x", v),
			}
		}
	}
	if v := opts[tdsOptMARS]; mars == 1 && (len(v) != 1 || v[0] != 1) {
		return nil, failDB("the server doesn't do MARS", nil).withTell("secret-proxy: the server turned down MARS; connect without MultipleActiveResultSets")
	}
	if !strict && !plain {
		tc, err := mssqlTLS(ctx, ss, hs, false)
		if err != nil {
			return nil, err
		}
		conn = tc
	}
	ok = true
	return conn, nil
}

// mssqlTLS runs TLS toward the server over hs, its certificate checked
// as every database relay checks it. Each TDS packet goes in one TLS
// record (go-mssqldb#166: SQL Server wants them whole), so the dynamic
// record sizing is off.
func mssqlTLS(ctx context.Context, ss *dbSession, hs *tdsHandshake, strict bool) (*tls.Conn, error) {
	host, _, _ := net.SplitHostPort(ss.db.Address)
	cfg := &tls.Config{
		ServerName: host, RootCAs: ss.tlsRoots(), MinVersion: tls.VersionTLS12,
		VerifyConnection: ss.p.refuseOwnCA, DynamicRecordSizingDisabled: true,
	}
	if strict {
		cfg.NextProtos = []string{"tds/8.0"}
	}
	hs.inband = !strict
	tc := tls.Client(hs, cfg)
	err := tc.HandshakeContext(ctx)
	if err == nil {
		err = hs.done()
	}
	if err != nil {
		return nil, tlsFailed(err)
	}
	cs := tc.ConnectionState()
	ss.tlsUp = &cs
	return tc, nil
}

// tdsHandshake carries a TLS handshake inside PRELOGIN packets (inband),
// then the TLS records as they are.
type tdsHandshake struct {
	net.Conn
	inband  bool
	out, in []byte
}

func (c *tdsHandshake) Write(b []byte) (int, error) {
	if !c.inband {
		return c.Conn.Write(b)
	}
	c.out = append(c.out, b...) // one flight, one message
	return len(b), nil
}

func (c *tdsHandshake) flush() error {
	if len(c.out) == 0 {
		return nil
	}
	err := writeTDS(c.Conn, tdsPrelogin, c.out)
	c.out = nil
	return err
}

func (c *tdsHandshake) Read(b []byte) (int, error) {
	if !c.inband {
		return c.Conn.Read(b)
	}
	if err := c.flush(); err != nil {
		return 0, err
	}
	for len(c.in) == 0 {
		typ, _, pk, err := readTDSPacket(c.Conn)
		if err != nil {
			return 0, err
		}
		if typ != tdsPrelogin && typ != tdsReply { // older servers answer in type 4
			return 0, fmt.Errorf("packet type %#x during the TLS handshake", typ)
		}
		c.in = pk[8:]
	}
	n := copy(b, c.in)
	c.in = c.in[n:]
	return n, nil
}

// done ends the in-band part: the last flight out, nothing left over.
func (c *tdsHandshake) done() error {
	if !c.inband {
		return nil
	}
	err := c.flush()
	c.inband = false
	if err == nil && len(c.in) > 0 {
		err = errors.New("bytes after the TLS handshake inside PRELOGIN")
	}
	return err
}

// mssqlPipe passes the client's packets on whole (one TLS record each),
// MARS SMP frames as they are; a login, SSPI or PRELOGIN packet ends the
// session (TDS has no second login, so it can only be an attempt at
// one).
func mssqlPipe(ss *dbSession, w io.Writer, r *bufio.Reader) error {
	for {
		frame, err := mssqlFrame(ss, r)
		if err != nil || frame == nil {
			return err
		}
		if _, err := w.Write(frame); err != nil {
			return err
		}
	}
}

// mssqlFrame reads the client's next packet, or MARS frame, whole and
// checked; nil at its end.
func mssqlFrame(ss *dbSession, r *bufio.Reader) ([]byte, error) {
	hdr, err := r.Peek(8)
	if err != nil {
		if errors.Is(err, io.EOF) && len(hdr) == 0 {
			return nil, nil
		}
		return nil, errTDSFrame
	}
	var n int
	switch {
	case hdr[0] != smpID:
		if err := tdsClientType(hdr[0]); err != nil {
			return nil, err
		}
		if n = int(binary.BigEndian.Uint16(hdr[2:4])); n < 8 {
			return nil, errTDSFrame
		}
	case !ss.mars:
		return nil, refuseDB("mssql MARS frame without MARS", "")
	default:
		// MC-SMP: its length little-endian, the 16-byte header in it
		// (FreeTDS's TDS_GET_A4LE).
		n = int(binary.LittleEndian.Uint32(hdr[4:8]))
		if err := smpCheck(hdr[1], n); err != nil {
			return nil, err
		}
	}
	if n > tdsMaxFrame {
		return nil, errTDSFrame
	}
	frame := make([]byte, n)
	if _, err := io.ReadFull(r, frame); err != nil {
		return nil, errTDSFrame
	}
	if frame[0] == smpID && frame[1] == smpData {
		// The TDS packet inside: the same rules as a bare one.
		if err := tdsClientType(frame[16]); err != nil {
			return nil, err
		}
		if int(binary.BigEndian.Uint16(frame[18:20])) != n-smpHeader {
			return nil, errTDSFrame
		}
	}
	return frame, nil
}

// MC-SMP (MARS): the frame's id and its flags.
const (
	smpID     = 0x53
	smpSYN    = 0x01
	smpACK    = 0x02
	smpFIN    = 0x04
	smpData   = 0x08
	smpHeader = 16
)

// smpCheck: a control frame is its header alone; a DATA frame holds at
// least a TDS header.
func smpCheck(flags byte, n int) error {
	switch flags {
	case smpSYN, smpACK, smpFIN:
		if n != smpHeader {
			return errTDSFrame
		}
	case smpData:
		if n < smpHeader+8 {
			return errTDSFrame
		}
	default:
		return errTDSFrame
	}
	return nil
}

// tdsClientType: the packet types a client may send after the login.
func tdsClientType(typ byte) error {
	switch typ {
	case tdsBatch, tdsRPC, tdsAttention, tdsBulk, tdsTM:
		return nil
	case tdsLogin7, tdsSSPI, tdsPrelogin:
		return refuseDB(fmt.Sprintf("mssql packet type %#x after the login", typ), "")
	}
	return errTDSFrame
}

// mssqlTell answers in the form the client waits for: before the relay
// answered its PRELOGIN, it takes that exchange and the LOGIN7 first;
// then an ERROR token (the server's own answer when it refused).
func mssqlTell(ss *dbSession, e *dbError) {
	if !ss.greeted {
		_ = ss.client.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := mssqlGreet(ss); err != nil {
			return
		}
		if typ, _, _, err := readTDS(ss.cr, tdsMaxLogin); err != nil || typ != tdsLogin7 {
			return
		}
	} else if e.server != nil {
		_, _ = ss.client.Write(e.server) // best effort, as every tell
		return
	}
	_, _ = ss.client.Write(tdsPackets(tdsReply, mssqlError(e.tell)))
}

// mssqlError is a login failure's answer: ERROR 18456 with msg, DONE.
func mssqlError(msg string) []byte {
	text := ucs2(msg)
	if len(text) > 4000 {
		text = text[:4000]
	}
	srv := ucs2("secret-proxy")
	var body []byte
	body = binary.LittleEndian.AppendUint32(body, 18456)
	body = append(body, 1, 14) // state, class
	body = binary.LittleEndian.AppendUint16(body, checkedU16(len(text)/2))
	body = append(body, text...)
	body = append(body, 12) // len("secret-proxy")
	body = append(body, srv...)
	body = append(body, 0) // no procedure
	body = binary.LittleEndian.AppendUint32(body, 0)
	out := binary.LittleEndian.AppendUint16([]byte{0xaa}, checkedU16(len(body)))
	out = append(out, body...)
	out = append(out, 0xfd, 0x02, 0x00) // DONE, DONE_ERROR
	return append(out, make([]byte, 10)...)
}

// mssqlLoginReply walks the server's login answer: a LOGINACK in it,
// the first ERROR's text, an ENVCHANGE that routes the client elsewhere.
func mssqlLoginReply(b []byte) (ack bool, msg string, routed bool, err error) {
	for len(b) > 0 {
		tok := b[0]
		v, rest, err := tdsToken(tok, b[1:])
		if err != nil {
			return false, "", false, err
		}
		b = rest
		switch tok {
		case 0xad: // LOGINACK
			ack = true
		case 0xaa: // ERROR: number, state, class, then its text
			if msg == "" && len(v) >= 8 {
				if k := 2 * int(binary.LittleEndian.Uint16(v[6:])); len(v) >= 8+k {
					msg = fromUCS2(v[8 : 8+k])
				}
			}
		case 0xe3: // ENVCHANGE
			routed = routed || len(v) > 0 && v[0] == 20
		}
	}
	return ack, msg, routed, nil
}

// tdsToken splits off a login answer's token (its byte already read):
// its value and what follows.
func tdsToken(tok byte, b []byte) (v, rest []byte, err error) {
	var n int
	switch tok {
	case 0xad, 0xaa, 0xab, 0xe3: // LOGINACK, ERROR, INFO, ENVCHANGE: USHORT length
		if len(b) < 2 {
			return nil, nil, errTDSFrame
		}
		b, n = b[2:], int(binary.LittleEndian.Uint16(b))
	case 0xfd, 0xfe, 0xff: // DONE, DONEPROC, DONEINPROC
		n = 12
	case 0xee, 0xe4: // FEDAUTHINFO, SESSIONSTATE: DWORD length
		if len(b) < 4 || int64(len(b)-4) < int64(binary.LittleEndian.Uint32(b)) {
			return nil, nil, errTDSFrame
		}
		b, n = b[4:], int(binary.LittleEndian.Uint32(b))
	case 0xae: // FEATUREEXTACK: features up to 0xff
		end, err := tdsFeatures(b, 0)
		if err != nil {
			return nil, nil, err
		}
		n = end + 1
	default:
		return nil, nil, fmt.Errorf("token %#x in the login answer", tok)
	}
	if len(b) < n {
		return nil, nil, errTDSFrame
	}
	return b[:n], b[n:], nil
}

// tdsFeatures walks a feature list (an id, a DWORD length, the data)
// from at to its 0xff terminator, and returns the terminator's index.
func tdsFeatures(b []byte, at int) (int, error) {
	for {
		if at >= len(b) {
			return 0, errTDSFrame
		}
		if b[at] == 0xff {
			return at, nil
		}
		if at+5 > len(b) || int64(len(b)-at-5) < int64(binary.LittleEndian.Uint32(b[at+1:])) {
			return 0, errTDSFrame
		}
		at += 5 + int(binary.LittleEndian.Uint32(b[at+1:]))
	}
}

// login7 is a client's LOGIN7, its variable fields as sent.
type login7 struct {
	fixed      []byte    // Length to ClientLCID (36 bytes)
	fields     [9][]byte // HostName, UserName, Password, AppName, ServerName, Extension, CltIntName, Language, Database
	clientID   []byte    // 6 bytes
	sspi, atch []byte
	chpw       []byte
	sspiLong   uint32
	featureExt []byte // FeatureExt, terminator included; nil when absent
}

const (
	l7User   = 1
	l7Pass   = 2
	l7Server = 4
	l7Ext    = 5
)

// login7Error says what's wrong with a client's LOGIN7; no client bytes
// in it.
type login7Error string

func (e login7Error) Error() string { return string(e) }

// login7Names and login7Max: the variable fields and their limits
// (characters; Extension in bytes), as MS-TDS sets them.
var (
	login7Names = [9]string{"HostName", "UserName", "Password", "AppName", "ServerName", "Extension", "CltIntName", "Language", "Database"}
	login7Max   = [9]int{128, 128, 128, 128, 128, 255, 128, 128, 128}
)

// login7Rebuilt is the most a rebuilt LOGIN7 may take: the relay builds
// it in one piece, its offsets 16 bits wide.
const login7Rebuilt = 64 << 10

func parseLogin7(b []byte) (*login7, error) {
	if len(b) < tdsLoginHeader || int(binary.LittleEndian.Uint32(b)) != len(b) {
		return nil, errTDSFrame
	}
	if v := binary.LittleEndian.Uint32(b[4:]); v>>24 < 0x72 || v>>24 > 0x74 {
		return nil, fmt.Errorf("TDS version %#x", v)
	}
	l := &login7{fixed: b[:36], clientID: b[72:78], sspiLong: binary.LittleEndian.Uint32(b[90:])}
	var spans [][2]int // the fields' [start, end) in b, to refuse overlaps
	field := func(at int, name string, limit int, bytesLen bool) ([]byte, error) {
		ib, n := int(binary.LittleEndian.Uint16(b[at:])), int(binary.LittleEndian.Uint16(b[at+2:]))
		if n > limit {
			unit := " characters"
			if bytesLen {
				unit = " bytes"
			}
			return nil, login7Error(fmt.Sprintf("%s over %d%s", name, limit, unit))
		}
		if !bytesLen {
			n *= 2
		}
		if n == 0 {
			return nil, nil
		}
		if ib < tdsLoginHeader || ib+n > len(b) {
			return nil, errTDSFrame
		}
		spans = append(spans, [2]int{ib, ib + n})
		return b[ib : ib+n], nil
	}
	var err error
	for i := range l.fields {
		if l.fields[i], err = field(36+4*i, login7Names[i], login7Max[i], i == l7Ext); err != nil {
			return nil, err
		}
	}
	if l.sspi, err = field(78, "SSPI", 0xffff, true); err != nil {
		return nil, err
	}
	if l.atch, err = field(82, "AttachDBFilename", 260, false); err != nil {
		return nil, err
	}
	if l.chpw, err = field(86, "ChangePassword", 128, false); err != nil {
		return nil, err
	}
	if b[27]&0x10 != 0 { // fExtension: Extension holds FeatureExt's offset
		off, err := l.readFeatureExt(b)
		if err != nil {
			return nil, err
		}
		spans = append(spans, [2]int{off, off + len(l.featureExt)})
	} else if len(l.fields[l7Ext]) > 0 {
		return nil, errTDSFrame
	}
	if err := l.fits(spans); err != nil {
		return nil, err
	}
	return l, nil
}

// readFeatureExt finds FeatureExt where Extension points: its offset.
func (l *login7) readFeatureExt(b []byte) (int, error) {
	ext := l.fields[l7Ext]
	if len(ext) != 4 {
		return 0, errTDSFrame
	}
	off := int(binary.LittleEndian.Uint32(ext))
	if off < tdsLoginHeader || off >= len(b) {
		return 0, errTDSFrame
	}
	end, err := tdsFeatures(b, off)
	if err != nil {
		return 0, err
	}
	l.featureExt = b[off : end+1]
	return off, nil
}

// fits: no two fields share bytes, and build's LOGIN7 stays within
// login7Rebuilt.
func (l *login7) fits(spans [][2]int) error {
	slices.SortFunc(spans, func(x, y [2]int) int { return x[0] - y[0] })
	for i := 1; i < len(spans); i++ {
		if spans[i][0] < spans[i-1][1] {
			return login7Error("LOGIN7 fields overlap")
		}
	}
	// What build sends: the fields it keeps, user, password and server
	// name at their limit, FeatureExt's offset and FeatureExt.
	size := tdsLoginHeader + 3*128*2 + 4 + len(l.featureExt)
	for i, f := range l.fields {
		if i != l7User && i != l7Pass && i != l7Server && i != l7Ext {
			size += len(f)
		}
	}
	if size > login7Rebuilt {
		return login7Error("LOGIN7 would rebuild over 64 KiB")
	}
	return nil
}

// check refuses a login the relay won't finish for the client: another
// user, or a way of logging in that isn't the binding's password.
func (l *login7) check(user string) error {
	refuse := func(reason, tell string) error { return refuseDB(reason, "secret-proxy: "+tell) }
	if l.fixed[25]&0x80 != 0 || len(l.sspi) > 0 || l.sspiLong > 0 {
		return refuse("mssql integrated (Windows) authentication", "Windows authentication isn't relayed: log in with SQL Server authentication as "+user+" (any password)")
	}
	if l.fixed[27]&0x01 != 0 || len(l.chpw) > 0 {
		return refuse("mssql password change at login", "a password change at login would replace the stored password; change it on the server, then `secret-proxy set` it on the host")
	}
	if len(l.atch) > 0 {
		return refuse("mssql AttachDBFilename", "attaching a database file (AttachDBFilename) isn't relayed")
	}
	for f := l.featureExt; len(f) > 0 && f[0] != 0xff; {
		if f[0] == 0x02 {
			return refuse("mssql FEDAUTH (Entra ID)", "Entra ID (Azure AD) authentication isn't relayed: log in with SQL Server authentication as "+user)
		}
		f = f[5+int(binary.LittleEndian.Uint32(f[1:])):]
	}
	if got := fromUCS2(l.fields[l7User]); !strings.EqualFold(got, user) {
		return refuse("another database user", fmt.Sprintf("this relay logs in as '%s'; connect with that user (any password)", user))
	}
	return nil
}

// build is the LOGIN7 the relay sends: the client's, with the binding's
// user, the stored password (scrambled as TDS does) and the server's
// name; no SSPI, file or password change.
func (l *login7) build(user, password, server string) ([]byte, error) {
	fields := l.fields
	fields[l7User] = ucs2(user)
	fields[l7Pass] = tdsScramble(ucs2(password))
	fields[l7Server] = ucs2(server)
	for _, i := range []int{l7User, l7Pass, l7Server} {
		if len(fields[i]) > 2*login7Max[i] { // UTF-16 units, as TDS counts
			return nil, fmt.Errorf("the binding's %s is over %d characters", map[int]string{l7User: "user", l7Pass: "stored password", l7Server: "server name"}[i], login7Max[i])
		}
	}
	if l.featureExt != nil {
		fields[l7Ext] = make([]byte, 4) // FeatureExt's offset, below
	} else {
		fields[l7Ext] = nil
	}
	hdr := make([]byte, tdsLoginHeader)
	copy(hdr, l.fixed)
	hdr[27] &^= 0x01 // fChangePassword
	var data []byte
	extAt := 0
	put := func(slot int, v []byte, bytesLen bool) {
		n := len(v)
		if !bytesLen {
			n /= 2
		}
		binary.LittleEndian.PutUint16(hdr[slot:], checkedU16(tdsLoginHeader+len(data)))
		binary.LittleEndian.PutUint16(hdr[slot+2:], checkedU16(n))
		data = append(data, v...)
	}
	for i, v := range fields {
		if i == l7Ext {
			extAt = len(data)
		}
		put(36+4*i, v, i == l7Ext)
	}
	copy(hdr[72:78], l.clientID)
	put(78, nil, true)
	put(82, nil, false)
	put(86, nil, false)
	binary.LittleEndian.PutUint32(hdr[90:], 0)
	if l.featureExt != nil {
		binary.LittleEndian.PutUint32(data[extAt:], checkedU32(tdsLoginHeader+len(data)))
		data = append(data, l.featureExt...)
	}
	binary.LittleEndian.PutUint32(hdr, checkedU32(tdsLoginHeader+len(data)))
	return slices.Concat(hdr, data), nil
}

// tdsScramble is LOGIN7's password encoding: each byte's nibbles
// swapped, then XOR 0xA5. Not encryption: TLS is what protects it.
func tdsScramble(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = (c<<4 | c>>4) ^ 0xa5
	}
	return out
}

func ucs2(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}

func fromUCS2(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// parsePrelogin reads PRELOGIN options: token, offset, length, then
// the data.
func parsePrelogin(b []byte) (map[byte][]byte, error) {
	opts := map[byte][]byte{}
	for i := 0; ; i += 5 {
		if i >= len(b) {
			return nil, errTDSFrame
		}
		if b[i] == 0xff {
			return opts, nil
		}
		if i+5 > len(b) {
			return nil, errTDSFrame
		}
		off, n := int(binary.BigEndian.Uint16(b[i+1:])), int(binary.BigEndian.Uint16(b[i+3:]))
		if off+n > len(b) {
			return nil, errTDSFrame
		}
		opts[b[i]] = b[off : off+n]
	}
}

func buildPrelogin(opts map[byte][]byte) []byte {
	var toks []byte
	for t := byte(0); t <= tdsOptTraceID; t++ {
		if _, ok := opts[t]; ok {
			toks = append(toks, t)
		}
	}
	hdr := make([]byte, 0, 5*len(toks)+1)
	var data []byte
	for _, t := range toks {
		hdr = append(hdr, t)
		hdr = binary.BigEndian.AppendUint16(hdr, checkedU16(5*len(toks)+1+len(data)))
		hdr = binary.BigEndian.AppendUint16(hdr, checkedU16(len(opts[t])))
		data = append(data, opts[t]...)
	}
	return append(append(hdr, 0xff), data...)
}

// readTDSPacket reads one packet: its type, whether it ends the message,
// and the packet itself (header, then payload).
func readTDSPacket(r io.Reader) (byte, bool, []byte, error) {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, false, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if n < 8 {
		return 0, false, nil, errTDSFrame
	}
	p := make([]byte, n)
	copy(p, h[:])
	if _, err := io.ReadFull(r, p[8:]); err != nil {
		return 0, false, nil, io.ErrUnexpectedEOF
	}
	return h[0], h[1]&0x01 != 0, p, nil
}

// readTDS reads one message (packets up to the end-of-message one, all
// of one type): its type, payload and the packets as they came.
func readTDS(r io.Reader, limit int) (byte, []byte, []byte, error) {
	var typ byte
	var body, raw []byte
	for first := true; ; first = false {
		t, eom, pk, err := readTDSPacket(r)
		if err != nil {
			return 0, nil, nil, err
		}
		if !first && t != typ {
			return 0, nil, nil, errTDSFrame
		}
		typ = t
		if len(raw)+len(pk) > limit {
			return 0, nil, nil, errors.New("tds message too large")
		}
		body = append(body, pk[8:]...)
		raw = append(raw, pk...)
		if eom {
			return typ, body, raw, nil
		}
	}
}

func tdsHeader(typ byte, eom bool, n int, id byte) []byte {
	h := []byte{typ, 0, 0, 0, 0, 0, id, 0}
	if eom {
		h[1] = 0x01
	}
	binary.BigEndian.PutUint16(h[2:], checkedU16(8+n))
	return h
}

// tdsPackets splits a message into packets of tdsPacket bytes.
func tdsPackets(typ byte, msg []byte) []byte {
	var out []byte
	id := byte(1)
	for {
		n := min(len(msg), tdsPacket-8)
		out = append(out, tdsHeader(typ, n == len(msg), n, id)...)
		out = append(out, msg[:n]...)
		msg = msg[n:]
		id++
		if len(msg) == 0 {
			return out
		}
	}
}

// writeTDS writes a message, each packet in its own Write (one TLS
// record each).
func writeTDS(w io.Writer, typ byte, msg []byte) error {
	pk := tdsPackets(typ, msg)
	for len(pk) > 0 {
		n := int(binary.BigEndian.Uint16(pk[2:]))
		if _, err := w.Write(pk[:n]); err != nil {
			return err
		}
		pk = pk[n:]
	}
	return nil
}
