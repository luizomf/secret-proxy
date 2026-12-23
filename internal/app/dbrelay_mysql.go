package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: mysql_native_password is SHA-1 by protocol
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/edwards25519"
)

// The MySQL (and MariaDB) relay. The server speaks first, so the relay
// connects, reads the server's greeting and greets the client with its
// own (the server's version and capabilities, less TLS, compression and
// LOCAL INFILE; a scramble of its own, never the server's). The client
// answers with its user, which must be the binding's, and whatever
// password; the relay logs in upstream with the real one
// (mysql_native_password, caching_sha2_password fast or full, MariaDB's
// client_ed25519 and parsec; a password in clear, as full authentication
// and mysql_clear_password send it, only over checked TLS) and tells the
// client OK. After that each
// command is looked at: COM_CHANGE_USER, which logs in again, closes the
// connection.

const (
	myLongPassword     = 1 << 0
	myConnectWithDB    = 1 << 3
	myCompress         = 1 << 5
	myLocalFiles       = 1 << 7
	myProtocol41       = 1 << 9
	mySSL              = 1 << 11
	mySecureConn       = 1 << 15
	myPluginAuth       = 1 << 19
	myConnectAttrs     = 1 << 20
	myPluginAuthLenenc = 1 << 21
	myZstd             = 1 << 26
	myMultiFactor      = 1 << 28

	myNative  = "mysql_native_password"
	myCaching = "caching_sha2_password"
	myClear   = "mysql_clear_password"
	mySHA256  = "sha256_password"
	myEd25519 = "client_ed25519" // MariaDB's ed25519
	myParsec  = "parsec"         // MariaDB 11.6 and later

	myNonceLen       = 32 // ed25519's and parsec's server nonce
	myParsecSaltLen  = 18
	myParsecMaxShift = 3 // PBKDF2 rounds are 1024<<shift; MariaDB stores 0-3

	myComChangeUser = 0x11
	myComMulti      = 0xfe
	myMaxPacket     = 1<<24 - 1
	myMaxLogin      = 64 << 10 // a greeting or a login packet
)

// myClientWait bounds the client's login, well inside the server's
// connect_timeout (10 s by default).
var myClientWait = 5 * time.Second

// myGreeting is a server's Handshake v10, the parts the relay uses.
type myGreeting struct {
	version  string
	connID   uint32
	scramble []byte // 20 bytes
	caps     uint32
	charset  byte
	status   uint16
	reserved [10]byte // MariaDB keeps its extended capabilities here
	plugin   string
}

func parseMyGreeting(p []byte) (*myGreeting, error) {
	bad := errors.New("malformed server greeting")
	if len(p) < 1 || p[0] != 10 {
		return nil, bad
	}
	g := &myGreeting{}
	v, rest, ok := bytes.Cut(p[1:], []byte{0})
	if !ok || len(rest) < 4+8+1+2+1+2+2+1+10 {
		return nil, bad
	}
	g.version = string(v)
	g.connID = binary.LittleEndian.Uint32(rest)
	part1 := rest[4:12]
	rest = rest[13:]
	g.caps = uint32(binary.LittleEndian.Uint16(rest))
	g.charset = rest[2]
	g.status = binary.LittleEndian.Uint16(rest[3:])
	g.caps |= uint32(binary.LittleEndian.Uint16(rest[5:])) << 16
	authLen := int(rest[7])
	copy(g.reserved[:], rest[8:18])
	rest = rest[18:]
	if g.caps&myProtocol41 == 0 || g.caps&mySecureConn == 0 {
		return nil, errors.New("server too old (no protocol 4.1 secure connection)")
	}
	n := max(13, authLen-8)
	if len(rest) < n {
		return nil, bad
	}
	part2 := rest[:n]
	rest = rest[n:]
	g.scramble = append(append([]byte{}, part1...), bytes.TrimRight(part2, "\x00")...)
	if len(g.scramble) != 20 {
		return nil, bad
	}
	if g.caps&myPluginAuth != 0 {
		name, _, _ := bytes.Cut(rest, []byte{0})
		g.plugin = string(name)
	}
	if g.plugin == "" {
		g.plugin = myNative
	}
	return g, nil
}

// encode is the greeting the relay sends the client: the server's, with
// caps and scramble the relay's and the plugin one the relay answers.
func (g *myGreeting) encode(caps uint32, scramble []byte, plugin string) []byte {
	b := append([]byte{10}, g.version...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, g.connID)
	b = append(b, scramble[:8]...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps)) //nolint:gosec // G115: the capability flags' lower half, on purpose
	b = append(b, g.charset)
	b = binary.LittleEndian.AppendUint16(b, g.status)
	b = binary.LittleEndian.AppendUint16(b, uint16(caps>>16))
	b = append(b, 21)
	b = append(b, g.reserved[:]...)
	b = append(b, scramble[8:]...)
	b = append(b, 0)
	b = append(b, plugin...)
	return append(b, 0)
}

// myLogin is a client's HandshakeResponse41, the parts the relay uses.
type myLogin struct {
	caps     uint32
	maxPkt   uint32
	charset  byte
	filler   [23]byte
	user     string
	auth     []byte
	db       string
	plugin   string
	attrs    []byte // the lenenc-prefixed block, as sent
	zstdLvl  byte
	hasAttrs bool
}

func parseMyLogin(p []byte) (*myLogin, error) {
	bad := errors.New("malformed login")
	if len(p) < 32 {
		return nil, bad
	}
	l := &myLogin{caps: binary.LittleEndian.Uint32(p), maxPkt: binary.LittleEndian.Uint32(p[4:]), charset: p[8]}
	copy(l.filler[:], p[9:32])
	if l.caps&myProtocol41 == 0 {
		return nil, errors.New("client too old (no protocol 4.1)")
	}
	if l.caps&mySSL != 0 {
		return nil, errors.New("client asks for TLS")
	}
	rest := p[32:]
	u, rest, ok := bytes.Cut(rest, []byte{0})
	if !ok {
		return nil, bad
	}
	l.user = string(u)
	switch {
	case l.caps&myPluginAuthLenenc != 0:
		n, m, ok := readLenenc(rest)
		if !ok || uint64(len(rest)-m) < n { //nolint:gosec // G115: readLenenc's m is within rest
			return nil, bad
		}
		l.auth, rest = rest[m:m+int(n)], rest[m+int(n):] //nolint:gosec // G115: n <= len(rest)-m, checked above
	case l.caps&mySecureConn != 0:
		if len(rest) < 1 || len(rest) < 1+int(rest[0]) {
			return nil, bad
		}
		l.auth, rest = rest[1:1+int(rest[0])], rest[1+int(rest[0]):]
	default:
		a, r, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return nil, bad
		}
		l.auth, rest = a, r
	}
	if l.caps&myConnectWithDB != 0 {
		d, r, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return nil, bad
		}
		l.db, rest = string(d), r
	}
	if l.caps&myPluginAuth != 0 && len(rest) > 0 {
		pl, r, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return nil, bad
		}
		l.plugin, rest = string(pl), r
	}
	if l.caps&myConnectAttrs != 0 && len(rest) > 0 {
		n, m, ok := readLenenc(rest)
		if !ok || uint64(len(rest)-m) < n { //nolint:gosec // G115: readLenenc's m is within rest
			return nil, bad
		}
		l.attrs, rest, l.hasAttrs = rest[:m+int(n)], rest[m+int(n):], true //nolint:gosec // G115: n <= len(rest)-m, checked above
	}
	if l.caps&myZstd != 0 && len(rest) > 0 {
		l.zstdLvl = rest[0]
	}
	return l, nil
}

// encode is the login the relay sends the server: the client's, as the
// binding's user, with the relay's answer to the server's scramble.
func (l *myLogin) encode(caps uint32, user string, auth []byte, plugin string) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = binary.LittleEndian.AppendUint32(b, l.maxPkt)
	b = append(b, l.charset)
	b = append(b, l.filler[:]...)
	b = append(append(b, user...), 0)
	if caps&myPluginAuthLenenc != 0 {
		b = appendLenenc(b, uint64(len(auth)))
	} else {
		b = append(b, byte(len(auth))) //nolint:gosec // G115: auth is the relay's scramble answer (32 bytes at most) or empty
	}
	b = append(b, auth...)
	if caps&myConnectWithDB != 0 {
		b = append(append(b, l.db...), 0)
	}
	b = append(append(b, plugin...), 0)
	if caps&myConnectAttrs != 0 {
		if l.hasAttrs {
			b = append(b, l.attrs...)
		} else {
			b = append(b, 0)
		}
	}
	return b
}

// sslRequest is the short login that asks the server for TLS.
func (l *myLogin) sslRequest(caps uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, caps)
	b = binary.LittleEndian.AppendUint32(b, l.maxPkt)
	b = append(b, l.charset)
	return append(b, l.filler[:]...)
}

func mysqlLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	password, release, e := myParsecGate(ss, password)
	if e != nil {
		return nil, nil, e
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), dbHandshakeTimeout)
	defer cancel()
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
	if deadline, has := ctx.Deadline(); has {
		_ = up.SetDeadline(deadline)
	}
	ur := bufio.NewReader(up)
	seq, p, err := readMyPacket(ur, myMaxLogin)
	if err != nil {
		return nil, nil, failDB("server went away", err)
	}
	if len(p) > 0 && p[0] == 0xff { // "too many connections", "host blocked": the server's words
		return nil, nil, &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the connection",
			server: p, err: errors.New(myErrText(p)),
		}
	}
	g, err := parseMyGreeting(p)
	if err != nil || seq != 0 {
		return nil, nil, failDB("malformed server greeting", err)
	}
	// What the client may use: the server's, less TLS and compression on
	// the local hop and LOCAL INFILE (whose file data could be read as
	// commands).
	caps := g.caps &^ (mySSL | myCompress | myZstd | myLocalFiles | myMultiFactor)
	scramble := make([]byte, 20)
	rand.Read(scramble)
	for i := range scramble { // printable, no NUL, as servers send it
		scramble[i] = 0x21 + scramble[i]%0x5e
	}
	clientPlugin := g.plugin
	if clientPlugin != myCaching {
		clientPlugin = myNative
	}
	l, err := mysqlClientLogin(ss, g, caps, scramble, clientPlugin)
	if err != nil {
		// The server counts a handshake left unfinished against the
		// proxy's host (max_connect_errors, then "host blocked" for every
		// client): finish it as the binding's user and quit.
		mysqlQuit(ss, up, ur, g, password)
		return nil, nil, err
	}
	// Upstream: what the client asked for, within what the relay offered,
	// plus what the relay's own login needs.
	// Bit 0 passes as the client set it: a MariaDB server without it
	// reads the client's extended capabilities from the filler, which
	// goes up as the client sent it, so both ends agree on them.
	upCaps := (l.caps&caps)&^myPluginAuthLenenc | myProtocol41 | mySecureConn | g.caps&(myPluginAuth|myPluginAuthLenenc)
	up, ur, okPkt, err := myUpLogin(ctx, ss, up, ur, g, l, upCaps, password)
	if err != nil {
		return nil, nil, err
	}
	// The client's own exchange ends as its plugin expects: a cached
	// caching_sha2 login says "fast auth" first, as a server would, but
	// only to a scramble: with no password the client sends one zero
	// byte (or nothing) and reads OK next.
	cs := byte(2)
	if (l.plugin == myCaching || l.plugin == "" && clientPlugin == myCaching) && len(l.auth) == sha256.Size {
		if _, err := ss.client.Write(myPacket(cs, []byte{1, 3})); err != nil {
			return nil, nil, refuseDB("client went away", "")
		}
		cs++
	}
	if _, err := ss.client.Write(myPacket(cs, okPkt)); err != nil {
		return nil, nil, refuseDB("client went away", "")
	}
	ok = true
	return up, ur, nil
}

// mysqlClientLogin greets the client and reads its login, which must be
// as the binding's user.
func mysqlClientLogin(ss *dbSession, g *myGreeting, caps uint32, scramble []byte, plugin string) (*myLogin, error) {
	if _, err := ss.client.Write(myPacket(0, g.encode(caps, scramble, plugin))); err != nil {
		return nil, refuseDB("client went away", "")
	}
	ss.greeted = true
	// Well inside the server's connect_timeout (10 s by default), so a
	// client that stalls still leaves the relay time to finish upstream.
	_ = ss.client.SetReadDeadline(time.Now().Add(myClientWait))
	cseq, cp, err := readMyPacket(ss.cr, myMaxLogin)
	if err != nil || cseq != 1 {
		return nil, refuseDB("malformed login", "")
	}
	l, err := parseMyLogin(cp)
	if err != nil {
		return nil, refuseDB("malformed login", "secret-proxy: "+err.Error())
	}
	if l.user != ss.db.User {
		return nil, refuseDB("another database user", fmt.Sprintf("secret-proxy: this relay logs in as '%s'; connect with that user", ss.db.User))
	}
	return l, nil
}

// myUpLogin logs in on up (TLS first unless off) with login l's fields
// and the binding's user and password, and returns the server's OK.
func myUpLogin(ctx context.Context, ss *dbSession, up net.Conn, ur *bufio.Reader, g *myGreeting, l *myLogin, upCaps uint32, password string) (net.Conn, *bufio.Reader, []byte, error) {
	useq := byte(1)
	// A greeting plugin the relay doesn't speak (sha256_password as the
	// server's default): answer as a client would, with native, and
	// follow the server's switch to the account's own.
	plugin := g.plugin
	if plugin != myNative && plugin != myCaching {
		plugin = myNative
	}
	if ss.db.TLS != "off" {
		if g.caps&mySSL == 0 {
			// A login with the user alone (no database, attributes or
			// password), declined to its end: ERR, not an abort.
			_ = up.SetDeadline(time.Now().Add(2 * time.Second))
			l0 := &myLogin{maxPkt: 1 << 24, charset: g.charset}
			caps := myProtocol41 | mySecureConn | myLongPassword | g.caps&(myPluginAuth|myPluginAuthLenenc)
			if _, err := up.Write(myPacket(useq, l0.encode(caps, ss.db.User, nil, plugin))); err == nil {
				if s, p, err := readMyPacket(ur, myMaxLogin); err == nil {
					myDecline(up, ur, s, p, plugin)
				}
			}
			return up, ur, nil, failDB("the server refused TLS", nil)
		}
		upCaps |= mySSL
		if _, err := up.Write(myPacket(useq, l.sslRequest(upCaps))); err != nil {
			return up, ur, nil, failDB("server went away", err)
		}
		if ur.Buffered() > 0 {
			return up, ur, nil, failDB("bytes from the server before TLS", nil)
		}
		useq++
		tc, err := myStartTLS(ctx, ss, up, useq, upCaps, l, plugin)
		if err != nil {
			return up, ur, nil, err
		}
		up, ur = tc, bufio.NewReader(tc)
	}
	// With auth_plugin the first answer is empty: a scramble of the
	// greeting's plugin is a fast hash of the password, readable on a
	// plain connection, and the account's own plugin comes by a switch.
	var auth []byte
	if ss.db.AuthPlugin == "" {
		var err error
		if auth, err = myScramble(plugin, password, g.scramble); err != nil {
			return up, ur, nil, failDB("scramble failed", err)
		}
	}
	if _, err := up.Write(myPacket(useq, l.encode(upCaps, ss.db.User, auth, plugin))); err != nil {
		return up, ur, nil, failDB("server went away", err)
	}
	okPkt, err := mysqlAuth(ss, up, ur, useq+1, plugin, password) //nolint:contextcheck // only a rate-limited log line deep in (mySetStamp) would take ctx; the login's I/O runs on up's deadline
	return up, ur, okPkt, err
}

// myTLSFailedUser is who the relay logs in as, with no password, to end
// a login whose TLS it won't trust: no user of the binding's goes over
// that connection, none is locked out, and the server's log names why.
const myTLSFailedUser = "secret-proxy-tls-failed"

// myStartTLS is startTLS for MySQL and MariaDB, which count a TLS
// handshake that fails against the proxy's host (max_connect_errors,
// then every client there blocked, until FLUSH HOSTS; measured in the
// db-rig): a certificate that doesn't pass still gets its handshake
// finished, and is checked here instead, as startTLS checks it. On a
// failed check the login goes on as myTLSFailedUser with no password,
// declined to the server's ERR (an authentication error, which isn't
// counted), and the connection is closed: nothing of the binding's goes
// over it. A connection comes back only when the certificate passed.
// seq is the next login packet's; caps and l are what the SSL request
// carried, which the server holds the login to (MySQL 8.4 answers "Bad
// handshake" to another character set: measured). TLS that fails
// before it's finished (no common version, a hang-up) still counts.
func myStartTLS(ctx context.Context, ss *dbSession, up net.Conn, seq byte, caps uint32, l *myLogin, plugin string) (*tls.Conn, error) {
	if fips140.Enabled() || strings.Contains(os.Getenv("GODEBUG"), "tls") || strings.Contains(os.Getenv("GODEBUG"), "x509") {
		// crypto/tls then narrows which chains it accepts beyond what
		// checkServerCert does: let it check, aborting on a failure.
		return ss.startTLS(ctx, up)
	}
	host, _, _ := net.SplitHostPort(ss.db.Address)
	roots := ss.tlsRoots()
	checked := false
	verr := errUnverified
	tc := tls.Client(up, &tls.Config{
		ServerName: host, MinVersion: tls.VersionTLS12,
		// The check is below, on what the handshake proved (the
		// server holds the key of the certificate it sent): a failure
		// can still end the login cleanly.
		InsecureSkipVerify: true, //nolint:gosec // G402: VerifyConnection checks the chain, and a failed check ends the login below
		VerifyConnection: func(cs tls.ConnectionState) error {
			checked, verr = true, ss.checkServerCert(cs, host, roots)
			return nil
		},
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, tlsFailed(err)
	}
	if checked && verr == nil {
		cs := tc.ConnectionState()
		ss.tlsUp = &cs
		return tc, nil
	}
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	// The SSL request's header and caps (empty database and attributes
	// where the caps name them); nothing else of the client's login.
	l0 := &myLogin{maxPkt: l.maxPkt, charset: l.charset, filler: l.filler}
	if _, err := tc.Write(myPacket(seq, l0.encode(caps, myTLSFailedUser, nil, plugin))); err == nil {
		r := bufio.NewReader(tc)
		if s, p, err := readMyPacket(r, myMaxLogin); err == nil {
			myDecline(tc, r, s, p, plugin)
		}
	}
	tc.Close()
	return nil, tlsFailed(verr)
}

// checkServerCert checks the certificate a TLS handshake got as
// crypto/tls would for ServerName host and RootCAs roots, then
// refuseOwnCA's check. It must track crypto/tls's
// verifyServerCertificate; the FIPS and GODEBUG chain policies it adds
// are left to crypto/tls itself (myStartTLS).
func (ss *dbSession) checkServerCert(cs tls.ConnectionState, host string, roots *x509.CertPool) error {
	if len(cs.PeerCertificates) == 0 {
		return errUnverified
	}
	opts := x509.VerifyOptions{Roots: roots, DNSName: host, Intermediates: x509.NewCertPool()}
	for _, c := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(c)
	}
	chains, err := cs.PeerCertificates[0].Verify(opts)
	if err != nil {
		return &tls.CertificateVerificationError{UnverifiedCertificates: cs.PeerCertificates, Err: err}
	}
	cs.VerifiedChains = chains
	return ss.p.refuseOwnCA(cs)
}

// myDecline ends a login the relay won't go on with, from the server's
// packet p (sequence seq) under plugin: each auth switch or request for
// more gets a wrong answer of the shape its plugin expects, none holding
// anything of the password, until the server says ERR (an authentication
// error) or OK, a few rounds at most. An answer of the wrong shape, or a
// hang-up, is a handshake error the server counts against the proxy's
// host (max_connect_errors, then every client blocked).
func myDecline(up net.Conn, ur *bufio.Reader, seq byte, p []byte, plugin string) {
	_ = up.SetDeadline(time.Now().Add(2 * time.Second))
	for range 4 {
		if len(p) == 0 || p[0] == 0x00 || p[0] == 0xff {
			return
		}
		answer := []byte{0} // an empty password, for the plugins that send it as is
		if p[0] == 0xfe {
			name, _, _ := bytes.Cut(p[1:], []byte{0})
			plugin = string(name)
			switch plugin {
			case myNative:
				answer = make([]byte, 20)
			case myCaching:
				answer = make([]byte, 32)
			case myEd25519:
				// A wrong signature is a wrong password to MariaDB;
				// another length, a handshake error.
				answer = make([]byte, 64)
			case myParsec:
				// Not the empty answer that asks for the salt: past the
				// salt, MariaDB counts every wrong answer as a handshake
				// error, while this one ends as a plugin error, which it
				// doesn't count against the host.
				answer = []byte{0}
			}
		}
		if p[0] == 0x01 && len(p) == 2 && p[1] == 3 { // fast auth: OK or ERR follows
			answer = nil
		}
		if plugin == myParsec && (p[0] == 0x01 || p[0] == 'P') && len(p) > 2 {
			// The salt (only reached when the relay itself asked for it):
			// a client nonce and signature of zeros. Counted either way.
			answer = make([]byte, myNonceLen+ed25519.SignatureSize)
		}
		if answer != nil {
			if _, err := up.Write(myPacket(seq+1, answer)); err != nil {
				return
			}
		}
		var err error
		if seq, p, err = readMyPacket(ur, myMaxLogin); err != nil {
			return
		}
	}
}

// mysqlQuit finishes the handshake a client walked away from, then quits.
func mysqlQuit(ss *dbSession, up net.Conn, ur *bufio.Reader, g *myGreeting, password string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = up.SetDeadline(time.Now().Add(5 * time.Second))
	// Best effort: the session is over (the client left, or its login
	// didn't parse), and the server's own timeout ends a handshake
	// this leaves half done.
	_ = myLoginQuit(ctx, ss, up, ur, g, password)
}

// myLoginQuit logs in on up as the binding's user, with no database or
// attributes, and quits; the connection is closed either way.
func myLoginQuit(ctx context.Context, ss *dbSession, up net.Conn, ur *bufio.Reader, g *myGreeting, password string) error {
	l := &myLogin{maxPkt: 1 << 24, charset: g.charset}
	caps := myProtocol41 | mySecureConn | myLongPassword | g.caps&(myPluginAuth|myPluginAuthLenenc)
	up2, _, _, err := myUpLogin(ctx, ss, up, ur, g, l, caps, password)
	if err == nil {
		_, _ = up2.Write(myPacket(0, []byte{1})) // COM_QUIT; the close below ends it anyway
	}
	up2.Close()
	return err
}

// myProbeHook replaces myProbe in tests.
var myProbeHook atomic.Pointer[func(*dbSession, string) error]

func myProbeLogin(ss *dbSession, password string) error {
	if f := myProbeHook.Load(); f != nil {
		return (*f)(ss, password)
	}
	return myProbe(ss, password)
}

// myProbeEarlyError marks a probe that ended before the server greeted it
// (no connection, a hang-up or ERR in place of the greeting): it says
// nothing about the password, so waiters don't take it as their answer
// (myParsecGate). A malformed greeting isn't one: the hang-up after it
// is a handshake error the server counts, and a retry gets the same.
type myProbeEarlyError struct{ error }

func (e myProbeEarlyError) Unwrap() error { return e.error }

// myProbe is the relay's own login and quit on a new connection, to
// learn whether the stored password logs in: no client is involved.
func myProbe(ss *dbSession, password string) error {
	ctx, cancel := context.WithTimeout(context.Background(), dbHandshakeTimeout)
	defer cancel()
	up, err := ss.dial(ctx)
	if err != nil {
		return myProbeEarlyError{err}
	}
	defer up.Close()
	if deadline, has := ctx.Deadline(); has {
		_ = up.SetDeadline(deadline)
	}
	ur := bufio.NewReader(up)
	seq, p, err := readMyPacket(ur, myMaxLogin)
	if err != nil {
		return myProbeEarlyError{failDB("server went away", err)}
	}
	if len(p) > 0 && p[0] == 0xff {
		return myProbeEarlyError{&dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the connection",
			server: p, err: errors.New(myErrText(p)),
		}}
	}
	g, err := parseMyGreeting(p)
	if err != nil || seq != 0 {
		return failDB("malformed server greeting", err)
	}
	// From here on (TLS, the login) the result is shared: a TLS failure
	// may be a changed certificate, not a passing fault.
	return myLoginQuit(ctx, ss, up, ur, g, password)
}

// mysqlAuth answers the server until it says OK, which it returns.
func mysqlAuth(ss *dbSession, up net.Conn, ur *bufio.Reader, seq byte, plugin, password string) ([]byte, error) { //nolint:gocognit // MySQL's login packets, one case each in wire order, with the switch and cleartext limits held across them
	// One switch per login, and none after the password itself went: a
	// server asking again is fishing for a weaker method.
	switched, sentClear := false, false
	// parsec's server nonce, from its switch until the salt comes;
	// signed: the parsec answer went, so a refusal now counts against
	// the proxy's host (myParsecDone).
	var nonce []byte
	signed := false
	pin := map[string]string{"ed25519": myEd25519, "parsec": myParsec}[ss.db.AuthPlugin]
	// decline ends a login the relay won't go on with by answering with
	// nothing the password is in: the server says ERR (an authentication
	// error) rather than count an aborted handshake against the proxy's
	// host (max_connect_errors blocks the host for every client).
	var seqNow byte
	var pNow []byte
	decline := func(e *dbError) ([]byte, error) {
		myDecline(up, ur, seqNow, pNow, plugin)
		return nil, e
	}
	for {
		s, p, err := readMyPacket(ur, myMaxLogin)
		if err != nil {
			return nil, failDB("server went away during login", err)
		}
		if s != seq || len(p) == 0 {
			return nil, failDB("server out of sequence", nil)
		}
		seqNow, pNow = seq, p
		var reply []byte
		if nonce != nil && (p[0] == 0x01 || p[0] == 'P') {
			// parsec's extended salt, after AuthMoreData's 0x01 (MariaDB
			// 11.4.9, 11.8.4 and later) or bare (before).
			params := p
			if p[0] == 0x01 {
				params = p[1:]
			}
			if reply, err = myParsecAnswer(password, nonce, params); err != nil {
				return decline(failDB("malformed parsec parameters", err))
			}
			nonce, signed = nil, true
			if _, err := up.Write(myPacket(seq+1, reply)); err != nil {
				return nil, failDB("server went away during login", err)
			}
			seq += 2
			continue
		}
		switch p[0] {
		case 0x00:
			if plugin == myParsec {
				myParsecDone(ss, true)
			}
			return p, nil
		case 0xff:
			if signed && len(p) >= 3 && binary.LittleEndian.Uint16(p[1:]) == 1045 { // access denied, not a database or limit error
				myParsecDone(ss, false)
			}
			// "Access denied for user ...": the server's words hold no
			// password; the client hears them as its login's answer.
			return nil, &dbError{
				verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the login",
				server: p, err: errors.New(myErrText(p)),
			}
		case 0xfe: // AuthSwitchRequest: plugin name, then its data
			if switched || sentClear {
				return decline(failDB("the server asked for a second authentication method", nil))
			}
			switched = true
			if len(p) == 1 {
				return decline(failDB("the server asked for the pre-4.1 password method", nil))
			}
			name, data, _ := bytes.Cut(p[1:], []byte{0})
			plugin = string(name)
			if pin != "" && plugin != pin {
				return decline(failDB("the server asked for another method than the binding's auth_plugin", fmt.Errorf("plugin %s", clip(plugin))))
			}
			switch plugin {
			case myNative, myCaching:
				data = bytes.TrimRight(data, "\x00")
				if len(data) != 20 {
					return decline(failDB("malformed auth switch", nil))
				}
				if reply, err = myScramble(plugin, password, data); err != nil {
					return decline(failDB("scramble failed", err))
				}
			case myEd25519, myParsec:
				// A random nonce, trailing NULs and all.
				if len(data) != myNonceLen {
					return decline(failDB("malformed auth switch", nil))
				}
				if plugin == myEd25519 {
					reply = myEd25519Sign(password, data)
				} else {
					myParsecSeen(ss)
					nonce = bytes.Clone(data)
					reply = []byte{} // asks for the salt
				}
			case myClear, mySHA256:
				if plugin == myClear && !ss.db.AllowCleartext {
					return decline(failDB("the server asked for mysql_clear_password (allow_cleartext is off)", nil))
				}
				if !ss.mayGoClear(plugin == myClear) {
					return decline(failDB("the server asked for the password in clear over a plain connection", fmt.Errorf("plugin %s", plugin)))
				}
				sentClear = true
				reply = append([]byte(password), 0)
			default:
				return decline(failDB("the server asked for an authentication method the relay doesn't speak", fmt.Errorf("plugin %s", clip(plugin))))
			}
		case 0x01: // AuthMoreData
			if plugin != myCaching || pin != "" || len(p) != 2 {
				return decline(failDB("unexpected authentication data", nil))
			}
			switch p[1] {
			case 3: // fast auth success: OK follows
				seq++
				continue
			case 4: // full authentication: the password itself
				if ss.tlsUp == nil {
					return decline(failDB("the server asked for the password itself over a plain connection (caching_sha2 full authentication needs tls)", nil))
				}
				if sentClear {
					return decline(failDB("the server asked for the password twice", nil))
				}
				sentClear = true
				reply = append([]byte(password), 0)
			default:
				return decline(failDB("unexpected authentication data", nil))
			}
		default:
			return decline(failDB("unexpected packet during login", nil))
		}
		if _, err := up.Write(myPacket(seq+1, reply)); err != nil {
			return nil, failDB("server went away during login", err)
		}
		seq += 2
	}
}

// myScramble is the answer to a server's scramble for plugin.
func myScramble(plugin, password string, scramble []byte) ([]byte, error) {
	switch plugin {
	case myNative: // SHA1(pw) XOR SHA1(scramble + SHA1(SHA1(pw)))
		h1 := sha1.Sum([]byte(password))                                //nolint:gosec // G401: mysql_native_password, by protocol
		h2 := sha1.Sum(h1[:])                                           //nolint:gosec // G401: mysql_native_password, by protocol
		h3 := sha1.Sum(append(append([]byte{}, scramble...), h2[:]...)) //nolint:gosec // G401: mysql_native_password, by protocol
		for i := range h1 {
			h1[i] ^= h3[i]
		}
		return h1[:], nil
	case myCaching: // SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + scramble)
		h1 := sha256.Sum256([]byte(password))
		h2 := sha256.Sum256(h1[:])
		h3 := sha256.Sum256(append(h2[:], scramble...))
		for i := range h1 {
			h1[i] ^= h3[i]
		}
		return h1[:], nil
	}
	return nil, fmt.Errorf("plugin %s", clip(plugin))
}

// myEd25519Sign is MariaDB's client_ed25519 answer to the server's
// nonce: an Ed25519 signature (RFC 8032) whose key is expanded from
// SHA-512 of the password, where the standard expands a 32-byte seed.
// crypto/ed25519 takes only the seed, hence edwards25519 here.
func myEd25519Sign(password string, nonce []byte) []byte {
	h := sha512.Sum512([]byte(password))
	s, _ := edwards25519.NewScalar().SetBytesWithClamping(h[:32]) // 32 bytes: no error
	pub := new(edwards25519.Point).ScalarBaseMult(s).Bytes()
	r := myHashScalar(h[32:], nonce)
	sigR := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
	k := myHashScalar(sigR, pub, nonce)
	return append(sigR, edwards25519.NewScalar().MultiplyAdd(k, s, r).Bytes()...)
}

// myHashScalar is SHA-512 of parts, reduced mod the group order.
func myHashScalar(parts ...[]byte) *edwards25519.Scalar {
	d := sha512.New()
	for _, p := range parts {
		d.Write(p)
	}
	s, _ := edwards25519.NewScalar().SetUniformBytes(d.Sum(nil)) // 64 bytes: no error
	return s
}

// myParsecAnswer is MariaDB's parsec answer to the server's nonce and
// extended salt params ('P', a shift, 18 bytes of salt): a nonce of the
// relay's, then an Ed25519 signature of both nonces with the key whose
// seed is PBKDF2-HMAC-SHA512(password, salt, 1024<<shift rounds).
func myParsecAnswer(password string, nonce, params []byte) ([]byte, error) {
	if len(params) != 2+myParsecSaltLen || params[0] != 'P' {
		return nil, errors.New("not 'P', a shift and an 18-byte salt")
	}
	if params[1] > myParsecMaxShift {
		return nil, fmt.Errorf("PBKDF2 shift %d (MariaDB stores 0 to %d)", params[1], myParsecMaxShift)
	}
	mine := make([]byte, myNonceLen)
	rand.Read(mine)
	return myParsecSign(password, nonce, mine, params)
}

// myParsecSign is myParsecAnswer with the relay's nonce given (mine).
func myParsecSign(password string, nonce, mine, params []byte) ([]byte, error) {
	seed, err := pbkdf2.Key(sha512.New, password, params[2:], 1024<<params[1], ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	msg := append(bytes.Clone(nonce), mine...)
	return append(bytes.Clone(mine), ed25519.Sign(ed25519.NewKeyFromSeed(seed), msg)...), nil
}

// MariaDB counts every failed parsec login against the proxy's host
// (max_connect_errors, then every client there blocked), so a sandbox
// retrying a binding whose stored password went stale (rotated on the
// server) would block them all within seconds. For a parsec binding
// (auth_plugin parsec, or seen switching to parsec) the relay checks an
// unproven stored value itself, one probe at a time (myProbe), before
// any client logs in with it; clients wait on that result. Each
// "access denied" (1045) after the parsec answer counts; after
// myParsecTrip in a row the binding is held until the next `set` of the
// secret (a stamp file, mySetStamp) or a restart. A proven value runs
// at most myParsecSlots logins at a time, so a burst after a rotation
// on the server stays under the count, and at most myParsecSandboxSlots
// of them from one sandbox (or the host's port), so one that stalls its
// logins can't take every slot; a refusal unproves it. A probe the
// server never greeted (myProbeEarlyError) isn't the waiters' answer:
// they wait myProbeRetry and one more probe runs, single-flight (once
// per waiter at most), so a passing fault doesn't fail a burst and a
// down server sees no loop. A probe its own sandbox's policy blocked
// answers that sandbox only. A slot spans the whole login, the client's part too (at most myClientWait),
// so a refused recheck never leaves a handshake open; a binding is
// known as parsec only after its first switch (or by auth_plugin).
const myParsecTrip = 2

var (
	myParsecSlots        = 8
	myParsecSandboxSlots = 4
	myProbeWait          = 10 * time.Second
	myProbeRetry         = 250 * time.Millisecond
)

// myHolds is that state, per binding (myHoldKey), on the Proxy.
type myHolds struct {
	mu sync.Mutex
	m  map[string]*myHold
}

type myHold struct {
	parsec   bool          // the binding logs in with parsec
	stamp    string        // the secret's set stamp the state is for
	stamped  bool          // stamp read: a later change is a set
	proven   bool          // the stored value logged in
	n        int           // refusals in a row
	held     bool          // n reached myParsecTrip: no login until a set
	probe    chan struct{} // closed when the running probe ends
	probeErr error         // how the last probe ended
	probeBy  string        // the sandbox it dialed as ("" the host)
	probeN   int           // probes ended so far
	slots    chan struct{} // logins running with a proven value
	// shares: each sandbox's share of slots ("" the host's port), for
	// all its sockets of the binding; one is taken before one of slots.
	shares map[string]chan struct{}
}

func myHoldKey(s *Secret) string {
	return s.Name + "\x00" + s.Database.Address + "\x00" + s.Database.User
}

func (h *myHolds) get(key string) *myHold {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]*myHold{}
	}
	b := h.m[key]
	if b == nil {
		b = &myHold{slots: make(chan struct{}, myParsecSlots)}
		h.m[key] = b
	}
	return b
}

// prune drops the state of bindings the config no longer has.
func (h *myHolds) prune(keep map[string]bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k := range h.m {
		if !keep[k] {
			delete(h.m, k)
		}
	}
}

// mySetStampPath is the file `set` rewrites for name, so the running
// proxy sees every set of it, the same value again included.
func mySetStampPath(cfgPath, name string) string {
	return filepath.Join(filepath.Dir(cfgPath), "set-stamps", name)
}

// mySetStamp reads name's set stamp ("" before any set); false when it
// can't, which the gate takes as no change (and logs).
func mySetStamp(p *Proxy, name string) (string, bool) {
	path := mySetStampPath(p.cfgPath, name)
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", true
	}
	if err == nil && !fi.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	var b []byte
	if err == nil {
		b, err = os.ReadFile(path) //nolint:gosec // G304: our own set-stamp file beside the config, named for a secret the config holds
	}
	if err != nil {
		p.logLimited(slog.LevelError, "database relay: set stamp unreadable; a parsec hold stays until a restart", name,
			"secret", name, "path", path, "err", err.Error())
		return "", false
	}
	return string(b), true
}

// writeSetStamp marks a set of name for the running proxy: a new file
// renamed over the old, never written through a link.
func writeSetStamp(cfgPath, name string) error {
	path := mySetStampPath(cfgPath, name)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s isn't a directory", dir)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	_, err = tmp.WriteString(rand.Text())
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// myParsecGate lets a login of a parsec binding go on (release ends its
// slot) or refuses it; it returns the stored value to use, read after
// the set check. Other bindings pass untouched.
func myParsecGate(ss *dbSession, password string) (string, func(), *dbError) {
	noop := func() {}
	if ss.p == nil || ss.s == nil || ss.peer != nil && !ss.peer.ok {
		return password, noop, nil
	}
	h := &ss.p.myHolds
	b := h.get(myHoldKey(ss.s))
	h.mu.Lock()
	gated := b.parsec || ss.db.AuthPlugin == "parsec"
	h.mu.Unlock()
	if !gated {
		return password, noop, nil
	}
	// A set since: start over, with the store's value, not the cache's.
	stamp, read := mySetStamp(ss.p, ss.s.Name)
	h.mu.Lock()
	if !read {
		stamp = b.stamp
	}
	changed := b.stamped && stamp != b.stamp
	h.mu.Unlock()
	if changed {
		ss.p.secrets.Forget(ss.s.Name)
	}
	password, err := ss.s.plain(ss.p.secrets.Get(ss.s.Name))
	if err != nil {
		return "", noop, &dbError{
			verdict: verdictFailed, status: http.StatusServiceUnavailable, reason: "no value stored (or the store is locked)",
			tell: "secret-proxy: the password isn't available (secret-proxy log on the host says why)", err: err,
		}
	}
	ss.password = password // what the error scrub hides
	h.mu.Lock()
	if !b.stamped { // the first look: the state so far is for this value
		b.stamp, b.stamped = stamp, true
	} else if stamp != b.stamp {
		b.stamp, b.proven, b.n, b.held = stamp, false, 0, false
	}
	// This login's results count only while no set came after it.
	tag := b.stamp
	ss.parsecStamp = &tag
	// A login waiting for a slot checks again once it has one: a
	// refusal meanwhile (a rotation on the server) means a probe first.
	deadline := time.After(myProbeWait)
	me := ""
	if ss.sb != nil {
		me = ss.sb.Name
	}
	retried := false
	for {
		for !b.held && !b.proven {
			if de := myProbeRound(ss, b, password, tag, me, deadline, &retried); de != nil {
				return "", noop, de
			}
		}
		if b.held {
			h.mu.Unlock()
			return "", noop, &dbError{
				verdict: verdictFailed, status: http.StatusServiceUnavailable,
				reason: "parsec logins held until the next set of " + ss.s.Name,
				tell: "secret-proxy: this database binding is on hold: the server refused its stored password twice in a row, " +
					"and each refusal counts against the proxy's host (max_connect_errors, then every client there is blocked). " +
					"Ask the host's owner to fix it (secret-proxy log on the host says how)",
			}
		}
		if b.shares == nil {
			b.shares = map[string]chan struct{}{}
		}
		share := b.shares[me]
		if share == nil {
			share = make(chan struct{}, myParsecSandboxSlots)
			b.shares[me] = share
		}
		h.mu.Unlock()
		if de := myTakeSlots(share, b.slots, deadline); de != nil {
			return "", noop, de
		}
		h.mu.Lock()
		if b.proven && !b.held {
			h.mu.Unlock()
			return password, func() { <-b.slots; <-share }, nil
		}
		<-b.slots
		<-share
	}
}

// myTakeSlots takes one of a sandbox's share, then one of the binding's
// slots: the share first, so its waiting logins hold none of the
// binding's. On a refusal it holds neither.
func myTakeSlots(share, slots chan struct{}, deadline <-chan time.Time) *dbError {
	select {
	case share <- struct{}{}:
	case <-deadline:
		return myAtCap("parsec logins at this sandbox's cap")
	}
	select {
	case slots <- struct{}{}:
	case <-deadline:
		<-share
		return myAtCap("parsec logins at their cap")
	}
	return nil
}

// myAtCap is a login's answer when no slot came free within myProbeWait.
func myAtCap(reason string) *dbError {
	return &dbError{
		verdict: verdictFailed, status: http.StatusServiceUnavailable, reason: reason,
		tell: "secret-proxy: too many logins of this database binding at once; try again",
	}
}

// myStartProbe runs a probe of b's stored value as ss's sandbox (me);
// it ends by closing b.probe. h.mu is held, and ss.p.enter() was called.
func myStartProbe(ss *dbSession, b *myHold, password, tag, me string) {
	h := &ss.p.myHolds
	ch := make(chan struct{})
	b.probe = ch
	go func() {
		err := errors.New("the check panicked")
		defer ss.p.work.Done()
		defer func() {
			if v := recover(); v != nil {
				ss.p.log.Error("database relay panic", "secret", ss.s.Name, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
			}
			h.mu.Lock()
			if err == nil && tag == b.stamp { // the parsec OK proved it already, unless the account moved off parsec
				b.proven, b.n = true, 0
			}
			b.probeErr, b.probeBy = err, me
			b.probe = nil
			b.probeN++
			h.mu.Unlock()
			close(ch)
		}()
		err = myProbeLogin(&dbSession{p: ss.p, sb: ss.sb, s: ss.s, db: ss.db, parsecStamp: &tag}, password)
	}()
}

// myProbeRound runs or joins one probe of b's stored value and acts on
// its result: nil to look at b again, else the login's answer. h.mu is
// held on entry and on a nil return.
func myProbeRound(ss *dbSession, b *myHold, password, tag, me string, deadline <-chan time.Time, retried *bool) *dbError {
	h := &ss.p.myHolds
	if b.probe == nil {
		if !ss.p.enter() {
			h.mu.Unlock()
			return refuseDB("proxy stopping", "secret-proxy: the proxy is stopping; try again")
		}
		myStartProbe(ss, b, password, tag, me)
	}
	ch := b.probe
	h.mu.Unlock()
	select {
	case <-ch:
	case <-deadline:
		return myStillChecking()
	}
	h.mu.Lock()
	for !b.held && !b.proven {
		err := b.probeErr
		var de *dbError
		blocked := errors.As(err, &de) && de.verdict == verdictBlocked
		if blocked && b.probeBy != me {
			return nil // another sandbox's policy: this login probes as its own
		}
		var early myProbeEarlyError
		if blocked || *retried || !errors.As(err, &early) {
			h.mu.Unlock()
			return myProbeAnswer(err)
		}
		*retried = true
		n := b.probeN
		h.mu.Unlock()
		select {
		case <-time.After(myProbeRetry):
		case <-deadline:
			return myProbeAnswer(err)
		}
		h.mu.Lock()
		if b.probe != nil || b.probeN == n {
			return nil // run the retry, or wait on the one running
		}
		// Another waiter's retry ended meanwhile: it answers this one too.
	}
	return nil
}

// myProbeAnswer is what a login waiting on a failed probe hears.
func myProbeAnswer(err error) *dbError {
	if de, ok := errors.AsType[*dbError](err); ok {
		return de // the server's words ("Access denied ...") or the relay's
	}
	return failDB("checking the stored password failed", err)
}

// myStillChecking is a login's answer when the probe outlasts myProbeWait.
func myStillChecking() *dbError {
	return &dbError{
		verdict: verdictFailed, status: http.StatusServiceUnavailable, reason: "parsec password check still running",
		tell: "secret-proxy: the relay is still checking this binding's stored password with the server; try again",
	}
}

// myParsecSeen marks the binding as logging in with parsec, and reads
// the set stamp before this login can count, so the gate's first look
// doesn't take the set that stored the value for a new one.
func myParsecSeen(ss *dbSession) {
	if ss.p == nil || ss.s == nil {
		return
	}
	stamp, read := mySetStamp(ss.p, ss.s.Name)
	h := &ss.p.myHolds
	b := h.get(myHoldKey(ss.s))
	h.mu.Lock()
	b.parsec = true
	if !b.stamped && read {
		b.stamp, b.stamped = stamp, true
	}
	if ss.parsecStamp == nil { // a login the gate didn't see
		tag := b.stamp
		ss.parsecStamp = &tag
	}
	h.mu.Unlock()
}

// myParsecDone records how a parsec login ended, a probe's or a
// client's: ok proves the stored value; a refusal (1045) unproves it
// and counts toward the hold.
func myParsecDone(ss *dbSession, ok bool) {
	if ss.p == nil || ss.s == nil {
		return
	}
	h := &ss.p.myHolds
	b := h.get(myHoldKey(ss.s))
	h.mu.Lock()
	defer h.mu.Unlock()
	if ss.parsecStamp == nil || *ss.parsecStamp != b.stamp { // of a value set over since
		return
	}
	if ok {
		b.proven, b.n = true, 0
		return
	}
	b.proven = false
	b.n++
	if b.n == myParsecTrip {
		b.held = true
		ss.p.log.Error("database relay: parsec logins held: the server refused this binding's stored password twice in a row, "+
			"and each refusal counts against the proxy's host (max_connect_errors)", "secret", ss.s.Name,
			"fix", "secret-proxy set "+ss.s.Name+" (any set, the same value again included, or a proxy restart releases the hold); "+
				"if the host is already blocked, mariadb-admin flush-hosts on the server")
	}
}

// mysqlPipe passes the client's packets on, looking at each command's
// first packet (sequence 0): COM_CHANGE_USER closes the connection.
// Without LOCAL INFILE and compression, every packet a client sends with
// sequence 0 starts a command (a continuation of a 16 MiB one has
// another number).
func mysqlPipe(_ *dbSession, w io.Writer, r *bufio.Reader) error {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
		if hdr[3] == 0 && n > 0 {
			c, err := r.Peek(1)
			if err != nil {
				return err
			}
			switch c[0] {
			case myComChangeUser:
				return refuseDB("mysql COM_CHANGE_USER (it logs in again)", "")
			case myComMulti: // MariaDB 10.2-10.5: commands inside, COM_CHANGE_USER among them
				return refuseDB("mysql COM_MULTI (it wraps other commands)", "")
			}
		}
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := io.CopyN(w, r, int64(n)); err != nil {
			return err
		}
	}
}

func readMyPacket(r *bufio.Reader, maxLen int) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n > maxLen {
		return 0, nil, errors.New("packet too long")
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return hdr[3], p, err
}

func myPacket(seq byte, p []byte) []byte {
	return append([]byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), seq}, p...) //nolint:gosec // G115: the 3-byte length's bytes, on purpose; packets the relay builds, or reads under myMaxLogin
}

func readLenenc(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch c := b[0]; {
	case c < 0xfb:
		return uint64(c), 1, true
	case c == 0xfc && len(b) >= 3:
		return uint64(binary.LittleEndian.Uint16(b[1:])), 3, true
	case c == 0xfd && len(b) >= 4:
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case c == 0xfe && len(b) >= 9:
		n := binary.LittleEndian.Uint64(b[1:])
		return n, 9, n <= myMaxLogin
	}
	return 0, 0, false
}

func appendLenenc(b []byte, n uint64) []byte {
	switch {
	case n < 0xfb:
		return append(b, byte(n))
	case n < 1<<16:
		return binary.LittleEndian.AppendUint16(append(b, 0xfc), uint16(n))
	case n < 1<<24:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16)) //nolint:gosec // G115: the 3-byte lenenc's bytes, on purpose (n < 1<<24 here)
	}
	return binary.LittleEndian.AppendUint64(append(b, 0xfe), n)
}

// myErrText is an ERR packet's code and message, for the log.
func myErrText(p []byte) string {
	if len(p) < 3 {
		return "malformed error"
	}
	code := binary.LittleEndian.Uint16(p[1:])
	msg := p[3:]
	if len(msg) > 6 && msg[0] == '#' {
		msg = msg[6:]
	}
	return clip(fmt.Sprintf("%d %s", code, msg))
}

// mysqlTell sends the client an ERR packet: the server's own or the
// relay's words (1045 for a refusal, 1105 otherwise), with the sequence
// the client expects: 0 in place of the greeting, 2 after its login.
func mysqlTell(ss *dbSession, e *dbError) {
	seq := byte(0)
	if ss.greeted {
		seq = 2
	}
	p := e.server
	if p == nil {
		code, state := uint16(1105), "HY000"
		if e.verdict == verdictBlocked {
			code, state = 1045, "28000"
		}
		p = []byte{0xff, byte(code), byte(code >> 8)} //nolint:gosec // G115: the error code's little-endian bytes, on purpose
		if ss.greeted {                               // before the greeting a client expects no SQL state
			p = append(append(p, '#'), state...)
		}
		p = append(p, e.tell...)
	}
	_, _ = ss.client.Write(myPacket(seq, p)) // best effort: the session ends either way
}
