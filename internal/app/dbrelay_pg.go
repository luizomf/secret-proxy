package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // G501: Postgres' md5 auth, for servers set to it
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
)

// The Postgres relay. The client's side: SSLRequest and GSSENCRequest
// are answered "no" (the local hop is a socket on this machine), a
// CancelRequest goes to this socket's server and nowhere else, and the
// StartupMessage must name the binding's user. Upstream: TLS first
// (unless tls is off), the same StartupMessage, then SCRAM-SHA-256 (with
// channel binding over TLS), md5 only when allowed, a cleartext password
// only over checked TLS. The client is told AuthenticationOk, and the
// session runs on unchanged: Postgres has no way to log in again on a
// connection.

const (
	pgSSLRequest    = 80877103
	pgGSSENCRequest = 80877104
	pgCancelRequest = 80877102
	pgMaxStartup    = 10000 // the server's own limit
	pgMaxAuthMsg    = 64 << 10
)

// pgStartupParam is one name=value of a StartupMessage, in order.
type pgStartupParam struct{ k, v string }

func pgLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbHandshakeTimeout)
	defer cancel()
	var body []byte
	for i := 0; ; i++ {
		b, err := readPGStartup(ss.cr)
		if err != nil {
			return nil, nil, refuseDB("malformed startup", "")
		}
		code := binary.BigEndian.Uint32(b)
		switch {
		case (code == pgSSLRequest || code == pgGSSENCRequest) && len(b) == 4 && i < 2:
			// The relay's socket is local: no TLS or GSS encryption on it.
			if ss.cr.Buffered() > 0 {
				return nil, nil, refuseDB("malformed startup", "") // bytes before the answer (CVE-2021-23222's shape)
			}
			if _, err := ss.client.Write([]byte{'N'}); err != nil {
				return nil, nil, refuseDB("client went away", "")
			}
			continue
		case code == pgCancelRequest && len(b) >= 12 && len(b) <= 4+4+256:
			return nil, nil, pgCancel(ctx, ss, b)
		case code>>16 != 3:
			return nil, nil, refuseDB("unsupported protocol", "secret-proxy: this relay speaks protocol 3 only")
		}
		body = b
		break
	}
	params, err := parsePGParams(body[4:])
	if err != nil {
		return nil, nil, refuseDB("malformed startup", "secret-proxy: malformed startup message")
	}
	var user string
	for _, p := range params {
		switch p.k {
		case "user":
			user = p.v
		case "replication":
			if !slices.Contains([]string{"false", "off", "no", "0"}, strings.ToLower(p.v)) {
				return nil, nil, refuseDB("replication connection", "secret-proxy: this relay doesn't do replication connections")
			}
		}
	}
	if user != ss.db.User {
		return nil, nil, refuseDB("another database user", fmt.Sprintf("secret-proxy: this relay logs in as %q; connect with that user", ss.db.User))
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
	if deadline, has := ctx.Deadline(); has {
		_ = up.SetDeadline(deadline)
	}
	tc, err := pgStartTLS(ctx, ss, up)
	if err != nil {
		return nil, nil, err
	}
	up = tc
	if _, err := up.Write(pgStartupPacket(body)); err != nil {
		return nil, nil, failDB("server went away", err)
	}
	ur := bufio.NewReader(up)
	if err := pgAuth(ss, up, ur, password); err != nil {
		return nil, nil, err
	}
	// The server said AuthenticationOk; so does the relay, and the rest
	// (ParameterStatus, BackendKeyData, ReadyForQuery) comes through.
	if _, err := ss.client.Write(pgMsg('R', []byte{0, 0, 0, 0})); err != nil {
		return nil, nil, refuseDB("client went away", "")
	}
	ok = true
	return up, ur, nil
}

// pgStartTLS asks the server for TLS (unless tls is off); a server that
// says no is a failure, never a plaintext fallback.
func pgStartTLS(ctx context.Context, ss *dbSession, up net.Conn) (net.Conn, error) {
	if ss.db.TLS == "off" {
		return up, nil
	}
	if _, err := up.Write(pgStartupPacket(binary.BigEndian.AppendUint32(nil, pgSSLRequest))); err != nil {
		return nil, failDB("server went away", err)
	}
	var b [1]byte
	if _, err := io.ReadFull(up, b[:]); err != nil { // one byte, nothing read ahead
		return nil, failDB("server went away", err)
	}
	if b[0] != 'S' {
		return nil, failDB("the server refused TLS", nil)
	}
	return ss.startTLS(ctx, up)
}

// pgAuth answers the server's authentication requests until it says
// AuthenticationOk.
func pgAuth(ss *dbSession, up net.Conn, ur *bufio.Reader, password string) error { //nolint:gocognit // Postgres' authentication requests, one case each, with the one-method and SCRAM-step state held across them
	var sc *scramClient
	scramDone := false
	answered := false // a cleartext or md5 request got its answer
	for {
		t, m, err := readPGMsg(ur, pgMaxAuthMsg)
		if err != nil {
			return failDB("server went away during login", err)
		}
		switch t {
		case 'E':
			// The server's own refusal ("password authentication failed
			// for user ..."): it holds no password, so the client gets it
			// as sent.
			return &dbError{
				verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the login",
				server: pgMsg('E', m), raw: m, err: errors.New(pgErrorText(m)),
			}
		case 'N', 'v': // a notice, NegotiateProtocolVersion: the client's business
			if bytes.Contains(m, []byte(password)) {
				continue // a server echoing the password: not passed on
			}
			if _, err := ss.client.Write(pgMsg(t, m)); err != nil {
				return refuseDB("client went away", "")
			}
			continue
		case 'R':
		default:
			return failDB("unexpected message during login", fmt.Errorf("message type %q", t))
		}
		if len(m) < 4 {
			return failDB("malformed authentication request", nil)
		}
		code, data := binary.BigEndian.Uint32(m), m[4:]
		var reply []byte
		switch code {
		case 0: // AuthenticationOk
			if sc != nil && !scramDone {
				return failDB("the server skipped SCRAM's last step", errors.New("AuthenticationOk before SASLFinal"))
			}
			return nil
		case 3, 5, 10:
			// One method per login: a second request after an answer is
			// a server fishing for a weaker one.
			if answered || sc != nil {
				return failDB("the server asked for a second authentication method", fmt.Errorf("request %d", code))
			}
		}
		switch code {
		case 3: // cleartext password
			if !ss.db.AllowCleartext {
				return failDB("the server asked for the password in cleartext (allow_cleartext is off)", nil)
			}
			if !ss.mayGoClear(true) {
				return failDB("the server asked for the password in cleartext over a plain connection", nil)
			}
			answered = true
			reply = append([]byte(password), 0)
		case 5: // md5
			answered = true
			if !ss.db.AllowMD5 {
				return failDB("the server asked for md5 (allow_md5 is off)", nil)
			}
			if len(data) != 4 {
				return failDB("malformed md5 request", nil)
			}
			inner := md5.Sum([]byte(password + ss.db.User))                         //nolint:gosec // G401: Postgres' md5 auth, by protocol
			outer := md5.Sum(append([]byte(hex.EncodeToString(inner[:])), data...)) //nolint:gosec // G401: Postgres' md5 auth, by protocol
			reply = append([]byte("md5"+hex.EncodeToString(outer[:])), 0)
		case 10: // SASL: the mechanisms on offer
			if sc != nil {
				return failDB("unexpected SASL restart", nil)
			}
			mechs := strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
			pw, err := asciiPassword(password)
			if err != nil {
				return failDB("password not supported", err)
			}
			var mech string
			if cb := tlsServerEndPoint(ss.tlsUp); cb != nil && slices.Contains(mechs, "SCRAM-SHA-256-PLUS") {
				mech, sc = "SCRAM-SHA-256-PLUS", newSCRAM(sha256.New, "", pw, cb)
			} else if slices.Contains(mechs, "SCRAM-SHA-256") {
				mech, sc = "SCRAM-SHA-256", newSCRAM(sha256.New, "", pw, nil)
			} else {
				return failDB("no SASL mechanism the relay speaks", nil)
			}
			first := sc.clientFirst()
			reply = append(append([]byte(mech), 0), binary.BigEndian.AppendUint32(nil, uint32(len(first)))...) //nolint:gosec // G115: a SCRAM client-first message, under 1 KiB
			reply = append(reply, first...)
		case 11: // SASLContinue: server-first-message
			if sc == nil || sc.sig != nil {
				return failDB("unexpected SASL step", nil)
			}
			final, err := sc.clientFinal(string(data))
			if err != nil {
				return failDB("SCRAM failed", err)
			}
			reply = []byte(final)
		case 12: // SASLFinal: the server's proof
			if sc == nil || scramDone {
				return failDB("unexpected SASL step", nil)
			}
			if err := sc.verify(string(data)); err != nil {
				return failDB("SCRAM failed", err)
			}
			scramDone = true
			continue
		default:
			return failDB("the server asked for an authentication method the relay doesn't speak", fmt.Errorf("method %d", code))
		}
		if _, err := up.Write(pgMsg('p', reply)); err != nil {
			return failDB("server went away during login", err)
		}
	}
}

// pgCancel passes a CancelRequest to this socket's server (over TLS when
// the binding uses it) and closes: the server answers nothing.
func pgCancel(ctx context.Context, ss *dbSession, body []byte) error {
	up, err := ss.dial(ctx)
	if err != nil {
		return err
	}
	defer up.Close()
	if deadline, has := ctx.Deadline(); has {
		_ = up.SetDeadline(deadline)
	}
	tc, err := pgStartTLS(ctx, ss, up)
	if err != nil {
		return err
	}
	// A cancel is fire and forget (the server answers nothing): whether
	// it arrived, the client can't be told either way.
	_, _ = tc.Write(pgStartupPacket(body))
	_, _ = io.Copy(io.Discard, io.LimitReader(tc, 1<<10)) // until the server closes
	return &dbError{verdict: verdictPassthrough, status: http.StatusOK, reason: "cancel request"}
}

// readPGStartup reads a startup-phase packet (length, then the code and
// the rest), which has no type byte.
func readPGStartup(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 8 || n > pgMaxStartup {
		return nil, errors.New("bad startup length")
	}
	b := make([]byte, n-4)
	_, err := io.ReadFull(r, b)
	return b, err
}

func pgStartupPacket(body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body)+4)), body...) //nolint:gosec // G115: a startup packet, a few parameters long
}

func parsePGParams(b []byte) ([]pgStartupParam, error) {
	var out []pgStartupParam
	seen := map[string]bool{}
	for {
		k, rest, ok := strings.Cut(string(b), "\x00")
		if !ok {
			return nil, errors.New("unterminated")
		}
		if k == "" {
			if rest != "" {
				return nil, errors.New("bytes after the end")
			}
			return out, nil
		}
		v, rest2, ok := strings.Cut(rest, "\x00")
		if !ok || seen[k] {
			return nil, errors.New("bad parameter")
		}
		seen[k] = true
		out = append(out, pgStartupParam{k, v})
		b = []byte(rest2)
	}
}

// readPGMsg reads one typed message (type, length, payload) of at most
// maxLen bytes.
func readPGMsg(r *bufio.Reader, maxLen int) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n < 4 || n-4 > uint32(maxLen) { //nolint:gosec // G115: maxLen is the caller's small cap
		return 0, nil, errors.New("bad message length")
	}
	b := make([]byte, n-4)
	_, err := io.ReadFull(r, b)
	return hdr[0], b, err
}

func pgMsg(t byte, payload []byte) []byte {
	b := append([]byte{t}, binary.BigEndian.AppendUint32(nil, uint32(len(payload)+4))...) //nolint:gosec // G115: the relay's own messages, or ones read under a cap
	return append(b, payload...)
}

// pgErrorText is an ErrorResponse's SQLSTATE and message, for the log.
func pgErrorText(m []byte) string {
	var code, msg string
	for f := range strings.SplitSeq(string(m), "\x00") {
		if len(f) < 1 {
			continue
		}
		switch f[0] {
		case 'C':
			code = f[1:]
		case 'M':
			msg = f[1:]
		}
	}
	return clip(code + " " + msg)
}

// pgTell sends the client an ErrorResponse: the server's own, or the
// relay's words (SQLSTATE 28000 for a refusal, 08001 otherwise).
func pgTell(ss *dbSession, e *dbError) {
	if e.server != nil {
		_, _ = ss.client.Write(e.server) // best effort: the session ends either way
		return
	}
	code := "08001"
	if e.verdict == verdictBlocked {
		code = "28000"
	}
	var b []byte
	for _, f := range []string{"SFATAL", "VFATAL", "C" + code, "M" + e.tell} {
		b = append(append(b, f...), 0)
	}
	_, _ = ss.client.Write(pgMsg('E', append(b, 0)))
}
