package app

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// The AMQP 0-9-1 relay (RabbitMQ). After the client's protocol header the
// relay connects (TLS from the first byte unless tls is off), sends its
// own header and passes the server's Connection.Start on, offering the
// client PLAIN and AMQPLAIN. The client's Start-Ok keeps its properties
// (capabilities) and locale, but its mechanism and response go: the
// relay answers with PLAIN (or AMQPLAIN, when that is all the server
// offers), the binding's user and the stored password. The server's
// Tune means the login took; from there the session passes (the client
// tunes, opens its vhost and heartbeats with the server itself), each
// client frame looked at: on channel 0, a Start-Ok, Secure-Ok or
// Update-Secret (a new login) closes the connection. Both mechanisms
// carry the password itself: with tls off it crosses the network in
// clear.

const (
	dbAMQP = "amqp"

	amqpHeader       = "AMQP\x00\x00\x09\x01"
	amqpFrameEnd     = 0xce
	amqpMaxHandshake = 1 << 20 // a frame before Tune
	amqpConnection   = 10      // the connection class
)

// Connection methods.
const (
	amqpStart        = 10
	amqpStartOk      = 11
	amqpSecure       = 20
	amqpSecureOk     = 21
	amqpTune         = 30
	amqpClose        = 50
	amqpUpdateSecret = 70
)

// amqpState is where the client's side of the handshake stands, for
// amqpTell.
type amqpState struct {
	header  bool // the client sent a 0-9-1 protocol header
	greeted bool // it has a Connection.Start
}

// amqpFrame is one frame: its type, channel and payload.
type amqpFrame struct {
	typ     byte
	channel uint16
	payload []byte
}

// method is the class and method ids of a method frame on channel 0.
func (f *amqpFrame) method() (class, method uint16) {
	if f.typ != 1 || f.channel != 0 || len(f.payload) < 4 {
		return 0, 0
	}
	return binary.BigEndian.Uint16(f.payload), binary.BigEndian.Uint16(f.payload[2:])
}

func (f *amqpFrame) bytes() []byte {
	b := []byte{f.typ}
	b = binary.BigEndian.AppendUint16(b, f.channel)
	b = appendLen32(b, len(f.payload))
	b = append(b, f.payload...)
	return append(b, amqpFrameEnd)
}

func amqpMethodFrame(method uint16, args []byte) []byte {
	p := binary.BigEndian.AppendUint16(nil, amqpConnection)
	p = binary.BigEndian.AppendUint16(p, method)
	return (&amqpFrame{typ: 1, payload: append(p, args...)}).bytes()
}

// readAMQPFrame reads one handshake frame (at most amqpMaxHandshake).
func readAMQPFrame(r *bufio.Reader) (*amqpFrame, error) {
	var h [7]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if string(h[:4]) == "AMQP" {
		return nil, errors.New("the server answered with a protocol header: it doesn't speak AMQP 0-9-1")
	}
	size := binary.BigEndian.Uint32(h[3:])
	if size > amqpMaxHandshake {
		return nil, fmt.Errorf("a %d-byte frame during the handshake", size)
	}
	f := &amqpFrame{typ: h[0], channel: binary.BigEndian.Uint16(h[1:]), payload: make([]byte, size+1)}
	if _, err := io.ReadFull(r, f.payload); err != nil {
		return nil, err
	}
	if f.payload[size] != amqpFrameEnd {
		return nil, errors.New("bad frame end")
	}
	f.payload = f.payload[:size]
	return f, nil
}

// amqpArgs reads a method's arguments.
type amqpArgs struct {
	b   []byte
	bad bool
}

func (a *amqpArgs) take(n int) []byte {
	if a.bad || n < 0 || n > len(a.b) {
		a.bad = true
		return nil
	}
	v := a.b[:n]
	a.b = a.b[n:]
	return v
}

// short reads a short string: a one-byte length and its bytes.
func (a *amqpArgs) short() []byte {
	l := a.take(1)
	if l == nil {
		return nil
	}
	return a.take(int(l[0]))
}

// long reads a long string or a table, its four-byte length included
// when raw.
func (a *amqpArgs) long(raw bool) []byte {
	l := a.take(4)
	if l == nil {
		return nil
	}
	v := a.take(int(binary.BigEndian.Uint32(l)))
	if raw && v != nil {
		return append(l[:4:4], v...)
	}
	return v
}

// appendShort writes a short string: a one-byte length and s, cut to 255.
func appendShort(b, s []byte) []byte {
	s = s[:min(len(s), 255)]
	return append(append(b, byte(len(s))), s...) //nolint:gosec // G115: at most 255, cut above
}

// appendLong writes a long string or table: four bytes of length and s.
func appendLong(b, s []byte) []byte { return append(appendLen32(b, len(s)), s...) }

func amqpLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	st := &amqpState{}
	ss.state = st
	var h [8]byte
	if _, err := io.ReadFull(ss.cr, h[:]); err != nil {
		return nil, nil, refuseDB("the client hung up before its protocol header", "")
	}
	if string(h[:]) != amqpHeader {
		// The spec's answer to a header it doesn't take: its own, then
		// the connection closes.
		_, _ = ss.client.Write([]byte(amqpHeader)) // the refusal below closes it anyway
		return nil, nil, refuseDB("not AMQP 0-9-1 (the relay speaks no other)", "")
	}
	st.header = true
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
		if err := up.SetDeadline(deadline); err != nil {
			return nil, nil, failDB("server went away", err)
		}
	}
	ready, err := ss.brokerUp(ctx, up)
	if err != nil {
		return nil, nil, err // up closed by the deferred cleanup
	}
	up = ready
	if _, err := up.Write([]byte(amqpHeader)); err != nil {
		return nil, nil, failDB("server went away", err)
	}
	ur := bufio.NewReader(up)
	f, err := readAMQPFrame(ur)
	if err != nil {
		return nil, nil, failDB("server went away during login", err)
	}
	start, mech, err := amqpServerStart(f)
	if err != nil {
		return nil, nil, err
	}
	if _, err := ss.client.Write(amqpMethodFrame(amqpStart, start)); err != nil {
		return nil, nil, failDB("client went away", err)
	}
	st.greeted = true
	f, err = readAMQPFrame(ss.cr)
	if err != nil {
		return nil, nil, refuseDB("the client went away before Start-Ok", "")
	}
	if c, m := f.method(); c != amqpConnection || m != amqpStartOk {
		return nil, nil, refuseDB("the client's answer to Start isn't Start-Ok", "secret-proxy: expected Connection.Start-Ok")
	}
	a := &amqpArgs{b: f.payload[4:]}
	clientProps := a.long(true)
	a.short() // the client's mechanism: the relay picks
	a.long(false)
	locale := a.short()
	if a.bad {
		return nil, nil, refuseDB("malformed Start-Ok", "secret-proxy: malformed Connection.Start-Ok")
	}
	okArgs := append([]byte(nil), clientProps...)
	okArgs = appendShort(okArgs, []byte(mech))
	okArgs = appendLong(okArgs, amqpResponse(mech, ss.db.User, password))
	okArgs = appendShort(okArgs, locale)
	if _, err := up.Write(amqpMethodFrame(amqpStartOk, okArgs)); err != nil {
		return nil, nil, failDB("server went away", err)
	}
	f, err = readAMQPFrame(ur)
	if err != nil {
		// RabbitMQ just hangs up on a failed login when the client
		// doesn't announce authentication_failure_close.
		return nil, nil, failDB("the server closed the connection at the login (a wrong password?)", err)
	}
	switch c, m := f.method(); {
	case c == amqpConnection && m == amqpTune:
		if _, err := ss.client.Write(f.bytes()); err != nil {
			return nil, nil, failDB("client went away", err)
		}
		ok = true
		return up, ur, nil
	case c == amqpConnection && m == amqpClose:
		a := &amqpArgs{b: f.payload[4:]}
		a.take(2)
		text := a.short()
		return nil, nil, &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the login",
			err: errors.New(clip(string(text))), server: f.bytes(), raw: text,
		}
	case c == amqpConnection && m == amqpSecure:
		return nil, nil, failDB("the server sent a challenge (Connection.Secure) the relay doesn't answer", nil)
	default:
		return nil, nil, failDB("unexpected frame after Start-Ok", nil)
	}
}

// amqpServerStart reads the server's Connection.Start: the Start the
// client gets (offering PLAIN and AMQPLAIN) and the mechanism the relay
// logs in with.
func amqpServerStart(f *amqpFrame) (start []byte, mech string, err error) {
	if c, m := f.method(); c != amqpConnection || m != amqpStart {
		return nil, "", failDB("the server's first frame isn't Connection.Start", nil)
	}
	a := &amqpArgs{b: f.payload[4:]}
	ver := a.take(2)
	props := a.long(true)
	mechs := a.long(false)
	locales := a.long(true)
	if a.bad {
		return nil, "", failDB("malformed Connection.Start", nil)
	}
	offered := strings.Fields(string(mechs))
	for _, m := range []string{"PLAIN", "AMQPLAIN"} {
		if mech == "" && containsFold(offered, m) {
			mech = m
		}
	}
	if mech == "" {
		return nil, "", failDB("the server offers neither PLAIN nor AMQPLAIN", fmt.Errorf("it offers %q", clip(string(mechs))))
	}
	start = append(append([]byte(nil), ver...), props...)
	start = appendLong(start, []byte("PLAIN AMQPLAIN"))
	return append(start, locales...), mech, nil
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// amqpResponse is the Start-Ok response for mech: PLAIN's
// "\x00user\x00password", or AMQPLAIN's LOGIN and PASSWORD table
// without its length.
func amqpResponse(mech, user, password string) []byte {
	if mech == "PLAIN" {
		return []byte("\x00" + user + "\x00" + password)
	}
	var t []byte
	t = appendShort(t, []byte("LOGIN"))
	t = appendLong(append(t, 'S'), []byte(user))
	t = appendShort(t, []byte("PASSWORD"))
	return appendLong(append(t, 'S'), []byte(password))
}

var (
	errAMQPFrame   = refuseDB("malformed AMQP frame", "")
	errAMQPRelogin = refuseDB("AMQP Start-Ok, Secure-Ok or Update-Secret after the login", "")
	errAMQPChannel = refuseDB("an AMQP connection method on a channel other than 0", "")
)

// amqpPipe passes the client's frames on, unbuffered past their header:
// a method on channel 0 that logs in again closes the connection.
func amqpPipe(_ *dbSession, w io.Writer, r *bufio.Reader) error {
	bw := bufio.NewWriterSize(w, 64<<10)
	defer bw.Flush()
	for {
		if r.Buffered() == 0 {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
		if err := amqpCopyFrame(bw, r); err != nil {
			if errors.Is(err, io.EOF) {
				return nil // the client hung up between frames
			}
			return err
		}
	}
}

// amqpClientMethod refuses a method the client may not send once the
// session runs: a new login on channel 0, and any connection-class
// method on another channel (the spec keeps that class to channel 0; no
// client sends one elsewhere).
func amqpClientMethod(channel, class, method uint16) error {
	switch {
	case class != amqpConnection:
		return nil
	case channel != 0:
		return errAMQPChannel
	case method == amqpStartOk || method == amqpSecureOk || method == amqpUpdateSecret:
		return errAMQPRelogin
	}
	return nil
}

// amqpCopyFrame copies one client frame; io.EOF when none began.
func amqpCopyFrame(bw *bufio.Writer, r *bufio.Reader) error {
	var h [11]byte
	if _, err := io.ReadFull(r, h[:7]); err != nil {
		return err
	}
	typ, size := h[0], int64(binary.BigEndian.Uint32(h[3:7]))
	if typ != 1 && typ != 2 && typ != 3 && typ != 8 {
		return errAMQPFrame
	}
	n := 7
	if typ == 1 { // a method: its class and method ids
		if size < 4 {
			return errAMQPFrame
		}
		if _, err := io.ReadFull(r, h[7:11]); err != nil {
			return io.ErrUnexpectedEOF
		}
		if err := amqpClientMethod(binary.BigEndian.Uint16(h[1:3]), binary.BigEndian.Uint16(h[7:9]), binary.BigEndian.Uint16(h[9:11])); err != nil {
			return err
		}
		n = 11
	}
	_, _ = bw.Write(h[:n]) // a bufio error sticks: Flush returns it
	if _, err := io.CopyN(bw, r, size-int64(n-7)); err != nil {
		return io.ErrUnexpectedEOF
	}
	if end, err := r.ReadByte(); err != nil || end != amqpFrameEnd {
		return errAMQPFrame
	}
	return bw.WriteByte(amqpFrameEnd)
}

// amqpTell refuses the login with a Connection.Close: the server's own
// when it refused, else one of the relay's (403 for a refusal, 541 for
// a failure) with tell as its text. A client not yet greeted gets a
// Connection.Start first, then the Close after its Start-Ok.
func amqpTell(ss *dbSession, e *dbError) {
	if e.server != nil {
		_, _ = ss.client.Write(e.server)
		return
	}
	st, _ := ss.state.(*amqpState)
	if st == nil || !st.header || e.tell == "" {
		return
	}
	if !st.greeted {
		var start []byte
		start = append(start, 0, 9)
		start = appendLong(start, nil) // no server properties
		start = appendLong(start, []byte("PLAIN AMQPLAIN"))
		start = appendLong(start, []byte("en_US"))
		_, _ = ss.client.Write(amqpMethodFrame(amqpStart, start))
		_ = ss.client.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := readAMQPFrame(ss.cr); err != nil {
			return
		}
		_ = ss.client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	}
	code := uint16(541) // internal-error
	if e.verdict == verdictBlocked {
		code = 403 // access-refused
	}
	text := e.tell
	if len(text) > 255 {
		text = text[:255]
	}
	args := binary.BigEndian.AppendUint16(nil, code)
	args = appendShort(args, []byte(text))
	args = append(args, 0, 0, 0, 0) // class and method: none
	_, _ = ss.client.Write(amqpMethodFrame(amqpClose, args))
}
