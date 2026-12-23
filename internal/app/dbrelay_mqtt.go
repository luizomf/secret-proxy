package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
)

// The MQTT relay (3.1, 3.1.1 and 5). The client's CONNECT comes first:
// the relay reads it, drops whatever username and password it carries,
// puts in the binding's user and the stored password, and sends it to
// the broker (TLS first unless tls is off). The broker's CONNACK goes
// back as it is, then the session passes, each client packet looked at:
// a second CONNECT, or a v5 AUTH (re-authentication), closes the
// connection. A v5 CONNECT with an Authentication Method (enhanced auth,
// a challenge the relay can't answer for the client) is refused. MQTT
// carries the password itself: with tls off it crosses the network in
// clear.

const (
	dbMQTT = "mqtt"

	mqttMaxConnect = 1 << 20 // a CONNECT: client id, will and credentials
	mqttMaxConnack = 64 << 10
)

// mqttConnect is a client's CONNECT, split where the relay rewrites it.
type mqttConnect struct {
	name      []byte // protocol name: MQTT, or MQIsdp for 3.1
	level     byte   // 3, 4 (3.1.1) or 5
	flags     byte
	keepAlive []byte
	props     []byte // v5 properties, without their length
	clientID  []byte
	willProps []byte // v5 will properties, without their length
	willTopic []byte
	willMsg   []byte
	// user, pass: what the client sent (a placeholder, or nothing); the
	// relay's CONNECT carries the binding's instead.
	user, pass []byte
}

func mqttLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	var level byte
	conn, err := readMQTTConnect(ss.cr, &level)
	ss.state = level // for mqttTell, once the version is known
	if err != nil {
		return nil, nil, err
	}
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
	pkt, err := conn.withLogin(ss.db.User, password)
	if err != nil {
		return nil, nil, failDB("password not supported", err)
	}
	if _, err := up.Write(pkt); err != nil {
		return nil, nil, failDB("server went away", err)
	}
	ur := bufio.NewReader(up)
	ack, err := readMQTTPacket(ur, mqttMaxConnack)
	if err != nil {
		return nil, nil, failDB("server went away during login", err)
	}
	code, err := mqttConnackCode(ack, conn.level)
	if err != nil {
		return nil, nil, failDB("malformed CONNACK", err)
	}
	if code != 0 {
		return nil, nil, &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the login",
			err: fmt.Errorf("CONNACK code %#x", code), server: ack,
		}
	}
	if _, err := ss.client.Write(ack); err != nil {
		return nil, nil, failDB("client went away", err)
	}
	ok = true
	return up, ur, nil
}

var (
	errMQTTFrame    = refuseDB("malformed MQTT packet", "secret-proxy: malformed MQTT packet")
	errMQTTFirst    = refuseDB("the client's first MQTT packet isn't CONNECT", "")
	errMQTTVersion  = refuseDB("MQTT protocol version not supported", "secret-proxy: MQTT 3.1, 3.1.1 and 5 only")
	errMQTTAuthMeth = refuseDB("MQTT enhanced authentication (the relay logs in with the binding's user and password)",
		"secret-proxy: the relay logs in with the binding's user and password; drop the authentication method")
	errMQTTReconnect = refuseDB("MQTT CONNECT after the login", "")
	errMQTTReauth    = refuseDB("MQTT AUTH (re-authentication) after the login", "")
)

// readMQTTPacket reads one packet (fixed header and body) of at most
// limit bytes in all.
func readMQTTPacket(r *bufio.Reader, limit int) ([]byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	n, lenBytes, err := readMQTTLength(r)
	if err != nil {
		return nil, err
	}
	if 1+len(lenBytes)+n > limit {
		return nil, errMQTTFrame
	}
	pkt := make([]byte, 1+len(lenBytes)+n)
	pkt[0] = first
	copy(pkt[1:], lenBytes)
	if _, err := io.ReadFull(r, pkt[1+len(lenBytes):]); err != nil {
		return nil, err
	}
	return pkt, nil
}

// readMQTTLength reads a remaining length: 1 to 4 bytes, 7 bits each.
func readMQTTLength(r io.ByteReader) (int, []byte, error) {
	var n int
	var raw []byte
	for i := range 4 {
		b, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
		raw = append(raw, b)
		n |= int(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return n, raw, nil
		}
	}
	return 0, nil, errMQTTFrame
}

func appendMQTTLength(b []byte, n int) []byte {
	for {
		c := byte(n & 0x7f)
		n >>= 7
		if n > 0 {
			c |= 0x80
		}
		b = append(b, c)
		if n == 0 {
			return b
		}
	}
}

// mqttBuf reads the fields of a packet body.
type mqttBuf struct {
	b   []byte
	bad bool
}

func (m *mqttBuf) take(n int) []byte {
	if m.bad || n < 0 || n > len(m.b) {
		m.bad = true
		return nil
	}
	v := m.b[:n]
	m.b = m.b[n:]
	return v
}

func (m *mqttBuf) byte1() byte {
	if v := m.take(1); v != nil {
		return v[0]
	}
	return 0
}

// str reads a two-byte length and that many bytes (a string or binary).
func (m *mqttBuf) str() []byte {
	l := m.take(2)
	if l == nil {
		return nil
	}
	return m.take(int(binary.BigEndian.Uint16(l)))
}

// varLen reads a v5 variable byte integer and that many bytes.
func (m *mqttBuf) varLen() []byte {
	if m.bad {
		return nil
	}
	r := bytes.NewReader(m.b)
	n, raw, err := readMQTTLength(r)
	if err != nil {
		m.bad = true
		return nil
	}
	m.b = m.b[len(raw):]
	return m.take(n)
}

// readMQTTConnect reads the client's CONNECT; level gets its protocol
// level as soon as that is known to be one the relay speaks.
func readMQTTConnect(r *bufio.Reader, level *byte) (*mqttConnect, error) {
	if first, err := r.Peek(1); err == nil && first[0] != 0x10 {
		return nil, errMQTTFirst // not MQTT: don't wait for a body
	}
	pkt, err := readMQTTPacket(r, mqttMaxConnect)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, refuseDB("the client hung up before CONNECT", "")
		}
		if _, ok := errors.AsType[*dbError](err); ok {
			return nil, err
		}
		return nil, errMQTTFrame
	}
	if pkt[0] != 0x10 {
		return nil, errMQTTFirst
	}
	_, lenBytes, _ := readMQTTLength(bytes.NewReader(pkt[1:]))
	m := &mqttBuf{b: pkt[1+len(lenBytes):]}
	c := &mqttConnect{name: m.str(), level: m.byte1(), flags: m.byte1(), keepAlive: m.take(2)}
	if m.bad {
		return nil, errMQTTFrame
	}
	switch {
	case string(c.name) == "MQIsdp" && c.level == 3, string(c.name) == "MQTT" && (c.level == 4 || c.level == 5):
	default:
		return nil, errMQTTVersion
	}
	*level = c.level
	if c.flags&0x01 != 0 {
		return nil, errMQTTFrame // the reserved bit
	}
	if c.level == 5 {
		c.props = m.varLen()
		if m.bad {
			return nil, errMQTTFrame
		}
		auth, err := mqttHasAuthMethod(c.props)
		if err != nil {
			return nil, err
		}
		if auth {
			return nil, errMQTTAuthMeth
		}
	}
	c.clientID = m.str()
	if c.flags&0x04 != 0 { // will
		if c.level == 5 {
			c.willProps = m.varLen()
		}
		c.willTopic = m.str()
		c.willMsg = m.str()
	}
	if c.flags&0x80 != 0 {
		c.user = m.str()
	}
	if c.flags&0x40 != 0 {
		c.pass = m.str()
	}
	if m.bad || len(m.b) != 0 {
		return nil, errMQTTFrame
	}
	return c, nil
}

// mqttPropKind is how each v5 property's value is written: 1, 2 or 4
// bytes, 'v' a variable byte integer, 's' a string or binary, 'p' a
// string pair.
var mqttPropKind = map[byte]byte{
	0x01: 1, 0x02: 4, 0x03: 's', 0x08: 's', 0x09: 's', 0x0b: 'v', 0x11: 4, 0x12: 's',
	0x13: 2, 0x15: 's', 0x16: 's', 0x17: 1, 0x18: 4, 0x19: 1, 0x1a: 's', 0x1c: 's',
	0x1f: 's', 0x21: 2, 0x22: 2, 0x23: 2, 0x24: 1, 0x25: 1, 0x26: 'p', 0x27: 4,
	0x28: 1, 0x29: 1, 0x2a: 1,
}

// mqttHasAuthMethod walks v5 properties: whether they name an
// Authentication Method (0x15) or carry Authentication Data (0x16).
func mqttHasAuthMethod(props []byte) (bool, error) {
	m := &mqttBuf{b: props}
	auth := false
	for len(m.b) > 0 && !m.bad {
		id := m.byte1()
		switch mqttPropKind[id] {
		case 1, 2, 4:
			m.take(int(mqttPropKind[id]))
		case 'v':
			_, raw, err := readMQTTLength(bytes.NewReader(m.b))
			if err != nil {
				return false, errMQTTFrame
			}
			m.take(len(raw))
		case 's':
			m.str()
		case 'p':
			m.str()
			m.str()
		default:
			return false, errMQTTFrame
		}
		if id == 0x15 || id == 0x16 {
			auth = true
		}
	}
	if m.bad {
		return false, errMQTTFrame
	}
	return auth, nil
}

// appendMQTTStr writes a two-byte length and s, cut to 65535 bytes (the
// relay's own words, a CONNECT's fields it read, a checked password).
func appendMQTTStr(b, s []byte) []byte {
	s = s[:min(len(s), 0xffff)]
	b = binary.BigEndian.AppendUint16(b, uint16(len(s))) //nolint:gosec // G115: at most 0xffff, cut above
	return append(b, s...)
}

// withLogin is the CONNECT the relay sends: the client's, with the
// binding's user and password in place of the client's.
func (c *mqttConnect) withLogin(user, password string) ([]byte, error) {
	if len(password) > 0xffff {
		return nil, errors.New("an MQTT password is at most 65535 bytes")
	}
	var body []byte
	body = appendMQTTStr(body, c.name)
	body = append(body, c.level, c.flags|0xc0) // username and password
	body = append(body, c.keepAlive...)
	if c.level == 5 {
		body = appendMQTTLength(body, len(c.props))
		body = append(body, c.props...)
	}
	body = appendMQTTStr(body, c.clientID)
	if c.flags&0x04 != 0 {
		if c.level == 5 {
			body = appendMQTTLength(body, len(c.willProps))
			body = append(body, c.willProps...)
		}
		body = appendMQTTStr(body, c.willTopic)
		body = appendMQTTStr(body, c.willMsg)
	}
	body = appendMQTTStr(body, []byte(user))
	body = appendMQTTStr(body, []byte(password))
	pkt := appendMQTTLength([]byte{0x10}, len(body))
	return append(pkt, body...), nil
}

// mqttConnackCode is a CONNACK's return (3.x) or reason (5) code.
func mqttConnackCode(ack []byte, level byte) (byte, error) {
	if len(ack) < 2 || ack[0] != 0x20 {
		return 0, errors.New("not a CONNACK")
	}
	n, lenBytes, err := readMQTTLength(bytes.NewReader(ack[1:]))
	if err != nil || n < 2 || level < 5 && n != 2 {
		return 0, errors.New("bad CONNACK length")
	}
	return ack[1+len(lenBytes)+1], nil
}

// mqttPipe passes the client's packets on: a second CONNECT or an AUTH
// closes the connection.
func mqttPipe(_ *dbSession, w io.Writer, r *bufio.Reader) error {
	bw := bufio.NewWriterSize(w, 32<<10)
	for {
		if r.Buffered() == 0 {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
		first, err := r.ReadByte()
		if err != nil {
			bw.Flush()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		switch first >> 4 {
		case 0:
			bw.Flush()
			return errMQTTFrame
		case 1:
			bw.Flush()
			return errMQTTReconnect
		case 15:
			bw.Flush()
			return errMQTTReauth
		}
		n, raw, err := readMQTTLength(r)
		if err != nil {
			bw.Flush()
			return errMQTTFrame
		}
		_ = bw.WriteByte(first) // a bufio error sticks: Flush returns it
		_, _ = bw.Write(raw)
		if _, err := io.CopyN(bw, r, int64(n)); err != nil {
			bw.Flush()
			return err
		}
	}
}

// mqttTell refuses the CONNECT with a CONNACK in the client's version:
// the server's own when it refused, else 3.x "not authorized" (a
// refusal) or "server unavailable", 5 the same with tell as its reason
// string.
func mqttTell(ss *dbSession, e *dbError) {
	if e.server != nil {
		_, _ = ss.client.Write(e.server)
		return
	}
	level, _ := ss.state.(byte)
	if level == 0 {
		if e == errMQTTVersion {
			_, _ = ss.client.Write([]byte{0x20, 0x02, 0x00, 0x01}) // unacceptable protocol version
		}
		return
	}
	if level < 5 {
		code := byte(3) // server unavailable
		if e.verdict == verdictBlocked {
			code = 5 // not authorized
		}
		_, _ = ss.client.Write([]byte{0x20, 0x02, 0x00, code})
		return
	}
	code := byte(0x88) // server unavailable
	switch {
	case e == errMQTTAuthMeth:
		code = 0x8c // bad authentication method
	case e.verdict == verdictBlocked:
		code = 0x87 // not authorized
	}
	tell := e.tell
	if len(tell) > 1024 {
		tell = tell[:1024]
	}
	var props []byte
	if tell != "" {
		props = appendMQTTStr([]byte{0x1f}, []byte(tell))
	}
	body := appendMQTTLength([]byte{0x00, code}, len(props))
	body = append(body, props...)
	_, _ = ss.client.Write(append(appendMQTTLength([]byte{0x20}, len(body)), body...))
}
