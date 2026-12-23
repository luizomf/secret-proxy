package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // G501: SCRAM-SHA-1's MongoDB password digest is MD5 by protocol
	"crypto/sha1" //nolint:gosec // G505: SCRAM-SHA-1, for servers that offer nothing better
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net"
	"slices"
	"strings"
)

// The MongoDB relay. The relay connects (TLS from the first byte unless
// tls is off), asks the server which SCRAM mechanisms the binding's user
// has, and logs in with SCRAM-SHA-256 (SCRAM-SHA-1 only when the user
// has no other), checking the server's proof. Then the client's messages
// pass, each looked at: commands that log in or out (saslStart,
// saslContinue, authenticate, logout) close the connection; a hello
// loses its speculativeAuthenticate and compression fields, so the
// session stays the relay's and no message is compressed out of the
// relay's sight; OP_QUERY is let through only for hello, and other
// legacy or compressed opcodes, or a checksummed message, close it.
// Clients connect without credentials (and with directConnection=true:
// the server's other members are out of reach).

const (
	opMsg        = 2013
	opQuery      = 2004
	mongoMaxMsg  = 48 << 20 // the server's maxMessageSizeBytes
	mongoMaxDoc  = 16<<20 + 16<<10
	mongoMaxAuth = 1 << 20 // a reply during the login
)

func mongoLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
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
	if ss.db.TLS != "off" {
		tc, err := ss.startTLS(ctx, up)
		if err != nil {
			return nil, nil, err
		}
		up = tc
	}
	ur := bufio.NewReader(up)
	m := &mongoConv{w: up, r: ur}
	user, authDB := ss.db.User, ss.db.AuthDB
	pw, err := asciiPassword(password)
	if err != nil {
		return nil, nil, failDB("password not supported", err)
	}
	// No hello first: a driver's metadata goes only in a connection's
	// first hello, which is the client's. SCRAM-SHA-256, and SCRAM-SHA-1
	// only when the server says the user has no SHA-256 credentials.
	sc, start, err := mongoSASLStart(m, "SCRAM-SHA-256", sha256.New, user, pw, authDB)
	if err != nil && start != nil {
		// Over checked TLS only: the server's word is all there is, and
		// an impersonator would get the weaker SHA-1 (over MD5) proof.
		if code, _ := bsonGet(start, "code"); ss.tlsUp != nil && code.typ == 0x10 && binary.LittleEndian.Uint32(code.val) == 334 { // MechanismUnavailable
			sum := md5.Sum([]byte(user + ":mongo:" + password))                                                   //nolint:gosec // G401: MongoDB's SCRAM-SHA-1 password digest, by protocol
			sc, start, err = mongoSASLStart(m, "SCRAM-SHA-1", sha1.New, user, hex.EncodeToString(sum[:]), authDB) // SCRAM-SHA-1, by protocol
		}
	}
	if err != nil {
		return nil, nil, err
	}
	conv, _ := bsonGet(start, "conversationId")
	payload, _ := bsonGet(start, "payload")
	serverFirst, okp := payload.binary()
	if !okp || conv.typ == 0 {
		return nil, nil, failDB("malformed saslStart reply", nil)
	}
	final, err := sc.clientFinal(string(serverFirst))
	if err != nil {
		return nil, nil, failDB("SCRAM failed", err)
	}
	verified := false
	for step, out := 0, []byte(final); step < 3; step++ {
		reply, err := m.command(bsonDoc(
			bsonInt32("saslContinue", 1),
			bsonElem{typ: conv.typ, key: "conversationId", val: conv.val},
			bsonBinary("payload", out),
			bsonString("$db", authDB)))
		if err != nil {
			return nil, nil, err
		}
		if p, _ := bsonGet(reply, "payload"); !verified {
			sf, _ := p.binary()
			if err := sc.verify(string(sf)); err != nil {
				return nil, nil, failDB("SCRAM failed", err)
			}
			verified = true
		}
		if d, _ := bsonGet(reply, "done"); d.typ == 0x08 && len(d.val) == 1 && d.val[0] == 1 {
			ok = true
			return up, ur, nil
		}
		out = nil // an older server wants one empty step more
	}
	return nil, nil, failDB("the server didn't end the SCRAM exchange", nil)
}

func mongoSASLStart(m *mongoConv, mech string, h func() hash.Hash, user, pw, authDB string) (*scramClient, []byte, error) {
	sc := newSCRAM(h, user, pw, nil)
	reply, err := m.command(bsonDoc(
		bsonInt32("saslStart", 1),
		bsonString("mechanism", mech),
		bsonBinary("payload", []byte(sc.clientFirst())),
		bsonInt32("autoAuthorize", 1),
		bsonSub("options", bsonDoc(bsonBool("skipEmptyExchange", true))),
		bsonString("$db", authDB)))
	return sc, reply, err
}

// mongoConv sends the relay's own commands during the login.
type mongoConv struct {
	w   io.Writer
	r   *bufio.Reader
	req int32
}

// command sends body as an OP_MSG and returns the reply's body; a reply
// with ok other than 1 is the server's refusal (an error, with the
// reply).
func (m *mongoConv) command(body []byte) ([]byte, error) {
	m.req++
	msg := binary.LittleEndian.AppendUint32(make([]byte, 16), 0) // flags
	msg = append(append(msg, 0), body...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))  //nolint:gosec // G115: a login message, under mongoMaxAuth
	binary.LittleEndian.PutUint32(msg[4:], uint32(m.req)) //nolint:gosec // G115: the wire's int32 request id, bit for bit
	binary.LittleEndian.PutUint32(msg[12:], opMsg)
	if _, err := m.w.Write(msg); err != nil {
		return nil, failDB("server went away", err)
	}
	var hdr [16]byte
	if _, err := io.ReadFull(m.r, hdr[:]); err != nil {
		return nil, failDB("server went away during login", err)
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n < 16+4+1+5 || n > mongoMaxAuth || binary.LittleEndian.Uint32(hdr[12:]) != opMsg || int32(binary.LittleEndian.Uint32(hdr[8:])) != m.req { //nolint:gosec // G115: the wire's int32 responseTo, bit for bit
		return nil, failDB("malformed reply during login", nil)
	}
	rest := make([]byte, n-16)
	if _, err := io.ReadFull(m.r, rest); err != nil {
		return nil, failDB("server went away during login", err)
	}
	if rest[4] != 0 {
		return nil, failDB("malformed reply during login", nil)
	}
	doc := rest[5:]
	dl := int(binary.LittleEndian.Uint32(doc))
	if dl > len(doc) {
		return nil, failDB("malformed reply during login", nil)
	}
	doc = doc[:dl]
	if _, err := bsonElems(doc); err != nil {
		return nil, failDB("malformed reply during login", err)
	}
	if v, _ := bsonGet(doc, "ok"); !v.truthy() {
		msg := "the server refused the login"
		if e, ok := bsonGet(doc, "errmsg"); ok {
			if s, ok := e.str(); ok {
				e := failDB(msg, errors.New(clip(s)))
				e.raw = []byte(s)
				return doc, e
			}
		}
		return doc, failDB(msg, nil)
	}
	return doc, nil
}

var mongoBlocked = []string{"saslstart", "saslcontinue", "authenticate", "logout"}

// mongoPipe passes the client's messages on, one at a time.
func mongoPipe(_ *dbSession, w io.Writer, r *bufio.Reader) error { //nolint:gocognit // one MongoDB message per pass, its parts read in wire order: header, opcode's head, the command's first element, then streamed or the hello rebuilt
	refuse := func(why string) error { return refuseDB("mongodb "+why, "") }
	for {
		var hdr [16]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n := int(binary.LittleEndian.Uint32(hdr[:]))
		op := binary.LittleEndian.Uint32(hdr[12:])
		if n < 16+4+1+5 || n > mongoMaxMsg {
			return refuse("message length")
		}
		var head []byte // what the relay read past the header, in order
		switch op {
		case opMsg:
			var fl [5]byte
			if _, err := io.ReadFull(r, fl[:]); err != nil {
				return err
			}
			if binary.LittleEndian.Uint32(fl[:])&1 != 0 {
				return refuse("checksummed message")
			}
			if fl[4] != 0 {
				return refuse("message whose first section isn't its body")
			}
			head = fl[:]
		case opQuery:
			var fl [4]byte
			if _, err := io.ReadFull(r, fl[:]); err != nil {
				return err
			}
			c, err := r.ReadSlice(0)
			if err != nil || len(c) > 256 {
				return refuse("malformed OP_QUERY")
			}
			coll := append([]byte(nil), c...) // ReadSlice's bytes go with the next read
			var skip [8]byte
			if _, err := io.ReadFull(r, skip[:]); err != nil {
				return err
			}
			if !strings.HasSuffix(strings.TrimSuffix(string(coll), "\x00"), ".$cmd") {
				return refuse("OP_QUERY other than a command")
			}
			head = append(append(append([]byte{}, fl[:]...), coll...), skip[:]...)
		default:
			return refuse(fmt.Sprintf("opcode %d", op))
		}
		// The command is the body's first element: the relay reads the
		// body's length and that element's type and key, and streams the
		// rest, so a 16 MiB body sent slowly holds no 16 MiB buffer. Only
		// a hello (64 KiB at most) is read and parsed whole.
		var lt [5]byte
		if _, err := io.ReadFull(r, lt[:]); err != nil {
			return err
		}
		docLen := int(int32(binary.LittleEndian.Uint32(lt[:]))) //nolint:gosec // G115: BSON lengths are int32; a negative one is refused below
		k, err := r.ReadSlice(0)
		if err != nil || len(k) > 256 || lt[4] == 0 {
			return refuse("malformed command")
		}
		first := string(k[:len(k)-1])
		prefix := append(lt[:], k...) // the body read so far
		used := 16 + len(head) + docLen
		if docLen < len(prefix)+1 || docLen > mongoMaxDoc || used > n { // +1: the terminator (a null value has no bytes)
			return refuse("malformed document")
		}
		name := strings.ToLower(first)
		if slices.Contains(mongoBlocked, name) {
			return refuse(clip(first) + " (it logs in or out)")
		}
		hello := name == "hello" || name == "ismaster"
		if op == opQuery && !hello {
			return refuse("OP_QUERY other than hello")
		}
		if !hello {
			for _, b := range [][]byte{hdr[:], head, prefix} {
				if _, err := w.Write(b); err != nil {
					return err
				}
			}
			if _, err := io.CopyN(w, r, int64(n-16-len(head)-len(prefix))); err != nil {
				return err
			}
			continue
		}
		if n != used {
			// A document sequence would land in hello as a field, past
			// the stripping below.
			return refuse("hello with more than its body")
		}
		if docLen > 64<<10 {
			return refuse("hello over 64 KiB")
		}
		doc := make([]byte, docLen)
		copy(doc, prefix)
		if _, err := io.ReadFull(r, doc[len(prefix):]); err != nil {
			return err
		}
		els, err := bsonElems(doc)
		if err != nil {
			return refuse("malformed hello")
		}
		els = slices.DeleteFunc(els, func(e bsonElem) bool {
			return e.key == "speculativeAuthenticate" || e.key == "compression"
		})
		doc = bsonDoc(els...)
		binary.LittleEndian.PutUint32(hdr[:], uint32(16+len(head)+len(doc))) //nolint:gosec // G115: within the message read, under mongoMaxDoc
		for _, b := range [][]byte{hdr[:], head, doc} {
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
	}
}

// ---- a little BSON ----

type bsonElem struct {
	typ byte
	key string
	val []byte
}

func bsonInt32(k string, v int32) bsonElem { //nolint:unparam // an encoder for any int32; the login's commands happen to send 1
	return bsonElem{0x10, k, binary.LittleEndian.AppendUint32(nil, uint32(v))} //nolint:gosec // G115: BSON's int32, bit for bit
}

func bsonString(k, v string) bsonElem {
	return bsonElem{0x02, k, append(binary.LittleEndian.AppendUint32(nil, uint32(len(v)+1)), append([]byte(v), 0)...)} //nolint:gosec // G115: the relay's own short strings
}

func bsonBinary(k string, v []byte) bsonElem {
	return bsonElem{0x05, k, append(append(binary.LittleEndian.AppendUint32(nil, uint32(len(v))), 0), v...)} //nolint:gosec // G115: a SCRAM payload, under mongoMaxAuth
}

func bsonBool(k string, v bool) bsonElem {
	b := byte(0)
	if v {
		b = 1
	}
	return bsonElem{0x08, k, []byte{b}}
}

func bsonSub(k string, doc []byte) bsonElem { return bsonElem{0x03, k, doc} }

func bsonDoc(els ...bsonElem) []byte {
	b := []byte{0, 0, 0, 0} // the length, put in below
	for _, e := range els {
		b = append(append(append(b, e.typ), e.key...), 0)
		b = append(b, e.val...)
	}
	b = append(b, 0)
	binary.LittleEndian.PutUint32(b, uint32(len(b))) //nolint:gosec // G115: documents stay under mongoMaxDoc
	return b
}

// bsonElems splits a document into its elements (values raw).
func bsonElems(doc []byte) ([]bsonElem, error) {
	bad := errors.New("malformed BSON")
	if len(doc) < 5 || int(binary.LittleEndian.Uint32(doc)) != len(doc) || doc[len(doc)-1] != 0 {
		return nil, bad
	}
	var out []bsonElem
	b := doc[4 : len(doc)-1]
	for len(b) > 0 {
		t := b[0]
		// Slices of doc, not copies: a copy of the rest per element
		// made a 16 MiB document of tiny elements cost terabytes.
		end := bytes.IndexByte(b[1:], 0)
		if end < 0 {
			return nil, bad
		}
		k, v := string(b[1:1+end]), b[2+end:]
		n, err := bsonSize(t, v)
		if err != nil || n > len(v) {
			return nil, bad
		}
		out = append(out, bsonElem{t, k, v[:n]})
		b = v[n:]
	}
	return out, nil
}

// bsonSize is the length of a value of type t at the start of v.
func bsonSize(t byte, v []byte) (int, error) {
	i32 := func() (int, error) {
		if len(v) < 4 {
			return 0, errors.New("short")
		}
		n := int(int32(binary.LittleEndian.Uint32(v))) //nolint:gosec // G115: BSON lengths are int32; a negative one is refused below
		if n < 0 {
			return 0, errors.New("negative length")
		}
		return n, nil
	}
	cstr := func(off int) (int, error) {
		for i := off; i < len(v); i++ {
			if v[i] == 0 {
				return i + 1, nil
			}
		}
		return 0, errors.New("unterminated")
	}
	switch t {
	case 0x01, 0x09, 0x11, 0x12: // double, datetime, timestamp, int64
		return 8, nil
	case 0x02, 0x0D, 0x0E: // string, code, symbol
		n, err := i32()
		return 4 + n, err
	case 0x03, 0x04, 0x0F: // document, array, code with scope
		return i32()
	case 0x05: // binary
		n, err := i32()
		return 5 + n, err
	case 0x06, 0x0A, 0xFF, 0x7F: // undefined, null, min, max
		return 0, nil
	case 0x07: // ObjectId
		return 12, nil
	case 0x08:
		return 1, nil
	case 0x0B: // regex: two cstrings
		n, err := cstr(0)
		if err != nil {
			return 0, err
		}
		return cstr(n)
	case 0x0C: // DBPointer
		n, err := i32()
		return 4 + n + 12, err
	case 0x10:
		return 4, nil
	case 0x13:
		return 16, nil
	}
	return 0, fmt.Errorf("BSON type %#x", t)
}

func bsonGet(doc []byte, key string) (bsonElem, bool) {
	els, err := bsonElems(doc)
	if err != nil {
		return bsonElem{}, false
	}
	for _, e := range els {
		if e.key == key {
			return e, true
		}
	}
	return bsonElem{}, false
}

func (e bsonElem) str() (string, bool) {
	if e.typ != 0x02 || len(e.val) < 5 {
		return "", false
	}
	return string(e.val[4 : len(e.val)-1]), true
}

func (e bsonElem) binary() ([]byte, bool) {
	if e.typ != 0x05 || len(e.val) < 5 {
		return nil, false
	}
	return e.val[5:], true
}

// truthy: ok's value, 1 in whatever numeric type the server chose.
func (e bsonElem) truthy() bool {
	switch e.typ {
	case 0x01:
		return len(e.val) == 8 && math.Float64frombits(binary.LittleEndian.Uint64(e.val)) == 1
	case 0x10:
		return len(e.val) == 4 && binary.LittleEndian.Uint32(e.val) == 1
	case 0x12:
		return len(e.val) == 8 && binary.LittleEndian.Uint64(e.val) == 1
	case 0x08:
		return len(e.val) == 1 && e.val[0] == 1
	}
	return false
}
