package app

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
)

func mongoMsg(op uint32, payload []byte) []byte {
	b := slices.Concat(make([]byte, 16), payload)
	binary.LittleEndian.PutUint32(b, uint32(len(b)))
	binary.LittleEndian.PutUint32(b[4:], 1)
	binary.LittleEndian.PutUint32(b[12:], op)
	return b
}

func opMsgOf(flags uint32, body []byte, extra ...byte) []byte {
	p := binary.LittleEndian.AppendUint32(nil, flags)
	p = append(append(p, 0), body...)
	return mongoMsg(opMsg, append(p, extra...))
}

func bsonNull(k string) bsonElem { return bsonElem{0x0A, k, nil} }

func opQueryOf(coll string, query []byte) []byte {
	p := binary.LittleEndian.AppendUint32(nil, 0)
	p = append(append(p, coll...), 0)
	p = append(p, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff)
	return mongoMsg(opQuery, append(p, query...))
}

func TestDBMongoPipe(t *testing.T) {
	run := func(in []byte) ([]byte, error) {
		var out bytes.Buffer
		err := mongoPipe(nil, &out, bufio.NewReader(bytes.NewReader(in)))
		return out.Bytes(), err
	}
	// A kind-1 section (document sequence) after the body passes as is.
	seq := append([]byte{1}, binary.LittleEndian.AppendUint32(nil, uint32(4+len("documents\x00")+len(bsonDoc(bsonInt32("a", 1)))))...)
	seq = append(append(seq, "documents\x00"...), bsonDoc(bsonInt32("a", 1))...)
	insert := opMsgOf(0, bsonDoc(bsonString("insert", "t"), bsonString("$db", "app")), seq...)
	if out, err := run(insert); err != nil || !bytes.Equal(out, insert) {
		t.Fatalf("insert: %v (out %d bytes, in %d)", err, len(out), len(insert))
	}
	// hello: speculativeAuthenticate and compression go; the rest stays,
	// and the length follows.
	hello := opMsgOf(0, bsonDoc(bsonInt32("hello", 1), bsonSub("speculativeAuthenticate", bsonDoc(bsonInt32("saslStart", 1))),
		bsonSub("compression", bsonDoc()), bsonString("$db", "admin")))
	out, err := run(append(append([]byte{}, hello...), insert...))
	if err != nil {
		t.Fatal(err)
	}
	n := binary.LittleEndian.Uint32(out)
	first, rest := out[:n], out[n:]
	body := first[21:]
	if _, ok := bsonGet(body, "speculativeAuthenticate"); ok {
		t.Error("speculativeAuthenticate passed")
	}
	if _, ok := bsonGet(body, "compression"); ok {
		t.Error("compression passed")
	}
	if _, ok := bsonGet(body, "$db"); !ok || !bytes.Equal(rest, insert) {
		t.Error("hello lost a field, or the next message changed")
	}
	// A command whose first value is null (no value bytes) passes; a null
	// hello is parsed whole and stripped like any other.
	ping := opMsgOf(0, bsonDoc(bsonNull("ping")))
	if out, err := run(ping); err != nil || !bytes.Equal(out, ping) {
		t.Errorf("null ping: %v", err)
	}
	nullHello := opMsgOf(0, bsonDoc(bsonNull("hello"), bsonSub("speculativeAuthenticate", bsonDoc(bsonInt32("saslStart", 1)))))
	if out, err := run(nullHello); err != nil || bytes.Contains(out, []byte("speculativeAuthenticate")) {
		t.Errorf("null hello: %v %q", err, out)
	}
	// Legacy hello over OP_QUERY: stripped too.
	q := opQueryOf("admin.$cmd", bsonDoc(bsonInt32("isMaster", 1), bsonSub("compression", bsonDoc())))
	if out, err := run(q); err != nil || bytes.Contains(out, []byte("compression")) || binary.LittleEndian.Uint32(out) != uint32(len(out)) {
		t.Errorf("OP_QUERY isMaster: %v %q", err, out)
	}
	for name, in := range map[string][]byte{
		"saslStart":         opMsgOf(0, bsonDoc(bsonInt32("saslStart", 1), bsonString("$db", "admin"))),
		"hello and seq":     opMsgOf(0, bsonDoc(bsonInt32("hello", 1)), seq...),
		"authenticate":      opMsgOf(0, bsonDoc(bsonInt32("Authenticate", 1))),
		"logout":            opMsgOf(0, bsonDoc(bsonInt32("logout", 1))),
		"checksum":          opMsgOf(1, bsonDoc(bsonInt32("find", 1)), 0, 0, 0, 0),
		"compressed":        mongoMsg(2012, bytes.Repeat([]byte{0}, 30)),
		"query find":        opQueryOf("app.$cmd", bsonDoc(bsonString("find", "t"))),
		"query coll":        opQueryOf("app.t", bsonDoc(bsonInt32("isMaster", 1))),
		"body second":       mongoMsg(opMsg, append([]byte{0, 0, 0, 0, 1}, bytes.Repeat([]byte{9}, 20)...)),
		"short":             mongoMsg(opMsg, []byte{0, 0, 0, 0, 0}),
		"bad bson":          opMsgOf(0, []byte{7, 0, 0, 0, 0x0A, 'a', 1}),
		"len too small":     opMsgOf(0, bsonDoc(bsonInt32("ping", 1)))[:20],
		"saslStart null":    opMsgOf(0, bsonDoc(bsonNull("saslStart"))),
		"SASLCONTINUE null": opMsgOf(0, bsonDoc(bsonNull("SASLCONTINUE"))),
		"authenticate null": opMsgOf(0, bsonDoc(bsonNull("authenticate"))),
		"logout null":       opMsgOf(0, bsonDoc(bsonNull("logout"))),
		"int32, no value":   opMsgOf(0, []byte{11, 0, 0, 0, 0x10, 'h', 'e', 'l', 'l', 'o', 0}),
	} {
		if name == "len too small" {
			binary.LittleEndian.PutUint32(in, 20)
		}
		out, err := run(append(append([]byte{}, in...), insert...))
		if err == nil || len(out) != 0 {
			t.Errorf("%s: passed (%d bytes out, err %v)", name, len(out), err)
		} else if !strings.Contains(err.Error(), "mongodb") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBSON(t *testing.T) {
	doc := bsonDoc(bsonInt32("a", 1), bsonString("b", "x"), bsonBinary("c", []byte{1, 2}), bsonBool("d", true), bsonSub("e", bsonDoc()))
	els, err := bsonElems(doc)
	if err != nil || len(els) != 5 {
		t.Fatalf("%v %d", err, len(els))
	}
	if s, _ := els[1].str(); s != "x" {
		t.Error(s)
	}
	if b, _ := els[2].binary(); !bytes.Equal(b, []byte{1, 2}) {
		t.Error(b)
	}
	for _, bad := range [][]byte{nil, {5, 0, 0, 0, 1}, {6, 0, 0, 0, 0, 0}, {12, 0, 0, 0, 2, 'a', 0, 0xff, 0xff, 0xff, 0x7f, 0}} {
		if _, err := bsonElems(bad); err == nil {
			t.Errorf("%x accepted", bad)
		}
	}
}

// A document of many tiny elements parses in linear time.
func TestBSONManyElements(t *testing.T) {
	doc := make([]byte, 4, 4<<20)
	for len(doc)+3 < 4<<20 {
		doc = append(doc, 0x0A, 'a', 0) // null "a"
	}
	doc = append(doc, 0)
	binary.LittleEndian.PutUint32(doc, uint32(len(doc)))
	start := time.Now()
	if _, err := bsonElems(doc); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("4 MiB of null elements took %v", d)
	}
}

// A big command passes byte for byte, streamed (only hello is buffered).
func TestDBMongoPipeBig(t *testing.T) {
	big := bsonDoc(bsonString("insert", "t"), bsonBinary("x", bytes.Repeat([]byte{7}, 8<<20)), bsonString("$db", "app"))
	in := opMsgOf(0, big)
	var out bytes.Buffer
	if err := mongoPipe(nil, &out, bufio.NewReader(bytes.NewReader(in))); err != nil || !bytes.Equal(out.Bytes(), in) {
		t.Fatalf("%v, %d bytes out of %d", err, out.Len(), len(in))
	}
}
