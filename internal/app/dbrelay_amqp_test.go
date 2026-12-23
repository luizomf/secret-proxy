package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// The AMQP 0-9-1 relay against a fake broker. The real RabbitMQ and its
// clients are in deploy/mq-rig.

type fakeAMQP struct {
	ln       net.Listener
	user, pw string
	mechs    string

	mu     sync.Mutex
	logins []string // mechanism and response of each Start-Ok, as "MECH user pw"
	after  bytes.Buffer
}

func startFakeAMQP(t *testing.T, tlsCfg *tls.Config, user, pw, mechs string) *fakeAMQP {
	t.Helper()
	ln := fakeBrokerListener(t, tlsCfg)
	f := &fakeAMQP{ln: ln, user: user, pw: pw, mechs: mechs}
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

func (f *fakeAMQP) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil || string(h[:]) != amqpHeader {
		return
	}
	props := appendLong(nil, []byte("\x07productS\x00\x00\x00\x08RabbitMQ"))
	start := append([]byte{0, 9}, props...)
	start = appendLong(start, []byte(f.mechs))
	start = appendLong(start, []byte("en_US"))
	_, _ = c.Write(amqpMethodFrame(amqpStart, start))
	fr, err := readAMQPFrame(r)
	if err != nil {
		return
	}
	a := &amqpArgs{b: fr.payload[4:]}
	a.long(true)
	mech := string(a.short())
	resp := a.long(false)
	var user, pw string
	switch mech {
	case "PLAIN":
		parts := strings.Split(string(resp), "\x00")
		if len(parts) == 3 {
			user, pw = parts[1], parts[2]
		}
	case "AMQPLAIN":
		t := &amqpArgs{b: resp}
		for len(t.b) > 0 && !t.bad {
			k := string(t.short())
			t.take(1)
			v := string(t.long(false))
			switch k {
			case "LOGIN":
				user = v
			case "PASSWORD":
				pw = v
			}
		}
	}
	f.mu.Lock()
	f.logins = append(f.logins, mech+" "+user+" "+pw)
	f.mu.Unlock()
	if user != f.user || pw != f.pw {
		args := binary.BigEndian.AppendUint16(nil, 403)
		args = appendShort(args, []byte("ACCESS_REFUSED - Login was refused using authentication mechanism "+mech))
		_, _ = c.Write(amqpMethodFrame(amqpClose, append(args, 0, 0, 0, 0)))
		return
	}
	_, _ = c.Write(amqpMethodFrame(amqpTune, []byte{0, 0x7f, 0, 2, 0, 0, 0, 60}))
	for {
		fr, err := readAMQPFrame(r)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.after.Write(fr.bytes())
		f.mu.Unlock()
		if fr.typ == 8 {
			_, _ = c.Write(fr.bytes())
		}
	}
}

func (f *fakeAMQP) seen() ([]string, []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.logins...), append([]byte(nil), f.after.Bytes()...)
}

// amqpDB is a sandbox-only binding for user "app" at addr.
func amqpDB(name, addr string) Secret {
	return Secret{Name: name, SandboxOnly: true, Database: &Database{Protocol: dbAMQP, Address: addr, User: "app"}}
}

// amqpClientLogin runs a client's side up to the frame after Start-Ok.
func amqpClientLogin(t *testing.T, c net.Conn) (*bufio.Reader, *amqpFrame, *amqpFrame) {
	t.Helper()
	r := bufio.NewReader(c)
	_, _ = c.Write([]byte(amqpHeader))
	start, err := readAMQPFrame(r)
	if err != nil {
		t.Fatalf("no Start: %v", err)
	}
	ok := appendLong(nil, nil)
	ok = appendShort(ok, []byte("PLAIN"))
	ok = appendLong(ok, []byte("\x00guest\x00proxymanaged-placeholder"))
	ok = appendShort(ok, []byte("en_US"))
	_, _ = c.Write(amqpMethodFrame(amqpStartOk, ok))
	next, err := readAMQPFrame(r)
	if err != nil {
		t.Fatalf("nothing after Start-Ok: %v", err)
	}
	return r, start, next
}

// wantAMQPClosedOn sends each frame on a fresh session (dial, then the
// login) and fails unless the relay closes the connection and the
// server sees nothing after the login.
func wantAMQPClosedOn(t *testing.T, f *fakeAMQP, dial func() net.Conn, frames [][]byte) {
	t.Helper()
	_, before := f.seen()
	for i, fr := range frames {
		c := dial()
		r, _, _ := amqpClientLogin(t, c)
		_, _ = c.Write(fr)
		if _, err := r.ReadByte(); !closedUnanswered(err) {
			t.Fatalf("frame %d: the connection stayed open (%v)", i, err)
		}
	}
	if _, after := f.seen(); len(after) != len(before) {
		t.Fatal("the server got a frame after the login")
	}
}

// wantAMQPClose fails unless f is a Connection.Close that says text.
func wantAMQPClose(t *testing.T, f *amqpFrame, text string) {
	t.Helper()
	if cl, m := f.method(); cl != amqpConnection || m != amqpClose || !bytes.Contains(f.payload, []byte(text)) {
		t.Fatalf("after Start-Ok: %q", f.payload)
	}
}

func TestDBAMQP(t *testing.T) {
	e, tlsCfg := newBrokerEnv(t, []Secret{
		amqpDB("MQ", "rabbit.proxytest.invalid:5672"),
		amqpDB("MQ_BAD", "rabbit.proxytest.invalid:5672"),
		amqpDB("MQ_AMQPLAIN", "rabbit.proxytest.invalid:5673"),
		amqpDB("MQ_NONE", "rabbit.proxytest.invalid:5674"),
		amqpDB("MQ_DOWN", "internal-db.proxytest.invalid:5672"),
	}, []Sandbox{{Name: "bot", Secrets: []string{"MQ", "MQ_BAD", "MQ_AMQPLAIN", "MQ_NONE", "MQ_DOWN"}}})
	for _, n := range []string{"MQ", "MQ_AMQPLAIN", "MQ_NONE", "MQ_DOWN"} {
		e.set(t, n, dbPass)
	}
	e.set(t, "MQ_BAD", dbPass2)
	f := startFakeAMQP(t, tlsCfg, "app", dbPass, "PLAIN AMQPLAIN")
	e.route(publicIP+":5672", f.ln)
	f2 := startFakeAMQP(t, tlsCfg, "app", dbPass, "AMQPLAIN EXTERNAL")
	e.route(publicIP+":5673", f2.ln)
	f3 := startFakeAMQP(t, tlsCfg, "app", dbPass, "EXTERNAL")
	e.route(publicIP+":5674", f3.ln)

	t.Run("login with the stored password", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ", dbAMQP))
		r, start, next := amqpClientLogin(t, c)
		if !bytes.Contains(start.payload, []byte("RabbitMQ")) || !bytes.Contains(start.payload, []byte("PLAIN AMQPLAIN")) {
			t.Fatalf("Start: %q", start.payload)
		}
		if cl, m := next.method(); cl != amqpConnection || m != amqpTune {
			t.Fatalf("after Start-Ok: %d.%d", cl, m)
		}
		_, _ = c.Write((&amqpFrame{typ: 8}).bytes()) // heartbeat
		if hb, err := readAMQPFrame(r); err != nil || hb.typ != 8 {
			t.Fatalf("heartbeat: %v", err)
		}
		if l, _ := f.seen(); len(l) != 1 || l[0] != "PLAIN app "+dbPass {
			t.Fatalf("the server saw another login (%d)", len(l))
		}
	})

	t.Run("AMQPLAIN when the server offers no PLAIN", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ_AMQPLAIN", dbAMQP))
		if _, _, next := amqpClientLogin(t, c); next.payload[3] != amqpTune {
			t.Fatalf("after Start-Ok: %x", next.payload[:4])
		}
		if l, _ := f2.seen(); len(l) != 1 || l[0] != "AMQPLAIN app "+dbPass {
			t.Fatal("not an AMQPLAIN login with the stored password")
		}
	})

	t.Run("wrong stored password: the server's Close", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ_BAD", dbAMQP))
		_, _, next := amqpClientLogin(t, c)
		wantAMQPClose(t, next, "ACCESS_REFUSED")
	})

	t.Run("a server with neither mechanism", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ_NONE", dbAMQP))
		_, _, next := amqpClientLogin(t, c)
		wantAMQPClose(t, next, "neither PLAIN nor AMQPLAIN")
		if l, _ := f3.seen(); len(l) != 0 {
			t.Fatal("the server got a Start-Ok")
		}
	})

	t.Run("unreachable: a Start, then a Close that says why", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ_DOWN", dbAMQP))
		_, _, next := amqpClientLogin(t, c)
		wantAMQPClose(t, next, "can't reach")
	})

	t.Run("a new login after the session starts closes it", func(t *testing.T) {
		var frames [][]byte
		for _, m := range []uint16{amqpStartOk, amqpSecureOk, amqpUpdateSecret} {
			frames = append(frames, amqpMethodFrame(m, appendShort(appendLong(nil, []byte("token")), []byte("why"))))
		}
		wantAMQPClosedOn(t, f, func() net.Conn { return dialSock(t, e.sock("bot", "MQ", dbAMQP)) }, frames)
	})

	t.Run("a connection method on another channel closes it", func(t *testing.T) {
		var frames [][]byte
		for _, m := range []uint16{amqpStartOk, amqpUpdateSecret, amqpClose} {
			p := binary.BigEndian.AppendUint16(nil, amqpConnection)
			p = binary.BigEndian.AppendUint16(p, m)
			p = appendShort(appendLong(p, []byte("token")), []byte("why"))
			frames = append(frames, (&amqpFrame{typ: 1, channel: 1, payload: p}).bytes())
		}
		wantAMQPClosedOn(t, f, func() net.Conn { return dialSock(t, e.sock("bot", "MQ", dbAMQP)) }, frames)
	})

	t.Run("another protocol header", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ", dbAMQP))
		_, _ = c.Write([]byte("AMQP\x00\x01\x00\x00")) // AMQP 1.0
		b, _ := io.ReadAll(c)
		if string(b) != amqpHeader {
			t.Fatalf("answer %q", b)
		}
	})
}
