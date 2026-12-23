package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// The MQTT relay against a fake broker. The real brokers and clients are
// in deploy/mq-rig.

type fakeMQTT struct {
	ln       net.Listener
	user, pw string

	mu       sync.Mutex
	logins   [][2]string // username, password of each CONNECT
	after    bytes.Buffer
	connects int
}

func startFakeMQTT(t *testing.T, tlsCfg *tls.Config, user, pw string) *fakeMQTT {
	t.Helper()
	ln := fakeBrokerListener(t, tlsCfg)
	f := &fakeMQTT{ln: ln, user: user, pw: pw}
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

func (f *fakeMQTT) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	var level byte
	conn, err := readMQTTConnect(r, &level)
	if err != nil {
		return
	}
	user, pw := string(conn.user), string(conn.pass)
	f.mu.Lock()
	f.connects++
	f.logins = append(f.logins, [2]string{user, pw})
	f.mu.Unlock()
	ok := user == f.user && pw == f.pw
	switch {
	case level < 5 && ok:
		_, _ = c.Write([]byte{0x20, 2, 0, 0})
	case level < 5:
		_, _ = c.Write([]byte{0x20, 2, 0, 5})
	case ok:
		_, _ = c.Write([]byte{0x20, 3, 0, 0, 0})
	default:
		_, _ = c.Write([]byte{0x20, 3, 0, 0x86, 0})
	}
	if !ok {
		return
	}
	for {
		pkt, err := readMQTTPacket(r, 1<<20)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.after.Write(pkt)
		f.mu.Unlock()
		if pkt[0] == 0xc0 { // PINGREQ
			_, _ = c.Write([]byte{0xd0, 0})
		}
	}
}

func (f *fakeMQTT) seen() ([][2]string, []byte, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][2]string(nil), f.logins...), append([]byte(nil), f.after.Bytes()...), f.connects
}

func mqttConnectPkt(level byte, user, pass string, props []byte) []byte {
	var body []byte
	name := []byte("MQTT")
	if level == 3 {
		name = []byte("MQIsdp")
	}
	body = appendMQTTStr(body, name)
	flags := byte(0x02)
	if user != "" {
		flags |= 0x80
	}
	if pass != "" {
		flags |= 0x40
	}
	body = append(body, level, flags, 0, 30)
	if level == 5 {
		body = appendMQTTLength(body, len(props))
		body = append(body, props...)
	}
	body = appendMQTTStr(body, []byte("client-1"))
	if user != "" {
		body = appendMQTTStr(body, []byte(user))
	}
	if pass != "" {
		body = appendMQTTStr(body, []byte(pass))
	}
	return append(appendMQTTLength([]byte{0x10}, len(body)), body...)
}

func mqttDB(name, addr, user string) Secret {
	return Secret{Name: name, SandboxOnly: true, Database: &Database{Protocol: dbMQTT, Address: addr, User: user}}
}

func readAck(t *testing.T, r *bufio.Reader) []byte {
	t.Helper()
	pkt, err := readMQTTPacket(r, 1<<16)
	if err != nil {
		t.Fatalf("no CONNACK: %v", err)
	}
	return pkt
}

func TestDBMQTT(t *testing.T) {
	e, tlsCfg := newBrokerEnv(t, []Secret{mqttDB("MQ", "mqtt.proxytest.invalid:8883", "app"), mqttDB("MQ_BAD", "mqtt.proxytest.invalid:8883", "app")},
		[]Sandbox{{Name: "bot", Secrets: []string{"MQ", "MQ_BAD"}}})
	e.set(t, "MQ", dbPass)
	e.set(t, "MQ_BAD", dbPass2)
	f := startFakeMQTT(t, tlsCfg, "app", dbPass)
	e.route(publicIP+":8883", f.ln)

	for _, level := range []byte{3, 4, 5} {
		c := dialSock(t, e.sock("bot", "MQ", dbMQTT))
		r := bufio.NewReader(c)
		_, _ = c.Write(mqttConnectPkt(level, "someone-else", "proxymanaged-placeholder", nil))
		if ack := readAck(t, r); ack[0] != 0x20 || ack[len(ack)-1-boolByte(level == 5)] != 0 {
			t.Fatalf("level %d: CONNACK %x", level, ack)
		}
		_, _ = c.Write([]byte{0xc0, 0}) // PINGREQ
		if p := readAck(t, r); p[0] != 0xd0 {
			t.Fatalf("level %d: no PINGRESP: %x", level, p)
		}
		c.Close()
	}
	logins, _, _ := f.seen()
	for _, l := range logins {
		if l != [2]string{"app", dbPass} {
			t.Fatalf("the broker saw %q, not the binding's login", l[0])
		}
	}

	t.Run("no credentials from the client", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ", dbMQTT))
		r := bufio.NewReader(c)
		_, _ = c.Write(mqttConnectPkt(5, "", "", []byte{0x11, 0, 0, 0, 10})) // session expiry
		if ack := readAck(t, r); ack[3] != 0 {
			t.Fatalf("CONNACK %x", ack)
		}
	})

	t.Run("enhanced auth refused before the broker", func(t *testing.T) {
		_, _, before := f.seen()
		c := dialSock(t, e.sock("bot", "MQ", dbMQTT))
		r := bufio.NewReader(c)
		props := appendMQTTStr([]byte{0x15}, []byte("SCRAM-SHA-256"))
		_, _ = c.Write(mqttConnectPkt(5, "", "", props))
		ack := readAck(t, r)
		if ack[3] != 0x8c || !bytes.Contains(ack, []byte("authentication method")) {
			t.Fatalf("CONNACK %x", ack)
		}
		if _, _, n := f.seen(); n != before {
			t.Fatal("the broker got a CONNECT")
		}
	})

	t.Run("wrong stored password: the broker's refusal", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ_BAD", dbMQTT))
		r := bufio.NewReader(c)
		_, _ = c.Write(mqttConnectPkt(4, "", "", nil))
		if ack := readAck(t, r); !bytes.Equal(ack, []byte{0x20, 2, 0, 5}) {
			t.Fatalf("CONNACK %x", ack)
		}
	})

	t.Run("CONNECT or AUTH after the login closes", func(t *testing.T) {
		for _, pkt := range [][]byte{mqttConnectPkt(5, "x", "y", nil), {0xf0, 0}} {
			c := dialSock(t, e.sock("bot", "MQ", dbMQTT))
			r := bufio.NewReader(c)
			_, _ = c.Write(mqttConnectPkt(5, "", "", nil))
			readAck(t, r)
			_, _ = c.Write(pkt)
			if _, err := r.ReadByte(); !closedUnanswered(err) {
				t.Fatalf("%x: the connection stayed open (%v)", pkt[0], err)
			}
		}
		_, after, _ := f.seen()
		if bytes.Contains(after, []byte{0xf0, 0}) || bytes.Contains(after, []byte("MQTT")) {
			t.Fatal("the broker got the second CONNECT or the AUTH")
		}
	})

	t.Run("not MQTT", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ", dbMQTT))
		_, _ = c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		if _, err := bufio.NewReader(c).ReadByte(); err != io.EOF {
			t.Fatalf("answered: %v", err)
		}
	})

	t.Run("unknown protocol level", func(t *testing.T) {
		c := dialSock(t, e.sock("bot", "MQ", dbMQTT))
		pkt := mqttConnectPkt(4, "", "", nil)
		pkt[8] = 6
		_, _ = c.Write(pkt)
		if ack := readAck(t, bufio.NewReader(c)); !bytes.Equal(ack, []byte{0x20, 2, 0, 1}) {
			t.Fatalf("CONNACK %x", ack)
		}
	})
}

func boolByte(b bool) int {
	if b {
		return 1
	}
	return 0
}

// newBrokerEnv is newDBEnv with every binding checking its broker's TLS
// (tls verify, server_ca the CA that signs the returned config's leaf):
// the broker relays send no password in clear to a non-loopback address.
func newBrokerEnv(t *testing.T, secrets []Secret, sbs []Sandbox) (*dbEnv, *tls.Config) {
	t.Helper()
	e := newDBEnv(t, nil, nil)
	caFile := filepath.Join(e.dir, "broker-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.upCA.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if s.Database != nil && s.Database.TLS == "" {
			s.Database.TLS, s.Database.ServerCA = "verify", caFile
		}
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, secrets...)
		c.Sandboxes = append(c.Sandboxes, sbs...)
	})
	e.sync(t)
	hosts := []string{"mqtt.proxytest.invalid", "rabbit.proxytest.invalid", "kafka.proxytest.invalid", "kafka2.proxytest.invalid"}
	return e, &tls.Config{Certificates: []tls.Certificate{multiLeaf(t, e.upCA, hosts)}}
}

// fakeBrokerListener is a fake broker's listener: TLS with tlsCfg, plain
// with nil.
func fakeBrokerListener(t *testing.T, tlsCfg *tls.Config) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		return tls.NewListener(ln, tlsCfg)
	}
	return ln
}
