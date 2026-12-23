package app

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The Kafka relay against a fake broker that names a decoy broker in its
// metadata. The real cluster and clients are in deploy/mq-rig.

type fakeKafka struct {
	ln       net.Listener
	user, pw string
	mechs    []string

	mu   sync.Mutex
	keys []int16 // every request's API key after the login
	got  bytes.Buffer
}

func startFakeKafka(t *testing.T, tlsCfg *tls.Config, user, pw string, mechs ...string) *fakeKafka {
	t.Helper()
	ln := fakeBrokerListener(t, tlsCfg)
	f := &fakeKafka{ln: ln, user: user, pw: pw, mechs: mechs}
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

func (f *fakeKafka) seen() ([]int16, []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int16(nil), f.keys...), append([]byte(nil), f.got.Bytes()...)
}

func (f *fakeKafka) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	authed := false
	for {
		var sz [4]byte
		if _, err := io.ReadFull(r, sz[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint32(sz[:]))
		if _, err := io.ReadFull(r, req); err != nil {
			return
		}
		f.mu.Lock()
		f.got.Write(req)
		f.mu.Unlock()
		kr := &kread{b: req}
		key, ver, corr := kr.i16(), kr.i16(), kr.i32()
		kr.str(false) // client id
		switch {
		case key == kafkaSaslHandshake:
			mech := kr.str(false)
			code := uint16(kafkaUnsupportedMechanism)
			for _, m := range f.mechs {
				if m == string(mech) {
					code = 0
				}
			}
			b := binary.BigEndian.AppendUint16(nil, code)
			b = binary.BigEndian.AppendUint32(b, uint32(len(f.mechs)))
			for _, m := range f.mechs {
				b = kafkaStr(b, m, false)
			}
			_, _ = c.Write(kafkaResponse(corr, false, b))
		case key == kafkaSaslAuthenticate:
			auth := kr.bytes32()
			code, msg := uint16(0), ""
			if string(auth) != "\x00"+f.user+"\x00"+f.pw {
				code, msg = kafkaAuthFailed, "Authentication failed: Invalid username or password"
			}
			b := binary.BigEndian.AppendUint16(nil, code)
			b = kafkaStr(b, msg, false)
			b = binary.BigEndian.AppendUint32(b, 0)
			b = binary.BigEndian.AppendUint64(b, 0)
			_, _ = c.Write(kafkaResponse(corr, false, b))
			if code != 0 {
				return
			}
			authed = true
		case !authed:
			return
		default:
			f.mu.Lock()
			f.keys = append(f.keys, key)
			f.mu.Unlock()
			if resp := fakeKafkaAnswer(key, ver, req, kr.off); resp != nil {
				_, _ = c.Write(kafkaResponse(corr, key != kafkaAPIVersions && ver >= kafkaFlexible[key] && kafkaFlexible[key] > 0 || key == kafkaDescribeCluster, resp))
			}
		}
	}
}

// fakeKafkaAnswer is the fake broker's answer body (nil: none, as for a
// Produce with acks=0).
func fakeKafkaAnswer(key, ver int16, req []byte, off int) []byte {
	switch key {
	case kafkaAPIVersions:
		b := binary.BigEndian.AppendUint16(nil, 0)
		apis := [][3]int16{{0, 0, 14}, {1, 4, 17}, {3, 0, 13}, {18, 0, 6}, {38, 1, 3}, {17, 0, 1}, {36, 0, 3}, {47, 1, 1}}
		b = binary.BigEndian.AppendUint32(b, uint32(len(apis)))
		for _, a := range apis {
			for _, v := range a {
				b = binary.BigEndian.AppendUint16(b, uint16(v))
			}
		}
		return binary.BigEndian.AppendUint32(b, 0) // throttle (v1+)
	case kafkaMetadata:
		flex := ver >= 9
		var b []byte
		if ver >= 3 {
			b = binary.BigEndian.AppendUint32(b, 0)
		}
		brokers := [][2]string{{"1", "decoy.example:9093"}, {"2", "KAFKA2.proxytest.invalid:9093"}, {"3", "kafka.proxytest.invalid:9093"}}
		b = kafkaArrayLen(b, len(brokers), flex)
		for i, br := range brokers {
			h, _, _ := net.SplitHostPort(br[1])
			b = binary.BigEndian.AppendUint32(b, uint32(i+1))
			b = kafkaStr(b, h, flex)
			b = binary.BigEndian.AppendUint32(b, 9093)
			if ver >= 1 {
				b = kafkaStr(b, "rack-a", flex)
			}
			if flex {
				b = append(b, 0)
			}
		}
		b = append(b, "REST-OF-METADATA"...)
		return b
	case kafkaProduce:
		t := &kafkaTee{r: bufio.NewReader(bytes.NewReader(req[off:])), left: 1 << 20}
		if ver >= 9 {
			t.tags() // the request header's
		}
		if ver >= 3 {
			t.str(ver >= 9) // transactional_id
		}
		if t.i16() == 0 {
			return nil
		}
		return []byte("PRODUCED")
	}
	return []byte("OTHER")
}

// kafkaDB is a sandbox-only binding for user "app" at the fake broker's
// address.
func kafkaDB(name, mech string, brokers ...string) Secret {
	return Secret{Name: name, SandboxOnly: true, Database: &Database{
		Protocol: dbKafka, Address: "kafka.proxytest.invalid:9093", User: "app", Mechanism: mech, Brokers: brokers,
	}}
}

// kafkaCall sends a request (header v1, or v2 with flex) and reads one
// response's body (after the correlation id); nil on EOF.
func kafkaCall(t *testing.T, c net.Conn, r *bufio.Reader, key, ver int16, corr int32, flex bool, body []byte) []byte {
	t.Helper()
	kafkaSend(c, key, ver, corr, flex, body)
	return kafkaRead(t, r, corr)
}

func kafkaSend(c net.Conn, key, ver int16, corr int32, flex bool, body []byte) {
	h := binary.BigEndian.AppendUint16(nil, uint16(key))
	h = binary.BigEndian.AppendUint16(h, uint16(ver))
	h = binary.BigEndian.AppendUint32(h, uint32(corr))
	h = kafkaStr(h, "test-client", false)
	if flex {
		h = append(h, 0)
	}
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(h)+len(body)))
	_, _ = c.Write(append(append(msg, h...), body...))
}

func kafkaRead(t *testing.T, r *bufio.Reader, corr int32) []byte {
	t.Helper()
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil
	}
	if got := int32(binary.BigEndian.Uint32(h[4:])); got != corr {
		t.Fatalf("correlation id %d, want %d", got, corr)
	}
	b := make([]byte, binary.BigEndian.Uint32(h[:4])-4)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil
	}
	return b
}

// kafkaTest is TestDBKafka's world: the fake broker behind bindings K
// (two brokers), K_BAD (a wrong password) and K_SCRAM (a mechanism the
// broker lacks), granted to sandbox bot; dial opens binding name's
// socket for broker i.
func kafkaTest(t *testing.T) (f *fakeKafka, dial func(name string, i int) (net.Conn, *bufio.Reader)) {
	t.Helper()
	e, tlsCfg := newBrokerEnv(t, []Secret{
		kafkaDB("K", "PLAIN", "kafka2.proxytest.invalid:9093"),
		kafkaDB("K_BAD", "PLAIN"),
		kafkaDB("K_SCRAM", "SCRAM-SHA-512"),
	}, // one Kafka grant a sandbox: their brokers take the same ports there
		[]Sandbox{{Name: "bot", Secrets: []string{"K"}}, {Name: "bad", Secrets: []string{"K_BAD"}}, {Name: "scram", Secrets: []string{"K_SCRAM"}}})
	e.set(t, "K", dbPass)
	e.set(t, "K_BAD", dbPass2)
	e.set(t, "K_SCRAM", dbPass)
	f = startFakeKafka(t, tlsCfg, "app", dbPass, "PLAIN")
	e.route(publicIP+":9093", f.ln)
	sock := func(name string, i int) string {
		sb := map[string]string{"K": "bot", "K_BAD": "bad", "K_SCRAM": "scram"}[name]
		return strings.Replace(e.sock(sb, name, dbKafka), "kafka.sock", kafkaSocketName(&Database{Protocol: dbKafka, Address: "x:9093"}, i), 1)
	}
	dial = func(name string, i int) (net.Conn, *bufio.Reader) {
		c := dialSock(t, sock(name, i))
		return c, bufio.NewReader(c)
	}

	return f, dial
}

func TestDBKafka(t *testing.T) {
	_, dial := kafkaTest(t)
	t.Run("a socket per broker", func(t *testing.T) {
		for i := range 2 {
			c, r := dial("K", i)
			if b := kafkaCall(t, c, r, kafkaMetadata, 1, 7, false, binary.BigEndian.AppendUint32(nil, 0)); b == nil {
				t.Fatalf("broker %d: no answer", i)
			}
		}
	})

	for _, ver := range []int16{1, 12} {
		c, r := dial("K", 0)
		checkKafkaMetadata(t, c, r, ver)
	}
}

// checkKafkaMetadata asks for Metadata ver and checks its brokers are the
// relay's: node 2 (kafka2, brokers[0]) at address's port + 1, node 3
// (address) at address's port, the decoy named unrelayed.
func checkKafkaMetadata(t *testing.T, c net.Conn, r *bufio.Reader, ver int16) {
	t.Helper()
	flex := ver >= 9
	body := binary.BigEndian.AppendUint32(nil, 0) // no topics
	if flex {
		body = []byte{1, 0, 0, 0} // no topics (null), the flags, no tags
	}
	got := kafkaCall(t, c, r, kafkaMetadata, ver, 9, flex, body)
	for _, want := range []string{kafkaUnrelayed, "127.0.0.1", "rack-a", "REST-OF-METADATA"} {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("Metadata v%d: no %q in %q", ver, want, got)
		}
	}
	for _, bad := range []string{"decoy", "proxytest"} {
		if bytes.Contains(got, []byte(bad)) {
			t.Errorf("Metadata v%d names a broker's own address: %q", ver, got)
		}
	}
	kr := &kread{b: got}
	if flex {
		kr.tags()
	}
	if ver >= 3 {
		kr.i32()
	}
	ports := map[int32]int32{}
	for n := kr.arrayLen(flex); n > 0; n-- {
		id := kr.i32()
		kr.str(flex)
		ports[id] = kr.i32()
		kr.str(flex)
		if flex {
			kr.tags()
		}
	}
	if ports[2] != 9094 || ports[3] != 9093 || ports[1] != 9093 {
		t.Errorf("Metadata v%d ports: %v", ver, ports)
	}
}

// wantKafkaRefused sends one request on a fresh connection to binding K
// and fails unless the relay closes it without sending it on.
func wantKafkaRefused(t *testing.T, f *fakeKafka, dial func(string, int) (net.Conn, *bufio.Reader), key, ver int16, body []byte) {
	t.Helper()
	before, _ := f.seen()
	c, r := dial("K", 0)
	kafkaSend(c, key, ver, 3, false, body)
	if _, err := r.ReadByte(); !closedUnanswered(err) {
		t.Errorf("API %d v%d: the connection stayed open (%v)", key, ver, err)
	}
	if after, _ := f.seen(); len(after) != len(before) {
		t.Errorf("API %d v%d reached the broker", key, ver)
	}
}

func TestDBKafkaAPIs(t *testing.T) {
	f, dial := kafkaTest(t)
	t.Run("ApiVersions: the allowlist, versions capped", func(t *testing.T) {
		c, r := dial("K", 0)
		got := kafkaCall(t, c, r, kafkaAPIVersions, 2, 1, false, nil)
		kr := &kread{b: got}
		kr.i16()
		apis := map[int16][2]int16{}
		for n := kr.arrayLen(false); n > 0; n-- {
			k, lo, hi := kr.i16(), kr.i16(), kr.i16()
			apis[k] = [2]int16{lo, hi}
		}
		// The broker's ranges cut to the relay's: Produce from v3 (where
		// acks sits after transactional_id) to the last stable version;
		// SaslHandshake keeps v0, without which librdkafka won't do SASL.
		want := map[int16][2]int16{0: {3, 13}, 1: {4, 15}, 3: {0, 13}, 18: {0, 5}, 17: {0, 1}, 36: {0, 2}}
		for k, v := range want {
			if apis[k] != v {
				t.Errorf("API %d: versions %v, want %v", k, apis[k], v)
			}
		}
		for _, k := range []int16{38, 47} { // not relayed; no version both take
			if _, ok := apis[k]; ok {
				t.Errorf("API %d offered", k)
			}
		}
	})

	t.Run("ApiVersions newer than the relay reads: answered as v0", func(t *testing.T) {
		c, r := dial("K", 0)
		got := kafkaCall(t, c, r, kafkaAPIVersions, 99, 1, true, nil)
		if kr := (&kread{b: got}); kr.i16() != kafkaUnsupportedVersion {
			t.Fatalf("answer %x", got)
		}
	})

	t.Run("refused requests close the connection, unsent", func(t *testing.T) {
		// Keys not relayed, and versions Kafka marks unstable.
		for _, kv := range [][2]int16{{38, 1}, {1, 16}, {51, 0}, {4, 7}, {-1, 0}, {0, 14}, {22, 6}, {29, 4}} {
			wantKafkaRefused(t, f, dial, kv[0], kv[1], []byte("x"))
		}
	})

	// Before v3 Produce has no transactional_id, so acks would be read
	// off the wrong bytes: an answer the relay doesn't expect would pass
	// the next response (Metadata) on unrewritten.
	t.Run("Produce v0-v2: refused, unsent", func(t *testing.T) {
		body := binary.BigEndian.AppendUint16(nil, 1)     // acks 1
		body = binary.BigEndian.AppendUint32(body, 30000) // timeout
		for _, ver := range []int16{0, 1, 2} {
			wantKafkaRefused(t, f, dial, kafkaProduce, ver, append(body, "RECORDS"...))
		}
	})

	t.Run("acks=0: no answer expected, the next one in order", func(t *testing.T) {
		c, r := dial("K", 0)
		prod := []byte{0xff, 0xff, 0, 0} // no transactional id, acks 0
		kafkaSend(c, kafkaProduce, 8, 11, false, append(prod, "RECORDS"...))
		prod1 := []byte{0xff, 0xff, 0, 1} // acks 1
		kafkaSend(c, kafkaProduce, 8, 12, false, append(prod1, "RECORDS"...))
		if got := kafkaRead(t, r, 12); string(got) != "PRODUCED" {
			t.Fatalf("got %q", got)
		}
		if got := kafkaCall(t, c, r, kafkaMetadata, 1, 13, false, binary.BigEndian.AppendUint32(nil, 0)); got == nil {
			t.Fatal("no Metadata answer after the Produce")
		}
	})
}

func TestDBKafkaSASL(t *testing.T) {
	f, dial := kafkaTest(t)
	t.Run("the client's own SASL PLAIN: answered by the relay", func(t *testing.T) {
		_, before := f.seen()
		c, r := dial("K", 0)
		got := kafkaCall(t, c, r, kafkaSaslHandshake, 1, 1, false, kafkaStr(nil, "PLAIN", false))
		if (&kread{b: got}).i16() != 0 {
			t.Fatalf("SaslHandshake: %x", got)
		}
		auth := []byte("\x00someone\x00proxymanaged-placeholder")
		got = kafkaCall(t, c, r, kafkaSaslAuthenticate, 1, 2, false, append(binary.BigEndian.AppendUint32(nil, uint32(len(auth))), auth...))
		if (&kread{b: got}).i16() != 0 {
			t.Fatalf("SaslAuthenticate: %x", got)
		}
		if got := kafkaCall(t, c, r, kafkaMetadata, 1, 3, false, binary.BigEndian.AppendUint32(nil, 0)); got == nil {
			t.Fatal("no Metadata answer after SASL")
		}
		if _, after := f.seen(); bytes.Contains(after[len(before):], []byte("placeholder")) {
			t.Fatal("the client's SASL reached the broker")
		}
		// SASL again, once the session runs: closed.
		kafkaSend(c, kafkaSaslHandshake, 1, 4, false, kafkaStr(nil, "PLAIN", false))
		if _, err := r.ReadByte(); !closedUnanswered(err) {
			t.Fatalf("a second SaslHandshake was answered (%v)", err)
		}
	})

	t.Run("the client's own SASL SCRAM: declined", func(t *testing.T) {
		c, r := dial("K", 0)
		got := kafkaCall(t, c, r, kafkaSaslHandshake, 1, 1, false, kafkaStr(nil, "SCRAM-SHA-512", false))
		if kr := (&kread{b: got}); kr.i16() != kafkaUnsupportedMechanism || !bytes.Contains(got, []byte("PLAIN")) {
			t.Fatalf("SaslHandshake: %x", got)
		}
	})

	t.Run("wrong stored password: no session", func(t *testing.T) {
		c, r := dial("K_BAD", 0)
		kafkaSend(c, kafkaMetadata, 1, 1, false, binary.BigEndian.AppendUint32(nil, 0))
		if _, err := r.ReadByte(); !closedUnanswered(err) {
			t.Fatalf("answered (%v)", err)
		}
	})

	t.Run("a mechanism the broker doesn't enable: never downgraded", func(t *testing.T) {
		_, before := f.seen()
		c, r := dial("K_SCRAM", 0)
		kafkaSend(c, kafkaMetadata, 1, 1, false, binary.BigEndian.AppendUint32(nil, 0))
		if _, err := r.ReadByte(); !closedUnanswered(err) {
			t.Fatalf("answered (%v)", err)
		}
		if _, after := f.seen(); bytes.Contains(after[len(before):], []byte(dbPass)) {
			t.Fatal("the password went to a broker offering only PLAIN")
		}
	})
}

func TestDBKafkaConfig(t *testing.T) {
	for _, tc := range []struct {
		d    Database
		want string
	}{
		{Database{Protocol: dbKafka, Address: "k:9093", User: "u"}, "database.mechanism"},
		{Database{Protocol: dbKafka, Address: "k:9093", User: "u", Mechanism: "GSSAPI"}, "database.mechanism"},
		{Database{Protocol: dbKafka, Address: "k:9093", User: "u", Mechanism: "PLAIN", Brokers: []string{"k:9093"}}, "listed twice"},
		{Database{Protocol: dbKafka, Address: "k:9093", User: "u", Mechanism: "PLAIN", Brokers: []string{"nope"}}, "not host:port"},
		{Database{Protocol: dbAMQP, Address: "k:5672", User: "u", Brokers: []string{"k2:5672"}}, "brokers is for kafka"},
		{Database{Protocol: dbMQTT, Address: "k:1883", User: "u", Mechanism: "PLAIN"}, "mechanism is for kafka"},
		{Database{Protocol: dbKafka, Address: "k:65535", User: "u", Mechanism: "PLAIN", Brokers: []string{"k2:1"}}, "past 65535"},
		// A login that carries the password itself: no tls off but to loopback.
		{Database{Protocol: dbAMQP, Address: "r:5672", User: "u", TLS: "off"}, "only for a loopback address"},
		{Database{Protocol: dbMQTT, Address: "m:1883", User: "u", TLS: "off"}, "only for a loopback address"},
		{Database{Protocol: dbKafka, Address: "k:9095", User: "u", Mechanism: "plain", TLS: "off"}, "only for a loopback address"},
		{Database{Protocol: dbKafka, Address: "127.0.0.1:9095", User: "u", Mechanism: "PLAIN", TLS: "off", Brokers: []string{"k2:9095"}}, "to k2:9095 in clear"},
	} {
		d := tc.d
		err := validateBroker(&d)
		if err == nil {
			err = validateBrokerTLS(&d, false)
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.d, err, tc.want)
		}
	}
	for _, d := range []Database{
		{Protocol: dbKafka, Address: "k:9095", User: "u", Mechanism: "SCRAM-SHA-512", TLS: "off"}, // SCRAM sends a proof
		{Protocol: dbAMQP, Address: "127.0.0.1:5672", User: "u", TLS: "off"},
		{Protocol: dbMQTT, Address: "localhost:1883", User: "u", TLS: "off"},
		{Protocol: dbKafka, Address: "[::1]:9095", User: "u", Mechanism: "PLAIN", TLS: "off"},
	} {
		if err := errors.Join(validateBroker(&d), validateBrokerTLS(&d, false)); err != nil {
			t.Errorf("%+v: %v", d, err)
		}
	}
	d := &Database{Protocol: dbKafka, Address: "k:9093", Listen: "127.0.0.1:19093", Brokers: []string{"k2:9093", "k3:9093"}}
	if got := strings.Join(dbListens(d), " "); got != "127.0.0.1:19093 127.0.0.1:19094 127.0.0.1:19095" {
		t.Errorf("listens: %s", got)
	}
	c := &Config{Secrets: []Secret{
		{Name: "A", Database: &Database{Protocol: dbKafka, Address: "k:9093", User: "u", Mechanism: "PLAIN", Listen: "127.0.0.1:19093", Brokers: []string{"k2:9093"}}},
		{Name: "B", Database: &Database{Protocol: dbAMQP, Address: "r:5672", User: "u", Listen: "127.0.0.1:19094"}},
	}}
	if err := c.validateDatabase(&c.Secrets[1]); err == nil || !strings.Contains(err.Error(), "A listens on 127.0.0.1:19094") {
		t.Errorf("a listen on a kafka broker's port: %v", err)
	}
}

// Two Kafka grants in one sandbox whose brokers take the same loopback
// ports there: refused when the config loads.
func TestDBKafkaGrantPorts(t *testing.T) {
	kafka := func(name, addr string, brokers ...string) Secret {
		return Secret{Name: name, SandboxOnly: true, Database: &Database{
			Protocol: dbKafka, Address: addr, User: "app", Mechanism: "SCRAM-SHA-512", Brokers: brokers,
		}}
	}
	for _, tc := range []struct {
		name    string
		secrets []Secret
		grants  []string
		want    string // "" for none
	}{
		{"apart", []Secret{kafka("A", "a:9093", "a2:9093"), kafka("B", "b:9095")}, []string{"A", "B"}, ""},
		{"overlap", []Secret{kafka("A", "a:9093", "a2:9093"), kafka("B", "b:9094")}, []string{"A", "B"}, "loopback port 9094"},
		{"one secret twice", []Secret{kafka("A", "a:9093")}, []string{"A", "A2=A"}, "loopback port 9093"},
	} {
		c := &Config{Secrets: tc.secrets, Sandboxes: []Sandbox{{Name: "bot", Secrets: tc.grants}}}
		err := c.validate()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// The rewrites of FindCoordinator, DescribeCluster and Produce's
// NodeEndpoints, on bodies built here (a real cluster sends Produce's
// only after a leader change).
func TestDBKafkaRewrites(t *testing.T) {
	e := newDBEnv(t, nil, nil)
	sec := kafkaDB("K", "PLAIN", "kafka2.proxytest.invalid:9093")
	ss := &dbSession{p: e.proxy, s: &sec, db: sec.Database, key: dbKey{sandbox: "bot"}}
	broker := func(b []byte, id int32, host string, flex bool) []byte {
		b = binary.BigEndian.AppendUint32(b, uint32(id))
		b = kafkaStr(b, host, flex)
		return binary.BigEndian.AppendUint32(b, 9093)
	}
	check := func(t *testing.T, name string, out []byte, err error, want ...string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, w := range want {
			if !bytes.Contains(out, []byte(w)) {
				t.Errorf("%s: no %q in %q", name, w, out)
			}
		}
		if bytes.Contains(out, []byte("proxytest")) || bytes.Contains(out, []byte("decoy")) {
			t.Errorf("%s names a broker's own address: %q", name, out)
		}
	}

	// FindCoordinator v2: throttle, error, message, node, host, port.
	b := binary.BigEndian.AppendUint32(nil, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = kafkaStr(b, "", false)
	b = broker(b, 2, "kafka2.proxytest.invalid", false)
	out, err := kafkaRewriteFindCoordinator(ss, 2, b)
	check(t, "FindCoordinator v2", out, err, "127.0.0.1")

	// FindCoordinator v4: tags, throttle, coordinators, tags.
	b = append([]byte{0}, binary.BigEndian.AppendUint32(nil, 0)...)
	b = kafkaArrayLen(b, 2, true)
	b = kafkaStr(b, "group-a", true)
	b = broker(b, 2, "kafka2.proxytest.invalid", true)
	b = append(binary.BigEndian.AppendUint16(b, 0), 0, 0) // error, null message, tags
	b = kafkaStr(b, "group-b", true)
	b = broker(b, -1, "", true) // no coordinator: left as is
	b = append(binary.BigEndian.AppendUint16(b, 15), 0, 0)
	b = append(b, 0)
	out, err = kafkaRewriteFindCoordinator(ss, 4, b)
	check(t, "FindCoordinator v4", out, err, "group-a", "group-b", "127.0.0.1")

	// DescribeCluster v2: tags, throttle, error, message, endpoint type,
	// cluster id, controller, brokers (rack, fenced, tags), operations, tags.
	b = append([]byte{0}, binary.BigEndian.AppendUint32(nil, 0)...)
	b = append(binary.BigEndian.AppendUint16(b, 0), 0, 1)
	b = kafkaStr(b, "cluster-x", true)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = kafkaArrayLen(b, 2, true)
	b = append(broker(b, 1, "decoy.example", true), 0, 0, 0)
	b = append(broker(b, 2, "kafka2.proxytest.invalid", true), 0, 0, 0)
	b = append(binary.BigEndian.AppendUint32(b, 0), 0)
	out, err = kafkaRewriteDescribeCluster(ss, 2, b)
	check(t, "DescribeCluster v2", out, err, "cluster-x", kafkaUnrelayed, "127.0.0.1")

	// Produce v12 and v13: one topic, one partition, throttle, then the
	// NodeEndpoints tag.
	for _, ver := range []int16{12, 13} {
		b = []byte{0}
		b = kafkaArrayLen(b, 1, true)
		if ver >= 13 {
			b = append(b, bytes.Repeat([]byte{7}, 16)...)
		} else {
			b = kafkaStr(b, "topic-a", true)
		}
		b = kafkaArrayLen(b, 1, true)
		b = append(b, make([]byte, 4+2+8+8+8)...)
		b = kafkaArrayLen(b, 0, true) // record errors
		b = append(b, 0, 0, 0)        // message, partition tags, topic tags
		b = binary.BigEndian.AppendUint32(b, 0)
		ep := kafkaArrayLen(nil, 1, true)
		ep = append(broker(ep, 2, "kafka2.proxytest.invalid", true), 0, 0)
		b = append(b, 1, 0)
		b = binary.AppendUvarint(b, uint64(len(ep)))
		b = append(b, ep...)
		out, err = kafkaRewriteProduce(ss, ver, b)
		check(t, "Produce", out, err, "127.0.0.1")
	}
	if _, err := kafkaRewriteProduce(ss, 12, b[:len(b)-3]); err == nil {
		t.Error("a cut Produce response passed")
	}
}

// Unlisted brokers' addresses come off the wire: the log limiter's key
// is the secret, so a broker (or a client steering one) naming a new
// address each time neither grows its map nor dodges the limit.
func TestDBKafkaUnlistedLogKey(t *testing.T) {
	e := newDBEnv(t, nil, nil)
	sec := kafkaDB("K", "PLAIN")
	ss := &dbSession{p: e.proxy, s: &sec, db: sec.Database, key: dbKey{sandbox: "bot"}}
	for i := range 100 {
		if h, _ := ss.kafkaLocal([]byte("decoy-"+strconv.Itoa(i)+".example"), 9093); h != kafkaUnrelayed {
			t.Fatalf("decoy %d: %s", i, h)
		}
	}
	n := 0
	e.proxy.logLimits.Range(func(k, _ any) bool {
		if ks, ok := k.(string); ok && strings.HasPrefix(ks, "kafka relay:") {
			n++
		}
		return true
	})
	if n != 1 {
		t.Errorf("%d limiter keys for one secret's unlisted brokers, want 1", n)
	}
}

// bridge with a Kafka relay's folder serves each kafka-PORT.sock on its
// port.
func TestBridgeKafkaFolder(t *testing.T) {
	dir := shortDir(t)
	if _, err := bridgeListen("127.0.0.1:0", dir); err == nil || !strings.Contains(err.Error(), "kafka-PORT.sock") {
		t.Fatalf("an empty folder: %v", err)
	}
	var ports []int
	for range 2 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, p, _ := net.SplitHostPort(l.Addr().String())
		port, _ := strconv.Atoi(p)
		ports = append(ports, port)
		l.Close()
	}
	for i, p := range ports {
		u, err := net.Listen("unix", filepath.Join(dir, "kafka-"+strconv.Itoa(p)+".sock"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { u.Close() })
		go func() {
			for {
				c, err := u.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte{byte('a' + i)})
				c.Close()
			}
		}()
	}
	serve, err := bridgeListen("127.0.0.1:0", dir)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = serve() }() // ends with the test
	for i, p := range ports {
		c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		c.Close()
		if string(b) != string(rune('a'+i)) {
			t.Errorf("port %d: %q", p, b)
		}
	}
}

// readFromConn records whether a copy into it went through ReadFrom.
type readFromConn struct {
	net.Conn
	used atomic.Bool
}

func (c *readFromConn) ReadFrom(r io.Reader) (int64, error) {
	c.used.Store(true)
	return io.Copy(struct{ io.Writer }{c.Conn}, r)
}

// dbPipe without a down filter copies the server's bytes straight to the
// client, so the client socket's ReadFrom (splice on Linux) does it.
func TestDBPipeReadFrom(t *testing.T) {
	cl, clPeer := net.Pipe()
	up, upPeer := net.Pipe()
	client := &readFromConn{Conn: cl}
	const msg = "from the server"
	go func() { _, _ = upPeer.Write([]byte(msg)) }()
	go func() { // the client reads the answer, then hangs up
		b := make([]byte, len(msg))
		_, _ = io.ReadFull(clPeer, b)
		clPeer.Close()
	}()
	_, n2, _ := dbPipe(client, bufio.NewReader(cl), up, bufio.NewReader(up),
		func(w io.Writer, r *bufio.Reader) error { _, err := io.Copy(w, r); return err })
	if !client.used.Load() {
		t.Error("the server's bytes didn't go through the client's ReadFrom")
	}
	if n2 != int64(len(msg)) {
		t.Errorf("counted %d bytes to the client", n2)
	}
}
