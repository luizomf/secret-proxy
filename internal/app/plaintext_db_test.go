package app

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// tls "off" where the login carries the password itself (LDAP, MSSQL,
// AMQP, MQTT, Kafka PLAIN off loopback; smtp, imap, pop3) takes the
// secret's dangerously_allow_plaintext; without it, the refusal names
// only TLS. Where tls off was taken before (Postgres, MySQL, Redis,
// MongoDB anywhere, brokers on loopback), it still is, without the key.
func TestPlaintextConfig(t *testing.T) {
	parse := func(s Secret) error {
		s.Name = "S"
		b, _ := jsonMarshal(Config{Store: "dir:/x", Secrets: []Secret{s}})
		_, err := parseConfig(b, "c.json")
		return err
	}
	db := func(d Database) Secret { return Secret{Database: &d} }
	needsKey := map[string]Secret{
		"ldap":         db(Database{Protocol: dbLDAP, Address: "ldap.example.com:389", User: "cn=a", TLS: "off"}),
		"mssql":        db(Database{Protocol: dbMSSQL, Address: "sql.lan:1433", User: "app", TLS: "off"}),
		"amqp":         db(Database{Protocol: dbAMQP, Address: "10.0.0.5:5672", User: "app", TLS: "off"}),
		"mqtt":         db(Database{Protocol: dbMQTT, Address: "mqtt.example.com:1883", User: "app", TLS: "off"}),
		"kafka plain":  db(Database{Protocol: dbKafka, Address: "127.0.0.1:9092", Brokers: []string{"kafka.lan:9093"}, User: "app", Mechanism: "PLAIN", TLS: "off"}),
		"postgres clr": db(Database{Protocol: dbPostgres, Address: "db.lan:5432", User: "app", TLS: "off", AllowCleartext: true}),
		"mysql clr":    db(Database{Protocol: dbMySQL, Address: "db.example.com:3306", User: "app", TLS: "off", AllowCleartext: true}),
		"smtp":         {SMTP: &SMTP{Server: "mail.lan:25", User: "bot", From: []string{"bot@example.com"}, TLS: "off"}},
		"imap":         {IMAP: &Mailbox{Server: "mail.example.com:143", User: "bot", TLS: "off"}},
		"pop3":         {POP3: &Mailbox{Server: "mail.lan:110", User: "bot", TLS: "off"}},
	}
	for name, s := range needsKey {
		err := parse(s)
		if err == nil {
			t.Errorf("%s without the key: accepted", name)
		} else if strings.Contains(err.Error(), "dangerously") {
			t.Errorf("%s: the refusal names the opt-in: %v", name, err)
		}
		s.DangerouslyAllowPlaintext = true
		if err := parse(s); err != nil {
			t.Errorf("%s with the key: %v", name, err)
		}
	}
	for name, s := range map[string]Secret{
		"postgres":       db(Database{Protocol: dbPostgres, Address: "db.example.com:5432", User: "app", TLS: "off"}),
		"mysql":          db(Database{Protocol: dbMySQL, Address: "db.example.com:3306", User: "app", TLS: "off"}),
		"redis":          db(Database{Protocol: dbRedis, Address: "redis.example.com:6379", TLS: "off"}),
		"mongodb":        db(Database{Protocol: dbMongo, Address: "mongo.example.com:27017", User: "app", TLS: "off"}),
		"amqp loopback":  db(Database{Protocol: dbAMQP, Address: "127.0.0.1:5672", User: "app", TLS: "off"}),
		"kafka scram":    db(Database{Protocol: dbKafka, Address: "kafka.example.com:9092", User: "app", Mechanism: "SCRAM-SHA-256", TLS: "off"}),
		"http opted in":  {Placeholder: ph, Hosts: []string{"nas.lan:80"}, Headers: []string{"Authorization"}, DangerouslyAllowPlaintext: true},
		"mail tls as is": {SMTP: &SMTP{Server: "mail.example.com:587", User: "bot", From: []string{"bot@example.com"}}, DangerouslyAllowPlaintext: true},
	} {
		if err := parse(s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// newPlainDBEnv grants sandbox bot a database secret that opts in to
// plaintext, as AS.
func newPlainDBEnv(t *testing.T, name, as string, d *Database) *dbEnv {
	t.Helper()
	e := newDBEnv(t, nil, nil)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: name, SandboxOnly: true, Database: d, DangerouslyAllowPlaintext: true})
		c.Sandboxes = append(c.Sandboxes, Sandbox{Name: "bot", Secrets: []string{as + "=" + name}})
	})
	e.sync(t)
	e.set(t, name, dbPass)
	return e
}

// LDAP with tls off: the relay's simple bind goes in clear, no StartTLS.
func TestPlaintextLDAPLogin(t *testing.T) {
	e := newPlainDBEnv(t, "LDAP_APP", "LDAP", &Database{Protocol: dbLDAP, Address: "ldap.proxytest.invalid:389", User: ldapDN, TLS: "off"})
	f := startFakeLDAP(t, e, false, "plain")
	e.route(publicIP+":389", f.ln)
	c := dialSock(t, e.sock("bot", "LDAP", dbLDAP))
	r := bufio.NewReader(c)
	m := ldapCall(t, c, r, ldapSimpleBind([]byte{1}, "", "proxymanaged-placeholder"), 0)[0]
	if code, diag := ldapCode(t, m); m.op != 0x61 || code != 0 {
		t.Fatalf("bind over a plain connection: %d %s", code, diag)
	}
	// The relay's own bind at login, then the client's, made the relay's.
	if got := f.binds(); len(got) != 2 || got[0] != ldapDN+":"+dbPass || got[1] != got[0] {
		t.Errorf("the server got binds %q", got)
	}
	if len(f.extended()) != 0 {
		t.Errorf("the relay asked for StartTLS: %q", f.extended())
	}
}

// MSSQL with tls off: PRELOGIN says encryption isn't supported, and the
// login goes in clear (TDS only scrambles the password).
func TestPlaintextMSSQLLogin(t *testing.T) {
	e := newPlainDBEnv(t, "SQL_APP", "SQL", &Database{Protocol: dbMSSQL, Address: "sql.proxytest.invalid:1433", User: "app", TLS: "off"})
	f := startFakeMSSQL(t, e, false, "notls")
	e.route(publicIP+":1433", f.ln)
	c := dialSock(t, e.sock("bot", "SQL", dbMSSQL))
	_, _, reply := mssqlClient(t, c, testLogin{user: "app", password: "proxymanaged-placeholder"})
	if ack, msg, _, err := mssqlLoginReply(reply); !ack || err != nil {
		t.Fatalf("login over a plain connection: %q %v", msg, err)
	}
	if _, logins, _ := f.state(); len(logins) != 1 || logins[0].password != dbPass {
		t.Errorf("the server got %+v", logins)
	}
	if a := e.expectAccess(t, func(a access) bool { return a.Method == "MSSQL" && a.Event == "open" }); a.TLS != "" {
		t.Errorf("a plain session's line names TLS %q", a.TLS)
	}

	// A server that insists on encryption can't be logged in to plain:
	// nothing of the login goes.
	e2 := newPlainDBEnv(t, "SQL_APP", "SQL", &Database{Protocol: dbMSSQL, Address: "sql.proxytest.invalid:1433", User: "app", TLS: "off"})
	f2 := startFakeMSSQL(t, e2, false, "")
	e2.route(publicIP+":1433", f2.ln)
	c2 := dialSock(t, e2.sock("bot", "SQL", dbMSSQL))
	if _, _, reply := mssqlClient(t, c2, testLogin{user: "app", password: "proxymanaged-placeholder"}); bytes.Contains(reply, []byte{0xad}) {
		t.Error("logged in to a server that wants encryption")
	}
	if _, logins, _ := f2.state(); len(logins) != 0 {
		t.Errorf("the login reached a server that wants encryption: %+v", logins)
	}
}

// A broker binding with tls off to a public host: the login runs plain.
func TestPlaintextAMQPLogin(t *testing.T) {
	e := newPlainDBEnv(t, "MQ", "MQ", &Database{Protocol: dbAMQP, Address: "rabbit.proxytest.invalid:5672", User: "lan", TLS: "off"})
	e.set(t, "MQ", dbPass2)
	f := startFakeAMQP(t, nil, "lan", dbPass2, "PLAIN AMQPLAIN")
	e.route(publicIP+":5672", f.ln)
	c := dialSock(t, e.sock("bot", "MQ", dbAMQP))
	_, _, next := amqpClientLogin(t, c)
	if cl, m := next.method(); cl != amqpConnection || m != amqpTune {
		t.Fatalf("after Start-Ok over a plain connection: %d.%d %q", cl, m, next.payload)
	}
}

// Postgres with tls off, allow_cleartext and the key: the password
// itself goes when the server asks for it.
func TestPlaintextPostgresCleartext(t *testing.T) {
	s := pgDB("PG_APP", "db.proxytest.invalid:5432", "app", func(d *Database) { d.TLS, d.AllowCleartext = "off", true })
	s.DangerouslyAllowPlaintext = true
	e := newDBEnv(t, []Secret{s}, []Sandbox{{Name: "bot", Secrets: []string{"PG_APP"}}})
	e.set(t, "PG_APP", dbPass)
	f := startFakePG(t, "app", dbPass, "cleartext", nil)
	e.route(publicIP+":5432", f.ln)
	if _, types, errText := pgClient(t, dialSock(t, e.sock("bot", "PG_APP", dbPostgres)), "app"); errText != "" || !bytes.Contains(types, []byte{'Z'}) {
		t.Fatalf("cleartext login over a plain connection: %q %q", types, errText)
	}
}

// MQTT with tls off to a public host: the CONNECT carries the password
// plain.
func TestPlaintextMQTTLogin(t *testing.T) {
	e := newPlainDBEnv(t, "MQ", "MQ", &Database{Protocol: dbMQTT, Address: "mqtt.proxytest.invalid:1883", User: "app", TLS: "off"})
	f := startFakeMQTT(t, nil, "app", dbPass)
	e.route(publicIP+":1883", f.ln)
	c := dialSock(t, e.sock("bot", "MQ", dbMQTT))
	r := bufio.NewReader(c)
	_, _ = c.Write(mqttConnectPkt(4, "someone-else", "proxymanaged-placeholder", nil))
	if ack := readAck(t, r); ack[0] != 0x20 || ack[len(ack)-1] != 0 {
		t.Fatalf("CONNACK over a plain connection: %x", ack)
	}
	if logins, _, _ := f.seen(); len(logins) != 1 || logins[0] != [2]string{"app", dbPass} {
		t.Errorf("the broker saw %d logins, not the binding's one", len(logins))
	}
}

// Kafka SASL PLAIN with tls off to a public host: the relay logs in and
// the session runs.
func TestPlaintextKafkaLogin(t *testing.T) {
	d := &Database{Protocol: dbKafka, Address: "kafka.proxytest.invalid:9093", User: "app", Mechanism: "PLAIN", TLS: "off"}
	e := newPlainDBEnv(t, "K", "K", d)
	f := startFakeKafka(t, nil, "app", dbPass, "PLAIN")
	e.route(publicIP+":9093", f.ln)
	c := dialSock(t, strings.Replace(e.sock("bot", "K", dbKafka), "kafka.sock", kafkaSocketName(d, 0), 1))
	r := bufio.NewReader(c)
	if got := kafkaCall(t, c, r, kafkaMetadata, 1, 1, false, binary.BigEndian.AppendUint32(nil, 0)); got == nil {
		t.Fatal("no Metadata answer over a plain connection")
	}
	if _, got := f.seen(); !bytes.Contains(got, []byte("\x00app\x00"+dbPass)) {
		t.Error("the broker didn't get the binding's SASL PLAIN login")
	}
}

// MySQL with tls off, allow_cleartext and the key: mysql_clear_password
// sends the password; caching_sha2's full authentication still doesn't
// (the key opts into what allow_cleartext names, nothing more).
func TestPlaintextMySQLClear(t *testing.T) {
	for _, tc := range []struct {
		plugin, mode, want string
		sent               bool
	}{
		{myNative, "clear", "OK", true},
		{myCaching, "full", "needs tls", false},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			s := myDB("my.proxytest.invalid:3306")
			s.Database.AllowCleartext, s.DangerouslyAllowPlaintext = true, true
			e := newDBEnv(t, []Secret{s}, []Sandbox{{Name: "bot", Secrets: []string{"MY"}}})
			e.set(t, "MY", dbPass)
			f := startFakeMy(t, dbPass, tc.plugin, tc.mode)
			e.route(publicIP+":3306", f.ln)
			if _, got := myClientLogin(t, dialSock(t, e.sock("bot", "MY", dbMySQL)), "app", "placeholder", 0); !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
			if f.saw(dbPass) != tc.sent {
				t.Errorf("the password itself sent: %v, want %v", !tc.sent, tc.sent)
			}
		})
	}
}

// The key with tls verify and allow_cleartext: accepted, and the
// password itself still goes only over the server's TLS (the key opts
// into tls off, nothing more), for Postgres and MySQL alike.
func TestPlaintextKeyWithVerify(t *testing.T) {
	for _, proto := range []string{dbPostgres, dbMySQL} {
		s := Secret{Name: "S", DangerouslyAllowPlaintext: true, Database: &Database{Protocol: proto, Address: "db.example.com:5432", User: "app", TLS: "verify", AllowCleartext: true}}
		b, _ := jsonMarshal(Config{Store: "dir:/x", Secrets: []Secret{s}})
		if _, err := parseConfig(b, "c.json"); err != nil {
			t.Errorf("%s verify + allow_cleartext + the key: %v", proto, err)
		}
		ss := &dbSession{s: &s, db: s.Database} // no TLS up: the server's never came
		for _, optable := range []bool{true, false} {
			if ss.mayGoClear(optable) {
				t.Errorf("%s with tls verify: the password itself may go without TLS (optable %v)", proto, optable)
			}
		}
		ss.db.TLS = "off"
		if !ss.mayGoClear(true) || ss.mayGoClear(false) {
			t.Errorf("%s with tls off and the key: optable %v, not %v", proto, ss.mayGoClear(true), ss.mayGoClear(false))
		}
	}
}
