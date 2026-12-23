package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// hostReach sorts a host by who can read what crosses to it in clear,
// from its name or address alone (no DNS).
func TestHostReach(t *testing.T) {
	for host, want := range map[string]reach{
		"127.0.0.1": reachLoopback, "::1": reachLoopback, "localhost": reachLoopback, "db.localhost": reachPublic,
		"10.0.0.5": reachPrivate, "172.16.1.1": reachPrivate, "192.168.1.10": reachPrivate,
		"100.64.0.7": reachPrivate, "fd00::1": reachPrivate, "169.254.1.1": reachPrivate, "fe80::1": reachPrivate,
		"nas": reachPrivate, "printer.local": reachPrivate, "nas.lan": reachPrivate, "hass.home.arpa": reachPrivate,
		"db.corp.internal": reachPrivate, "*.lan": reachPrivate, "NAS.LAN": reachPrivate,
		"8.8.8.8": reachPublic, "2001:4860::1": reachPublic, "api.example.com": reachPublic,
		"*.example.com": reachPublic, "lan.example.com": reachPublic, "100.128.0.1": reachPublic,
		"*.127.0.0.1": reachPublic, "*.localhost": reachPublic, "*.home.arpa": reachPrivate, "134744072": reachPublic, "0x08080808": reachPublic, "0X7F000001": reachPublic, "nas2": reachPrivate,
	} {
		if got := hostReach(host); got != want {
			t.Errorf("hostReach(%q) = %v, want %v", host, got, want)
		}
	}
}

// plaintextCrossings lists every binding whose value crosses a network
// in clear: an opted-in HTTP secret's hosts, a database binding with tls
// off (every broker), a mail block with tls off. Loopback crosses none.
func TestPlaintextCrossings(t *testing.T) {
	c := &Config{Secrets: []Secret{
		{Name: "HTTPS_ONLY", Hosts: []string{"api.example.com:443"}},
		{Name: "NAS", Hosts: []string{"nas.lan:80", "api.example.com:8080", "127.0.0.1:8080"}, DangerouslyAllowPlaintext: true},
		{Name: "PG", Database: &Database{Protocol: dbPostgres, Address: "db.example.com:5432", TLS: "off"}},
		{Name: "PG_TLS", Database: &Database{Protocol: dbPostgres, Address: "db.example.com:5432", TLS: "verify"}},
		{Name: "REDIS_LOCAL", Database: &Database{Protocol: dbRedis, Address: "127.0.0.1:6379", TLS: "off"}},
		{Name: "KAFKA", Database: &Database{Protocol: dbKafka, Address: "10.0.0.1:9092", Brokers: []string{"10.0.0.2:9092"}, TLS: "off"}, DangerouslyAllowPlaintext: true},
		{Name: "MAIL", SMTP: &SMTP{Server: "mail.lan:25", TLS: "off"}, IMAP: &Mailbox{Server: "mail.lan:993"}, POP3: &Mailbox{Server: "pop.example.com:110", TLS: "off"}, DangerouslyAllowPlaintext: true},
	}}
	type key struct {
		secret, host string
		r            reach
	}
	var got []key
	for _, cr := range c.plaintextCrossings() {
		got = append(got, key{cr.secret, cr.host, cr.reach})
	}
	want := []key{
		{"NAS", "nas.lan:80", reachPrivate},
		{"NAS", "api.example.com:8080", reachPublic},
		{"PG", "db.example.com:5432", reachPublic},
		{"KAFKA", "10.0.0.1:9092", reachPrivate},
		{"KAFKA", "10.0.0.2:9092", reachPrivate},
		{"MAIL", "mail.lan:25", reachPrivate},
		{"MAIL", "pop.example.com:110", reachPublic},
	}
	if !slices.Equal(got, want) {
		t.Errorf("crossings:\n got %v\nwant %v", got, want)
	}
}

// The proxy writes one warning line per crossing each time it loads the
// config: the level and reach are in the line.
func TestPlaintextWarnedAtLoad(t *testing.T) {
	e := newTestEnv(t)
	e.withPlaintext(t)
	for range 3 { // once per load, not per request
		e.call("GET", "http://"+lanHost+"/echo", map[string]string{"Authorization": "Bearer " + lanPH}, "")
	}
	var hits []map[string]any
	for l := range strings.SplitSeq(e.logBuf.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["secret"] == "LAN_KEY" && m["level"] == "WARN" {
			hits = append(hits, m)
		}
	}
	if len(hits) != 1 || hits[0]["level"] != "WARN" || hits[0]["reach"] != "public" || hits[0]["host"] != lanHost+":80" {
		t.Errorf("load warnings for LAN_KEY: %v", hits)
	}
}

// A mail relay warns at start about its own accounts' crossings only.
func TestPlaintextWarnedByRelay(t *testing.T) {
	c := &Config{Secrets: []Secret{
		{Name: "A", SMTP: &SMTP{Server: "mail.lan:25", TLS: "off"}, IMAP: &Mailbox{Server: "mail.example.com:143", TLS: "off"}},
		{Name: "B", SMTP: &SMTP{Server: "other.example.com:25", TLS: "off"}},
	}}
	var buf bytes.Buffer
	var rw relayWarned
	rw.warn(&buf, c, "imap", []*Secret{&c.Secrets[0]})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	var m map[string]any
	if len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &m) != nil || m["level"] != "WARN" || m["secret"] != "A" || m["reach"] != "public" {
		t.Errorf("imap-relay's warnings: %q", buf.String())
	}
}

// doctor shows each crossing and each config loosening as a ⚠️ (a
// public host's marked PUBLIC); none changes its verdict.
func TestDoctorPlaintextWarnings(t *testing.T) {
	c := &Config{Secrets: []Secret{
		{Name: "NAS", Hosts: []string{"nas.lan:80"}, DangerouslyAllowPlaintext: true},
		{Name: "PUB", Database: &Database{Protocol: dbRedis, Address: "redis.example.com:6379", TLS: "off"}},
		{Name: "LOCAL", Database: &Database{Protocol: dbRedis, Address: "127.0.0.1:6379", TLS: "off"}},
		{Name: "MD5", Database: &Database{Protocol: dbPostgres, Address: "db.example.com:5432", TLS: "verify", AllowMD5: true}},
		{Name: "CLEAR", Database: &Database{Protocol: dbMySQL, Address: "db.example.com:3306", TLS: "verify", AllowCleartext: true}},
	}}
	var buf bytes.Buffer
	r := &report{w: &buf}
	plaintextChecks(r, c)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if r.bad != 0 || len(lines) != 4 {
		t.Fatalf("bad=%d, lines:\n%s", r.bad, buf.String())
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "⚠️ ") {
			t.Errorf("not a warning: %s", l)
		}
	}
	for name, public := range map[string]bool{"NAS": false, "PUB": true} {
		l := lineWith(lines, name+" crosses")
		if l == "" || strings.Contains(l, "PUBLIC") != public {
			t.Errorf("%s: %q, want PUBLIC marked: %v", name, l, public)
		}
	}
	if lineWith(lines, "LOCAL") != "" || lineWith(lines, "MD5") == "" || lineWith(lines, "CLEAR") == "" {
		t.Errorf("lines:\n%s", buf.String())
	}
}

func lineWith(lines []string, s string) string {
	for _, l := range lines {
		if strings.Contains(l, s) {
			return l
		}
	}
	return ""
}

// Doctor warns where an HTTP secret's key does nothing (only 443
// bindings, or a kind that needs TLS) or covers more than one binding;
// a secret whose key does its job on one plain binding gets only its
// crossing line.
func TestDoctorPlaintextKeyScope(t *testing.T) {
	c := &Config{Secrets: []Secret{
		{Name: "ONE", Hosts: []string{"nas.lan:80"}, DangerouslyAllowPlaintext: true},
		{Name: "INERT443", Hosts: []string{"api.example.com:443"}, DangerouslyAllowPlaintext: true},
		{Name: "INERTCERT", Hosts: []string{"nas.lan:80"}, ClientCert: "x.pem", DangerouslyAllowPlaintext: true},
		{Name: "WIDE", Hosts: []string{"nas.lan:80", "api.example.com:8443"}, DangerouslyAllowPlaintext: true},
	}}
	var buf bytes.Buffer
	r := &report{w: &buf}
	plaintextChecks(r, c)
	count := func(name string) int {
		n := 0
		for l := range strings.SplitSeq(buf.String(), "\n") {
			if strings.HasPrefix(l, "⚠️ "+name+":") {
				n++
			}
		}
		return n
	}
	if r.bad != 0 || count("ONE") != 0 || count("INERT443") != 1 || count("INERTCERT") != 1 || count("WIDE") != 1 {
		t.Errorf("bad=%d, lines:\n%s", r.bad, buf.String())
	}
}

// plainTokenRisks lists where an opted-in secret takes its next value
// from a plain http answer: a rotating secret's bindings off 443, an
// issued_by endpoint off 443. Loopback, 443 and secrets without the key
// take none.
func TestPlainTokenRisks(t *testing.T) {
	c := &Config{Secrets: []Secret{
		{Name: "RT", Hosts: []string{"nas.lan:80", "api.example.com:443", "127.0.0.1:8080"}, Rotate: []string{"/refresh_token"}, DangerouslyAllowPlaintext: true},
		{Name: "RT_TLS", Hosts: []string{"nas.lan:80"}, Rotate: []string{"/refresh_token"}},
		{Name: "MADE", Hosts: []string{"keys.example.com:8080"}, DangerouslyAllowPlaintext: true, IssuedBy: &IssuedBy{URL: "https://keys.example.com:8080/v1/keys", JSON: []string{"/key"}, Store: true}},
		{Name: "MADE443", Hosts: []string{"nas.lan:80"}, DangerouslyAllowPlaintext: true, IssuedBy: &IssuedBy{URL: "https://api.example.com/v1/keys", JSON: []string{"/key"}, Store: true}},
		{Name: "MADE_TLS", Hosts: []string{"nas.lan:80"}, IssuedBy: &IssuedBy{URL: "https://nas.lan:80/v1/keys", JSON: []string{"/key"}, Store: true}},
		// Off 443, but no opted-in secret is bound there: no plain
		// request ever reaches it.
		{Name: "MADE_UNREACHED", Hosts: []string{"api.example.com:443"}, DangerouslyAllowPlaintext: true, IssuedBy: &IssuedBy{URL: "https://keys.example.com:8443/v1/keys", JSON: []string{"/key"}, Store: true}},
	}}
	type key struct {
		secret, host string
		r            reach
	}
	var got []key
	for _, tr := range c.plainTokenRisks() {
		got = append(got, key{tr.secret, tr.host, tr.reach})
	}
	want := []key{{"RT", "nas.lan:80", reachPrivate}, {"MADE", "keys.example.com:8080", reachPublic}}
	if !slices.Equal(got, want) {
		t.Errorf("risks:\n got %v\nwant %v", got, want)
	}
}

// doctor shows each place a forged plain answer would be stored as a
// ⚠️ (PUBLIC marked), and no longer says the key does nothing for a
// rotating secret.
func TestDoctorPlainTokenWarnings(t *testing.T) {
	c := &Config{Secrets: []Secret{
		{Name: "RT", Hosts: []string{"nas.lan:80"}, Rotate: []string{"/refresh_token"}, DangerouslyAllowPlaintext: true},
		{Name: "MADE", Hosts: []string{"keys.example.com:8080"}, DangerouslyAllowPlaintext: true, IssuedBy: &IssuedBy{URL: "https://keys.example.com:8080/v1/keys", JSON: []string{"/key"}, Store: true}},
		// Bound to 443 only, but its endpoint answers over plain http
		// (MADE's key reaches it): the key does something.
		{Name: "MADE443", Hosts: []string{"api.example.com:443"}, DangerouslyAllowPlaintext: true, IssuedBy: &IssuedBy{URL: "https://keys.example.com:8080/v2/keys", JSON: []string{"/key"}, Store: true}},
		// The same with a loopback endpoint (no risk line), reached by
		// LOCAL's key: still not "does nothing".
		{Name: "LOCAL", Hosts: []string{"127.0.0.1:8080"}, DangerouslyAllowPlaintext: true},
		{Name: "MADELOCAL", Hosts: []string{"api.example.com:443"}, DangerouslyAllowPlaintext: true, IssuedBy: &IssuedBy{URL: "https://127.0.0.1:8080/v1/keys", JSON: []string{"/key"}, Store: true}},
	}}
	var buf bytes.Buffer
	r := &report{w: &buf}
	plaintextChecks(r, c)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if r.bad != 0 {
		t.Fatalf("bad=%d", r.bad)
	}
	for name, public := range map[string]bool{"RT": false, "MADE": true, "MADE443": true} {
		l := lineWith(lines, name+" takes")
		if l == "" || !strings.HasPrefix(l, "⚠️ ") || strings.Contains(l, "PUBLIC") != public {
			t.Errorf("%s: %q, want a warning, PUBLIC marked: %v", name, l, public)
		}
	}
	if lineWith(lines, "does nothing") != "" {
		t.Errorf("doctor says the key does nothing:\n%s", buf.String())
	}
}

// A plain answer from loopback is taken without the warning line, as
// load and doctor skip loopback: nobody else is on that path.
func TestPlainTakenLoopbackQuiet(t *testing.T) {
	for host, want := range map[string]bool{"127.0.0.1": false, "localhost": false, "nas.lan": true} {
		if rr := rulesFor(&Config{}, nil, nil, nil, false, false, "", "POST", host, "80", "/token"); rr.plain != want {
			t.Errorf("%s: plain %v, want %v", host, rr.plain, want)
		}
	}
	if rr := rulesFor(&Config{}, nil, nil, nil, false, true, "", "POST", "nas.lan", "443", "/token"); rr.plain {
		t.Error("an https answer counts as plain")
	}
}

// The proxy writes one warning line per such place each time it loads
// the config.
func TestPlainTokenWarnedAtLoad(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "LAN_RT", lanReal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LAN_RT", Placeholder: lanPH, Hosts: []string{lanHost + ":80"}, Form: []string{"refresh_token"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}, DangerouslyAllowPlaintext: true})
	})
	n := 0
	for l := range strings.SplitSeq(e.logBuf.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["level"] == "WARN" && m["secret"] == "LAN_RT" && m["host"] == lanHost+":80" &&
			strings.Contains(fmt.Sprint(m["msg"]), "LAN_RT takes") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d load warnings for LAN_RT's plain refresh, want 1:\n%s", n, e.logBuf.String())
	}
}

// A login that sends only a proof (Postgres and MySQL without
// allow_cleartext, MongoDB, Kafka SCRAM) is warned as its traffic
// crossing, not its password; the rest as the password.
func TestProofOnly(t *testing.T) {
	for _, tc := range []struct {
		d    Database
		want bool
	}{
		{Database{Protocol: dbPostgres}, true},
		{Database{Protocol: dbPostgres, AllowCleartext: true}, false},
		{Database{Protocol: dbMySQL}, true},
		{Database{Protocol: dbMongo}, true},
		{Database{Protocol: dbKafka, Mechanism: "SCRAM-SHA-512"}, true},
		{Database{Protocol: dbKafka, Mechanism: "PLAIN"}, false},
		{Database{Protocol: dbRedis}, false},
		{Database{Protocol: dbLDAP}, false},
	} {
		if got := proofOnly(&Secret{Database: &tc.d}); got != tc.want {
			t.Errorf("%+v: proofOnly %v, want %v", tc.d, got, tc.want)
		}
	}
}

// A broker relay goes plain only where validateBrokerTLS allowed it:
// a proof-only login, a loopback server, or tls off with the key.
func TestBrokerPlainOK(t *testing.T) {
	for _, tc := range []struct {
		d    Database
		addr string
		key  bool
		want bool
	}{
		{Database{Protocol: dbAMQP, TLS: "off"}, "rabbit.example.com:5672", false, false},
		{Database{Protocol: dbAMQP, TLS: "off"}, "rabbit.example.com:5672", true, true},
		{Database{Protocol: dbAMQP, TLS: "verify"}, "rabbit.example.com:5672", true, false},
		{Database{Protocol: dbMQTT, TLS: "off"}, "127.0.0.1:1883", false, true},
		{Database{Protocol: dbMQTT, TLS: "off"}, "localhost:1883", false, true},
		{Database{Protocol: dbKafka, Mechanism: "PLAIN", TLS: "off"}, "kafka.lan:9092", false, false},
		{Database{Protocol: dbKafka, Mechanism: "SCRAM-SHA-256", TLS: "off"}, "kafka.lan:9092", false, true},
	} {
		ss := &dbSession{s: &Secret{DangerouslyAllowPlaintext: tc.key}, db: &tc.d, addr: tc.addr}
		if got := ss.brokerPlainOK(); got != tc.want {
			t.Errorf("%s %s key=%v: %v, want %v", tc.d.Protocol, tc.addr, tc.key, got, tc.want)
		}
	}
}

// A mail relay re-reads its config at each sign-in: a change in its
// accounts' crossings warns again (the whole new set), an unchanged
// set doesn't repeat, and none is warned before its log is open.
func TestPlaintextWarnedByRelayOnReload(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	write := func(secrets ...Secret) {
		t.Helper()
		var grants []string
		for _, s := range secrets {
			grants = append(grants, s.Name)
		}
		b, err := json.Marshal(Config{Store: "dir:" + dir, Secrets: secrets, Sandboxes: []Sandbox{{Name: "bot", Secrets: grants}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	safe := Secret{Name: "A", SMTP: &SMTP{Server: "mail.example.com:465", User: "bot@rig.invalid", From: []string{"bot@rig.invalid"}}, IMAP: &Mailbox{Server: "mail.example.com:993", User: "bot"}}
	plain := Secret{Name: "A", DangerouslyAllowPlaintext: true, SMTP: &SMTP{Server: "mail.example.com:25", User: "bot@rig.invalid", From: []string{"bot@rig.invalid"}, TLS: "off"}, IMAP: &Mailbox{Server: "mail.example.com:143", User: "bot", TLS: "off"}}
	other := Secret{Name: "B", DangerouslyAllowPlaintext: true, SMTP: &SMTP{Server: "mail.lan:25", User: "bot@rig.invalid", From: []string{"bot@rig.invalid"}, TLS: "off"}, IMAP: &Mailbox{Server: "mail.lan:143", User: "bot", TLS: "off"}}
	warned := func(buf *bytes.Buffer) []string {
		var out []string
		for l := range strings.SplitSeq(buf.String(), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) == nil && m["level"] == "WARN" {
				out = append(out, fmt.Sprint(m["secret"], " ", m["host"]))
			}
		}
		buf.Reset()
		return out
	}
	smtp := &smtpRelay{cfgPath: cfgPath, sandbox: "bot"}
	imap := &readRelay{proto: imapProto, cfgPath: cfgPath, sandbox: "bot"}
	for _, r := range []struct {
		what     string
		accounts func() error
		logW     *io.Writer
	}{
		{"smtp", func() error { _, _, err := smtp.accounts(); return err }, &smtp.logW},
		{"imap", func() error { _, _, err := imap.accounts(); return err }, &imap.logW},
	} {
		host := func(s Secret) string {
			if r.what == "smtp" {
				return s.SMTP.Server
			}
			return s.IMAP.Server
		}
		write(plain)
		if err := r.accounts(); err != nil { // before the log is open
			t.Fatal(err)
		}
		var buf bytes.Buffer
		*r.logW = &buf
		steps := []struct {
			secrets []Secret
			want    []string
		}{
			{[]Secret{plain}, []string{"A " + host(plain)}},
			{[]Secret{plain}, nil},
			{[]Secret{plain, other}, []string{"A " + host(plain), "B " + host(other)}},
			{[]Secret{safe, other}, []string{"B " + host(other)}},
			{[]Secret{safe}, nil},
			{[]Secret{safe}, nil},
			{[]Secret{plain}, []string{"A " + host(plain)}},
		}
		for i, st := range steps {
			write(st.secrets...)
			if err := r.accounts(); err != nil {
				t.Fatal(err)
			}
			if got := warned(&buf); !slices.Equal(got, st.want) {
				t.Errorf("%s step %d: warned %q, want %q", r.what, i, got, st.want)
			}
		}
	}
}
