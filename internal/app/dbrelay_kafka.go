package app

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/luizomf/secret-proxy/internal/hostname"
)

// The Kafka relay. A Kafka client bootstraps from one broker, then
// connects to each broker the cluster's metadata names, so the relay
// fronts every broker of the binding with a socket (and on the host a
// port) of its own: address first, then brokers. Each socket dials only
// its own broker, the one the config names, and logs in there with SASL
// (the binding's mechanism, never negotiated: PLAIN, or SCRAM-SHA-256/512
// checking the broker's proof), TLS first unless tls is off. The relay
// never dials an address it read off the wire, so a broker (or anyone
// answering in its place) that advertises another address gets the
// client sent nowhere the stored password goes.
//
// After the login the relay reads every request and response:
//
//   - Requests go through an allowlist of API keys, each up to the newest
//     version the relay has read the schema of (kafkaAPIs). Anything else
//     closes the connection: the APIs that mint or change credentials
//     (delegation tokens, SCRAM credentials), the brokers' and
//     controllers' own, and the versions whose responses name a broker
//     the relay doesn't rewrite (Fetch from v16, DescribeQuorum from v2,
//     share groups). The ApiVersions answer is cut down to the same list,
//     so clients ask only for what passes.
//   - A client's own SASL (SaslHandshake and SaslAuthenticate before its
//     first request) is answered by the relay: PLAIN with any password
//     is accepted, the connection being logged in already; SCRAM is
//     declined, as it would need the client's password.
//   - Responses that name brokers (Metadata, FindCoordinator,
//     DescribeCluster, and Produce's NodeEndpoints) have each address
//     rewritten to the loopback port that fronts it. An address the
//     binding doesn't list becomes kafkaUnrelayed, and the proxy's log
//     says to add it to brokers.
//
// Responses carry only a correlation id, so the relay keeps the
// requests in flight in order (a Produce with acks=0 gets no answer)
// and its own answers among them.

const (
	dbKafka = "kafka"

	kafkaMaxBrokers  = 64
	kafkaMaxInflight = 1024
	kafkaMaxRequest  = 256 << 20 // the broker caps it lower (socket.request.max.bytes)
	kafkaMaxResponse = 1 << 30
	kafkaMaxRewrite  = 64 << 20 // a response the relay rewrites, held whole
	kafkaMaxLogin    = 1 << 20  // a response during the relay's login
	kafkaMaxSmall    = 64 << 10 // a request the relay reads whole (SASL, a Produce's head)

	kafkaUnrelayed = "unrelayed-broker.secret-proxy.invalid"
)

// API keys the relay reads or answers itself.
const (
	kafkaProduce          = 0
	kafkaMetadata         = 3
	kafkaFindCoordinator  = 10
	kafkaSaslHandshake    = 17
	kafkaAPIVersions      = 18
	kafkaSaslAuthenticate = 36
	kafkaDescribeCluster  = 60
)

// Error codes the relay writes or reads.
const (
	kafkaUnsupportedVersion   = 35
	kafkaUnsupportedMechanism = 33
	kafkaAuthFailed           = 58
)

// kafkaAPIs is the allowlist: each API key a client may send, and the
// versions the relay takes (Kafka trunk's schemas, December 2026): from
// the oldest a 4.x broker still takes (the relay reads Produce's acks
// where v3+ puts it) to the newest that is stable (never one Kafka marks
// latestVersionUnstable) and whose response the relay has read. A
// response naming broker addresses is rewritten (kafkaRewrites) or its
// version capped below the field.
var kafkaAPIs = map[int16]kafkaRange{
	kafkaProduce:          {3, 13}, // NodeEndpoints (v10+) rewritten; v14 unstable
	1:                     {4, 15}, // Fetch: v16 adds NodeEndpoints
	2:                     {1, 11}, // ListOffsets
	kafkaMetadata:         {0, 13},
	8:                     {2, 10}, // OffsetCommit
	9:                     {1, 10}, // OffsetFetch
	kafkaFindCoordinator:  {0, 6},
	11:                    {0, 9}, // JoinGroup
	12:                    {0, 4}, // Heartbeat
	13:                    {0, 5}, // LeaveGroup
	14:                    {0, 5}, // SyncGroup
	15:                    {0, 6}, // DescribeGroups
	16:                    {0, 6}, // ListGroups
	kafkaSaslHandshake:    {0, 1}, // answered by the relay, v1 only; librdkafka wants v0 listed to use SASL at all
	kafkaAPIVersions:      {0, 5}, // v6 unstable
	19:                    {2, 7}, // CreateTopics
	20:                    {1, 6}, // DeleteTopics
	21:                    {0, 2}, // DeleteRecords
	22:                    {0, 5}, // InitProducerId: v6 unstable
	23:                    {2, 4}, // OffsetForLeaderEpoch
	24:                    {0, 5}, // AddPartitionsToTxn
	25:                    {0, 4}, // AddOffsetsToTxn
	26:                    {0, 5}, // EndTxn
	28:                    {0, 6}, // TxnOffsetCommit
	29:                    {1, 3}, // DescribeAcls: v4 unstable
	30:                    {1, 3}, // CreateAcls: v4 unstable
	31:                    {1, 3}, // DeleteAcls: v4 unstable
	32:                    {1, 4}, // DescribeConfigs
	33:                    {0, 2}, // AlterConfigs
	34:                    {1, 2}, // AlterReplicaLogDirs
	35:                    {1, 5}, // DescribeLogDirs
	kafkaSaslAuthenticate: {0, 2}, // answered by the relay; v3 unstable
	37:                    {0, 3}, // CreatePartitions
	42:                    {0, 3}, // DeleteGroups
	43:                    {0, 2}, // ElectLeaders
	44:                    {0, 1}, // IncrementalAlterConfigs
	45:                    {0, 1}, // AlterPartitionReassignments
	46:                    {0, 0}, // ListPartitionReassignments
	47:                    {0, 0}, // OffsetDelete: v1 unstable
	48:                    {0, 1}, // DescribeClientQuotas
	49:                    {0, 1}, // AlterClientQuotas
	55:                    {0, 1}, // DescribeQuorum: v2 adds the controllers' listeners
	57:                    {0, 2}, // UpdateFeatures
	kafkaDescribeCluster:  {0, 2},
	61:                    {0, 0}, // DescribeProducers
	65:                    {0, 0}, // DescribeTransactions
	66:                    {0, 2}, // ListTransactions
	68:                    {0, 1}, // ConsumerGroupHeartbeat
	69:                    {0, 1}, // ConsumerGroupDescribe
	71:                    {0, 0}, // GetTelemetrySubscriptions: v1 unstable
	72:                    {0, 0}, // PushTelemetry: v1 unstable
	74:                    {0, 1}, // ListConfigResources
	75:                    {0, 0}, // DescribeTopicPartitions
	88:                    {0, 1}, // StreamsGroupHeartbeat: its endpoints are the application's, not brokers
	89:                    {0, 1}, // StreamsGroupDescribe
}

// kafkaRange is the versions of an API the relay takes, lo to hi.
type kafkaRange struct{ lo, hi int16 }

// kafkaTakes reports whether the relay takes version v of key.
func kafkaTakes(key, v int16) bool {
	r, ok := kafkaAPIs[key]
	return ok && r.lo <= v && v <= r.hi
}

// kafkaFlexible is the first version of each rewritten API that uses
// compact fields and tagged fields (and the v1 response header).
var kafkaFlexible = map[int16]int16{
	kafkaProduce: 9, kafkaMetadata: 9, kafkaFindCoordinator: 3, kafkaDescribeCluster: 0, kafkaAPIVersions: 3,
}

// kafkaMechanisms are the SASL mechanisms the relay logs in with.
var kafkaMechanisms = []string{"PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512"}

// validateBroker checks the fields only kafka has (brokers, mechanism).
func validateBroker(d *Database) error {
	if d.Protocol != dbKafka {
		if len(d.Brokers) > 0 {
			return errors.New("database.brokers is for kafka")
		}
		if d.Mechanism != "" {
			return errors.New("database.mechanism is for kafka")
		}
		return nil
	}
	d.Mechanism = strings.ToUpper(d.Mechanism)
	switch d.Mechanism {
	case "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512":
	default:
		return fmt.Errorf("database.mechanism: the SASL mechanism the user logs in with: %s", strings.Join(kafkaMechanisms, ", "))
	}
	if len(d.Brokers) > kafkaMaxBrokers {
		return fmt.Errorf("database.brokers: at most %d", kafkaMaxBrokers)
	}
	seen := map[string]bool{d.Address: true}
	for i, b := range d.Brokers {
		host, port, err := net.SplitHostPort(b)
		if err != nil || !validPort(port) {
			return fmt.Errorf("database.brokers: %q is not host:port", b)
		}
		host = hostname.Norm(host)
		if !hostname.Valid(host) || strings.Contains(host, "*") {
			return fmt.Errorf("database.brokers: %q: a host name or address, and its port", b)
		}
		d.Brokers[i] = net.JoinHostPort(host, port)
		if seen[d.Brokers[i]] {
			return fmt.Errorf("database.brokers: %s is listed twice (address counts as one)", d.Brokers[i])
		}
		seen[d.Brokers[i]] = true
	}
	_, p, _ := net.SplitHostPort(d.Address)
	if base, _ := strconv.Atoi(p); base+len(d.Brokers) > 65535 {
		return errors.New("database.brokers: a sandbox's sockets take the ports from address's on, one per broker; that runs past 65535")
	}
	if d.Listen != "" {
		_, lp, _ := net.SplitHostPort(d.Listen)
		if base, _ := strconv.Atoi(lp); base+len(d.Brokers) > 65535 {
			return errors.New("database.listen: the brokers take the ports after listen's, which run past 65535")
		}
	}
	return nil
}

// cleartextLogin names what carries a broker binding's password itself
// (not a proof of it, as SCRAM sends): "" for none.
func cleartextLogin(d *Database) string {
	switch {
	case d.Protocol == dbAMQP:
		return "AMQP's PLAIN and AMQPLAIN"
	case d.Protocol == dbMQTT:
		return "MQTT's CONNECT"
	case d.Protocol == dbKafka && d.Mechanism == "PLAIN":
		return "Kafka's PLAIN"
	}
	return ""
}

// validateBrokerTLS refuses tls off where the login carries the password
// itself, but to a loopback address or for a secret with
// dangerously_allow_plaintext (plain; validateBroker has normalised
// Mechanism by then).
func validateBrokerTLS(d *Database, plain bool) error {
	what := cleartextLogin(d)
	if what == "" || d.TLS != "off" || plain {
		return nil
	}
	for _, a := range append([]string{d.Address}, d.Brokers...) {
		h, _, _ := net.SplitHostPort(a)
		if ip := net.ParseIP(h); h != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf(`database.tls "off": the password itself rides in %s, so it would cross to %s in clear: give the broker TLS and use tls "verify" (server_ca names a private CA); tls off is only for a loopback address`, what, a)
		}
	}
	return nil
}

// kafkaPort is the loopback port a client reaches broker i of d on:
// after listen's on the host, after address's in a sandbox (where
// `secret-proxy bridge` serves kafka-PORT.sock on that port).
func kafkaPort(d *Database, i int, host bool) int {
	addr := d.Address
	if host {
		addr = d.Listen
	}
	_, p, _ := net.SplitHostPort(addr)
	base, _ := strconv.Atoi(p)
	return base + i
}

// validateKafkaGrants refuses Kafka grants in one sandbox whose brokers
// take the same loopback port there (address's port + i): bridge serves
// each broker on its port, so only one of them could listen.
func (c *Config) validateKafkaGrants(sb *Sandbox) error {
	taken := map[int]string{}
	for _, g := range sb.Secrets {
		v, name := grantParts(g)
		s := c.secret(name)
		if s == nil || s.Database == nil || s.Database.Protocol != dbKafka {
			continue
		}
		for i := range 1 + len(s.Database.Brokers) {
			p := kafkaPort(s.Database, i, false)
			if o, ok := taken[p]; ok {
				return fmt.Errorf("sandbox %s: kafka grants %s and %s both put a broker on loopback port %d there (address's port + its place in brokers): grant them to separate sandboxes", sb.Name, o, v, p)
			}
			taken[p] = v
		}
	}
	return nil
}

// kafkaSocketName is broker i's socket in a sandbox: kafka-PORT.sock.
func kafkaSocketName(d *Database, i int) string {
	return "kafka-" + strconv.Itoa(kafkaPort(d, i, false)) + ".sock"
}

// kafkaState is one connection's: the requests in flight (and the
// relay's own answers, in their turn) and how far the client's own SASL
// got.
type kafkaState struct {
	inflight chan kafkaPending
	quit     chan struct{} // kafkaDown returned: nobody reads inflight
	sasl     int           // kafkaSASL*
}

const (
	kafkaSASLNone      = iota // nothing yet: the client may start SASL
	kafkaSASLHandshake        // PLAIN accepted: SaslAuthenticate next
	kafkaSASLDone             // a request went on: no more SASL
)

// kafkaPending is one answer the client is owed: the server's to a
// request (corr, key, ver), or local, the relay's own.
type kafkaPending struct {
	corr     int32
	key, ver int16
	local    []byte
}

func kafkaLogin(ss *dbSession, password string) (net.Conn, *bufio.Reader, error) {
	ss.state = &kafkaState{inflight: make(chan kafkaPending, kafkaMaxInflight), quit: make(chan struct{})}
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
	ur := bufio.NewReader(up)
	k := &kafkaConv{w: up, r: ur}
	mech := ss.db.Mechanism
	hs := kafkaStr(nil, mech, false)
	body, err := k.call(kafkaSaslHandshake, 1, hs)
	if err != nil {
		return nil, nil, err
	}
	kr := &kread{b: body}
	code := kr.i16()
	var offered []string
	for n := kr.arrayLen(false); n > 0 && !kr.bad; n-- {
		m := kr.str(false)
		offered = append(offered, string(m))
	}
	if kr.bad {
		return nil, nil, failDB("malformed SaslHandshake response", nil)
	}
	if code != 0 {
		return nil, nil, &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the broker doesn't enable the binding's mechanism",
			tell: fmt.Sprintf("secret-proxy: the broker doesn't enable %s; it enables %s (database.mechanism)", mech, clip(strings.Join(offered, ", "))),
			err:  fmt.Errorf("error %d; it enables %s", code, clip(strings.Join(offered, ", "))),
		}
	}
	switch mech {
	case "PLAIN":
		if _, err := k.authenticate([]byte("\x00" + ss.db.User + "\x00" + password)); err != nil {
			return nil, nil, err
		}
	default:
		h := sha256.New
		if mech == "SCRAM-SHA-512" {
			h = sha512.New
		}
		pw, err := asciiPassword(password)
		if err != nil {
			return nil, nil, failDB("password not supported", err)
		}
		sc := newSCRAM(func() hash.Hash { return h() }, ss.db.User, pw, nil)
		serverFirst, err := k.authenticate([]byte(sc.clientFirst()))
		if err != nil {
			return nil, nil, err
		}
		final, err := sc.clientFinal(string(serverFirst))
		if err != nil {
			return nil, nil, failDB("SCRAM failed", err)
		}
		serverFinal, err := k.authenticate([]byte(final))
		if err != nil {
			return nil, nil, err
		}
		if err := sc.verify(string(serverFinal)); err != nil {
			return nil, nil, failDB("SCRAM failed", err)
		}
	}
	ok = true
	return up, ur, nil
}

// kafkaConv is the relay's own requests during its login.
type kafkaConv struct {
	w    io.Writer
	r    *bufio.Reader
	corr int32
}

// call sends a request (header v1, which every version the relay sends
// takes) and returns its response's body.
func (k *kafkaConv) call(key, ver int16, body []byte) ([]byte, error) {
	k.corr++
	h := appendI16(nil, key)
	h = appendI16(h, ver)
	h = appendI32(h, k.corr)
	h = kafkaStr(h, "secret-proxy", false)
	msg := appendLen32(nil, len(h)+len(body))
	if _, err := k.w.Write(append(append(msg, h...), body...)); err != nil {
		return nil, failDB("server went away", err)
	}
	var sz [8]byte
	if _, err := io.ReadFull(k.r, sz[:]); err != nil {
		return nil, failDB("server went away during login", err)
	}
	n := binary.BigEndian.Uint32(sz[:4])
	if n < 4 || n > kafkaMaxLogin || getI32(sz[4:]) != k.corr {
		return nil, failDB("malformed response during login", nil)
	}
	resp := make([]byte, n-4)
	if _, err := io.ReadFull(k.r, resp); err != nil {
		return nil, failDB("server went away during login", err)
	}
	return resp, nil
}

// authenticate sends one SaslAuthenticate (v1) and returns the broker's
// auth bytes; a refusal is the server's, its message passed on.
func (k *kafkaConv) authenticate(b []byte) ([]byte, error) {
	body, err := k.call(kafkaSaslAuthenticate, 1, append(appendLen32(nil, len(b)), b...))
	if err != nil {
		return nil, err
	}
	kr := &kread{b: body}
	code := kr.i16()
	msg := kr.str(false)
	auth := kr.bytes32()
	kr.i64() // session lifetime: the broker drops the connection at its end
	if kr.bad {
		return nil, failDB("malformed SaslAuthenticate response", nil)
	}
	if code != 0 {
		return nil, &dbError{
			verdict: verdictFailed, status: http.StatusBadGateway, reason: "the server refused the login",
			tell: "secret-proxy: the broker refused the login: " + clip(string(msg)),
			err:  fmt.Errorf("error %d: %s", code, clip(string(msg))), raw: msg,
		}
	}
	return auth, nil
}

// ---- the session ----

var (
	errKafkaFrame  = refuseDB("malformed Kafka request", "")
	errKafkaSASL   = refuseDB("Kafka SASL after the session started (or SaslHandshake v0)", "")
	errKafkaDesync = failDB("a Kafka response out of order", nil)
)

// kafkaPipe reads the client's requests: the allowlist, the client's own
// SASL, and which answers to expect.
func kafkaPipe(ss *dbSession, w io.Writer, r *bufio.Reader) error {
	st, ok := ss.state.(*kafkaState)
	if !ok {
		return failDB("kafka relay: no session state", nil)
	}
	defer close(st.inflight)
	bw := bufio.NewWriterSize(w, 64<<10)
	defer bw.Flush()
	var h [12]byte
	for {
		if r.Buffered() == 0 {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
		if _, err := io.ReadFull(r, h[:4]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		size := int64(getI32(h[:4]))
		if size < 8 || size > kafkaMaxRequest {
			return errKafkaFrame
		}
		if _, err := io.ReadFull(r, h[4:12]); err != nil {
			return errKafkaFrame
		}
		if err := st.request(bw, r, &h, size-8); err != nil {
			return err
		}
	}
}

// request handles one client request, its header in h and rest bytes
// of it left on r: answered here, refused, or sent on.
func (st *kafkaState) request(bw *bufio.Writer, r *bufio.Reader, h *[12]byte, rest int64) error {
	key, ver, corr := getI16(h[4:]), getI16(h[6:]), getI32(h[8:])
	if local, err := st.answer(r, key, ver, corr, rest); err != nil {
		return err
	} else if local != nil {
		st.owe(bw, kafkaPending{local: local})
		return nil
	}
	if !kafkaTakes(key, ver) {
		return refuseDB(fmt.Sprintf("Kafka API %d v%d isn't relayed", key, ver), "")
	}
	if key != kafkaAPIVersions {
		st.sasl = kafkaSASLDone
	}
	_, _ = bw.Write(h[:]) // a bufio error sticks: Flush returns it
	answered := true
	if key == kafkaProduce {
		head, acks, err := kafkaProduceHead(r, ver, rest)
		if err != nil {
			return err
		}
		_, _ = bw.Write(head)
		rest -= int64(len(head))
		answered = acks != 0
	}
	if answered {
		st.owe(bw, kafkaPending{corr: corr, key: key, ver: ver})
	}
	_, err := io.CopyN(bw, r, rest)
	return err
}

// owe queues an answer the client is due, in order; when the queue is
// full, what's buffered goes to the broker first, so its answers drain it.
func (st *kafkaState) owe(bw *bufio.Writer, p kafkaPending) {
	select {
	case st.inflight <- p:
	default:
		_ = bw.Flush()
		select {
		case st.inflight <- p:
		case <-st.quit:
		}
	}
}

// answer is the relay's own response to a request it answers itself (an
// ApiVersions newer than it reads, the client's SASL), the request read
// off r; nil for a request that goes to the broker.
func (st *kafkaState) answer(r *bufio.Reader, key, ver int16, corr int32, rest int64) ([]byte, error) {
	switch {
	case key == kafkaAPIVersions && ver > kafkaAPIs[kafkaAPIVersions].hi:
		// The broker's own answer would be in a version the relay can't
		// read: say which it can, as a broker does (v0).
		if _, err := io.CopyN(io.Discard, r, rest); err != nil {
			return nil, err
		}
		b := appendI16(nil, kafkaUnsupportedVersion)
		b = appendLen32(b, 1)
		b = appendI16(b, kafkaAPIVersions)
		b = appendI16(b, 0)
		b = appendI16(b, kafkaAPIs[kafkaAPIVersions].hi)
		return kafkaResponse(corr, false, b), nil
	case key == kafkaSaslHandshake:
		if st.sasl != kafkaSASLNone || ver != 1 || rest > kafkaMaxSmall {
			return nil, errKafkaSASL
		}
		body := make([]byte, rest)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		kr := &kread{b: body}
		kr.str(false) // client id
		mech := kr.str(false)
		if kr.bad {
			return nil, errKafkaFrame
		}
		code := int16(kafkaUnsupportedMechanism)
		if string(mech) == "PLAIN" {
			st.sasl, code = kafkaSASLHandshake, 0
		}
		b := appendI16(nil, code)
		b = appendLen32(b, 1)
		b = kafkaStr(b, "PLAIN", false)
		return kafkaResponse(corr, false, b), nil
	case key == kafkaSaslAuthenticate:
		if st.sasl != kafkaSASLHandshake || !kafkaTakes(kafkaSaslAuthenticate, ver) || rest > kafkaMaxSmall {
			return nil, errKafkaSASL
		}
		if _, err := io.CopyN(io.Discard, r, rest); err != nil {
			return nil, err
		}
		st.sasl = kafkaSASLDone
		return kafkaResponse(corr, ver >= 2, kafkaAuthOK(ver)), nil
	}
	return nil, nil
}

// kafkaAuthOK is a SaslAuthenticate success body for ver: no error, no
// message, no auth bytes, no session lifetime.
func kafkaAuthOK(ver int16) []byte {
	b := appendI16(nil, 0)
	if ver >= 2 {
		b = append(b, 0, 1)
	} else {
		b = append(b, 0xff, 0xff, 0, 0, 0, 0)
	}
	if ver >= 1 {
		b = binary.BigEndian.AppendUint64(b, 0)
	}
	if ver >= 2 {
		b = append(b, 0)
	}
	return b
}

// kafkaProduceHead reads a Produce request's head, up to and with its
// acks (a Produce with acks=0 gets no response): the rest of the request
// header (client id, and tagged fields from v9), then transactional_id.
func kafkaProduceHead(r *bufio.Reader, ver int16, rest int64) ([]byte, int16, error) {
	t := &kafkaTee{r: r, left: min(rest, kafkaMaxSmall)}
	flex := ver >= 9
	t.str(false) // client id: always the old encoding
	if flex {
		t.tags()
	}
	t.str(flex) // transactional_id (v3+: kafkaAPIs takes no older)
	acks := t.i16()
	if t.err != nil {
		return nil, 0, errKafkaFrame
	}
	return t.buf, acks, nil
}

// kafkaResponse frames a response: size, correlation id, header tags.
func kafkaResponse(corr int32, flex bool, body []byte) []byte {
	n := 4 + len(body)
	if flex {
		n++
	}
	b := appendLen32(nil, n)
	b = appendI32(b, corr)
	if flex {
		b = append(b, 0)
	}
	return append(b, body...)
}

// kafkaDown writes the client's answers in order: the server's (read
// and, for a response naming brokers, rewritten) and the relay's own.
func kafkaDown(ss *dbSession, w io.Writer, r *bufio.Reader) error {
	st, ok := ss.state.(*kafkaState)
	if !ok {
		return failDB("kafka relay: no session state", nil)
	}
	defer close(st.quit)
	bw := bufio.NewWriterSize(w, 64<<10)
	defer bw.Flush()
	for {
		var p kafkaPending
		var ok bool
		select {
		case p, ok = <-st.inflight:
		default:
			if err := bw.Flush(); err != nil {
				return err
			}
			p, ok = <-st.inflight
		}
		if !ok {
			return nil
		}
		if p.local != nil {
			_, _ = bw.Write(p.local) // a bufio error sticks: Flush returns it
			continue
		}
		if r.Buffered() < 8 {
			if err := bw.Flush(); err != nil {
				return err
			}
		}
		if err := ss.kafkaResponse(bw, r, p); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// kafkaResponse copies the server's answer to p, rewritten when its API
// names brokers.
func (ss *dbSession) kafkaResponse(bw *bufio.Writer, r *bufio.Reader, p kafkaPending) error {
	var h [8]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return err
	}
	size := int64(binary.BigEndian.Uint32(h[:4]))
	if size < 4 || size > kafkaMaxResponse || getI32(h[4:]) != p.corr {
		return errKafkaDesync
	}
	rw := kafkaRewrites[p.key]
	if rw == nil || p.key == kafkaProduce && p.ver < 10 {
		_, _ = bw.Write(h[:])
		_, err := io.CopyN(bw, r, size-4)
		return err
	}
	if size > kafkaMaxRewrite {
		return failDB("a Kafka response too large to rewrite", fmt.Errorf("API %d, %d bytes", p.key, size))
	}
	body := make([]byte, size-4)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	out, err := rw(ss, p.ver, body)
	if err != nil {
		return failDB("a malformed Kafka response", fmt.Errorf("API %d v%d: %w", p.key, p.ver, err))
	}
	_, _ = bw.Write(appendLen32(nil, len(out)+4))
	_, _ = bw.Write(h[4:])
	_, err = bw.Write(out)
	return err
}

// ---- rewrites ----

// kafkaRewrites rewrite a response body (after the correlation id, the
// header's tags included) for a version.
var kafkaRewrites = map[int16]func(ss *dbSession, ver int16, body []byte) ([]byte, error){
	kafkaAPIVersions:     kafkaRewriteAPIVersions,
	kafkaMetadata:        kafkaRewriteMetadata,
	kafkaFindCoordinator: kafkaRewriteFindCoordinator,
	kafkaDescribeCluster: kafkaRewriteDescribeCluster,
	kafkaProduce:         kafkaRewriteProduce,
}

var errKafkaMalformed = errors.New("malformed")

// kafkaLocal is where the client reaches the broker the server named:
// the loopback port of the socket that fronts it, or kafkaUnrelayed
// (logged) when the binding doesn't list it.
func (ss *dbSession) kafkaLocal(host []byte, port int32) (string, int32) {
	d := ss.db
	addr := net.JoinHostPort(hostname.Norm(string(host)), strconv.Itoa(int(port)))
	for i, a := range append([]string{d.Address}, d.Brokers...) {
		if a != addr {
			continue
		}
		if ss.key.sandbox == "" {
			h, _, _ := net.SplitHostPort(d.Listen)
			return h, kafkaWirePort(kafkaPort(d, i, true))
		}
		return "127.0.0.1", kafkaWirePort(kafkaPort(d, i, false))
	}
	ss.p.logLimited(slog.LevelWarn, "kafka relay: a broker the binding doesn't list", ss.s.Name, // the secret alone: addr is the wire's
		"sandbox", sandboxLabel(ss.key.sandbox), "secret", ss.s.Name, "broker", clip(addr),
		"fix", fmt.Sprintf("add %q to database.brokers of secret %s (clients can't reach it through the relay until then)", clip(addr), ss.s.Name))
	return kafkaUnrelayed, port
}

// kafkaBroker rewrites one broker entry's host and port; an empty host
// (no coordinator, say) stays as it is.
func (ss *dbSession) kafkaBroker(out []byte, kr *kread, flex bool) []byte {
	host := kr.str(flex)
	port := kr.i32()
	if kr.bad {
		return out
	}
	h, p := string(host), port
	if len(host) > 0 {
		h, p = ss.kafkaLocal(host, port)
	}
	out = kafkaStr(out, h, flex)
	return appendI32(out, p)
}

// kafkaRewriteAPIVersions cuts the broker's list down to the allowlist.
func kafkaRewriteAPIVersions(_ *dbSession, ver int16, body []byte) ([]byte, error) {
	kr := &kread{b: body}
	code := kr.i16()
	// An UNSUPPORTED_VERSION answer is written as v0.
	flex := ver >= kafkaFlexible[kafkaAPIVersions] && code != kafkaUnsupportedVersion
	out := append([]byte(nil), body[:kr.off]...)
	type entry struct {
		key, lo, hi int16
		tags        []byte
	}
	var keep []entry
	for n := kr.arrayLen(flex); n > 0 && !kr.bad; n-- {
		e := entry{key: kr.i16(), lo: kr.i16(), hi: kr.i16()}
		start := kr.off
		if flex {
			kr.tags()
		}
		e.tags = body[start:kr.off]
		if r, ok := kafkaAPIs[e.key]; ok {
			e.lo, e.hi = max(e.lo, r.lo), min(e.hi, r.hi)
			if e.lo <= e.hi {
				keep = append(keep, e)
			}
		}
	}
	if kr.bad {
		return nil, errKafkaMalformed
	}
	out = kafkaArrayLen(out, len(keep), flex)
	for _, e := range keep {
		out = appendI16(out, e.key)
		out = appendI16(out, e.lo)
		out = appendI16(out, e.hi)
		out = append(out, e.tags...)
	}
	return append(out, body[kr.off:]...), nil
}

// kafkaRewriteBrokers rewrites an array of broker entries at kr: node id,
// host, port, then fixed fields (rack, ...) copied by skip.
func (ss *dbSession) kafkaRewriteBrokers(out []byte, kr *kread, flex bool, skip func(*kread)) []byte {
	n := kr.arrayLen(flex)
	out = kafkaArrayLen(out, n, flex)
	for ; n > 0 && !kr.bad; n-- {
		out = appendI32(out, kr.i32()) // node id
		out = ss.kafkaBroker(out, kr, flex)
		start := kr.off
		skip(kr)
		if flex {
			kr.tags()
		}
		if kr.bad {
			break
		}
		out = append(out, kr.b[start:kr.off]...)
	}
	return out
}

func kafkaRewriteMetadata(ss *dbSession, ver int16, body []byte) ([]byte, error) {
	flex := ver >= kafkaFlexible[kafkaMetadata]
	kr := &kread{b: body}
	if flex {
		kr.tags()
	}
	if ver >= 3 {
		kr.i32() // throttle
	}
	out := append([]byte(nil), body[:kr.off]...)
	out = ss.kafkaRewriteBrokers(out, kr, flex, func(kr *kread) {
		if ver >= 1 {
			kr.str(flex) // rack
		}
	})
	if kr.bad {
		return nil, errKafkaMalformed
	}
	return append(out, body[kr.off:]...), nil
}

func kafkaRewriteDescribeCluster(ss *dbSession, ver int16, body []byte) ([]byte, error) {
	kr := &kread{b: body}
	kr.tags()
	kr.i32()      // throttle
	kr.i16()      // error
	kr.str(true)  // error message
	if ver >= 1 { // endpoint type
		kr.take(1)
	}
	kr.str(true) // cluster id
	kr.i32()     // controller id
	out := append([]byte(nil), body[:kr.off]...)
	out = ss.kafkaRewriteBrokers(out, kr, true, func(kr *kread) {
		kr.str(true) // rack
		if ver >= 2 {
			kr.take(1) // is fenced
		}
	})
	if kr.bad {
		return nil, errKafkaMalformed
	}
	return append(out, body[kr.off:]...), nil
}

func kafkaRewriteFindCoordinator(ss *dbSession, ver int16, body []byte) ([]byte, error) {
	flex := ver >= kafkaFlexible[kafkaFindCoordinator]
	kr := &kread{b: body}
	if flex {
		kr.tags()
	}
	if ver >= 1 {
		kr.i32() // throttle
	}
	if ver < 4 {
		kr.i16() // error
		if ver >= 1 {
			kr.str(flex) // error message
		}
		kr.i32() // node id
		out := append([]byte(nil), body[:kr.off]...)
		out = ss.kafkaBroker(out, kr, flex)
		if kr.bad {
			return nil, errKafkaMalformed
		}
		return append(out, body[kr.off:]...), nil
	}
	out := append([]byte(nil), body[:kr.off]...)
	n := kr.arrayLen(true)
	out = kafkaArrayLen(out, n, true)
	for ; n > 0 && !kr.bad; n-- {
		start := kr.off
		kr.str(true) // key
		kr.i32()     // node id
		out = append(out, body[start:kr.off]...)
		out = ss.kafkaBroker(out, kr, true)
		start = kr.off
		kr.i16()     // error
		kr.str(true) // error message
		kr.tags()
		if kr.bad {
			break
		}
		out = append(out, body[start:kr.off]...)
	}
	if kr.bad {
		return nil, errKafkaMalformed
	}
	return append(out, body[kr.off:]...), nil
}

// kafkaRewriteProduce rewrites a Produce response's NodeEndpoints (v10+,
// a top-level tagged field: the new leaders after a NOT_LEADER error).
func kafkaRewriteProduce(ss *dbSession, ver int16, body []byte) ([]byte, error) {
	kr := &kread{b: body}
	kr.tags()
	for n := kr.arrayLen(true); n > 0 && !kr.bad; n-- {
		if ver >= 13 {
			kr.take(16) // topic id
		} else {
			kr.str(true) // name
		}
		for m := kr.arrayLen(true); m > 0 && !kr.bad; m-- {
			kr.take(4 + 2 + 8 + 8 + 8) // index, error, base offset, append time, log start
			for e := kr.arrayLen(true); e > 0 && !kr.bad; e-- {
				kr.i32()
				kr.str(true)
				kr.tags()
			}
			kr.str(true) // error message
			kr.tags()
		}
		kr.tags()
	}
	kr.i32() // throttle
	if kr.bad {
		return nil, errKafkaMalformed
	}
	out := append([]byte(nil), body[:kr.off]...)
	count := kr.uvarint()
	out = appendUvarint(out, count)
	for ; count > 0 && !kr.bad; count-- {
		tag := kr.uvarint()
		field := kr.take(kr.uvarint())
		if kr.bad {
			break
		}
		if tag == 0 { // NodeEndpoints
			fr := &kread{b: field}
			field = ss.kafkaRewriteBrokers(nil, fr, true, func(kr *kread) { kr.str(true) })
			if fr.bad || fr.off != len(fr.b) {
				return nil, errKafkaMalformed
			}
		}
		out = appendUvarint(out, tag)
		out = binary.AppendUvarint(out, uint64(len(field)))
		out = append(out, field...)
	}
	if kr.bad || kr.off != len(body) {
		return nil, errKafkaMalformed
	}
	return out, nil
}

// ---- the wire format ----

// kread reads Kafka's fields from a buffer; any overrun sets bad.
type kread struct {
	b   []byte
	off int
	bad bool
}

func (k *kread) take(n int) []byte {
	if k.bad || n < 0 || n > len(k.b)-k.off {
		k.bad = true
		return nil
	}
	v := k.b[k.off : k.off+n]
	k.off += n
	return v
}

func (k *kread) i16() int16 {
	if v := k.take(2); v != nil {
		return getI16(v)
	}
	return 0
}

func (k *kread) i32() int32 {
	if v := k.take(4); v != nil {
		return getI32(v)
	}
	return 0
}

// i64 skips an int64 (no field the relay reads is one).
func (k *kread) i64() {
	k.take(8)
}

// uvarint reads an unsigned varint, at most 2^31 (a length or a count).
func (k *kread) uvarint() int {
	if k.bad {
		return 0
	}
	v, n := binary.Uvarint(k.b[k.off:])
	if n <= 0 || v > 1<<31 {
		k.bad = true
		return 0
	}
	k.off += n
	return int(v)
}

// str reads a string (or a nullable one: null is nil): a two-byte
// length, or in flexible versions a varint length plus one.
func (k *kread) str(flex bool) []byte {
	var n int
	if flex {
		n = k.uvarint() - 1
	} else {
		n = int(k.i16())
	}
	if n < 0 {
		return nil
	}
	return k.take(n)
}

// bytes32 reads a four-byte length and that many bytes.
func (k *kread) bytes32() []byte {
	n := k.i32()
	if n < 0 {
		return nil
	}
	return k.take(int(n))
}

// arrayLen reads an array's length (-1 for null): four bytes, or in
// flexible versions a varint length plus one.
func (k *kread) arrayLen(flex bool) int {
	if flex {
		return k.uvarint() - 1
	}
	return int(k.i32())
}

// tags skips a tagged-field section.
func (k *kread) tags() {
	for n := k.uvarint(); n > 0 && !k.bad; n-- {
		k.uvarint()
		k.take(k.uvarint())
	}
}

func kafkaStr(b []byte, s string, flex bool) []byte {
	s = s[:min(len(s), 0x7fff)]
	if flex {
		b = binary.AppendUvarint(b, uint64(len(s))+1)
	} else {
		b = appendI16(b, int16(min(len(s), 0x7fff)))
	}
	return append(b, s...)
}

func kafkaArrayLen(b []byte, n int, flex bool) []byte {
	if flex {
		return binary.AppendUvarint(b, uint64(max(n+1, 0)))
	}
	return appendLen32(b, n)
}

// kafkaTee reads fields from a stream, keeping the bytes it read (at most
// left of them).
type kafkaTee struct {
	r    *bufio.Reader
	buf  []byte
	left int64
	err  error
}

func (t *kafkaTee) take(n int) []byte {
	if t.err != nil || n < 0 || int64(n) > t.left {
		t.err = errKafkaFrame
		return nil
	}
	start := len(t.buf)
	t.buf = append(t.buf, make([]byte, n)...)
	if _, err := io.ReadFull(t.r, t.buf[start:]); err != nil {
		t.err = err
		return nil
	}
	t.left -= int64(n)
	return t.buf[start:]
}

func (t *kafkaTee) i16() int16 {
	if v := t.take(2); v != nil {
		return getI16(v)
	}
	return 0
}

func (t *kafkaTee) uvarint() int {
	var v int
	for i := range 5 {
		b := t.take(1)
		if b == nil {
			return 0
		}
		v |= int(b[0]&0x7f) << (7 * i)
		if b[0]&0x80 == 0 {
			return v
		}
	}
	t.err = errKafkaFrame
	return 0
}

func (t *kafkaTee) str(flex bool) {
	var n int
	if flex {
		n = t.uvarint() - 1
	} else {
		n = int(t.i16())
	}
	if n > 0 {
		t.take(n)
	}
}

func (t *kafkaTee) tags() {
	for n := t.uvarint(); n > 0 && t.err == nil; n-- {
		t.uvarint()
		t.take(t.uvarint())
	}
}

// Kafka's signed integers travel as their two's complement bits; these
// convert between the two, and write the lengths the relay itself sets
// (each far below 2^31: kafkaMax*).

func appendI16(b []byte, v int16) []byte {
	return binary.BigEndian.AppendUint16(b, uint16(v)) //nolint:gosec // G115: two's complement on the wire
}

func appendI32(b []byte, v int32) []byte {
	return binary.BigEndian.AppendUint32(b, uint32(v)) //nolint:gosec // G115: two's complement on the wire
}

func appendLen32(b []byte, n int) []byte {
	return binary.BigEndian.AppendUint32(b, uint32(n)) //nolint:gosec // G115: a length the relay caps (kafkaMax*)
}

func getI16(b []byte) int16 {
	return int16(binary.BigEndian.Uint16(b)) //nolint:gosec // G115: two's complement on the wire
}

func getI32(b []byte) int32 {
	return int32(binary.BigEndian.Uint32(b)) //nolint:gosec // G115: two's complement on the wire
}

// kafkaWirePort is a loopback port as Kafka writes it; kafkaPort's are
// validated ports, at most 65535.
func kafkaWirePort(p int) int32 {
	return int32(min(p, 65535)) //nolint:gosec // G115: at most 65535
}

// appendUvarint writes n, a count or tag kread.uvarint read (0 to 2^31).
func appendUvarint(b []byte, n int) []byte {
	return binary.AppendUvarint(b, uint64(max(n, 0)))
}
