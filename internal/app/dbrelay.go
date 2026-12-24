package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/store"
)

// Database relays: a client talks to a database through a
// socket the proxy serves and logs in with no password (or any); the
// proxy logs in upstream as the binding's user with the stored password,
// then passes the session on. The password stays in the proxy: the
// client never sees it, and nothing the relay writes (to the client or
// a log) holds it.
//
// Each sandbox granted a database secret gets a socket of its own in its
// folder, SANDBOX_DIR/NAME/db/VAR/, so the socket names both the sandbox
// and the binding: the client chooses neither the server nor the user.
// The host's clients get a loopback TCP port when the binding has
// "listen".

// Database is a secret's database binding: the stored value is the
// password of User on the server at Address.
type Database struct {
	Protocol string `json:"protocol"`           // postgres | mysql | redis | mongodb | ldap | mssql
	Address  string `json:"address"`            // host:port of the server
	User     string `json:"user,omitzero"`      // the user the relay logs in as (redis: omit for requirepass)
	TLS      string `json:"tls,omitzero"`       // "verify" (default): TLS, certificate checked; "off": plain; "implicit" (ldap, mssql): TLS from the first byte
	ServerCA string `json:"server_ca,omitzero"` // PEM CA that alone vouches for the server (verify)
	// Listen: a loopback host:port for the host's own clients.
	Listen string `json:"listen,omitzero"`
	// AllowMD5: postgres may ask for md5 (SCRAM is always accepted).
	AllowMD5 bool `json:"allow_md5,omitzero"`
	// AllowCleartext: postgres may ask for the password itself (over
	// checked TLS only).
	AllowCleartext bool `json:"allow_cleartext,omitzero"`
	// AuthDB: mongodb's authentication database (default admin).
	AuthDB string `json:"auth_db,omitzero"`
	// AuthPlugin: mysql (MariaDB) "ed25519" or "parsec", the account's
	// login plugin: the relay's first answer is then empty (no scramble
	// of another plugin) and a switch to any other is refused.
	AuthPlugin string `json:"auth_plugin,omitzero"`
	// Brokers: kafka, the cluster's brokers besides Address, as they
	// advertise themselves (dbrelay_kafka.go). Each gets a relay socket
	// (and port) of its own; the relay dials no other.
	Brokers []string `json:"brokers,omitzero"`
	// Mechanism: kafka, the SASL mechanism the user logs in with: PLAIN,
	// SCRAM-SHA-256 or SCRAM-SHA-512. Never negotiated.
	Mechanism string `json:"mechanism,omitzero"`

	serverCA []byte
}

const (
	dbPostgres = "postgres"
	dbMySQL    = "mysql"
	dbRedis    = "redis"
	dbMongo    = "mongodb"
	dbLDAP     = "ldap"
	dbMSSQL    = "mssql"
)

// dbSocketName is the file a protocol's clients look for in a folder:
// libpq wants .s.PGSQL.PORT, the others take any path.
var dbSocketName = map[string]string{
	dbPostgres: ".s.PGSQL.5432",
	dbMySQL:    "mysqld.sock",
	dbRedis:    "redis.sock",
	dbMongo:    "mongodb.sock",
	dbAMQP:     "amqp.sock",
	dbMQTT:     "mqtt.sock",
	dbKafka:    "kafka.sock", // a stand-in: kafkaSocketName names each broker's
	dbLDAP:     "ldap.sock",
	dbMSSQL:    "mssql.sock",
}

// dbMethod is what the access log's method column says for a protocol.
var dbMethod = map[string]string{
	dbPostgres: "POSTGRES", dbMySQL: "MYSQL", dbRedis: "REDIS", dbMongo: "MONGODB",
	dbAMQP: "AMQP", dbMQTT: "MQTT", dbKafka: "KAFKA", dbLDAP: "LDAP", dbMSSQL: "MSSQL",
}

// validateDatabase checks a database secret: it has a database binding
// and nothing an HTTP secret has (it never travels in a request).
func (c *Config) validateDatabase(s *Secret) error {
	d := s.Database
	if s.Placeholder != "" || len(s.Hosts) > 0 || s.located() || len(s.Seal) > 0 || s.ServerCA != "" || len(s.Scope) > 0 ||
		s.CheckURL != "" || s.ExplicitOnly || s.OAuth != nil || s.IssuedBy != nil || len(s.Rotate) > 0 || s.JWT != nil {
		return errors.New("a database secret has only name, database and sandbox_only (no placeholder, hosts or locations)")
	}
	if _, ok := dbSocketName[d.Protocol]; !ok {
		names := make([]string, 0, len(dbSocketName))
		for n := range dbSocketName {
			names = append(names, n)
		}
		sort.Strings(names)
		return fmt.Errorf("database.protocol: one of %s", strings.Join(names, ", "))
	}
	host, port, err := net.SplitHostPort(d.Address)
	if err != nil || !validPort(port) {
		return errors.New("database.address: host:port of the server")
	}
	host = hostname.Norm(host)
	if !hostname.Valid(host) || strings.Contains(host, "*") {
		return errors.New("database.address: a host name or address, and its port")
	}
	d.Address = net.JoinHostPort(host, port)
	if d.User == "" && d.Protocol != dbRedis {
		return errors.New("database.user: the user the relay logs in as")
	}
	maxUser := dbMaxUser(d.Protocol)
	if len(d.User) > maxUser || strings.ContainsFunc(d.User, func(r rune) bool { return unicode.IsControl(r) || r == ',' && d.Protocol == dbMongo }) ||
		d.Protocol == dbRedis && strings.ContainsAny(d.User, " ") {
		return fmt.Errorf("database.user: at most %d characters, no control characters", maxUser)
	}
	if err := validateDBTLS(d, s.DangerouslyAllowPlaintext); err != nil {
		return err
	}
	if d.ServerCA != "" && d.TLS == "off" {
		return errors.New("database.server_ca goes with tls verify (or implicit): it vouches for the server's certificate")
	}
	if err := validateDBAllow(d, s.DangerouslyAllowPlaintext); err != nil {
		return err
	}
	if d.AuthPlugin != "" && (d.Protocol != dbMySQL || d.AuthPlugin != "ed25519" && d.AuthPlugin != "parsec") {
		return errors.New(`database.auth_plugin is for mysql (MariaDB): "ed25519" or "parsec"`)
	}
	if d.AuthDB != "" && d.Protocol != dbMongo {
		return errors.New("database.auth_db is for mongodb")
	}
	if d.Protocol == dbMongo && d.AuthDB == "" {
		d.AuthDB = "admin"
	}
	if err := validateBroker(d); err != nil {
		return err
	}
	if err := validateBrokerTLS(d, s.DangerouslyAllowPlaintext); err != nil {
		return err
	}
	return c.validateDBListen(s)
}

// validateDBListen checks a binding's listen: loopback, and none of its
// addresses (a kafka binding's brokers take the ports after it) another
// listener's or a server's own.
func (c *Config) validateDBListen(s *Secret) error {
	d := s.Database
	if d.Listen == "" {
		return nil
	}
	if s.SandboxOnly {
		return errors.New("database.listen serves the host's clients, which a sandbox_only secret has none of")
	}
	h, p, err := net.SplitHostPort(d.Listen)
	ip := net.ParseIP(h)
	if err != nil || !validPort(p) || ip == nil || !ip.IsLoopback() {
		return errors.New("database.listen: a loopback address and port (127.0.0.1:15432)")
	}
	for _, l := range dbListens(d) {
		if l == c.Listen {
			return fmt.Errorf("database.listen: %s is the proxy's own listen address", l)
		}
		_, lp, _ := net.SplitHostPort(l)
		for _, up := range append([]string{d.Address}, d.Brokers...) {
			if ah, ap, _ := net.SplitHostPort(up); ap == lp && (ah == "localhost" || net.ParseIP(ah) != nil && net.ParseIP(ah).IsLoopback()) {
				return fmt.Errorf("database.listen: %s is the server's own address (the relay would dial itself)", l)
			}
		}
		for i := range c.Secrets {
			o := &c.Secrets[i]
			if o != s && o.Database != nil && o.Database.Listen != "" && slices.Contains(dbListens(o.Database), l) {
				return fmt.Errorf("database.listen: %s listens on %s too", o.Name, l)
			}
		}
	}
	return nil
}

// validateDBAllow checks allow_md5 and allow_cleartext: the latter over
// tls verify, or tls off for a secret with dangerously_allow_plaintext
// (plain).
func validateDBAllow(d *Database, plain bool) error {
	if d.AllowMD5 && d.Protocol != dbPostgres {
		return errors.New("database.allow_md5 is for postgres")
	}
	if d.AllowCleartext && d.Protocol != dbPostgres && d.Protocol != dbMySQL {
		return errors.New("database.allow_cleartext is for postgres and mysql")
	}
	if clearOK := d.TLS == "verify" || d.TLS == "off" && plain; d.AllowCleartext && !clearOK {
		return errors.New("database.allow_cleartext needs tls verify: the password itself goes only over checked TLS")
	}
	return nil
}

// mayGoClear reports whether the password itself may go to the server
// now: over its TLS, or, where optable, over tls off for a secret with
// dangerously_allow_plaintext.
func (ss *dbSession) mayGoClear(optable bool) bool {
	return ss.tlsUp != nil || optable && ss.plainOptedIn()
}

// plainOptedIn reports a binding with tls off whose secret has
// dangerously_allow_plaintext: what validateDatabase required of tls off
// where the login carries the password itself, checked again where the
// relay goes plain.
func (ss *dbSession) plainOptedIn() bool {
	return ss.db.TLS == "off" && ss.s.DangerouslyAllowPlaintext
}

// brokerPlainOK reports whether a broker binding may log in without
// TLS: its login sends only a proof (Kafka SCRAM), the server it dials
// is loopback, or the binding opted in (plainOptedIn). What
// validateBrokerTLS required, checked again where the relay goes plain.
func (ss *dbSession) brokerPlainOK() bool {
	if cleartextLogin(ss.db) == "" || ss.plainOptedIn() {
		return true
	}
	h, _, _ := net.SplitHostPort(ss.addr)
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

// brokerUp is a broker relay's upstream connection ready for its login:
// TLS on it, or as it is with tls off where brokerPlainOK.
func (ss *dbSession) brokerUp(ctx context.Context, up net.Conn) (net.Conn, error) {
	if ss.db.TLS != "off" {
		tc, err := ss.startTLS(ctx, up)
		if err != nil {
			return nil, err
		}
		return tc, nil
	}
	if !ss.brokerPlainOK() {
		return nil, failDB("plain login refused", errors.New("the password itself would cross in clear: use tls verify"))
	}
	return up, nil
}

// dbMaxUser is how long database.user may be: a bind DN runs longer
// than a user name.
func dbMaxUser(protocol string) int {
	if protocol == dbLDAP {
		return 1024
	}
	return 128
}

// validateDBTLS checks database.tls. LDAP's simple bind and TDS's login
// carry the password itself, so those two go plain only for a secret
// with dangerously_allow_plaintext (plain); they alone know "implicit"
// (LDAPS, TDS 8 strict).
func validateDBTLS(d *Database, plain bool) error {
	inband := d.Protocol == dbLDAP || d.Protocol == dbMSSQL
	switch d.TLS {
	case "":
		d.TLS = "verify"
	case "verify":
	case "off":
		if inband && !plain {
			return fmt.Errorf(`database.tls: %s sends the password itself at login, so the relay doesn't do it over a plain connection: "verify" (the default) or "implicit"; give the server a certificate (server_ca names a private CA)`, d.Protocol)
		}
	case "implicit":
		if !inband {
			return fmt.Errorf(`database.tls: "implicit" is for ldap and mssql; %s: "verify" (the default) or "off"`, d.Protocol)
		}
	default:
		if inband {
			return errors.New(`database.tls: "verify" (the default) or "implicit"`)
		}
		return errors.New(`database.tls: "verify" (the default) or "off"`)
	}
	return nil
}

// loadDatabases reads each binding's server_ca (watched with the config).
func (c *Config) loadDatabases() error {
	if c.stamps == nil {
		c.stamps = fileStamps{}
	}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.Database == nil || s.Database.ServerCA == "" {
			continue
		}
		b, err := c.readWatched(s.Database.ServerCA)
		if err != nil {
			return fmt.Errorf("secret %s: database.server_ca: %w", s.Name, err)
		}
		if _, err := parseCertChain(b); err != nil {
			return fmt.Errorf("secret %s: database.server_ca %s: %w", s.Name, s.Database.ServerCA, err)
		}
		s.Database.serverCA = b
	}
	return nil
}

// dbKey names one relay socket: a sandbox ("" for the host's port), the
// name the binding goes by there (a grant's VAR) and, for kafka, which
// of the binding's brokers it fronts (0: address, i: brokers[i-1]).
type dbKey struct {
	sandbox, as string
	broker      int
}

// dbListener is one relay socket and the connections it accepted.
type dbListener struct {
	key    dbKey
	secret string // the secret's name
	bind   string // the binding it was opened for (dbBind)
	addr   string // socket path, or the loopback host:port
	ln     net.Listener

	mu     sync.Mutex
	conns  map[net.Conn]bool
	closed bool
}

type dbRelays struct {
	mu   sync.Mutex
	root string
	m    map[dbKey]*dbListener
}

// dbConns caps one relay socket's open connections (a pool of a few
// dozen fits); one more is closed at once and logged.
var dbConns = 128

// dbBind is what a listener serves; a change reopens it and ends its
// connections, so none runs on with a binding the config no longer has.
func dbBind(s *Secret, addr string) string {
	d := s.Database
	return strings.Join([]string{
		s.Name, d.Protocol, d.Address, d.User, d.TLS, string(d.serverCA),
		fmt.Sprint(d.AllowMD5), fmt.Sprint(d.AllowCleartext), d.AuthDB, d.AuthPlugin, addr,
		strings.Join(d.Brokers, ","), d.Mechanism,
	}, "\x00")
}

// dbWanted is every relay socket the config asks for, with its secret.
func dbWanted(cfg *Config) map[dbKey]*Secret {
	want := map[dbKey]*Secret{}
	for i := range cfg.Secrets {
		if s := &cfg.Secrets[i]; s.Database != nil && s.Database.Listen != "" {
			for b := range dbEndpoints(s.Database) {
				want[dbKey{"", s.Name, b}] = s
			}
		}
	}
	for _, sb := range cfg.Sandboxes {
		for _, g := range sb.Secrets {
			as, name := grantParts(g)
			if s := cfg.secret(name); s != nil && s.Database != nil {
				for b := range dbEndpoints(s.Database) {
					want[dbKey{sb.Name, as, b}] = s
				}
			}
		}
	}
	return want
}

// dbAddr is where key's socket goes: SANDBOX_DIR/NAME/db/VAR/FILE.
func dbAddr(root string, key dbKey, s *Secret) string {
	if key.sandbox == "" {
		return dbListens(s.Database)[key.broker]
	}
	name := dbSocketName[s.Database.Protocol]
	if s.Database.Protocol == dbKafka {
		name = kafkaSocketName(s.Database, key.broker)
	}
	return filepath.Join(root, key.sandbox, "db", key.as, name)
}

// dbEndpoints is how many relay sockets one grant of d takes: one per
// kafka broker, else one.
func dbEndpoints(d *Database) int {
	if d.Protocol == dbKafka {
		return 1 + len(d.Brokers)
	}
	return 1
}

// dbUpstream is the server key's socket dials: the address, or for a
// kafka broker socket that broker.
func dbUpstream(d *Database, key dbKey) string {
	if key.broker > 0 {
		return d.Brokers[key.broker-1]
	}
	return d.Address
}

// dbListens is every loopback address a listen binding serves: listen,
// and for kafka each broker on the ports after it.
func dbListens(d *Database) []string {
	if d.Listen == "" {
		return nil
	}
	h, p, _ := net.SplitHostPort(d.Listen)
	port, _ := strconv.Atoi(p)
	out := []string{d.Listen}
	for i := 1; i < dbEndpoints(d); i++ {
		out = append(out, net.JoinHostPort(h, strconv.Itoa(port+i)))
	}
	return out
}

// syncDBRelays opens a relay socket for each database binding a sandbox
// is granted (and each listen), and closes those the config dropped or
// changed, with their connections. Called with syncSandboxes, before it.
func (p *Proxy) syncDBRelays() error {
	cfg := p.config()
	root := sandboxRoot(cfg, p.ca.Dir)
	p.mu.Lock()
	if p.dbs == nil {
		p.dbs = &dbRelays{m: map[dbKey]*dbListener{}}
	}
	r := p.dbs
	p.mu.Unlock()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.root != root {
		for k, l := range r.m {
			l.close()
			delete(r.m, k)
		}
		r.root = root
	}
	want := dbWanted(cfg)
	holds := map[string]bool{}
	for _, s := range want {
		if s.Database.Protocol == dbMySQL {
			holds[myHoldKey(s)] = true
		}
	}
	p.myHolds.prune(holds)
	for k, l := range r.m {
		s := want[k]
		if s == nil || dbBind(s, dbAddr(root, k, s)) != l.bind {
			l.close()
			delete(r.m, k)
			p.log.Info("database relay closed", "sandbox", sandboxLabel(k.sandbox), "name", k.as)
		}
	}
	keys := make([]dbKey, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := keys[i].sandbox+"/"+keys[i].as, keys[j].sandbox+"/"+keys[j].as; a != b {
			return a < b
		}
		return keys[i].broker < keys[j].broker
	})
	var errs []error
	for _, k := range keys {
		if r.m[k] != nil {
			continue
		}
		s := want[k]
		addr := dbAddr(root, k, s)
		l, err := p.listenDB(k, s, addr, root)
		if err != nil {
			errs = append(errs, fmt.Errorf("database relay %s for %s: %w", k.as, sandboxLabel(k.sandbox), err))
			continue
		}
		r.m[k] = l
		p.log.Info("database relay listening", "sandbox", sandboxLabel(k.sandbox), "name", k.as, "secret", s.Name, "at", addr)
	}
	return errors.Join(errs...)
}

// closeDBRelays closes every relay socket and connection (shutdown).
func (p *Proxy) closeDBRelays() {
	p.mu.Lock()
	r := p.dbs
	p.mu.Unlock()
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, l := range r.m {
		l.close()
		delete(r.m, k)
	}
}

func (p *Proxy) listenDB(key dbKey, s *Secret, addr, root string) (*dbListener, error) {
	l := &dbListener{key: key, secret: s.Name, bind: dbBind(s, addr), addr: addr, conns: map[net.Conn]bool{}}
	var err error
	if key.sandbox == "" {
		l.ln, err = net.Listen("tcp", addr) //nolint:noctx // syncDBRelays has no context: a listen doesn't block, and closeDBRelays closes it
	} else {
		l.ln, err = listenSandboxDB(addr, root)
	}
	if err != nil {
		return nil, err
	}
	go p.acceptDB(l)
	return l, nil
}

// listenSandboxDB listens on a relay socket in a sandbox's folder: the
// folders 0755 (the container's user may be any uid; SANDBOX_DIR's 0700
// keeps other users out), the socket 0666, replacing only a socket
// nobody answers on.
func listenSandboxDB(sock, root string) (net.Listener, error) {
	if len(sock) > 100 { // sun_path: 104 bytes on macOS, 108 on Linux
		return nil, fmt.Errorf("socket path %s is too long for a Unix socket; set a shorter sandbox_dir or grant name", sock)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(root, 0o700); err != nil { //nolint:gosec // G302: a directory, and 0700 keeps other users out
		return nil, err
	}
	// The folders below the sandbox's own are made and chmodded through
	// an os.Root, so a symlink planted in a sandbox folder mounted
	// writable can't take them outside it, and each must be a real
	// folder. (The bind itself goes by path: the docs mount the folder
	// read-only, which is what keeps a sandbox from racing it.)
	rel, err := filepath.Rel(root, filepath.Dir(sock))
	parts := strings.Split(rel, string(filepath.Separator))
	if err != nil || len(parts) < 2 || parts[0] == ".." {
		return nil, fmt.Errorf("socket %s is outside %s", sock, root)
	}
	sbDir := filepath.Join(root, parts[0])
	if err := os.Mkdir(sbDir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) { //nolint:gosec // G301: the container's user may be any uid; root's 0700 keeps other users out
		return nil, err
	}
	sr, err := os.OpenRoot(sbDir)
	if err != nil {
		return nil, err
	}
	defer sr.Close()
	for i := 1; i < len(parts); i++ {
		d := filepath.Join(parts[1 : i+1]...)
		if err := sr.Mkdir(d, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		if fi, err := sr.Lstat(d); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("%s is not a folder (a symlink?)", filepath.Join(sbDir, d))
		}
	}
	if fi, err := os.Lstat(sock); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", sock)
		}
		c, err := net.DialTimeout("unix", sock, time.Second) //nolint:noctx // no context here: a local liveness probe, bounded by its timeout
		switch {
		case err == nil:
			c.Close()
			return nil, fmt.Errorf("%s is in use by another process", sock)
		case !errors.Is(err, syscall.ECONNREFUSED):
			return nil, fmt.Errorf("%s: can't tell whether another process serves it: %w", sock, err)
		}
		os.Remove(sock)
	}
	ln, err := net.Listen("unix", sock) //nolint:noctx // no context here: a listen doesn't block, and closeDBRelays closes it
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sock, 0o666); err != nil { //nolint:gosec // G302: the socket; the folders decide who reaches it
		ln.Close()
		return nil, err
	}
	// The folders 0755 whatever the umask made them, or the container's
	// user can't reach the socket.
	if err := os.Chmod(sbDir, 0o755); err != nil { //nolint:gosec // G302: a directory, 0755 as made above
		ln.Close()
		return nil, err
	}
	for i := 1; i < len(parts); i++ {
		if err := sr.Chmod(filepath.Join(parts[1:i+1]...), 0o755); err != nil {
			ln.Close()
			return nil, err
		}
	}
	return ln, nil
}

// close stops the listener, ends its connections and, for a socket,
// removes it and the folders the relay made for it (when empty).
func (l *dbListener) close() {
	l.mu.Lock()
	l.closed = true
	for c := range l.conns {
		c.Close()
	}
	l.mu.Unlock()
	l.ln.Close() // a Unix listener removes its socket file
	if l.key.sandbox != "" {
		os.Remove(filepath.Dir(l.addr))               // db/VAR
		os.Remove(filepath.Dir(filepath.Dir(l.addr))) // db
	}
}

// track adds c to l's connections; false when l is closed or full.
func (l *dbListener) track(c net.Conn) (ok, full bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false, false
	}
	if len(l.conns) >= dbConns {
		return false, true
	}
	l.conns[c] = true
	return true, false
}

func (l *dbListener) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

func (p *Proxy) acceptDB(l *dbListener) {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond) // EMFILE and the like
			continue
		}
		ok, full := l.track(c)
		if !ok {
			c.Close()
			if full {
				p.access.write(p.dbEntry(l.key.sandbox, "", "").done(verdictBlocked, http.StatusServiceUnavailable, "database relay connection limit"))
			}
			continue
		}
		if !p.enter() {
			l.untrack(c)
			c.Close()
			continue
		}
		go func() {
			defer p.work.Done()
			defer l.untrack(c)
			defer c.Close()
			defer func() {
				if v := recover(); v != nil {
					p.log.Error("database relay panic", "sandbox", sandboxLabel(l.key.sandbox), "name", l.key.as, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				}
			}()
			p.serveDB(l, c)
		}()
	}
}

func (p *Proxy) dbEntry(sandbox, method, address string) *access {
	host, port, _ := net.SplitHostPort(address)
	ent := p.entry(context.Background(), sandbox, "", host, port)
	if method != "" {
		ent.Method = method
	}
	return ent
}

// dbSession is one client connection to a relay socket.
type dbSession struct {
	p      *Proxy
	sb     *Sandbox // nil: the host's port
	s      *Secret
	db     *Database
	client net.Conn
	cr     *bufio.Reader // the client's bytes; may hold some read ahead
	// addr: the server this socket dials (dbUpstream): the binding's
	// address, or one of its kafka brokers.
	addr string
	// key: the socket the client came in on.
	key dbKey
	// state: a protocol's own per-connection state, shared by its login,
	// pipe and down (Kafka's in-flight requests).
	state any
	ent   *access
	tlsUp *tls.ConnectionState // upstream TLS, once up
	// password: the stored value, for a protocol whose client may log in
	// again mid-session (Redis's AUTH). Never written anywhere but the
	// server's connection.
	password string
	greeted  bool // MySQL: the client has the relay's greeting; MSSQL: its PRELOGIN answer
	mars     bool // MSSQL: MARS on, agreed with the server
	// peer: the host relay's verdict on who connected (peer.go); nil for
	// a sandbox's socket.
	peer *peerResult
	// parsecStamp: MySQL, a parsec binding's set stamp this login
	// started under; its result counts only while it's current.
	parsecStamp *string
}

// dbError is a failure the client is told about in its own protocol, in
// fixed words (never a value); err is the detail for the proxy's log.
type dbError struct {
	verdict string // verdictBlocked or verdictFailed
	status  int    // the access log's status
	reason  string // the access log's reason (fixed text)
	tell    string // what the client hears
	err     error  // for the proxy's log
	// server: the upstream's own refusal, passed on as the server sent it
	// (a Postgres ErrorResponse, a MySQL ERR packet); nil: tell.
	server []byte
	// raw: the server's words that tell or err quote, unclipped, for
	// scrub.
	raw []byte
}

func (e *dbError) Error() string {
	if e.err != nil {
		return e.reason + ": " + e.err.Error()
	}
	return e.reason
}

// scrub keeps the password out of what the client hears and the log
// says, should a server echo it in its refusal: a server message (raw,
// unclipped, or passed on as is) holding it is dropped whole for the
// relay's fixed words. The relay's own text is never touched (rewriting
// it would show where the password matched it).
func (e *dbError) scrub(password string) {
	if password == "" || !bytes.Contains(e.raw, []byte(password)) && !bytes.Contains(e.server, []byte(password)) {
		return
	}
	e.server, e.raw = nil, nil
	e.tell = "secret-proxy: " + e.reason
	e.err = errors.New("the server's message held the password; dropped")
}

func refuseDB(reason, tell string) *dbError {
	return &dbError{verdict: verdictBlocked, status: http.StatusForbidden, reason: reason, tell: tell}
}

func failDB(reason string, err error) *dbError {
	return &dbError{
		verdict: verdictFailed, status: http.StatusBadGateway, reason: reason, err: err,
		tell: "secret-proxy: " + reason,
	}
}

// dbHandshakeTimeout bounds the login: the client's first messages, the
// dial, TLS and the server's answers.
var dbHandshakeTimeout = 30 * time.Second

// serveDB relays one client connection: it checks the config still
// grants this socket, gets the password, logs in upstream in the
// protocol's own way, then passes the session on.
func (p *Proxy) serveDB(l *dbListener, c net.Conn) {
	cfg, secrets := p.snapshot()
	root := sandboxRoot(cfg, p.ca.Dir)
	s := dbWanted(cfg)[l.key]
	var sb *Sandbox
	if l.key.sandbox != "" {
		sb = cfg.sandbox(l.key.sandbox)
	}
	if l.key.sandbox != "" && sb == nil && cfg.sandboxEntry(l.key.sandbox) != nil {
		// Closed by a broken list file: the socket stays, nothing passes.
		p.access.write(p.dbEntry(l.key.sandbox, "", "").done(verdictBlocked, http.StatusForbidden, cfg.sandboxRefusal(l.key.sandbox).reason))
		return
	}
	if s == nil || dbBind(s, dbAddr(root, l.key, s)) != l.bind || l.key.sandbox != "" && sb == nil {
		// The config changed since the socket opened; sync closes it soon.
		p.access.write(p.dbEntry(l.key.sandbox, "", "").done(verdictBlocked, http.StatusForbidden, "database relay no longer granted"))
		return
	}
	d := s.Database
	ss := &dbSession{p: p, sb: sb, s: s, db: d, client: c, cr: bufio.NewReader(c), addr: dbUpstream(d, l.key), key: l.key}
	ss.ent = p.dbEntry(l.key.sandbox, dbMethod[d.Protocol], ss.addr)
	if sb == nil {
		v := p.judgeConn(c)
		ss.peer = &v
		if v.ok {
			ss.ent.caller = connCaller(c)
		}
	}
	ss.ent.Secrets = []string{s.Name}
	// A deadline fails only on a closed connection, whose next read or
	// write fails.
	_ = c.SetDeadline(time.Now().Add(dbHandshakeTimeout))
	proto := dbProtocols[d.Protocol]
	up, ur, err := ss.loginRecovering(secrets, proto)
	if err != nil {
		var de *dbError
		if !errors.As(err, &de) {
			de = failDB("database login failed", err)
		}
		de.scrub(ss.password)
		if pe, ok := errors.AsType[*dbPanicError](de.err); ok {
			p.logDBPanic(ss.ent.Sandbox, s.Name, pe)
		} else if de.err != nil {
			p.logLimited(slog.LevelError, "database relay", ss.ent.Sandbox, "sandbox", ss.ent.Sandbox, "secret", s.Name, "err", clip(de.Error()))
		}
		if de.tell != "" || de.server != nil {
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			proto.tell(ss, de)
		}
		ss.ent.Secrets = nil
		p.access.write(ss.ent.done(de.verdict, de.status, de.reason))
		return
	}
	defer up.Close()
	_ = c.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	if ss.tlsUp != nil {
		ss.ent.TLS = strings.TrimPrefix(tls.VersionName(ss.tlsUp.Version), "TLS ")
	}
	ss.ent.Event = "open"
	p.access.write(ss.ent.done(verdictSwapped, http.StatusOK, ""))
	var down func(io.Writer, *bufio.Reader) error
	if proto.down != nil {
		down = func(w io.Writer, r *bufio.Reader) error { return proto.down(ss, w, r) }
	}
	n1, n2, perr := dbPipeDown(c, ss.cr, up, ur, func(w io.Writer, r *bufio.Reader) error {
		if h := dbPanicHook.Load(); h != nil {
			(*h)("pipe")
		}
		return proto.pipe(ss, w, r)
	}, down)
	ss.ent.Up, ss.ent.Down, ss.ent.Event = n1, n2, "close"
	reason := ""
	if de, ok := errors.AsType[*dbError](perr); ok {
		reason = de.reason
		if pe, ok := errors.AsType[*dbPanicError](de.err); ok {
			p.logDBPanic(ss.ent.Sandbox, s.Name, pe)
		} else {
			p.logLimited(slog.LevelWarn, "database relay", ss.ent.Sandbox, "sandbox", ss.ent.Sandbox, "secret", s.Name, "closed", de.reason)
		}
	}
	p.access.write(ss.ent.done(verdictSwapped, http.StatusOK, reason))
}

// dbProtocol is one protocol's side of the relay.
type dbProtocol struct {
	// login runs the client's side of the handshake up to the point
	// where the relay logs in, then logs in on up (dialed by ss.dial)
	// and finishes the client's side.
	login func(ss *dbSession, password string) (up net.Conn, ur *bufio.Reader, err error)
	// pipe copies the client's bytes to the server after the login,
	// refusing what would log in again or hide from the relay; nil:
	// a plain copy.
	pipe func(ss *dbSession, w io.Writer, r *bufio.Reader) error
	// down copies the server's bytes to the client, rewriting what the
	// client must not follow (Kafka's broker addresses); nil: a plain
	// copy.
	down func(ss *dbSession, w io.Writer, r *bufio.Reader) error
	// tell writes a refusal in the protocol's own form, best effort.
	tell func(ss *dbSession, e *dbError)
}

var dbProtocols = map[string]*dbProtocol{
	dbAMQP:     {login: amqpLogin, pipe: amqpPipe, tell: amqpTell},
	dbMQTT:     {login: mqttLogin, pipe: mqttPipe, tell: mqttTell},
	dbKafka:    {login: kafkaLogin, pipe: kafkaPipe, down: kafkaDown, tell: func(*dbSession, *dbError) {}},
	dbLDAP:     ldapProtocol,
	dbMSSQL:    mssqlProtocol,
	dbMongo:    {login: mongoLogin, pipe: mongoPipe, tell: func(*dbSession, *dbError) {}},
	dbMySQL:    {login: mysqlLogin, pipe: mysqlPipe, tell: mysqlTell},
	dbRedis:    {login: redisLogin, pipe: redisPipe, tell: redisTell},
	dbPostgres: {login: pgLogin, pipe: func(_ *dbSession, w io.Writer, r *bufio.Reader) error { return copyAll(w, r) }, tell: pgTell},
}

// dbPanicError is a panic in a relay goroutine, its stack apart: logged once
// per binding (logDBPanic), never in the access log.
type dbPanicError struct {
	v     any
	stack []byte
	site  string // file:line that panicked, from stack
}

func (e *dbPanicError) Error() string { return fmt.Sprint("panic: ", e.v) }

func recoveredDB(v any) *dbError {
	return &dbError{
		verdict: verdictFailed, status: http.StatusInternalServerError, reason: "relay panic",
		err: newDBPanic(v, debug.Stack()), tell: "secret-proxy: the relay failed (secret-proxy log on the host says why)",
	}
}

func newDBPanic(v any, stack []byte) *dbPanicError {
	return &dbPanicError{v: v, stack: stack, site: panicSite(stack)}
}

// panicSite is the file:line below the panic( frame of a debug.Stack:
// where the code panicked; "" when the stack doesn't show it.
func panicSite(stack []byte) string {
	lines := strings.Split(string(stack), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "panic(") && i+3 < len(lines) {
			site, _, _ := strings.Cut(strings.TrimSpace(lines[i+3]), " +0x")
			return site
		}
	}
	return ""
}

// dbPanicHook, when set (tests), runs at the start of every login and
// pipe: a panic there stands for one in a protocol's code.
var dbPanicHook atomic.Pointer[func(stage string)]

// logDBPanic logs a relay panic: its stack the first time a binding hits
// it at that site (another bug shows its own), then a line (rate-limited)
// each time, so a client that trips it on every connection can't fill
// the log.
func (p *Proxy) logDBPanic(sandbox, secret string, pe *dbPanicError) {
	key := "database relay panic\x00" + sandbox + "\x00" + secret
	if _, seen := p.logLimits.LoadOrStore(key+"\x00stack\x00"+pe.site, &limiter{}); !seen {
		p.log.Error("database relay panic", "sandbox", sandboxLabel(sandbox), "secret", secret, "panic", clip(fmt.Sprint(pe.v)), "stack", string(pe.stack))
		return
	}
	p.logLimited(slog.LevelError, "database relay panic", key, "sandbox", sandboxLabel(sandbox), "secret", secret, "panic", clip(fmt.Sprint(pe.v)))
}

// loginRecovering is login, a panic in it a failed login: the client
// hears it, the access log gets its line.
func (ss *dbSession) loginRecovering(secrets *store.Cache, proto *dbProtocol) (up net.Conn, ur *bufio.Reader, err error) {
	defer func() {
		if v := recover(); v != nil {
			up, ur, err = nil, nil, recoveredDB(v)
		}
	}()
	if h := dbPanicHook.Load(); h != nil {
		(*h)("login")
	}
	return ss.login(secrets, proto)
}

func (ss *dbSession) login(secrets *store.Cache, proto *dbProtocol) (net.Conn, *bufio.Reader, error) {
	if proto == nil || proto.login == nil {
		return nil, nil, failDB("protocol not supported by this build", nil)
	}
	if ss.peer != nil && !ss.peer.ok {
		// Refused at its dial: the store isn't even read for it.
		return proto.login(ss, "")
	}
	pw, err := ss.s.plain(secrets.Get(ss.s.Name))
	if err != nil {
		return nil, nil, &dbError{
			verdict: verdictFailed, status: http.StatusServiceUnavailable, reason: "no value stored (or the store is locked)",
			tell: "secret-proxy: the password isn't available (secret-proxy log on the host says why)", err: err,
		}
	}
	ss.password = pw
	return proto.login(ss, pw)
}

// upAddr is the server this session dials: its socket's (addr), or the
// binding's address for a session the relay makes itself.
func (ss *dbSession) upAddr() string {
	if ss.addr != "" {
		return ss.addr
	}
	return ss.db.Address
}

// dial connects to the server: for a sandbox through its policy (the
// address floor and deny list; an internal server needs the sandbox's
// internal list), for the host directly.
func (ss *dbSession) dial(ctx context.Context) (net.Conn, error) {
	// A host relay's port, like the host's proxy port, serves its owner
	// alone (peer.go): its login needs no placeholder at all. Judged when
	// the connection came in (serveDB), refused here, where the client is
	// ready to hear it in its own protocol.
	if ss.peer != nil && !ss.peer.ok {
		ss.p.refusePeerLog(ctx, ss.peer)
		return nil, refuseDB("another user", ss.p.peerRefusal(ss.peer))
	}
	host, port, _ := net.SplitHostPort(ss.upAddr())
	var c net.Conn
	var err error
	if ss.sb != nil {
		c, err = ss.p.dialFor(ctx, ss.sb, host, port)
	} else {
		c, err = ss.p.dial(ctx, "tcp", ss.upAddr())
	}
	if err != nil {
		if b, ok := errors.AsType[*blocked](err); ok {
			return nil, &dbError{
				verdict: verdictBlocked, status: http.StatusForbidden, reason: b.reason,
				tell: "secret-proxy: can't reach the database from this sandbox (secret-proxy log on the host says why)",
			}
		}
		f := classify(err, true)
		tell := "secret-proxy: can't reach the database"
		if ss.sb != nil {
			tell += " from this sandbox (secret-proxy log on the host says why)"
		}
		return nil, &dbError{verdict: verdictFailed, status: f.status, reason: f.reason, tell: tell, err: err}
	}
	return c, nil
}

// startTLS runs TLS over c toward the server, its certificate checked
// against server_ca alone when set, else the system roots and
// extra_roots, for the address's host name (or IP).
func (ss *dbSession) startTLS(ctx context.Context, c net.Conn) (*tls.Conn, error) {
	host, _, _ := net.SplitHostPort(ss.upAddr())
	tc := tls.Client(c, &tls.Config{ServerName: host, RootCAs: ss.tlsRoots(), MinVersion: tls.VersionTLS12, VerifyConnection: ss.p.refuseOwnCA})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, tlsFailed(err)
	}
	cs := tc.ConnectionState()
	ss.tlsUp = &cs
	return tc, nil
}

// tlsRoots is what the server's certificate is checked against:
// server_ca alone when set, else the system roots and extra_roots (nil:
// the system's verifier).
func (ss *dbSession) tlsRoots() *x509.CertPool {
	if len(ss.db.serverCA) > 0 {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(ss.db.serverCA)
		return roots
	}
	ss.p.mu.Lock()
	roots, extra := ss.p.RootCAs, ss.p.extraPEM
	ss.p.mu.Unlock()
	if len(extra) > 0 {
		if roots == nil {
			var err error
			if roots, err = x509.SystemCertPool(); err != nil {
				roots = x509.NewCertPool()
			}
		}
		roots = roots.Clone()
		roots.AppendCertsFromPEM(extra)
	}
	return roots
}

// tlsFailed is the error for a TLS handshake toward the server that
// failed.
func tlsFailed(err error) *dbError {
	return &dbError{
		verdict: verdictFailed, status: http.StatusBadGateway, reason: classify(err, false).reason,
		tell: "secret-proxy: TLS to the database failed (secret-proxy log on the host says why)", err: err,
	}
}

// dbPipe copies both ways until either side ends (then both close), the
// client's way through filter. The readers carry bytes either side sent
// during the login that the relay read ahead. No idle limit: a pooled
// database connection may sit quiet for hours.
func dbPipe(client net.Conn, cr *bufio.Reader, up net.Conn, ur *bufio.Reader, filter func(io.Writer, *bufio.Reader) error) (n1, n2 int64, err error) {
	return dbPipeDown(client, cr, up, ur, filter, nil)
}

// dbPipeDown is dbPipe with down, when not nil, filtering what the
// server sends the client (Kafka's metadata rewrite).
func dbPipeDown(client net.Conn, cr *bufio.Reader, up net.Conn, ur *bufio.Reader, filter, down func(io.Writer, *bufio.Reader) error) (n1, n2 int64, err error) {
	done := make(chan error, 2)
	cu := &countingWriter{w: up}
	// A panic in a filter ends this session, not the proxy (acceptDB's
	// recover doesn't reach these goroutines).
	end := func(e *error) {
		if v := recover(); v != nil {
			*e = recoveredDB(v)
		}
		client.Close()
		up.Close()
		done <- *e
	}
	go func() {
		var e error
		defer end(&e)
		e = filter(cu, cr)
	}()
	go func() {
		var e error
		defer end(&e)
		if down == nil {
			// Straight to client, so its ReadFrom (splice on Linux) runs.
			n2, _ = io.Copy(client, ur) // either side's end ends the session
			return
		}
		cd := &countingWriter{w: client}
		e = down(cd, ur)
		n2 = cd.n
	}()
	e1, e2 := <-done, <-done
	return cu.n, n2, errors.Join(e1, e2)
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n += int64(n)
	return n, err
}

// copyAll is the plain filter: the client's bytes as they come.
func copyAll(w io.Writer, r *bufio.Reader) error {
	_, err := io.Copy(w, r)
	return err
}
