package app

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Plaintext: where a real value crosses a network in clear. Off by
// default everywhere a login carries the value itself; a secret's
// dangerously_allow_plaintext is the dev's one consent to it (a plain
// http:// request to a host:port the secret is bound to; tls "off" on
// its LDAP, MSSQL, broker or mail binding). Postgres, MySQL, Redis and
// MongoDB take tls "off" without it, as they always did. Whatever the
// way, each binding that crosses a network in clear is warned about when
// the proxy or a mail relay loads the config, and by doctor: louder for
// a public host than for a private one. A loopback one crosses no
// network and isn't warned about.
//
// The same consent lets a secret take its next value from a plain http
// answer (a rotate refresh, an issued_by endpoint): anyone on the path
// can forge that answer, and the proxy then stores the forged value and
// sends it to the secret's hosts from then on. The dev's call, warned at
// load, by doctor and each time a plain answer is taken.

// swapsOn reports whether s's value may go to host:port: bound there,
// over TLS, or over plain http when s opted in and the binding names a
// port other than 443 (a binding to 443, or with no port, always means
// https: a client can't downgrade it by sending http://host:443/). Every
// swap, scrub and signer that picks secrets for a request asks this,
// never boundTo alone, so a plain request carries only opted-in values.
func (s *Secret) swapsOn(host, port string, tls bool) bool {
	return (tls || s.DangerouslyAllowPlaintext && port != "443") && s.boundTo(host, port)
}

// plainHTTPOnly reports an opted-in HTTP secret bound only to port 80,
// http's own: no https request reaches it (check has nothing to send).
func (s *Secret) plainHTTPOnly() bool {
	if !s.DangerouslyAllowPlaintext || len(s.Hosts) == 0 {
		return false
	}
	for _, hp := range s.Hosts {
		if _, port, _ := net.SplitHostPort(hp); port != "80" {
			return false
		}
	}
	return true
}

// swapsPlain reports whether a secret the client (sb) may use swaps on
// plain http to host:port: only then does a plain request take the
// swapping path (plainHTTP).
func (c *Config) swapsPlain(sb *Sandbox, host, port string) bool {
	for i := range c.Secrets {
		if s := &c.Secrets[i]; sb.mayUse(s) && s.swapsOn(host, port, false) {
			return true
		}
	}
	return false
}

// plainOnly refuses a plain request's (tls false) swaps if one isn't
// opted in: what swapsOn already decided, checked once more where the
// swaps are final. An opted-in rotating secret refreshes over plain
// http too (takesPlain).
func plainOnly(swaps []swap, tls bool) error {
	if tls {
		return nil
	}
	for _, sw := range swaps {
		if name := sw.secret.Name; !sw.secret.DangerouslyAllowPlaintext {
			return &refusal{name + " placeholder over plain http", name + " placeholder over plain http"}
		}
	}
	return nil
}

// takesPlain reports whether s (a rotate or issued_by secret) may take
// its next value from a plain http answer, which anyone on the path can
// forge: only with dangerously_allow_plaintext, the one consent. plainTokens
// and rulesFor both ask it, so a request let through always has its
// token taken.
func (s *Secret) takesPlain() bool { return s.DangerouslyAllowPlaintext }

// plainTokens refuses a plain request (tls false) that carries a value
// to a token endpoint (issued_by, or a near spelling of one) whose
// secret doesn't take plain answers (takesPlain): no token is taken
// from such an answer, so a key the endpoint made would be lost.
// Refused before it goes.
func plainTokens(cfg *Config, swaps []swap, tls bool, method, host, port, esc string) error {
	if tls || len(swaps) == 0 {
		return nil
	}
	for i := range cfg.Secrets {
		s := &cfg.Secrets[i]
		if s.IssuedBy != nil && !s.takesPlain() && (s.issuedAt(method, host, port, esc) != nil || s.nearIssues(host, port, esc)) {
			return &refusal{s.Name + "'s token endpoint over plain http: the proxy takes a token only from an https answer (anyone on a plain path could write it), so nothing was sent: use https://" + host, s.Name + " token endpoint over plain http"}
		}
	}
	return nil
}

// upstreamURL is the scheme and host[:port] a bound request goes to:
// https, or http when not tls, the port left out where it's the
// scheme's. An IPv6 literal is bracketed either way: bare, a URL would
// read its last group as the port.
func upstreamURL(host, port string, tls bool) (scheme, target string) {
	scheme, def := "https", "443"
	if !tls {
		scheme, def = "http", "80"
	}
	switch {
	case port != def:
		return scheme, net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		return scheme, "[" + host + "]"
	}
	return scheme, host
}

// planSealing is a request's seal job and whether it is a GET of the
// public key the proxy answers with its own (seal.go): neither over
// plain http (tls false), where GitHub isn't.
func planSealing(cfg *Config, sb *Sandbox, host, port string, tls, captured bool, r *http.Request, body *reqBody) (*sealJob, bool, error) {
	if !tls {
		return nil, false, nil
	}
	sj, err := planSeal(cfg, sb, host, port, captured, r, body)
	if err != nil {
		return nil, false, err
	}
	sealKey, err := cfg.sealKeyFor(sb, r.Method, host, port, r.URL.EscapedPath(), captured)
	return sj, sealKey, err
}

// plainWS keeps, on a plain connection (tls false), the WebSocket
// secrets that opted in.
func plainWS(ws []*Secret, tls bool) []*Secret {
	if tls {
		return ws
	}
	return slices.DeleteFunc(ws, func(s *Secret) bool { return !s.DangerouslyAllowPlaintext })
}

// reach is who can read what crosses to a host in clear.
type reach int

const (
	reachLoopback reach = iota // this machine only
	reachPrivate               // the local network (or a VPN's)
	reachPublic                // anyone on the path
)

func (r reach) String() string {
	return [...]string{"loopback", "private", "public"}[r]
}

// cgnat is RFC 6598's shared range (carrier NAT, and tailnets).
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// privateSuffixes are names that resolve on a local network only.
var privateSuffixes = []string{".local", ".lan", ".home.arpa", ".internal"}

// hostReach sorts a host (a name, an address or a *.pattern, no port) by
// its name or address alone: loopback for "localhost" and loopback
// addresses; private for RFC 1918, CGNAT, ULA and link-local addresses
// and for single-label, .local, .lan, .home.arpa and .internal names;
// public for the rest. No DNS: a public name that resolves to a private
// address still counts as public, which errs on the loud side. So does
// a single label of digits or 0x hex, which resolvers read as an
// address (134744072 is 8.8.8.8).
func hostReach(host string) reach {
	h := strings.ToLower(host)
	if suffix, wild := strings.CutPrefix(h, "*."); wild {
		// Names under suffix: never an address, never loopback.
		for _, s := range privateSuffixes {
			if strings.HasSuffix(suffix, s) || suffix == s[1:] {
				return reachPrivate
			}
		}
		return reachPublic
	}
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		switch {
		case a.IsLoopback():
			return reachLoopback
		case a.IsPrivate(), a.IsLinkLocalUnicast(), cgnat.Contains(a):
			return reachPrivate
		}
		return reachPublic
	}
	switch {
	case h == "localhost":
		return reachLoopback
	case numericLabel(h):
		return reachPublic
	case !strings.Contains(h, "."):
		return reachPrivate
	}
	for _, s := range privateSuffixes {
		if strings.HasSuffix(h, s) || h == s[1:] {
			return reachPrivate
		}
	}
	return reachPublic
}

// numericLabel reports a single label a resolver may read as an
// address: all digits, or 0x and hex digits.
func numericLabel(h string) bool {
	digits := "0123456789"
	if rest, ok := strings.CutPrefix(h, "0x"); ok {
		h, digits = rest, "0123456789abcdef"
	}
	return h != "" && strings.Trim(h, digits) == ""
}

// crossing is one binding whose value crosses a network in clear.
type crossing struct {
	secret string
	what   string // "http", a database protocol, "smtp", "imap" or "pop3"
	host   string // host:port
	reach  reach  // never reachLoopback
	proof  bool   // the login sends only a proof (SCRAM, a hash), not the password
}

// proofOnly reports a database login whose password never crosses
// itself, only a proof of it: then what crosses in clear is the traffic.
func proofOnly(s *Secret) bool {
	d := s.Database
	switch {
	case d == nil:
		return false
	case d.Protocol == dbPostgres, d.Protocol == dbMySQL:
		return !d.AllowCleartext
	case d.Protocol == dbMongo:
		return true
	case d.Protocol == dbKafka:
		return cleartextLogin(d) == ""
	}
	return false
}

// plaintextCrossings lists them, in config order: an opted-in HTTP
// secret's hosts, a database binding with tls off (each of a kafka
// binding's brokers), a mail block with tls off.
func (c *Config) plaintextCrossings() []crossing {
	var out []crossing
	add := func(s *Secret, what string, hosts ...string) {
		for _, hp := range hosts {
			h, _, err := net.SplitHostPort(hp)
			if err != nil {
				h = hp
			}
			if r := hostReach(h); r != reachLoopback {
				out = append(out, crossing{s.Name, what, hp, r, proofOnly(s)})
			}
		}
	}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		switch {
		case s.Database != nil:
			if s.Database.TLS == "off" {
				add(s, s.Database.Protocol, append([]string{s.Database.Address}, s.Database.Brokers...)...)
			}
		case s.isMail():
			if s.SMTP != nil && s.SMTP.TLS == "off" {
				add(s, "smtp", s.SMTP.Server)
			}
			if s.IMAP != nil && s.IMAP.TLS == "off" {
				add(s, "imap", s.IMAP.Server)
			}
			if s.POP3 != nil && s.POP3.TLS == "off" {
				add(s, "pop3", s.POP3.Server)
			}
		case s.DangerouslyAllowPlaintext:
			// A binding to 443 stays https (swapsOn): nothing crosses there.
			add(s, "http", slices.DeleteFunc(slices.Clone(s.Hosts), func(hp string) bool {
				_, port, _ := net.SplitHostPort(hp)
				return port == "443"
			})...)
		}
	}
	return out
}

// tokenRisk is a place an opted-in secret takes its next value from a
// plain http answer (takesPlain).
type tokenRisk struct {
	secret string
	what   string // "rotate" or "issued_by"
	host   string // host:port
	reach  reach  // never reachLoopback
}

// plainTokenRisks lists them, in config order: a rotating secret's
// bindings off 443 (a refresh goes there), an issued_by endpoint off
// 443 (its https:// URL names the port a plain request goes to) that an
// opted-in secret is bound to (only such a secret's swap sends a plain
// request there). Loopback takes none: nobody else is on that path.
func (c *Config) plainTokenRisks() []tokenRisk {
	var out []tokenRisk
	add := func(s *Secret, what, hp string) {
		h, port, err := net.SplitHostPort(hp)
		if err != nil || port == "443" {
			return
		}
		if r := hostReach(h); r != reachLoopback {
			out = append(out, tokenRisk{s.Name, what, hp, r})
		}
	}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if !s.takesPlain() {
			continue
		}
		if len(s.Rotate) > 0 {
			for _, hp := range s.Hosts {
				add(s, "rotate", hp)
			}
		}
		for _, hp := range c.plainEndpoints(s) {
			add(s, "issued_by", hp)
		}
	}
	return out
}

// plainEndpoints are s's issued_by endpoints (host:port) a plain
// request can reach (plainReaches), loopback included.
func (c *Config) plainEndpoints(s *Secret) []string {
	var out []string
	if s.IssuedBy == nil {
		return nil
	}
	for _, ep := range s.IssuedBy.endpoints() {
		if hp, _, err := tokenURL(ep.URL, true); err == nil && c.plainReaches(hp) {
			out = append(out, hp)
		}
	}
	return out
}

// plainReaches reports whether a plain request can carry a value to
// host:port hp: an opted-in secret is bound there off 443 (swapsOn).
func (c *Config) plainReaches(hp string) bool {
	h, port, err := net.SplitHostPort(hp)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(c.Secrets, func(o Secret) bool { return o.swapsOn(h, port, false) })
}

// warning is the risk's line for the proxy's log and doctor.
func (tr tokenRisk) warning() string {
	where := tr.host
	if tr.reach == reachPublic {
		where = "PUBLIC host " + tr.host
	}
	lost := ""
	if tr.what == "rotate" {
		lost = ", and the real one is lost"
	}
	return fmt.Sprintf("%s takes its next value from %s's answer over plain http (%s, dangerously_allow_plaintext): anyone on the path can forge that answer, and the proxy stores the forged value and sends it to %s's hosts from then on%s", tr.secret, where, tr.what, tr.secret, lost)
}

// fix is the safe way out: TLS.
func (tr tokenRisk) fix() string {
	return "serve " + tr.host + " over https (a private CA goes in extra_roots), then drop dangerously_allow_plaintext from " + tr.secret + " (a plain " + tr.what + " request is then refused before it goes)"
}

// warnPlainTokens logs one warning line per risk.
func warnPlainTokens(log *slog.Logger, risks []tokenRisk) {
	for _, tr := range risks {
		log.Warn(tr.warning(), "secret", tr.secret, "host", tr.host, "reach", tr.reach.String())
	}
}

// plainTakenMsg is the proxy's log line each time a value is taken from
// a plain http answer (rewriteTokens).
const plainTakenMsg = "value taken from a plain http answer (dangerously_allow_plaintext): anyone on the path could have forged it, and it is now stored or used as the secret's value toward its hosts"

// warnPlaintext logs one warning line per crossing.
func warnPlaintext(log *slog.Logger, crossings []crossing) {
	for _, cr := range crossings {
		log.Warn(cr.warning(), "secret", cr.secret, "host", cr.host, "reach", cr.reach.String())
	}
}

// relayWarned is what a mail relay last warned about: it reads its
// config again at each sign-in, so a change warns again.
type relayWarned struct {
	mu   sync.Mutex
	last string // the crossings warned, as text; "" before the first
}

// warn is a mail relay's warnPlaintext to its log w (nil: not open
// yet, nothing warned or recorded): its kind's ("smtp", "imap",
// "pop3") crossings of the accounts it serves, all of them, when they
// differ from those it last warned about.
func (rw *relayWarned) warn(w io.Writer, cfg *Config, what string, accts []*Secret) {
	if w == nil {
		return
	}
	mine := []crossing{}
	for _, cr := range cfg.plaintextCrossings() {
		if cr.what == what && slices.ContainsFunc(accts, func(s *Secret) bool { return s.Name == cr.secret }) {
			mine = append(mine, cr)
		}
	}
	key := fmt.Sprint(mine)
	rw.mu.Lock()
	changed := key != rw.last
	rw.last = key
	rw.mu.Unlock()
	if changed {
		warnPlaintext(slog.New(slog.NewJSONHandler(w, nil)), mine)
	}
}

// plaintextChecks is doctor's ⚠️ for each crossing, each plain token
// answer taken, and each other loosening the config holds (allow_md5,
// allow_cleartext). Warnings
// only: doctor's verdict stays the same.
func plaintextChecks(r *report, cfg *Config) {
	for _, cr := range cfg.plaintextCrossings() {
		r.warn(cr.warning(), cr.fix())
	}
	for _, tr := range cfg.plainTokenRisks() {
		r.warn(tr.warning(), tr.fix())
	}
	for i := range cfg.Secrets {
		s := &cfg.Secrets[i]
		if s.DangerouslyAllowPlaintext && s.Database == nil && !s.isMail() {
			plainHTTPChecks(r, s, cfg)
		}
		if s.Database == nil {
			continue
		}
		if s.Database.AllowMD5 {
			r.warn(s.Name+": postgres may log in with md5 (allow_md5), a weak hash anyone who captures the login can attack offline",
				"move the account to SCRAM on the server (password_encryption = scram-sha-256, then set the password again), then drop allow_md5")
		}
		if s.Database.AllowCleartext {
			r.warn(s.Name+": the relay sends the password itself when "+s.Database.Protocol+" asks for it (allow_cleartext), so the server, or whoever holds its certificate, reads it",
				"move the account to SCRAM (postgres) or caching_sha2_password (mysql), then drop allow_cleartext")
		}
	}
}

// warning is the crossing's line for the proxy's log and doctor: who
// can read the value, louder for a public host.
func (cr crossing) warning() string {
	if cr.proof { // what anyone reads is the traffic, not the password
		if cr.reach == reachPublic {
			return fmt.Sprintf("%s's traffic crosses in clear (%s, no TLS) to PUBLIC host %s: anyone on the path reads the queries and results (the login sends only a proof of the password)", cr.secret, cr.what, cr.host)
		}
		return fmt.Sprintf("%s's traffic crosses in clear (%s, no TLS) to %s: anyone on that network reads the queries and results (the login sends only a proof of the password)", cr.secret, cr.what, cr.host)
	}
	if cr.reach == reachPublic {
		return fmt.Sprintf("%s crosses in clear (%s, no TLS) to PUBLIC host %s: anyone on the path to %s reads %s", cr.secret, cr.what, cr.host, cr.host, cr.secret)
	}
	return fmt.Sprintf("%s crosses in clear (%s, no TLS) to %s: anyone on that network reads %s", cr.secret, cr.what, cr.host, cr.secret)
}

// fix is the safe way out of a crossing: TLS, with a private CA where
// the server has one.
func (cr crossing) fix() string {
	switch cr.what {
	case "http":
		return "serve " + cr.host + " over https (a private CA goes in extra_roots), then send https:// and drop dangerously_allow_plaintext"
	case "smtp", "imap", "pop3":
		return "give the server a certificate (a private CA goes in extra_roots), then set " + cr.what + `.tls to "starttls" or "implicit"`
	}
	return `give the server a certificate (server_ca names a private CA), then drop database.tls "off"`
}

// plainHTTPChecks warns where an HTTP secret's dangerously_allow_plaintext
// does nothing (only 443 bindings and no plain token answer, or a kind
// that needs TLS: a client certificate, seal, NTLM), or where it covers
// more hosts than
// the plain one: an https binding on a port other than 443 can be sent
// http:// too, so a plain host goes in a secret of its own.
func plainHTTPChecks(r *report, s *Secret, cfg *Config) {
	plain := 0
	for _, hp := range s.Hosts {
		if _, port, _ := net.SplitHostPort(hp); port != "443" {
			plain++
		}
	}
	plain += len(cfg.plainEndpoints(s)) // an issued_by endpoint that answers over plain http: the key does something there
	switch {
	case s.ClientCert != "" || len(s.Seal) > 0 || s.NTLM != nil:
		r.warn(s.Name+": dangerously_allow_plaintext does nothing here: a client certificate, seal and NTLM go only over https",
			"drop dangerously_allow_plaintext from "+s.Name)
	case plain == 0:
		r.warn(s.Name+": dangerously_allow_plaintext does nothing here: every binding is on 443, which always means https",
			"drop dangerously_allow_plaintext, or bind the plain host's own port (host:80) in a secret of its own")
	case len(s.Hosts) > 1:
		r.warn(s.Name+": dangerously_allow_plaintext covers all "+strconv.Itoa(len(s.Hosts))+" of its bindings: any of them on a port other than 443 takes http:// too",
			"move the plain host to a secret of its own, so the key covers only it")
	}
}
