package app

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // G501: NTLM is built on MD5 (MS-NLMP); not a choice
	"crypto/rc4" //nolint:gosec // G503: NTLM's key exchange is RC4 (MS-NLMP); not a choice
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"sync"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:gosec,staticcheck // G506, SA1019: NTLM's password hash is MD4 (MS-NLMP); not a choice
)

// NTLM (Windows' HTTP login, MS-NLMP): an ntlm secret's value is the
// account's password, and its placeholder the password the client logs
// in with. NTLM authenticates a connection, not a request, so a client
// connection that starts an NTLM login on a host with an ntlm binding is
// pinned to one upstream connection of its own (never the shared pool)
// from its NEGOTIATE on: the server's CHALLENGE comes back on it, and the
// AUTHENTICATE goes out on it with the NTLMv2 response the client hashed
// from the placeholder checked, then made again from the real password,
// its session key and MIC with it. A channel binding (Extended
// Protection) the client made of the proxy's certificate becomes the
// upstream's. Every later request on the connection is the binding's:
// checked against its hosts, grants and scope, and logged as using it.
// NTLMv1 and an NTLM wrapped in SPNEGO are refused by name.

// NTLM is a secret's NTLM login: the account the password is for.
type NTLM struct {
	Username string `json:"username"`
	Domain   string `json:"domain,omitzero"` // "": any domain the client names
}

func (s *Secret) validateNTLM() error {
	n := s.NTLM
	if n == nil {
		return nil
	}
	bad := func(v string) bool {
		return strings.ContainsAny(v, `"/\[]:;|=,+*?<>@`) || strings.ContainsFunc(v, isCtl)
	}
	switch {
	case n.Username == "" || bad(n.Username):
		return errors.New("ntlm needs username: the account's name, without its domain (no \\ / @ and the like)")
	case bad(n.Domain):
		return errors.New("ntlm domain: a NetBIOS or DNS domain name, nothing else")
	}
	return s.signerAlone("ntlm")
}

// NTLM's message types and flags.
const (
	ntlmNegotiate    = 1
	ntlmChallenge    = 2
	ntlmAuthenticate = 3

	ntlmUnicode = 0x00000001
	ntlmKeyExch = 0x40000000
)

var ntlmSig = []byte("NTLMSSP\x00")

// ntlmConn is one client connection's NTLM state: the upstream
// connection it is pinned to, and the login under way or done.
type ntlmConn struct {
	mu        sync.Mutex
	pin       bool            // a connection-bound login started here
	from      *http.Transport // the shared transport t was made from
	t         *http.Transport // one connection, HTTP/1.1, this client's alone
	old       []*http.Transport
	negotiate []byte // the NEGOTIATE sent, awaiting its CHALLENGE
	challenge []byte // the CHALLENGE that came back
	cert      *x509.Certificate
	authed    string // the secret the upstream connection is logged in as
}

type ntlmConnKey struct{}

// newNTLMConn is a client connection's NTLM state, for its requests'
// context; done releases its upstream connections.
func newNTLMConn() (*ntlmConn, func()) {
	nc := &ntlmConn{}
	return nc, func() {
		nc.mu.Lock()
		defer nc.mu.Unlock()
		nc.retire()
		for _, t := range nc.old {
			t.CloseIdleConnections()
		}
	}
}

// retire leaves the upstream connection, logged in or not, out of every
// later request (closed once idle, at the latest when the client's
// connection ends); the next one pinned starts unauthenticated.
func (nc *ntlmConn) retire() {
	if nc.t != nil {
		nc.t.CloseIdleConnections()
		nc.old = append(nc.old, nc.t)
	}
	nc.t, nc.from, nc.authed, nc.negotiate, nc.challenge, nc.cert = nil, nil, "", nil, nil, nil
}

func connNTLM(r *http.Request) *ntlmConn {
	nc, _ := r.Context().Value(ntlmConnKey{}).(*ntlmConn)
	return nc
}

// upstreamFor is the transport a request goes upstream on: shared, or
// once a login pinned its client connection, a copy of it (the same
// dial and client certificate) holding one HTTP/1.1 connection. A
// request that would take another shared transport (another client
// certificate) gets a fresh copy of that one, unauthenticated.
func upstreamFor(r *http.Request, shared *http.Transport) *http.Transport {
	nc := connNTLM(r)
	if nc == nil || r.ProtoMajor != 1 {
		if carriesLogin(r) {
			return oneShot(shared)
		}
		return shared
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	if !nc.pin {
		return shared
	}
	if nc.t != nil && nc.from != shared {
		nc.retire()
	}
	if nc.t == nil {
		t := http1Only(shared)
		t.MaxConnsPerHost, t.MaxIdleConnsPerHost = 1, 1
		nc.t, nc.from = t, shared
	}
	return nc.t
}

// pinNTLM pins a client connection that starts a connection-bound login
// (NTLM, Negotiate) over HTTP/1.1 to an upstream connection of its own,
// from that request on, whether or not the proxy answers for the login:
// a pooled connection a client logged in on would let the next client
// that draws it speak as that login. Any login token on a connection
// already logged in (a new login, or a stray AUTHENTICATE for whatever
// account) starts on a new upstream connection, logged out: only a
// request without one speaks as the login (ntlmCarry). Over HTTP/2 or
// plain HTTP, upstreamFor sends such a request on a connection of its
// own instead.
func pinNTLM(r *http.Request) {
	nc := connNTLM(r)
	if nc == nil || r.ProtoMajor != 1 || !carriesLogin(r) {
		return
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.pin = true
	if nc.authed != "" {
		nc.retire()
	}
}

// carriesLogin: r has a connection-bound login (NTLM or Negotiate).
func carriesLogin(r *http.Request) bool {
	for _, v := range r.Header.Values("Authorization") {
		scheme, _, _ := strings.Cut(v, " ")
		if strings.EqualFold(scheme, "NTLM") || strings.EqualFold(scheme, "Negotiate") {
			return true
		}
	}
	return false
}

// oneShot is a copy of shared that closes its connection after the
// request, over HTTP/1.1: for a login over HTTP/2 or plain HTTP, which
// nothing pins, so no later request draws the connection it logged in
// on. Nothing keeps it: it holds no idle connection.
func oneShot(shared *http.Transport) *http.Transport {
	t := http1Only(shared)
	t.DisableKeepAlives = true
	return t
}

// http1Only is a copy of shared that speaks HTTP/1.1 only.
func http1Only(shared *http.Transport) *http.Transport {
	t := shared.Clone()
	if t.DialTLSContext != nil {
		t.DialTLSContext = keepingHeadDial(t) // the copy's TLS config, not shared's
	}
	t.ForceAttemptHTTP2 = false
	t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	t.HTTP2 = nil
	t.Protocols = new(http.Protocols)
	t.Protocols.SetHTTP1(true)
	if t.TLSClientConfig != nil {
		t.TLSClientConfig.NextProtos = []string{"http/1.1"}
	}
	return t
}

// ntlmToken reads an NTLM message from an Authorization value (NTLM, or
// Negotiate carrying raw NTLMSSP as IIS takes it): its bytes and type,
// 0 for none. spnego is a Negotiate token that isn't NTLMSSP (SPNEGO,
// Kerberos).
func ntlmToken(v string) (msg []byte, typ uint32, spnego bool) {
	scheme, tok, ok := strings.Cut(v, " ")
	if !ok || !strings.EqualFold(scheme, "NTLM") && !strings.EqualFold(scheme, "Negotiate") {
		return nil, 0, false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tok))
	if err != nil || len(b) < 12 || !bytes.Equal(b[:8], ntlmSig) {
		return nil, 0, strings.EqualFold(scheme, "Negotiate") && err == nil && len(b) > 0
	}
	return b, binary.LittleEndian.Uint32(b[8:12]), false
}

// ntlmField is a message's (len, maxlen, offset) field at off: its bytes.
func ntlmField(m []byte, off int) (start, end int, ok bool) {
	if len(m) < off+8 {
		return 0, 0, false
	}
	n := int(binary.LittleEndian.Uint16(m[off:]))
	o := int(binary.LittleEndian.Uint32(m[off+4:]))
	if o < 0 || n < 0 || o+n > len(m) || o > len(m) {
		return 0, 0, false
	}
	return o, o + n, true
}

func ntlmString(b []byte, unicode bool) string {
	if !unicode {
		return string(b)
	}
	if len(b)%2 != 0 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return b
}

func hmacMD5(key []byte, data ...[]byte) []byte {
	m := hmac.New(md5.New, key)
	for _, d := range data {
		m.Write(d)
	}
	return m.Sum(nil)
}

// ntowfv2 is NTLMv2's response key: HMAC-MD5 over the user and domain,
// keyed by the MD4 of the password.
func ntowfv2(password, user, domain string) []byte {
	h := md4.New() //nolint:gosec // G406: MS-NLMP's NTOWF; not a choice
	h.Write(utf16le(password))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

// ntlmAuth is an AUTHENTICATE message, parsed: where each field sits.
type ntlmAuth struct {
	msg                    []byte
	flags                  uint32
	user, domain           string
	lm0, lm1, nt0, nt1     int // LmChallengeResponse, NtChallengeResponse spans
	key0, key1             int // EncryptedRandomSessionKey span
	mic                    bool
	unicode                bool
	payloadStart, avStart  int // where the payload starts; the AV pairs in the NT response
	chanBind0, chanBind1   int // MsvAvChannelBindings' value span (0, 0: none)
	avFlagsMIC, hasTimeAVP bool
}

func parseNTLMAuth(m []byte) (*ntlmAuth, error) {
	a := &ntlmAuth{msg: m}
	if len(m) < 64 {
		return nil, errors.New("a short AUTHENTICATE")
	}
	a.flags = binary.LittleEndian.Uint32(m[60:])
	a.unicode = a.flags&ntlmUnicode != 0
	var ok [6]bool
	var d0, d1, u0, u1 int
	a.lm0, a.lm1, ok[0] = ntlmField(m, 12)
	a.nt0, a.nt1, ok[1] = ntlmField(m, 20)
	d0, d1, ok[2] = ntlmField(m, 28)
	u0, u1, ok[3] = ntlmField(m, 36)
	_, _, ok[4] = ntlmField(m, 44)
	a.key0, a.key1, ok[5] = ntlmField(m, 52)
	for _, o := range ok {
		if !o {
			return nil, errors.New("an AUTHENTICATE with a field out of bounds")
		}
	}
	a.payloadStart = len(m)
	for _, off := range []int{12, 20, 28, 36, 44, 52} {
		s, e, _ := ntlmField(m, off)
		if e > s && s < a.payloadStart {
			a.payloadStart = s
		}
	}
	a.mic = a.payloadStart >= 88
	a.user, a.domain = ntlmString(m[u0:u1], a.unicode), ntlmString(m[d0:d1], a.unicode)
	nt := m[a.nt0:a.nt1]
	if len(nt) == 24 {
		return a, errNTLMv1
	}
	// NTProofStr(16), then 01 01 Z(6) Time(8) ClientChallenge(8) Z(4),
	// then the AV pairs.
	if len(nt) < 16+28+4 || nt[16] != 1 || nt[17] != 1 {
		return a, errors.New("an NTLMv2 response the proxy can't read")
	}
	a.avStart = a.nt0 + 16 + 28
	for i := a.avStart; i+4 <= a.nt1; {
		id := binary.LittleEndian.Uint16(m[i:])
		n := int(binary.LittleEndian.Uint16(m[i+2:]))
		if i+4+n > a.nt1 {
			return a, errors.New("an NTLMv2 response with a broken AV pair")
		}
		switch id {
		case 0: // MsvAvEOL
			i = a.nt1
			continue
		case 6: // MsvAvFlags: 0x2, a MIC
			if n == 4 && binary.LittleEndian.Uint32(m[i+4:])&2 != 0 {
				a.avFlagsMIC = true
			}
		case 7: // MsvAvTimestamp
			a.hasTimeAVP = true
		case 10: // MsvAvChannelBindings
			if n == 16 {
				a.chanBind0, a.chanBind1 = i+4, i+4+16
			}
		}
		i += 4 + n
	}
	if a.avFlagsMIC && !a.mic {
		return a, errors.New("an AUTHENTICATE that claims a MIC and has no room for one")
	}
	return a, nil
}

var errNTLMv1 = errors.New("NTLMv1")

// ntlmChallengeOf reads a CHALLENGE's server challenge.
func ntlmChallengeOf(m []byte) ([]byte, bool) {
	if len(m) < 32 || !bytes.Equal(m[:8], ntlmSig) || binary.LittleEndian.Uint32(m[8:]) != ntlmChallenge {
		return nil, false
	}
	return m[24:32], true
}

// tlsEndPoint is RFC 5929's tls-server-end-point binding of cert: its
// hash, SHA-256 unless its signature uses a stronger one.
func tlsEndPoint(cert *x509.Certificate) []byte {
	var sum []byte
	switch cert.SignatureAlgorithm {
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		s := sha512.Sum384(cert.Raw)
		sum = s[:]
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		s := sha512.Sum512(cert.Raw)
		sum = s[:]
	default:
		s := sha256.Sum256(cert.Raw)
		sum = s[:]
	}
	return append([]byte("tls-server-end-point:"), sum...)
}

// channelBindingHash is MsvAvChannelBindings' value: the MD5 of a
// gss_channel_bindings_struct holding only application data.
func channelBindingHash(app []byte) []byte {
	b := make([]byte, 20, 20+len(app))
	binary.LittleEndian.PutUint32(b[16:], uint32(len(app))) //nolint:gosec // G115: a prefix and a hash, under 100 bytes
	s := md5.Sum(append(b, app...))                         //nolint:gosec // G401: MS-NLMP hashes channel bindings with MD5; not a choice
	return s[:]
}

type ntlmJob struct {
	s            *Secret
	nc           *ntlmConn
	carry        bool // a later request on a logged-in connection: nothing to sign
	auth         *ntlmAuth
	client, ours string // the AUTHENTICATE as sent, and as the proxy made it (base64)
}

func (j *ntlmJob) key() *Secret  { return j.s }
func (j *ntlmJob) pairs() []pair { return sigPairs(j.ours, j.client) }

// planNTLM handles NTLM on a client connection: a NEGOTIATE pins it, an
// AUTHENTICATE hashed from an ntlm secret's placeholder becomes a job,
// and a logged-in connection's later requests are its secret's. Only
// over TLS: a login is a connection's, and only an intercepted TLS
// connection is pinned (plain http carries no NTLM state either; this
// says so where the logins are planned).
func planNTLM(c *Config, here func(*Secret) bool, tls bool, r *http.Request) (resignJob, error) {
	if !tls {
		return nil, errNoJob
	}
	nc := connNTLM(r)
	var mine []*Secret
	for i := range c.Secrets {
		if s := &c.Secrets[i]; s.NTLM != nil && here(s) {
			mine = append(mine, s)
		}
	}
	if nc == nil || len(mine) == 0 && nc.loggedIn() == "" {
		return nil, errNoJob
	}
	var msg []byte
	var typ uint32
	auths := r.Header.Values("Authorization")
	for _, v := range auths {
		m, t, spnego := ntlmToken(v)
		if spnego && len(mine) > 0 {
			return nil, ntlmRefusal("a Negotiate login that isn't raw NTLM (SPNEGO or Kerberos), which the proxy doesn't answer for; use NTLM (curl --ntlm)")
		}
		if t != 0 {
			msg, typ = m, t
		}
	}
	if typ == 0 {
		return ntlmCarry(c, here, nc)
	}
	if len(mine) == 0 {
		return nil, errNoJob // the client's own login, to a host no ntlm binding is for
	}
	if len(auths) > 1 {
		return nil, ntlmRefusal("an NTLM login among several Authorization headers")
	}
	if r.ProtoMajor != 1 {
		return nil, ntlmRefusal("an NTLM login over HTTP/2, where no connection is a login; NTLM needs HTTP/1.1")
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	switch typ {
	case ntlmNegotiate:
		// Which secret the login is for shows in its AUTHENTICATE; for
		// now the connection waits for the CHALLENGE (ntlmAnswer).
		nc.negotiate, nc.challenge, nc.cert = msg, nil, nil
		return nil, errNoJob
	case ntlmAuthenticate:
		return ntlmLogin(mine, nc, msg)
	default:
		return nil, ntlmRefusal("an NTLM message the client doesn't send")
	}
}

// ntlmLogin is an AUTHENTICATE's job: one hashed from the placeholder
// of one of mine, for its account. nc is locked.
func ntlmLogin(mine []*Secret, nc *ntlmConn, msg []byte) (resignJob, error) {
	// The account first: another one's login is the client's own, sent
	// as it came whatever its shape.
	a, err := parseNTLMAuth(msg)
	if a == nil {
		return nil, errNoJob
	}
	var accounts []*Secret
	for _, m := range mine {
		if strings.EqualFold(m.NTLM.Username, a.user) && (m.NTLM.Domain == "" || strings.EqualFold(m.NTLM.Domain, a.domain)) {
			accounts = append(accounts, m)
		}
	}
	if len(accounts) == 0 {
		return nil, errNoJob
	}
	if errors.Is(err, errNTLMv1) {
		return nil, resignRefusal(accounts[0], "an NTLMv1 login, which the proxy doesn't answer for (NTLMv2 only)")
	}
	if err != nil {
		return nil, resignRefusal(accounts[0], err.Error())
	}
	ch, ok := ntlmChallengeOf(nc.challenge)
	if !ok || nc.negotiate == nil {
		return nil, resignRefusal(accounts[0], "an NTLM AUTHENTICATE without the proxy having seen its NEGOTIATE and CHALLENGE on this connection (start the login again)")
	}
	for _, s := range accounts { // the one whose placeholder made it
		key := ntowfv2(s.Placeholder, a.user, a.domain)
		if hmac.Equal(hmacMD5(key, ch, msg[a.nt0+16:a.nt1]), msg[a.nt0:a.nt0+16]) {
			return &ntlmJob{s: s, nc: nc, auth: a}, nil
		}
	}
	return nil, resignRefusal(accounts[0], "log in with the placeholder `secret-proxy env` gives as the password, never the real one: an NTLM login as "+a.user+" doesn't verify with it")
}

// ntlmRefusal refuses an NTLM login before it names its account.
func ntlmRefusal(why string) error {
	return &refusal{why + " (a host with an ntlm binding); nothing sent", "NTLM login refused"}
}

// ntlmCarry is a request without a login on a connection logged in:
// it speaks as the secret it logged in with, and is held to that binding
// as if it carried it.
func ntlmCarry(c *Config, here func(*Secret) bool, nc *ntlmConn) (resignJob, error) {
	name := nc.loggedIn()
	if name == "" {
		return nil, errNoJob
	}
	s := c.secret(name)
	if s == nil {
		return nil, &refusal{"the NTLM login of this connection was " + name + "'s, no longer in the config: open a new connection; nothing sent", name + " NTLM login gone"}
	}
	if !here(s) {
		return nil, resignRefusal(s, "a request on a connection logged in as "+name+" that its hosts, scope or grant don't allow (`secret-proxy list` shows them); send it on a connection of its own")
	}
	return &ntlmJob{s: s, nc: nc, carry: true}, nil
}

func (nc *ntlmConn) loggedIn() string {
	nc.mu.Lock()
	defer nc.mu.Unlock()
	return nc.authed
}

// sign writes the AUTHENTICATE the real password makes: the same
// message, its NTLMv2 and LMv2 responses, session key and MIC made again
// (each the same size), and its channel binding the upstream's.
func (j *ntlmJob) sign(out *http.Request, value string, _ *outgoing) error {
	if j.carry {
		return nil
	}
	nc, a := j.nc, j.auth
	nc.mu.Lock()
	defer nc.mu.Unlock()
	ch, _ := ntlmChallengeOf(nc.challenge)
	m := bytes.Clone(a.msg)
	phKey, realKey := ntowfv2(j.s.Placeholder, a.user, a.domain), ntowfv2(value, a.user, a.domain)
	phProof := a.msg[a.nt0 : a.nt0+16]
	if a.chanBind0 > 0 && !bytes.Equal(m[a.chanBind0:a.chanBind1], make([]byte, 16)) {
		if nc.cert == nil {
			return errors.New("ntlm: no upstream certificate to bind to")
		}
		copy(m[a.chanBind0:a.chanBind1], channelBindingHash(tlsEndPoint(nc.cert)))
	}
	proof := hmacMD5(realKey, ch, m[a.nt0+16:a.nt1])
	copy(m[a.nt0:], proof)
	if a.lm1-a.lm0 == 24 && !bytes.Equal(m[a.lm0:a.lm1], make([]byte, 24)) {
		cc := m[a.lm1-8 : a.lm1]
		copy(m[a.lm0:], hmacMD5(realKey, ch, cc))
	}
	phBase, realBase := hmacMD5(phKey, phProof), hmacMD5(realKey, proof)
	phExported, realExported := phBase, realBase
	if a.flags&ntlmKeyExch != 0 && a.key1-a.key0 == 16 {
		c1, _ := rc4.NewCipher(phBase) //nolint:gosec // G405: MS-NLMP's key exchange; not a choice
		exported := make([]byte, 16)
		c1.XORKeyStream(exported, a.msg[a.key0:a.key1])
		c2, _ := rc4.NewCipher(realBase) //nolint:gosec // G405: MS-NLMP's key exchange; not a choice
		c2.XORKeyStream(m[a.key0:a.key1], exported)
		phExported, realExported = exported, exported
	}
	if a.avFlagsMIC {
		zero := func(b []byte) []byte {
			b = bytes.Clone(b)
			copy(b[72:88], make([]byte, 16))
			return b
		}
		if !hmac.Equal(hmacMD5(phExported, nc.negotiate, nc.challenge, zero(a.msg)), a.msg[72:88]) {
			return errors.New("ntlm: the client's MIC doesn't verify (the proxy saw other messages than it did)")
		}
		copy(m[72:88], hmacMD5(realExported, nc.negotiate, nc.challenge, zero(m)))
	}
	scheme, tok, _ := strings.Cut(out.Header.Get("Authorization"), " ")
	j.client, j.ours = strings.TrimSpace(tok), base64.StdEncoding.EncodeToString(m)
	out.Header.Set("Authorization", scheme+" "+j.ours)
	return nil
}

// response reads the server's answer: a NEGOTIATE's CHALLENGE (and the
// certificate it came over), an AUTHENTICATE's verdict: anything but
// 401 leaves the upstream connection logged in (a redirect or a 404
// after the login too).
func (j *ntlmJob) response(resp *http.Response) {
	nc := j.nc
	nc.mu.Lock()
	defer nc.mu.Unlock()
	switch {
	case j.carry:
	case resp.StatusCode != http.StatusUnauthorized:
		nc.authed, nc.negotiate, nc.challenge = j.s.Name, nil, nil
	default: // refused: nothing on that connection is this login's
		nc.retire()
	}
}

// ntlmAnswer reads the server's answer for NTLM: a NEGOTIATE's
// CHALLENGE (and the certificate it came over), kept with the client's
// connection, or an AUTHENTICATE's verdict.
func ntlmAnswer(rj resignJob, r *http.Request, resp *http.Response) {
	if nj, ok := rj.(*ntlmJob); ok {
		nj.response(resp)
		return
	}
	nc := connNTLM(r)
	if nc == nil || resp.StatusCode != http.StatusUnauthorized {
		return
	}
	nc.mu.Lock()
	defer nc.mu.Unlock()
	if nc.negotiate == nil || nc.challenge != nil {
		return
	}
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if m, t, _ := ntlmToken(v); t == ntlmChallenge {
			nc.challenge = m
			if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
				nc.cert = resp.TLS.PeerCertificates[0]
			}
		}
	}
}

// ntlmLoggedIn: r's client connection is logged in with an ntlm secret.
func ntlmLoggedIn(r *http.Request) bool {
	nc := connNTLM(r)
	return nc != nil && nc.loggedIn() != ""
}
