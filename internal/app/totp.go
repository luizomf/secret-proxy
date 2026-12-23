package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 TOTP is HMAC-SHA1 by default; HMAC keeps SHA-1 sound here
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// TOTP (RFC 6238): the stored value is the seed of an authenticator
// app's entry, and the placeholder stands for its current code, made
// when the request goes out. The code goes wherever the binding's
// locations say (a login form's field, a JSON body, a header such as
// Gitea's X-Gitea-OTP); the seed never leaves the proxy.
type TOTP struct {
	// Algorithm: SHA1 (the default, and what nearly every site uses),
	// SHA256 or SHA512.
	Algorithm string `json:"algorithm,omitzero"`
	// Digits: 6 (default) to 8.
	Digits int `json:"digits,omitzero"`
	// Period: seconds a code lasts, 30 by default.
	Period int `json:"period,omitzero"`
	// Reuse: the server takes one code more than once in its period, so
	// requests in a period share it. Off, as RFC 6238 §5.2 has servers
	// work (Gitea does, its API included), each code goes out once: a
	// request in a period whose code already went (for this seed, under
	// any secret) waits for the next period.
	Reuse bool `json:"reuse,omitzero"`
}

const (
	totpDefaultDigits = 6
	totpDefaultPeriod = 30
	// totpMinSeed is the shortest seed accepted, in bytes: 80 bits, the
	// least sites hand out (RFC 4226 asks for 128).
	totpMinSeed = 10
)

// totpStoredPrefix marks a TOTP seed in the store, so a secret that
// loses its totp block refuses to send it (plain) instead of swapping
// the seed in as an ordinary value.
const totpStoredPrefix = "totp:"

// totpMargin: a code with less of its period left than this could reach
// a strict server (one that takes only the current period) after it
// ends, so the proxy waits for the next period instead.
var totpMargin = 2 * time.Second

func (t *TOTP) validate() error {
	switch strings.ToUpper(t.Algorithm) {
	case "", "SHA1", "SHA256", "SHA512":
		t.Algorithm = strings.ToUpper(t.Algorithm)
	default:
		return fmt.Errorf("totp: algorithm %q: SHA1, SHA256 or SHA512 (the otpauth:// URI's algorithm=, SHA1 when it has none)", t.Algorithm)
	}
	if t.Digits != 0 && (t.Digits < 6 || t.Digits > 8) {
		return fmt.Errorf("totp: digits %d: 6 to 8", t.Digits)
	}
	if t.Period != 0 && (t.Period < 10 || t.Period > 300) {
		return fmt.Errorf("totp: period %d: 10 to 300 seconds (30 nearly everywhere)", t.Period)
	}
	return nil
}

func (t *TOTP) alg() string {
	if t.Algorithm == "" {
		return "SHA1"
	}
	return strings.ToUpper(t.Algorithm)
}

func (t *TOTP) digits() int {
	if t.Digits == 0 {
		return totpDefaultDigits
	}
	return t.Digits
}

func (t *TOTP) period() int64 {
	if t.Period == 0 {
		return totpDefaultPeriod
	}
	return int64(t.Period)
}

// String names the parameters, for list, doctor and errors.
func (t *TOTP) String() string {
	s := fmt.Sprintf("%s, %d digits, %d s", t.alg(), t.digits(), t.period())
	if t.Reuse {
		s += ", reused within a period"
	}
	return s
}

// short names the parameters in one word, for list: SHA1/6/30s.
func (t *TOTP) short() string {
	s := fmt.Sprintf("%s/%d/%ds", t.alg(), t.digits(), t.period())
	if t.Reuse {
		s += "+reuse"
	}
	return s
}

// sameParams: a and b make the same codes from one seed.
func (t *TOTP) sameParams(o *TOTP) bool {
	return t.alg() == o.alg() && t.digits() == o.digits() && t.period() == o.period()
}

// code is the code for step (RFC 4226's HOTP of the step count).
func (t *TOTP) code(seed []byte, step int64) string {
	var h func() hash.Hash
	switch t.alg() {
	case "SHA256":
		h = sha256.New
	case "SHA512":
		h = sha512.New
	default:
		h = sha1.New
	}
	m := hmac.New(h, seed)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // G115: step counts periods since 1970, never negative
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range t.digits() {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", t.digits(), bin%mod)
}

// totpSeed decodes a stored seed (base32, as the store keeps it).
func totpSeed(stored string) ([]byte, error) {
	stored = strings.TrimPrefix(stored, totpStoredPrefix)
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(stored)
	if err != nil {
		return nil, errors.New("not base32 (letters A-Z and digits 2-7)")
	}
	if len(b) < totpMinSeed {
		return nil, fmt.Errorf("%d bytes, under the %d a TOTP seed has at least (16+ base32 characters)", len(b), totpMinSeed)
	}
	return b, nil
}

// totpInput reads a seed as a user has it: base32 as a site shows it
// (spaces, dashes, any case, padding), or an otpauth://totp/ URI, as a
// QR code holds it. It returns the seed as the store keeps it (base32,
// capitals, no padding) and, from a URI, the parameters it names (nil
// for a bare seed). Errors never quote the input.
func totpInput(in string) (string, *TOTP, error) {
	in = strings.TrimPrefix(strings.TrimSpace(in), totpStoredPrefix)
	var params *TOTP
	if len(in) >= 10 && strings.EqualFold(in[:10], "otpauth://") {
		var err error
		if in, params, err = totpURI(in); err != nil {
			return "", nil, err
		}
	}
	seed := strings.TrimRight(strings.ToUpper(strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, in)), "=")
	if _, err := totpSeed(seed); err != nil {
		return "", nil, fmt.Errorf("a TOTP seed that is %w", err)
	}
	return seed, params, nil
}

// totpURI reads an otpauth://totp/ URI: its secret and parameters. Its
// errors are fixed text: a URI part quoted back could be the seed.
func totpURI(in string) (string, *TOTP, error) {
	u, err := url.Parse(in)
	if err != nil {
		return "", nil, errors.New("an otpauth:// URI that doesn't parse")
	}
	switch strings.ToLower(u.Host) {
	case "totp":
	case "hotp":
		return "", nil, errors.New("an otpauth://hotp/ URI: HOTP codes count up with every use on the server, which the proxy can't follow; only time-based (totp) codes are made")
	default:
		return "", nil, errors.New("an otpauth:// URI that is neither totp nor hotp")
	}
	q := u.Query()
	params := &TOTP{Algorithm: strings.ToUpper(q.Get("algorithm"))}
	switch params.Algorithm {
	case "", "SHA1", "SHA256", "SHA512":
	default:
		return "", nil, errors.New("an otpauth:// URI whose algorithm isn't SHA1, SHA256 or SHA512")
	}
	for _, f := range []struct {
		name     string
		dst      *int
		min, max int
	}{{"digits", &params.Digits, 6, 8}, {"period", &params.Period, 10, 300}} {
		if !q.Has(f.name) {
			continue
		}
		n, err := strconv.Atoi(q.Get(f.name))
		if err != nil || n < f.min || n > f.max {
			return "", nil, fmt.Errorf("an otpauth:// URI whose %s isn't a number from %d to %d", f.name, f.min, f.max)
		}
		*f.dst = n
	}
	secret := q.Get("secret")
	if secret == "" {
		return "", nil, errors.New("an otpauth:// URI with no secret=")
	}
	return secret, params, nil
}

// totpValue is what `set` stores for a TOTP secret: the seed of in,
// whose URI (if it is one) must name the binding's parameters.
func (s *Secret) totpValue(in, cfgPath string) (string, error) {
	seed, params, err := totpInput(in)
	if err != nil {
		return "", err
	}
	if params != nil && !params.sameParams(s.TOTP) {
		want := totpJSON(params, s.TOTP.Reuse)
		return "", fmt.Errorf("the URI makes %s codes and %s's binding %s ones: set \"totp\": %s in %s's entry in %s, then run set again",
			params, s.Name, s.TOTP, want, s.Name, shellQuote(cfgPath))
	}
	return totpStoredPrefix + seed, nil
}

// totpJSON is the config block for params, as a user would write it.
func totpJSON(p *TOTP, reuse bool) string {
	var parts []string
	if p.alg() != "SHA1" {
		parts = append(parts, `"algorithm": "`+p.alg()+`"`)
	}
	if p.digits() != totpDefaultDigits {
		parts = append(parts, `"digits": `+strconv.Itoa(p.digits()))
	}
	if p.period() != totpDefaultPeriod {
		parts = append(parts, `"period": `+strconv.FormatInt(p.period(), 10))
	}
	if reuse {
		parts = append(parts, `"reuse": true`)
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// validateTOTPs checks every TOTP secret (validateTOTP), once each
// secret's own checks have passed: mail and database ones included,
// which have no totp of their own to refuse.
func (c *Config) validateTOTPs() error {
	for i := range c.Secrets {
		if s := &c.Secrets[i]; s.TOTP != nil {
			if err := c.validateTOTP(s); err != nil {
				return fmt.Errorf("secret %s: %w", s.Name, err)
			}
		}
	}
	return nil
}

// validateTOTP refuses what a TOTP secret can't be: anything that would
// write or use the stored value itself (the seed), or a second kind.
func (c *Config) validateTOTP(s *Secret) error {
	switch {
	case s.isMail() || s.Database != nil:
		return errors.New("totp goes on a secret sent in requests (placeholder, hosts, where the code goes), not on mail or database (smtp, imap, pop3)")
	case s.OAuth != nil || s.IssuedBy != nil || len(s.Rotate) > 0 || s.JWT != nil:
		return errors.New("totp doesn't go with oauth, issued_by, rotate or jwt (one kind per secret)")
	case s.ClientCert != "" || s.SigV4 != nil || s.Digest != nil || len(s.Seal) > 0:
		return errors.New("totp's seed only makes codes: not with client_cert, sigv4, digest or seal")
	case len(s.WebSocket) > 0 || s.WebSocketEvery:
		return errors.New("totp doesn't go with websocket (a message would carry the seed, not the code): put the code in headers, query, path, json, form or cookie")
	case len(s.GRPC) > 0:
		// Read before a gRPC call's messages arrive, the code would be
		// spent on every call to the method, a placeholder in it or not.
		return errors.New("totp doesn't go with grpc (every call to the method would spend a code): put the code in headers, query, path, json, form or cookie")
	case s.signer():
		return errors.New("totp doesn't go with azure, oci, hmac or ntlm: their value signs or answers a login, a seed's only makes codes")
	case s.CheckURL != "":
		return errors.New("totp takes no check_url: a code alone opens no GET, and each check would spend one; `secret-proxy check` compares the seed with your authenticator app instead")
	case c.signsFor(s.Name) != nil:
		return fmt.Errorf("%s's sigv4 names it as its secret_key, which a TOTP seed can't be", c.signsFor(s.Name).Name)
	}
	return s.TOTP.validate()
}

// totpSteps remembers, per seed, the last period whose code went out,
// so no code goes twice. It outlives config reloads; a restart forgets
// it.
type totpSteps struct {
	mu   sync.Mutex
	last map[string]int64 // totpKey -> the last period claimed
	sent map[string]int64 // totpKey -> the last period a reuse claim sent
}

// totpKey names a seed's codes of one length for totpSteps: periods of
// another length count differently, so they keep their own.
func totpKey(stored string, t *TOTP) string {
	return digest(strings.TrimPrefix(stored, totpStoredPrefix) + "\x00" + strconv.FormatInt(t.period(), 10))
}

// totpClaim is a period pick took for a seed, and what the seed's last
// period was before it (release puts that back).
type totpClaim struct {
	step  int64
	wait  time.Duration
	prev  int64
	had   bool
	reuse bool
}

// pick is the period whose code a request at now sends with the seed
// key names, and how long it waits for that period to start: the
// current one, or the next when the current is nearly over or its code
// already went out (unless t.Reuse). A request queued more than two
// periods out is refused, and takes none.
func (ts *totpSteps) pick(name, key string, t *TOTP, now time.Time) (totpClaim, error) {
	period := t.period()
	start := func(step int64) time.Time { return time.Unix(step*period, 0) }
	step := now.Unix() / period
	if start(step+1).Sub(now) < totpMargin {
		step++
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	last, seen := ts.last[key]
	if seen && !t.Reuse && step <= last {
		step = last + 1
	}
	wait := start(step).Sub(now)
	if wait > 2*time.Duration(period)*time.Second {
		return totpClaim{}, &refusal{
			fmt.Sprintf("%s: each code goes out once, one per %d s, and the next free one starts in %d s; retry then (if the server takes a code more than once, set \"reuse\": true in its \"totp\")", name, period, int(wait.Seconds())+1),
			name + " TOTP code queue full",
		}
	}
	if ts.last == nil {
		ts.last = map[string]int64{}
	}
	if !seen || step > last {
		ts.last[key] = step
	}
	if t.Reuse {
		// Its code goes out now, whatever a once-only claim on the same
		// period does after: release never rolls back past it.
		if ts.sent == nil {
			ts.sent = map[string]int64{}
		}
		ts.sent[key] = max(ts.sent[key], step)
	}
	return totpClaim{step, max(0, wait), last, seen, t.Reuse}, nil
}

// release gives back c's period when its request left before the code
// went out, unless a later request has claimed one since. A reuse claim
// is never given back (another request may share its code), and the
// state never goes back past a period a reuse claim sent.
func (ts *totpSteps) release(key string, c totpClaim) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if c.reuse || ts.last[key] != c.step {
		return
	}
	back, ok := c.prev, c.had
	if s, sent := ts.sent[key]; sent && (!ok || s > back) {
		back, ok = s, true
	}
	if ok {
		ts.last[key] = back
	} else {
		delete(ts.last, key)
	}
}

// totpCode is s's code for a request going out now.
func (p *Proxy) totpCode(ctx context.Context, secrets *store.Cache, s *Secret) (string, error) {
	stored, err := secrets.Get(s.Name)
	if err != nil {
		return "", err
	}
	seed, err := totpSeed(stored)
	if err != nil {
		return "", &tokenEndpointError{fmt.Sprintf("%s: the stored TOTP seed is %v (secret-proxy set %s, with the seed or the otpauth:// URI)", s.Name, err, s.Name)}
	}
	key := totpKey(stored, s.TOTP)
	c, err := p.totp.pick(s.Name, key, s.TOTP, time.Now())
	if err != nil {
		return "", err
	}
	if dl, ok := ctx.Deadline(); ok && c.wait > time.Until(dl) {
		p.totp.release(key, c)
		return "", &refusal{
			fmt.Sprintf("%s: its next free code starts in %d s, past how long this request may wait; retry then", s.Name, int(c.wait.Seconds())+1),
			s.Name + " TOTP code past the request's deadline",
		}
	}
	if c.wait > 0 {
		t := time.NewTimer(c.wait)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			// The client gave up waiting: its period is still unspent.
			p.totp.release(key, c)
			return "", &refusal{s.Name + ": the client left while the request waited for its TOTP code", s.Name + " TOTP wait abandoned"}
		}
	}
	return s.TOTP.code(seed, c.step), nil
}

// totpScrubPairs: a code is a few digits, which unrelated numbers in an
// answer (ids, lengths, timestamps) hold by chance, so it is scrubbed
// only where it stands quoted or alone in an element: as a JSON or
// attribute value ("123456", '123456') or an element's text
// (>123456<), the forms an echo of a submitted code takes.
func totpScrubPairs(code, placeholder string) []pair {
	return []pair{
		{`"` + code + `"`, `"` + placeholder + `"`},
		{`'` + code + `'`, `'` + placeholder + `'`},
		{`>` + code + `<`, `>` + placeholder + `<`},
	}
}

// totpSkew names a clock gap between this host and a server that
// refused a request carrying a TOTP code ("" when the clocks agree to
// within a third of the shortest period, or the answer has no Date).
func totpSkew(swaps []swap, date string, now time.Time) string {
	var t *TOTP
	for _, sw := range swaps {
		if sw.secret.TOTP != nil && (t == nil || sw.secret.TOTP.period() < t.period()) {
			t = sw.secret.TOTP
		}
	}
	if t == nil || date == "" {
		return ""
	}
	at, err := http.ParseTime(date)
	if err != nil {
		return ""
	}
	gap := at.Sub(now).Round(time.Second)
	if gap.Abs() < time.Duration(t.period())*time.Second/3 {
		return ""
	}
	side := "ahead of"
	if gap < 0 {
		side = "behind"
	}
	return fmt.Sprintf("the server's clock is %d s %s this host's, and TOTP codes last %d s: set this host's clock right (NTP)", int(gap.Abs().Seconds()), side, t.period())
}

// totpCheck is `check` for a TOTP secret (it has no check_url): a code
// is checked by the login that takes it, so check reads the seed, and
// on a terminal compares it with the code the user's authenticator app
// shows. It never prints a code.
func totpCheck(cfg *Config, s *Secret, self string, e SysEnv) error {
	st, err := e.newStore(cfg.Store)
	if err != nil {
		return err
	}
	set := self + " set " + s.Name
	v, err := st.Get(s.Name)
	switch {
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrEmpty):
		return fmt.Errorf("%s: no seed stored; store it (the seed or the otpauth:// URI): %s", s.Name, set)
	case err != nil:
		return fmt.Errorf("%s: can't read the store (%s): %w", s.Name, cfg.Store, err)
	}
	seed, err := totpSeed(v)
	if err != nil {
		return fmt.Errorf("%s: the stored TOTP seed is %w; store it again: %s", s.Name, err, set)
	}
	now := time.Now()
	fmt.Fprintf(e.out, "%s: TOTP seed stored (%s), codes %s; this host's clock reads %s\n", s.Name, cfg.Store, s.TOTP, now.UTC().Format(time.RFC3339))
	if e.tty {
		fmt.Fprint(e.err, "Type the code your authenticator app shows for it now, to compare (Enter to skip): ")
		line, _ := e.in.ReadString('\n')
		if typed := strings.Join(strings.Fields(line), ""); typed != "" {
			cur := now.Unix() / s.TOTP.period()
			for d := int64(-1); d <= 1; d++ {
				if hmac.Equal([]byte(typed), []byte(s.TOTP.code(seed, cur+d))) {
					fmt.Fprintf(e.out, "%s: matches the app's code; the proxy makes the same codes\n", s.Name)
					return nil
				}
			}
			return fmt.Errorf("%s: the app's code doesn't match: the stored seed, its parameters (%s) or this host's clock differ from the app's; store the seed again (%s), or set \"totp\" in %s's entry to the app's algorithm, digits and period",
				s.Name, s.TOTP, set, s.Name)
		}
	}
	fmt.Fprintf(e.out, "  check can't log in for you: the login that takes the code is the test (%s log -n 5 shows whether it was swapped)\n", self)
	return nil
}

// addTOTPFlags checks add's -totp and -totp-reuse against its other
// flags (s holds the locations they gave; header: -header was given;
// other: -prefix or -check was) and marks s a TOTP secret.
func (s *Secret) addTOTPFlags(totp, reuse, header, other bool) error {
	switch {
	case reuse && !totp:
		return errors.New("-totp-reuse goes with -totp")
	case !totp:
		return nil
	case s.SigV4 != nil || s.ClientCert != "" || s.Digest != nil || other || len(s.WebSocket) > 0:
		return errors.New("-totp goes without -sigv4, -client-cert, -digest, -websocket, -prefix and -check: its placeholder stands for a code, sent where -form, -json, -header, -query, -path or -cookie says (check compares the seed with your authenticator app)")
	case !header && !s.located():
		return errors.New("-totp needs where the code goes: -form NAME (a login form's field), -json P, -header NAME, -query NAME, -path T or -cookie NAME")
	}
	s.TOTP = &TOTP{Reuse: reuse}
	return nil
}

// addTOTPValue is the seed add stores for a TOTP secret (v as is for any
// other): from an otpauth:// URI, whose parameters become s's.
func (s *Secret) addTOTPValue(v string) (string, error) {
	if s.TOTP == nil {
		return v, nil
	}
	seed, params, err := totpInput(v)
	if err != nil {
		return "", fmt.Errorf("%w; nothing stored", err)
	}
	if params != nil {
		params.Reuse = s.TOTP.Reuse
		s.TOTP = params
	}
	return totpStoredPrefix + seed, nil
}

// plain is what a secret without a totp block gets from the store: v,
// unless v is a TOTP seed (marked in the store), which fails closed
// instead of being sent as an ordinary value.
func (s *Secret) plain(v string, err error) (string, error) {
	if err == nil && s.TOTP == nil && strings.HasPrefix(v, totpStoredPrefix) {
		return "", &refusal{
			s.Name + "'s stored value is a TOTP seed, and its binding has no \"totp\" block: put the block back (it sends the current code), or store the value it should send: secret-proxy set " + s.Name,
			s.Name + " TOTP seed without a totp block",
		}
	}
	return v, err
}

// totpLast is swaps with the TOTP ones moved to the end, in the order
// their values are read: a slow token renewal before a code can't age
// it past its margin.
func totpLast(swaps []swap) []swap {
	out := make([]swap, 0, len(swaps))
	for _, sw := range swaps {
		if sw.secret.TOTP == nil {
			out = append(out, sw)
		}
	}
	for _, sw := range swaps {
		if sw.secret.TOTP != nil {
			out = append(out, sw)
		}
	}
	return out
}

// totpLogPairs is pairs plus the bare code of each TOTP swap in the
// query or path, for a log line that quotes the URL: there the code
// stands unquoted, where the response scrub leaves it.
func totpLogPairs(pairs []pair, swaps []swap, vals map[*Secret]string) []pair {
	out := slices.Clone(pairs)
	for _, sw := range swaps {
		if sw.secret.TOTP != nil && (sw.part == partQuery || sw.part == partPath) && vals[sw.secret] != "" {
			out = append(out, pair{vals[sw.secret], sw.secret.Placeholder})
		}
	}
	return out
}
