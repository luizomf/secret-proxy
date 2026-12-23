package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base32"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

const phTOTP = "totpproxymanagedLOGINOTP00000"

// TestTOTPVectors: RFC 6238 Appendix B, every algorithm at 8 digits,
// each with the seed length the RFC gives it.
func TestTOTPVectors(t *testing.T) {
	seeds := map[string][]byte{
		"SHA1":   []byte("12345678901234567890"),
		"SHA256": []byte("12345678901234567890123456789012"),
		"SHA512": []byte("1234567890123456789012345678901234567890123456789012345678901234"),
	}
	for _, tc := range []struct {
		at   int64
		want map[string]string
	}{
		{59, map[string]string{"SHA1": "94287082", "SHA256": "46119246", "SHA512": "90693936"}},
		{1111111109, map[string]string{"SHA1": "07081804", "SHA256": "68084774", "SHA512": "25091201"}},
		{1111111111, map[string]string{"SHA1": "14050471", "SHA256": "67062674", "SHA512": "99943326"}},
		{1234567890, map[string]string{"SHA1": "89005924", "SHA256": "91819424", "SHA512": "93441116"}},
		{2000000000, map[string]string{"SHA1": "69279037", "SHA256": "90698825", "SHA512": "38618901"}},
		{20000000000, map[string]string{"SHA1": "65353130", "SHA256": "77737706", "SHA512": "47863826"}},
	} {
		for alg, want := range tc.want {
			tt := &TOTP{Algorithm: alg, Digits: 8}
			if got := tt.code(seeds[alg], tc.at/30); got != want {
				t.Errorf("%s at %d: %s, want %s", alg, tc.at, got, want)
			}
		}
	}
	// 6 digits: the last six of the 8-digit code (same truncation).
	if got := (&TOTP{}).code(seeds["SHA1"], 59/30); got != "287082" {
		t.Errorf("6 digits: %s", got)
	}
}

// TestTOTPInput: a seed as sites show it, or an otpauth:// URI, becomes
// the stored base32; what isn't one is refused without quoting it.
func TestTOTPInput(t *testing.T) {
	const want = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	for _, in := range []string{
		want, "jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp", " JBSW-Y3DP-EHPK-3PXP-JBSW-Y3DP-EHPK-3PXP\n",
		"otpauth://totp/Gitea:me?secret=" + want + "&issuer=Gitea",
	} {
		got, params, err := totpInput(in)
		if err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
		if strings.HasPrefix(in, "otpauth") && (params == nil || params.String() != "SHA1, 6 digits, 30 s") {
			t.Errorf("%q: params %v", in, params)
		}
		if !strings.HasPrefix(in, "otpauth") && params != nil {
			t.Errorf("a bare seed gave params %v", params)
		}
	}
	if got, _, _ := totpInput(totpStoredPrefix + want); got != want {
		t.Errorf("a stored seed read back: %q", got)
	}
	got, params, err := totpInput("OTPAUTH://totp/x?secret=" + strings.ToLower(want) + "&algorithm=sha256&digits=8&period=60")
	if err != nil || got != want || params.String() != "SHA256, 8 digits, 60 s" {
		t.Errorf("URI with params: %q %v %v", got, params, err)
	}
	padded := base32.StdEncoding.EncodeToString([]byte("0123456789a")) // 11 bytes: padded
	if got, _, err := totpInput(padded); err != nil || got != strings.TrimRight(padded, "=") {
		t.Errorf("padded: %q %v", got, err)
	}
	const secretish = "SECRETISHVALUE"
	for in, msg := range map[string]string{
		"otpauth://hotp/x?secret=" + want + "&counter=1":     "HOTP",
		"otpauth://totp/x?issuer=" + secretish:               "no secret=",
		"otpauth://totp/x?secret=" + want + "&digits=12":     "digits isn't a number from 6 to 8",
		"otpauth://totp/x?secret=" + want + "&algorithm=MD5": "SHA1, SHA256 or SHA512",
		"otpauth://totp/x?secret=" + want + "&period=x":      "period isn't a number",
		"not base32 at all! " + secretish:                    "not base32",
		"JBSWY3DPEHPK3PXP" + "1":                             "not base32",
		"JBSWY3DPEHPK":                                       "under the 10",
		// A seed smuggled into another parameter is never quoted back.
		"otpauth://totp/x?algorithm=SHA1%26secret%3D" + secretish + "&secret=" + want: "algorithm",
		"otpauth://totp/x?secret=" + want + "&digits=" + secretish:                    "digits",
		"otpauth://totp/x?secret=" + want + "&period=" + secretish:                    "period",
		"otpauth://totp/x?secret=" + want + "&digits=0":                               "digits",
		"otpauth://totp/x?secret=" + want + "&period=0":                               "period",
		"otpauth://%zz/" + secretish:                                                  "doesn't parse",
		"otpauth://" + secretish + "/x?secret=" + want:                                "neither totp nor hotp",
	} {
		_, _, err := totpInput(in)
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: want %q, got %v", in, msg, err)
		} else if strings.Contains(err.Error(), secretish) || strings.Contains(err.Error(), want) {
			t.Errorf("%q: the error quotes the input: %v", in, err)
		}
	}
}

// TestTOTPPick: the current period, the next when the current is nearly
// over or its code already went for that seed (under any secret); reuse
// shares a period's code; a queue past two periods is refused; a claim
// released (the client left while it waited) is free again.
func TestTOTPPick(t *testing.T) {
	var ts totpSteps
	tt := &TOTP{}
	at := func(sec float64) time.Time { return time.Unix(0, int64(sec*float64(time.Second))) }
	pick := func(name, key string, tt *TOTP, now time.Time) (int64, time.Duration) {
		t.Helper()
		c, err := ts.pick(name, key, tt, now)
		if err != nil {
			t.Fatal(err)
		}
		return c.step, c.wait
	}
	if s, w := pick("A", "s1", tt, at(3000*30+5)); s != 3000 || w != 0 {
		t.Errorf("mid-period: %d %v", s, w)
	}
	if s, w := pick("A", "s1", tt, at(3000*30+6)); s != 3001 || w != 24*time.Second {
		t.Errorf("same period again: %d %v, want the next period in 24 s", s, w)
	}
	if s, w := pick("B", "s1", tt, at(3000*30+7)); s != 3002 || w != 53*time.Second {
		t.Errorf("another secret, same seed: %d %v, want 3002 in 53 s", s, w)
	}
	_, err := ts.pick("A", "s1", tt, at(3000*30+8))
	var rf *refusal
	if !errors.As(err, &rf) || !strings.Contains(err.Error(), "retry") || !strings.Contains(err.Error(), `"reuse": true`) {
		t.Errorf("a queue past two periods: %v", err)
	}
	if s, _ := pick("A", "s1", tt, at(3003*30+1)); s != 3003 {
		t.Errorf("after the refusal, the refused period is still free: %d", s)
	}
	if s, w := pick("A", "s2", tt, at(3000*30+28.5)); s != 3001 || w != 1500*time.Millisecond {
		t.Errorf("a new seed, 1.5 s left: %d %v, want the next period after 1.5 s", s, w)
	}
	reuse := &TOTP{Reuse: true}
	for range 2 {
		if s, w := pick("C", "s3", reuse, at(4000*30+5)); s != 4000 || w != 0 {
			t.Errorf("reuse: %d %v", s, w)
		}
	}
	// A reused period still counts as sent for the seed.
	if s, _ := pick("D", "s3", tt, at(4000*30+6)); s != 4001 {
		t.Errorf("after reuse, once-only: %d", s)
	}
	// Two reuse claims on one period, the first released: the period
	// stays spent for a once-only sibling.
	r1, _ := ts.pick("F", "s5", reuse, at(6000*30+5))
	r2, _ := ts.pick("F", "s5", reuse, at(6000*30+6))
	ts.release("s5", r2)
	ts.release("s5", r1)
	if s, _ := pick("G", "s5", tt, at(6000*30+7)); s != 6001 {
		t.Errorf("after reuse claims were released, once-only got %d, want 6001", s)
	}
	// Released: the same period again; not once a later one is claimed.
	claim := func(now time.Time) totpClaim {
		t.Helper()
		c, err := ts.pick("E", "s4", tt, now)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ts.release("s4", claim(at(5000*30+5)))
	if s, _ := pick("E", "s4", tt, at(5000*30+6)); s != 5000 {
		t.Errorf("after a release of the first claim: %d", s)
	}
	ts.release("s4", claim(at(5000*30+7))) // 5001, waiting
	if s, _ := pick("E", "s4", tt, at(5000*30+8)); s != 5001 {
		t.Errorf("after a release of a waiting claim: %d, want 5001 again", s)
	}
	c := claim(at(5001*30 + 9))        // 5002
	pick("E", "s4", tt, at(5001*30+9)) // 5003
	ts.release("s4", c)
	if s, _ := pick("E", "s4", tt, at(5002*30+10)); s != 5004 {
		t.Errorf("a release behind a later claim gave its period back: %d", s)
	}
}

func TestTOTPConfigValidation(t *testing.T) {
	base := func(tt *TOTP) Secret {
		return Secret{Name: "LOGIN_OTP", Placeholder: phTOTP, Hosts: []string{"git.example.com"}, Form: []string{"passcode"}, TOTP: tt}
	}
	c := &Config{Secrets: []Secret{base(&TOTP{Algorithm: "sha256", Digits: 8, Period: 60})}}
	if err := c.validate(); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if c.Secrets[0].TOTP.Algorithm != "SHA256" {
		t.Errorf("algorithm not normalized: %q", c.Secrets[0].TOTP.Algorithm)
	}
	with := func(f func(*Secret)) Secret { s := base(&TOTP{}); f(&s); return s }
	for _, tc := range []struct {
		s    Secret
		want string
	}{
		{base(&TOTP{Algorithm: "MD5"}), "SHA1, SHA256 or SHA512"},
		{base(&TOTP{Digits: 4}), "6 to 8"},
		{base(&TOTP{Period: 5}), "10 to 300"},
		{with(func(s *Secret) { s.Form = nil }), "at least one location"},
		{with(func(s *Secret) { s.WebSocket = []string{"/otp"} }), "websocket"},
		{with(func(s *Secret) { s.JWT = &JWT{} }), "one kind per secret"},
		{with(func(s *Secret) {
			s.OAuth = &OAuth{TokenURL: "https://git.example.com/token", Grant: grantRefresh}
		}), "one kind per secret"},
		{with(func(s *Secret) {
			s.IssuedBy = &IssuedBy{URL: "https://git.example.com/token", JSON: []string{"/access_token"}}
		}), "one kind per secret"},
		{with(func(s *Secret) { s.Digest = &Digest{Username: "u"}; s.Form = nil }), "only makes codes"},
		{with(func(s *Secret) { s.Seal = []string{"https://api.github.com/repos/o/r/actions/secrets/*"} }), "only makes codes"},
		{Secret{Name: "DB", TOTP: &TOTP{}, Database: &Database{Protocol: dbPostgres, Address: "db:5432", User: "u"}}, "not on mail or database"},
		{Secret{Name: "MAIL", TOTP: &TOTP{}, SMTP: &SMTP{Server: "smtp.example.com:465", User: "bot@example.com", From: []string{"bot@example.com"}}}, "not on mail or database"},
		{Secret{Name: "MAIL", TOTP: &TOTP{}, IMAP: &Mailbox{Server: "imap.example.com:993", User: "bot@example.com"}}, "not on mail or database"},
		{Secret{Name: "MAIL", TOTP: &TOTP{}, POP3: &Mailbox{Server: "pop.example.com:995", User: "bot@example.com"}}, "not on mail or database"},
		{with(func(s *Secret) {
			s.Form, s.Scope, s.Rotate = []string{"refresh_token"}, []string{"/token"}, []string{"/refresh_token"}
		}), "one kind per secret"},
		{with(func(s *Secret) { s.Headers, s.CheckURL = []string{"X-Otp"}, "https://git.example.com/api/v1/user" }), "no check_url"},
	} {
		err := (&Config{Secrets: []Secret{tc.s}}).validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("want %q, got %v", tc.want, err)
		}
	}
	// Its own sigv4 (the seed as an access key id) and a client
	// certificate, each valid but for the totp block: the totp check
	// refuses them.
	dir := t.TempDir()
	authority, err := ca.LoadOrCreate(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _ := clientPair(t, authority, "c", nil)
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sc := range [][]Secret{
		{
			{Name: "LOGIN_OTP", Placeholder: "AKIAproxymanagedTOTP0", Hosts: []string{"s3.example.com"}, SigV4: &SigV4{SecretKey: "SK"}, TOTP: &TOTP{}},
			{Name: "SK", Placeholder: "sk-proxymanaged-000000000000", Hosts: []string{"s3.example.com"}},
		},
		{{Name: "LOGIN_OTP", Placeholder: phTOTP, Hosts: []string{"k8s.example.com"}, ClientCert: "cert.pem", TOTP: &TOTP{}}},
	} {
		c := &Config{Secrets: sc, dir: dir}
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), "only makes codes") {
			t.Errorf("%s: %v", sc[0].Placeholder, err)
		}
	}
	err = (&Config{Secrets: []Secret{
		{Name: "AK", Placeholder: "AKIAproxymanaged0000", Hosts: []string{"s3.example.com"}, SigV4: &SigV4{SecretKey: "LOGIN_OTP"}},
		base(&TOTP{}),
	}}).validate()
	if err == nil || !strings.Contains(err.Error(), "secret_key") {
		t.Errorf("a totp secret as a sigv4 secret_key: %v", err)
	}
}

// TestTOTPScrub: a code is scrubbed where it stands quoted or as an
// element's text, never inside other numbers.
func TestTOTPScrub(t *testing.T) {
	pairs := swap{secret: &Secret{Placeholder: phTOTP, TOTP: &TOTP{}}}.scrubPairs("123456")
	for in, want := range map[string]string{
		`{"otp":"123456"}`:                `{"otp":"` + phTOTP + `"}`,
		`<input value='123456'>`:          `<input value='` + phTOTP + `'>`,
		`<code>123456</code>`:             `<code>` + phTOTP + `</code>`,
		`{"id":91234567,"ts":1234567890}`: `{"id":91234567,"ts":1234567890}`,
		"Content-Length: 123456":          "Content-Length: 123456",
		`{"id":"9123456"}`:                `{"id":"9123456"}`,
	} {
		if got := scrubString(in, pairs); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestTOTPSkew(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	swaps := []swap{{secret: &Secret{Name: "X"}}, {secret: &Secret{Name: "OTP", TOTP: &TOTP{}}}}
	if s := totpSkew(swaps, now.Add(5*time.Second).Format(http.TimeFormat), now); s != "" {
		t.Errorf("5 s: %q", s)
	}
	if s := totpSkew(swaps, now.Add(-45*time.Second).Format(http.TimeFormat), now); !strings.Contains(s, "45 s behind") {
		t.Errorf("45 s behind: %q", s)
	}
	if s := totpSkew(swaps[:1], now.Add(time.Hour).Format(http.TimeFormat), now); s != "" {
		t.Errorf("no TOTP swap: %q", s)
	}
	if s := totpSkew(swaps, "junk", now); s != "" {
		t.Errorf("bad Date: %q", s)
	}
}

const totpTestSeed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

// totpDo is e.do for the status and body (e.do closes it).
func totpDo(e *testEnv, method, rawURL string, hdr map[string]string, body string) (int, string) {
	resp, b := e.do(method, rawURL, hdr, body)
	return resp.StatusCode, b
}

// totpNear: code is totpTestSeed's for a period around now.
func totpNear(tt *TOTP, code string) bool {
	b, _ := totpSeed(totpTestSeed)
	cur := time.Now().Unix() / tt.period()
	for d := int64(-1); d <= 1; d++ {
		if tt.code(b, cur+d) == code {
			return true
		}
	}
	return false
}

// TestTOTPThroughProxy: the placeholder in a form field, a JSON field
// and a header goes out as the current code; a quoted echo comes back as
// the placeholder; a bad stored seed fails closed naming the fix. Reuse
// keeps the requests from waiting a period each (TestTOTPPick and the
// rig's Gitea test cover once-only codes).
func TestTOTPThroughProxy(t *testing.T) {
	e := newTestEnv(t)
	const seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	e.store(t, "LOGIN_OTP", seed)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "LOGIN_OTP", Placeholder: phTOTP, Hosts: []string{apiHost},
			Headers: []string{"X-Otp"}, Form: []string{"passcode"}, JSON: []string{"/otp"}, TOTP: &TOTP{Reuse: true},
		})
	})
	last := func() seenReq { s := e.allSeen(); return s[len(s)-1] }
	status, body := totpDo(e, "POST", "https://"+apiHost+"/login", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "user=me&passcode="+phTOTP)
	code := strings.TrimPrefix(last().body, "user=me&passcode=")
	if status != http.StatusOK || len(code) != 6 || !totpNear(&TOTP{}, code) {
		t.Fatalf("form: %d %q, upstream got %q", status, body, last().body)
	}
	status, body = totpDo(e, "POST", "https://"+apiHost+"/login", map[string]string{"Content-Type": "application/json"}, `{"otp":"`+phTOTP+`"}`)
	got := last().body
	if status != http.StatusOK || !strings.HasPrefix(got, `{"otp":"`) || !totpNear(&TOTP{}, got[8:14]) {
		t.Fatalf("json: %d, upstream got %q", status, got)
	}
	if strings.Contains(body, got) || !strings.Contains(body, `{"otp":"`+phTOTP+`"}`) {
		t.Errorf("the JSON echo isn't scrubbed: %q", body)
	}
	status, _ = totpDo(e, "GET", "https://"+apiHost+"/user", map[string]string{"X-Otp": phTOTP}, "")
	if h := last().header.Get("X-Otp"); status != http.StatusOK || !totpNear(&TOTP{}, h) {
		t.Errorf("header: %d, upstream got %q", status, h)
	}
	// SHA512, 8 digits, 60 s: the binding's parameters.
	e.editConfig(t, func(c *Config) {
		c.secret("LOGIN_OTP").TOTP = &TOTP{Algorithm: "SHA512", Digits: 8, Period: 60, Reuse: true}
	})
	totpDo(e, "GET", "https://"+apiHost+"/user", map[string]string{"X-Otp": phTOTP}, "")
	if h := last().header.Get("X-Otp"); len(h) != 8 || !totpNear(&TOTP{Algorithm: "SHA512", Digits: 8, Period: 60}, h) {
		t.Errorf("SHA512/8/60: upstream got %q", h)
	}
	// A seed that isn't one: 503 naming the fix, nothing sent.
	e.store(t, "LOGIN_OTP", "not-a-seed")
	e.proxy.secrets.Forget("LOGIN_OTP")
	n := e.seenCount()
	status, body = totpDo(e, "GET", "https://"+apiHost+"/user", map[string]string{"X-Otp": phTOTP}, "")
	if status != http.StatusServiceUnavailable || !strings.Contains(body, "secret-proxy set LOGIN_OTP") || e.seenCount() != n {
		t.Errorf("bad seed: %d %q, sent %d", status, body, e.seenCount()-n)
	}
}

// TestTOTPAddSet: add -totp stores the seed from an otpauth:// URI and
// writes its parameters; set takes a bare seed, and refuses a URI whose
// parameters the binding doesn't have, naming the block to write.
func TestTOTPAddSet(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	st := store.DirStore{Dir: filepath.Join(dir, "store")}
	if err := os.WriteFile(cfgPath, []byte(`{"store": "dir:`+st.Dir+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	var out, errb bytes.Buffer
	env := addEnv{
		in:  bufio.NewReader(strings.NewReader("otpauth://totp/Site:me?secret=" + strings.ToLower(seed) + "&digits=8&issuer=Site\n")),
		out: &out, err: &errb, newStore: store.New,
	}
	if err := runAdd(cfgPath, []string{"-totp", "-totp-reuse", "-host", "git.example.com", "-form", "passcode", "LOGIN_OTP"}, env); err != nil {
		t.Fatalf("add: %v (%s)", err, errb.String())
	}
	if v, _ := st.Get("LOGIN_OTP"); v != totpStoredPrefix+seed {
		t.Errorf("stored %q", v)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.secret("LOGIN_OTP")
	if s.TOTP == nil || s.TOTP.String() != "SHA1, 8 digits, 30 s, reused within a period" || strings.Contains(s.Placeholder, "JBSW") {
		t.Errorf("config: %+v, placeholder %q", s.TOTP, s.Placeholder)
	}
	if strings.Contains(out.String(), seed) || !strings.Contains(out.String(), "totp:SHA1/8/30s+reuse") {
		t.Errorf("add's output: %s", out.String())
	}
	if _, err := s.totpValue("otpauth://totp/x?secret="+seed+"&digits=8", cfgPath); err != nil {
		t.Errorf("set, same parameters: %v", err)
	}
	if v, err := s.totpValue("jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp", cfgPath); err != nil || v != totpStoredPrefix+seed {
		t.Errorf("set, bare seed: %q %v", v, err)
	}
	_, err = s.totpValue("otpauth://totp/x?secret="+seed+"&algorithm=SHA256", cfgPath)
	if err == nil || !strings.Contains(err.Error(), `"totp": {"algorithm": "SHA256", "reuse": true}`) {
		t.Errorf("set, other parameters: %v", err)
	}
	// A bare seed: the defaults, and the entry keeps its totp block (without
	// it, the seed itself would be swapped in).
	env.in = bufio.NewReader(strings.NewReader("jbsw y3dp ehpk 3pxp jbsw y3dp ehpk 3pxp\n"))
	if err := runAdd(cfgPath, []string{"-totp", "-host", "git.example.com", "-header", "X-Otp", "BARE_OTP"}, env); err != nil {
		t.Fatalf("add, bare seed: %v (%s)", err, errb.String())
	}
	if cfg, err = loadConfig(cfgPath); err != nil || cfg.secret("BARE_OTP").TOTP == nil || cfg.secret("BARE_OTP").TOTP.String() != "SHA1, 6 digits, 30 s" {
		t.Fatalf("bare seed's entry: %v %+v", err, cfg.secret("BARE_OTP"))
	}
	if v, _ := st.Get("BARE_OTP"); v != totpStoredPrefix+seed {
		t.Errorf("bare seed stored as %q", v)
	}
	for _, args := range [][]string{
		{"-totp", "-host", "git.example.com", "OTHER_OTP"},
		{"-totp", "-host", "git.example.com", "-form", "otp", "-check", "https://git.example.com/user", "OTHER_OTP"},
		{"-totp", "-host", "git.example.com", "-websocket", "/otp", "OTHER_OTP"},
		{"-totp-reuse", "-host", "git.example.com", "-form", "otp", "OTHER_OTP"},
	} {
		env.in = bufio.NewReader(strings.NewReader(seed + "\n"))
		if err := runAdd(cfgPath, args, env); err == nil || !strings.Contains(err.Error(), "-totp") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// TestTOTPCheck: check reads the seed and compares it with the code the
// user types from the app, never printing one.
func TestTOTPCheck(t *testing.T) {
	dir := t.TempDir()
	st := store.DirStore{Dir: dir}
	const seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	if err := st.Set("LOGIN_OTP", seed); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Store: "dir:" + dir}
	s := &Secret{Name: "LOGIN_OTP", TOTP: &TOTP{}}
	b, _ := totpSeed(seed)
	code := s.TOTP.code(b, time.Now().Unix()/30)
	run := func(typed string) (string, error) {
		var out, errb bytes.Buffer
		err := totpCheck(cfg, s, "secret-proxy", SysEnv{in: bufio.NewReader(strings.NewReader(typed)), tty: true, out: &out, err: &errb, newStore: store.New})
		return out.String(), err
	}
	out, err := run(code[:3] + " " + code[3:] + "\n")
	if err != nil || !strings.Contains(out, "matches") || strings.Contains(out, code) {
		t.Errorf("right code: %v %q", err, out)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if _, err := run(wrong + "\n"); err == nil || !strings.Contains(err.Error(), "doesn't match") {
		t.Errorf("wrong code: %v", err)
	}
	if out, err := run("\n"); err != nil || !strings.Contains(out, "can't log in for you") {
		t.Errorf("skipped: %v %q", err, out)
	}
	if err := st.Set("LOGIN_OTP", "junk!"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("\n"); err == nil || !strings.Contains(err.Error(), "secret-proxy set LOGIN_OTP") {
		t.Errorf("bad seed: %v", err)
	}
}

// TestTOTPPeriodChange: a once-only secret whose period changes (or two
// on one seed with different periods) keeps working: periods of one
// length never stand in for another's, and no wait overflows.
func TestTOTPPeriodChange(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "LOGIN_OTP", totpStoredPrefix+totpTestSeed)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LOGIN_OTP", Placeholder: phTOTP, Hosts: []string{apiHost}, Headers: []string{"X-Otp"}, TOTP: &TOTP{}})
	})
	last := func() string { s := e.allSeen(); return s[len(s)-1].header.Get("X-Otp") }
	for _, tt := range []*TOTP{{}, {Period: 60}, {Period: 120}, {Period: 300}} {
		e.editConfig(t, func(c *Config) { c.secret("LOGIN_OTP").TOTP = tt })
		start := time.Now()
		st, body := totpDo(e, "GET", "https://"+apiHost+"/user", map[string]string{"X-Otp": phTOTP}, "")
		if st != http.StatusOK || !totpNear(tt, last()) || time.Since(start) > 3*time.Second {
			t.Errorf("period %d: %d %q in %v, upstream got %q", tt.period(), st, body, time.Since(start), last())
		}
	}
}

// TestTOTPSeedFailsClosed: the store keeps a seed marked as one, so a
// secret that loses its totp block never sends it; add and set refuse
// an otpauth:// URI for a secret without -totp or a totp block.
func TestTOTPSeedFailsClosed(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "LOGIN_OTP", totpStoredPrefix+totpTestSeed)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LOGIN_OTP", Placeholder: phTOTP, Hosts: []string{apiHost}, Headers: []string{"X-Otp"}})
	})
	n := e.seenCount()
	st, body := totpDo(e, "GET", "https://"+apiHost+"/user", map[string]string{"X-Otp": phTOTP}, "")
	if st != http.StatusForbidden || !strings.Contains(body, `"totp"`) || e.seenCount() != n || strings.Contains(body, totpTestSeed) {
		t.Errorf("a seed without its totp block: %d %q, sent %d", st, body, e.seenCount()-n)
	}
	for _, v := range []string{"otpauth://totp/x?secret=" + totpTestSeed, "OTPAUTH://TOTP/x?secret=" + totpTestSeed} {
		if err := checkValue(v, &Config{}); err == nil || !strings.Contains(err.Error(), "-totp") || strings.Contains(err.Error(), totpTestSeed) {
			t.Errorf("%q: %v", v, err)
		}
	}
	if v, _, _ := totpInput(totpTestSeed); v != totpTestSeed {
		t.Fatal(v)
	}
	var out, errb bytes.Buffer
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	st2 := store.DirStore{Dir: filepath.Join(dir, "store")}
	if err := os.WriteFile(cfgPath, []byte(`{"store": "dir:`+st2.Dir+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := addEnv{in: bufio.NewReader(strings.NewReader(totpTestSeed + "\n")), out: &out, err: &errb, newStore: store.New}
	if err := runAdd(cfgPath, []string{"-totp", "-host", "git.example.com", "-form", "otp", "LOGIN_OTP"}, env); err != nil {
		t.Fatal(err)
	}
	if v, _ := st2.Get("LOGIN_OTP"); v != totpStoredPrefix+totpTestSeed {
		t.Errorf("add stored %q, want the marked seed", v)
	}
}

// TestTOTPWaitBounds: a code whose period is further off than the
// request may wait is refused at once and takes no period; TOTP swaps
// get their values last; the retry log line holds no bare code.
func TestTOTPWaitBounds(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "LOGIN_OTP", totpStoredPrefix+totpTestSeed)
	s := &Secret{Name: "LOGIN_OTP", Placeholder: phTOTP, TOTP: &TOTP{}}
	if _, err := e.proxy.totpCode(context.Background(), e.proxy.secrets, s); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := e.proxy.totpCode(ctx, e.proxy.secrets, s)
	var rf *refusal
	if !errors.As(err, &rf) || time.Since(start) > 50*time.Millisecond || !strings.Contains(err.Error(), "LOGIN_OTP") {
		t.Errorf("past the deadline: %v after %v", err, time.Since(start))
	}
	key := totpKey(totpStoredPrefix+totpTestSeed, s.TOTP)
	c, _ := e.proxy.totp.pick("LOGIN_OTP", key, s.TOTP, time.Now().Add(totpMargin))
	if c.wait > time.Duration(s.TOTP.period())*time.Second {
		t.Errorf("the refused request took a period: the next waits %v", c.wait)
	}
	// Values: TOTP last.
	a, b, o := &Secret{Name: "A"}, &Secret{Name: "B", TOTP: &TOTP{}}, &Secret{Name: "O"}
	var names []string
	for _, sw := range totpLast([]swap{{secret: b}, {secret: a}, {secret: o}}) {
		names = append(names, sw.secret.Name)
	}
	if strings.Join(names, ",") != "A,O,B" {
		t.Errorf("order %v", names)
	}
	// The retry log: a bare code in a query or path reads as the
	// placeholder.
	swaps := []swap{{secret: &Secret{Name: "LOGIN_OTP", Placeholder: phTOTP, TOTP: &TOTP{}}, part: partQuery}}
	vals := map[*Secret]string{swaps[0].secret: "123456"}
	got := scrubString(`Get "https://x/login?otp=123456": EOF`, totpLogPairs(nil, swaps, vals))
	if strings.Contains(got, "123456") {
		t.Errorf("log line: %s", got)
	}
}

// TestTOTPSeedNotAnSMTPPassword: a TOTP seed (marked in the store) is
// never sent as a mail account's password.
func TestTOTPSeedNotAnSMTPPassword(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{mailAccount("MAIL_PW", mailHost+":587", "bot@rig.invalid")}, []string{"MAIL_PW"}, map[string]*fakeSMTP{mailHost + ":587": up})
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_PW", totpStoredPrefix+totpTestSeed); err != nil {
		t.Fatal(err)
	}
	if r := mailFrom(t, rg.sock); !strings.HasPrefix(r, "451") {
		t.Errorf("MAIL: %s", r)
	}
	if auths, _ := up.got(); len(auths) != 0 {
		t.Errorf("signed in with %q", auths)
	}
}

// TestTOTPReuseMarksSent: a reuse claim inside the margin sends the next
// period's code; a once-only claim on that period, released, can't roll
// the state back past it.
func TestTOTPReuseMarksSent(t *testing.T) {
	var ts totpSteps
	now := time.Unix(100*30+29, 0) // 1 s left: the next period, 101
	n, _ := ts.pick("N", "k", &TOTP{}, now)
	r, _ := ts.pick("R", "k", &TOTP{Reuse: true}, now)
	if n.step != 101 || r.step != 101 {
		t.Fatalf("n %d, r %d", n.step, r.step)
	}
	ts.release("k", n) // the once-only client left; r's code went out
	if n2, _ := ts.pick("N", "k", &TOTP{}, now); n2.step == 101 {
		t.Errorf("once-only got %d again, which the reuse claim sent", n2.step)
	}
}
