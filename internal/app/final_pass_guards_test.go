package app

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/luizomf/secret-proxy/internal/store"
)

// Regression tests for guards no other test caught when reverted: each
// fails with its guard dropped.

// guardSeed is a TOTP seed as the store keeps it.
const guardSeed = totpStoredPrefix + totpTestSeed

// A WebSocket-bound secret whose stored value is a TOTP seed, with no
// totp block: answerValues refuses it before the upgrade, so the seed
// never goes upstream nor into the stream's scrub.
func TestWebSocketTOTPSeedRefused(t *testing.T) {
	e := newTestEnv(t)
	e.withWebSocket(t, nil)
	e.store(t, "WS_KEY", guardSeed)
	e.proxy.secrets.Forget("WS_KEY")

	cfg, secrets := e.proxy.snapshot()
	vals := map[*Secret]string{}
	ps, unread, err := e.proxy.answerValues(cfg, secrets, []*Secret{cfg.secret("WS_KEY")}, apiHost, "443", vals)
	if err == nil || unread == nil || unread.Name != "WS_KEY" || len(ps) != 0 || len(vals) != 0 {
		t.Errorf("answerValues: err %v, %d pairs, %d values", err, len(ps), len(vals))
	}

	n := e.seenCount()
	conn, _, resp := e.wsDial(t, "/ws", false)
	defer conn.Close()
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || e.seenCount() != n {
		t.Errorf("upgrade: %d %q, upstream got %d requests", resp.StatusCode, b, e.seenCount()-n)
	}
	if strings.Contains(string(b), totpTestSeed) || strings.Contains(e.logBuf.String(), totpTestSeed) {
		t.Error("the seed is in the answer or the log")
	}
}

// guardOTP binds LOGIN_OTP to apiHost's otp query parameter.
func guardOTP(t *testing.T, e *testEnv) {
	t.Helper()
	e.store(t, "LOGIN_OTP", guardSeed)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LOGIN_OTP", Placeholder: phTOTP, Hosts: []string{apiHost}, Query: []string{"otp"}, TOTP: &TOTP{Reuse: true}})
	})
}

// logErr is the err field of the proxy's log line msg, or "" with ok
// false when there's none.
func logErr(t *testing.T, e *testEnv, msg string) (string, bool) {
	t.Helper()
	for line := range strings.Lines(e.logBuf.String()) {
		var rec struct {
			Msg string `json:"msg"`
			Err string `json:"err"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Msg == msg {
			return rec.Err, true
		}
	}
	return "", false
}

// An upstream error whose text quotes the request (here a broken server
// that answers with the request's URI as its status line): the TOTP code
// in its query reads as the placeholder in the log line and the answer.
func TestTOTPUpstreamErrorLogged(t *testing.T) {
	e := newTestEnv(t)
	guardOTP(t, e)
	codes := make(chan string, 1)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		codes <- r.URL.Query().Get("otp")
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		c, brw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprintf(brw, "HTTP/1.1 %s OK\r\n\r\n", r.URL.RequestURI())
		brw.Flush()
	}))
	st, body := totpDo(e, http.MethodGet, "https://"+apiHost+"/login?otp="+phTOTP, nil, "")
	code := <-codes
	if len(code) != 6 || !totpNear(&TOTP{}, code) {
		t.Fatalf("upstream got code %q", code)
	}
	got, ok := logErr(t, e, "upstream error")
	if st != http.StatusBadGateway || !ok || !strings.Contains(got, "<LOGIN_OTP placeholder>") {
		t.Fatalf("%d %q; logged %v: %q", st, body, ok, got)
	}
	if strings.Contains(got, code) || strings.Contains(body, code) {
		t.Errorf("the code is in the log line or the answer: %q / %q", got, body)
	}
}

// armedConn is an upstream connection whose next read, once armed, fails
// with a lost connection's error that quotes the armed text.
type armedConn struct {
	net.Conn
	arm *atomic.Pointer[string]
}

func (c armedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if s := c.arm.Swap(nil); s != nil {
		return 0, fmt.Errorf("connection lost after %q: %w", *s, syscall.ECONNRESET)
	}
	return n, err
}

// A reused upstream connection lost mid-request, its error quoting the
// request (the error text is the test's own: Go's transports don't quote
// a URL): the GET is sent again, and the resend's log line reads the
// TOTP code in its query as the placeholder.
func TestTOTPResendLogged(t *testing.T) {
	e := newTestEnv(t)
	guardOTP(t, e)
	var arm atomic.Pointer[string]
	dial := e.proxy.Dial
	e.proxy.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return armedConn{c, &arm}, nil
	}
	var once sync.Once
	var code string
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			once.Do(func() {
				code = r.URL.Query().Get("otp")
				uri := r.URL.RequestURI()
				arm.Store(&uri) // this answer's first read fails
			})
		}
		fmt.Fprint(w, "ok")
	}))
	if st, body := totpDo(e, http.MethodGet, "https://"+apiHost+"/warm", nil, ""); st != http.StatusOK {
		t.Fatalf("warm-up: %d %q", st, body)
	}
	st, body := totpDo(e, http.MethodGet, "https://"+apiHost+"/login?otp="+phTOTP, nil, "")
	if len(code) != 6 || !totpNear(&TOTP{}, code) {
		t.Fatalf("upstream got code %q", code)
	}
	got, ok := logErr(t, e, "upstream connection lost; request sent again")
	if st != http.StatusOK || !ok || !strings.Contains(got, "<LOGIN_OTP placeholder>") {
		t.Fatalf("%d %q; logged %v: %q", st, body, ok, got)
	}
	if strings.Contains(got, code) {
		t.Errorf("the code is in the log line: %q", got)
	}
}

// A database binding (and a broker's: the same login) whose stored value
// is a TOTP seed: the login fails before the dial, though the server
// would take the seed as its password.
func TestDBTOTPSeedRefused(t *testing.T) {
	e := newDBEnv(t, []Secret{pgDB("PG_APP", "db.proxytest.invalid:5432", "app")},
		[]Sandbox{{Name: "bot", Secrets: []string{"PG=PG_APP"}}})
	e.set(t, "PG_APP", guardSeed)
	f := startFakePG(t, "app", guardSeed, "scram", nil)
	e.route("93.184.215.14:5432", f.ln)
	// The store is read as the client connects, so the error may be there,
	// and the relay's end closed, before this is written: the read tells.
	c := dialSock(t, e.sock("bot", "PG", dbPostgres))
	_, _ = c.Write(pgStartupPacket(binary.BigEndian.AppendUint32(nil, pgSSLRequest)))
	typ, m, err := readPGMsg(bufio.NewReader(c), 1<<20)
	errText := pgErrorText(m)
	if typ != 'E' || err != nil {
		t.Fatalf("SSLRequest answer %q %v", typ, err)
	}
	if conns, _, _ := f.state(); conns != 0 || !strings.Contains(errText, "isn't available") {
		t.Errorf("login: %q, %d server connections", errText, conns)
	}
	if strings.Contains(errText, totpTestSeed) || strings.Contains(e.logBuf.String(), totpTestSeed) {
		t.Error("the seed is in the answer or the log")
	}
}

// A parsec binding whose value a set replaced with a TOTP seed: the
// gate's fresh read refuses it (the login's own read got the cached
// password), though the server would take the seed.
func TestDBMySQLParsecTOTPSeedRefused(t *testing.T) {
	e, f := parsecEnv(t, "parsec", dbPass, "parsec")
	if got := e.myLogin(t); got != "OK" {
		t.Fatal(got)
	}
	// As `secret-proxy set` does, the proxy's cache left as it was.
	if err := (store.DirStore{Dir: e.storeDir}).Set("MY", guardSeed); err != nil {
		t.Fatal(err)
	}
	if err := writeSetStamp(e.proxy.cfgPath, "MY"); err != nil {
		t.Fatal(err)
	}
	f.setPassword(guardSeed)
	n := f.loginCount()
	if got := e.myLogin(t); !strings.Contains(got, "isn't available") || f.loginCount() != n {
		t.Errorf("login: %q, %d server logins", got, f.loginCount()-n)
	}
	if strings.Contains(e.logBuf.String(), totpTestSeed) {
		t.Error("the seed is in the log")
	}
}
