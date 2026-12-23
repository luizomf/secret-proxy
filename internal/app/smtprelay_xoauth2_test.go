package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/relay"
	"github.com/luizomf/secret-proxy/internal/store"
)

// fakeOAuth is a token endpoint whose refresh tokens rotate and are good
// once: a second use of one fails, as a rotating provider's does.
type fakeOAuth struct {
	srv    *httptest.Server
	mu     sync.Mutex
	rt     string          // the one refresh token it takes now
	issued map[string]bool // access tokens it handed out
	reused int             // refresh tokens sent again
	n      int
	got    chan struct{} // if set, told of each renewal request
	gate   chan struct{} // if set, each renewal waits for it
}

func startFakeOAuth(t *testing.T, ca *ca.CA) *fakeOAuth {
	t.Helper()
	f := &fakeOAuth{rt: "rt-1", issued: map[string]bool{}}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if f.got != nil {
			f.got <- struct{}{}
		}
		if f.gate != nil {
			<-f.gate
		}
		time.Sleep(100 * time.Millisecond) // two renewals at once overlap
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("client_id") != "cid" || r.Form.Get("refresh_token") != f.rt {
			f.reused++
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_grant"}`)
			return
		}
		f.n++
		at := fmt.Sprintf("at-%d", f.n)
		f.rt = fmt.Sprintf("rt-%d", f.n+1)
		f.issued[at] = true
		fakeJSON(w, map[string]any{"access_token": at, "expires_in": 3600, "refresh_token": f.rt})
	}))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{multiLeaf(t, ca, []string{"oauth.proxytest.invalid"})}}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOAuth) ok(tok string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issued[tok]
}

func oauthMailAccount() Secret {
	s := mailAccount("MAIL_OAUTH", mailHost+":587", "bot@rig.invalid")
	s.OAuth = &OAuth{TokenURL: "https://oauth.proxytest.invalid/token", Grant: grantRefresh, Scope: "https://mail.google.com/"}
	return s
}

// withTokens routes and trusts the token endpoint for relay r.
func withTokens(r *smtpRelay, f *fakeOAuth, roots *x509.CertPool, state string) {
	r.state, r.tokenRoots = state, roots
	r.tokenDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.srv.Listener.Addr().String())
	}
}

// An oauth account signs in with AUTH XOAUTH2 and an access token renewed
// from its stored refresh token; the rotated one is stored.
func TestSMTPRelayXOAUTH2(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN", "XOAUTH2"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	ca := rg.ca
	f := startFakeOAuth(t, ca)
	up.tokenOK = f.ok
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	withTokens(rg.relay, f, rg.relay.roots, t.TempDir())
	for range 2 { // the second reuses the held token
		c := rg.dial(t)
		c.send("EHLO sb\r\n")
		if r := c.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(r, "250") {
			t.Fatalf("MAIL: %s\n%s", r, rg.log)
		}
		c.send("RCPT TO:<you@example.org>\r\n")
		c.send("DATA\r\n")
		if r := c.send(okMsg + ".\r\n"); !strings.HasPrefix(r, "250") {
			t.Fatalf("DATA: %s\n%s", r, rg.log)
		}
		c.send("QUIT\r\n")
	}
	auths, msgs := up.got()
	if len(msgs) != 2 || len(auths) == 0 || auths[0] != "bot@rig.invalid:ok" {
		t.Fatalf("auths %q, %d messages", auths, len(msgs))
	}
	if f.n != 1 {
		t.Errorf("%d renewals, want 1 (the token is held)", f.n)
	}
	if v, _ := (store.DirStore{Dir: rg.store}).Get("MAIL_OAUTH"); !strings.Contains(v, `"rt-2"`) {
		t.Errorf("the rotated refresh token wasn't stored: %s", v)
	}
}

// Two relays (two sandboxes' processes) sharing one oauth account renew
// in turn: neither sends a refresh token the other already used.
func TestSMTPRelayXOAUTH2SharedAccount(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"XOAUTH2"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	f := startFakeOAuth(t, rg.ca)
	up.tokenOK = f.ok
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	withTokens(rg.relay, f, rg.relay.roots, state)
	other := &smtpRelay{cfgPath: rg.relay.cfgPath, sandbox: "bot", now: time.Now, roots: rg.relay.roots, log: rg.relay.log, dial: rg.relay.dial}
	withTokens(other, f, rg.relay.roots, state)
	sock2 := filepath.Join(filepath.Dir(rg.sock), "smtp2.sock")
	ln, err := relay.ListenPrivateUnix(sock2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = other.serve(ln) }() // ends when ln closes

	var wg sync.WaitGroup
	results := make([]string, 2)
	for i, sock := range []string{rg.sock, sock2} {
		wg.Go(func() {
			c := (&smtpRig{sock: sock}).dial(t)
			c.send("EHLO sb\r\n")
			results[i] = c.send("MAIL FROM:<bot@rig.invalid>\r\n")
			c.send("QUIT\r\n")
		})
	}
	wg.Wait()
	for i, r := range results {
		if !strings.HasPrefix(r, "250") {
			t.Errorf("relay %d: %s", i, r)
		}
	}
	if f.reused != 0 {
		t.Errorf("a refresh token was sent again %d times", f.reused)
	}
}

// A server without XOAUTH2 never gets the account's token by another
// mechanism, and nothing is sent.
func TestSMTPRelayXOAUTH2NotOffered(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN", "LOGIN"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	f := startFakeOAuth(t, rg.ca)
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	withTokens(rg.relay, f, rg.relay.roots, t.TempDir())
	c := rg.dial(t)
	c.send("EHLO sb\r\n")
	if r := c.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(r, "451") {
		t.Errorf("MAIL: %s", r)
	}
	if auths, _ := up.got(); len(auths) != 0 {
		t.Errorf("signed in with %q", auths)
	}
	if !strings.Contains(rg.log.String(), "XOAUTH2") {
		t.Errorf("the log doesn't say why:\n%s", rg.log)
	}
}

func (f *fakeOAuth) counts() (renewals, reused int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n, f.reused
}

func mailFrom(t *testing.T, sock string) string {
	t.Helper()
	c := (&smtpRig{sock: sock}).dial(t)
	defer c.send("QUIT\r\n")
	c.send("EHLO sb\r\n")
	return c.send("MAIL FROM:<bot@rig.invalid>\r\n")
}

// A relay whose store refuses the rotated refresh token keeps the
// account's lock until the store takes it: another relay waits (451, the
// client retries) rather than renew with the retired one.
func TestSMTPRelayXOAUTH2UnstoredRotation(t *testing.T) {
	defer func(w time.Duration, r int64) { tokenLockWait = w; rotationRetry.Store(r) }(tokenLockWait, rotationRetry.Load())
	tokenLockWait = 300 * time.Millisecond
	rotationRetry.Store(int64(100 * time.Millisecond))
	up := &fakeSMTP{starttls: true, mechs: []string{"XOAUTH2"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	f := startFakeOAuth(t, rg.ca)
	up.tokenOK = f.ok
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	withTokens(rg.relay, f, rg.relay.roots, state)
	other := &smtpRelay{cfgPath: rg.relay.cfgPath, sandbox: "bot", now: time.Now, roots: rg.relay.roots, log: rg.relay.log, dial: rg.relay.dial}
	withTokens(other, f, rg.relay.roots, state)
	sock2 := filepath.Join(filepath.Dir(rg.sock), "smtp2.sock")
	ln, err := relay.ListenPrivateUnix(sock2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() { _ = other.serve(ln) }() // ends when ln closes

	must(t, os.Chmod(rg.store, 0o500)) // the store takes nothing
	t.Cleanup(func() { must(t, os.Chmod(rg.store, 0o700)) })
	if r := mailFrom(t, rg.sock); !strings.HasPrefix(r, "250") {
		t.Fatalf("first relay: %s\n%s", r, rg.log)
	}
	if r := mailFrom(t, sock2); !strings.HasPrefix(r, "451") {
		t.Errorf("second relay while the first holds an unstored rotation: %s", r)
	}
	if !strings.Contains(rg.log.String(), "another relay held") {
		t.Errorf("the log doesn't say why:\n%s", rg.log)
	}
	must(t, os.Chmod(rg.store, 0o700))
	waitFor(t, "the rotation stored", func() bool {
		v, _ := (store.DirStore{Dir: rg.store}).Get("MAIL_OAUTH")
		return strings.Contains(v, `"rt-2"`)
	})
	waitFor(t, "the second relay signed in", func() bool { return strings.HasPrefix(mailFrom(t, sock2), "250") })
	if n, reused := f.counts(); reused != 0 || n != 2 {
		t.Errorf("%d renewals, %d refresh tokens sent again", n, reused)
	}
}

// Stopping waits for a renewal under way, so its rotated refresh token is
// stored; no renewal starts after.
func TestSMTPRelayXOAUTH2StopDuringRenewal(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"XOAUTH2"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	f := startFakeOAuth(t, rg.ca)
	f.got, f.gate = make(chan struct{}, 1), make(chan struct{})
	var open sync.Once
	release := func() { open.Do(func() { close(f.gate) }) }
	defer release() // a failure doesn't leave the endpoint waiting
	up.tokenOK = f.ok
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	withTokens(rg.relay, f, rg.relay.roots, t.TempDir())
	go mailFrom(t, rg.sock)
	<-f.got
	stopped := make(chan struct{})
	go func() { rg.relay.stop(10 * time.Second); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop returned during the renewal")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	<-stopped
	if v, _ := (store.DirStore{Dir: rg.store}).Get("MAIL_OAUTH"); !strings.Contains(v, `"rt-2"`) {
		t.Errorf("the rotated refresh token wasn't stored: %s", v)
	}
	if _, err := rg.relay.accessToken(rg.relay.cfgPath, &Secret{Name: "MAIL_OAUTH"}); err == nil || !strings.Contains(err.Error(), "stopping") {
		t.Errorf("a renewal after stop: %v", err)
	}
}

// A config the token code can't load (an extra_roots file gone) is a 451,
// not a crash.
func TestSMTPRelayXOAUTH2ConfigUnloadable(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"XOAUTH2"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	f := startFakeOAuth(t, rg.ca)
	cfg := Config{
		Store: "dir:" + rg.store, Secrets: []Secret{oauthMailAccount()}, Sandboxes: []Sandbox{{Name: "bot", Secrets: []string{"MAIL_OAUTH"}}},
		ExtraRoots: []string{filepath.Join(t.TempDir(), "gone.pem")},
	}
	b := mustJSON(t, cfg)
	if err := os.WriteFile(rg.cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	withTokens(rg.relay, f, rg.relay.roots, t.TempDir())
	if r := mailFrom(t, rg.sock); !strings.HasPrefix(r, "451") {
		t.Errorf("MAIL: %s", r)
	}
	if !strings.Contains(rg.log.String(), "doesn't load") {
		t.Errorf("the log doesn't say why:\n%s", rg.log)
	}
}

// A stored oauth credential is never sent as an account's password.
func TestSMTPRelayOAuthCredentialNotAPassword(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"PLAIN"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{mailAccount("MAIL_OAUTH", mailHost+":587", "bot@rig.invalid")}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid","client_secret":"cs"}`); err != nil {
		t.Fatal(err)
	}
	if r := mailFrom(t, rg.sock); !strings.HasPrefix(r, "451") {
		t.Errorf("MAIL: %s", r)
	}
	if auths, _ := up.got(); len(auths) != 0 {
		t.Errorf("signed in with %q", auths)
	}
}

// Stopping ends a wait for another relay's lock at once, and stores a
// rotation the store refused before, then lets the lock go.
func TestSMTPRelayXOAUTH2StopReleases(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"XOAUTH2"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	f := startFakeOAuth(t, rg.ca)
	up.tokenOK = f.ok
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	withTokens(rg.relay, f, rg.relay.roots, state)
	must(t, os.Chmod(rg.store, 0o500))
	t.Cleanup(func() { must(t, os.Chmod(rg.store, 0o700)) })
	if r := mailFrom(t, rg.sock); !strings.HasPrefix(r, "250") {
		t.Fatalf("MAIL: %s\n%s", r, rg.log)
	}
	// Another relay waits for the lock the first holds; its stop ends
	// the wait.
	other := &smtpRelay{cfgPath: rg.relay.cfgPath, sandbox: "bot", now: time.Now, roots: rg.relay.roots, log: rg.relay.log, dial: rg.relay.dial}
	withTokens(other, f, rg.relay.roots, state)
	errc := make(chan error, 1)
	go func() { _, err := other.accessToken(other.cfgPath, &Secret{Name: "MAIL_OAUTH"}); errc <- err }()
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	other.stop(5 * time.Second)
	if err := <-errc; err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("the waiting sign-in after stop: %v, after %v", err, time.Since(start))
	}
	must(t, os.Chmod(rg.store, 0o700))
	rg.relay.stop(5 * time.Second)
	if v, _ := (store.DirStore{Dir: rg.store}).Get("MAIL_OAUTH"); !strings.Contains(v, `"rt-2"`) {
		t.Errorf("stop didn't store the rotation: %s", v)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	unlock, err := lockFile(ctx, filepath.Join(state, "token-MAIL_OAUTH.lock"))
	if err != nil {
		t.Fatalf("the lock after stop: %v", err)
	}
	unlock()
}

// The proxy's CA, made after the relay's first sign-in, is refused on
// the token endpoint from then on: the relay reads it while it's missing.
func TestSMTPRelayXOAUTH2OwnCALater(t *testing.T) {
	up := &fakeSMTP{starttls: true, mechs: []string{"XOAUTH2"}, user: "bot@rig.invalid", pass: "ok"}
	rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
	f := startFakeOAuth(t, rg.ca) // signed by the CA that becomes the proxy's
	up.tokenOK = f.ok
	if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	withTokens(rg.relay, f, rg.relay.roots, state)
	if _, err := rg.relay.accessToken(rg.relay.cfgPath, &Secret{Name: "MAIL_OAUTH"}); err != nil {
		t.Fatalf("no CA yet: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(rg.ca.Dir, ca.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, ca.CertFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	rg.relay.tokens.tokens.dropOlder("MAIL_OAUTH", "at-1", time.Now(), 0)
	p := rg.relay.tokens
	p.mu.Lock()
	if p.upstream != nil {
		p.upstream.CloseIdleConnections() // a new connection, a new check
	}
	p.mu.Unlock()
	if _, err := rg.relay.accessToken(rg.relay.cfgPath, &Secret{Name: "MAIL_OAUTH"}); err == nil || !strings.Contains(err.Error(), "own CA") {
		n, _ := f.counts()
		t.Errorf("a renewal through the proxy's own CA: %v (%d renewals)", err, n)
	}
}

// A 5xx AUTH refusal drops the access token (two sign-ins renew twice);
// a temporary failure (4xx) keeps it (one renewal).
func TestSMTPRelayXOAUTH2TokenDrop(t *testing.T) {
	defer func(d time.Duration) { dropAfter = d }(dropAfter)
	dropAfter = 0
	for _, tc := range []struct {
		failWith string
		renewals int
	}{{"535 5.7.8 no", 2}, {"454 4.7.0 try later", 1}} {
		t.Run(tc.failWith[:3], func(t *testing.T) {
			up := &fakeSMTP{starttls: true, mechs: []string{"XOAUTH2"}, user: "bot@rig.invalid", pass: "ok", failWith: tc.failWith}
			rg := startSMTPRelay(t, []Secret{oauthMailAccount()}, []string{"MAIL_OAUTH"}, map[string]*fakeSMTP{mailHost + ":587": up})
			f := startFakeOAuth(t, rg.ca)
			up.tokenOK = func(string) bool { return false }
			if err := (store.DirStore{Dir: rg.store}).Set("MAIL_OAUTH", `{"refresh_token":"rt-1","client_id":"cid"}`); err != nil {
				t.Fatal(err)
			}
			withTokens(rg.relay, f, rg.relay.roots, t.TempDir())
			c := rg.dial(t)
			c.send("EHLO sb\r\n")
			for range 2 {
				if r := c.send("MAIL FROM:<bot@rig.invalid>\r\n"); !strings.HasPrefix(r, "4") {
					t.Fatalf("MAIL: %s", r)
				}
			}
			if f.n != tc.renewals {
				t.Errorf("%d renewals, want %d", f.n, tc.renewals)
			}
		})
	}
}
