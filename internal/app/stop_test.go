package app

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

// A stop waits out a token renewal: stopWait covers tokenTimeout, so a
// renewal the token endpoint answers late is still stored.
func TestStopWaitCoversRenewal(t *testing.T) {
	if stopWait <= tokenTimeout {
		t.Fatalf("stopWait %v doesn't outlast tokenTimeout %v: a stop would exit inside a renewal", stopWait, tokenTimeout)
	}
	if minStopTimeout < stopWait {
		t.Fatalf("doctor asks units for %v, less than stopWait %v", minStopTimeout, stopWait)
	}
}

// Close returns false when a renewal outlasts its wait, and the renewal
// still runs to the end: its rotated token is stored.
func TestCloseTimesOutOnRenewal(t *testing.T) {
	e := newTestEnv(t)
	idp := e.withIDP(t)
	idp.delay = 800 * time.Millisecond
	started := make(chan struct{}, 1)
	idp.answer = func(http.ResponseWriter, *http.Request) bool {
		select {
		case started <- struct{}{}:
		default:
		}
		return false // answered as usual, after the delay
	}
	e.editConfig(t, func(c *Config) { c.Secrets = append(c.Secrets, managedSecret(grantRefresh)) })
	rt0 := idp.liveRT()
	e.store(t, "API_TOKEN", fmt.Sprintf(`{"client_secret":%q,"refresh_token":%q}`, clientSK, rt0))
	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequest(http.MethodGet, "https://"+resHost+"/me", nil)
		req.Header.Set("Authorization", "Bearer "+phAPI)
		if resp, err := e.client().Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	select { // the renewal is in flight
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the renewal never started")
	}
	start := time.Now()
	if e.proxy.Close(50 * time.Millisecond) {
		t.Fatal("Close reported a clean stop with a renewal still running")
	}
	if d := time.Since(start); d < 50*time.Millisecond {
		t.Errorf("Close gave up after %v, before its wait", d)
	}
	<-done
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if cr, _ := parseCredential(e.stored(t, "API_TOKEN")); cr != nil && cr.str("refresh_token") != rt0 {
			break
		}
	}
	if cr, _ := parseCredential(e.stored(t, "API_TOKEN")); idp.refreshes.Load() != 1 || cr.str("refresh_token") != idp.liveRT() {
		t.Fatalf("the renewal was cut short: %d refreshes, store holds the live token: %v", idp.refreshes.Load(), cr.str("refresh_token") == idp.liveRT())
	}
}
