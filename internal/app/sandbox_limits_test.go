package app

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// A sandbox's max_conns and idle_minutes: 0 or absent is the default,
// anything outside the bounds is refused.
func TestSandboxLimitsValidate(t *testing.T) {
	for _, tt := range []struct {
		name    string
		sb      Sandbox
		wantErr string
	}{
		{"defaults", Sandbox{Name: "a"}, ""},
		{"max_conns", Sandbox{Name: "a", MaxConns: maxConnsLimit}, ""},
		{"max_conns over", Sandbox{Name: "a", MaxConns: maxConnsLimit + 1}, "max_conns"},
		{"max_conns negative", Sandbox{Name: "a", MaxConns: -1}, "max_conns"},
		{"idle_minutes", Sandbox{Name: "a", IdleMinutes: idleMinutesLimit}, ""},
		{"idle_minutes over", Sandbox{Name: "a", IdleMinutes: idleMinutesLimit + 1}, "idle_minutes"},
		{"idle_minutes negative", Sandbox{Name: "a", IdleMinutes: -1}, "idle_minutes"},
	} {
		c := &Config{Sandboxes: []Sandbox{tt.sb}}
		err := c.validate()
		if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
			t.Errorf("%s: err %v, want %q", tt.name, err, tt.wantErr)
		}
	}
}

// max_conns caps the sandbox's open connections, and an edit applies to
// its next connection, no restart.
func TestSandboxMaxConns(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"other.proxytest.invalid"}, MaxConns: 2})
	sock := e.sandboxSocket(t, "s1")
	a, _ := rawSandboxConnect(t, sock, "other.proxytest.invalid:443")
	defer a.Close()
	b, _ := rawSandboxConnect(t, sock, "other.proxytest.invalid:443")
	defer b.Close()
	third := func() string {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "CONNECT other.proxytest.invalid:443 HTTP/1.1\r\nHost: x\r\n\r\n")
		l, _ := bufio.NewReader(c).ReadString('\n')
		return l
	}
	if l := third(); !strings.Contains(l, "503") {
		t.Errorf("third connection under max_conns 2: %q, want 503", l)
	}
	e.editConfig(t, func(c *Config) { c.Sandboxes[0].MaxConns = 3 })
	if l := third(); !strings.Contains(l, "200") {
		t.Errorf("third connection under max_conns 3: %q, want 200", l)
	}
}

// idle_minutes sets how long a sandbox's tunnel may sit idle.
func TestSandboxIdleMinutes(t *testing.T) {
	old := idleUnit
	idleUnit = 300 * time.Millisecond
	t.Cleanup(func() { idleUnit = old })
	e := newTestEnv(t)
	other := "other.proxytest.invalid"
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{other}, IdleMinutes: 1})
	conn, st := rawSandboxConnect(t, e.sandboxSocket(t, "s1"), other+":443")
	defer conn.Close()
	if st != 200 {
		t.Fatalf("CONNECT %d", st)
	}
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	tc := tls.Client(conn, &tls.Config{ServerName: other, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := tc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		t.Error("idle tunnel still open")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("idle tunnel closed after %v, want about one idle_minutes unit", d)
	}
}
