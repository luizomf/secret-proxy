package app

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

func caNames(t *testing.T, state string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(state, ca.CertFile))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c.PermittedDNSDomains
}

// Review must-fix: the default state with -config elsewhere rewrote the
// real install's CA for the other config's hosts. A state's CA serves
// one config; setup and init refuse any other and leave ca.pem alone.
func TestStateServesOneConfig(t *testing.T) {
	s, _, _ := setupSys(t, "linux")
	t.Setenv("HOME", s.home)
	state, own := DefaultState(), defaultConfig()
	must(t, os.MkdirAll(state, 0o700))
	must(t, os.WriteFile(own, []byte(`{"listen": "127.0.0.1:39129", "store": "dir:/x", "secrets": [{"name": "K", "placeholder": "proxymanagedK000000", "hosts": ["api.real.example"], "headers": ["Authorization"]}]}`), 0o600))
	if _, err := ensureCA(state, own); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(state, ca.CertFile))
	other := filepath.Join(t.TempDir(), "other.json")
	must(t, os.WriteFile(other, []byte(`{"listen": "127.0.0.1:99999", "store": "dir:/y", "secrets": []}`), 0o600))

	if err := Setup(state, other, []string{"-store", "dir:/y"}, s.SysEnv); err == nil || !strings.Contains(err.Error(), "serves the config") {
		t.Errorf("setup: %v", err)
	}
	if err := InitState(state, other, nil); err == nil {
		t.Error("init accepted another config")
	}
	if after, _ := os.ReadFile(filepath.Join(state, ca.CertFile)); !bytes.Equal(after, before) {
		t.Error("ca.pem rewritten for another config")
	}
	if len(*s.calls) != 0 {
		t.Errorf("service calls: %v", *s.calls)
	}

	// serve with a foreign config doesn't start and doesn't touch ca.pem (its
	// listen address is unusable, so a missing check fails fast, not hangs).
	if err := Serve(state, other, nil); err == nil || !strings.Contains(err.Error(), "serves the config") {
		t.Errorf("serve: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(state, ca.CertFile)); !bytes.Equal(after, before) {
		t.Error("serve rewrote ca.pem for another config")
	}

	// A state elsewhere is claimed by its first config, recorded.
	x := filepath.Join(t.TempDir(), "x")
	if _, err := ensureCA(x, other); err != nil {
		t.Fatal(err)
	}
	if err := checkOwner(x, own); err == nil {
		t.Error("a claimed state accepted another config")
	}
	if err := checkOwner(x, other); err != nil {
		t.Error(err)
	}
}

// add and remove reissue ca.pem/bundle.pem right away, so a client
// started next (check, a new shell) already trusts a newly bound host.
func TestAddRefreshesCA(t *testing.T) {
	f := newAddFixture(t)
	state := f.dir
	if _, err := ensureCA(state, f.cfgPath); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	err := runAdd(f.cfgPath, []string{"-host", "api.new.example", "NEW_KEY"}, addEnv{
		in: bufio.NewReader(strings.NewReader(realVal)), echo: func(bool) error { return nil },
		out: &out, err: &errOut, newStore: store.New, state: state,
	})
	if err != nil {
		t.Fatal(err)
	}
	if names := caNames(t, state); !slices.Contains(names, "api.new.example") {
		t.Errorf("ca.pem not refreshed after add: %v", names)
	}
	s := newFakeSys(t, "linux")
	if err := Remove(state, f.cfgPath, []string{"NEW_KEY"}, s.SysEnv); err != nil {
		t.Fatal(err)
	}
	if names := caNames(t, state); slices.Contains(names, "api.new.example") {
		t.Errorf("ca.pem still names a removed host: %v", names)
	}
}

// add's ca.pem and the one the running proxy issues on reload are two
// certificates with the same key, subject and constraints: a leaf the
// proxy signs verifies against add's copy.
func TestRefreshedCAMatchesProxy(t *testing.T) {
	f := newAddFixture(t)
	state := f.dir
	if _, err := ensureCA(state, f.cfgPath); err != nil {
		t.Fatal(err)
	}
	running, err := ca.LoadOrCreate(state) // the proxy's copy in memory
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := loadConfig(f.cfgPath)
	_, err = running.LimitTo(cfg.boundHosts())
	must(t, err)
	if _, _, _, err := f.run(t, realVal, false, "-host", "api.new.example", "NEW_KEY"); err != nil {
		t.Fatal(err)
	}
	refreshCA(&bytes.Buffer{}, state, f.cfgPath) // what add does with a state
	addPEM, _ := os.ReadFile(filepath.Join(state, ca.CertFile))
	cfg, _ = loadConfig(f.cfgPath)
	if changed, err := running.LimitTo(cfg.boundHosts()); err != nil || !changed {
		t.Fatalf("proxy reload: changed=%v err=%v", changed, err)
	}
	leaf, err := running.Leaf("api.new.example")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(addPEM)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.new.example", Roots: pool}); err != nil {
		t.Errorf("proxy's leaf against add's ca.pem: %v", err)
	}
}
