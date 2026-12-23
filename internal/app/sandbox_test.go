package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/store"
)

// Fake DNS for sandbox tests: every name is a public address unless
// listed. The test Dial routes any address to the local servers, so the
// proxy decides by name and resolved address, as it would for real.
const publicIP = "93.184.215.14"

var fakeDNS = map[string][]string{
	"internal.proxytest.invalid": {"10.9.8.7"},
	"rebind.proxytest.invalid":   {"127.0.0.1"},
	"cgnat.proxytest.invalid":    {"100.100.1.1"},
	"mapped.proxytest.invalid":   {"::ffff:192.168.1.1"},
	"mixed.proxytest.invalid":    {"10.0.0.1", publicIP},
	"localhost":                  {"127.0.0.1", "::1"},
	"nx.proxytest.invalid":       nil,                    // no such name
	"empty.proxytest.invalid":    {},                     // an answer with no address
	"nat64.proxytest.invalid":    {"64:ff9b::5db8:d70e"}, // publicIP via NAT64
	"6to4.proxytest.invalid":     {"2002:5db8:d70e::1"},  // publicIP via 6to4
}

// sandboxed adds sb to the config, opens its socket, and returns a client
// whose proxy connections go through that socket, as the bridge's would.
func (e *testEnv) sandboxed(t *testing.T, sb Sandbox) *http.Client {
	t.Helper()
	e.proxy.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		addrs, listed := fakeDNS[host]
		if listed && addrs == nil {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		if addrs == nil {
			addrs = []string{publicIP}
		}
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
	e.editConfig(t, func(c *Config) {
		c.SandboxDir = shortDir(t)
		c.Sandboxes = append(c.Sandboxes, sb)
	})
	e.ensureBundle(t)
	if err := e.proxy.syncSandboxes(); err != nil {
		t.Fatal(err)
	}
	return e.socketClient(e.sandboxSocket(t, sb.Name))
}

func (e *testEnv) sandboxSocket(t *testing.T, name string) string {
	t.Helper()
	cfg := e.proxy.config()
	return filepath.Join(sandboxRoot(cfg, e.proxyCA.Dir), name, sandboxSocket)
}

func (e *testEnv) socketClient(sock string) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	pool.AddCert(e.proxyCA.Certificate())
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:3128"}),
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
			TLSClientConfig:   &tls.Config{RootCAs: pool},
			DisableKeepAlives: true,
		},
	}
}

// editConfig rewrites the config and makes sure the proxy sees it.
func (e *testEnv) editConfig(t *testing.T, edit func(*Config)) {
	t.Helper()
	cfg, err := loadConfig(e.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	edit(cfg)
	b := mustJSON(t, cfg)
	if err := os.WriteFile(e.cfgPath, b, 0o644); err != nil {
		t.Fatal(err)
	}
	e.proxy.mu.Lock()
	future := e.proxy.cfgMod.Add(time.Second)
	e.proxy.mu.Unlock()
	must(t, os.Chtimes(e.cfgPath, future, future))
	e.proxy.config()
	e.proxy.mu.Lock() // relay goroutines may be reloading too
	reloadErr := e.proxy.reloadErr
	e.proxy.mu.Unlock()
	if reloadErr != "" {
		t.Fatalf("config rejected: %s", reloadErr)
	}
}

func (e *testEnv) ensureBundle(t *testing.T) {
	t.Helper()
	b, _ := os.ReadFile(e.bundle)
	if err := os.WriteFile(filepath.Join(e.proxyCA.Dir, "bundle.pem"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// shortDir is a temp dir short enough for a Unix socket path (macOS caps
// it near 104 bytes; t.TempDir() can be longer).
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "sp") //nolint:usetesting // short: a socket path has ~100 bytes, and t.TempDir's are longer on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func sdo(t *testing.T, c *http.Client, method, rawURL string, hdr map[string]string) (int, string, error) {
	t.Helper()
	req, _ := http.NewRequest(method, rawURL, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

// accessEntries reads the test proxy's access logs (the host's and each
// sandbox's), in time order.
func (e *testEnv) accessEntries(t *testing.T) []access {
	t.Helper()
	var out []access
	files, _ := filepath.Glob(filepath.Join(e.proxyCA.Dir, "access*.log*"))
	slices.Sort(files)
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for line := range bytes.SplitSeq(b, []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			var a access
			if err := json.Unmarshal(line, &a); err != nil {
				t.Fatalf("bad access line %q: %v", line, err)
			}
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(a, b access) int { return a.Time.Compare(b.Time) })
	return out
}

// expectAccess waits for an access entry, newer than the last one it
// matched, for which ok holds: a tunnel's line is written when it
// closes, a moment after the client is done, so lines can land out of
// call order.
func (e *testEnv) expectAccess(t *testing.T, ok func(a access) bool) access {
	t.Helper()
	var all []access
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		all = e.accessEntries(t)
		for i := e.accessSeen; i < len(all); i++ {
			if ok(all[i]) {
				e.accessSeen = i + 1
				return all[i]
			}
		}
	}
	t.Errorf("no matching access entry; new ones: %+v", all[min(e.accessSeen, len(all)):])
	return access{}
}

// rawSandboxConnect sends CONNECT target through the sandbox socket and
// returns the open tunnel after the 200.
func rawSandboxConnect(t *testing.T, sock, target string) (net.Conn, int) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := readResponse(br, nil)
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	// What the far end sent right after the 200 may sit in br already.
	return &bufferedConn{Conn: c, r: br}, resp.StatusCode
}

func TestSandboxConfigValidate(t *testing.T) {
	secrets := []Secret{{Name: "K", Placeholder: ph, Hosts: []string{apiHost}, Headers: []string{"Authorization"}}}
	tests := []struct {
		name    string
		sb      Sandbox
		wantErr string
	}{
		{"ok", Sandbox{Name: "news-bot", Allow: []string{"*", "*:80", "github.com", "*.npmjs.org"}, Internal: []string{"wiki.home.arpa"}, Raw: []string{"github.com:22"}, Secrets: []string{"K"}}, ""},
		{"reserved name", Sandbox{Name: "host"}, "bad name"},
		{"path in name", Sandbox{Name: "../x"}, "bad name"},
		{"uppercase", Sandbox{Name: "Daily"}, "bad name"},
		{"unknown secret", Sandbox{Name: "a", Secrets: []string{"NOPE"}}, "not in the config"},
		{"alias", Sandbox{Name: "a", Secrets: []string{"GH_TOKEN=K"}}, ""},
		{"alias to unknown", Sandbox{Name: "a", Secrets: []string{"GH_TOKEN=NOPE"}}, "not in the config"},
		{"alias to a reserved name", Sandbox{Name: "a", Secrets: []string{"HTTPS_PROXY=K"}}, "variable name"},
		{"alias not an identifier", Sandbox{Name: "a", Secrets: []string{"GH TOKEN=K"}}, "variable name"},
		{"variable twice", Sandbox{Name: "a", Secrets: []string{"K", "K=K"}}, "variable name"},
		{"wildcard internal", Sandbox{Name: "a", Internal: []string{"*.home.arpa"}}, "no wildcards"},
		{"star internal", Sandbox{Name: "a", Internal: []string{"*"}}, "no wildcards"},
		{"wildcard raw", Sandbox{Name: "a", Raw: []string{"*:22"}}, "no wildcards"},
		{"url in allow", Sandbox{Name: "a", Allow: []string{"https://x.com"}}, "host only"},
		{"bad port", Sandbox{Name: "a", Allow: []string{"*:99999"}}, "bad port"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Config{Secrets: slices.Clone(secrets), Sandboxes: []Sandbox{tt.sb}}
			err := c.validate()
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("err = %v, want %q", err, tt.wantErr)
			}
		})
	}
	dup := &Config{Sandboxes: []Sandbox{{Name: "a"}, {Name: "a"}}}
	if err := dup.validate(); err == nil {
		t.Error("duplicate sandbox names accepted")
	}
}

// Default deny: only what the allowlist (or a granted secret) names.
func TestSandboxDenyByDefault(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"other.proxytest.invalid"}})
	before := len(e.dialed)
	for _, u := range []string{"https://" + evilHost + "/echo", "https://" + apiHost + "/echo", "https://other.proxytest.invalid:8443/echo"} {
		if _, _, err := sdo(t, c, "GET", u, nil); err == nil || !strings.Contains(err.Error(), "Forbidden") {
			t.Errorf("%s: err %v, want a refused CONNECT", u, err)
		}
	}
	if len(e.dialed) != before {
		t.Errorf("refused targets were dialed: %v", e.dialed[before:])
	}
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "s1" && a.Verdict == verdictBlocked && strings.Contains(a.Reason, "allowlist") && a.Status == 403
	})
	// Plain http:// too, port 80 included.
	if st, _, _ := sdo(t, c, "GET", "http://other.proxytest.invalid/echo?q="+querySentinel, nil); st != 403 {
		t.Errorf("plain http to a host allowed on 443 only: %d", st)
	}
	// What is allowed works, tunneled (no grant, so no interception).
	st, body, err := sdo(t, c, "GET", "https://other.proxytest.invalid/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph})
	if err != nil || st != 200 || !strings.Contains(body, "real=no") {
		t.Fatalf("allowed host: %d %v %q", st, err, body)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictPassthrough && a.Method == http.MethodConnect && a.Host == "other.proxytest.invalid:443" && a.Up > 0 && a.Down > 0
	})
	// It was dialed by its vetted address, not by name.
	if last := e.dialed[len(e.dialed)-1]; last != publicIP+":443" {
		t.Errorf("dialed %q, want the resolved address", last)
	}
}

// "*" means any public host on 443; the address floor still holds.
func TestSandboxInternalAddresses(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"*", "*:80"}, Internal: []string{"internal.proxytest.invalid"}})
	e.routes = map[string]string{"10.9.8.7:443": e.upstream.Listener.Addr().String()}
	before := len(e.dialed)
	// Names resolving internal, and a name that doesn't resolve, get the
	// same answer: "*" can't tell which internal names exist.
	_, nxBody, _ := sdo(t, c, "GET", "http://nx.proxytest.invalid/echo", nil)
	for _, target := range []string{"rebind.proxytest.invalid", "cgnat.proxytest.invalid", "mapped.proxytest.invalid", "localhost", "nx.proxytest.invalid"} {
		if _, _, err := sdo(t, c, "GET", "https://"+target+"/echo", nil); err == nil || !strings.Contains(err.Error(), "Bad Gateway") {
			t.Errorf("%s: err %v, want the unreachable answer", target, err)
		}
		if st, body, _ := sdo(t, c, "GET", "http://"+target+"/echo", nil); st != http.StatusBadGateway || body != nxBody {
			t.Errorf("http://%s: %d %q, want 502 %q", target, st, body, nxBody)
		}
	}
	// "*" matches names only: an address literal must be listed itself.
	for _, target := range []string{"127.0.0.1", "[::1]", "169.254.169.254", "10.9.8.7", publicIP} {
		if _, _, err := sdo(t, c, "GET", "https://"+target+"/echo", nil); err == nil || !strings.Contains(err.Error(), "Forbidden") {
			t.Errorf("%s: err %v, want refused", target, err)
		}
	}
	for _, d := range e.dialed[before:] {
		t.Errorf("dialed %s for a refused target", d)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictBlocked && strings.Contains(a.Reason, "internal address")
	})
	e.expectAccess(t, func(a access) bool { return a.Verdict == verdictFailed && a.Reason == "name did not resolve" })
	// A name with public and internal answers: only the public one is dialed.
	if _, _, err := sdo(t, c, "GET", "https://mixed.proxytest.invalid/echo", nil); err != nil {
		t.Errorf("mixed: %v", err)
	}
	if d := e.dialed[len(e.dialed)-1]; d != publicIP+":443" {
		t.Errorf("mixed dialed %s", d)
	}
	// Named in internal: allowed, to its internal address.
	if _, _, err := sdo(t, c, "GET", "https://internal.proxytest.invalid/echo", nil); err != nil {
		t.Errorf("internal entry: %v", err)
	}
	if d := e.dialed[len(e.dialed)-1]; d != "10.9.8.7:443" {
		t.Errorf("internal dialed %s", d)
	}
}

// The floor itself, including IPv4 wrapped in IPv6, and the real
// resolver's spellings of loopback.
func TestInternalAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"127.0.0.1": true, "10.1.2.3": true, "172.16.0.1": true, "192.168.0.1": true,
		"100.100.1.1": true, "169.254.169.254": true, "0.0.0.0": true, "224.0.0.1": true,
		"198.18.0.1": true, "::1": true, "::": true, "fe80::1": true, "fd00::1": true,
		"::ffff:127.0.0.1": true, "::ffff:10.0.0.1": true, "64:ff9b::a00:1": true,
		"64:ff9b::808:808": false, "2002:c0a8:101::": true, "2002:808:808::": false,
		"1.1.1.1": false, publicIP: false, "2606:4700::1111": false,
		"::ffff:1.1.1.1": true, "::7f00:1": true, "::808:808": true, // mapped, compatible: literals only
	} {
		if got := internalAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("internalAddr(%s) = %v, want %v", a, got, want)
		}
	}
	// One of this machine's own addresses is internal, whatever range.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, ia := range addrs {
			if n, ok := ia.(*net.IPNet); ok {
				if a, ok := netip.AddrFromSlice(n.IP); ok && !internalAddr(a.Unmap()) {
					t.Errorf("own address %s not internal", a)
				}
			}
		}
	}
	// The real resolver's spellings of loopback: whatever it answers (or
	// fails to), nothing internal comes back.
	p := &Proxy{Resolve: defaultResolve}
	sb := &Sandbox{Name: "s", Allow: []string{"*"}}
	for _, host := range []string{"localhost", "127.1", "2130706433", "0x7f000001", "127.0.0.1", "0.0.0.0"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, _ := p.resolveFor(ctx, sb, host, "443")
		cancel()
		for _, a := range addrs {
			if internalAddr(a) {
				t.Errorf("%s gave the sandbox %s", host, a)
			}
		}
	}
}

// An address on one of this host's networks is internal even when it is
// public: an IPv6 LAN's SLAAC neighbours, a hosting provider's /24.
func TestInternalAddrOwnNetworks(t *testing.T) {
	old := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = old }) // after the env's cleanup
	interfaceAddrs = func() ([]net.Addr, error) {
		var out []net.Addr
		for _, c := range []string{"2804:2fec:18e:1400::1/64", "203.0.114.10/24"} {
			ip, n, _ := net.ParseCIDR(c)
			n.IP = ip.To16() // as the OS hands them: 16 bytes, IPv4 mask
			out = append(out, n)
		}
		return out, nil
	}
	for a, want := range map[string]bool{
		"2804:2fec:18e:1400::dead:1": true, "2804:2fec:18e:1401::1": false,
		"203.0.114.77": true, "203.0.115.1": false, "1.1.1.1": false,
	} {
		if got := internalAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("internalAddr(%s) = %v, want %v", a, got, want)
		}
	}
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("no") }
	if !internalAddr(netip.MustParseAddr("1.1.1.1")) {
		t.Error("unknown interfaces: want fail closed")
	}
}

func TestSandboxRootFollowsState(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1")
	if got := sandboxRoot(&Config{}, "/x/state"); got != "/x/state/sandboxes" {
		t.Errorf("default root %s", got)
	}
	if got := sandboxRoot(&Config{SandboxDir: "/r"}, "/x/state"); got != "/r" {
		t.Errorf("sandbox_dir root %s", got)
	}
}

// Every tunnel a sandbox opens is TLS whose SNI is the CONNECT host,
// unless a raw entry names that host:port.
func TestSandboxSNI(t *testing.T) {
	e := newTestEnv(t)
	other := "other.proxytest.invalid"
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{other, "203.0.113.9"}, Internal: []string{"203.0.113.9"}, Raw: []string{other + ":25"}})
	sock := e.sandboxSocket(t, "s1")
	pool := x509.NewCertPool()
	pool.AddCert(e.upCA.Certificate())
	try := func(target string, cfg *tls.Config, raw string) (string, error) {
		conn, st := rawSandboxConnect(t, sock, target)
		defer conn.Close()
		if st != 200 {
			return "", fmt.Errorf("CONNECT %d", st)
		}
		if raw != "" {
			io.WriteString(conn, raw)
			b, err := io.ReadAll(conn)
			return string(b), err
		}
		tc := tls.Client(conn, cfg)
		if err := tc.Handshake(); err != nil {
			return "", err
		}
		fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", cfg.ServerName)
		b, err := io.ReadAll(tc)
		return string(b), err
	}
	seen := e.seenCount()
	// Fronting: CONNECT to an allowed name, TLS to another.
	if _, err := try(other+":443", &tls.Config{ServerName: evilHost, RootCAs: pool}, ""); err == nil {
		t.Error("SNI differing from the CONNECT host got through")
	}
	// Its reason names the safe fix (the CONNECT host as SNI, ECH off),
	// never the raw entry that would let fronting through.
	a := e.expectAccess(t, func(a access) bool { return a.Verdict == verdictBlocked && strings.Contains(a.Reason, "SNI") })
	if !strings.Contains(a.Reason, "send the CONNECT host as the SNI") || !strings.Contains(a.Reason, "ECH") || strings.Contains(a.Reason, "raw") {
		t.Errorf("SNI refusal reason %q", a.Reason)
	}
	// No SNI toward a name.
	if _, err := try(other+":443", &tls.Config{InsecureSkipVerify: true}, ""); err == nil {
		t.Error("TLS without SNI got through")
	}
	e.expectAccess(t, func(a access) bool { return a.Verdict == verdictBlocked && strings.Contains(a.Reason, "without SNI") })
	// Not TLS at all on a TLS tunnel.
	if out, _ := try(other+":443", nil, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); out != "" {
		t.Errorf("plain bytes got an answer: %q", out)
	}
	// The reason names the way out (a raw entry), as `log -hints` expects.
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictBlocked && a.Reason == "not TLS (a raw entry allows a non-TLS protocol)"
	})
	if e.seenCount() != seen {
		t.Error("a refused tunnel reached the upstream")
	}
	e.proxy.access.close()
	if b, _ := os.ReadFile(accessFile(e.proxyCA.Dir, "s1")); bytes.Contains(b, []byte(evilHost)) {
		t.Error("the access log quotes the client's SNI")
	}
	// The right SNI works.
	if out, err := try(other+":443", &tls.Config{ServerName: other, RootCAs: pool}, ""); err != nil || !strings.Contains(out, "200 OK") {
		t.Errorf("matching SNI: %v %q", err, out)
	}
	// An address literal: no SNI is right (clients send none for one).
	e.routes = map[string]string{"203.0.113.9:443": e.upstream.Listener.Addr().String()}
	if _, err := try("203.0.113.9:443", &tls.Config{InsecureSkipVerify: true}, ""); err != nil {
		t.Errorf("address literal without SNI: %v", err)
	}
	if _, err := try("203.0.113.9:443", &tls.Config{ServerName: other, InsecureSkipVerify: true}, ""); err == nil {
		t.Error("address literal with a name's SNI got through")
	}
	// A raw entry carries a server-speaks-first protocol untouched.
	smtp, _ := net.Listen("tcp", "127.0.0.1:0")
	defer smtp.Close()
	go func() {
		c, err := smtp.Accept()
		if err != nil {
			return
		}
		io.WriteString(c, "220 hello\r\n")
		line, _ := bufio.NewReader(c).ReadString('\n')
		io.WriteString(c, "250 got "+line)
		c.Close()
	}()
	e.routes[publicIP+":25"] = smtp.Addr().String()
	conn, st := rawSandboxConnect(t, sock, other+":25")
	defer conn.Close()
	if st != 200 {
		t.Fatalf("raw CONNECT: %d", st)
	}
	br := bufio.NewReader(conn)
	if l, _ := br.ReadString('\n'); l != "220 hello\r\n" {
		t.Errorf("raw greeting %q", l)
	}
	io.WriteString(conn, "EHLO x\r\n")
	if l, _ := br.ReadString('\n'); l != "250 got EHLO x\r\n" {
		t.Errorf("raw reply %q", l)
	}
}

// A sandbox uses only the secrets granted to it.
func TestSandboxGrants(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"other-bound.proxytest.invalid"}, Secrets: []string{"TEST_KEY"}})
	// Granted: its hosts are allowed without an allow entry, and it swaps.
	st, body, err := sdo(t, c, "GET", "https://"+apiHost+"/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph})
	if err != nil || st != 200 || !strings.Contains(body, "real=yes") || strings.Contains(body, realVal) {
		t.Fatalf("granted: %d %v %q", st, err, body)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictSwapped && slices.Equal(a.Secrets, []string{"TEST_KEY"}) && a.Method == http.MethodGet && a.Status == 200 && a.Down > 0
	})
	// Another secret's placeholder toward a granted host: refused.
	if st, _, _ := sdo(t, c, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph2}); st != 403 {
		t.Errorf("ungranted placeholder: %d, want 403", st)
	}
	e.expectAccess(t, func(a access) bool { return a.Verdict == verdictBlocked && strings.Contains(a.Reason, "not granted") })
	// Toward its own host: tunneled, never intercepted, so the real value
	// can't go (the cleanup checks no upstream saw it).
	st, body, err = sdo(t, c, "GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": "Bearer " + ph2})
	if err != nil || st != 200 || !strings.Contains(body, "auth=Bearer "+ph2) {
		t.Fatalf("ungranted secret's host: %d %v %q", st, err, body)
	}
	// Basic toward a granted host swaps; toward another allowed host the
	// placeholder goes untouched.
	st, body, _ = sdo(t, c, "GET", "https://"+apiHost+"/repo.git/info/refs", map[string]string{"Authorization": basic(ph, "")})
	if st != 200 || !strings.Contains(body, "refs/heads/main") {
		t.Errorf("Basic username toward the bound host: %d %q", st, body)
	}
	st, body, _ = sdo(t, c, "GET", "https://other-bound.proxytest.invalid/echo", map[string]string{"Authorization": basic("x-access-token", ph)})
	if st != 200 || !strings.Contains(body, "real=no") {
		t.Errorf("Basic toward an unbound host: %d %q", st, body)
	}
}

// The address floor holds on the intercepted path too, where real
// values travel: at CONNECT, at the transport's own dial (a name that
// answers public first and internal next), and with a connection the
// host's clients left in the pool.
func TestSandboxInterceptFloor(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	bearer := map[string]string{"Authorization": "Bearer " + ph}
	resolveAs := func(answers ...string) {
		n := 0
		e.proxy.Resolve = func(_ context.Context, _ string) ([]netip.Addr, error) {
			a := answers[min(n, len(answers)-1)]
			n++
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
	}
	// A bound host that resolves internal: refused at CONNECT.
	resolveAs("10.1.1.1")
	before := len(e.dialed)
	if _, _, err := sdo(t, c, "GET", "https://"+apiHost+"/echo", bearer); err == nil || !strings.Contains(err.Error(), "Bad Gateway") {
		t.Errorf("bound host on an internal address: %v", err)
	}
	// Public at CONNECT, internal when the transport dials: refused there.
	resolveAs(publicIP, "10.1.1.1")
	if st, body, err := sdo(t, c, "GET", "https://"+apiHost+"/echo", bearer); err != nil || st != 502 || body != unreachable+"\n" {
		t.Errorf("rebinding between CONNECT and dial: %d %v %q, want 502 and the unreachable answer", st, err, body)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictBlocked && strings.Contains(a.Reason, "internal address") && a.Method == http.MethodGet
	})
	if len(e.dialed) != before || e.seenCount() != 0 {
		t.Errorf("dialed %v, upstream hits %d; want nothing", e.dialed[before:], e.seenCount())
	}
	// The host's clients warm their pool (dialed by name); the sandbox
	// still dials its own vetted address.
	resolveAs(publicIP)
	hc := e.client()
	hc.Transport.(*http.Transport).DisableKeepAlives = false
	e.do("GET", "https://"+apiHost+"/echo", bearer, "")
	if st, body, err := sdo(t, c, "GET", "https://"+apiHost+"/echo", bearer); err != nil || st != 200 || !strings.Contains(body, "real=yes") {
		t.Fatalf("sandbox after host warm-up: %d %v %q", st, err, body)
	}
	if d := e.dialed[len(e.dialed)-1]; d != publicIP+":443" {
		t.Errorf("sandbox request reused or dialed %q, want its own dial to %s", d, publicIP)
	}
}

// The host's own clients are unchanged, and logged too.
func TestAccessLogHost(t *testing.T) {
	e := newTestEnv(t)
	e.do("GET", "https://"+apiHost+"/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph}, "body")
	e.expectAccess(t, func(a access) bool {
		return a.Sandbox == "host" && a.Verdict == verdictSwapped && a.Up == 4 && a.Host == apiHost+":443"
	})
	e.do("GET", "https://"+apiHost+"/echo?q="+querySentinel, nil, "")
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictPassthrough && a.Method == http.MethodGet && a.Status == 200
	})
	e.do("GET", "https://"+apiHost+"/x?key="+ph+"&q="+querySentinel, nil, "")
	e.expectAccess(t, func(a access) bool { return a.Verdict == verdictBlocked && a.Status == 403 })
	// A refusal's access line names nothing the client chose.
	e.do("GET", "https://"+apiHost+"/echo", map[string]string{"X-Client-Chosen-Name": ph}, "")
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictBlocked && a.Reason == "TEST_KEY placeholder in a header not allowed for it"
	})
	e.do("GET", "https://other.proxytest.invalid/echo?q="+querySentinel, nil, "")
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictPassthrough && a.Method == http.MethodConnect && a.Host == "other.proxytest.invalid:443" && a.Down > 0
	})
	e.do("GET", "http://other.proxytest.invalid/echo?q="+querySentinel, nil, "")
	e.expectAccess(t, func(a access) bool { return a.Verdict == verdictPassthrough && a.Host == "other.proxytest.invalid:80" })
	// Failures carry a fixed reason, never the upstream's error text
	// (which may quote the URL).
	e.proxy.transportFor(nil, nil).CloseIdleConnections()
	e.routes = map[string]string{apiHost + ":443": "127.0.0.1:1"}
	e.do("GET", "https://"+apiHost+"/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph}, "")
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictFailed && a.Reason == "connection refused" && a.Status == 502
	})
	e.routes = map[string]string{"other.proxytest.invalid:443": "127.0.0.1:1"}
	if resp, err := e.client().Get("https://other.proxytest.invalid/?q=" + querySentinel); err == nil {
		resp.Body.Close()
		t.Error("a CONNECT to a dead route answered")
	}
	e.expectAccess(t, func(a access) bool {
		return a.Verdict == verdictFailed && a.Reason == "connection refused" && a.Method == http.MethodConnect
	})
}

func TestAccessLogRotates(t *testing.T) {
	old := accessLogMax
	accessLogMax = 2000
	t.Cleanup(func() { accessLogMax = old }) // after the env's cleanup
	e := newTestEnv(t)
	for range 40 {
		e.do("GET", "https://"+apiHost+"/echo?q="+querySentinel, map[string]string{"Authorization": "Bearer " + ph}, "")
	}
	e.proxy.access.close()
	cur, err1 := os.Stat(filepath.Join(e.proxyCA.Dir, accessLogFile))
	prev, err2 := os.Stat(filepath.Join(e.proxyCA.Dir, accessLogFile+".1"))
	if err1 != nil || err2 != nil {
		t.Fatalf("want access.log and access.log.1: %v %v", err1, err2)
	}
	if cur.Size() > accessLogMax || prev.Size() > accessLogMax {
		t.Errorf("sizes %d and %d, cap %d", cur.Size(), prev.Size(), accessLogMax)
	}
	for _, fi := range []os.FileInfo{cur, prev} {
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", fi.Name(), fi.Mode().Perm())
		}
	}
}

func TestLogCommand(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	if _, _, err := sdo(t, c, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sdo(t, c, "GET", "https://"+evilHost+"/echo", nil); err == nil {
		t.Error("a refused CONNECT answered")
	}
	e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	e.proxy.access.close()
	run := func(args ...string) string {
		var out bytes.Buffer
		if err := Log(e.proxyCA.Dir, args, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if out := run("-verdict", "blocked"); !strings.Contains(out, evilHost) || strings.Contains(out, "swapped") {
		t.Errorf("-verdict blocked:\n%s", out)
	}
	if out := run("-sandbox", "host"); !strings.Contains(out, "swapped TEST_KEY") || strings.Contains(out, "s1") {
		t.Errorf("-sandbox host:\n%s", out)
	}
	if out := run("-sandbox", "s1", "-n", "1"); strings.Count(out, "\n") != 2 || !strings.Contains(out, "blocked") {
		t.Errorf("-n 1:\n%s", out)
	}
	if out := run("-json", "-verdict", "swapped"); strings.Count(out, `"verdict":"swapped"`) != 2 {
		t.Errorf("-json:\n%s", out)
	}
	var out bytes.Buffer
	if err := Log(e.proxyCA.Dir, []string{"-verdict", "nope"}, &out, io.Discard); err == nil {
		t.Error("bad -verdict accepted")
	}
}

// Listeners follow the config: a socket per sandbox in its own directory
// with the bundle; a removed sandbox loses its socket, and a connection
// it still holds gets nothing more.
func TestSandboxListenersFollowConfig(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY"}})
	sock := e.sandboxSocket(t, "s1")
	root := filepath.Dir(filepath.Dir(sock))
	for path, want := range map[string]os.FileMode{root: 0o700, filepath.Dir(sock): 0o755, sock: 0o666, filepath.Join(filepath.Dir(sock), "bundle.pem"): 0o644} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", path, err, fi.Mode().Perm(), want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(sock), "bundle.pem")); !bytes.Contains(b, []byte("CERTIFICATE")) {
		t.Error("no bundle next to the socket")
	}
	// A kept-alive intercepted connection, then the sandbox goes away.
	kc := e.socketClient(sock)
	kc.Transport.(*http.Transport).DisableKeepAlives = false
	if st, _, err := sdo(t, kc, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); err != nil || st != 200 {
		t.Fatalf("before removal: %d %v", st, err)
	}
	e.editConfig(t, func(c *Config) { c.Sandboxes = nil })
	if err := e.proxy.syncSandboxes(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket still there: %v", err)
	}
	if _, _, err := sdo(t, c, "GET", "https://"+apiHost+"/echo", nil); err == nil {
		t.Error("new connection to a removed sandbox worked")
	}
	if st, _, err := sdo(t, kc, "GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}); err == nil && st != 403 {
		t.Errorf("open connection of a removed sandbox: %d, want 403", st)
	}
}

// The bridge serves the socket on loopback, as inside a container. The
// grant is an alias (the sandbox sees TEST_KEY's placeholder as
// GH_TOKEN), which swaps like the plain name.
func TestSandboxBridge(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"GH_TOKEN=TEST_KEY"}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sock := e.sandboxSocket(t, "s1")
	go func() { _ = bridge(ln, sock) }() // ends when ln closes
	c := e.client()
	c.Transport.(*http.Transport).Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: ln.Addr().String()})
	req, _ := http.NewRequest(http.MethodGet, "https://"+apiHost+"/echo", nil)
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "real=yes") {
		t.Errorf("through the bridge: %q", b)
	}
	e.expectAccess(t, func(a access) bool { return a.Sandbox == "s1" && a.Verdict == verdictSwapped })
}

func TestSandboxEnvFile(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Secrets: []string{"TEST_KEY", "GH_TOKEN=TEST_KEY"}})
	var out bytes.Buffer
	if err := sandboxEnvFile(&out, io.Discard, e.proxyCA.Dir, e.cfgPath, "s1"); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{
		"NO_PROXY=localhost,127.0.0.1,::1\n", "HTTPS_PROXY=http://127.0.0.1:3128\n",
		"SSL_CERT_FILE=/run/secret-proxy/bundle.pem\n", "TEST_KEY=" + ph + "\n", "GH_TOKEN=" + ph + "\n", filepath.Dir(e.sandboxSocket(t, "s1")),
	} {
		if !strings.Contains(s, want) {
			t.Errorf("env file lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, ph2) || strings.Contains(s, "anthropic") {
		t.Errorf("env file has an ungranted placeholder or a host NO_PROXY:\n%s", s)
	}
	if err := sandboxEnvFile(&out, io.Discard, e.proxyCA.Dir, e.cfgPath, "nope"); err == nil {
		t.Error("unknown sandbox accepted")
	}
}

// remove takes a secret out of every sandbox's grants, so the config
// stays valid and the proxy drops it; add keeps the sandboxes as written.
func TestRemoveAndAddKeepSandboxesValid(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	st := filepath.Join(dir, "store")
	must(t, os.WriteFile(cfgPath, []byte(`{"store":"dir:`+st+`","secrets":[
	 {"name":"A","placeholder":"`+ph+`","hosts":["a.example"],"headers":["Authorization"]},
	 {"name":"B","placeholder":"`+ph2+`","hosts":["b.example"],"headers":["Authorization"]}],
	 "sandboxes":[{"name":"s1","allow":["*"],"secrets":["A","B"]},{"name":"s2","secrets":["GH_TOKEN=B"]}]}`), 0o600))
	var out bytes.Buffer
	e := SysEnv{out: &out, err: &out, newStore: store.New, probeProxy: func(string, string) error { return nil }, in: bufio.NewReader(strings.NewReader(""))}
	if err := Remove(dir, cfgPath, []string{"B"}, e); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("config after remove: %v", err)
	}
	if got := cfg.sandbox("s1").Secrets; !slices.Equal(got, []string{"A"}) {
		t.Errorf("s1 grants %v", got)
	}
	if got := cfg.sandbox("s2").Secrets; len(got) != 0 {
		t.Errorf("s2 grants %v", got)
	}
	if !strings.Contains(out.String(), "s1, s2") {
		t.Errorf("remove didn't say which sandboxes:\n%s", out.String())
	}
	ae := addEnv{
		in: bufio.NewReader(strings.NewReader("c-value-0123456789abcdef")), echo: func(bool) error { return nil },
		out: &out, err: &out, newStore: store.New,
	}
	if err := runAdd(cfgPath, []string{"-host", "c.example", "-header", "X-Key", "C_KEY"}, ae); err != nil {
		t.Fatal(err)
	}
	cfg, _ = loadConfig(cfgPath)
	if sb := cfg.sandbox("s1"); sb == nil || !slices.Equal(sb.Allow, []string{"*"}) || !slices.Equal(sb.pol.allow, []string{"*:443"}) {
		t.Errorf("add lost the sandboxes: %+v", cfg.Sandboxes)
	}
}

// A client chooses the method: the logs keep known ones only, so a 1 MiB
// method is OTHER, not a 1 MiB line. A line too long for the reader
// (an older log, a bug) is an error, not a silent stop.
func TestAccessLogMethodAndLongLines(t *testing.T) {
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"*:80"}})
	req, _ := http.NewRequest(strings.Repeat("X", 900<<10), "http://other.proxytest.invalid/echo", nil)
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
	}
	e.expectAccess(t, func(a access) bool { return a.Method == "OTHER" && a.Sandbox == "s1" })
	if _, _, err := sdo(t, c, "PURGE", "http://other.proxytest.invalid/echo", nil); err != nil {
		t.Error(err)
	}
	e.expectAccess(t, func(a access) bool { return a.Method == "OTHER" && a.Sandbox == "s1" })
	e.proxy.access.close()
	for _, f := range []string{accessFile(e.proxyCA.Dir, "s1")} {
		b, _ := os.ReadFile(f)
		for line := range bytes.SplitSeq(b, []byte("\n")) {
			if len(line) > 2000 {
				t.Errorf("a %d-byte access line", len(line))
			}
		}
	}
	must(t, os.WriteFile(accessFile(e.proxyCA.Dir, "s2"), []byte(strings.Repeat("y", 2<<20)+"\n"), 0o600))
	var out bytes.Buffer
	if err := Log(e.proxyCA.Dir, nil, &out, io.Discard); err == nil || !strings.Contains(err.Error(), "access-s2.log") {
		t.Errorf("an unreadable line: %v", err)
	}
}

// Each sandbox has its own file and rotation: one busy sandbox can't push
// the host's or another sandbox's lines out. log merges them in order.
func TestAccessLogPerSandbox(t *testing.T) {
	old := accessLogMax
	accessLogMax = 3000
	t.Cleanup(func() { accessLogMax = old }) // after the env's cleanup
	e := newTestEnv(t)
	e.do("GET", "https://"+apiHost+"/echo", map[string]string{"Authorization": "Bearer " + ph}, "")
	c := e.sandboxed(t, Sandbox{Name: "busy", Allow: []string{evilHost}})
	for range 60 {
		if _, _, err := sdo(t, c, "GET", "https://"+apiHost+"/echo", nil); err == nil {
			t.Error("a refused CONNECT answered")
		}
	}
	e.proxy.access.close()
	host, _ := os.ReadFile(accessFile(e.proxyCA.Dir, "host"))
	if !bytes.Contains(host, []byte(`"verdict":"swapped"`)) {
		t.Error("the host's line was pushed out by a sandbox")
	}
	if _, err := os.Stat(accessFile(e.proxyCA.Dir, "busy") + ".1"); err != nil {
		t.Errorf("busy sandbox's own log didn't rotate: %v", err)
	}
	var out bytes.Buffer
	if err := Log(e.proxyCA.Dir, []string{"-n", "1000"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(out.String()), "\n"); !strings.Contains(lines[1], "host") || !strings.Contains(lines[len(lines)-1], "busy") {
		t.Errorf("not merged in time order:\n%s", out.String())
	}
}

// A tunnel is logged when it opens and when it closes, so one cut short
// (a restart) is on record. A sandbox's idle tunnel is closed.
func TestSandboxTunnelOpenCloseAndIdle(t *testing.T) {
	old := sandboxIdle
	sandboxIdle = 300 * time.Millisecond
	t.Cleanup(func() { sandboxIdle = old }) // after the env's cleanup
	e := newTestEnv(t)
	other := "other.proxytest.invalid"
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{other}})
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
	e.expectAccess(t, func(a access) bool { return a.Event == "open" && a.Host == other+":443" && a.Up == 0 })
	// Now idle: the proxy closes it.
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := tc.Read(make([]byte, 1)); err == nil {
		t.Error("idle tunnel still open")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("idle tunnel closed after %v", d)
	}
	e.expectAccess(t, func(a access) bool { return a.Event == "close" && a.Up > 0 && a.Down > 0 })
}

// A sandbox can hold at most sandboxConns connections; one more gets 503
// at once, and a closed one frees its slot.
func TestSandboxConnectionCap(t *testing.T) {
	old := sandboxConns
	sandboxConns = 2
	t.Cleanup(func() { sandboxConns = old }) // after the env's cleanup
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"other.proxytest.invalid"}})
	sock := e.sandboxSocket(t, "s1")
	a, _ := rawSandboxConnect(t, sock, "other.proxytest.invalid:443")
	b, _ := rawSandboxConnect(t, sock, "other.proxytest.invalid:443")
	defer b.Close()
	third := func() string {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		fmt.Fprintf(c, "CONNECT other.proxytest.invalid:443 HTTP/1.1\r\nHost: x\r\n\r\n")
		l, _ := bufio.NewReader(c).ReadString('\n')
		return l
	}
	if l := third(); !strings.Contains(l, "503") {
		t.Errorf("third connection: %q, want 503", l)
	}
	e.expectAccess(t, func(a access) bool { return a.Reason == "sandbox connection limit" })
	a.Close()
	var l string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if l = third(); strings.Contains(l, "200") {
			break
		}
	}
	if !strings.Contains(l, "200") {
		t.Errorf("after one closed: %q, want 200", l)
	}
}

// A socket another proxy serves is never taken over; a dead one is.
func TestSandboxSocketInUse(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1"})
	sock := e.sandboxSocket(t, "s1")
	if _, err := e.proxy.listenSandbox("s1", sock); err == nil || !strings.Contains(err.Error(), "in use") {
		t.Errorf("second listener on a live socket: %v", err)
	}
	dead := filepath.Join(filepath.Dir(sock), "dead.sock")
	l, _ := net.Listen("unix", dead)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	srv, err := e.proxy.listenSandbox("s9", dead)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	srv.Close()
}

// "*" matches names, never an address literal, zoned ones included.
func TestStarMatchesNamesOnly(t *testing.T) {
	for host, want := range map[string]bool{
		"example.com": true, "1.2.3.4": false, "::1": false, "fe80::1%eth0": false, "2606:4700::1111": false,
	} {
		if got := matchAllow("*:443", host, "443"); got != want {
			t.Errorf("matchAllow(*:443, %s) = %v", host, got)
		}
	}
}

// The proxy's own log gets client-chosen text cut short and placeholders
// replaced; an SNI that isn't a name is "(invalid)".
func TestProxyLogFieldsSafe(t *testing.T) {
	e := newTestEnv(t)
	long := "/" + strings.Repeat("a", 5000)
	if got := e.proxy.safePath(long); len(got) > 210 {
		t.Errorf("path not capped: %d bytes", len(got))
	}
	if got := e.proxy.safePath("/k/" + ph); strings.Contains(got, ph) || !strings.Contains(got, "TEST_KEY") {
		t.Errorf("placeholder in a path: %q", got)
	}
	for sni, want := range map[string]string{
		"api.example.com": "api.example.com", "": "", "1.2.3.4": "1.2.3.4",
		strings.Repeat("a", 300) + ".com": "(invalid)", "bad\nname": "(invalid)",
		strings.ToLower(ph) + ".example.com": "(TEST_KEY placeholder)",
	} {
		if got := e.proxy.safeSNI(sni); got != want {
			t.Errorf("safeSNI(%.20q) = %q, want %q", sni, got, want)
		}
	}
	var out bytes.Buffer
	if err := Log(e.proxyCA.Dir, []string{"-sandbox", "../x"}, &out, io.Discard); err == nil || strings.Contains(err.Error(), "../x") {
		t.Errorf("log -sandbox ../x: %v", err)
	}
}

// The target host is the one field a client chooses at any length: it is
// checked before policy or logs. A 60 KB or ~1 MiB host, or one with a
// placeholder in it, gets 400 and an "(invalid)" line of normal size, and
// `log` still reads every file.
func TestTargetHostBounded(t *testing.T) {
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"other.proxytest.invalid"}})
	e.sandboxed(t, Sandbox{Name: "s2", Allow: []string{"*", "*:80"}})
	label := strings.Repeat("a", 60)
	huge60 := strings.Repeat(label+".", 1000) + "com"
	// Past 1 MiB: what made `log` stop with "token too long". Go's server
	// takes a request line up to MaxHeaderBytes plus 4 KB.
	hugeMiB := strings.Repeat(label+".", (1<<20+2000)/61) + "com"
	targets := []string{huge60, hugeMiB, strings.ToLower(ph) + ".example.com", "a..b", "x_" + strings.Repeat("y", 64) + ".com"}
	for _, tg := range targets {
		// The request line carries the host (a short Host header keeps the
		// request under Go's 1 MiB header limit, so the proxy sees it).
		ask := func(network, addr, line string) {
			c, err := net.Dial(network, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: x\r\n\r\n", line)
			if resp, err := readResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %.40s...: %v %v, want 400", network, line, resp, err)
			}
		}
		for _, sb := range []string{"s1", "s2"} {
			ask("unix", e.sandboxSocket(t, sb), "CONNECT "+tg+":443")
			ask("unix", e.sandboxSocket(t, sb), "GET http://"+tg+"/x")
		}
		ask("tcp", e.proxyURL.Host, "CONNECT "+tg+":443")
		ask("tcp", e.proxyURL.Host, "GET http://"+tg+"/x")
	}
	e.expectAccess(t, func(a access) bool { return a.Reason == "TEST_KEY placeholder in the target host" })
	e.proxy.access.close()
	files, _ := filepath.Glob(filepath.Join(e.proxyCA.Dir, "access*.log*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for line := range bytes.SplitSeq(b, []byte("\n")) {
			if len(line) > 1000 {
				t.Errorf("%s: a %d-byte line", filepath.Base(f), len(line))
			}
		}
	}
	for line := range strings.SplitSeq(e.logBuf.String(), "\n") {
		if len(line) > 2000 {
			t.Errorf("proxy log: a %d-byte line", len(line))
		}
	}
	if strings.Contains(e.logBuf.String(), label+"."+label) {
		t.Error("proxy log holds the long host")
	}
	var out bytes.Buffer
	if err := Log(e.proxyCA.Dir, []string{"-n", "1000"}, &out, io.Discard); err != nil || !strings.Contains(out.String(), "(invalid)") {
		t.Errorf("log after long hosts: %v\n%s", err, out.String())
	}
}

// "*" takes a name, never something a resolver reads as an address.
func TestStarRefusesNumericNames(t *testing.T) {
	for host, want := range map[string]bool{
		"16843009": false, "0x1010101": false, "1.1": false, "017700000001": false, "1.2.3.4.5": false,
		"example.com": true, "a.b.example": true, "123.example.com": true, "xn--p1ai": true,
	} {
		if got := matchAllow("*:443", host, "443"); got != want {
			t.Errorf("matchAllow(*:443, %s) = %v, want %v", host, got, want)
		}
	}
}

// Refused and failed lines are rate-limited per file, with one line
// saying how many were left out; other lines and other files go on.
func TestAccessLogRefusalRateLimit(t *testing.T) {
	oldMax, oldWin := refusedMax, refusedWindow
	refusedMax, refusedWindow = 5, 300*time.Millisecond
	// Restored after the env's own cleanup, and only once the last
	// tunnel's close line (written after the client is done) is in.
	t.Cleanup(func() { refusedMax, refusedWindow = oldMax, oldWin })
	e := newTestEnv(t)
	c := e.sandboxed(t, Sandbox{Name: "noisy", Allow: []string{"other.proxytest.invalid"}})
	for range 30 {
		if _, _, err := sdo(t, c, "GET", "https://"+evilHost+"/echo", nil); err == nil {
			t.Error("a refused CONNECT answered")
		}
	}
	time.Sleep(400 * time.Millisecond)
	if _, _, err := sdo(t, c, "GET", "https://other.proxytest.invalid/echo", nil); err != nil {
		t.Fatal(err)
	}
	e.expectAccess(t, func(a access) bool {
		return a.Event == "dropped" && strings.Contains(a.Reason, "refused or failed lines not logged")
	})
	e.expectAccess(t, func(a access) bool { return a.Host == "other.proxytest.invalid:443" && a.Event == "close" })
	n := 0
	for _, a := range e.accessEntries(t) {
		if a.Sandbox == "noisy" && a.Verdict == verdictBlocked && a.Event == "" {
			n++
		}
	}
	if n >= 30 {
		t.Errorf("%d refusal lines logged for 30 refusals: no limit", n)
	}
}

func TestLimiter(t *testing.T) {
	var l limiter
	t0 := time.Unix(1000, 0)
	for i := range 5 {
		if ok, d := l.allowN(t0, 3, time.Second); ok != (i < 3) || d != 0 {
			t.Fatalf("event %d: ok %v dropped %d", i, ok, d)
		}
	}
	if d := l.drain(t0.Add(500*time.Millisecond), time.Second); d != 0 {
		t.Errorf("drained %d inside the window", d)
	}
	if ok, d := l.allowN(t0.Add(time.Second), 3, time.Second); !ok || d != 2 {
		t.Errorf("next window: ok %v dropped %d, want true 2", ok, d)
	}
	l.allowN(t0.Add(time.Second), 1, time.Second) // over: one dropped
	if d := l.drain(t0.Add(3*time.Second), time.Second); d != 1 {
		t.Errorf("drain after the window: %d, want 1", d)
	}
	if d := l.drain(t0.Add(5*time.Second), time.Second); d != 0 {
		t.Errorf("drained twice: %d", d)
	}
}

// log says which files had lines it couldn't read, on stderr.
func TestLogReportsNonJSON(t *testing.T) {
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, accessLogFile), []byte("not json\n{\"verdict\":\"swapped\"}\n"), 0o600))
	var out, errOut bytes.Buffer
	if err := Log(dir, nil, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errOut.String(), "1 lines in") || !strings.Contains(out.String(), "swapped") {
		t.Errorf("out %q, err %q", out.String(), errOut.String())
	}
}

// A sandbox whose CONNECT can't be dialed gets the fixed answer, never the
// dial error. The host's ERROR line for failed upstreams is rate-limited.
func TestUpstreamFailureAnswers(t *testing.T) {
	old := logMax
	logMax = 3
	t.Cleanup(func() { logMax = old }) // after the env's cleanup
	e := newTestEnv(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l.Addr().String()
	l.Close()
	e.mu.Lock()
	e.routes = map[string]string{publicIP + ":9": closed, "dead.proxytest.invalid:9": closed}
	e.mu.Unlock()
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"other.proxytest.invalid:9"}})
	c, err := net.Dial("unix", e.sandboxSocket(t, "s1"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT other.proxytest.invalid:9 HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway || string(body) != unreachable+"\n" {
		t.Errorf("dial failure: %d %q, want 502 %q", resp.StatusCode, body, unreachable)
	}
	// Host mode: 30 failed CONNECTs log exactly logMax (3) ERROR lines in
	// a minute; the first failure after the window says how many it left
	// out, and is logged itself.
	const lines = `"msg":"upstream error"`
	const summary = `"msg":"upstream error lines not logged (more than the limit a minute)","key":"host","count":27`
	fail := func() {
		hc, err := net.Dial("tcp", e.proxyURL.Host)
		if err != nil {
			t.Fatal(err)
		}
		hc.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(hc, "CONNECT dead.proxytest.invalid:9 HTTP/1.1\r\nHost: x\r\n\r\n")
		_, _ = readResponse(bufio.NewReader(hc), nil) // the log is what the test counts
		hc.Close()
	}
	before := strings.Count(e.logBuf.String(), lines)
	for range 30 {
		fail()
	}
	if n := strings.Count(e.logBuf.String(), lines) - before; n != logMax {
		t.Errorf("%d upstream error lines for 30 failures, want %d", n, logMax)
	}
	if strings.Contains(e.logBuf.String(), summary) {
		t.Error("summary line before the window ended")
	}
	// End the host's window without waiting a minute.
	v, ok := e.proxy.logLimits.Load("upstream error\x00host")
	if !ok {
		t.Fatal("no limiter for the host's upstream errors")
	}
	lim := v.(*limiter)
	lim.mu.Lock()
	lim.start = lim.start.Add(-2 * time.Minute)
	lim.mu.Unlock()
	fail()
	if n := strings.Count(e.logBuf.String(), summary); n != 1 {
		t.Errorf("%d summary lines with count 27, want 1:\n%s", n, e.logBuf.String())
	}
	if n := strings.Count(e.logBuf.String(), lines) - before; n != logMax+1 {
		t.Errorf("%d upstream error lines after the window, want %d", n, logMax+1)
	}
}

// The proxy's log limits refuse and upstream-error lines per sandbox: one
// sandbox's flood doesn't hide the host's or another sandbox's lines.
func TestProxyLogLimitPerSandbox(t *testing.T) {
	old := logMax
	logMax = 3
	t.Cleanup(func() { logMax = old }) // after the env's cleanup
	e := newTestEnv(t)
	e.sandboxed(t, Sandbox{Name: "loud", Allow: []string{"other.proxytest.invalid"}})
	for range 20 {
		c, _ := rawSandboxConnect(t, e.sandboxSocket(t, "loud"), "a..b:443") // invalid target: refused and logged
		c.Close()
	}
	if n := strings.Count(e.logBuf.String(), `"msg":"refuse","sandbox":"loud"`); n != 3 {
		t.Errorf("%d refuse lines for loud, want 3", n)
	}
	// The host's refusal still shows.
	e.do("GET", "https://"+apiHost+"/k/"+ph, nil, "")
	if !strings.Contains(e.logBuf.String(), `"msg":"refuse","sandbox":"host"`) {
		t.Error("host's refusal hidden by a sandbox's flood")
	}
}

// A placeholder longer than a DNS label (63 bytes; a GitHub token's is
// ~90) in a target host or SNI is named as that secret's placeholder,
// not refused as a generic invalid host. The host stays "(invalid)"
// and the placeholder reaches neither log.
func TestLongPlaceholderInHost(t *testing.T) {
	e := newTestEnv(t)
	longPh := "gh-proxymanagedLONGKEY" + strings.Repeat("0", 68)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "LONG_KEY", Placeholder: longPh, Hosts: []string{"long.proxytest.invalid"}, Headers: []string{"Authorization"}})
	})
	e.sandboxed(t, Sandbox{Name: "s1", Allow: []string{"*", "*:80"}})
	tg := strings.ToLower(longPh) + ".example.com"
	if hostname.Valid(tg) {
		t.Fatal("test host should fail hostname.Valid on its own")
	}
	ask := func(network, addr, line string) {
		c, err := net.Dial(network, addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: x\r\n\r\n", line)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s %.40s...: %v %v, want 400", network, line, resp, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(body), "LONG_KEY placeholder in the target host") {
			t.Errorf("%s %.40s...: body %q", network, line, body)
		}
	}
	for _, line := range []string{"CONNECT " + tg + ":443", "GET http://" + tg + "/x"} {
		ask("tcp", e.proxyURL.Host, line)
		ask("unix", e.sandboxSocket(t, "s1"), line)
	}
	for range 4 {
		e.expectAccess(t, func(a access) bool {
			return a.Reason == "LONG_KEY placeholder in the target host" && strings.HasPrefix(a.Host, "(invalid):") && a.Status == 400
		})
	}
	if got := e.proxy.safeSNI(tg); got != "(LONG_KEY placeholder)" {
		t.Errorf("safeSNI = %q, want (LONG_KEY placeholder)", got)
	}
	e.proxy.access.close()
	files, _ := filepath.Glob(filepath.Join(e.proxyCA.Dir, "access*.log*"))
	for _, f := range files {
		if b, _ := os.ReadFile(f); bytes.Contains(bytes.ToLower(b), []byte(strings.ToLower(longPh))) {
			t.Errorf("%s holds the placeholder", filepath.Base(f))
		}
	}
	if strings.Contains(strings.ToLower(e.logBuf.String()), strings.ToLower(longPh)) {
		t.Error("proxy log holds the placeholder")
	}
}

// A sandbox directory that can't be made is reported as that, not as a
// later write into it.
func TestSandboxDirFailureNamed(t *testing.T) {
	e := newTestEnv(t)
	root := shortDir(t)
	must(t, os.WriteFile(filepath.Join(root, "s1"), nil, 0o600)) // a file where the directory goes
	e.editConfig(t, func(c *Config) {
		c.SandboxDir = root
		c.Sandboxes = append(c.Sandboxes, Sandbox{Name: "s1"})
	})
	e.ensureBundle(t)
	err := e.proxy.syncSandboxes()
	if pe, ok := errors.AsType[*fs.PathError](err); !ok || pe.Op != "mkdir" {
		t.Fatalf("got %v, want the mkdir failure", err)
	}
}

// deadlineRefuser is a conn whose read deadline can't be set; reading
// it counts the attempt.
type deadlineRefuser struct {
	net.Conn
	reads int
}

func (d *deadlineRefuser) SetReadDeadline(time.Time) error { return net.ErrClosed }

func (d *deadlineRefuser) Read([]byte) (int, error) {
	d.reads++
	return 0, io.EOF
}

// A conn that refuses the read deadline is refused before it's read: a
// silent client would otherwise hold the tunnel with no limit. The
// reason is fixed, since it lands in the access log.
func TestReadClientHelloDeadlineRefused(t *testing.T) {
	c := &deadlineRefuser{}
	_, _, err := readClientHello(c, c)
	if err == nil {
		t.Fatal("readClientHello went on without a read deadline")
	}
	if c.reads != 0 {
		t.Errorf("the conn was read %d times without a deadline", c.reads)
	}
	if errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), net.ErrClosed.Error()) {
		t.Errorf("the reason quotes the conn's error: %q", err)
	}
}
