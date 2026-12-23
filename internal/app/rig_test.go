package app

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/store"
)

// The rig: real third-party servers in Docker (testdata/rig), for what
// the unit tests can only reason about. Off unless SECRET_PROXY_RIG=1:
// `just rig` (part of `just check`) turns it on. A test asks for the
// services it needs with needRig; each starts once per test binary and
// all stop when it exits.

const rigEnv = "SECRET_PROXY_RIG"

// rigServer is one service of testdata/rig/compose.yaml: the name the
// proxy reaches it by (the rig's leaf covers it), the protocol the proxy
// should reach it over, and for each location its parsers read, the
// fields of its log line that hold what they read there (TestRigParsers
// holds every one of them to the proxy's swaps). Fields in escaped hold
// the raw text (nginx's $arg_), which an app unescapes.
type rigServer struct {
	service, host, proto string
	fields               map[string][]string
	escaped              []string
}

var rigServers = []rigServer{
	{"nginx", "nginx.rig.proxytest.invalid", "HTTP/2.0", map[string][]string{
		"path": {"path"}, "query": {"query.key"}, "cookie": {"cookie.session"},
	}, []string{"query.key"}},
	{"tomcat", "tomcat.rig.proxytest.invalid", "HTTP/2.0", map[string][]string{
		"path": {"path"}, "query": {"params.key"}, "cookie": {"cookie.session"}, "form": {"params.client_secret"}, "multipart": {"params.client_secret"},
	}, nil},
	{"flask", "flask.rig.proxytest.invalid", "HTTP/1.1", map[string][]string{
		"path": {"path"}, "query": {"query.key", "values.key"}, "cookie": {"cookie.session", "simplecookie.session"},
		"form": {"form.client_secret", "values.client_secret"}, "json": {"json.client_secret"}, "multipart": {"form.client_secret", "values.client_secret"},
	}, nil},
}

// rigExtraNames are more names the rig's leaf covers, for tests that
// reach a service by a name of their own.
var rigExtraNames = []string{
	"api.rig.proxytest.invalid", "gitea.rig.proxytest.invalid", "mtls.rig.proxytest.invalid", "mtls12.rig.proxytest.invalid", "ws.rig.proxytest.invalid", "grpc.rig.proxytest.invalid",
	"starttls.mail.rig.proxytest.invalid", "tls.mail.rig.proxytest.invalid", "oauth.mail.rig.proxytest.invalid", "oauth.rig.proxytest.invalid", "httpd.rig.proxytest.invalid",
	"imap.rig.proxytest.invalid", "read-oauth.rig.proxytest.invalid",
	"azurite.rig.proxytest.invalid", "aztable.rig.proxytest.invalid", "azqueue.rig.proxytest.invalid", "oci.rig.proxytest.invalid", "hmac.rig.proxytest.invalid",
	"ntlm.rig.proxytest.invalid", "moto.rig.proxytest.invalid",
	"codings.rig.proxytest.invalid",
}

type dockerRig struct {
	dir, project, compose string
	// The rig's CA signs the servers' leaf and client certificates. Its
	// own name, no limits: a verifier that finds issuers by name must not
	// pick the tests' other CAs (ca.LoadOrCreate's share one name).
	ca    *x509.Certificate
	caKey *ecdsa.PrivateKey
	ports map[string]string // service -> 127.0.0.1:port of its 8443
}

var (
	rigMu  sync.Mutex
	theRig *dockerRig
)

func TestMain(m *testing.M) {
	if os.Getenv(rigEnv) == "1" {
		sweepRigs()
	}
	code := m.Run()
	if theRig != nil {
		theRig.down()
	}
	os.Exit(code)
}

// needRig starts the services (once each) and returns the rig, or skips
// the test when the rig is off.
func needRig(t *testing.T, services ...string) *dockerRig {
	t.Helper()
	if os.Getenv(rigEnv) != "1" {
		t.Skip("the Docker rig is off: `just rig` runs it (" + rigEnv + "=1)")
	}
	rigMu.Lock()
	defer rigMu.Unlock()
	if theRig == nil {
		r, err := newDockerRig()
		if err != nil {
			t.Fatal(err)
		}
		theRig = r
	}
	for _, s := range services {
		if err := theRig.up(s); err != nil {
			t.Fatal(err)
		}
	}
	return theRig
}

// sweepRigs removes what an earlier run left behind when it died before
// its TestMain could (a timeout, ^C): projects and temp dirs named after
// a process that no longer runs.
func sweepRigs() {
	dead := func(name string) bool {
		pid, err := strconv.Atoi(strings.SplitN(strings.TrimPrefix(name, "secret-proxy-rig-"), "-", 2)[0])
		return err == nil && pid != os.Getpid() && syscall.Kill(pid, 0) == syscall.ESRCH
	}
	out, _ := exec.Command("docker", "compose", "ls", "-a", "--format", "json").Output()
	var projects []struct {
		Name string `json:"Name"`
	}
	_ = json.Unmarshal(out, &projects) // no docker, no projects
	for _, p := range projects {
		if strings.HasPrefix(p.Name, "secret-proxy-rig-") && dead(p.Name) {
			_ = exec.Command("docker", "compose", "-p", p.Name, "down", "-v", "--remove-orphans", "-t", "1").Run() // best-effort cleanup
		}
	}
	dirs, _ := filepath.Glob(filepath.Join(os.TempDir(), "secret-proxy-rig-*"))
	for _, d := range dirs {
		if dead(filepath.Base(d)) {
			os.RemoveAll(d)
		}
	}
}

// newDockerRig makes the rig's CA and a leaf for every rig name, which
// the services mount; nothing private is committed.
func newDockerRig() (*dockerRig, error) {
	dir, err := os.MkdirTemp("", fmt.Sprintf("secret-proxy-rig-%d-", os.Getpid()))
	if err != nil {
		return nil, err
	}
	abs, _ := filepath.Abs("testdata/rig/compose.yaml")
	r := &dockerRig{dir: dir, project: fmt.Sprintf("secret-proxy-rig-%d", os.Getpid()), compose: abs, ports: map[string]string{}}
	if r.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, err
	}
	name := pkix.Name{CommonName: "secret-proxy rig CA"}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: ca.RandSerial(), Subject: name,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, &x509.Certificate{Subject: name}, &r.caKey.PublicKey, r.caKey)
	if err != nil {
		return nil, err
	}
	if r.ca, err = x509.ParseCertificate(der); err != nil {
		return nil, err
	}
	// Each name spelled out: no wildcard to reason about in any client.
	names := append([]string{"rig.proxytest.invalid"}, rigExtraNames...)
	for _, s := range rigServers {
		names = append(names, s.host)
	}
	certPEM, keyPEM, err := r.leaf(names, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{"certs", "out"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			return nil, err
		}
	}
	caPEM := r.caPEM()
	for name, b := range map[string][]byte{"server.crt": certPEM, "server.key": keyPEM, "ca.crt": caPEM, "client-ca.crt": caPEM} {
		// 644: the services read them as whatever user they run as.
		if err := os.WriteFile(filepath.Join(dir, "certs", name), b, 0o644); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// leaf signs a certificate for names with the rig's CA, as PEM.
func (r *dockerRig) leaf(names []string, usage x509.ExtKeyUsage) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: ca.RandSerial(),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, r.ca, &key.PublicKey, r.caKey)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), nil
}

func (r *dockerRig) docker(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "-f", r.compose, "-p", r.project}, args...)...)
	cmd.Env = append(os.Environ(), "RIG_DIR="+r.dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("docker compose %s: %w\n%s", strings.Join(args, " "), err, out)
	}
	return out, nil
}

// rigReadyRefusal is the answer of a service that refuses an anonymous
// client once it's up: nginx-mtls wants a certificate, k3s credentials;
// Gitea has no /ready, and Azurite takes it for a malformed request.
var rigReadyRefusal = map[string]int{"nginx-mtls": http.StatusForbidden, "k3s": http.StatusUnauthorized, "gitea": http.StatusNotFound, "azurite": http.StatusBadRequest}

// rigReadyPath is a service's own readiness path, where /ready won't do:
// moto counts every request to an API path against its unsigned ones.
var rigReadyPath = map[string]string{"moto": "/moto-api/"}

// up starts a service and waits until it answers TLS on its port.
func (r *dockerRig) up(service string) error {
	if r.ports[service] != "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute) // a first run pulls and builds
	defer cancel()
	// --no-recreate: a service another one depends on (flask, for envoy) is
	// built again here, and an image store that gives each build a new ID
	// has some versions of compose (5.1.3) start it over, on a new port.
	if _, err := r.docker(ctx, "up", "-d", "--build", "--no-recreate", "--quiet-pull", service); err != nil {
		return err
	}
	out, err := r.docker(ctx, "port", service, "8443")
	if err != nil {
		return err
	}
	addr := strings.TrimSpace(string(out))
	// Up is up: the server's certificate may be its own (k3s).
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: service == "grpc",
	}}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		req, _ := http.NewRequest(http.MethodGet, "https://"+addr+cmp.Or(rigReadyPath[service], "/ready"), nil)
		if service == "grpc" { // HTTP/2 and gRPC only: an unknown method's 200
			req.Method = "POST"
			req.Header.Set("Content-Type", "application/grpc")
			req.Header.Set("TE", "trailers")
		}
		resp, err := c.Do(req)
		if err == nil {
			resp.Body.Close()
			// 404/503 while a webapp deploys.
			if resp.StatusCode/100 == 2 || resp.StatusCode == rigReadyRefusal[service] {
				r.ports[service] = addr
				return nil
			}
		}
		if time.Now().After(deadline) {
			logs, _ := r.docker(context.Background(), "logs", "--tail", "40", service)
			return fmt.Errorf("rig: %s not ready after 3 minutes (last: %v)\n%s", service, err, logs) //nolint:errorlint // err is nil after a status that isn't ready, which %w prints as %!w(<nil>)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (r *dockerRig) down() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if out, err := r.docker(ctx, "down", "-v", "--remove-orphans", "-t", "2"); err != nil {
		fmt.Fprintf(os.Stderr, "rig: %v\n%s", err, out)
	}
	os.RemoveAll(r.dir)
}

// port is where a service's container port is published.
func (r *dockerRig) port(t *testing.T, service, port string) string {
	t.Helper()
	if port == "8443" {
		return r.ports[service]
	}
	out, err := r.docker(context.Background(), "port", service, port)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// route sends the proxy's dials for host:443 to the service, and has it
// trust the rig's CA.
func (r *dockerRig) route(e *testEnv, host, service string) {
	r.routeTo(e, host+":443", r.ports[service])
}

func (r *dockerRig) routeTo(e *testEnv, hostport, addr string) {
	e.mu.Lock()
	if e.routes == nil {
		e.routes = map[string]string{}
	}
	e.routes[hostport] = addr
	e.mu.Unlock()
	e.proxy.RootCAs.AddCert(r.ca)
}

func (r *dockerRig) caPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.ca.Raw})
}

// rebundle rewrites the bundle the test's clients trust: the fake
// upstream's CA, the proxy's CA as it is now (a newly bound host widens
// it), and extra CAs (PEM), as a system's roots would hold a real
// upstream's: a tunnel the proxy doesn't decrypt meets the server's own
// certificate.
func (e *testEnv) rebundle(t *testing.T, extra ...[]byte) {
	t.Helper()
	var b []byte
	for _, c := range []*x509.Certificate{e.upCA.Certificate(), e.proxyCA.Certificate()} {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	for _, x := range extra {
		b = append(b, x...)
	}
	if err := os.WriteFile(e.bundle, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// clientPair signs a client certificate for cn with the rig's CA:
// its PEM, and its key's.
func (r *dockerRig) clientPair(t *testing.T, cn string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: ca.RandSerial(), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, r.ca, &key.PublicKey, r.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
}

// view reads the line a service wrote for request id: each field's
// values (nginx writes single strings). It waits up to wait for it.
func (r *dockerRig) view(service, id string, wait time.Duration) map[string][]string {
	for deadline := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(r.dir, "out", service+".log"))
		for line := range bytes.SplitSeq(b, []byte("\n")) {
			var m map[string]any
			if len(line) == 0 || json.Unmarshal(line, &m) != nil || m["id"] != id && fmt.Sprint(m["id"]) != "["+id+"]" {
				continue
			}
			v := map[string][]string{}
			for k, x := range m {
				switch x := x.(type) {
				case string:
					v[k] = []string{x}
				case []any:
					for _, s := range x {
						v[k] = append(v[k], fmt.Sprint(s))
					}
				}
			}
			return v
		}
		if time.Now().After(deadline) {
			return nil
		}
	}
}

// Values per location: a plain one, and odd ones a sloppy encoder or
// parser would mangle; refused lists where one can't stand (the proxy
// answers 403 instead of swapping).
var rigValues = []struct {
	name, ph, real string
	refused        []string
}{
	{"RIG_KEY", "rg-proxymanagedRIGKEY00000000000000", "rg-REALRIG-abcdefghijklmnop-0123", nil},
	{"RIG_ODD", "ro-proxymanagedRIGODD00000000000000", `ro-ODD/+%;=&"#? x\y,z`, []string{"path", "cookie"}},
	{"RIG_ODD2", "r2-proxymanagedRIGODD200000000000000", `r2-ODD+%;=&"#? x,z..~`, []string{"cookie"}},
}

// rigCase is one request, written byte for byte, with the placeholder
// (PH) at loc (path, query, cookie, form, json, multipart: a form field
// in a multipart body); want is what the proxy
// should do: swap it, refuse the request (403), or pass it unswapped.
// For a path, seg is the decoded path a server should route on after a
// swap, {} for the real value (";" parameters left out).
type rigCase struct {
	name, loc, want string
	method, target  string
	header          []string
	body            string
	seg             string
}

func (c rigCase) raw(host, ph, id string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nX-Rig-Id: %s\r\nConnection: close\r\n", c.method, strings.ReplaceAll(c.target, "PH", ph), host, id)
	for _, h := range c.header {
		b.WriteString(strings.ReplaceAll(h, "PH", ph) + "\r\n")
	}
	body := strings.ReplaceAll(c.body, "PH", ph)
	if c.method != "GET" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	b.WriteString("\r\n" + body)
	return b.String()
}

const (
	formCT = "Content-Type: application/x-www-form-urlencoded"
	jsonCT = "Content-Type: application/json"
)

var rigCases = []rigCase{
	{name: "path", loc: "path", want: "swap", method: "GET", target: "/botPH/send", seg: "/bot{}/send"},
	{name: "path escaped letter", loc: "path", want: "swap", method: "GET", target: "/%62otPH/send", seg: "/bot{}/send"},
	{name: "path jsessionid on the rest", loc: "path", want: "swap", method: "GET", target: "/botPH/send;jsessionid=1", seg: "/bot{}/send"},
	{name: "path behind a *", loc: "path", want: "swap", method: "GET", target: "/hooks/T1/PH", seg: "/hooks/T1/{}"},
	{name: "path parameter on the segment", loc: "path", want: "refuse", method: "GET", target: "/botPH;x=1/send"},
	{name: "path dot-dot behind ;", loc: "path", want: "refuse", method: "GET", target: "/a/..;/botPH/send"},
	{name: "path dot segment", loc: "path", want: "refuse", method: "GET", target: "/botPH/./send"},
	{name: "path empty segment", loc: "path", want: "refuse", method: "GET", target: "//botPH/send"},
	{name: "path escaped slash", loc: "path", want: "refuse", method: "GET", target: "/botPH%2Fx/send"},
	{name: "path parameters for a * segment", loc: "path", want: "refuse", method: "GET", target: "/hooks/;a/PH"},

	{name: "query", loc: "query", want: "swap", method: "GET", target: "/q?key=PH&other=1"},
	{name: "query escaped name", loc: "query", want: "refuse", method: "GET", target: "/q?k%65y=PH"},
	{name: "query name twice, other case", loc: "query", want: "refuse", method: "GET", target: "/q?key=PH&KEY=x"},
	{name: "query name twice", loc: "query", want: "refuse", method: "GET", target: "/q?key=x&key=PH"},
	{name: "query ; separator", loc: "query", want: "refuse", method: "GET", target: "/q?key=PH;key=x"},
	{
		name: "query also in a form body", loc: "query", want: "swap", method: "POST", target: "/q?key=PH",
		header: []string{formCT}, body: "key=x",
	},

	{name: "cookie", loc: "cookie", want: "swap", method: "GET", target: "/c", header: []string{"Cookie: a=1; session=PH"}},
	{name: "cookie $Version first", loc: "cookie", want: "swap", method: "GET", target: "/c", header: []string{"Cookie: $Version=1; session=PH"}},
	{name: "cookie in a second Cookie line", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: a=1", "Cookie: session=PH"}},
	{name: "cookie inside a quoted value", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{`Cookie: a="x; session=PH"`}},
	{name: "cookie name twice, other case", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: session=PH; Session=x"}},
	{name: "cookie space before =", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: session =PH"}},
	{name: "cookie comma separated", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: session=PH, other=1"}},
	{name: "cookie after a comma", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: a=1,session=PH"}},
	{name: "cookie, then a pair with a space", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: session=PH; a=1 session=x"}},
	{name: "cookie, a space before ;", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: session=PH ; a=1"}},
	{name: "cookie after a valueless twin", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: session; session=PH"}},
	{name: "cookie after a tab", loc: "cookie", want: "refuse", method: "GET", target: "/c", header: []string{"Cookie: a=1;\tsession=PH"}},

	{name: "form", loc: "form", want: "swap", method: "POST", target: "/f", header: []string{formCT}, body: "a=1&client_secret=PH"},
	{name: "form field twice", loc: "form", want: "pass", method: "POST", target: "/f", header: []string{formCT}, body: "client_secret=PH&client_secret=x"},
	{name: "form field also in the query", loc: "form", want: "pass", method: "POST", target: "/f?client_secret=x", header: []string{formCT}, body: "client_secret=PH"},
	{name: "form field in the query after ;", loc: "form", want: "pass", method: "POST", target: "/f?a=1;client_secret=x", header: []string{formCT}, body: "client_secret=PH"},
	{name: "form ; separator", loc: "form", want: "pass", method: "POST", target: "/f", header: []string{formCT}, body: "a=1;client_secret=PH"},
	{name: "form charset utf-8", loc: "form", want: "swap", method: "POST", target: "/f", header: []string{formCT + "; charset=UTF-8"}, body: "client_secret=PH"},
	{name: "form charset ibm037", loc: "form", want: "pass", method: "POST", target: "/f", header: []string{formCT + "; charset=ibm037"}, body: "client_secret=PH"},
	{name: "form two Content-Types, form first", loc: "form", want: "pass", method: "POST", target: "/f", header: []string{formCT, jsonCT}, body: "client_secret=PH"},
	{name: "form two Content-Types, form last", loc: "form", want: "pass", method: "POST", target: "/f", header: []string{jsonCT, formCT}, body: "client_secret=PH"},
	{name: "form Content-Type list", loc: "form", want: "pass", method: "POST", target: "/f", header: []string{formCT + ", application/json"}, body: "client_secret=PH"},

	{name: "json", loc: "json", want: "swap", method: "POST", target: "/j", header: []string{jsonCT}, body: `{"client_secret":"PH","note":"x"}`},
	{name: "json media type in capitals", loc: "json", want: "swap", method: "POST", target: "/j", header: []string{"Content-Type: Application/JSON"}, body: `{"client_secret":"PH"}`},
	{name: "json +json suffix", loc: "json", want: "swap", method: "POST", target: "/j", header: []string{"Content-Type: application/vnd.api+json"}, body: `{"client_secret":"PH"}`},
	{name: "json key twice", loc: "json", want: "pass", method: "POST", target: "/j", header: []string{jsonCT}, body: `{"client_secret":"PH","client_secret":"x"}`},
	{name: "json key twice, other case", loc: "json", want: "pass", method: "POST", target: "/j", header: []string{jsonCT}, body: `{"client_secret":"PH","Client_Secret":"x"}`},
	{name: "json two Content-Types, json first", loc: "json", want: "pass", method: "POST", target: "/j", header: []string{jsonCT, "Content-Type: text/plain"}, body: `{"client_secret":"PH"}`},
	{name: "json two Content-Types, json last", loc: "json", want: "pass", method: "POST", target: "/j", header: []string{"Content-Type: text/plain", jsonCT}, body: `{"client_secret":"PH"}`},
	{name: "json as text/plain", loc: "json", want: "pass", method: "POST", target: "/j", header: []string{"Content-Type: text/plain"}, body: `{"client_secret":"PH"}`},

	{name: "multipart", loc: "multipart", want: "swap", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpField("client_secret", "PH"))},
	{name: "multipart among a field and a file", loc: "multipart", want: "swap", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpField("note", "x"), rigMpFile("upload", "data"), rigMpField("client_secret", "PH"))},
	{name: "multipart text/plain UTF-8", loc: "multipart", want: "swap", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp("--rIgB\r\nContent-Disposition: form-data; name=\"client_secret\"\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nPH\r\n")},
	{name: "multipart in a file", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpFile("client_secret", "PH"))},
	{name: "multipart field twice", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpField("client_secret", "PH"), rigMpField("client_secret", "x"))},
	{name: "multipart field and a file of its name", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpField("client_secret", "PH"), rigMpFile("client_secret", "x"))},
	{name: "multipart field also in the query", loc: "multipart", want: "pass", method: "POST", target: "/m?client_secret=x", header: []string{rigMpCT}, body: rigMp(rigMpField("client_secret", "PH"))},
	{name: "multipart a delimiter behind a bare LF", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpField("client_secret", "PH"), rigMpField("note", "x\n--rIgB\nContent-Disposition: form-data; name=\"client_secret\"\n\ny"))},
	{name: "multipart preamble", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: "pre\r\n" + rigMp(rigMpField("client_secret", "PH"))},
	{name: "multipart epilogue", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpField("client_secret", "PH")) + "junk"},
	{name: "multipart quoted boundary", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{`Content-Type: multipart/form-data; boundary="rIgB"`}, body: rigMp(rigMpField("client_secret", "PH"))},
	{name: "multipart filename*", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp(rigMpField("client_secret", "PH"), "--rIgB\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''a.txt\r\n\r\nx\r\n")},
	{name: "multipart Content-Transfer-Encoding", loc: "multipart", want: "pass", method: "POST", target: "/m", header: []string{rigMpCT}, body: rigMp("--rIgB\r\nContent-Disposition: form-data; name=\"client_secret\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\nPH\r\n")},
}

// A multipart body for rigCases, its parts from rigMpField and rigMpFile.
const rigMpCT = "Content-Type: multipart/form-data; boundary=rIgB"

func rigMp(parts ...string) string { return strings.Join(parts, "") + "--rIgB--\r\n" }

func rigMpField(name, v string) string {
	return "--rIgB\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + v + "\r\n"
}

func rigMpFile(name, v string) string {
	return "--rIgB\r\nContent-Disposition: form-data; name=\"" + name + "\"; filename=\"f.txt\"\r\nContent-Type: text/plain\r\n\r\n" + v + "\r\n"
}

// TestRigParsers sends each case through the proxy to every rig server,
// with each value, and holds what the server parsed to the proxy's own
// verdict (its access line): a swap must land, whole and alone, in every
// field the server's parsers fill for that location, and in no other
// parsed field; a request passed unswapped carries the real value
// nowhere; a refused one never reaches the server.
func TestRigParsers(t *testing.T) {
	var services []string
	for _, s := range rigServers {
		services = append(services, s.service)
	}
	r := needRig(t, services...)
	e := newTestEnv(t)
	var hosts []string
	for _, s := range rigServers {
		r.route(e, s.host, s.service)
		hosts = append(hosts, s.host)
	}
	// Where a value may land at all: any server's field for its location.
	landing := map[string][]string{}
	for _, s := range rigServers {
		for loc, fs := range s.fields {
			landing[loc] = append(landing[loc], fs...)
		}
	}
	for _, v := range rigValues {
		if err := (store.DirStore{Dir: e.storeDir}).Set(v.name, v.real); err != nil {
			t.Fatal(err)
		}
		e.editConfig(t, func(c *Config) {
			c.Secrets = append(c.Secrets, Secret{
				Name: v.name, Placeholder: v.ph, Hosts: hosts,
				Query: []string{"key"}, Path: []string{"/bot{}/**", "/hooks/*/{}"}, JSON: []string{"/client_secret"},
				Form: []string{"client_secret"}, Cookie: []string{"session"},
			})
		})
		e.located = append(e.located, v.real)
	}
	id := 0
	for _, s := range rigServers {
		for _, v := range rigValues {
			for _, tc := range rigCases {
				if s.fields[tc.loc] == nil && (tc.loc == "form" || tc.loc == "json" || tc.loc == "multipart") {
					continue // it doesn't read the body (nginx), so it can't say where a value went
				}
				want := tc.want
				if want == "swap" && slices.Contains(v.refused, tc.loc) {
					want = "refuse" // the value can't stand there
				}
				id++
				t.Run(s.service+"/"+v.name+"/"+tc.name, func(t *testing.T) {
					rid := strconv.Itoa(id)
					e.accessSeen = len(e.accessEntries(t)) // an earlier failure's lines don't count here
					conn := e.rawConnect(t, s.host+":443", s.host)
					io.WriteString(conn, tc.raw(s.host, v.ph, rid))
					resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
					if err != nil {
						t.Fatal(err)
					}
					body, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if strings.Contains(string(body), v.real) {
						t.Fatal("the response carries the real value")
					}
					if want == "refuse" {
						// The proxy answers 403 before it dials: no need to wait.
						if resp.StatusCode != http.StatusForbidden {
							t.Fatalf("status %d; want 403: %s\nthe server read: %v", resp.StatusCode, body, parsedOnly(r.view(s.service, rid, 3*time.Second)))
						}
						if view := r.view(s.service, rid, 0); view != nil {
							t.Fatalf("refused, yet the server got it: %v", parsedOnly(view))
						}
						return
					}
					// The proxy's verdict: its access line (refused ones are
					// rate-limited, so they're told by the 403 alone).
					a := e.expectAccess(t, func(a access) bool {
						return a.Method == tc.method && a.Host == s.host+":443" && a.Verdict != verdictBlocked && a.Status == resp.StatusCode
					})
					swapped := slices.Contains(a.Secrets, v.name)
					view := r.view(s.service, rid, 3*time.Second)
					if view == nil {
						t.Fatalf("status %d: no line from the server: %s", resp.StatusCode, body)
					}
					for _, k := range s.escaped {
						for i, x := range view[k] {
							if d, err := url.QueryUnescape(x); err == nil {
								view[k][i] = d
							}
						}
					}
					t.Logf("status %d, swapped %v; parsed: %v", resp.StatusCode, swapped, parsedOnly(view))
					if resp.StatusCode != http.StatusOK {
						t.Errorf("status %d: %s", resp.StatusCode, body)
					}
					if got := view["raw.proto"]; len(got) != 1 || got[0] != s.proto {
						t.Errorf("reached over %v, want %s", got, s.proto)
					}
					// Wherever the real value shows, it's a field for this location.
					for k, vs := range view {
						if !strings.HasPrefix(k, "raw.") && slices.ContainsFunc(vs, func(x string) bool { return strings.Contains(x, v.real) }) &&
							(!swapped || !slices.Contains(landing[tc.loc], k)) {
							t.Errorf("the real value landed in %s = %q", k, vs)
						}
					}
					switch {
					case want == "pass" && swapped:
						t.Fatalf("want it passed unswapped, but the proxy swapped it")
					case want == "swap" && !swapped:
						t.Fatalf("want a swap, but the proxy didn't swap it")
					case !swapped:
						return
					}
					// Every parser the server has for the location reads it.
					for _, k := range s.fields[tc.loc] {
						vs := view[k]
						// A merged view (Tomcat's params, Flask's values) holds the
						// query's values, then the form body's: an app reads the
						// first. Any other field holds it alone.
						merged := strings.HasPrefix(k, "params.") || strings.HasPrefix(k, "values.")
						switch {
						case tc.loc == "path":
							if got, want := routedPath(vs), strings.ReplaceAll(tc.seg, "{}", v.real); got != want {
								t.Errorf("%s = %q: routed as %q, want %q", k, vs, got, want)
							}
						case len(vs) == 0 || vs[0] != v.real || len(vs) > 1 && !merged:
							t.Errorf("%s = %q: the server doesn't read the real value there", k, vs)
						}
					}
				})
			}
		}
	}
}

// routedPath is a decoded path as a router routes it: without the
// cases' own ";jsessionid=1" (nginx and Werkzeug keep it; a ";" of the
// value, sent escaped, stays).
func routedPath(vs []string) string {
	if len(vs) != 1 {
		return fmt.Sprint(vs)
	}
	return strings.ReplaceAll(vs[0], ";jsessionid=1", "")
}

// parsedOnly is a view without its raw fields, for the test log.
func parsedOnly(v map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, vs := range v {
		if !strings.HasPrefix(k, "raw.") && k != "id" {
			out[k] = vs
		}
	}
	return out
}

// TestRigSandboxNoUDP: a sandbox's container (`--network none`, as the
// recipe runs it) has no UDP path, so a QUIC client there can't reach
// anything over UDP 443 and uses TCP through the proxy's socket, the only
// way out.
func TestRigSandboxNoUDP(t *testing.T) {
	needRig(t)
	py := `import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"x", ("1.1.1.1", 443))
    print("sent")
except OSError as e:
    print("refused", e.errno)`
	cmd := exec.Command("docker", "run", "--rm", "--network", "none", "python:3.15-alpine", "python", "-c", py)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s%s", err, out, &stderr)
	}
	if !strings.HasPrefix(string(out), "refused") {
		t.Errorf("UDP 443 left a --network none container: %s", out)
	}
}
