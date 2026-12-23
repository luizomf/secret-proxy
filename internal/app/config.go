package app

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/store"
)

// Config is the proxy's whole configuration. It holds no secret values:
// only names, placeholders and where each secret may go.
type Config struct {
	Listen     string   `json:"listen,omitzero"`      // default 127.0.0.1:3128
	Store      string   `json:"store,omitzero"`       // keychain | keychain-acl | systemd-creds | dir:/path
	NoProxy    []string `json:"no_proxy,omitzero"`    // hosts clients reach directly (env/run); [] is kept, unlike null
	ExtraRoots []string `json:"extra_roots,omitzero"` // PEM files added to bundle.pem
	Secrets    []Secret `json:"secrets"`
	// Sandboxes are confined clients, each on its own Unix socket under
	// SandboxDir (default: see sandboxRoot). See sandbox.go.
	Sandboxes  []Sandbox `json:"sandboxes,omitzero"`
	SandboxDir string    `json:"sandbox_dir,omitzero"`
	// AccessLog: when the access logs rotate and how many older files
	// they keep (default 10 MiB, 1). A sandbox may set its own.
	AccessLog *LogRotation `json:"access_log,omitzero"`
	// Bodies: how big a request body the proxy reads to swap in it
	// (spool.go; default 1024 MiB, 4096 MiB on disk at once).
	Bodies *BodyLimits `json:"bodies,omitzero"`
	// Profiles: named lists sandboxes start from (policy.go).
	Profiles []Profile `json:"profiles,omitzero"`

	dir    string     // the config's folder: @FILE entries resolve against it
	files  []string   // the list files validate read (or tried to)
	stamps fileStamps // their state when read
}

// Secret binds one placeholder to the hosts where the proxy may swap it
// for the real value, and to the locations in a request where it may
// (locate.go): headers, query parameters, path templates, JSON pointers,
// form fields and cookies. A placeholder is swapped only as the whole
// value at one of them.
type Secret struct {
	Name        string   `json:"name"`                 // env var name and store item name
	Placeholder string   `json:"placeholder,omitzero"` // value agents see ("" only with client_cert)
	Hosts       []string `json:"hosts"`                // "api.x.com", "*.x.com", "host:port" (default port 443)
	Headers     []string `json:"headers,omitzero"`     // e.g. ["Authorization"]
	Query       []string `json:"query,omitzero"`       // query parameter names: ["key"]
	Path        []string `json:"path,omitzero"`        // path templates: ["/bot{}/**"]
	JSON        []string `json:"json,omitzero"`        // JSON pointers into a JSON body: ["/client_secret"]
	Form        []string `json:"form,omitzero"`        // fields of a form-encoded or multipart body: ["client_secret"]
	Cookie      []string `json:"cookie,omitzero"`      // cookie names: ["session"]
	// JSONBase64: JSON pointers into a JSON body whose string is the
	// base64 of the placeholder: ["/data/token"] (locate_base64.go).
	JSONBase64 []string `json:"json_base64,omitzero"`
	// WebSocket: JSON pointers into the first message a client sends on a
	// WebSocket: ["/access_token"] (websocket.go).
	WebSocket []string `json:"websocket,omitzero"`
	// WebSocketEvery: every text message the client sends, not just the
	// first, at those pointers (a re-auth mid-stream, a late init).
	WebSocketEvery bool `json:"websocket_every,omitzero"`
	// GRPC: fields of the request messages of one gRPC method each, as
	// the method's path and field numbers:
	// ["/google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion/2/1"]
	// (grpc.go).
	GRPC []string `json:"grpc,omitzero"`
	// ClientCert: a PEM certificate file (relative to the config's
	// folder) the proxy presents to the hosts, with the stored value as
	// its private key (clientcert.go). Its placeholder, if any, only
	// picks it among several (Secret-Proxy-Cert); no other location.
	ClientCert string `json:"client_cert,omitzero"`
	// ServerCA: with ClientCert, a PEM file of the CA that signs the
	// hosts' server certificates (a cluster's own). It alone vouches for
	// them on requests that present the certificate; unlike extra_roots
	// it is trusted for nothing else.
	ServerCA string `json:"server_ca,omitzero"`
	// SigV4: the placeholder is an AWS access key id, and the proxy signs
	// SigV4 requests with the secret access key the binding names
	// (sigv4.go). That secret declares no location: it never travels.
	SigV4 *SigV4 `json:"sigv4,omitzero"`
	// Scope: path templates without {} ("/oauth/token", "/v1/**"). When
	// set, the secret is swapped only on requests whose path matches one;
	// elsewhere its placeholder is refused in a header or the URL and
	// left as it is in a body.
	Scope    []string `json:"scope,omitzero"`
	CheckURL string   `json:"check_url,omitzero"` // optional GET for `secret-proxy check`
	// CheckMethod, CheckBody, CheckContentType: the request check sends
	// to CheckURL, for an API no GET reaches auth on (default GET, no
	// body). checkprobe.go.
	CheckMethod      string `json:"check_method,omitzero"`
	CheckBody        string `json:"check_body,omitzero"`
	CheckContentType string `json:"check_content_type,omitzero"`
	// SandboxOnly: only the sandboxes that list it may use it. Host
	// clients don't get its placeholder from `env`, and their connections
	// to its hosts aren't intercepted on its account (another secret
	// bound there still is).
	SandboxOnly bool `json:"sandbox_only,omitzero"`
	// ExplicitOnly: swapped only for clients that use the proxy on
	// purpose (HTTPS_PROXY, a sandbox). Host capture passes
	// connections to its hosts through untouched on its account. Where
	// another secret's binding gets them intercepted anyway, this one's
	// placeholder is refused on a captured connection, never swapped.
	ExplicitOnly bool `json:"explicit_only,omitzero"`
	// Tokens (tokens.go): OAuth makes the value an access token the proxy
	// gets and renews itself from the stored credentials; IssuedBy makes
	// it a short-lived token a response issues, each value under its own
	// minted placeholder; Rotate names where the response to a request
	// that used this secret carries its next value (a rotating refresh
	// token), which the proxy stores in place of the old one.
	OAuth    *OAuth    `json:"oauth,omitzero"`
	IssuedBy *IssuedBy `json:"issued_by,omitzero"`
	Rotate   []string  `json:"rotate,omitzero"`
	// JWT: the value is a private key, and the placeholder stands for a
	// JWT the proxy signs with it (jwt.go).
	JWT *JWT `json:"jwt,omitzero"`
	// TOTP: the value is an authenticator seed, and the placeholder
	// stands for its current code (totp.go).
	TOTP *TOTP `json:"totp,omitzero"`
	// Seal: URLs of the PUTs that set a GitHub secret (a repository's,
	// environment's or organization's; Actions, Dependabot, Codespaces)
	// to this one's value, sealed by the proxy (seal.go):
	// https://api.github.com/repos/OWNER/REPO/actions/secrets/*.
	Seal []string `json:"seal,omitzero"`
	// Digest: the value is the password of an HTTP Digest login
	// (digest.go): a client answers the challenge with the placeholder as
	// the password, and the proxy answers again with the real one.
	Digest *Digest `json:"digest,omitzero"`
	// Azure, OCI, HMAC: the value is a key that signs requests, and the
	// placeholder the key the client signs with; a request whose
	// signature verifies with it is signed again with the real one
	// (signers.go): Azure Storage Shared Key (azure.go), OCI's HTTP
	// signatures (oci.go), or a declared HMAC (hmac.go).
	Azure *Azure `json:"azure,omitzero"`
	OCI   *OCI   `json:"oci,omitzero"`
	HMAC  *HMAC  `json:"hmac,omitzero"`
	// NTLM: the value is a Windows account's password, and the
	// placeholder the one the client logs in with (ntlm.go).
	NTLM *NTLM `json:"ntlm,omitzero"`
	// Database: the value is a database password the proxy logs in with
	// for its clients, which reach the server through a relay socket
	// (dbrelay.go). Such a secret has no placeholder, hosts or location.
	Database *Database `json:"database,omitzero"`
	// SMTP: the value is a mail account's password, which only
	// smtp-relay uses to sign in for the sandboxes that list it
	// (smtprelay.go). Such a secret has no placeholder, hosts or location.
	SMTP *SMTP `json:"smtp,omitzero"`
	// IMAP, POP3: the mailbox imap-relay or pop3-relay reads with the
	// same value (mailrelay.go); one secret may carry smtp, imap and pop3.
	IMAP *Mailbox `json:"imap,omitzero"`
	POP3 *Mailbox `json:"pop3,omitzero"`
	// DangerouslyAllowPlaintext: the dev's consent that this secret's
	// value crosses the network in clear (plaintext.go): swapped on a
	// plain http:// request to a host:port it is bound to, and its
	// database or mail binding may say tls "off" where the login carries
	// the password itself; a rotate refresh or issued_by answer over
	// plain http is taken as its next value (anyone on the path can forge
	// it: plaintext.go). Warned at load, by doctor and when a plain
	// answer is taken; nothing else.
	DangerouslyAllowPlaintext bool `json:"dangerously_allow_plaintext,omitzero"`

	certChain [][]byte        // ClientCert's certificates, DER, leaf first (loadClientCerts)
	ociKey    *rsa.PrivateKey // OCI's placeholder key, parsed (validateOCI)
	serverCA  []byte          // ServerCA's PEM
}

// Loopback only: no vendor and no network of ours to guess at. What else
// skips the proxy is the config's no_proxy to say.
var defaultNoProxy = []string{"localhost", "127.0.0.1", "::1"}

// ConfigListen is the proxy address the config at path listens on, for
// host capture, which hands connections to a user's proxy.
func ConfigListen(path string) (string, error) {
	cfg, err := loadConfig(path)
	if err != nil {
		return "", err
	}
	return cfg.Listen, nil
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the config the user named
	if errors.Is(err, fs.ErrNotExist) {
		return nil, noConfigError{path, err}
	} else if err != nil {
		return nil, err
	}
	return parseConfig(b, path)
}

// noConfigError is a config file that isn't there; errors.Is(err,
// fs.ErrNotExist) still holds.
type noConfigError struct {
	path string
	err  error
}

func (e noConfigError) Error() string {
	return "no config at " + e.path + "; start with: secret-proxy setup"
}

func (e noConfigError) Unwrap() error { return e.err }

// parseConfig decodes and validates config bytes; path only names them
// in errors.
func parseConfig(b []byte, path string) (*Config, error) {
	c, _, err := parseConfigFiles(b, path)
	return c, err
}

// parseConfigFiles is parseConfig that also returns the list files it
// read or tried to read, each stamped as it was read, even when it fails:
// the proxy watches them so that fixing a file applies without touching
// the config.
func parseConfigFiles(b []byte, path string) (*Config, fileStamps, error) {
	c, err := decodeConfig(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	if abs, err := filepath.Abs(path); err == nil {
		c.dir = filepath.Dir(abs)
	}
	if err := c.validate(); err != nil {
		return nil, c.stamps, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.stamps, nil
}

// decodeConfig only decodes: no defaults, no normalizing. `add` edits this
// form, so every other entry is written back as it was.
func decodeConfig(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error { //nolint:gocognit // each secret's checks in the order later ones rely on (name, kind, placeholder, hosts, locations), then the checks across secrets
	if c.Listen == "" {
		c.Listen = "127.0.0.1:3128"
	}
	if c.Store == "" {
		c.Store = store.Default(runtime.GOOS)
	}
	if c.NoProxy == nil {
		c.NoProxy = defaultNoProxy
	}
	names := map[string]bool{}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		// The name becomes an environment variable in `env` output that
		// shells eval, a file name and a Keychain item: identifiers only.
		if !isIdentifier(s.Name) {
			return fmt.Errorf("secret %d: bad name %q (letters, digits and _; no leading digit)", i, s.Name)
		}
		if reservedNames[s.Name] {
			return fmt.Errorf("secret %s: reserved name (the shell or `secret-proxy env` sets it)", s.Name)
		}
		if names[s.Name] {
			return fmt.Errorf("secret %s: duplicate name", s.Name)
		}
		names[s.Name] = true
		if s.isMail() {
			if err := s.validateMail(); err != nil {
				return fmt.Errorf("secret %s: %w", s.Name, err)
			}
			continue
		}
		if s.Database != nil {
			if err := c.validateDatabase(s); err != nil {
				return fmt.Errorf("secret %s: %w", s.Name, err)
			}
			continue
		}
		switch {
		case s.ClientCert != "":
			if len(s.Headers)+len(s.Query)+len(s.Path)+len(s.JSON)+len(s.JSONBase64)+len(s.Form)+len(s.Cookie)+len(s.WebSocket)+len(s.GRPC) > 0 {
				return fmt.Errorf("secret %s: a client_cert secret has no other location (headers, query, ...); its placeholder, if any, goes only in the %s header", s.Name, certHeader)
			}
			// A placeholder only picks it when several apply
			// (clientCertFor).
			if s.Placeholder != "" && (len(s.Placeholder) < 16 || strings.ContainsAny(s.Placeholder, " \t\r\n:")) {
				return fmt.Errorf("secret %s: placeholder must be 16+ chars, no spaces or colons", s.Name)
			}
			// A client needn't ask for it (a placeholder only picks one
			// of several), so only a client that chose the proxy gets it.
			s.ExplicitOnly = true
		case s.ServerCA != "":
			return fmt.Errorf("secret %s: server_ca goes with client_cert", s.Name)
		case len(s.Placeholder) < 16 || strings.ContainsAny(s.Placeholder, " \t\r\n:"):
			return fmt.Errorf("secret %s: placeholder must be 16+ chars, no spaces or colons", s.Name)
		}
		if sealOnly := len(s.Seal) > 0 && len(s.Hosts) == 0 && !s.located(); !sealOnly && (len(s.Hosts) == 0 || !s.located() && c.signsFor(s.Name) == nil) {
			return fmt.Errorf("secret %s: needs hosts and at least one location (headers, query, path, json, form, cookie, websocket, grpc, digest, client_cert, sigv4, azure, oci, hmac or ntlm), or to be a sigv4 secret_key or only sealed (seal)", s.Name)
		}
		if err := s.validateKinds(); err != nil {
			return fmt.Errorf("secret %s: %w", s.Name, err)
		}
		if err := s.validateDigest(); err != nil {
			return fmt.Errorf("secret %s: %w", s.Name, err)
		}
		for j, h := range s.Hosts {
			p, err := parseHostPattern(h)
			if err != nil {
				return fmt.Errorf("secret %s: %w", s.Name, err)
			}
			s.Hosts[j] = p
		}
		for j, h := range s.Headers {
			if !isToken(h) {
				return fmt.Errorf("secret %s: bad header name %q", s.Name, h)
			}
			s.Headers[j] = http.CanonicalHeaderKey(h)
		}
		if err := s.validateLocations(); err != nil {
			return fmt.Errorf("secret %s: %w", s.Name, err)
		}
		if err := s.validateToken(); err != nil {
			return fmt.Errorf("secret %s: %w", s.Name, err)
		}
	}
	if err := c.validateTokens(); err != nil {
		return err
	}
	// A placeholder inside another would make matching ambiguous.
	for i, a := range c.Secrets {
		for j, b := range c.Secrets {
			if i != j && b.Placeholder != "" && strings.Contains(a.Placeholder, b.Placeholder) {
				return fmt.Errorf("placeholders of %s and %s overlap", a.Name, b.Name)
			}
		}
	}
	if err := errors.Join(c.validateSigV4(), c.checkBodyPlaceholders()); err != nil {
		return err
	}
	if err := errors.Join(c.AccessLog.validate(""), c.Bodies.validate()); err != nil {
		return err
	}
	if err := c.validateSandboxes(); err != nil {
		return err
	}
	if err := c.loadClientCerts(); err != nil {
		return err
	}
	return c.loadDatabases()
}

// reservedNames can't name a secret: `env` would export a placeholder over
// a variable the shell needs or one `env` sets itself (a test keeps the
// latter in step with optInEnv).
var reservedNames = map[string]bool{
	"PATH": true, "HOME": true, "SHELL": true, "USER": true, "LOGNAME": true,
	"PWD": true, "IFS": true, "TMPDIR": true, "TERM": true, "LANG": true,
	"HTTPS_PROXY": true, "https_proxy": true, "HTTP_PROXY": true, "http_proxy": true,
	"NO_PROXY": true, "no_proxy": true, "SSL_CERT_FILE": true, "REQUESTS_CA_BUNDLE": true,
	"CURL_CA_BUNDLE": true, "GIT_SSL_CAINFO": true, "NODE_EXTRA_CA_CERTS": true,
	"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": true,
	"NODE_USE_ENV_PROXY":               true,
}

func isIdentifier(s string) bool {
	for i, r := range s {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return s != ""
}

// isToken reports whether s is a valid HTTP header name (RFC 9110 token).
func isToken(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return s != ""
}

// parseHostPattern normalizes "Name", "*.name" or "name:port" and returns
// "name:port" (port 443 when absent). Its errors never quote h: a key
// pasted where a host goes would come back into a log or a transcript;
// callers name where the host came from.
func parseHostPattern(h string) (string, error) {
	if u, err := url.Parse(h); err == nil && strings.Contains(h, "://") && u.Host != "" {
		return "", errors.New("bad host: give the host only, like api.example.com, not a URL")
	}
	host, port := h, "443"
	if hh, pp, err := net.SplitHostPort(h); err == nil {
		host, port = hh, pp
	}
	if !validPort(port) {
		return "", errors.New("bad port in a host (1-65535, no leading zeros)")
	}
	host = hostname.Norm(host)
	name := strings.TrimPrefix(host, "*.")
	if name == "" || strings.Contains(name, "*") || (strings.HasPrefix(host, "*.") && !strings.Contains(name, ".")) {
		return "", errors.New("bad host pattern: a wildcard goes only as *.example.com")
	}
	if net.ParseIP(name) == nil && !hostname.IsName(name) {
		return "", errors.New("bad host: letters, digits, '-', '_' and '.' only (a host, not a URL or path)")
	}
	return net.JoinHostPort(host, port), nil
}

func (s *Secret) boundTo(host, port string) bool {
	for _, p := range s.Hosts {
		if hostname.Match(p, host, port) {
			return true
		}
	}
	return false
}

func (s *Secret) allowsHeader(name string) bool {
	for _, h := range s.Headers {
		if h == http.CanonicalHeaderKey(name) {
			return true
		}
	}
	return false
}

// intercepts reports whether any secret is bound to host:port (or seals
// there), the only case where the proxy decrypts the TLS connection.
func (c *Config) intercepts(host, port string) bool {
	for i := range c.Secrets {
		if c.Secrets[i].boundTo(host, port) || c.Secrets[i].sealsHost(host, port) {
			return true
		}
	}
	return false
}

// boundHosts lists every host pattern any secret is bound to: the CA
// must cover them all, sandbox-only ones included.
func (c *Config) boundHosts() []string {
	var out []string
	for i := range c.Secrets {
		out = append(out, c.Secrets[i].Hosts...)
		out = append(out, c.Secrets[i].sealHosts()...)
	}
	return out
}

// boundSecret is the first host-usable secret bound to the host pattern
// p exactly, as the config holds it (host:port).
func (c *Config) boundSecret(p string) *Secret {
	for i := range c.Secrets {
		if s := &c.Secrets[i]; !s.SandboxOnly && slices.Contains(s.Hosts, p) {
			return s
		}
	}
	return nil
}

// presentsCert reports whether a request to rawURL gets a client
// certificate from the proxy, placeholder or not (clientCertFor).
func (c *Config) presentsCert(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	for i := range c.Secrets {
		if s := &c.Secrets[i]; s.ClientCert != "" && s.boundTo(hostname.Norm(u.Hostname()), port) {
			return true
		}
	}
	return false
}

// hostBoundHosts lists the host patterns the host's clients get
// intercepted on: those of the secrets they may use.
func (c *Config) hostBoundHosts() []string {
	var out []string
	for i := range c.Secrets {
		if !c.Secrets[i].SandboxOnly {
			out = append(out, c.Secrets[i].Hosts...)
		}
	}
	return out
}

// gainsHost reports whether next holds a host pattern before lacks.
func gainsHost(before, next []string) bool {
	for _, h := range next {
		if !slices.Contains(before, h) {
			return true
		}
	}
	return false
}

func (c *Config) secret(name string) *Secret {
	for i := range c.Secrets {
		if c.Secrets[i].Name == name {
			return &c.Secrets[i]
		}
	}
	return nil
}
