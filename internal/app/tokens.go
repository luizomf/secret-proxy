package app

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/luizomf/secret-proxy/internal/store"
)

// Tokens: secrets whose real value is a token an OAuth server issues, so
// the agent never sees it either.
//
//   - oauth: the stored value is the credential (a refresh token, a client
//     secret, a service-account key, as one JSON line). The proxy asks the
//     token endpoint for an access token itself, keeps it in memory, and
//     swaps it for the secret's fixed placeholder. A refresh token the
//     server rotates is stored before anything else happens.
//   - issued_by: the client runs the token flow itself (docker login, a
//     client-credentials call) with placeholders the proxy swaps; the
//     response's tokens are swapped for placeholders minted per value,
//     kept in memory, and swapped back toward the secret's hosts.
//   - rotate: a refresh token the client sends itself (as a placeholder);
//     a new one in the response is stored in its place before the client
//     sees the response, which carries the same placeholder.
//
// respond.go rewrites responses; tokens_rotate.go writes rotated values.

// OAuth is how the proxy gets the access token a secret stands for.
type OAuth struct {
	TokenURL string `json:"token_url"`
	// Grant: refresh_token (the credential holds refresh_token),
	// client_credentials (client_secret), jwt_bearer (a service-account
	// key: private_key, client_email; RFC 7523, as Google's).
	Grant string `json:"grant"`
	// ClientID may also come from the credential (its client_id wins).
	ClientID string `json:"client_id,omitzero"`
	// ClientAuth: how client_id/client_secret are sent: "body" (default,
	// client_secret_post) or "basic" (client_secret_basic).
	ClientAuth string `json:"client_auth,omitzero"`
	Scope      string `json:"scope,omitzero"`
	// Subject: jwt_bearer's sub claim (domain-wide delegation, or a
	// server that requires one).
	Subject string `json:"subject,omitzero"`
	// Params: more form fields for the token request (audience, resource).
	Params map[string]string `json:"params,omitzero"`
}

// IssuedBy is where responses carry new values of a short-lived token,
// or (Store) of a secret an API creates, such as a new API key.
type IssuedBy struct {
	// URL: https://host[:port]/path-template ("*" one segment, "**" the
	// rest), the token endpoint.
	URL  string   `json:"url"`
	JSON []string `json:"json"` // pointers into the JSON response
	// Method: only the response to this method ("POST"); any when unset.
	Method string `json:"method,omitzero"`
	// Answer: "xml" for an endpoint that answers XML, its pointers element
	// paths from the root (respond_formats.go); unset, JSON or form.
	Answer string `json:"answer,omitzero"`
	// Store: the value is stored as this secret's (its fixed placeholder
	// stands in the response), not minted per value and held in memory:
	// a key an API returns once and that lives on.
	Store bool `json:"store,omitzero"`
	// Also: more endpoints whose answers carry the stored key's next
	// value (store only): its rotation, a regeneration, one more way to
	// create it. Each takes its own url, method and json.
	Also []IssuedBy `json:"also,omitzero"`
}

// endpoints is every endpoint of ib: itself, then each of Also as a
// store of its own (Store copied, no Also).
func (ib *IssuedBy) endpoints() []IssuedBy {
	out := []IssuedBy{*ib}
	out[0].Also = nil
	for _, a := range ib.Also {
		a.Store, a.Also = ib.Store, nil
		out = append(out, a)
	}
	return out
}

// minting: s's values get placeholders minted per value, kept in memory
// (issued_by without store).
func (s *Secret) minting() bool { return s.IssuedBy != nil && !s.IssuedBy.Store }

const (
	grantRefresh = "refresh_token"
	grantClient  = "client_credentials"
	grantJWT     = "jwt_bearer"
	jwtGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

// tokenParams are the form fields the proxy writes itself.
var tokenParams = []string{"grant_type", "refresh_token", "client_id", "client_secret", "assertion"}

func (s *Secret) validateToken() error {
	n := 0
	for _, set := range []bool{s.OAuth != nil, s.IssuedBy != nil, len(s.Rotate) > 0, s.JWT != nil} {
		if set {
			n++
		}
	}
	if n > 1 {
		return errors.New("oauth, issued_by, rotate and jwt don't go together (one per secret)")
	}
	if n > 0 && s.ClientCert != "" {
		return errors.New("client_cert doesn't go with oauth, issued_by, rotate or jwt (a token is its own secret)")
	}
	if n > 0 && len(s.WebSocket)+len(s.GRPC) > 0 {
		// The WebSocket swap writes the stored value as it is: a token's
		// credential or a signing key, never the token. A gRPC message's
		// value is read before the call, which for a token that's minted
		// or answered (issued_by) has no value yet.
		return errors.New("websocket and grpc don't go with oauth, issued_by, rotate or jwt (a message carries a stored value, not a token)")
	}
	if s.JWT != nil {
		if err := s.JWT.validate(); err != nil {
			return err
		}
	}
	if err := s.validateRotate(); err != nil {
		return err
	}
	if s.OAuth != nil {
		if err := s.OAuth.validate(); err != nil {
			return err
		}
	}
	if ib := s.IssuedBy; ib != nil {
		if s.CheckURL != "" && !ib.Store {
			return errors.New("issued_by: no check_url (nothing is stored to check; give it to the secret the client sends the token endpoint)")
		}
		if len(ib.Also) > 0 && !ib.Store {
			// A token endpoint's host is held to its rules whole; more
			// endpoints are for a key that lives on.
			return errors.New(`issued_by: also goes with store only (more endpoints whose answers carry the stored key's next value)`)
		}
		for i, a := range ib.Also {
			if a.Store || len(a.Also) > 0 {
				return fmt.Errorf("issued_by: also %d: url, method and json only (it stores as the endpoint above does)", i+1)
			}
		}
		if err := ib.validateEndpoints(); err != nil {
			return err
		}
	}
	return nil
}

// validateRotate checks a rotate secret's pointers, and that it goes
// only where a refresh grant takes it, within a scope.
func (s *Secret) validateRotate() error {
	for _, p := range s.Rotate {
		if err := checkPointer(p); err != nil {
			return fmt.Errorf("rotate: %w", err)
		}
	}
	if len(s.Rotate) > 0 && (len(s.Headers)+len(s.Query)+len(s.Path)+len(s.Cookie)+len(s.WebSocket)+len(s.JSONBase64)+len(s.GRPC) > 0 || len(s.Form)+len(s.JSON) == 0 ||
		slices.ContainsFunc(s.Form, func(f string) bool { return f != "refresh_token" }) ||
		slices.ContainsFunc(s.JSON, func(f string) bool { return f != "/refresh_token" })) {
		// Only where a refresh grant takes it, which the proxy checks: a
		// request of another grant could bring back another login's token.
		return errors.New(`rotate: the secret goes only in a refresh grant's body ("form": ["refresh_token"] or "json": ["/refresh_token"])`)
	}
	if len(s.Rotate) > 0 && len(s.Scope) == 0 {
		// Elsewhere an endpoint that echoes JSON could hand the proxy any
		// "next value", and the login would be overwritten with it.
		return errors.New(`rotate needs a scope: the token endpoint's path ("scope": ["/oauth/token"])`)
	}
	return nil
}

// validate checks an oauth block: an https token URL, a grant the proxy
// runs, a client_auth it knows, and no param over a field it writes.
func (o *OAuth) validate() error {
	if _, _, err := tokenURL(o.TokenURL, false); err != nil {
		return fmt.Errorf("oauth: %w", err)
	}
	switch o.Grant {
	case grantRefresh, grantClient, grantJWT:
	default:
		return fmt.Errorf("oauth: grant %q: refresh_token, client_credentials or jwt_bearer", o.Grant)
	}
	if o.ClientAuth != "" && o.ClientAuth != "body" && o.ClientAuth != "basic" {
		return fmt.Errorf("oauth: client_auth %q: body or basic", o.ClientAuth)
	}
	for k := range o.Params {
		if k == "" || slices.Contains(tokenParams, k) {
			return fmt.Errorf("oauth: params can't set %q", k)
		}
	}
	return nil
}

// validateEndpoints checks each endpoint of ib, and that no two of them
// can answer one request.
func (ib *IssuedBy) validateEndpoints() error {
	eps := ib.endpoints()
	for i, ep := range eps {
		what := "issued_by"
		if i > 0 {
			what = fmt.Sprintf("issued_by: also %d", i)
		}
		if err := ep.validate(); err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		for j := range i {
			if ep.overlaps(&eps[j]) {
				// One answer would feed two pointer lists: refused here
				// rather than one endpoint left silently dead.
				return fmt.Errorf("%s: it and the endpoint %d above can answer the same request (one %s path matches both): merge their json into one endpoint, or tell their paths apart", what, j, ep.Method)
			}
		}
	}
	return nil
}

// validate checks one issued_by endpoint (or one of its also).
func (ib *IssuedBy) validate() error {
	if ib.Method != "" && (!isToken(ib.Method) || strings.ToUpper(ib.Method) != ib.Method) {
		return fmt.Errorf("method %q: an HTTP method in capitals (POST)", ib.Method)
	}
	if _, t, err := tokenURL(ib.URL, true); ib.Store && err == nil && strings.HasSuffix(t, "/**") {
		return errors.New("store takes one endpoint's path (* for a segment), not **: every POST under it would replace the stored key")
	}
	if ib.Store && ib.Method == "" {
		// A listing on the same path may hold a masked copy at the
		// same pointer, which would be stored over the real one.
		return errors.New(`store needs the method of the request that creates the value ("method": "POST"), so a listing's masked copy is never stored`)
	}
	if _, t, err := tokenURL(ib.URL, true); err != nil {
		return err
	} else if strings.Contains(ib.URL, "{}") || strings.Contains(strings.ToUpper(t), "%7B%7D") {
		return errors.New("no {} in the URL (a placeholder's place, for locations): * stands for a segment")
	}
	if len(ib.JSON) == 0 {
		return errors.New("json names no pointer")
	}
	if slices.Contains(ib.JSON, "/refresh_token") {
		// A minted placeholder lives in memory for an access token's
		// time; a refresh token must be stored (oauth or rotate).
		return errors.New("not /refresh_token (it needs storing: use rotate, or oauth)")
	}
	for _, p := range ib.JSON {
		if err := checkPointer(p); err != nil {
			return err
		}
	}
	return nil
}

// binding fingerprints what a token secret's tokens are good for: its
// hosts, locations and token settings, and dangerously_allow_plaintext
// (a token minted from a plain answer goes when the key does). State
// kept by name (held access tokens, minted placeholders) is dropped
// when it changes.
func (s *Secret) binding() string {
	// The tags spell out the names the fingerprint has always used.
	b, _ := json.Marshal(struct { //nolint:errchkjson // config values only, raw JSON included, which parsed when the config loaded
		H    []string  `json:"H"`
		L    []string  `json:"L"`
		O    *OAuth    `json:"O"`
		I    *IssuedBy `json:"I"`
		S    *SigV4    `json:"S,omitzero"`
		SB   bool      `json:"SB"`
		Expl bool      `json:"Expl"`
		J    *JWT      `json:"J,omitzero"`
		P    bool      `json:"P,omitzero"` // omitted when off: other fingerprints stay as they were
	}{s.Hosts, s.locations(), s.OAuth, s.IssuedBy, s.SigV4, s.SandboxOnly, s.ExplicitOnly, s.JWT, s.DangerouslyAllowPlaintext})
	return string(b)
}

// tokenKinds is how `list` shows a token secret's kind.
func (s *Secret) tokenKinds() []string {
	switch {
	case s.OAuth != nil:
		return []string{"oauth:" + s.OAuth.Grant}
	case s.IssuedBy != nil && s.IssuedBy.Store:
		var out []string
		for _, ep := range s.IssuedBy.endpoints() {
			out = append(out, "issued_by:"+ep.Method+" "+ep.URL+"+store")
		}
		return out
	case s.IssuedBy != nil:
		return []string{"issued_by:" + strings.TrimSpace(s.IssuedBy.Method+" "+s.IssuedBy.URL)}
	case s.JWT != nil:
		return []string{"jwt"}
	case s.TOTP != nil:
		return []string{"totp:" + s.TOTP.short()}
	}
	var out []string
	for _, p := range s.Rotate {
		out = append(out, "rotate:"+p)
	}
	return out
}

// validateTokens checks what spans secrets: an issued_by endpoint must be
// a host some secret is bound to (only a request that carried a secret
// has its response rewritten), and two secrets can't claim one pointer
// of one endpoint host.
func (c *Config) validateTokens() error {
	if err := c.validateTOTPs(); err != nil {
		return err
	}
	seen := map[string]string{}
	for i := range c.Secrets {
		ib := c.Secrets[i].IssuedBy
		if ib == nil {
			continue
		}
		for _, ep := range ib.endpoints() {
			hp, _, _ := tokenURL(ep.URL, true)
			h, pt, _ := net.SplitHostPort(hp)
			if !c.intercepts(h, pt) {
				return fmt.Errorf("secret %s: issued_by %s: no secret is bound to that host, so no request to it carries one (bind the credential the client sends there)", c.Secrets[i].Name, hp)
			}
			if err := claimPointers(seen, c.Secrets[i].Name, hp, ep); err != nil {
				return err
			}
		}
		if err := c.storeOverlap(i); err != nil {
			return err
		}
		hp, _, _ := tokenURL(ib.URL, true)
		h, pt, _ := net.SplitHostPort(hp)
		pre := mintPrefix(c.Secrets[i].Name)
		for j := range c.Secrets {
			o := &c.Secrets[j]
			if o.Placeholder != "" && strings.Contains(pre, o.Placeholder) { // a client cert may have none
				return fmt.Errorf("secret %s: its placeholder is part of %s's minted ones (%s...)", o.Name, c.Secrets[i].Name, pre)
			}
			// Only the token endpoint's answer is rewritten, and a server
			// may answer /token/ or //token as /token: a secret sent to its
			// host goes only to the paths its scope names.
			if o.IssuedBy == nil && o.boundTo(h, pt) && len(o.Scope) == 0 && !c.Secrets[i].IssuedBy.Store {
				return fmt.Errorf("secret %s: bound to %s, where %s is issued: it needs a scope (the token path, and any other it is sent to)", o.Name, hp, c.Secrets[i].Name)
			}
		}
	}
	return nil
}

// claimPointers records name's pointers of endpoint ep on host:port hp
// in seen, refusing one another secret already takes.
func claimPointers(seen map[string]string, name, hp string, ep IssuedBy) error {
	for _, p := range ep.JSON {
		k := hp + " " + p
		if ep.Store {
			// Only that path's answer: another store may take the same
			// pointer elsewhere on the host.
			k = hp + " " + ep.Method + " " + ep.URL + " " + p
		}
		if other, ok := seen[k]; ok {
			return fmt.Errorf("secrets %s and %s both take %s from %s", other, name, p, hp)
		}
		seen[k] = name
	}
	return nil
}

// storeOverlap refuses a store endpoint of secret i that one request
// could reach along with one of an earlier secret's, at a pointer both
// take: the value would go to the first, the second never stored. Their
// own pointers (a key pair from one answer) are fine.
func (c *Config) storeOverlap(i int) error {
	a := c.Secrets[i].IssuedBy
	if !a.Store {
		return nil
	}
	for j := range i {
		b := c.Secrets[j].IssuedBy
		if b == nil || !b.Store {
			continue
		}
		for _, x := range a.endpoints() {
			for _, y := range b.endpoints() {
				if x.overlaps(&y) && slices.ContainsFunc(x.JSON, func(p string) bool { return slices.Contains(y.JSON, p) }) {
					return fmt.Errorf("secrets %s and %s: their issued_by endpoints %s %s and %s can answer the same request at one pointer: tell their paths apart, or give each its own pointer", c.Secrets[j].Name, c.Secrets[i].Name, x.Method, y.URL, x.URL)
				}
			}
		}
	}
	return nil
}

// tokenURL splits an https URL into "host:port" and its path; template
// allows a path template ("*", "**"). Its errors never quote the URL: a
// key pasted into its query would come back in a log; callers name
// the field.
func tokenURL(raw string, template bool) (hostport, path string, err error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme != "https" || u.Host == "":
		return "", "", errors.New("bad URL: like https://host/path")
	case u.User != nil:
		return "", "", errors.New("bad URL: no user or password in it (https://host/path)")
	case u.Fragment != "":
		return "", "", errors.New("bad URL: no #fragment (https://host/path)")
	case template && u.RawQuery != "":
		return "", "", errors.New("bad URL: no query, the host and path only (https://host/path)")
	}
	hp, err := parseHostPattern(u.Host)
	if err != nil || strings.HasPrefix(hp, "*.") {
		return "", "", errors.New("bad URL: one host, not a pattern (https://host/path)")
	}
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if template {
		if err := checkTemplate(path, 0); err != nil {
			return "", "", err
		}
	}
	return hp, path, nil
}

// issuedAt is s's issued_by endpoint (itself or one of its also) whose
// answer to a method request ("": any) for the escaped path on host:port
// carries new values of s; nil when none does. validate keeps a stored
// key's endpoints from overlapping, so at most one matches.
func (s *Secret) issuedAt(method, host, port, esc string) *IssuedBy {
	if s.IssuedBy == nil {
		return nil
	}
	segs, ok := pathSegments(esc)
	if !ok {
		return nil
	}
	for _, ep := range s.IssuedBy.endpoints() {
		if ep.Method != "" && method != "" && ep.Method != method {
			continue
		}
		hp, tmpl, err := tokenURL(ep.URL, true)
		if err != nil || hp != net.JoinHostPort(host, port) {
			continue
		}
		if _, ok := matchTemplate(segs, tmpl, ""); ok {
			return &ep
		}
	}
	return nil
}

// issuesOn reports whether one of s's issued_by endpoints is on
// host:port.
func (s *Secret) issuesOn(host, port string) bool {
	if s.IssuedBy == nil {
		return false
	}
	for _, ep := range s.IssuedBy.endpoints() {
		if hp, _, _ := tokenURL(ep.URL, true); hp == net.JoinHostPort(host, port) {
			return true
		}
	}
	return false
}

// lockedBy is the secrets a request to esc on host:port uses one at a
// time, from reading their values until their next ones are stored: a
// rotating secret its refresh sends, and every stored key the endpoint
// answers the next value of, whatever credential the request carries
// (an admin's roll, the key's own rotation). Two at once would store
// in either order, or send a key the other's rotation revoked.
func (c *Config) lockedBy(swaps []swap, method, host, port, esc string) []string {
	var out []string
	for _, sw := range swaps {
		if len(sw.secret.Rotate) > 0 {
			out = append(out, sw.secret.Name)
		}
	}
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.IssuedBy != nil && s.IssuedBy.Store && s.issuedAt(method, host, port, esc) != nil {
			out = append(out, s.Name)
		}
	}
	return out
}

// methodOverrides are the headers a server may read as the request's
// real method.
var methodOverrides = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

// safeMethod: a method no server creates or rotates a key on.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// storeEndpoint refuses a request the proxy can't read as a stored key's
// declared endpoint, where a server may create or rotate the key and its
// answer couldn't be stored:
//   - a method override on its path in any spelling: a header, or
//     _method in the query (queryMethod);
//   - at its exact path, an unsafe method issued_by doesn't declare
//     there (PATCH where PUT is declared; a form POST's _method), but
//     DELETE, which goes out held to the response guard;
//   - another spelling of the path (case, slashes, ;params, a format
//     suffix) with a method other than GET, HEAD or OPTIONS, which go
//     out held to the response guard.
func (c *Config) storeEndpoint(method, host, port string, u *url.URL, h http.Header) error {
	esc := u.EscapedPath()
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.IssuedBy == nil || !s.IssuedBy.Store || !s.nearIssues(host, port, esc) {
			continue
		}
		over := ""
		for _, o := range methodOverrides {
			if _, ok := h[o]; ok {
				over = o
			}
		}
		if queryMethod(u.RawQuery) {
			over = "_method"
		}
		if over != "" {
			return &refusal{
				"this request to an endpoint where " + s.Name + " is created or rotated carries " + over + ", which the proxy can't read as the endpoint's method: send the real method instead (drop " + over + ")",
				s.Name + " endpoint with a method override",
			}
		}
		if err := s.undeclared(method, host, port, esc); err != nil {
			return err
		}
		if safeMethod(method) || s.issuedAt("", host, port, esc) != nil {
			continue
		}
		return &refusal{
			"this path is another spelling of an endpoint where " + s.Name + " is created or rotated (case, slashes, ;params, a suffix such as .json): send it as its issued_by spells it, so the new key is stored",
			s.Name + " endpoint in another spelling",
		}
	}
	return nil
}

// undeclared refuses an unsafe method, DELETE aside, that s's issued_by
// doesn't declare at the endpoint path esc matches exactly.
func (s *Secret) undeclared(method, host, port, esc string) error {
	if safeMethod(method) || method == http.MethodDelete || s.issuedAt(method, host, port, esc) != nil {
		return nil
	}
	var declared []string
	for _, ep := range s.IssuedBy.endpoints() {
		if ep.issuedAtPath(host, port, esc) {
			declared = append(declared, ep.Method)
		}
	}
	if len(declared) == 0 {
		return nil
	}
	return &refusal{
		"this " + method + " to an endpoint where " + s.Name + " is created or rotated isn't a method its issued_by declares there (" + strings.Join(declared, ", ") + "): a server may rotate the key under it, and the new key wouldn't be stored. Send " + strings.Join(declared, " or ") + ", or declare " + method + " for this path in issued_by's also",
		s.Name + " endpoint with an undeclared method",
	}
}

// issuedAtPath reports whether esc on host:port is ib's path exactly.
func (ib *IssuedBy) issuedAtPath(host, port, esc string) bool {
	hp, tmpl, err := tokenURL(ib.URL, true)
	if err != nil || hp != net.JoinHostPort(host, port) {
		return false
	}
	segs, ok := pathSegments(esc)
	if !ok {
		return false
	}
	_, ok = matchTemplate(segs, tmpl, "")
	return ok
}

// queryMethod reports whether a raw query names _method as servers may
// read it: in any case, with a [] suffix, leading spaces or tabs (PHP
// drops them), PHP's . (or a space) for _, ; as well as & between pairs.
// A NUL in a name counts too: some parsers cut the name there.
func queryMethod(raw string) bool {
	for _, kv := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		k, _, _ := strings.Cut(kv, "=")
		if d, err := url.QueryUnescape(k); err == nil {
			k = d
		}
		if strings.ContainsRune(k, 0) {
			return true
		}
		k, _, _ = strings.Cut(strings.ToLower(strings.TrimLeft(k, " \t")), "[")
		k = strings.NewReplacer(".", "_", " ", "_").Replace(k)
		if k == "_method" {
			return true
		}
	}
	return false
}

// overlaps reports whether two store endpoints can answer one request:
// one host, one method, and paths that a single path matches (compared
// in lower case, as servers may read them).
func (ib *IssuedBy) overlaps(o *IssuedBy) bool {
	h1, t1, err1 := tokenURL(ib.URL, true)
	h2, t2, err2 := tokenURL(o.URL, true)
	if err1 != nil || err2 != nil || h1 != h2 || ib.Method != o.Method {
		return false
	}
	s1, s2 := strings.Split(strings.ToLower(t1), "/"), strings.Split(strings.ToLower(t2), "/")
	if len(s1) != len(s2) {
		return false
	}
	for i := range s1 {
		if s1[i] != s2[i] && s1[i] != "*" && s2[i] != "*" {
			return false
		}
	}
	return true
}

// nearIssues reports whether esc is a spelling of one of s's token paths
// a server might answer the same way (another case, doubled or trailing
// slashes, dot segments; for a stored key, also ;parameters, trailing
// blanks and a format suffix such as .json) on host:port, exact match
// included, whatever the method (a server may take a method override; a
// GET of a key may return it whole).
func (s *Secret) nearIssues(host, port, esc string) bool {
	if s.IssuedBy == nil {
		return false
	}
	for _, ep := range s.IssuedBy.endpoints() {
		hp, tmpl, err := tokenURL(ep.URL, true)
		if err != nil || hp != net.JoinHostPort(host, port) {
			continue
		}
		p, t := nearPath(esc), nearPath(tmpl)
		if !s.minting() {
			p = looserPath(p)
		}
		segs, ok := pathSegments(p)
		if !ok {
			continue
		}
		if _, ok = matchTemplate(segs, t, ""); ok {
			return true
		}
	}
	return false
}

// issuedPointers is every pointer s's issued_by endpoints take.
func (s *Secret) issuedPointers() []string {
	var out []string
	for _, ep := range s.IssuedBy.endpoints() {
		out = append(out, ep.JSON...)
	}
	return out
}

// looserPath is a nearPath as more servers read it: each segment without
// ;parameters or trailing blanks, the last without a format suffix.
func looserPath(p string) string {
	segs := strings.Split(p, "/")
	for i, sg := range segs {
		sg, _, _ = strings.Cut(sg, ";")
		sg = strings.TrimRight(sg, " \t")
		if i == len(segs)-1 {
			if dot := strings.LastIndexByte(sg, '.'); dot > 0 {
				sg = sg[:dot]
			}
		}
		segs[i] = sg
	}
	return strings.TrimSuffix(strings.Join(segs, "/"), "/")
}

// nearPath is an escaped path as a server may read it: unescaped, in
// lower case, its dot segments and doubled or trailing slashes undone.
func nearPath(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	return strings.TrimSuffix(path.Clean("/"+strings.ToLower(p)), "/")
}

// credential is an oauth secret's stored value: one JSON object. Google's
// authorized_user file (client_id, client_secret, refresh_token) and its
// service-account key file are both credentials as they are.
type credential struct {
	fields map[string]any
}

func parseCredential(v string) (*credential, error) {
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(v))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil || m == nil || dec.More() {
		return nil, errors.New("the stored value isn't one JSON object (store the credential as one line: jq -c . FILE | secret-proxy set NAME)")
	}
	return &credential{m}, nil
}

func (c *credential) str(k string) string {
	s, _ := c.fields[k].(string)
	return s
}

// with is the credential's JSON with field k set to v, other fields kept.
func (c *credential) with(k, v string) (string, error) {
	m := make(map[string]any, len(c.fields))
	maps.Copy(m, c.fields)
	m[k] = v
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return "", err
	}
	return asciiJSON(strings.TrimRight(b.String(), "\n")), nil
}

// asciiJSON escapes every non-ASCII character of encoded JSON as \uXXXX,
// so a credential the Keychain took (printable ASCII only) still fits
// after the proxy writes it back. Outside strings JSON is ASCII already.
func asciiJSON(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "\\u%04x\\u%04x", r1, r2)
		default:
			fmt.Fprintf(&b, "\\u%04x", r)
		}
	}
	return b.String()
}

// checkCredential says what a credential for o lacks (nil: complete).
func (o *OAuth) checkCredential(v string) error {
	c, err := parseCredential(v)
	if err != nil {
		return err
	}
	need := map[string][]string{
		grantRefresh: {"refresh_token"},
		grantClient:  {"client_secret"},
		grantJWT:     {"private_key", "client_email"},
	}[o.Grant]
	for _, k := range need {
		if c.str(k) == "" {
			return fmt.Errorf("the credential has no %q (a %s grant needs %s)", k, o.Grant, strings.Join(need, ", "))
		}
	}
	if o.ClientID == "" && c.str("client_id") == "" && o.Grant != grantJWT {
		return errors.New(`the credential has no "client_id", and the config's oauth sets none`)
	}
	if o.Grant == grantJWT {
		if _, err := parseRSAKey(c.str("private_key")); err != nil {
			return err
		}
	}
	return nil
}

// tokenRequest builds the POST that asks o's token endpoint for an access
// token with credential c.
func (o *OAuth) tokenRequest(ctx context.Context, c *credential, now time.Time) (*http.Request, error) {
	form := url.Values{}
	for k, v := range o.Params {
		form.Set(k, v)
	}
	switch o.Grant {
	case grantRefresh:
		form.Set("grant_type", "refresh_token")
		form.Set("refresh_token", c.str("refresh_token"))
		if o.Scope != "" {
			form.Set("scope", o.Scope)
		}
	case grantClient:
		form.Set("grant_type", "client_credentials")
		if o.Scope != "" {
			form.Set("scope", o.Scope)
		}
	case grantJWT:
		a, err := o.assertion(c, now)
		if err != nil {
			return nil, err
		}
		form.Set("grant_type", jwtGrantType)
		form.Set("assertion", a)
	}
	id := c.str("client_id")
	if id == "" {
		id = o.ClientID
	}
	secret := c.str("client_secret")
	// A service-account key names a client_id that isn't an OAuth client:
	// jwt_bearer authenticates a client only when one has a secret.
	client := id != "" && (o.Grant != grantJWT || secret != "")
	basic := client && o.ClientAuth == "basic"
	if client && !basic {
		form.Set("client_id", id)
		if secret != "" {
			form.Set("client_secret", secret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if basic {
		// RFC 6749 2.3.1: each half form-encoded first.
		req.SetBasicAuth(url.QueryEscape(id), url.QueryEscape(secret))
	}
	return req, nil
}

// assertion is the RS256 JWT a service account signs for jwt_bearer: iss
// its client_email, aud the token endpoint, an hour long.
func (o *OAuth) assertion(c *credential, now time.Time) (string, error) {
	key, err := parseRSAKey(c.str("private_key"))
	if err != nil {
		return "", err
	}
	hdr := map[string]string{"alg": "RS256", "typ": "JWT"}
	if kid := c.str("private_key_id"); kid != "" {
		hdr["kid"] = kid
	}
	jti := make([]byte, 16)
	rand.Read(jti)
	claims := map[string]any{
		"iss": c.str("client_email"), "aud": o.TokenURL,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"jti": base64.RawURLEncoding.EncodeToString(jti),
	}
	if o.Scope != "" {
		claims["scope"] = o.Scope
	}
	if o.Subject != "" {
		claims["sub"] = o.Subject
	}
	h, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	cl, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(cl)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// parseRSAKey reads a PEM RSA private key (PKCS#8, as Google's key files
// hold, or PKCS#1). Its errors never quote the key.
func parseRSAKey(p string) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode([]byte(p))
	if blk == nil {
		return nil, errors.New(`the credential's "private_key" isn't a PEM key`)
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New(`the credential's "private_key" isn't an RSA key`)
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New(`the credential's "private_key" can't be parsed (PKCS#8 or PKCS#1 RSA)`)
}

// tokenResponse is the part of a token endpoint's answer the proxy uses.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    any    `json:"expires_in"` // a number, or (older Azure) a string
	Error        string `json:"error"`
}

// lifetime reads expires_in; def when absent or unreadable.
func lifetime(v any, def time.Duration) time.Duration {
	var n float64
	switch x := v.(type) {
	case float64:
		n = x
	case json.Number:
		n, _ = x.Float64()
	case string:
		n, _ = strconv.ParseFloat(x, 64)
	}
	if n <= 0 || n > 366*24*3600 {
		return def
	}
	return time.Duration(n) * time.Second
}

// managedToken is the access token the proxy holds for an oauth secret.
type managedToken struct {
	at      string
	aws     *awsSession // an STS session (sts.go); at is its key id
	renewAt time.Time
	got     time.Time
	from    string // sha256 of the credential and the binding it came from
	// failed: the last try failed, and until when not to try again.
	failed    error
	failUntil time.Time
}

// tokenSources holds the access tokens of oauth secrets, by name. It
// lives on the Proxy, so a config reload keeps them.
type tokenSources struct {
	mu  sync.Mutex
	tok map[string]*managedToken
}

// renewAt is when a token issued at now for life is renewed: a minute
// before it expires, or a tenth of its life for a short one (so a 60 s
// token isn't renewed on every request, each renewal a rotation).
func renewAt(now time.Time, life time.Duration) time.Time {
	return now.Add(life - min(time.Minute, life/10))
}

// tokenRetry: after a failed renewal, requests fail fast this long
// instead of each asking the token endpoint again.
var tokenRetry = 10 * time.Second

// tokenTimeout bounds one token request.
var tokenTimeout = 30 * time.Second

func digest(v string) string {
	s := sha256.Sum256([]byte(v))
	return string(s[:])
}

// held is name's token if it is fresh and came from from.
func (ts *tokenSources) held(name, from string, now time.Time) (*managedToken, bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t := ts.tok[name]
	if t == nil || t.from != from || t.at == "" || !now.Before(t.renewAt) {
		return nil, false
	}
	return t, true
}

func (ts *tokenSources) failure(name, from string, now time.Time) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if t := ts.tok[name]; t != nil && t.from == from && t.failed != nil && now.Before(t.failUntil) {
		return t.failed
	}
	return nil
}

func (ts *tokenSources) set(name string, t *managedToken) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.tok == nil {
		ts.tok = map[string]*managedToken{}
	}
	ts.tok[name] = t
}

// drop forgets name's access token if it is still at (the upstream
// refused it: revoked early); the next request renews it. Not for a token
// got in the last dropAfter: a client can't force a renewal (and a
// rotation) per request by asking for a 401.
func (ts *tokenSources) drop(name, at string, now time.Time) {
	ts.dropOlder(name, at, now, dropAfter)
}

// dropOlder is drop for a token got at least age ago.
func (ts *tokenSources) dropOlder(name, at string, now time.Time, age time.Duration) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if t := ts.tok[name]; t != nil && t.at == at && now.Sub(t.got) >= age {
		delete(ts.tok, name)
	}
}

var dropAfter = 30 * time.Second

// tokenEndpointError is a renewal the token endpoint refused or answered
// with something the proxy can't use. Its text names the OAuth error
// code at most, never a value.
type tokenEndpointError struct{ msg string }

func (e *tokenEndpointError) Error() string { return e.msg }

// accessToken is s's current access token: held, or renewed now from
// the stored credential (managed).
func (p *Proxy) accessToken(ctx context.Context, secrets *store.Cache, s *Secret) (string, error) {
	// A token is good for the credential and the binding it came from: a
	// new sign-in, another token_url or scope renews.
	from := func(cred string) string { return tokenFrom(s, cred) }
	t, err := p.managed(ctx, s.Name, func(fresh bool) (string, error) { return p.current(secrets, s.Name, fresh) }, from, //nolint:contextcheck // a rotated value the store didn't take is retried past this request on purpose (retryRotations)
		func(ctx context.Context, cred string, now time.Time) (*managedToken, error) {
			at, life, next, err := p.renew(ctx, s, cred, now)
			if next != "" && next != cred {
				// Stored even when the rest of the answer is unusable: the
				// server has switched to it.
				p.rotated(secrets, s.Name, cred, next) //nolint:contextcheck // a rotated value the store didn't take is retried past this request on purpose (retryRotations)
				cred = next
			}
			if err != nil {
				return &managedToken{from: from(cred), failed: err, failUntil: now.Add(tokenRetry)}, err
			}
			return &managedToken{at: at, renewAt: renewAt(now, life), got: now, from: from(cred)}, nil
		})
	if err != nil {
		return "", err
	}
	return t.at, nil
}

func tokenFrom(s *Secret, cred string) string { return digest(cred + "\x00" + s.binding()) }

// heldAccessToken is s's token if one is held and fresh: no renewal.
func (p *Proxy) heldAccessToken(secrets *store.Cache, s *Secret) (string, bool) {
	in, err := p.current(secrets, s.Name, false)
	if err != nil {
		return "", false
	}
	t, ok := p.tokens.held(s.Name, tokenFrom(s, in), time.Now())
	if !ok || t.failed != nil {
		return "", false
	}
	return t.at, true
}

// managed is name's held token, or the one renew gets now from the input
// load reads (a stored credential; fresh: read past the cache), which
// from digests. One renewal per name runs at a time (the rest wait for
// it and take its token), so a rotating refresh token is never sent
// twice; a failure is answered from memory for tokenRetry; none starts
// once the proxy is stopping. renew returns the token to hold, a failed
// one with its error.
func (p *Proxy) managed(ctx context.Context, name string, load func(fresh bool) (string, error), from func(string) string,
	renew func(ctx context.Context, in string, now time.Time) (*managedToken, error),
) (*managedToken, error) {
	in, err := load(false)
	if err != nil {
		return nil, err
	}
	if t, ok := p.tokens.held(name, from(in), time.Now()); ok {
		return t, nil
	}
	unlock, err := p.locks.lock(ctx, name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Under the lock: the input as stored now (a rotation by the renewal
	// we waited for is in it), and maybe that renewal's token.
	if in, err = load(true); err != nil {
		return nil, err
	}
	now := time.Now()
	if t, ok := p.tokens.held(name, from(in), now); ok {
		return t, nil
	}
	if err := p.tokens.failure(name, from(in), now); err != nil {
		return nil, err
	}
	p.closeMu.Lock()
	stopping := p.closing
	p.closeMu.Unlock()
	if stopping {
		// A renewal started now could outlive the stop's wait.
		return nil, &tokenEndpointError{name + ": the proxy is stopping"}
	}
	// Not cut short by the client leaving: a server that rotated has
	// already retired the refresh token sent, and only this answer holds
	// the next one (a stop waits for it too, see serve).
	t, err := renew(context.WithoutCancel(ctx), in, now)
	if t != nil {
		p.tokens.set(name, t)
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// renew asks s's token endpoint for an access token with credential
// cred, over the host's upstream transport (verified, never through the
// proxy's own CA). next is the credential to keep: cred, or cred with
// the rotated refresh token the response carried.
func (p *Proxy) renew(ctx context.Context, s *Secret, cred string, now time.Time) (at string, life time.Duration, next string, err error) {
	o := s.OAuth
	c, err := parseCredential(cred)
	if err == nil {
		err = o.checkCredential(cred)
	}
	if err != nil {
		return "", 0, "", fmt.Errorf("%s: %w", s.Name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, tokenTimeout)
	defer cancel()
	req, err := o.tokenRequest(ctx, c, now)
	if err != nil {
		return "", 0, "", fmt.Errorf("%s: %w", s.Name, err)
	}
	req.Header.Set("Accept-Encoding", "identity") // read as JSON; the transport decodes nothing
	resp, err := p.transportFor(nil, nil).RoundTrip(req)
	if err != nil {
		return "", 0, "", &tokenEndpointError{fmt.Sprintf("%s: token endpoint unreachable: %s", s.Name, scrubString(err.Error(), secretPairs(c)))}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, bodyCap+1))
	if err != nil || int64(len(b)) > bodyCap {
		return "", 0, "", &tokenEndpointError{fmt.Sprintf("%s: token endpoint answer unreadable", s.Name)}
	}
	var tr tokenResponse
	jerr := json.Unmarshal(b, &tr)
	ok2xx := resp.StatusCode/100 == 2
	// The rotated refresh token on its own: kept even when the rest of the
	// answer doesn't decode (the server has switched to it).
	var rot struct {
		RefreshToken string `json:"refresh_token"`
	}
	rerr := json.Unmarshal(b, &rot)
	if rt := rot.RefreshToken; ok2xx && rerr == nil && o.Grant == grantRefresh && rt != "" && rt != c.str("refresh_token") {
		if strings.ContainsAny(rt, "\r\n\x00") {
			p.log.Error("a rotated refresh token with control characters can't be stored; this login is lost", "secret", s.Name)
		} else if next, err = c.with("refresh_token", rt); err != nil {
			return "", 0, "", err
		}
	}
	if !ok2xx || jerr != nil || tr.AccessToken == "" {
		code := tr.Error
		if code == "" || !isToken(code) {
			code = "no access_token"
		}
		code = scrubString(code, secretPairs(c)) // a hostile endpoint could answer a value as its code
		return "", 0, next, &tokenEndpointError{fmt.Sprintf("%s: token endpoint answered %d (%s)", s.Name, resp.StatusCode, clip(code))}
	}
	if strings.ContainsAny(tr.AccessToken, "\r\n\x00") {
		return "", 0, next, &tokenEndpointError{s.Name + ": token endpoint sent an access token with control characters"}
	}
	return tr.AccessToken, lifetime(tr.ExpiresIn, 10*time.Minute), next, nil
}

// secretPairs scrubs a credential's secret fields from an error text.
func secretPairs(c *credential) []pair {
	var ps []pair
	for _, k := range []string{"refresh_token", "client_secret", "private_key"} {
		if v := c.str(k); v != "" {
			ps = append(ps, pair{v, "<" + k + ">"})
		}
	}
	return ps
}
