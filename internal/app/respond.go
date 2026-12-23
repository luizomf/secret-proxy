package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// Response rewriting: real tokens a response carries become placeholders
// before the client sees it. It runs only on the response to a request
// that carried a secret, at the JSON pointers a binding declares:
//
//   - rotate (on a secret the request used): the value there is that
//     secret's next value; it is stored, and the secret's placeholder
//     stands in its place.
//   - issued_by (a token endpoint): each value there gets a placeholder
//     minted for it, remembered in memory with the token's lifetime, and
//     swapped back toward the issued secret's hosts and locations, for
//     the client it was issued to.
//
// Unlike a request body, a response is never passed on when it can't be
// rewritten (over the cap, compressed, not JSON, a non-string where a
// token goes): the client gets 502 instead of the real token. Every
// value rewritten is also scrubbed anywhere else in the body and headers.

// mintedToken is a real token a response issued, behind its own
// placeholder.
type mintedToken struct {
	real, secret, client string
	binding              string // the issued secret's binding when minted (Secret.binding)
	until                time.Time
}

type mintedTokens struct {
	mu   sync.Mutex
	byPH map[string]*mintedToken
}

// mintedMax bounds the minted placeholders held, mintedPerClient those of
// one client; past either the ones that expire first go (the client's
// own, for its cap). mintedGrace keeps one usable a while past its
// expires_in, so the upstream, not the proxy, says it expired.
var (
	mintedMax       = 10000
	mintedPerClient = 1000
	mintedGrace     = 10 * time.Minute
	mintedDefault   = time.Hour // when the response gives no expires_in
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// mintPrefix starts every placeholder minted for name's tokens. It holds
// "proxymanaged", so `set` refuses one as a value.
func mintPrefix(name string) string {
	return "minted-proxymanaged" + strings.ReplaceAll(name, "_", "-") + "-"
}

// mintPlaceholder is a new placeholder for one of name's tokens, holding
// no configured placeholder (validate keeps any out of the prefix; the
// random rest only collides by chance, and the next try won't).
func mintPlaceholder(cfg *Config, name string) (string, error) {
	for range 8 {
		b := make([]byte, 20)
		rand.Read(b)
		ph := mintPrefix(name) + strings.ToLower(b32.EncodeToString(b))
		if placeholderIn(cfg, ph) == nil {
			return ph, nil
		}
	}
	return "", &tokenResponseError{"no placeholder could be minted for " + name}
}

func (m *mintedTokens) add(ph string, t *mintedToken, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.byPH == nil {
		m.byPH = map[string]*mintedToken{}
	}
	m.byPH[ph] = t
	mine := 0
	for _, v := range m.byPH {
		if v.client == t.client {
			mine++
		}
	}
	if len(m.byPH) <= mintedMax && mine <= mintedPerClient {
		return
	}
	m.expire(now)
	// The client over its cap gives up its own; over the global one,
	// anyone's that expire first.
	evict := func(own bool) {
		first := ""
		for k, v := range m.byPH {
			if (!own || v.client == t.client) && (first == "" || v.until.Before(m.byPH[first].until)) {
				first = k
			}
		}
		delete(m.byPH, first)
	}
	for mine = 0; ; mine = 0 {
		for _, v := range m.byPH {
			if v.client == t.client {
				mine++
			}
		}
		if mine <= mintedPerClient {
			break
		}
		evict(true)
	}
	for len(m.byPH) > mintedMax {
		evict(false)
	}
}

// expire drops what is past its time. Called with m.mu held.
func (m *mintedTokens) expire(now time.Time) {
	for k, v := range m.byPH {
		if now.After(v.until) {
			delete(m.byPH, k)
		}
	}
}

// view is cfg with one more secret per live minted placeholder the client
// was issued for a secret bound to host:port: a copy of that secret whose
// placeholder is the minted one, so plan swaps it at the same locations
// under the same rules. vals maps each copy to its real token. A minted
// placeholder the proxy no longer holds (expired, or from before a
// restart) is no placeholder at all: it goes out as it is, and the
// upstream's 401 sends the client to get a new token.
func (m *mintedTokens) view(cfg *Config, client, host, port string, now time.Time) (*Config, map[*Secret]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.byPH) == 0 {
		return cfg, nil
	}
	m.expire(now)
	var extra []Secret
	var reals []string
	bindings := map[*Secret]string{}
	for ph, t := range m.byPH {
		base := cfg.secret(t.secret)
		if t.client != client || base == nil || base.IssuedBy == nil || !base.boundTo(host, port) {
			continue
		}
		b, ok := bindings[base]
		if !ok {
			b = base.binding()
			bindings[base] = b
		}
		if b != t.binding {
			continue
		}
		v := *base
		v.Placeholder, v.IssuedBy = ph, nil
		extra = append(extra, v)
		reals = append(reals, t.real)
	}
	if len(extra) == 0 {
		return cfg, nil
	}
	c := *cfg
	c.Secrets = append(slices.Clip(cfg.Secrets), extra...)
	vals := map[*Secret]string{}
	for i := range extra {
		vals[&c.Secrets[len(cfg.Secrets)+i]] = reals[i]
	}
	return &c, vals
}

// tokenNames are the top-level fields where a token endpoint puts tokens.
// On a host that issues tokens, a string in one of them that no binding
// covers fails the response closed, whatever the path: a server may
// answer /token/ or //token as it answers /token.
var tokenNames = []string{"/access_token", "/refresh_token", "/id_token", "/token"}

// respRules is what a response to one request that carried secrets may
// hold: the next value of the rotating secret it used (from: the value
// swapped in), tokens of the secrets its URL issues, and whether its host
// issues tokens at all (guard).
type respRules struct {
	rotate  *Secret
	from    string
	issued  []*Secret
	guard   bool
	near    bool     // the path is another spelling of a token path here
	guarded []string // pointers where the host's token endpoints put tokens
	client  string
	sent    []pair   // every form of every value the request carried -> its placeholder
	held    []string // secrets whose locks this request holds
	// The AWS query Actions the request named (query or form body), and
	// whether it may have named one unread (a form body the proxy didn't
	// read): an XML binding holds the answer to its own action.
	actions       []string
	actionUnknown bool
	nearXML       bool // a binding the path is near to reads XML answers
	// plain: the answer came over plain http from off this machine, so a
	// value taken from it (an opted-in secret's, takesPlain) is warned
	// about, naming hostport. Loopback, as at load: nobody else is on
	// that path.
	plain    bool
	hostport string
}

// warnPlain logs plainTakenMsg for secret name when rr's answer came
// over plain http.
func (p *Proxy) warnPlain(rr *respRules, name string) {
	if rr.plain {
		p.log.Warn(plainTakenMsg, "secret", name, "host", rr.hostport)
	}
}

func (rr *respRules) none() bool { return rr.rotate == nil && len(rr.issued) == 0 && !rr.guard }

// rulesFor collects the response rules of a request to host:port and
// path esc. sent is the request's scrub pairs; cert: the proxy presented
// a client certificate for it (a token endpoint may take that as the
// client's credential, RFC 8705), which counts as carrying a secret.
func rulesFor(cfg *Config, swaps []swap, vals map[*Secret]string, sent []pair, cert, tls bool, client, method, host, port, esc string) *respRules {
	rr := &respRules{client: client, sent: sent, plain: !tls && hostReach(host) != reachLoopback, hostport: net.JoinHostPort(host, port)}
	if len(swaps) == 0 && !cert {
		return rr
	}
	for _, sw := range swaps {
		if len(sw.secret.Rotate) > 0 {
			rr.rotate, rr.from = sw.secret, vals[sw.secret] // plan allows one
		}
	}
	hp := rr.hostport
	for i := range cfg.Secrets {
		s := &cfg.Secrets[i]
		if s.IssuedBy == nil {
			continue
		}
		if h, _, _ := tokenURL(s.IssuedBy.URL, true); h == hp && s.minting() {
			// A token endpoint's host: tokens anywhere on it are held to
			// its rules. A stored key's API host is a whole API, held to
			// them at the endpoint's own path only (below).
			rr.guard = true
			rr.guarded = append(rr.guarded, s.IssuedBy.JSON...)
		}
		if !tls && !s.takesPlain() && (s.issuedAt(method, host, port, esc) != nil || s.nearIssues(host, port, esc)) {
			// Over plain http anyone on the path writes the answer: no
			// token is taken from it without the secret's consent, and
			// any it carries stays guarded (plainTokens refuses such a
			// request before it goes).
			rr.near, rr.guard = true, true
			rr.guarded = append(rr.guarded, s.issuedPointers()...)
			continue
		}
		if ep := s.issuedAt(method, host, port, esc); ep != nil {
			if ep.URL != s.IssuedBy.URL || ep.Method != s.IssuedBy.Method {
				// One of its also: a copy of s that reads that endpoint's
				// pointers, as everything after reads s.IssuedBy.
				v := *s
				v.IssuedBy = ep
				s = &v
			}
			rr.issued = append(rr.issued, s)
		} else if s.nearIssues(host, port, esc) {
			rr.near = true // another spelling of the token path, or another method: as strict
			rr.nearXML = rr.nearXML || slices.ContainsFunc(s.IssuedBy.endpoints(), func(ep IssuedBy) bool { return ep.Answer == answerXML })
			if !s.minting() {
				rr.guard = true
				rr.guarded = append(rr.guarded, s.issuedPointers()...)
			}
		}
	}
	rr.guard = rr.guard || rr.rotate != nil
	return rr
}

// tokenResponseError is a response the proxy won't pass on: it may hold a
// real token it couldn't rewrite. Its text names no value.
type tokenResponseError struct{ msg string }

func (e *tokenResponseError) Error() string { return "token response not passed on: " + e.msg }

// rewriteTokens rewrites resp's body by rr, storing a rotated value and
// minting placeholders, and returns the pairs (real -> placeholder) it
// scrubbed. An error means the response must not reach the client. A
// rotated value is stored before any such error: the server has already
// switched to it.
func (p *Proxy) rewriteTokens(resp *http.Response, rr *respRules, cfg *Config, secrets *store.Cache) ([]pair, error) { //nolint:gocognit // the order is the safety: refuse what can't be read, store a rotated value before anything can fail, decide every edit before minting; one place shows it
	storing := slices.ContainsFunc(rr.issued, func(s *Secret) bool { return !s.minting() })
	if resp.StatusCode/100 == 2 && storing && (resp.Body == nil || resp.Body == http.NoBody) {
		// A created key elsewhere (a Location header) would pass.
		return nil, &tokenResponseError{"no JSON answer where issued_by stores"}
	}
	if resp.StatusCode == http.StatusSwitchingProtocols || resp.Body == nil || resp.Body == http.NoBody {
		return nil, nil
	}
	strict := rr.rotate != nil || len(rr.issued) > 0 || rr.near // a token endpoint, not just its host
	if len(contentCodings(resp.Header)) > 0 {
		if strict {
			return nil, &tokenResponseError{"it came compressed in a coding the proxy doesn't decode"}
		}
		return nil, nil // elsewhere on the host: refused after this (contentCodingError)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, bodyCap+1))
	if err != nil {
		resp.Body.Close()
		return nil, &tokenResponseError{"unreadable"}
	}
	if int64(len(body)) > bodyCap {
		if strict {
			resp.Body.Close()
			return nil, &tokenResponseError{"over the size cap"}
		}
		resp.Body = readCloser{io.MultiReader(bytes.NewReader(body), resp.Body), resp.Body}
		return nil, nil
	}
	resp.Body.Close()
	put := func(b []byte) {
		resp.Body = io.NopCloser(bytes.NewReader(b))
		resp.ContentLength = int64(len(b))
		resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	}
	ok2xx := resp.StatusCode/100 == 2
	pointers := append(slices.Clone(tokenNames), rr.guarded...)
	if rr.rotate != nil {
		pointers = append(pointers, rr.rotate.Rotate...)
	}
	for _, s := range rr.issued {
		pointers = append(pointers, s.IssuedBy.JSON...)
	}
	kind := rr.answerKind(resp.Header) // JSON, form or XML (respond_formats.go)
	vals, root, err := answerStrings(kind, body, pointers)
	if err := rr.askedXML(kind, root, ok2xx); err != nil {
		return nil, err
	}
	rr.issued = issuedFor(rr.issued, kind, root)
	if err != nil || len(bytes.TrimSpace(body)) == 0 {
		if strict && ok2xx && len(bytes.TrimSpace(body)) > 0 {
			return nil, &tokenResponseError{err.Error()}
		}
		if ok2xx && storing {
			return nil, &tokenResponseError{"no JSON answer where issued_by stores"}
		}
		put(body) // an error page, nothing, or not JSON off the endpoint: no token to find
		return nil, nil
	}
	// echo: a value the request itself carried, sent back where a token
	// goes, is neither a new token nor a rotated value: it gets its own
	// placeholder, and nothing is minted or stored for it (a minted one
	// would carry it to the issued secret's hosts).
	echo := func(v string) string {
		for _, sp := range rr.sent {
			if v == sp.old {
				return sp.new
			}
		}
		return ""
	}
	carries := func(v string) bool {
		for _, sp := range rr.sent {
			if len(sp.old) >= 16 && strings.Contains(v, sp.old) {
				return true
			}
		}
		return false
	}

	// The rotated value first, stored before anything can fail: a 2xx
	// from the refresh grant (plan checks the request was one) whose one
	// value at the secret's pointers is new.
	var pairs []pair
	if s := rr.rotate; s != nil && ok2xx {
		var got []string
		for _, v := range vals {
			if v.str && slices.Contains(s.Rotate, v.path) && v.val != "" && v.val != s.Placeholder && !slices.Contains(got, v.val) {
				got = append(got, v.val)
			}
		}
		if len(got) == 1 && got[0] != rr.from && echo(got[0]) == "" {
			if strings.ContainsAny(got[0], "\r\n\x00") {
				p.log.Error("a rotated value with control characters can't be stored; this login is lost", "secret", s.Name)
			} else {
				p.warnPlain(rr, s.Name)
				p.rotated(secrets, s.Name, rr.from, got[0])
			}
		}
		if len(got) > 1 {
			p.log.Error("a refresh response carried two different new values; neither stored, this login is likely lost", "secret", s.Name)
			return nil, &tokenResponseError{"two different new values for " + s.Name}
		}
		if len(got) == 1 {
			pairs = append(pairs, echoPairs(got[0], s.Placeholder)...)
		}
	}

	// A stored key's next value too, when the answer holds exactly one
	// that can be stored: the server may have revoked the key before it
	// (a rotation), so a 502 for the rest of the answer must not lose it.
	// What the checks below refuse is never stored here either.
	pairs = append(pairs, p.storeFirst(secrets, rr, ok2xx, vals, echo, carries)...)

	// Then every edit, decided before anything is minted.
	with := map[int]string{} // a value's start -> its placeholder
	ends := map[int]int{}
	type mint struct{ ph, real string }
	mints := map[*Secret][]mint{}
	stores := map[*Secret][]string{} // issued_by store: the new values each got
	found := false
	var uncovered []jsonStr
	for _, v := range vals {
		inRotate := rr.rotate != nil && slices.Contains(rr.rotate.Rotate, v.path)
		var by *Secret
		for _, s := range rr.issued {
			if slices.Contains(s.IssuedBy.JSON, v.path) {
				by = s
				break
			}
		}
		switch {
		case !v.str && (inRotate || by != nil):
			return nil, &tokenResponseError{v.path + " holds something other than a string"}
		case !v.str || v.val == "":
			continue
		}
		found = found || by != nil
		ph := echo(v.val)
		switch {
		case ph != "":
		case !ok2xx && (inRotate || by != nil):
			// An error that carries a new token: not one to store or mint.
			return nil, &tokenResponseError{"a token in a " + strconv.Itoa(resp.StatusCode) + " answer"}
		case carries(v.val):
			return nil, &tokenResponseError{v.path + " holds a value the request carried"}
		case inRotate:
			ph = rr.rotate.Placeholder
		case by != nil && by.IssuedBy.Store:
			ph = by.Placeholder
			if !slices.Contains(stores[by], v.val) {
				stores[by] = append(stores[by], v.val)
				pairs = append(pairs, echoPairs(v.val, ph)...)
			}
		case by != nil:
			for _, m := range mints[by] {
				if m.real == v.val {
					ph = m.ph
				}
			}
			if ph == "" {
				if ph, err = mintPlaceholder(cfg, by.Name); err != nil {
					return nil, err
				}
				mints[by] = append(mints[by], mint{ph, v.val})
				pairs = append(pairs, echoPairs(v.val, ph)...)
			}
		default:
			// Checked once every value is known: the same token under a
			// second name (a registry's token and access_token) gets the
			// first one's placeholder from the scrub below.
			uncovered = append(uncovered, v)
			continue
		}
		with[v.start], ends[v.start] = ph, v.end
	}
	for _, v := range uncovered {
		// Replaced in place, as every covered value: escaped another way
		// (\u002B), the text scrub could miss it.
		i := slices.IndexFunc(pairs, func(pr pair) bool { return pr.old == v.val })
		if i < 0 {
			return nil, &tokenResponseError{v.path + " holds a token no binding covers"}
		}
		with[v.start], ends[v.start] = pairs[i].new, v.end
	}
	if len(rr.issued) > 0 && ok2xx && !found {
		return nil, &tokenResponseError{"no token where issued_by says"}
	}
	// A created secret was stored before the client sees the answer
	// (storeFirst): it may never be shown again. What it couldn't store
	// fails the answer here.
	if err := p.checkCreated(rr.issued, stores); err != nil {
		return nil, err
	}

	now := time.Now()
	until := now.Add(lifetime(answerExpiresIn(kind, body), mintedDefault) + mintedGrace)
	for s, ms := range mints {
		p.warnPlain(rr, s.Name)
		for _, m := range ms {
			p.minted.add(m.ph, &mintedToken{real: m.real, secret: s.Name, binding: s.binding(), client: rr.client, until: until}, now)
		}
	}
	starts := make([]int, 0, len(with))
	for st := range with {
		starts = append(starts, st)
	}
	slices.Sort(starts)
	var out bytes.Buffer
	last := 0
	for _, st := range starts {
		out.Write(body[last:st])
		out.WriteString(answerValue(kind, with[st]))
		last = ends[st]
	}
	out.Write(body[last:])
	put([]byte(scrubString(out.String(), pairs)))
	scrubHeader(resp.Header, pairs)
	return pairs, nil
}

// checkCreated fails an answer whose created values (issued_by store:
// stores, for the bindings in issued) weren't all storable: two
// different values for one secret, one no store takes, or a value for
// one of a pair and none for the other (paired). storeFirst stored none
// of those, so a working pair is never half replaced.
func (p *Proxy) checkCreated(issued []*Secret, stores map[*Secret][]string) error {
	for _, s := range issued { // config order: a refusal names the same secret every time
		vs := stores[s]
		switch {
		case s.minting() || len(vs) == 0:
			continue
		case len(vs) > 1:
			p.log.Error("a response carried two different new values for one secret; neither stored", "secret", s.Name)
			return &tokenResponseError{"two different new values for " + s.Name}
		case unstorable(vs[0]) != "":
			why := unstorable(vs[0])
			p.log.Error("a created value can't be stored; neither stored nor passed on, revoke it at the API", "secret", s.Name, "why", why)
			return &tokenResponseError{"the new value for " + s.Name + " " + why}
		}
		for _, o := range issued {
			if len(stores[o]) == 0 && paired(s, o) {
				p.log.Error("an answer created one half of a pair but not the other; nothing stored, revoke it at the API", "secret", s.Name, "missing", o.Name)
				return &tokenResponseError{"a new value for " + s.Name + " but none for " + o.Name + ", its pair; nothing stored"}
			}
		}
	}
	return nil
}

// paired: s and o are stored from one answer together or not at all: a
// SigV4 key id and its secret key, or two XML bindings of one endpoint
// (an AWS query API's answer creates a pair). Both are issued_by store,
// as the endpoint matched (rulesFor).
func paired(s, o *Secret) bool {
	switch {
	case s == o || s.minting() || o.minting():
		return false
	case s.SigV4 != nil && s.SigV4.SecretKey == o.Name, o.SigV4 != nil && o.SigV4.SecretKey == s.Name:
		return true
	}
	a, b := s.IssuedBy, o.IssuedBy
	return a.Answer == answerXML && b.Answer == answerXML && a.URL == b.URL && a.Method == b.Method
}

// echoPairs maps each form a server may write v in back to ph.
func echoPairs(v, ph string) []pair {
	var ps []pair
	for _, f := range echoForms(v) {
		ps = append(ps, pair{f, ph})
	}
	return ps
}

// jsonStr is a string in a JSON document at a declared pointer: the
// bytes [start, end) of its token, quotes included, and its value.
type jsonStr struct {
	path       string
	start, end int
	val        string
	str        bool // false: a number, bool, object or array (val, start, end unset)
}

// jsonStrings walks body, which must be exactly one JSON value, and
// returns every value at one of pointers (each occurrence, duplicate
// keys included): strings with their place, anything but a string or
// null as such (str false). Invalid JSON is an error. Like findJSON, it
// tracks only paths along a declared pointer.
func jsonStrings(body []byte, pointers []string) ([]jsonStr, error) { //nolint:gocognit // a token-by-token JSON walk whose frame stack and next() share one loop's state
	prefixes := map[string]bool{}
	longest := 0
	for _, p := range pointers {
		for i := 1; i <= len(p); i++ {
			if i == len(p) || p[i] == '/' {
				prefixes[p[:i]] = true
			}
		}
		longest = max(longest, len(p))
	}
	type frame struct {
		obj, wantKey, live, curOK bool
		base, cur                 string
		idx                       int
	}
	var stack []frame
	esc := strings.NewReplacer("~", "~0", "/", "~1")
	next := func() {
		if n := len(stack); n > 0 {
			f := &stack[n-1]
			if f.obj {
				f.wantKey = true
			} else if f.idx++; f.live {
				f.cur = f.base + "/" + strconv.Itoa(f.idx)
				f.curOK = prefixes[f.cur]
			}
		}
	}
	var out []jsonStr
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	roots := 0
	for {
		prev := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("not JSON")
		}
		if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].wantKey {
			f := &stack[n-1]
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:n-1]
				next()
				continue
			}
			k, ok := tok.(string)
			if !ok {
				return nil, errors.New("not JSON")
			}
			f.wantKey, f.curOK = false, false
			if f.live && len(k) <= longest {
				f.cur = f.base + "/" + esc.Replace(k)
				f.curOK = prefixes[f.cur]
			}
			continue
		}
		if len(stack) == 0 {
			if roots++; roots > 1 {
				return nil, errors.New("more than one JSON document")
			}
		}
		if d, ok := tok.(json.Delim); ok && (d == ']' || d == '}') {
			stack = stack[:len(stack)-1]
			next()
			continue
		}
		path, tracked := "", len(stack) == 0
		if n := len(stack); n > 0 && stack[n-1].curOK {
			path, tracked = stack[n-1].cur, true
		}
		if tracked && path != "" && slices.Contains(pointers, path) {
			switch t := tok.(type) {
			case string:
				end := int(dec.InputOffset())
				q := bytes.IndexByte(body[prev:end], '"')
				if q < 0 || body[end-1] != '"' {
					return nil, errors.New("not JSON")
				}
				out = append(out, jsonStr{path, prev + q, end, t, true})
			case nil:
			default:
				out = append(out, jsonStr{path: path})
			}
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, frame{obj: true, wantKey: true, live: tracked, base: path})
		case json.Delim('['):
			f := frame{live: tracked, base: path}
			if tracked {
				f.cur = path + "/0"
				f.curOK = prefixes[f.cur]
			}
			stack = append(stack, f)
		default:
			next()
		}
	}
	if len(stack) != 0 || roots != 1 {
		return nil, errors.New("not JSON")
	}
	return out, nil
}

// refreshGrant refuses a request that uses a rotating secret unless it
// is one refresh grant carrying that secret's placeholder as its
// refresh_token, and nothing else that could name another login: the
// response's refresh token is stored as the secret, so a request of
// another grant (a password grant with the placeholder tacked on) must
// not get one stored. One rotating secret per request.
func refreshGrant(swaps []swap, body *reqBody, r *http.Request) error {
	var s *Secret
	for _, sw := range swaps {
		if len(sw.secret.Rotate) == 0 {
			continue
		}
		if s != nil && s != sw.secret {
			return &refusal{"two rotating secrets in one request", "two rotating secrets in one request"}
		}
		s = sw.secret
	}
	if s == nil {
		return nil
	}
	bad := &refusal{s.Name + " goes only as the refresh_token of one refresh grant (grant_type=refresh_token)", s.Name + " used outside a refresh grant"}
	// Names a server might read for these, whatever their case.
	named := func(k string) string {
		for _, n := range []string{"grant_type", "refresh_token"} {
			if strings.EqualFold(k, n) {
				return n
			}
		}
		return ""
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || strings.Contains(r.URL.RawQuery, ";") || body == nil || body.spooled != nil {
		return bad // a grant past bodyMax isn't one
	}
	for k := range q {
		if named(k) != "" {
			return bad
		}
	}
	var fields url.Values
	switch bodyMedia(r.Header.Values("Content-Type")) {
	case "form":
		fields, err = url.ParseQuery(string(body.plain))
	case "json":
		fields, err = jsonMembers(body.plain)
	default:
		return bad
	}
	if err != nil {
		return bad
	}
	var grant, rt []string
	for k, vs := range fields {
		switch named(k) {
		case "grant_type":
			grant = append(grant, vs...)
		case "refresh_token":
			rt = append(rt, vs...)
		}
	}
	if len(grant) != 1 || grant[0] != "refresh_token" || len(rt) != 1 || rt[0] != s.Placeholder {
		return bad
	}
	return nil
}

// jsonMembers reads b, which must be exactly one JSON object, as its
// top-level members: every one, duplicates included (a map would keep
// only the last; a server may read the first), and a value that isn't
// a string as "\x00", which no grant compares equal to (null as "").
func jsonMembers(b []byte) (url.Values, error) {
	errBad := errors.New("not one JSON object")
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errBad
	}
	out := url.Values{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, errBad
		}
		k, _ := t.(string)
		var raw json.RawMessage
		if d.Decode(&raw) != nil {
			return nil, errBad
		}
		var v string
		if json.Unmarshal(raw, &v) != nil {
			v = "\x00" // not a string: never a match
		}
		out[k] = append(out[k], v)
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return nil, errBad
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errBad
	}
	return out, nil
}

// storeFirst stores each stored key's (rr.issued) next value from a 2xx
// answer, when its pointers hold exactly one that can be: strings only,
// an echo of the request left out, nothing it carried inside, unmasked.
// Half a pair (paired) is not stored. The rest of the answer is checked
// after, and may still get 502. It returns the pairs (value ->
// placeholder) of what it stored.
func (p *Proxy) storeFirst(secrets *store.Cache, rr *respRules, ok2xx bool, vals []jsonStr, echo func(string) string, carries func(string) bool) []pair {
	if !ok2xx {
		return nil
	}
	next := map[*Secret]string{}
	for i, s := range rr.issued {
		if v, ok := oneStorable(vals, rr.issued[:i+1], echo, carries); ok {
			next[s] = v
		}
	}
	var pairs []pair
	for _, s := range rr.issued {
		v, ok := next[s]
		if !ok || slices.ContainsFunc(rr.issued, func(o *Secret) bool { _, has := next[o]; return !has && paired(s, o) }) {
			continue // half a pair: neither half (checkCreated fails the answer)
		}
		p.warnPlain(rr, s.Name)
		p.storeIssued(secrets, s.Name, v, slices.Contains(rr.held, s.Name))
		pairs = append(pairs, echoPairs(v, s.Placeholder)...)
	}
	return pairs
}

// oneStorable is the one value storeFirst stores for the last of issued,
// if any: at its pointers, but none an earlier one takes (as the edits
// in rewriteTokens give a value to the first secret that takes it).
func oneStorable(vals []jsonStr, issued []*Secret, echo func(string) string, carries func(string) bool) (string, bool) {
	s := issued[len(issued)-1]
	if s.minting() {
		return "", false
	}
	takes := func(o *Secret, path string) bool { return slices.Contains(o.IssuedBy.JSON, path) }
	var got []string
	for _, v := range vals {
		switch {
		case !takes(s, v.path) || slices.ContainsFunc(issued[:len(issued)-1], func(o *Secret) bool { return takes(o, v.path) }):
		case !v.str || v.val != "" && carries(v.val):
			return "", false
		case v.val != "" && echo(v.val) == "" && !slices.Contains(got, v.val):
			got = append(got, v.val)
		}
	}
	if len(got) != 1 || unstorable(got[0]) != "" {
		return "", false
	}
	return got[0], true
}

// unstorable says why a created value can't be stored ("": it can): a
// placeholder or a mask is no key, and every store takes printable ASCII.
func unstorable(v string) string {
	switch {
	case strings.Contains(v, "proxymanaged"):
		return "is a placeholder"
	case strings.Contains(v, "***") || strings.ContainsAny(v, "•…"):
		return "looks masked"
	case len(v) > 4096 || strings.ContainsFunc(v, func(r rune) bool { return r < 0x21 || r > 0x7e }):
		return "isn't up to 4096 printable ASCII characters"
	}
	return ""
}

// storeIssued stores v as name's value (issued_by store), over whatever
// the store holds: a key just created is the newest. Under name's lock,
// as every write of a pending value (tokens_rotate.go), so the store and the
// cache end on the same key; held: the request already holds it (its key
// went to the endpoint). A store that refuses, or a lock it can't get in
// time, keeps it in memory, used and retried.
func (p *Proxy) storeIssued(secrets *store.Cache, name, v string, held bool) {
	ctx, cancel := context.WithTimeout(context.Background(), lockWait)
	defer cancel()
	unlock, err := func() {}, error(nil)
	if !held {
		unlock, err = p.locks.lock(ctx, name)
	}
	p.rot.mu.Lock()
	if p.rot.pending == nil {
		p.rot.pending = map[string]pendingWrite{}
	}
	p.rot.pending[name] = pendingWrite{to: v, force: true}
	p.rot.mu.Unlock()
	if err != nil {
		p.retryRotations()
		return
	}
	defer unlock()
	if p.persist(secrets, name) {
		p.log.Info("created value stored", "secret", name)
		return
	}
	p.retryRotations()
}
