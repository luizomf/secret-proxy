package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/luizomf/secret-proxy/internal/ca"
	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/store"
)

const doctorUsage = `usage: secret-proxy doctor

Checks the config, the CA, the background service, the proxy, this
shell and every secret, one line each. A ❌ line ends with the command
that fixes it; fix the first one and run doctor again. Exit status 0
only when every check passes.

It never prints a value. To spot a real key exported by mistake, it
reads the stored values and compares them with this shell's environment
inside the process, and prints variable names only.`

// ErrDoctorFailed means doctor printed its findings; main only sets the exit
// status.
var ErrDoctorFailed = errors.New("doctor found problems")

// checkTimeout bounds each check_url request doctor sends.
var checkTimeout = 5 * time.Second

// report prints doctor's lines and counts the failures and warnings.
type report struct {
	w     io.Writer
	bad   int
	warns int
	skips bool // this shell skips the proxy: its gaps were warnings
}

func (r *report) ok(f string, a ...any) { fmt.Fprintf(r.w, "✅ "+f+"\n", a...) }

func (r *report) fail(msg, fix string) {
	r.bad++
	fmt.Fprintf(r.w, "❌ %s; fix: %s\n", msg, fix)
}

// warn is worth acting on but may not matter; it doesn't fail doctor.
func (r *report) warn(msg, fix string) {
	r.warns++
	fmt.Fprintf(r.w, "⚠️ %s; fix: %s\n", msg, fix)
}

// skip is a check that couldn't run; it doesn't fail doctor.
func (r *report) skip(f string, a ...any) { fmt.Fprintf(r.w, "➖ "+f+"\n", a...) }

// Doctor runs `secret-proxy doctor`: every check, each failure with the
// command that fixes it.
func Doctor(state, cfgPath string, args []string, e SysEnv) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(e.out, doctorUsage)
		return nil
	} else if err != nil || len(pos) > 0 {
		return cli.UsageError{Cmd: "doctor", Msg: "doctor takes no arguments"}
	}
	r := &report{w: e.out}
	doctor(r, state, cfgPath, e)
	if r.bad > 0 {
		fmt.Fprintf(e.out, "\n%d problem(s). Fix the first ❌ line, then run doctor again.\n", r.bad)
		return ErrDoctorFailed
	}
	if r.skips {
		// Not "All good.": a shell meant to use the proxy and read as
		// skipping it would pass with its gaps as warnings.
		fmt.Fprintf(e.out, "\nNo failures; this shell skips the proxy (%d warnings).\n", r.warns)
		return nil
	}
	fmt.Fprintln(e.out, "\nAll good.")
	return nil
}

func doctor(r *report, state, cfgPath string, e SysEnv) {
	self := selfCmd(state, cfgPath)
	svc := e.service()

	cfg, err := loadConfig(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		r.fail("no config at "+e.tilde(cfgPath), self+" setup")
		return
	} else if err != nil {
		r.fail("config: "+err.Error(), "edit "+shellQuote(e.tilde(cfgPath))+", then run "+self+" doctor")
		return
	}
	r.ok("config %s: %d secret(s), store %s", e.tilde(cfgPath), len(cfg.Secrets), cfg.Store)
	sandboxPolicies(r, cfg, e)
	plaintextChecks(r, cfg)

	caPath, bundle := filepath.Join(state, ca.CertFile), filepath.Join(state, "bundle.pem")
	if files.Exists(caPath) && files.Exists(bundle) {
		r.ok("CA and bundle.pem in %s", e.tilde(state))
		staleCheck(r, caPath, bundle, e)
	} else {
		r.fail("CA or bundle.pem missing in "+e.tilde(state), self+" init")
	}

	name := "systemd user unit secret-proxy"
	if e.goos == "darwin" {
		name = "LaunchAgent " + launchdLabel
	}
	installed := svc.installed()
	noSystemd := e.noSystemd()
	switch {
	case noSystemd && installed:
		r.skip("%s is installed (%s), but this session can't reach systemd (su, sudo -u, a job?): check it from a login session with systemctl --user status secret-proxy", name, e.tilde(svc.path))
	case noSystemd:
		r.skip("no systemd here for this user (not running, not installed, or no user manager in this session): no background service; the proxy runs only while you keep %s serve running", self)
	case !installed:
		r.fail(name+" not installed", installCmd(self))
	case !svc.running():
		r.fail(name+" installed but not running", svc.startCmd())
	default:
		r.ok("%s loaded", name)
	}
	if installed {
		fix := installCmd(self)
		if noSystemd {
			fix = "from a login session: " + fix
		}
		stopTimeoutCheck(r, svc, state, cfgPath, name, fix)
	}

	proxyUp := false
	if err := e.probeProxy(cfg.Listen, state); err != nil {
		r.fail(fmt.Sprintf("proxy on %s: %v", cfg.Listen, err), startFix(state, cfgPath, e))
	} else {
		proxyUp = true
		r.ok("proxy answers on %s", cfg.Listen)
	}

	shellChecks(r, self, state, cfgPath, cfg, e)
	secretChecks(r, self, state, cfgPath, cfg, e, proxyUp)
}

// installCmd is the setup run that installs the service: a non-default
// state needs -service for that (setup alone leaves the service alone).
func installCmd(self string) string {
	if self != "secret-proxy" {
		return self + " setup -service"
	}
	return self + " setup"
}

// findLines is a command that shows where the startup files mention the
// given variables: file:line only, never the line itself, which may hold
// the key (with or without an '=').
func findLines(names ...string) string {
	var e []string
	for _, n := range names {
		e = append(e, "-e "+shellQuote(n))
	}
	return "grep -Hn " + strings.Join(e, " ") + " ~/.zshrc ~/.bashrc ~/.profile 2>/dev/null | cut -d: -f1,2"
}

// errPortTaken: a program that isn't this state's proxy answers on its
// address. portTakenError is one, and says which.
var errPortTaken = errors.New("the port is taken")

type portTakenError string

func (p portTakenError) Error() string   { return string(p) }
func (portTakenError) Is(err error) bool { return err == errPortTaken }

// proxyAnswers is doctor's and setup's probe: the proxy answers a plain
// GET with its own 400 ("secret-proxy: only CONNECT ..."), which tells it
// apart from anything else on that port, and names its CA key, which
// tells this state's proxy from another state's on the same port.
// A port someone else holds is errPortTaken.
func proxyAnswers(addr, state string) error {
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		return errors.New("nothing answers")
	}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New("nothing answers")
	}
	defer resp.Body.Close()
	head := make([]byte, len("secret-proxy:"))
	n, _ := io.ReadFull(resp.Body, head)
	if string(head[:n]) != "secret-proxy:" {
		return portTakenError("something else answers there")
	}
	if b, err := os.ReadFile(filepath.Join(state, ca.CertFile)); err == nil { //nolint:gosec // G304: the state dir's own CA certificate
		if blk, _ := pem.Decode(b); blk != nil {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil && resp.Header.Get(ca.IDHeader) != ca.ID(c.PublicKey) {
				return portTakenError("another secret-proxy answers there (its CA isn't this state's)")
			}
		}
	}
	return nil
}

// shellChecks compares this shell's proxy and CA variables with what
// `env` would export.
func shellChecks(r *report, self, state, cfgPath string, cfg *Config, e SysEnv) {
	env, err := optInEnv(state, cfgPath)
	if err != nil {
		return // the config check already failed
	}
	want := map[string]string{}
	for _, kv := range env {
		want[kv[0]] = kv[1]
	}
	evalFix := `eval "$(` + self + ` env)"  (new shells: ` + self + ` setup -rc adds it to your rc file)`
	if self != "secret-proxy" { // setup -rc opts shells into the default install only
		evalFix = `eval "$(` + self + ` env)"  (new shells: add that line to your rc file)`
	}
	// A shell that skips the proxy on purpose gets warnings: doctor
	// fails only on a shell opted in halfway.
	flag := r.fail
	if shellSkipsProxy(state, cfgPath, e) {
		flag, r.skips = r.warn, true
	}
	var wrong []string
	for _, k := range proxyVars {
		if e.getenv(k) != want[k] {
			wrong = append(wrong, k)
		}
	}
	if len(wrong) == 0 {
		r.ok("this shell sends HTTPS through the proxy (HTTPS_PROXY=%s)", want["HTTPS_PROXY"])
		noProxyCheck(r, self, cfg, e)
	} else {
		flag("this shell isn't opted in: "+strings.Join(wrong, ", ")+" not "+want["HTTPS_PROXY"], evalFix)
	}
	wrong = nil
	for _, k := range caVars {
		if v := e.getenv(k); v != want[k] || !files.Exists(v) {
			wrong = append(wrong, k)
		}
	}
	if len(wrong) == 0 {
		r.ok("this shell trusts the proxy's CA (SSL_CERT_FILE and friends)")
	} else {
		flag("CA variables unset, elsewhere, or missing files: "+strings.Join(wrong, ", "), evalFix)
	}
	pythonCheck(r, e)
	nodeCheck(r, e)
	captureReachCheck(r, self, cfg, e)
}

// proxyVars are the variables that opt a shell into the proxy.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"}

// shellSkipsProxy: the shell holds nothing of env's, so it skips the
// proxy on purpose (a CI job, a shell kept off it, one behind a proxy
// of its own), and what it lacks is a warning, not a failure. It meant
// to opt in, and still fails, when a proxy variable names the proxy
// (however written: by name or address, with or without a scheme or a
// slash), a CA variable names the bundle (through any path), or any
// variable holds a placeholder, whole or inside (Bearer PH, a URL's
// userinfo, Basic base64(user:PH)), as the real-value scan looks for
// values.
func shellSkipsProxy(state, cfgPath string, e SysEnv) bool {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return false
	}
	for _, k := range append([]string{"ALL_PROXY", "all_proxy"}, proxyVars...) {
		if v := e.getenv(k); v != "" && sameProxy(v, cfg.Listen) {
			return false
		}
	}
	bundle, err := os.Stat(filepath.Join(state, "bundle.pem"))
	for _, k := range caVars {
		if v := e.getenv(k); v != "" && err == nil {
			if fi, err := os.Stat(v); err == nil && os.SameFile(fi, bundle) {
				return false
			}
		}
	}
	for _, s := range cfg.Secrets {
		if s.Placeholder == "" {
			continue
		}
		for _, kv := range e.environ {
			if _, v, _ := strings.Cut(kv, "="); strings.Contains(v, s.Placeholder) || b64Holds([]byte(v), s.Placeholder) {
				return false
			}
		}
	}
	return true
}

// sameProxy: the proxy variable v names listen: its host and port, with
// or without a scheme, a trailing path or surrounding spaces. A listen
// address on loopback is named by any spelling of loopback or of the
// unspecified address on its port (localhost and names under it, 127.1,
// 0, 2130706433, [::1], 0.0.0.0), as a client's resolver reads them; one
// on every interface (0.0.0.0, [::], no host) also by an address of one
// of this machine's interfaces or its host name.
func sameProxy(v, listen string) bool {
	v = strings.TrimSpace(v)
	if !strings.Contains(v, "://") {
		v = "http://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return false
	}
	split := func(hp, empty string) (netip.Addr, string, string, bool) {
		h, p, err := net.SplitHostPort(hp)
		if err != nil {
			return netip.Addr{}, "", "", false
		}
		h = hostname.Norm(h)
		switch {
		case h == "":
			h = empty
		case h == "localhost", strings.HasSuffix(h, ".localhost"):
			h = "127.0.0.1"
		}
		a, err := netip.ParseAddr(h)
		if err != nil {
			a, _ = inetAton(h)
		}
		return a.Unmap(), h, p, true
	}
	ga, gh, gp, ok := split(u.Host, "127.0.0.1")
	la, lh, lp, lok := split(listen, "0.0.0.0")
	if !ok || !lok || gp != lp {
		return false
	}
	loopback := ga.IsLoopback() || ga.IsUnspecified()
	switch {
	case la.IsLoopback():
		return loopback
	case la.IsUnspecified():
		return loopback || ga.IsValid() && interfaceIP(ga) || !ga.IsValid() && gh == selfName()
	}
	return ga.IsValid() && ga == la || !ga.IsValid() && gh == lh
}

// selfName is this machine's host name, normalised ("" when unknown).
func selfName() string {
	h, err := osHostname()
	if err != nil {
		return ""
	}
	return hostname.Norm(h)
}

// osHostname is os.Hostname; tests give it another name.
var osHostname = os.Hostname

// inetAton reads an IPv4 address as inet_aton does, which most clients'
// resolvers follow: one to four parts, each decimal, octal (a leading
// 0) or hex (0x), the last filling the bytes left (127.1, 2130706433,
// 0x7f000001, 0177.0.0.1).
func inetAton(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var vals []uint64
	for _, p := range parts {
		base := 10
		switch {
		case len(p) > 1 && (p[:2] == "0x" || p[:2] == "0X"):
			base, p = 16, p[2:]
		case len(p) > 1 && p[0] == '0':
			base, p = 8, p[1:]
		}
		n, err := strconv.ParseUint(p, base, 32)
		if err != nil || p == "" || strings.ContainsAny(p, "+-_") {
			return netip.Addr{}, false
		}
		vals = append(vals, n)
	}
	last := vals[len(vals)-1]
	if last >= 1<<(8*(5-len(vals))) {
		return netip.Addr{}, false
	}
	var ip uint32
	for i, n := range vals[:len(vals)-1] {
		if n > 255 {
			return netip.Addr{}, false
		}
		ip |= uint32(n) << (24 - 8*i)
	}
	ip |= uint32(last) //nolint:gosec // G115: last fits the bytes left, checked above
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ip)
	return netip.AddrFrom4(b), true
}

// noProxyCheck fails when this shell's NO_PROXY or no_proxy sends a
// bound host around the proxy: its clients would send the placeholder
// as-is and get a 401 from the API, with nothing in the proxy's log. `env`
// leaves such entries out, so the shell is older than the binding, or
// something else sets the variable. Host capture still catches a secret
// that isn't explicit_only, if it is on (or doctor can't tell) and takes
// that host (gapFor): a warning then.
func noProxyCheck(r *report, self string, cfg *Config, e SysEnv) {
	bound := proxiedBound(cfg.hostBoundHosts())
	var entries []string
	why := map[string][]string{} // entry -> the secrets bound under it
	for _, p := range directBound(cfg.NoProxy, bound) {
		if s := cfg.boundSecret(p[1]); s != nil && !slices.Contains(why[p[0]], s.Name) {
			if why[p[0]] == nil {
				entries = append(entries, p[0])
			}
			why[p[0]] = append(why[p[0]], s.Name)
		}
	}
	if len(entries) > 0 {
		var left []string
		for _, en := range entries {
			left = append(left, en+" (for "+strings.Join(why[en], ", ")+")")
		}
		r.ok("no_proxy: env leaves out %s, so every host under them goes through the proxy", strings.Join(left, ", "))
	}
	ask := &captureAsk{e: e}
	seen := map[string]bool{}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		for _, p := range directBound(splitNoProxy(e.getenv(k)), bound) {
			if seen[k+p[0]] {
				continue
			}
			seen[k+p[0]] = true
			host := strings.TrimSuffix(p[1], ":443")
			fix := `eval "$(` + self + ` env)", which leaves it out; if it is still there, ` + findLines(k) + ` shows what sets it after that`
			msg := fmt.Sprintf("this shell's %s lists %s, so %s goes around the proxy and its clients send the placeholder as-is", k, p[0], host)
			var catchable, captured, known bool
			if s := cfg.boundSecret(p[1]); s != nil && !s.ExplicitOnly {
				var miss string
				catchable, captured, known, miss = ask.catches(p[1])
				if miss != "" {
					msg += " (host capture won't catch it either: " + miss + ")"
				}
			}
			switch {
			case catchable && captured:
				r.warn(msg+"; host capture is on and catches it, so it works, until capture is off", fix)
			case catchable && !known:
				r.warn(msg+" (unless host capture is on, which catches it)", fix)
			default:
				r.fail(msg, fix)
			}
		}
	}
}

// secretChecks: per secret, a stored value, the placeholder in this
// shell, a passing check_url; then no real value anywhere in the
// environment. Values stay in this function's memory.
func secretChecks(r *report, self, state, cfgPath string, cfg *Config, e SysEnv, proxyUp bool) {
	if len(cfg.Secrets) == 0 {
		r.skip("no secrets yet: %s add NAME", self)
		return
	}
	st, err := e.newStore(cfg.Store)
	if err != nil {
		r.fail("store: "+err.Error(), `set "store" in the config to keychain, keychain-acl, systemd-creds or dir:/path`)
		return
	}
	c := &secretsRun{
		r: r, self: self, state: state, cfgPath: cfgPath, cfg: cfg, e: e, st: st,
		skips:      shellSkipsProxy(state, cfgPath, e),
		proxyUp:    proxyUp,
		values:     map[string]string{},
		unreadable: []string{},
	}
	probes := startProbes(self, state, cfgPath, cfg, e, proxyUp)
	c.outside = keychainOutside(cfg.Store, e)
	for i := range cfg.Secrets {
		s := &cfg.Secrets[i]
		if s.minting() {
			r.ok("%s: issued by %s (nothing stored; placeholders minted per token)", s.Name, s.IssuedBy.URL)
			continue
		}
		c.stored(s)
		c.shell(s)
		c.checkURL(s, probes[i])
	}
	c.envScan()
	gitCredentialCheck(r, cfg, c.values, e)
}

// secretsRun is what secretChecks' per-secret checks share.
type secretsRun struct {
	r                    *report
	self, state, cfgPath string
	cfg                  *Config
	e                    SysEnv
	st                   store.Store
	outside              string // keychainOutside's answer
	skips, proxyUp       bool
	values               map[string]string // name -> real value, for the env scan
	unreadable           []string
}

// probeOutcome is one check_url's answer, for doctor's line; msg "" =
// passed.
type probeOutcome struct{ msg, fix string }

// startProbes runs the check_url requests together, each with a short
// timeout, and waits for them all; a secret not probed gets a nil
// channel.
func startProbes(self, state, cfgPath string, cfg *Config, e SysEnv, proxyUp bool) []chan probeOutcome {
	probes := make([]chan probeOutcome, len(cfg.Secrets))
	var wg sync.WaitGroup
	for i := range cfg.Secrets {
		s := &cfg.Secrets[i]
		if s.CheckURL == "" || !proxyUp || s.SandboxOnly && cfg.granting(s.Name) == nil {
			continue
		}
		probes[i] = make(chan probeOutcome, 1)
		wg.Go(func() {
			res, err := probe(state, cfg, s, checkTimeout)
			set := setFix(self, s)
			var own *access // the proxy's own line, for an answer that looks like its
			if err == nil && res.fromProxy {
				line := probeLine(state, cfg, s, res.id)
				if own = proxyAnswer(line); own == nil && line != nil {
					res.fromProxy = false // its line says it went upstream: the API wrote that body
				}
			}
			switch {
			case err != nil:
				probes[i] <- probeOutcome{fmt.Sprintf("check_url failed: %v", err), "read the proxy's access log: " + self + " log -n 5"}
			case res.ok():
				probes[i] <- probeOutcome{}
			case own != nil:
				probes[i] <- probeOutcome{fmt.Sprintf("check_url got %d from the proxy itself: %s", res.status, own.Reason), proxyFix(own, s, self, cfgPath)}
			case res.fromProxy:
				probes[i] <- probeOutcome{fmt.Sprintf("check_url got %d, apparently from the proxy, with no line in its access log", res.status), noLineHint(state, cfgPath, e)}
			case res.denied():
				probes[i] <- probeOutcome{fmt.Sprintf("check_url got %d%s from the API: the stored value is wrong or revoked", res.status, res.grpcError()), set}
			default:
				probes[i] <- probeOutcome{fmt.Sprintf("check_url got %d%s from the API", res.status, res.grpcError()), "make check_url a cheap request that needs the key, in " + shellQuote(e.tilde(cfgPath))}
			}
		})
	}
	wg.Wait()
	return probes
}

// stored reports s's stored value and keeps it in values for the scans
// that follow.
func (c *secretsRun) stored(s *Secret) {
	r, cfg := c.r, c.cfg
	set := c.self + " set " + s.Name
	v, err := c.st.Get(s.Name)
	switch {
	case s.IssuedBy != nil && (errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrEmpty)):
		r.ok("%s: nothing stored yet; the next %s %s stores the value it returns", s.Name, s.IssuedBy.Method, s.IssuedBy.URL)
	case err == nil && s.ClientCert != "":
		c.values[s.Name] = v
		cert, cerr := s.clientCertificate(v)
		switch {
		case cerr != nil:
			r.fail(cerr.Error(), set+" < KEY_FILE (the key that belongs to "+s.ClientCert+")")
		case time.Now().After(cert.Leaf.NotAfter):
			r.fail(fmt.Sprintf("%s: its certificate expired on %s", s.Name, cert.Leaf.NotAfter.Format(time.DateOnly)),
				"renew it: replace "+s.ClientCert+", then "+set+" < KEY_FILE if the key changed too")
		case time.Until(cert.Leaf.NotAfter) < 14*24*time.Hour:
			r.warn(fmt.Sprintf("%s: its certificate expires on %s", s.Name, cert.Leaf.NotAfter.Format(time.DateOnly)),
				"renew it: replace "+s.ClientCert+", then "+set+" < KEY_FILE if the key changed too")
		default:
			r.ok("%s: key stored (%s), matching its certificate (valid until %s)", s.Name, cfg.Store, cert.Leaf.NotAfter.Format(time.DateOnly))
		}
	case err == nil && s.JWT != nil:
		c.values[s.Name] = v
		if strings.ContainsAny(v, "\r\n") {
			// The proxy refuses a value that spans lines (a PEM
			// written to the store by hand): set stores it as one.
			r.fail(s.Name+": the stored key spans lines, which the proxy refuses", set+" < KEY_FILE")
		} else if _, alg, kerr := jwtKey(v); kerr != nil {
			r.fail(fmt.Sprintf("%s: the stored key can't sign a JWT: %v", s.Name, kerr), set+" < KEY_FILE")
		} else {
			r.ok("%s: signing key stored (%s), signs %s", s.Name, cfg.Store, alg)
		}
	case err == nil && s.OAuth != nil && s.OAuth.checkCredential(v) != nil:
		r.fail(fmt.Sprintf("%s: the stored credential won't do: %v", s.Name, s.OAuth.checkCredential(v)), set)
	case err == nil:
		c.values[s.Name] = v
		valueStored(r, s, v, cfg.Store, set)
	case errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrEmpty):
		r.fail(s.Name+": no value stored", set)
	case cfg.Store == "systemd-creds":
		r.fail(fmt.Sprintf("%s: can't decrypt its credential file (%v)", s.Name, err), set)
		c.unreadable = append(c.unreadable, s.Name)
	case c.outside != "" && keychainOutsideGUI(r, c.st, c.state, cfg.Store, c.outside, err, s, set, &c.unreadable):
	default:
		r.fail(fmt.Sprintf("%s: can't read the store: %v", s.Name, err), unreadableFix(cfg.Store, c.outside, c.self, set, s.Name))
		c.unreadable = append(c.unreadable, s.Name)
	}
}

// shell reports what this shell holds for s: its placeholder, nothing,
// or something else (the real value among them).
func (c *secretsRun) shell(s *Secret) {
	r, cfg, e, self := c.r, c.cfg, c.e, c.self
	evalFix := `eval "$(` + self + ` env)"`
	switch got, stored := e.getenv(s.Name), c.values[s.Name]; {
	case s.ClientCert != "" && got == "" && !s.SandboxOnly && s.Placeholder == "":
		r.ok("%s: client certificate; the proxy presents it, shells hold nothing", s.Name)
	case s.ClientCert != "" && got == "" && !s.SandboxOnly:
		r.ok("%s: client certificate; the proxy presents it (this shell lacks its placeholder, needed only to pick it among several: %s)", s.Name, evalFix)
	case s.Database != nil && got == "" && !s.SandboxOnly:
		where := "only through granted sandboxes' relay sockets (no listen)"
		if s.Database.Listen != "" {
			where = "through the relay at " + s.Database.Listen
		}
		r.ok("%s: %s password; clients log in %s, shells hold nothing", s.Name, s.Database.Protocol, where)
	case s.SandboxOnly:
		// Host shells don't get it; the environment scan below still
		// looks for its real value.
		switch users := cfg.grantedTo(s.Name); {
		case got == s.Placeholder && got != "":
			r.warn(s.Name+": sandbox-only, but this shell still holds its placeholder (from before); programs here send it upstream as-is",
				"open a new terminal, or: unset "+s.Name)
		case len(users) > 0 && s.ClientCert != "":
			r.ok("%s: client certificate, sandbox-only (%s); the proxy presents it, shells hold nothing", s.Name, strings.Join(users, ", "))
		case len(users) > 0:
			r.ok("%s: sandbox-only (%s); host shells don't get its placeholder", s.Name, strings.Join(users, ", "))
		default:
			r.warn(s.Name+": sandbox-only, but no sandbox lists it, so nothing can use it",
				"list it in a sandbox's \"secrets\" in "+shellQuote(e.tilde(c.cfgPath))+", or remove it: "+self+" remove "+s.Name)
		}
	case got == s.Placeholder:
		r.ok("%s: this shell holds its placeholder", s.Name)
	case got == "" && c.skips:
		r.warn(s.Name+": not set in this shell, which skips the proxy", evalFix)
	case got == "":
		r.fail(s.Name+": not set in this shell", evalFix)
	case stored != "" && strings.Contains(got, stored):
		r.fail(s.Name+": this shell holds the REAL value", "delete its export from your shell startup files ("+findLines(s.Name)+"), then open a new terminal")
	default:
		r.fail(s.Name+": this shell holds something other than its placeholder", findLines(s.Name)+" shows what sets it; then "+evalFix)
	}
}

// checkURL reports s's check_url answer (nil: not tried).
func (c *secretsRun) checkURL(s *Secret, answer chan probeOutcome) {
	switch {
	case s.CheckURL == "":
	case answer == nil && !c.proxyUp:
		c.r.skip("%s: check_url not tried (the proxy isn't answering)", s.Name)
	case answer == nil: // sandbox-only with no sandbox: warned above
	default:
		if o := <-answer; o.msg == "" {
			via := "the proxy"
			if sb := c.cfg.granting(s.Name); s.SandboxOnly && sb != nil {
				via = "sandbox " + sb.Name + "'s socket"
			}
			c.r.ok("%s: check_url answered 2xx through %s", s.Name, via)
		} else {
			c.r.fail(s.Name+": "+o.msg, o.fix)
		}
	}
}

// envScan looks for a real value anywhere in the environment and
// reports names only.
func (c *secretsRun) envScan() {
	var hits, grep []string
	for _, s := range c.cfg.Secrets {
		v := c.values[s.Name]
		if v == "" {
			continue
		}
		for _, kv := range c.e.environ {
			k, val, _ := strings.Cut(kv, "=")
			if val == v || len(v) >= 8 && strings.Contains(val, v) {
				hits = append(hits, k+" (holds "+s.Name+")")
				grep = append(grep, k)
			}
		}
	}
	switch {
	case len(hits) > 0:
		c.r.fail("real secret values in this shell's environment: "+strings.Join(hits, ", "),
			"delete those exports from your shell startup files ("+findLines(grep...)+"), then open a new terminal")
	case len(c.values) == 0:
		c.r.skip("real values in the environment: none readable here to compare")
	case len(c.unreadable) > 0:
		c.r.skip("real values in the environment: none of the readable ones; %s not compared (unreadable here)", strings.Join(c.unreadable, ", "))
	default:
		c.r.ok("no real value in this shell's environment")
	}
}

// valueStored reports a stored value that needs no other check, or, for
// a TOTP secret, whether its seed decodes (never a code).
func valueStored(r *report, s *Secret, v, storeName, set string) {
	if s.TOTP == nil {
		r.ok("%s: value stored (%s)", s.Name, storeName)
		return
	}
	if _, err := totpSeed(v); err != nil {
		r.fail(fmt.Sprintf("%s: the stored TOTP seed is %v", s.Name, err), set+" (the seed or the otpauth:// URI)")
		return
	}
	if !strings.HasPrefix(v, totpStoredPrefix) {
		// Stored before the mark: without its totp block it would go out
		// as an ordinary value.
		r.warn(s.Name+": the TOTP seed is stored without its totp: mark, so a binding that lost its \"totp\" block would send it", set+" (the seed or the otpauth:// URI) stores it marked")
		return
	}
	r.ok("%s: TOTP seed stored (%s), codes %s", s.Name, storeName, s.TOTP)
}

// gitCredentialCheck asks git's credential helpers (osxkeychain, store,
// libsecret, gh...) what they would hand out for each bound host: a real
// value there is a second home for a key the proxy should be the only
// home of, and anything running as this user can print it (`git
// credential fill`) with no prompt. It prints hosts and secret
// names, never a value.
func gitCredentialCheck(r *report, cfg *Config, values map[string]string, e SysEnv) {
	if e.gitCredential == nil {
		return
	}
	hosts := gitCredentialHosts(cfg)
	if len(hosts) == 0 {
		return
	}
	bad, asked := false, 0
	for _, h := range hosts {
		user, pass, err := e.gitCredential(h)
		if errors.Is(err, exec.ErrNotFound) {
			r.skip("git's credential helpers: not asked (no git here)")
			return
		}
		if err != nil {
			// A helper that hangs (a Keychain or keyring dialog) would
			// hang on every host: one wait is enough.
			r.skip("git's credential helpers: not asked past %s (%v)", h, err)
			break
		}
		asked++
		if user == "" && pass == "" {
			continue
		}
		fix := `printf 'protocol=https\nhost=` + h + `\n\n' | git credential reject (erases it from git's helpers; if it still answers, ` +
			"`git config --show-origin --get-all credential.helper` names the helper, e.g. gh's, to point at the placeholder)"
		holder := ""
		for _, s := range cfg.Secrets {
			if v := values[s.Name]; v != "" && (user == v || pass == v || len(v) >= 8 && (strings.Contains(user, v) || strings.Contains(pass, v))) {
				holder = s.Name
				break
			}
		}
		switch {
		case holder != "":
			r.fail("git's credential helpers hand out the REAL value of "+holder+" for https://"+h, fix)
			bad = true
		case pass == "":
			// A username alone (credential.username, or a token as the
			// username): only a stored real value counts, above.
		case strings.Contains(pass, placeholderMark),
			strings.Contains(user, placeholderMark) && pass == "x-oauth-basic": //nolint:gosec // G101: <p>:x-oauth-basic, gh's fixed password beside a token as the username
		default:
			r.fail("git's credential helpers hand out a credential for https://"+h+" that isn't a placeholder (a live one is a copy of a secret outside the proxy)", fix)
			bad = true
		}
	}
	switch {
	case bad || asked == 0:
	case e.goos == "darwin" && e.overSSH():
		// osxkeychain answers nothing while the login Keychain is locked,
		// as it is over SSH: nothing found can't count as nothing stored.
		r.skip("git's credential helpers: nothing but placeholders for %d bound host(s), but over SSH the Keychain may be locked; run doctor from the GUI session to be sure", asked)
	default:
		r.ok("git's credential helpers answer nothing but placeholders for %d bound host(s)", asked)
	}
}

// gitCredentialHosts are the hosts gitCredentialCheck asks about: every
// stored secret's, lowercased, without :443, once each; a wildcard can't
// be asked.
func gitCredentialHosts(cfg *Config) []string {
	var hosts []string
	seen := map[string]bool{}
	for _, s := range cfg.Secrets {
		if s.minting() {
			continue
		}
		for _, h := range s.Hosts {
			h = strings.TrimSuffix(strings.ToLower(h), ":443")
			if strings.Contains(h, "*") || seen[h] {
				continue
			}
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	return hosts
}

// gitCredentialTimeout bounds each `git credential fill` doctor runs.
var gitCredentialTimeout = 5 * time.Second

// gitCredentialFill returns what `git credential fill` answers for
// https://host, or "" when the helpers have nothing. It never asks on a
// terminal or through askpass: git gives up instead, which reads as
// nothing stored. So does a username a helper gives without a password
// (git asks for the rest), and a helper that fails. A helper's own
// dialog (a Keychain or keyring unlock) only the timeout bounds. It runs
// from / so no repository's config applies.
// exec.ErrNotFound: no git.
func gitCredentialFill(host string) (user, pass string, err error) {
	git, err := exec.LookPath("git")
	if err != nil {
		return "", "", exec.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), gitCredentialTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, git, "-c", "core.askPass=", "-c", "credential.interactive=false", "credential", "fill") //nolint:gosec // G204: git from PATH, with fixed arguments
	cmd.Stdin = strings.NewReader("protocol=https\nhost=" + host + "\n\n")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=", "GCM_INTERACTIVE=never")
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return "", "", fmt.Errorf("no answer in %v", gitCredentialTimeout)
	}
	if err != nil {
		return "", "", nil // git gave up rather than ask: nothing stored
	}
	for l := range strings.Lines(string(out)) {
		k, v, _ := strings.Cut(strings.TrimRight(l, "\r\n"), "=")
		switch k {
		case "username":
			user = v
		case "password":
			pass = v
		}
	}
	return user, pass, nil
}

// sandboxPolicies prints each sandbox's effective policy, one line: what
// the proxy enforces after its profile and list files are read. It warns
// about a list file others may write (they'd change the policy) and a
// deny that takes a granted secret's host away.
func sandboxPolicies(r *report, cfg *Config, e SysEnv) {
	brokenLists(r, cfg)
	for i := range cfg.Sandboxes {
		sb := &cfg.Sandboxes[i]
		if sb.listErr != nil {
			continue // brokenLists
		}
		var parts []string
		if sb.Profile != "" {
			parts = append(parts, "profile "+sb.Profile)
		}
		for _, l := range []struct {
			name string
			list []string
		}{{"allow", sb.pol.allow}, {"deny", sb.pol.deny}, {"internal", sb.pol.internal}, {"raw", sb.pol.raw}} {
			parts = append(parts, l.name+" "+shortList(l.list))
		}
		var grants []string
		for _, g := range sb.Secrets {
			v, name := grantParts(g)
			if s := cfg.secret(name); s != nil {
				label := v
				if v != name {
					label = v + "=" + name
				}
				hosts := s.Hosts
				if s.isMail() {
					hosts = s.mailRelayHosts()
				}
				grants = append(grants, label+" ("+strings.Join(hosts, ", ")+")")
			}
		}
		parts = append(parts, "secrets "+shortList(grants))
		r.ok("sandbox %s: %s", sb.Name, strings.Join(parts, "; "))
		floorAllowCheck(r, sb)

		for _, f := range sb.pol.files {
			if fi, err := os.Stat(f); err == nil && fi.Mode().Perm()&0o022 != 0 {
				r.warn("sandbox "+sb.Name+": list file "+e.tilde(f)+" is writable by group or others, who could change what it reaches",
					"chmod go-w "+shellQuote(e.tilde(f))+", and keep it out of any folder a sandbox can write")
			}
		}
		deniedGrants(r, cfg, sb)
	}
}

// brokenLists reports the profiles and sandboxes with a broken list file,
// naming the file and line, never the line: a sandbox is ❌ (a proxy
// started now refuses all its traffic), an unused profile ⚠️.
func brokenLists(r *report, cfg *Config) {
	for _, pr := range cfg.Profiles {
		if pr.listErr != nil && !cfg.profileUsed(pr.Name) { // a used one: its sandboxes' ❌ say it
			r.warn("profile "+pr.Name+": "+pr.listErr.Error()+"; a sandbox that uses it would have its traffic refused",
				"fix that line (or restore the file), or take the profile out of the config")
		}
	}
	for _, sb := range cfg.Sandboxes {
		if sb.listErr != nil {
			r.fail("sandbox "+sb.Name+": "+sb.listErr.Error()+"; a proxy started with it refuses all this sandbox's traffic (a running one keeps its last good policy)",
				"fix that line (or restore the file); the proxy applies the fix within 2 s")
		}
	}
}

// deniedGrants warns about a deny that takes a granted secret's host away.
func deniedGrants(r *report, cfg *Config, sb *Sandbox) {
	for _, g := range sb.Secrets {
		_, name := grantParts(g)
		s := cfg.secret(name)
		if s == nil {
			continue
		}
		for _, h := range s.Hosts {
			hh, hp, _ := net.SplitHostPort(h)
			if !strings.HasPrefix(hh, "*.") && sb.denies(hh, hp) {
				r.warn("sandbox "+sb.Name+": its deny list refuses "+h+", a host of granted secret "+name,
					"take "+h+" out of the deny list, or the grant out of the sandbox")
			}
		}
	}
}

// floorAllowCheck warns about each allow entry of sb that is an address
// on the floor (internalAddr) its internal list doesn't name: the floor
// comes first, so that entry never lets the sandbox through. An internal
// entry allows it as well, so the fix is to move it there.
func floorAllowCheck(r *report, sb *Sandbox) {
	for _, p := range sb.pol.allow {
		h, port, err := net.SplitHostPort(p)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(h); err == nil && internalAddr(a) && !sb.internalOK(h, port) {
			r.warn("sandbox "+sb.Name+": allow entry "+p+" is an internal address, which the address floor never dials from a sandbox, whatever allow says",
				"move it to the sandbox's \"internal\" list, which allows it too")
		}
	}
}

// shortList is a list for one doctor line: "-" when empty, the first
// eight entries and a count past them.
func shortList(l []string) string {
	const most = 8
	switch {
	case len(l) == 0:
		return "-"
	case len(l) > most:
		return strings.Join(l[:most], ", ") + fmt.Sprintf(" (+%d more)", len(l)-most)
	}
	return strings.Join(l, ", ")
}

// minStopTimeout is the least stop timeout doctor asks a service unit
// for: all that Close may wait, which is stopWait for requests in flight
// (a token renewal among them), flushWait for a last write of a rotated
// value and heldWait for the access log's held lines. The units setup
// writes give 45 s; a LaunchAgent installed before that allowance gets
// launchd's own default, which is shorter.
var minStopTimeout = stopWait + flushWait + heldWait

// stopTimeoutCheck warns when the installed unit, if it runs this state,
// stops the proxy sooner than minStopTimeout.
func stopTimeoutCheck(r *report, svc service, state, cfgPath, name, fix string) {
	if !svc.serves(state, cfgPath) {
		return // another state's unit: that state's doctor speaks for it
	}
	d, set, from, err := stopTimeout(svc)
	if from != svc.path {
		// setup rewrites only the unit itself: the drop-in would still win.
		fix = "edit " + svc.e.tilde(from) + " (TimeoutStopSec=45), then systemctl --user daemon-reload"
		if svc.e.noSystemd() {
			fix = "from a login session: " + fix
		}
	}
	need := fmt.Sprintf("it needs %d s, or a stop may kill the proxy while it stores a rotated token", int(math.Ceil(minStopTimeout.Seconds())))
	switch {
	case err != nil:
		r.warn(fmt.Sprintf("%s: can't read its stop timeout (%v); %s", name, err, need), fix)
	case !set && svc.e.goos == "darwin":
		r.warn(fmt.Sprintf("%s sets no ExitTimeOut, so launchd's shorter default applies; %s", name, need), fix)
	case set && d < minStopTimeout:
		r.warn(fmt.Sprintf("%s gives a stop %s; %s", name, d, need), fix)
	}
	// systemd's own default (90 s; 45 s on some distributions) is enough.
}

var plistExitTimeOut = regexp.MustCompile(`<key>ExitTimeOut</key>\s*<integer>(\d+)</integer>`)

// stopTimeout reads the stop timeout svc's unit sets (set false: none,
// so the service manager's default applies) and the file that sets it:
// a LaunchAgent's ExitTimeOut, or a systemd unit's last TimeoutStopSec
// or TimeoutSec, its drop-ins next to it included (an empty one is
// skipped). 0 is no limit in both.
func stopTimeout(svc service) (d time.Duration, set bool, from string, err error) {
	from = svc.path
	b, err := os.ReadFile(svc.path)
	if err != nil {
		return 0, false, from, err
	}
	if svc.e.goos == "darwin" {
		if bytes.HasPrefix(b, []byte("bplist")) {
			return 0, false, from, errors.New("a binary plist")
		}
		m := plistExitTimeOut.FindSubmatch(b)
		if m == nil {
			return 0, false, from, nil
		}
		n, err := strconv.Atoi(string(m[1]))
		if err != nil {
			return 0, false, from, err
		}
		if n == 0 {
			return noLimit, true, from, nil
		}
		return time.Duration(n) * time.Second, true, from, nil
	}
	files := []string{svc.path}
	dropins, _ := filepath.Glob(svc.path + ".d/*.conf") // sorted, as systemd reads them
	files = append(files, dropins...)
	var v string
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the installed unit file and its drop-ins
		if err != nil {
			continue
		}
		for l := range strings.SplitSeq(string(b), "\n") {
			k, val, ok := strings.Cut(l, "=")
			if k, val = strings.TrimSpace(k), strings.TrimSpace(val); ok && val != "" && (k == "TimeoutStopSec" || k == "TimeoutSec") {
				v, set, from = val, true, f
			}
		}
	}
	if !set {
		return 0, false, from, nil
	}
	d, ok := systemdSpan(v)
	if !ok {
		return 0, true, from, fmt.Errorf("%q", v)
	}
	return d, true, from, nil
}

// noLimit is a stop timeout of 0 or infinity: the manager waits.
const noLimit = time.Duration(1<<63 - 1)

// systemdSpan reads a systemd time span ("45", "45s", "1min 30s",
// "1min30s", "infinity"; 0 is no limit).
func systemdSpan(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "infinity" {
		return noLimit, true
	}
	day := 24 * time.Hour
	units := map[string]time.Duration{
		"": time.Second, "s": time.Second, "sec": time.Second, "second": time.Second, "seconds": time.Second,
		"us": time.Microsecond, "usec": time.Microsecond, "ms": time.Millisecond, "msec": time.Millisecond,
		"m": time.Minute, "min": time.Minute, "minute": time.Minute, "minutes": time.Minute,
		"h": time.Hour, "hr": time.Hour, "hour": time.Hour, "hours": time.Hour, "d": day, "day": day, "days": day,
		"w": 7 * day, "week": 7 * day, "weeks": 7 * day, "M": 30*day + 10*time.Hour + 30*time.Minute, "month": 30*day + 10*time.Hour + 30*time.Minute,
		"months": 30*day + 10*time.Hour + 30*time.Minute, "y": 365*day + 6*time.Hour, "year": 365*day + 6*time.Hour, "years": 365*day + 6*time.Hour,
	}
	// Number-unit pairs, spaces optional.
	m := systemdSpanPart.FindAllStringSubmatch(v, -1)
	if m == nil || strings.TrimSpace(systemdSpanPart.ReplaceAllString(v, "")) != "" {
		return 0, false
	}
	var total time.Duration
	for _, p := range m {
		n, err := strconv.ParseFloat(p[1], 64)
		u, known := units[p[2]]
		if err != nil || !known {
			return 0, false
		}
		total += time.Duration(n * float64(u))
	}
	if total == 0 {
		return noLimit, true
	}
	return total, true
}

var systemdSpanPart = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*([a-zA-Z]*)`)

// pythonCheck warns when the shell's python3 is linked to LibreSSL, as
// macOS's own /usr/bin/python3 is: LibreSSL never reads SSL_CERT_FILE or
// SSL_CERT_DIR, so that Python's default ssl context (urllib, http.client)
// trusts only the system roots and refuses the proxy's certificate,
// opted in or not. A warning, not a failure: requests and httpx pass
// REQUESTS_CA_BUNDLE or SSL_CERT_FILE as cafile themselves, and work.
func pythonCheck(r *report, e SysEnv) {
	if e.pythonSSL == nil {
		return
	}
	py, lib := e.pythonSSL()
	if !strings.HasPrefix(lib, "LibreSSL") {
		return
	}
	r.warn(e.tilde(py)+" uses "+lib+", which ignores SSL_CERT_FILE: its urllib refuses the proxy's certificate (requests and httpx work: they pass REQUESTS_CA_BUNDLE or SSL_CERT_FILE themselves)",
		`put a python3 on OpenSSL ahead of it on PATH (Homebrew, uv, python.org), or pass ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])`)
}

// nodeHonorsEnvProxy reports whether a `node --version` (v22.21.0) is one
// whose fetch honors NODE_USE_ENV_PROXY: 22.21 and later 22.x, 24 and up.
func nodeHonorsEnvProxy(version string) bool {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major >= 24 || major == 22 && minor >= 21
}

// nodeCheck warns when the shell's node is one whose built-in fetch ignores
// HTTPS_PROXY (before 22.21, and 23.x), even with the NODE_USE_ENV_PROXY=1
// that env sets: its requests skip the proxy and go out with the
// placeholder (a 401, no leak), while `check` still says 200 since it goes
// through the proxy itself. A warning: other clients of that node (undici
// with a ProxyAgent, axios, got) may still work.
func nodeCheck(r *report, e SysEnv) {
	if e.nodeVersion == nil {
		return
	}
	path, v := e.nodeVersion()
	if v == "" || nodeHonorsEnvProxy(v) {
		return
	}
	// Host capture on Linux routes even a node that ignores HTTPS_PROXY.
	var captured, known bool
	if e.goos == "linux" && e.hostCaptured != nil {
		captured, known = e.hostCaptured(e.uid)
	}
	if captured {
		return
	}
	msg := e.tilde(path) + " is Node " + strings.TrimPrefix(v, "v") + ", whose built-in fetch ignores HTTPS_PROXY even with NODE_USE_ENV_PROXY=1: its requests skip the proxy and go out with the placeholder (a 401)"
	fix := "install Node 24+ (or 22.21+ on the 22 line) ahead of it on PATH: `brew install node` (`brew upgrade node` if this one is Homebrew's) or `nvm install 24 && nvm alias default 24`"
	if e.goos == "linux" {
		fix += "; or turn on host capture: sudo secret-proxy capture on"
		if !known {
			msg += " (unless host capture is on, which catches it)"
		}
	}
	r.warn(msg, fix)
}

// nodeVersion is the node on PATH and its version ("v22.21.0"); "" for
// either when there is none or it can't tell.
func nodeVersion() (path, version string) {
	path, err := exec.LookPath("node")
	if err != nil {
		return "", ""
	}
	return path, nodeVersionOf(path)
}

// nodeVersionRE is the only answer nodeVersionOf takes from node: a plain
// version, nothing doctor could print that node made up.
var nodeVersionRE = regexp.MustCompile(`^v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)

// nodeVersionOf is `node --version` of the node at path, or "" when it
// doesn't answer a version in time. Same bounds as pythonSSLOf: no
// placeholders in its environment.
func nodeVersionOf(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), pythonTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	// Only what a version manager's shim needs: no placeholders.
	for _, kv := range os.Environ() {
		for _, pre := range []string{"NODENV_", "ASDF_", "MISE_", "NVM_"} {
			if strings.HasPrefix(kv, pre) {
				cmd.Env = append(cmd.Env, kv)
			}
		}
	}
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(out), "\n")
	if line = strings.TrimSpace(line); !nodeVersionRE.MatchString(line) {
		return ""
	}
	return line
}

// pythonSSL is the python3 on PATH and the TLS library its ssl module
// names (pythonSSLOf); "" for either when there is none or it can't tell.
func pythonSSL() (py, lib string) {
	py, err := exec.LookPath("python3")
	if err != nil {
		return "", ""
	}
	return py, pythonSSLOf(py)
}

// pythonTimeout bounds pythonSSLOf's run of python3 (tests shorten it).
var pythonTimeout = 5 * time.Second

// tlsVersion is the only answer pythonSSLOf takes from python3: a library
// name and version, nothing doctor could print that python3 made up (a
// forged line, a value from the environment, terminal escapes).
var tlsVersion = regexp.MustCompile(`^(LibreSSL [0-9]+(\.[0-9]+)*|OpenSSL [0-9][0-9A-Za-z.\- ]{0,40})$`)

// pythonSSLOf is ssl.OPENSSL_VERSION of the Python at py ("LibreSSL 2.8.3",
// "OpenSSL 3.5.1 1 Jul 2025"), or "" when it doesn't answer that in time.
func pythonSSLOf(py string) string {
	ctx, cancel := context.WithTimeout(context.Background(), pythonTimeout)
	defer cancel()
	// Without the Command Line Tools, macOS's /usr/bin/python3 is a stub
	// that opens a dialog offering to install them.
	if target, err := filepath.EvalSymlinks(py); err == nil && target == "/usr/bin/python3" && runtime.GOOS == "darwin" &&
		exec.CommandContext(ctx, "xcode-select", "-p").Run() != nil {
		return ""
	}
	// -I -S: no user site, no sitecustomize, no .pth code. Only what a
	// version manager's shim needs from the environment, no placeholders.
	cmd := exec.CommandContext(ctx, py, "-I", "-S", "-c", "import ssl; print(ssl.OPENSSL_VERSION)")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PYENV") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.WaitDelay = time.Second // don't wait on a child that holds the pipe
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(string(out), "\n")
	if line = strings.TrimSpace(line); !tlsVersion.MatchString(line) {
		return ""
	}
	return line
}
