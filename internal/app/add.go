package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/files"
	"github.com/luizomf/secret-proxy/internal/hostname"
	"github.com/luizomf/secret-proxy/internal/store"
)

const addUsage = `usage: secret-proxy add [flags] NAME

Adds an API key. It travels in a request header unless flags say where
else it goes. On a terminal it asks for the hosts, the header and a check
URL; otherwise give them as flags.
The value is read without echo, or from stdin (pbpaste | secret-proxy add
...): never as an argument. It stores the value, writes NAME into the
config with a generated placeholder and prints what's left to do.

  -host HOST     where the key may go: api.example.com, *.example.com,
                 api.example.com:8443 (repeat, or comma-separated)
  -host-literal HOST  a host -host refuses as shaped like a key: one
                 whose name holds an account id, like R2's
                 ACCOUNT_ID.r2.cloudflarestorage.com, or a dotless LAN
                 name, like gitea or nas-01:8443. Taken as given, whatever
                 its shape, never looked up or printed back; sandboxes can
                 read bound hosts (the CA's name constraints), so one
                 shaped like a key gets a loud warning
  -header NAME   header that carries it (default Authorization, unless a
                 flag below says where it goes)
  -query NAME    query parameter that carries it (?NAME=<placeholder>)
  -path T        path template: one segment holds {}, * is any segment,
                 a last ** any rest (/bot{}/**)
  -json P        JSON pointer into a JSON body (/client_secret)
  -json-base64 P JSON pointer to a string that is the placeholder in
                 base64 (Kubernetes Secret /data/KEY, Google Secret
                 Manager /payload/data, KMS /Plaintext)
  -form NAME     field of a form-encoded or multipart body (client_secret)
  -cookie NAME   cookie that carries it
  -websocket P   JSON pointer into the first message on a WebSocket
                 (/access_token, for APIs that authenticate after connect)
  -websocket-every  with -websocket: every text message the client sends
                 (an API that authenticates again mid-stream)
  -grpc LOC      a field of one gRPC method's request messages: the
                 method's path, then field numbers down to the value
                 (KMS: /google.cloud.kms.v1.KeyManagementService/Encrypt/2)
  -digest USER   an HTTP Digest password for USER: the client answers the
                 server's challenge with the placeholder as the password
                 (curl --digest -u USER:$NAME), the proxy with the real one
  -client-cert F a client certificate (PEM file) the proxy presents to the
                 hosts (mTLS); the value is its private key, PEM, piped.
                 No other place; its placeholder only picks it, in the
                 Secret-Proxy-Cert header, when several apply to a host
  -server-ca F   with -client-cert: the CA (PEM file) that signs the hosts'
                 certificates, such as a cluster's own; trusted for them
                 only
  -totp          a TOTP seed (an authenticator app's entry): the value is
                 the seed, or the otpauth:// URI its QR code holds, and
                 the placeholder stands for the current code, sent where
                 -form, -json, -header, -query, -path or -cookie says
  -totp-reuse    with -totp: the server takes a code more than once in
                 its period, so requests share it (otherwise each code
                 goes out once, and a request waits for the next period)
  -sigv4 NAME    an AWS SigV4 key (S3, R2, MinIO, Bedrock): NAME (the
                 add's own) holds the access key id, this NAME the secret
                 access key, which signs and never travels. Two values:
                 two prompts, or two lines piped (key id, then secret)
  -region R      with -sigv4: sign only for region R (us-east-1)
  -service S     with -sigv4: sign only for service S (s3)
  -assume-role A with -sigv4: the key is long-term, used only to assume
                 role ARN A; temporary credentials from STS sign, renewed
                 by the proxy (a client sends no session token)
  -sts URL       with -assume-role: STS's endpoint (default
                 https://sts.amazonaws.com/)
  -scope T       swap only on requests whose path matches T (/oauth/token,
                 /v1/**); repeats
                 (each of these repeats; the placeholder is swapped only
                 as the whole value there)
  -check URL     optional https GET on those hosts for 'secret-proxy check'
                 (signed with the placeholders for -sigv4; a POST or HEAD:
                 check_method in the config)
  -prefix P      start of the key to keep in the placeholder when it isn't
                 a known vendor tag: ends in - or _, 10 chars at most
                 ("" keeps none)
  -replace       overwrite a value already in the store under NAME
  -sandbox-only  for sandboxes only: host shells don't get it, and the
                 host's clients reach its hosts untouched (not intercepted)
  -explicit-only swapped only for programs that use the proxy on purpose
                 (HTTPS_PROXY, a sandbox); host capture leaves its hosts
                 untouched

NAME: capital letters, digits and _ (EXAMPLE_API_KEY). Already in the
config? Use 'secret-proxy set NAME' to change its value.`

// placeholderMark is in every generated placeholder, so one is easy to
// tell from a real key.
const placeholderMark = "proxymanaged"

// addEnv is what `add` talks to: os.Stdin/Stdout/Stderr in real use.
type addEnv struct {
	in        *bufio.Reader
	tty       bool
	echo      func(on bool) error
	out, err  io.Writer
	newStore  func(spec string) (store.Store, error)
	mayCreate bool   // a missing config may be created (the default path)
	state     string // state dir whose CA to refresh after writing ("": none)
	// resolve looks a host name up (nil: no lookups, as in tests).
	resolve func(host string) error
}

// Add creates a missing config only when mayCreate (see
// MayCreateConfig): a mistyped path must not start a fresh one.
func Add(state, cfgPath string, mayCreate bool, args []string) error {
	return runAdd(cfgPath, args, addEnv{
		in: bufio.NewReader(os.Stdin), tty: isTerminal(os.Stdin), echo: sttyEcho,
		out: os.Stdout, err: os.Stderr, mayCreate: mayCreate, state: state,
		newStore: func(spec string) (store.Store, error) { return writeStore(state, spec, store.New, os.Stderr) },
		resolve:  lookupHost,
	})
}

// lookupHost resolves host, giving up after a couple of seconds.
func lookupHost(host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, host)
	return err
}

// unresolved returns the hosts among hosts (validated add patterns) that
// the resolver says don't exist: a typo binds the key to a host nothing
// reaches. A lookup that fails otherwise (offline, a timeout) says
// nothing about the name and counts as resolved. Wildcards and addresses
// aren't looked up; the lookups run together.
func unresolved(hosts []string, resolve func(string) error) []string {
	if resolve == nil {
		return nil
	}
	bad := make([]bool, len(hosts))
	var wg sync.WaitGroup
	for i, h := range hosts {
		name := h
		if hh, _, err := net.SplitHostPort(h); err == nil {
			name = hh
		}
		name = hostname.Norm(name)
		if strings.HasPrefix(name, "*.") || net.ParseIP(name) != nil || name == "localhost" {
			continue
		}
		wg.Go(func() {
			var dnsErr *net.DNSError
			bad[i] = errors.As(resolve(name), &dnsErr) && dnsErr.IsNotFound
		})
	}
	wg.Wait()
	var out []string
	for i, h := range hosts {
		if bad[i] {
			out = append(out, h)
		}
	}
	return out
}

// unresolvedWarning goes at the end of add's output, where an agent
// reading the tail sees it.
func unresolvedWarning(w io.Writer, cfgPath, name string, bad []string) {
	if len(bad) == 0 {
		return
	}
	fmt.Fprintf(w, "\nwarning: %s doesn't resolve from here (a typo?). The key is stored and bound to it all the same; "+
		"to fix the host, edit \"hosts\" of %s in %s (the proxy reloads it within 2 seconds)\n",
		strings.Join(bad, ", "), name, shellQuote(cfgPath))
}

// readValue reads one line without echo from a terminal, or all of the
// input otherwise.
func readValue(name string, in *bufio.Reader, tty bool, echo func(bool) error) (string, error) {
	if !tty {
		b, err := readAllValue(in)
		v := strings.TrimRight(string(b), "\r\n")
		if err == nil && v == "" {
			return "", errors.New(`no value on stdin (it was empty): pipe the key into this same command, e.g. printf '%s' "$KEY" | secret-proxy ..., or run it on a terminal to be asked; nothing stored`)
		}
		return v, err
	}
	v, err := readSecretTTY(name, in, echo)
	if err == nil {
		err = leftoverInput(in)
	}
	return v, err
}

// readAllValue reads stdin to its end, refusing past maxValue rather than
// storing a cut value.
func readAllValue(in io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(in, maxValue+1))
	if err == nil && len(b) > maxValue {
		return nil, errValueTooLong
	}
	return b, err
}

// checkValue refuses what can't be a real value. Errors never quote it.
func checkValue(v string, cfg *Config) error {
	switch {
	case v == "":
		return errors.New("empty value; nothing stored")
	case strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return errors.New("value has control characters; nothing stored")
	case strings.Contains(strings.ToLower(v), placeholderMark) || slices.ContainsFunc(cfg.Secrets, func(s Secret) bool { return s.Placeholder == v }):
		return errors.New("that is a placeholder, not the real value; nothing stored")
	case len(v) >= 10 && strings.EqualFold(v[:10], "otpauth://"):
		// A TOTP secret's value reaches here as its seed, never a URI.
		return errors.New("that is an otpauth:// URI, a TOTP seed: add it with `secret-proxy add -totp ...` (or give the secret a \"totp\" block before set), so the proxy sends its codes, not the seed; nothing stored")
	}
	return nil
}

// isEnvName is what `add` accepts as NAME: the usual capitals. A key
// pasted where NAME goes is almost never all capitals, so this also
// keeps one from being echoed back or written to the config.
func isEnvName(s string) bool {
	return isIdentifier(s) && !strings.ContainsFunc(s, func(r rune) bool { return r >= 'a' && r <= 'z' }) && !keyShaped(s)
}

// keyShaped catches an all-capitals key (AWS's AKIA..., say) pasted where
// NAME goes: without '_', 16+ characters or 4+ digits; or any part between
// '_'s that mixes letters with 4+ digits, or runs 16+ characters
// (CANARY_AA11BB22CC33DD44, SK_LIVE_ABCDEFGHIJKLMNOP). Real names have
// words: GH_TOKEN, OPENAI_API_KEY, R2_KEY_2024, CONTEXT7_API_KEY.
func keyShaped(s string) bool {
	if !strings.Contains(s, "_") && (len(s) >= 16 || countDigits(s) >= 4) {
		return true
	}
	for part := range strings.SplitSeq(s, "_") {
		d := countDigits(part)
		if len(part) >= 16 || d >= 4 && d < len(part) {
			return true
		}
	}
	return false
}

func countDigits(s string) int {
	n := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n++
		}
	}
	return n
}

func runAdd(cfgPath string, args []string, e addEnv) error { //nolint:gocognit // add's flags, their combinations, the prompts and the value-before-config write, top to bottom in the order the user meets them
	var hosts []string
	literal := hostMask{} // hosts given with -host-literal
	var header, check string
	var loc Secret // the locations the flags give besides -header
	var prefix *string
	var replace, sandboxOnly, explicitOnly, totp, totpReuse bool
	var sig SigV4
	var stsURL, role string
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.StringVar(&sig.SecretKey, "sigv4", "", "")
	fs.StringVar(&sig.Region, "region", "", "")
	fs.StringVar(&sig.Service, "service", "", "")
	fs.StringVar(&role, "assume-role", "", "")
	fs.StringVar(&stsURL, "sts", "", "")
	fs.StringVar(&loc.ClientCert, "client-cert", "", "")
	fs.StringVar(&loc.ServerCA, "server-ca", "", "")
	fs.Func("digest", "", func(u string) error { loc.Digest = &Digest{Username: u}; return nil })
	fs.BoolVar(&totp, "totp", false, "")
	fs.BoolVar(&totpReuse, "totp-reuse", false, "")
	fs.SetOutput(io.Discard)
	fs.Func("host", "", func(s string) error { hosts = append(hosts, cli.SplitList(s)...); return nil })
	fs.Func("host-literal", "", literal.adder(&hosts))
	fs.StringVar(&header, "header", "", "")
	fs.Func("query", "", func(s string) error { loc.Query = append(loc.Query, s); return nil })
	fs.Func("path", "", func(s string) error { loc.Path = append(loc.Path, s); return nil })
	fs.Func("json", "", func(s string) error { loc.JSON = append(loc.JSON, s); return nil })
	fs.Func("json-base64", "", func(s string) error { loc.JSONBase64 = append(loc.JSONBase64, s); return nil })
	fs.Func("form", "", func(s string) error { loc.Form = append(loc.Form, s); return nil })
	fs.Func("cookie", "", func(s string) error { loc.Cookie = append(loc.Cookie, s); return nil })
	fs.Func("websocket", "", func(s string) error { loc.WebSocket = append(loc.WebSocket, s); return nil })
	fs.BoolVar(&loc.WebSocketEvery, "websocket-every", false, "")
	fs.Func("grpc", "", func(s string) error { loc.GRPC = append(loc.GRPC, s); return nil })
	fs.Func("scope", "", func(s string) error { loc.Scope = append(loc.Scope, s); return nil })
	fs.StringVar(&check, "check", "", "")
	fs.Func("prefix", "", func(s string) error { prefix = &s; return nil })
	fs.BoolVar(&replace, "replace", false, "")
	fs.BoolVar(&sandboxOnly, "sandbox-only", false, "")
	fs.BoolVar(&explicitOnly, "explicit-only", false, "")
	var sf signerFlags
	sf.register(fs)
	pos, err := cli.ParseArgs(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(e.out, addUsage+signerAddUsage)
		return nil
	} else if err != nil {
		return cli.UsageError{Cmd: "add", Msg: "add: " + err.Error()}
	}
	if len(pos) != 1 {
		return cli.UsageError{Cmd: "add", Msg: "add takes exactly one NAME, after the flags or before them; the key is never an argument"}
	}
	name := pos[0]
	if !isEnvName(name) {
		return errors.New("bad NAME: like EXAMPLE_API_KEY (capital letters, digits and _, no leading digit, not shaped like a key; the key itself is never an argument)")
	}
	if reservedNames[name] {
		return errors.New("that NAME is an environment variable the shell or `secret-proxy env` already uses; pick another")
	}

	raw, cfg, orig, err := readConfigForEdit(cfgPath, e.mayCreate)
	if err != nil {
		return err
	}
	if orig == nil {
		fmt.Fprintf(e.err, "creating new config at %s\n", cfgPath)
	}
	sa := signerAddArgs{name: name, check: check, header: header, hosts: hosts, loc: loc, prefixed: prefix != nil, sigv4: sig.SecretKey != "", replace: replace, sandboxOnly: sandboxOnly, explOnly: explicitOnly, totp: totp || totpReuse, literal: literal}
	if err := addSignerOr(cfgPath, raw, orig, cfg, &sf, sa, e); !errors.Is(err, errNotSigner) {
		return err // NAME taken, or a signing secret added (or refused)
	}
	if sig.SecretKey != "" {
		if header != "" || prefix != nil || loc.ClientCert != "" || len(loc.Query)+len(loc.Path)+len(loc.JSON)+len(loc.JSONBase64)+len(loc.Form)+len(loc.Cookie)+len(loc.WebSocket)+len(loc.GRPC) > 0 {
			return errors.New("-sigv4 goes without -header, -query, -path, -json, -json-base64, -form, -cookie, -websocket, -grpc, -client-cert and -prefix: the key id travels in the signature (-scope and -check still apply)")
		}
		switch b := sig.SecretKey; {
		case !isEnvName(b):
			return errors.New("bad -sigv4 NAME: like AWS_SECRET_ACCESS_KEY (capital letters, digits and _)")
		case reservedNames[b] || b == name:
			return errors.New("-sigv4 NAME: another name than the key id's, and not one the shell uses")
		case cfg.secret(b) != nil:
			return fmt.Errorf("%s is already in %s", b, cfgPath)
		}
		if role != "" {
			if stsURL == "" {
				stsURL = "https://sts.amazonaws.com/"
			}
			sig.AssumeRole = &AssumeRole{URL: stsURL, RoleARN: role}
		} else if stsURL != "" {
			return errors.New("-sts goes with -assume-role")
		}
		loc.SigV4 = &sig
	} else if sig.Region != "" || sig.Service != "" || role != "" || stsURL != "" {
		return errors.New("-region, -service, -assume-role and -sts go with -sigv4")
	}
	if loc.Digest != nil {
		if sig.SecretKey != "" || loc.ClientCert != "" || header != "" || prefix != nil || len(loc.Query)+len(loc.Path)+len(loc.JSON)+len(loc.JSONBase64)+len(loc.Form)+len(loc.Cookie)+len(loc.WebSocket)+len(loc.GRPC) > 0 {
			return errors.New("-digest goes alone (-scope and -check still apply): the password only ever answers a Digest challenge, never travels")
		}
		if err := (&Secret{Digest: loc.Digest}).validateDigest(); err != nil {
			return fmt.Errorf("-digest USER: %w", err)
		}
	}
	if err := loc.addTOTPFlags(totp, totpReuse, header != "", prefix != nil || check != ""); err != nil {
		return err
	}
	if loc.ClientCert != "" {
		if header != "" || prefix != nil || len(loc.Query)+len(loc.Path)+len(loc.JSON)+len(loc.JSONBase64)+len(loc.Form)+len(loc.Cookie)+len(loc.WebSocket)+len(loc.GRPC) > 0 {
			return errors.New("-client-cert goes alone: a client certificate has no other place (-scope and -check still apply)")
		}
		// A path given here is the user's, relative to where they are; the
		// config keeps it absolute.
		for _, f := range []*string{&loc.ClientCert, &loc.ServerCA} {
			if *f != "" && !filepath.IsAbs(files.ExpandHome(*f)) {
				if abs, err := filepath.Abs(*f); err == nil {
					*f = abs
				}
			}
		}
		b, err := os.ReadFile(files.ExpandHome(loc.ClientCert))
		if err == nil {
			loc.certChain, err = parseCertChain(b)
		}
		if err != nil {
			return fmt.Errorf("-client-cert: %w", err)
		}
		if loc.ServerCA != "" {
			b, err := os.ReadFile(files.ExpandHome(loc.ServerCA))
			if err == nil {
				_, err = parseCertChain(b)
			}
			if err != nil {
				return fmt.Errorf("-server-ca: %w", err)
			}
		}
		if e.tty {
			return errors.New("a private key spans lines, which a prompt can't take without spilling the rest into the shell: pipe it, `secret-proxy add ... < client.key`; nothing stored")
		}
	} else if loc.ServerCA != "" {
		return errors.New("-server-ca goes with -client-cert")
	}

	interactive := e.tty && len(hosts) == 0
	if interactive {
		fmt.Fprintf(e.err, "Adding %s. The API's docs say where the key goes.\n", name)
		line, err := ask(e, "Host(s) it may be sent to, comma-separated (like api.example.com): ", "", func(s string) error {
			if len(cli.SplitList(s)) == 0 {
				return errors.New("at least one host")
			}
			return checkHosts(cli.SplitList(s), nil)
		})
		if err != nil {
			return err
		}
		hosts = cli.SplitList(line)
		if header == "" && !loc.located() {
			if header, err = ask(e, "Header that carries it [Authorization]: ", "Authorization", checkHeader); err != nil {
				return err
			}
		}
		if check == "" && loc.TOTP == nil {
			if check, err = ask(e, checkPrompt(loc.SigV4 != nil), "", func(s string) error {
				return checkCheckURL(s, hosts)
			}); err != nil {
				return err
			}
		}
	} else if len(hosts) == 0 {
		eg := `printf '%s' "$KEY" | secret-proxy add -host api.example.com ` + name
		switch {
		case loc.SigV4 != nil:
			eg = `printf '%s\n%s\n' "$KEY_ID" "$SECRET_KEY" | secret-proxy add -sigv4 ` + loc.SigV4.SecretKey + ` -host s3.example.com ` + name
		case loc.ClientCert != "":
			eg = `secret-proxy add -client-cert CERT.pem -host api.example.com ` + name + ` < client.key`
		}
		return cli.UsageError{Cmd: "add", Msg: "stdin is not a terminal, so add can't ask: add -host HOST to this same command and pipe the value in, e.g. " + eg}
	}
	if header == "" && !loc.located() {
		header = "Authorization"
	}
	if err := checkHosts(hosts, literal); err != nil {
		return err
	}
	// Looked up only once checkHosts has passed: never a key-shaped
	// string toward DNS, so not a -host-literal host either.
	// They run while the rest is checked and the value read.
	lookups := make(chan []string, 1)
	go func() {
		lookups <- unresolved(slices.DeleteFunc(slices.Clone(hosts), func(h string) bool { return literal[h] }), e.resolve)
	}()
	done := func(err error) error {
		if err == nil {
			unresolvedWarning(e.err, cfgPath, name, <-lookups)
			literal.literalNote(e.err, hosts)
		}
		return err
	}
	if header != "" {
		if err := checkHeader(header); err != nil {
			return err
		}
		loc.Headers = []string{header}
	}
	if err := checkCheckURL(check, hosts); err != nil {
		return err
	}
	for _, h := range literal.shown(hosts) {
		if strings.HasPrefix(h, "*.") {
			fmt.Fprintf(e.err, "note: %s sends the key to every subdomain; prefer exact hosts when the API has few\n", h)
		}
	}
	st, err := e.newStore(cfg.Store)
	if err != nil {
		return err
	}
	if err := mayOverwrite(st, cfg, name, replace, interactive, e); err != nil {
		return err
	}

	if loc.SigV4 != nil {
		return done(addSigV4(cfgPath, raw, orig, cfg, st, Secret{
			Name: name, Hosts: hosts, SigV4: loc.SigV4, Scope: loc.Scope, CheckURL: check,
			SandboxOnly: sandboxOnly, ExplicitOnly: explicitOnly,
		}, e, interactive, replace, literal))
	}
	v, err := readValue(name, e.in, e.tty, e.echo)
	if err != nil {
		return err
	}
	if loc.ClientCert != "" {
		return done(addClientCert(cfgPath, raw, orig, cfg, st, Secret{
			Name: name, Hosts: hosts, ClientCert: loc.ClientCert, ServerCA: loc.ServerCA, Scope: loc.Scope,
			CheckURL: check, SandboxOnly: sandboxOnly, ExplicitOnly: explicitOnly, certChain: loc.certChain,
		}, v, e, literal))
	}
	if v, err = loc.addTOTPValue(v); err != nil {
		return err
	}
	if err := checkValue(v, cfg); err != nil {
		return err
	}
	if loc.Digest == nil && (strings.ContainsFunc(v, unicode.IsSpace) || strings.ContainsAny(v[:1]+v[len(v)-1:], `"'`)) {
		// A Digest password is hashed, never written into a request.
		return errors.New(`value has spaces or quotes: paste only the key, without "Bearer " or quotes; nothing stored. ` +
			"If the value really holds them (a password, say), run this add with a stand-in value, then pipe the real one to " +
			"the set command (set " + name + "), which stores it as given")
	}
	if loc.Digest != nil && strings.TrimSpace(v) != v {
		return errors.New("the password starts or ends with a space; paste it without the surrounding spaces; nothing stored")
	}
	ph, err := addPlaceholder(e, cfg, &loc, name, v, prefix, interactive)
	if err != nil {
		return err
	}
	s := Secret{
		Name: name, Placeholder: ph, Hosts: hosts, Headers: loc.Headers, Query: loc.Query, Path: loc.Path,
		JSON: loc.JSON, JSONBase64: loc.JSONBase64, Form: loc.Form, Cookie: loc.Cookie, WebSocket: loc.WebSocket, GRPC: loc.GRPC, WebSocketEvery: loc.WebSocketEvery, Digest: loc.Digest, TOTP: loc.TOTP, Scope: loc.Scope, CheckURL: check, SandboxOnly: sandboxOnly, ExplicitOnly: explicitOnly,
	}
	out, err := configWithSecret(raw, s, cfgPath)
	if err != nil {
		return err
	}

	// Value first: a config entry without a value would only fail closed,
	// but a stored value without an entry is redone by `add -replace`.
	if err := configUnchanged(cfgPath, orig); err != nil {
		return fmt.Errorf("%w; nothing stored, run add again", err)
	}
	if err := st.Set(name, v); err != nil {
		return err
	}
	if err := writeConfig(cfgPath, orig, out); err != nil {
		return fmt.Errorf("value stored, but the config was not written (%w). Run the same add again with -replace", err)
	}
	refreshCA(e.err, e.state, cfgPath)
	printAdded(e.out, cfgPath, cfg, s, literal)
	return done(nil)
}

// addPlaceholder picks the placeholder for the value v of the secret
// loc describes. A Digest placeholder is never written in place of the
// password, nor a TOTP one in place of the seed (it stands for a code),
// so neither needs to look like the value: it shows neither its length,
// its kinds of characters nor a start of it. Any other keeps the value's
// shape and, if the user agrees, its vendor prefix.
func addPlaceholder(e addEnv, cfg *Config, loc *Secret, name, v string, prefix *string, interactive bool) (string, error) {
	p, shape := "", shapeOf("digestpassword0000000000")
	if loc.Digest == nil && loc.TOTP == nil {
		var err error
		if p, err = choosePrefix(e, v, prefix, interactive); err != nil {
			return "", err
		}
		shape = shapeOf(v[len(p):])
	}
	var taken []string
	for _, s := range cfg.Secrets {
		if s.Placeholder != "" { // an older client certificate's may be empty
			taken = append(taken, s.Placeholder)
		}
	}
	ph, err := pickPlaceholder(name, p, shape, taken)
	if err != nil {
		return "", err
	}
	if ph == v {
		return "", errors.New("that is a placeholder, not the real value; nothing stored")
	}
	return ph, nil
}

// addClientCert stores a client certificate's private key (v, PEM) as one
// line and writes its entry: runAdd's tail for -client-cert.
func addClientCert(cfgPath string, raw *Config, orig []byte, cfg *Config, st store.Store, s Secret, v string, e addEnv, literal hostMask) error {
	v, err := s.clientKeyValue(v)
	if err != nil {
		return fmt.Errorf("%w; nothing stored", err)
	}
	if err := checkValue(v, cfg); err != nil {
		return err
	}
	// Its placeholder picks it when several certificates apply to one
	// host (the Secret-Proxy-Cert header); alone it needs none.
	var taken []string
	for _, o := range cfg.Secrets {
		taken = append(taken, o.Placeholder)
	}
	if s.Placeholder, err = pickPlaceholder(s.Name, "", shapeOf("cert0"), taken); err != nil {
		return err
	}
	s.certChain = nil
	out, err := configWithSecret(raw, s, cfgPath)
	if err != nil {
		return err
	}
	if err := configUnchanged(cfgPath, orig); err != nil {
		return fmt.Errorf("%w; nothing stored, run add again", err)
	}
	if err := st.Set(s.Name, v); err != nil {
		return err
	}
	if err := writeConfig(cfgPath, orig, out); err != nil {
		return fmt.Errorf("key stored, but the config was not written (%w). Run the same add again with -replace", err)
	}
	refreshCA(e.err, e.state, cfgPath)
	printAdded(e.out, cfgPath, cfg, s, literal)
	return nil
}

// awsKeyID is the shape of an AWS access key id (long-term or temporary).
var awsKeyID = regexp.MustCompile(`^(AKIA|ASIA)[A-Z2-7]{16}$`)

// addSigV4 stores an AWS key pair, the access key id under k's name and
// the secret access key under the name k.SigV4 gives, and writes both
// entries: runAdd's tail for -sigv4.
func addSigV4(cfgPath string, raw *Config, orig []byte, cfg *Config, st store.Store, k Secret, e addEnv, interactive, replace bool, literal hostMask) error {
	b := k.SigV4.SecretKey
	// The entries checked before any value is read: a bad region or STS
	// URL shouldn't wait until both keys are typed.
	draft := *raw
	dk, ds := k, Secret{Name: b, Placeholder: "proxymanagedDRAFTSECRET000", Hosts: k.Hosts}
	dk.Placeholder = "proxymanagedDRAFTKEYID000"
	draft.Secrets = append(slices.Clone(raw.Secrets), dk, ds)
	if _, err := encodeConfig(draft, cfgPath); err != nil {
		return err
	}
	if err := mayOverwrite(st, cfg, b, replace, interactive, e); err != nil {
		return err
	}
	id, secret, err := readKeyPair(e, k.Name, b)
	if err != nil {
		return err
	}
	for _, v := range []string{id, secret} {
		if err := checkValue(v, cfg); err != nil {
			return err
		}
		if strings.ContainsFunc(v, unicode.IsSpace) || strings.ContainsAny(v[:1]+v[len(v)-1:], `"'`) {
			return errors.New(`a value has spaces or quotes: paste only the key; nothing stored`)
		}
	}
	if !urlSafe(id) {
		return errors.New("that access key id has characters an access key id doesn't (letters, digits and -._~); nothing stored")
	}
	if id == secret {
		return errors.New("the access key id and the secret access key are the same; nothing stored")
	}
	if awsKeyID.MatchString(secret) && !awsKeyID.MatchString(id) {
		// Swapped, the secret would travel as the key id in every request.
		return errors.New("the second value looks like an AWS access key id: the access key id goes first, then the secret access key; nothing stored")
	}
	var taken []string
	for _, s := range cfg.Secrets {
		if s.Placeholder != "" {
			taken = append(taken, s.Placeholder)
		}
	}
	if k.Placeholder, err = pickPlaceholder(k.Name, "", shapeOf(id), taken); err != nil {
		return err
	}
	sk := Secret{Name: b, Hosts: k.Hosts, SandboxOnly: k.SandboxOnly, ExplicitOnly: k.ExplicitOnly}
	if sk.Placeholder, err = pickPlaceholder(b, "", shapeOf(secret), append(taken, k.Placeholder)); err != nil {
		return err
	}
	if k.Placeholder == id || sk.Placeholder == secret {
		return errors.New("that is a placeholder, not the real value; nothing stored")
	}
	c := *raw
	c.Secrets = append(slices.Clone(raw.Secrets), k, sk)
	out, err := encodeConfig(c, cfgPath)
	if err != nil {
		return err
	}
	if err := configUnchanged(cfgPath, orig); err != nil {
		return fmt.Errorf("%w; nothing stored, run add again", err)
	}
	if err := st.Set(k.Name, id); err != nil {
		return err
	}
	if err := st.Set(b, secret); err != nil {
		return fmt.Errorf("%s stored, %s not (%w); run the same add again with -replace", k.Name, b, err)
	}
	if err := writeConfig(cfgPath, orig, out); err != nil {
		return fmt.Errorf("both values stored, but the config was not written (%w). Run the same add again with -replace", err)
	}
	refreshCA(e.err, e.state, cfgPath)
	fmt.Fprintf(e.out, "Added %s, the secret access key that signs for %s (placeholder %s; it never travels).\n", b, k.Name, sk.Placeholder)
	if a := k.SigV4.AssumeRole; a != nil {
		fmt.Fprintf(e.out, "The stored pair is long-term: it only asks %s for %s's temporary credentials, which sign; a client sends no session token.\n", a.URL, a.RoleARN)
	}
	printAdded(e.out, cfgPath, cfg, k, literal)
	return nil
}

// mayOverwrite refuses to overwrite a value already in the store under
// name, unless replace, or the user says yes when interactive. The
// Keychain's -U would silently replace an item already there. Only a
// definite "not found" counts as empty: a store this process can't tell
// about stops here instead of being overwritten.
func mayOverwrite(st store.Store, cfg *Config, name string, replace, interactive bool, e addEnv) error {
	has, err := store.Stored(st, name)
	if err != nil {
		return fmt.Errorf("can't tell whether the store (%s) already holds %s: %w; nothing changed", cfg.Store, name, err)
	}
	if !has || replace {
		return nil
	}
	if !interactive {
		return fmt.Errorf("a value for %s is already in the store (%s); nothing changed. Pass -replace to overwrite it", name, cfg.Store)
	}
	yes, err := ask(e, fmt.Sprintf("A value for %s is already in the store (%s). Replace it? [y/N] ", name, cfg.Store), "n", nil)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.ToLower(yes), "y") {
		return errors.New("kept the stored value; nothing changed")
	}
	return nil
}

// readKeyPair reads an AWS key pair, the access key id (stored as
// idName) and then the secret access key (secretName): asked one after
// the other on a terminal, two lines when piped.
func readKeyPair(e addEnv, idName, secretName string) (id, secret string, err error) {
	if e.tty {
		if id, err = readSecretTTY(idName+" (the access key id)", e.in, e.echo); err == nil {
			secret, err = readSecretTTY(secretName+" (the secret access key)", e.in, e.echo)
		}
		if err == nil {
			err = leftoverInput(e.in)
		}
		return id, secret, err
	}
	all, err := readAllValue(e.in)
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(string(all), "\r\n", "\n"), "\n"), "\n")
	if len(lines) != 2 {
		return "", "", errors.New("-sigv4 reads two lines from stdin, the access key id and then the secret access key; nothing stored")
	}
	return lines[0], lines[1], nil
}

// choosePrefix picks the start of the key the placeholder keeps. A known
// vendor tag is kept by default (asked [Y/n] on a terminal, kept when
// piped). Anything else is offered on a terminal, default no, or comes
// from -prefix.
func choosePrefix(e addEnv, v string, flagged *string, interactive bool) (string, error) {
	if flagged != nil {
		p := *flagged
		known := slices.Contains(knownPrefixes, p)
		if !strings.HasPrefix(v, p) || len(p) > maxPrefix(v) ||
			(p != "" && !known && (len(p) > 10 || !strings.ContainsAny(p[len(p)-1:], "-_"))) {
			msg := "-prefix must be how the key starts, ending in - or _, 10 characters at most; nothing stored"
			if l := strings.ToLower(strings.TrimSpace(p)); strings.ContainsAny(p, " :") || l == "bearer" || l == "basic" || l == "token" || l == "bot" {
				// Never quoted back: a key may sit there.
				msg += `. If you meant an auth scheme such as "Bearer ", leave -prefix out: in Authorization the proxy finds the placeholder after Bearer, Token, Bot and similar schemes by itself`
			}
			return "", errors.New(msg)
		}
		return p, nil
	}
	if p := knownPrefix(v); p != "" {
		if !interactive {
			return p, nil
		}
		keep, err := ask(e, fmt.Sprintf("Keep %q, how this kind of key starts, in the placeholder so tools that check the format accept it? [Y/n] ", p), "y", nil)
		if err != nil || strings.HasPrefix(strings.ToLower(keep), "n") {
			return "", err
		}
		return p, nil
	}
	if g := guessPrefix(v); g != "" && interactive {
		// Described, never shown: it may be the start of a random key.
		keep, err := ask(e, "The key starts with what looks like a vendor tag (the part up to its first - or _). If every key from this provider starts with the same tag, keeping it in the placeholder helps tools that check the format. Keep it? [y/N] ", "n", nil)
		if err != nil || !strings.HasPrefix(strings.ToLower(keep), "y") {
			return "", err
		}
		return g, nil
	}
	return "", nil
}

// pickPlaceholder returns the first placeholder that overlaps none of
// taken: the plain one, then variants with a counter at the end.
func pickPlaceholder(name, prefix string, sh shape, taken []string) (string, error) {
	base := makePlaceholder(name, prefix, sh)
	keep := len(prefix) + len(placeholderMark)
	alpha := "0123456789"
	switch {
	case !sh.digits && sh.lower:
		alpha = "abcdefghijklmnopqrstuvwxyz"
	case !sh.digits && sh.upper:
		alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	}
	for i := range 1000 {
		p := base
		if i > 0 {
			var c []byte
			for n := i; n > 0; n /= len(alpha) {
				c = append([]byte{alpha[n%len(alpha)]}, c...)
			}
			if len(base)-len(c) >= keep {
				p = base[:len(base)-len(c)] + string(c)
			} else {
				p = base + string(c)
			}
		}
		// "" is a secret without a placeholder (a database's, a client
		// certificate's): it takes nothing.
		if !slices.ContainsFunc(taken, func(t string) bool { return t != "" && (strings.Contains(t, p) || strings.Contains(p, t)) }) {
			return p, nil
		}
	}
	return "", errors.New("no free placeholder for this name; write the entry by hand (docs/GUIDE.md, section 2); nothing stored")
}

// ask prompts on stderr and reads one line, asking again until check
// accepts it. Empty input gives def.
func ask(e addEnv, prompt, def string, check func(string) error) (string, error) {
	for {
		fmt.Fprint(e.err, prompt)
		line, err := e.in.ReadString('\n')
		if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
			fmt.Fprintln(e.err)
			return "", errors.New("aborted; nothing stored")
		}
		line = strings.TrimSpace(line)
		if line == "" {
			line = def
		}
		if check == nil {
			return line, nil
		}
		cerr := check(line)
		if cerr == nil {
			return line, nil
		}
		if err != nil { // EOF: no second try
			return "", cerr
		}
		fmt.Fprintf(e.err, "  %v\n", cerr)
	}
}

// checkHosts validates add's hosts. One that looks like a key (pasted
// in the wrong place) is refused without being quoted back; -host points
// to -host-literal only for a host that looks like one. A literal host
// (-host-literal) is the dev's word that it is the host: whatever its
// shape, it is taken if it has a host's form, and literalNote warns
// when it looks like a key (literalKeyShaped).
func checkHosts(hosts []string, literal hostMask) error {
	for _, h := range hosts {
		switch {
		case literal[h]:
		case hostLacksDot(h) && dotlessHint(h):
			return errors.New("a host is a name with a dot, like api.example.com (or localhost, or an IP), so -host refuses a dotless one: " +
				"a key pasted alone has no dot either. If it is a host on your network (like gitea), run the command again with " +
				"-host-literal HOST in place of -host: taken as given, never looked up or printed back")
		case hostLacksDot(h):
			return errors.New("a host is a name with a dot, like api.example.com (or localhost, or an IP); that one looks like a key, and the key is never an argument")
		case (containsKey(h) || splitKey(h, false)) && literalHostOK(h) && !splitKey(h, true):
			return errors.New("a host's label looks like a key, so -host refuses it (the key is never an argument). " +
				"If it is the host, its name holding an id (like R2's ACCOUNT_ID.r2.cloudflarestorage.com, or a UUID), " +
				"give it with -host-literal instead of -host: taken as given, never printed back")
		case containsKey(h) || splitKey(h, false):
			return errors.New("a host's label looks like a key (the key is never an argument); a host is like api.example.com")
		}
		if _, err := parseHostPattern(h); err != nil {
			return err
		}
	}
	return nil
}

// literalKeyShaped: a -host-literal host shaped like a key, not like
// the hosts it is meant for (literalHostOK and splitKey for a dotted
// one, dotlessLiteralOK for a dotless one), judged as the config will
// hold it (hostname.Norm: lowercase, no trailing dot), so case alone
// doesn't count (Gitea, GITEA), unless a label mixes it past its first
// letter (AbCdEf), as a key does; an IP or localhost never is. Taken
// all the same: the dev asked for it; literalNote says loudly what that
// exposes.
func literalKeyShaped(h string) bool {
	for l := range strings.FieldsFuncSeq(h, func(r rune) bool { return r == '.' || r == ':' }) {
		if len(l) > 1 && strings.ToLower(l[1:]) != l[1:] && strings.ToUpper(l[1:]) != l[1:] {
			return true
		}
	}
	h = hostname.Norm(h)
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	switch {
	case net.ParseIP(host) != nil || host == "localhost":
		return false
	case hostLacksDot(h):
		return !dotlessLiteralOK(h)
	}
	return !literalHostOK(h) || splitKey(h, true)
}

// literalHostOK is the shape of a host whose name holds an id, which a
// pasted key lacks (-host points to -host-literal for it; any other
// -host-literal host gets literalNote's warning): lowercase as typed (a JWT, a Discord or SendGrid token mixes
// case), no '_', its last label letters only, its last two labels not
// key-shaped, and at most one key-shaped label (the account id).
func literalHostOK(h string) bool {
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	if h != strings.ToLower(h) || strings.Contains(h, "_") {
		return false
	}
	labels := strings.Split(host, ".")
	n := len(labels)
	if n < 2 || labels[n-1] == "" || strings.TrimFunc(labels[n-1], func(r rune) bool { return r >= 'a' && r <= 'z' }) != "" {
		return false
	}
	if labelKeyed(labels[n-1]) || labelKeyed(labels[n-2]) {
		return false
	}
	keyed := 0
	for _, l := range labels {
		if labelKeyed(l) {
			keyed++
		}
	}
	return keyed <= 1
}

// dotlessLiteralOK is the shape of a LAN name without a dot, whose one
// label would be all of a pasted key; a dotless -host-literal host
// without it gets literalNote's warning. It catches paste mistakes, not
// every secret (a passphrase
// like correct-horse-battery-staple still passes): a lowercase name that
// starts with a letter and ends with a letter or digit, up to 32
// characters, at most 5 digits in all, no known key prefix (sk-, ghp-,
// xoxb-, glpat-, ...), and, between its hyphens, no group of 16 or more,
// none holding more than two runs of digits, and not 4 or more groups of
// one length (3 or more), the shape of a key printed in blocks. gitea,
// nas2024, esp32cam and node-10-0-0-5 pass; a 16-letter key, a blocked
// key, a UUID or a PIN doesn't.
func dotlessLiteralOK(h string) bool {
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	if n := len(host); n == 0 || n > 32 || host[0] < 'a' || host[0] > 'z' || host[n-1] == '-' ||
		strings.ContainsFunc(host, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' }) {
		return false
	}
	if keyPrefixed(host) {
		return false
	}
	if countDigits(host) > 5 {
		return false
	}
	lens := map[int]int{}
	for g := range strings.SplitSeq(host, "-") {
		if len(g) >= 16 {
			return false
		}
		if len(strings.FieldsFunc(g, func(r rune) bool { return r < '0' || r > '9' })) > 2 {
			return false
		}
		if len(g) >= 3 {
			if lens[len(g)]++; lens[len(g)] >= 4 {
				return false
			}
		}
	}
	return true
}

// keyPrefixed: s starts as a well-known key does (OpenAI's and Stripe's
// sk-, pk-, rk-; GitHub's ghp-, gho-, ghs-; Slack's xox?-; GitLab's
// glpat-), with '-' where some write '_', which no dotless host has.
func keyPrefixed(s string) bool {
	for _, p := range []string{"sk-", "pk-", "rk-", "ghp-", "gho-", "ghs-", "glpat-"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return len(s) > 4 && strings.HasPrefix(s, "xox") && s[4] == '-'
}

// dotlessHint: -host points to -host-literal only for an obvious name,
// stricter than what -host-literal takes: up to 15 characters, no run
// that looks random (keyRun) or like a key (containsKey), and no number
// of four digits or more.
func dotlessHint(h string) bool {
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	if len(host) > 15 || !dotlessLiteralOK(h) || containsKey(host) {
		return false
	}
	for run := range strings.FieldsFuncSeq(host, notAlnum) {
		if keyRun(run) || len(run) >= 4 && strings.Trim(run, "0123456789") == "" {
			return false
		}
	}
	return true
}

// labelKeyed: one label shaped like a key, whole (containsKey) or in
// pieces within it (keyRuns): an account id, a UUID, an ALB's name and
// id. An id host has one, not among the last two (literalHostOK).
func labelKeyed(l string) bool { return containsKey(l) || keyRuns(l) }

// splitKey: h's labels together look like a key cut into pieces by dots
// or hyphens, each piece too short for containsKey. Its runs of
// letters and digits that look random (keyRun) and its numbers of four
// digits or more add up: two or more of them, 16 characters or more in
// all, is a key. Most hosts hold at most one such run: an account id
// (ECR's 123456789012), a resource id (CloudFront's d111111abcdef8);
// others hold several in one label (a UUID, an ALB's name-id-number),
// which -host refuses and -host-literal takes. With literal, the one
// key-shaped label an id host has (labelKeyed) doesn't count.
func splitKey(h string, literal bool) bool {
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	if net.ParseIP(host) != nil {
		return false
	}
	labels := strings.Split(strings.TrimPrefix(host, "*."), ".")
	if literal {
		if i := slices.IndexFunc(labels, labelKeyed); i >= 0 {
			labels = slices.Delete(labels, i, i+1)
		}
	}
	return keyRuns(strings.Join(labels, "."))
}

// keyRuns: s's runs of letters and digits that look random (keyRun) and
// its numbers of four digits or more: two or more, 16 characters or more
// in all.
func keyRuns(s string) bool {
	n, total := 0, 0
	for run := range strings.FieldsFuncSeq(s, notAlnum) {
		if keyRun(run) || len(run) >= 4 && strings.Trim(run, "0123456789") == "" {
			n++
			total += len(run)
		}
	}
	return n >= 2 && total >= 16
}

// notAlnum: r is not an ASCII letter or digit (it splits runs).
func notAlnum(r rune) bool {
	return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
}

// keyRun: a run of letters and digits that looks random rather than like
// a name: four or more characters mixing case, or mixing letters and
// digits other than a word with a short number after it (us2, web01,
// compute1).
func keyRun(r string) bool {
	if len(r) <= 3 {
		return false
	}
	var up, low, dig int
	for _, c := range r {
		switch {
		case c >= 'A' && c <= 'Z':
			up++
		case c >= 'a' && c <= 'z':
			low++
		default:
			dig++
		}
	}
	if up > 0 && low > 0 {
		return true
	}
	if dig == 0 || dig == len(r) {
		return false // a word, a number
	}
	word := strings.TrimRight(r, "0123456789")
	return len(r)-len(word) > 3 || strings.ContainsAny(word, "0123456789")
}

// hostLacksDot: no dot, other than localhost or an IP. A key pasted
// alone has none (a JWT has dots, but containsKey catches its parts).
func hostLacksDot(h string) bool {
	if _, rest, ok := strings.Cut(h, "://"); ok {
		h, _, _ = strings.Cut(rest, "/") // a URL: parseHostPattern says to give the host only
	}
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	host = hostname.Norm(host)
	if net.ParseIP(host) != nil || host == "localhost" {
		return false
	}
	return !strings.Contains(host, ".")
}

// containsKey reports whether s holds a run that looks like a key: 16+
// letters and digits mixing upper and lower case, or letters with 4+
// digits, or 32+ of them in any shape (a JWT part, a hex token). Host
// labels, header names and API paths are words and short ids.
func containsKey(s string) bool {
	for run := range strings.FieldsFuncSeq(s, notAlnum) {
		var up, low, dig int
		for _, r := range run {
			switch {
			case r >= 'A' && r <= 'Z':
				up++
			case r >= 'a' && r <= 'z':
				low++
			default:
				dig++
			}
		}
		if len(run) >= 32 || len(run) >= 16 && (up > 0 && low > 0 || dig >= 4 && up+low > 0) {
			return true
		}
	}
	return false
}

// checkHeader never quotes h: it may be a key typed where the header goes.
func checkHeader(h string) error {
	switch {
	case containsKey(h) || countDigits(h) >= 4:
		return errors.New("that header name looks like a key (the key is never an argument); a header is like Authorization or X-Api-Key")
	case !isToken(h):
		return errors.New("bad header name: like Authorization or X-Api-Key (letters, digits and -)")
	}
	return nil
}

// sameHost: a and b name one host:port as the config reads them (case,
// a trailing dot and an explicit :443 don't count).
func sameHost(a, b string) bool {
	pa, err := parseHostPattern(a)
	if err != nil {
		return false
	}
	pb, err := parseHostPattern(b)
	return err == nil && pa == pb
}

// checkCheckURL wants an https URL on one of the bound hosts: anywhere
// else the check would only get a 403 from the proxy.
func checkCheckURL(raw string, hosts []string) error {
	if raw == "" {
		return nil
	}
	// Never quoted back: a key in the URL would land in the config. The
	// host of one given (already checked, -host-literal's too) isn't
	// tested again: only what follows it.
	keyed := raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" && slices.ContainsFunc(hosts, func(h string) bool { return sameHost(h, u.Host) }) {
		keyed = strings.Replace(raw, u.Host, "", 1)
	}
	if containsKey(keyed) {
		return errors.New("the check URL holds what looks like a key; check_url carries no key (the proxy adds it in the header): give a plain https://host/path")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("bad check URL: want https://host/path")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("the check URL has a query or fragment: give a plain https://host/path (a key never goes in the URL; the proxy adds it in the header)")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	s := Secret{}
	for _, h := range hosts {
		p, err := parseHostPattern(h)
		if err != nil {
			return err
		}
		s.Hosts = append(s.Hosts, p)
	}
	if !s.boundTo(hostname.Norm(u.Hostname()), port) {
		return errors.New("the check URL is not on the hosts given")
	}
	return nil
}

// readConfigForEdit returns the config as written (raw), validated, and
// its bytes: nil when there is no file yet and mayCreate allows one.
func readConfigForEdit(path string, mayCreate bool) (raw, cfg *Config, orig []byte, err error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("%s is a symlink to a missing file; create the target or fix the link", path)
		}
	}
	b, err := os.ReadFile(path) //nolint:gosec // G304: the config the user named
	switch {
	case errors.Is(err, os.ErrNotExist) && mayCreate:
		b = []byte(`{"secrets": []}`)
	case errors.Is(err, os.ErrNotExist):
		return nil, nil, nil, fmt.Errorf("no config at %s: check -config and -state. add creates one only in the default state dir; elsewhere write {\"secrets\": []} there first", path)
	case err != nil:
		return nil, nil, nil, err
	default:
		orig = b
	}
	if cfg, err = parseConfig(b, path); err != nil {
		return nil, nil, nil, fmt.Errorf("%w (fix it before adding)", err)
	}
	raw, err = decodeConfig(b)
	return raw, cfg, orig, err
}

// configWithSecret returns the config file's new bytes: raw plus s,
// checked by the same validation the proxy runs on load.
func configWithSecret(raw *Config, s Secret, path string) ([]byte, error) {
	c := *raw
	c.Secrets = append(slices.Clone(raw.Secrets), s)
	return encodeConfig(c, path)
}

// encodeConfig returns c as the config file's bytes, checked by the same
// validation the proxy runs on load.
func encodeConfig(c Config, path string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	if _, err := parseConfig(buf.Bytes(), path); err != nil {
		return nil, fmt.Errorf("%w; nothing stored", err)
	}
	return buf.Bytes(), nil
}

// configUnchanged fails if the config is no longer the orig bytes `add`
// started from (nil: no file): someone edited it during the prompts.
func configUnchanged(path string, orig []byte) error {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the config the user named
	if orig == nil && errors.Is(err, os.ErrNotExist) || err == nil && orig != nil && bytes.Equal(b, orig) {
		return nil
	}
	return fmt.Errorf("%s changed while this command ran", path)
}

// writeConfig replaces the config atomically (temp file, then rename) with
// mode 600, if it is still orig. A symlinked config.json stays a symlink:
// its target changes.
func writeConfig(path string, orig, b []byte) error {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	} else if errors.Is(err, os.ErrNotExist) && orig == nil {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
	} else {
		return err
	}
	if err := configUnchanged(path, orig); err != nil {
		return err
	}
	return files.WriteAtomic(path, b, 0o600)
}

func printAdded(w io.Writer, cfgPath string, before *Config, s Secret, literal hostMask) {
	ph := s.Placeholder
	if s.ClientCert != "" {
		ph += " (none needed while it's the only certificate for its hosts; with several, send this one's in the header " + certHeader + ")"
	}
	fmt.Fprintf(w, "Added %s.\n  value:       stored (%s)\n  placeholder: %s\n  hosts:       %s\n  where:       %s\n  config:      %s\n",
		s.Name, before.Store, ph, strings.Join(literal.shown(s.Hosts), ", "), strings.Join(s.locations(), ", "), cfgPath)
	fmt.Fprintln(w, "\nThe running proxy reloads the config within 2 seconds. Next:")
	n := 0
	step := func(f string, a ...any) { n++; fmt.Fprintf(w, "  %d. "+f+"\n", append([]any{n}, a...)...) }
	if s.SandboxOnly {
		step(`List it in the "secrets" of each sandbox that uses it, in %s ("%s", or "VAR=%s").`, cfgPath, s.Name, s.Name)
		if newHost(before.boundHosts(), s.Hosts) {
			step("Restart sandboxes that were already running: the proxy's certificate is issued again for the new host, and they fail TLS to it. The host's programs aren't affected: they reach %s's hosts untouched.", s.Name)
		}
		if s.CheckURL != "" {
			step("Then test the whole chain: secret-proxy check %s (through a sandbox's socket)", s.Name)
		}
		return
	}
	if s.ClientCert == "" {
		step(`Open a new terminal (or run: eval "$(secret-proxy env)") so the shell gets %s.`, s.Name)
	} else {
		step("Point clients at %s with no client certificate of their own and the proxy's CA (for kubectl: a kubeconfig whose user has only a dummy token, so kubectl doesn't ask for a username, and certificate-authority the proxy's bundle.pem). A private server CA (a cluster's own) goes in the secret's server_ca.", strings.Join(literal.shown(s.Hosts), ", "))
	}
	if newHost(before.hostBoundHosts(), s.Hosts) {
		step("Restart programs that were already running (secret-proxy doctor lists them): the proxy's certificate is issued again for the new host, and they fail TLS to it, even if they never use %s.", s.Name)
	}
	if s.CheckURL != "" {
		step("Test the whole chain: secret-proxy check %s", s.Name)
	} else if s.TOTP != nil {
		step("Send $%s where the login takes the code (%s); the proxy writes the current code there. secret-proxy check %s compares the seed with your authenticator app.", s.Name, strings.Join(s.locations(), ", "), s.Name)
	}
	noProxyNote(w, before, s, literal)
}

// noProxyNote says which no_proxy entries `env` leaves out from now on
// because they would send s's hosts around the proxy, and what that
// costs: everything under them goes through the proxy too. A loopback
// host stays direct (proxiedBound): it says how such a key works.
func noProxyNote(w io.Writer, before *Config, s Secret, literal hostMask) {
	var hosts, loop []string
	for _, h := range s.Hosts {
		if p, err := parseHostPattern(h); err == nil && isLoopbackPattern(p) {
			loop = append(loop, literal.shownPattern(strings.TrimSuffix(p, ":443")))
		} else if err == nil {
			hosts = append(hosts, p)
		}
	}
	var entries, covered []string
	for _, p := range directBound(noProxyFor(before), hosts) {
		if !slices.Contains(entries, p[0]) {
			entries = append(entries, p[0])
		}
		if h := literal.shownPattern(strings.TrimSuffix(p[1], ":443")); !slices.Contains(covered, h) {
			covered = append(covered, h)
		}
	}
	if len(entries) > 0 {
		them := plural(len(entries), "it", "them")
		fmt.Fprintf(w, "\nnote: no_proxy (the hosts shells reach directly) lists %s, which would send %s around the proxy, unswapped. "+
			"secret-proxy env leaves %s out from now on, so every host under %s goes through the proxy too, and needs it running. "+
			"Shells opted in before still go direct: open a new terminal, or run: eval \"$(secret-proxy env)\"\n",
			strings.Join(entries, ", "), strings.Join(covered, ", "), them, them)
	}
	if len(loop) > 0 {
		fmt.Fprintf(w, "\nnote: %s is loopback, which clients reach directly whatever NO_PROXY says, so they send the placeholder as-is. "+
			"Only a client that uses the proxy explicitly gets the key swapped in (curl --noproxy '' ...)\n", strings.Join(loop, ", "))
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// newHost reports whether any of hosts is not among old patterns.
func newHost(old []string, hosts []string) bool {
	for _, h := range hosts {
		if p, err := parseHostPattern(h); err == nil && !slices.Contains(old, p) {
			return true
		}
	}
	return false
}

// knownPrefixes are vendor tags: the same in every key of a kind, so
// keeping one in a placeholder gives nothing away. Only these are kept
// by default. (AWS's AKIA isn't one: nothing separates it.)
var knownPrefixes = []string{
	"sk-", "sk-proj-", "sk-svcacct-", "sk-admin-", "sk-ant-api03-", "sk-ant-admin01-",
	"sk_live_", "sk_test_", "rk_live_", "rk_test_",
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
	"xoxb-", "xoxp-", "xapp-", "hf_", "npm_", "pypi-",
	"tvly-", "tvly-dev-", "tvly-prod-", "ctx7sk-",
}

// maxPrefix caps the kept start of a value: at most 16 characters and
// never more than half of it.
func maxPrefix(v string) int { return min(16, len(v)/2) }

// knownPrefix returns the longest vendor tag v starts with, or "".
func knownPrefix(v string) string {
	best := ""
	for _, p := range knownPrefixes {
		if strings.HasPrefix(v, p) && len(p) > len(best) && len(p) <= maxPrefix(v) {
			best = p
		}
	}
	return best
}

// guessPrefix returns a start that looks like an unknown vendor tag: 2 to
// 6 lowercase letters, not all a-f (hex and UUID keys start with random
// a-f runs), then '-' or '_'. Random keys and passphrases match too, so
// it is only ever offered on a terminal, default no.
func guessPrefix(v string) string {
	i := strings.IndexAny(v, "-_")
	if i < 2 || i > 6 || i+1 > maxPrefix(v) {
		return ""
	}
	seg := v[:i]
	if strings.ContainsFunc(seg, func(r rune) bool { return r < 'a' || r > 'z' }) ||
		!strings.ContainsFunc(seg, func(r rune) bool { return r > 'f' }) {
		return ""
	}
	return v[:i+1]
}

// shape is all a placeholder learns from the value after its prefix: the
// length and which character classes occur. Never the characters.
type shape struct {
	n                    int
	lower, upper, digits bool
}

func shapeOf(body string) shape {
	sh := shape{n: len(body)}
	for _, r := range body {
		switch {
		case r >= 'a' && r <= 'z':
			sh.lower = true
		case r >= 'A' && r <= 'Z':
			sh.upper = true
		case r >= '0' && r <= '9':
			sh.digits = true
		}
	}
	return sh
}

// makePlaceholder builds prefix + "proxymanaged" + NAME + padding, as long
// as the value (16+ characters, and longer for a value too short to hold
// the mark). Letters follow the value's case: lowercase if it has any,
// else uppercase; NAME is uppercase when the value has both. Padding is
// '0' when the value has digits (or no letters), else 'x'.
func makePlaceholder(name, prefix string, sh shape) string {
	mark, tag := placeholderMark, strings.Map(func(r rune) rune {
		if r == '_' {
			return -1
		}
		return r
	}, name)
	pad := "0"
	switch {
	case sh.lower && sh.upper:
		tag = strings.ToUpper(tag)
	case sh.upper:
		mark, tag = strings.ToUpper(mark), strings.ToUpper(tag)
	default:
		tag = strings.ToLower(tag)
	}
	if !sh.digits && (sh.lower || sh.upper) {
		pad = "x"
		if !sh.lower {
			pad = "X"
		}
	}
	if !sh.digits {
		tag = strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return -1
			}
			return r
		}, tag)
	}
	n := max(len(prefix)+sh.n, len(prefix)+len(mark)+2, 16)
	p := prefix + mark + tag
	if len(p) > n {
		return p[:n]
	}
	return p + strings.Repeat(pad, n-len(p))
}

// checkPrompt asks for add's check URL.
func checkPrompt(sigv4 bool) string {
	if sigv4 {
		return "Check URL, a cheap GET the pair signs, like https://HOST/BUCKET (Enter to skip): "
	}
	return "Check URL, a cheap GET that needs the key (Enter to skip): "
}

// hostMask holds the hosts given with -host-literal: add never prints
// them, since a label in them is shaped like a key.
type hostMask map[string]bool

// adder is -host-literal's flag: each host goes to hosts and the mask.
func (m hostMask) adder(hosts *[]string) func(string) error {
	return func(s string) error {
		for _, h := range cli.SplitList(s) {
			*hosts = append(*hosts, h)
			m[h] = true
		}
		return nil
	}
}

// literalNote tells, without quoting it, that a -host-literal host is
// bound now, and so readable where bound hosts are: the CA's name
// constraints, in the bundle every sandbox mounts. A note for a dotless
// LAN name; a loud warning for one shaped like a key (literalKeyShaped),
// which, if it is one, has leaked to every sandbox. Never a gate: the
// dev asked for it.
func (m hostMask) literalNote(w io.Writer, hosts []string) {
	dotless := false
	for _, h := range hosts {
		if !m[h] {
			continue
		}
		if literalKeyShaped(h) {
			fmt.Fprintln(w, "secret-proxy: WARNING: a -host-literal host is shaped like a key, not a host name; taken as given, since you asked. "+
				"It is bound now, so every sandbox can read it (the CA's name constraints, in the bundle they mount). "+
				"If it is a key pasted in the wrong place, it has leaked to them (and sits in your shell history): "+
				"secret-proxy remove NAME (or replace the host in the config), then rotate that key")
			return
		}
		dotless = dotless || hostLacksDot(h)
	}
	if dotless {
		fmt.Fprintln(w, "secret-proxy: note: the dotless -host-literal host is bound now, so sandboxes can read it "+
			"(the CA's name constraints, in the bundle they mount): it must be a host name, never a key")
	}
}

// literalShown stands for a -host-literal host in add's output.
const literalShown = "(the -host-literal host)"

// shown is hosts as add prints them.
func (m hostMask) shown(hosts []string) []string {
	out := make([]string, len(hosts))
	for i, h := range hosts {
		out[i] = h
		if m[h] {
			out[i] = literalShown
		}
	}
	return out
}

// shownPattern is a host pattern (parseHostPattern's, without :443) as
// add prints it.
func (m hostMask) shownPattern(p string) string {
	for h := range m {
		if hp, err := parseHostPattern(h); err == nil && strings.TrimSuffix(hp, ":443") == p {
			return literalShown
		}
	}
	return p
}
