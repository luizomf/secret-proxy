package app

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/luizomf/secret-proxy/internal/cli"
	"github.com/luizomf/secret-proxy/internal/store"
)

// `add` for the signing kinds: one command writes the entry with a
// placeholder of the right shape (a base64 account key, an RSA key, a key
// in the HMAC's encoding, a password) and stores the value.

const signerAddUsage = `
Keys that sign requests or answer a login (docs/signers.md); each goes
alone (-host, -scope, -check, -sandbox-only, -explicit-only, -replace
still apply):
  -azure ACCOUNT Azure Storage account key (Shared Key and SAS): the SDK
                 gets the placeholder as the account key
  -oci TENANCY/USER  OCI API signing key, the PEM piped; the two OCIDs
                 of the SDK's config. The placeholder is a throwaway RSA
                 key; add prints the SDK config that uses it
  -hmac-header NAME | -hmac-param NAME   a declared HMAC: where the
                 signature goes (a header; or a parameter, in the query or
                 a form body), with
  -hmac-message T   what is signed: {method} {host} {path} {query} {uri}
                 {body} {header:NAME}
  -hmac-prefix P, -hmac-alg sha256|sha384|sha512|sha1,
  -hmac-key raw|base64|hex, -hmac-encoding hex|base64|base64url,
  -hmac-timestamp header:NAME|param:NAME, -hmac-timestamp-format
                 unix_ms|unix|iso   (optional)
  -ntlm [DOMAIN\]USER  a Windows (NTLM) password: the client logs in with
                 the placeholder (curl --ntlm -u "DOMAIN\\USER:$NAME")`

// signerFlags are add's flags for the signing kinds.
type signerFlags struct {
	azure, oci, ntlm string
	hmac             HMAC
	hmacGiven        bool
}

func (f *signerFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.azure, "azure", "", "")
	fs.StringVar(&f.oci, "oci", "", "")
	fs.StringVar(&f.ntlm, "ntlm", "", "")
	for name, p := range map[string]*string{
		"hmac-header": &f.hmac.Header, "hmac-param": &f.hmac.Param, "hmac-message": &f.hmac.Message, "hmac-prefix": &f.hmac.Prefix,
		"hmac-alg": &f.hmac.Alg, "hmac-key": &f.hmac.Key, "hmac-encoding": &f.hmac.Encoding, "hmac-timestamp": &f.hmac.Timestamp,
		"hmac-timestamp-format": &f.hmac.TimestampFormat,
	} {
		fs.Func(name, "", func(v string) error { *p = v; f.hmacGiven = true; return nil })
	}
}

func (f *signerFlags) used() bool {
	return f.azure != "" || f.oci != "" || f.ntlm != "" || f.hmacGiven
}

// signerAddArgs is what runAdd parsed besides the signer flags.
type signerAddArgs struct {
	name, check, header            string
	hosts                          []string
	loc                            Secret // locations other flags gave, and -scope
	prefixed, sigv4                bool
	replace, sandboxOnly, explOnly bool
	totp                           bool
	literal                        hostMask // hosts given with -host-literal
}

var errNotSigner = errors.New("not a signing secret")

// addSignerOr refuses a NAME already in the config, then adds a signing
// secret when the flags ask for one: errNotSigner when they don't.
func addSignerOr(cfgPath string, raw *Config, orig []byte, cfg *Config, f *signerFlags, a signerAddArgs, e addEnv) error {
	if cfg.secret(a.name) != nil {
		return fmt.Errorf("%s is already in %s; to change its value: secret-proxy set %s", a.name, cfgPath, a.name)
	}
	if !f.used() {
		return errNotSigner
	}
	return addSigner(cfgPath, raw, orig, cfg, f, a, e)
}

// addSigner is runAdd's path for the signing kinds.
func addSigner(cfgPath string, raw *Config, orig []byte, cfg *Config, f *signerFlags, a signerAddArgs, e addEnv) error {
	s, err := f.secret(a)
	if err != nil {
		return err
	}
	if len(a.hosts) == 0 && e.tty {
		line, err := ask(e, "Host(s) it may be sent to, comma-separated (like "+signerHostHint(s)+"): ", "", func(v string) error {
			if len(cli.SplitList(v)) == 0 {
				return errors.New("at least one host")
			}
			return checkHosts(cli.SplitList(v), a.literal)
		})
		if err != nil {
			return err
		}
		a.hosts = cli.SplitList(line)
	}
	if len(a.hosts) == 0 {
		return cli.UsageError{Cmd: "add", Msg: "stdin is not a terminal, so add can't ask: add -host HOST to this same command and pipe the value in, e.g. " + signerExample(s)}
	}
	if err := checkHosts(a.hosts, a.literal); err != nil {
		return err
	}
	if err := checkCheckURL(a.check, a.hosts); err != nil {
		return err
	}
	s.Hosts = a.hosts
	st, err := e.newStore(cfg.Store)
	if err != nil {
		return err
	}
	if err := storeFree(st, cfg, s.Name, a.replace, e); err != nil {
		return err
	}
	if s.OCI != nil && e.tty {
		return errors.New("a private key spans lines, which a prompt can't take without spilling the rest into the shell: pipe it, `secret-proxy add -oci ... < key.pem`; nothing stored")
	}
	v, err := readValue(s.Name, e.in, e.tty, e.echo)
	if err != nil {
		return err
	}
	if v, err = signerValue(&s, v); err != nil {
		return fmt.Errorf("%w; nothing stored", err)
	}
	if err := checkValue(v, cfg); err != nil {
		return err
	}
	var taken []string
	for _, o := range cfg.Secrets {
		taken = append(taken, o.Placeholder)
	}
	if s.Placeholder, err = signerPlaceholder(&s, v, taken); err != nil {
		return err
	}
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
		return fmt.Errorf("value stored, but the config was not written (%w). Run the same add again with -replace", err)
	}
	refreshCA(e.err, e.state, cfgPath)
	printAdded(e.out, cfgPath, cfg, s, a.literal)
	a.literal.literalNote(e.err, s.Hosts)
	signerNext(e.out, s, a.literal)
	return nil
}

// secret is the entry the flags describe, before hosts and placeholder;
// errors say what goes with what.
func (f *signerFlags) secret(a signerAddArgs) (Secret, error) {
	var kinds []string
	for k, on := range map[string]bool{"-azure": f.azure != "", "-oci": f.oci != "", "-hmac-*": f.hmacGiven, "-ntlm": f.ntlm != ""} {
		if on {
			kinds = append(kinds, k)
		}
	}
	slices.Sort(kinds)
	if len(kinds) > 1 {
		return Secret{}, errors.New(strings.Join(kinds, ", ") + ": one kind per secret; add each under its own NAME")
	}
	if a.header != "" || a.prefixed || a.sigv4 || a.totp || a.loc.travels() || a.loc.Digest != nil || a.loc.ClientCert != "" {
		return Secret{}, errors.New(kinds[0] + " goes alone (-host, -scope, -check, -sandbox-only, -explicit-only and -replace still apply): its value signs or answers a login and never travels, so it has no header, query or other place")
	}
	s := Secret{Name: a.name, Scope: a.loc.Scope, CheckURL: a.check, SandboxOnly: a.sandboxOnly, ExplicitOnly: a.explOnly}
	switch {
	case f.azure != "":
		if !azureAccountName(f.azure) {
			return s, errors.New("-azure ACCOUNT: the storage account's name, 3 to 24 lowercase letters and digits (the first part of ACCOUNT.blob.core.windows.net)")
		}
		s.Azure = &Azure{Account: f.azure}
	case f.oci != "":
		t, u, ok := strings.Cut(f.oci, "/")
		if !ok || !strings.HasPrefix(t, "ocid1.") || !strings.HasPrefix(u, "ocid1.") || strings.Contains(u, "/") {
			return s, errors.New("-oci TENANCY/USER: the tenancy and user OCIDs from the SDK's config (~/.oci/config), joined by / (ocid1.tenancy.oc1..aaa/ocid1.user.oc1..bbb)")
		}
		s.OCI = &OCI{Tenancy: t, User: u}
	case f.hmacGiven:
		h := f.hmac
		if h.Message == "" || h.Header == "" && h.Param == "" {
			return s, errors.New("a declared HMAC needs -hmac-message (what is signed) and -hmac-header or -hmac-param (where the signature goes); docs/signers.md has Binance's, OKX's and GitHub's")
		}
		s.HMAC = &h
	default:
		user, domain := f.ntlm, ""
		if d, u, ok := strings.Cut(f.ntlm, `\`); ok {
			user, domain = u, d
		}
		s.NTLM = &NTLM{Username: user, Domain: domain}
	}
	// The kind's own rules, with a placeholder of its shape.
	probe := s
	probe.Placeholder = signerDraftPlaceholder(&s)
	for _, v := range []func() error{probe.validateAzure, probe.validateOCI, probe.validateHMAC, probe.validateNTLM, probe.validateSignerCheck} {
		if err := v(); err != nil {
			return s, fmt.Errorf("%s: %w", kinds[0], err)
		}
	}
	return s, nil
}

// signerDraftPlaceholder is a placeholder of s's shape, for checking
// its flags before a value is read.
func signerDraftPlaceholder(s *Secret) string {
	switch {
	case s.Azure != nil:
		return azurePlaceholder(0)
	case s.OCI != nil:
		return ociDraftKey()
	case s.HMAC != nil && s.HMAC.Key == "base64":
		return base64.StdEncoding.EncodeToString([]byte("proxymanaged draft key"))
	case s.HMAC != nil && s.HMAC.Key == "hex":
		return hex.EncodeToString([]byte("proxymanaged draft key"))
	}
	return "proxymanagedDRAFT0000000"
}

// ociDraftKey is a valid placeholder for checking -oci's flags: an RSA
// key made the first time one is needed.
var ociDraftKey = sync.OnceValue(func() string {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return ""
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	return base64.StdEncoding.EncodeToString(der)
})

// azurePlaceholder is the i-th placeholder for an account key: 64 bytes
// in base64, marked as the proxy's.
func azurePlaceholder(i int) string {
	return fmt.Sprintf("proxymanaged%073dA==", i)
}

// signerValue checks v is the kind of key s signs with, and puts it in
// the form the store keeps.
func signerValue(s *Secret, v string) (string, error) {
	switch {
	case s.OCI != nil:
		return ociKeyValue(v)
	case s.Azure != nil:
		v = strings.TrimSpace(v)
		if b, err := base64.StdEncoding.DecodeString(v); err != nil || len(b) == 0 {
			return "", errors.New("that isn't an account key (base64, from the portal's Access keys or `az storage account keys list`)")
		}
	case s.HMAC != nil:
		if _, err := hmacKey(s.HMAC, v); err != nil {
			return "", fmt.Errorf("that isn't a %s key, as -hmac-key says", s.HMAC.Key)
		}
	case s.NTLM != nil && strings.TrimSpace(v) != v:
		return "", errors.New("the password starts or ends with a space; paste it without the surrounding spaces")
	}
	return v, nil
}

// signerPlaceholder is s's placeholder, unique among taken.
func signerPlaceholder(s *Secret, v string, taken []string) (string, error) {
	free := func(p string) bool { return !slices.Contains(taken, p) && p != v }
	switch {
	case s.Azure != nil:
		for i := 0; ; i++ {
			if p := azurePlaceholder(i); free(p) {
				return p, nil
			}
		}
	case s.OCI != nil:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return "", err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		return base64.StdEncoding.EncodeToString(der), err
	case s.HMAC != nil && (s.HMAC.Key == "base64" || s.HMAC.Key == "hex"):
		n := 32
		if b, err := hmacKey(s.HMAC, v); err == nil && len(b) >= 12 {
			n = len(b)
		}
		for i := 0; ; i++ {
			p := hex.EncodeToString(fmt.Appendf(nil, "proxymanaged%0*d", n-12, i)) // the mark in its bytes: hex can't spell it
			if s.HMAC.Key == "base64" {
				p = markedBase64(n, i)
			}
			if free(p) {
				return p, nil
			}
		}
	case s.NTLM != nil:
		return pickPlaceholder(s.Name, "", shapeOf("ntlmpassword0000000000"), taken)
	}
	return pickPlaceholder(s.Name, "", shapeOf(v), taken)
}

// storeFree refuses to overwrite a value already in the store, unless
// replace (or yes on a terminal).
func storeFree(st store.Store, cfg *Config, name string, replace bool, e addEnv) error {
	has, err := store.Stored(st, name)
	if err != nil {
		return fmt.Errorf("can't tell whether the store (%s) already holds %s: %w; nothing changed", cfg.Store, name, err)
	}
	if !has || replace {
		return nil
	}
	if !e.tty {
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

func signerHostHint(s Secret) string {
	switch {
	case s.Azure != nil:
		return s.Azure.Account + ".blob.core.windows.net"
	case s.OCI != nil:
		return "objectstorage.sa-saopaulo-1.oraclecloud.com"
	}
	return "api.example.com"
}

func signerExample(s Secret) string {
	host := signerHostHint(s)
	switch {
	case s.Azure != nil:
		return `printf '%s' "$ACCOUNT_KEY" | secret-proxy add -azure ` + s.Azure.Account + " -host " + host + " " + s.Name
	case s.OCI != nil:
		return "secret-proxy add -oci " + s.OCI.Tenancy + "/" + s.OCI.User + " -host " + host + " " + s.Name + " < ~/.oci/key.pem"
	case s.NTLM != nil:
		return `printf '%s' "$PASSWORD" | secret-proxy add -ntlm '` + s.NTLM.account() + "' -host intranet.example.com " + s.Name
	}
	return `printf '%s' "$SECRET" | secret-proxy add -hmac-header X-Signature -hmac-message '{body}' -host ` + host + " " + s.Name
}

// signerNext says how a client uses the placeholder.
func signerNext(w io.Writer, s Secret, literal hostMask) {
	switch {
	case s.Azure != nil:
		fmt.Fprintf(w, "\nGive the SDK $%s as the account key: AccountName=%s;AccountKey=$%s (Shared Key and SAS both work).\n", s.Name, s.Azure.Account, s.Name)
	case s.OCI != nil:
		k, _ := ociParseKey(s.Placeholder)
		fmt.Fprintf(w, "\nThe SDK signs with the placeholder key. Write it as a PEM, and point the SDK's config at it:\n"+
			"  printf -- '-----BEGIN PRIVATE KEY-----\\n%%s\\n-----END PRIVATE KEY-----\\n' \"$(printf %%s \"$%s\" | fold -w 64)\" > ~/.oci/%s.pem\n"+
			"  [DEFAULT]\n  user=%s\n  tenancy=%s\n  fingerprint=%s\n  key_file=~/.oci/%s.pem\n  region=...\n",
			s.Name, strings.ToLower(s.Name), s.OCI.User, s.OCI.Tenancy, ociFingerprint(k), strings.ToLower(s.Name))
	case s.HMAC != nil:
		fmt.Fprintf(w, "\nThe client signs with $%s as the secret; the proxy signs again with the real one.\n", s.Name)
		if s.HMAC.Key == "hex" {
			fmt.Fprintf(w, "A hex key can't spell the proxymanaged mark, so $%s carries it only in its bytes: a scan of text for the mark won't see it.\n", s.Name)
		}
	case s.NTLM != nil:
		fmt.Fprintf(w, "\nThe client logs in with $%s as the password: curl --ntlm -u \"%s:$%s\" https://%s/\n", s.Name, strings.ReplaceAll(s.NTLM.account(), `\`, `\\`), s.Name, literal.shown(s.Hosts)[0])
	}
}

// account is the login as a client writes it: DOMAIN\USER, or USER.
func (n *NTLM) account() string {
	if n.Domain == "" {
		return n.Username
	}
	return n.Domain + `\` + n.Username
}

// markedBase64 is the i-th base64 text of an n-byte key (n >= 12) that
// reads proxymanaged, as an Azure placeholder does: 'A' (zero bits) then
// the padding close it.
func markedBase64(n, i int) string {
	size := (n + 2) / 3 * 4
	tail := []string{"", "A==", "A="}[n%3]
	return fmt.Sprintf("proxymanaged%0*d%s", size-12-len(tail), i, tail)
}
