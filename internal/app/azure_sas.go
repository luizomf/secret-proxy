package app

import (
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Azure SAS (shared access signatures): a URL whose query carries a
// signature over its own permissions, times and resource, made with the
// account key. One the client made with an azure secret's placeholder as
// the account key is signed again with the real key, as SigV4's presigned
// URLs are: its `sig` is checked with the placeholder, then replaced.
// The string a SAS signs depends on its kind (account or service), the
// service and the version; the proxy tries each layout the SDKs write,
// and the one that verifies with the placeholder is the one it signs
// again. A SAS that verifies with nothing the proxy holds is the client's
// own (one the owner made with the real key) and goes as it came; so does
// a user delegation SAS (skoid: signed with a key from Entra ID, not the
// account key).

type azureSASJob struct {
	s            *Secret
	sts          string // the string-to-sign that verified
	client, ours string
}

func (j *azureSASJob) key() *Secret  { return j.s }
func (j *azureSASJob) pairs() []pair { return sigPairs(j.ours, j.client) }

func (j *azureSASJob) sign(out *http.Request, value string, _ *outgoing) error {
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return errors.New("azure: the stored account key isn't base64")
	}
	j.ours = azureSign(key, j.sts)
	q, ok := replaceParam(out.URL.RawQuery, "sig", url.QueryEscape(j.ours))
	if !ok {
		return errors.New("azure: no sig parameter to replace")
	}
	out.URL.RawQuery = q
	return nil
}

// planAzureSAS finds a SAS made with an azure secret's placeholder.
func planAzureSAS(c *Config, _ func(*Secret) bool, _ http.ResponseWriter, r *http.Request, _ *reqBody) (resignJob, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q["sig"]) != 1 || len(q["sv"]) != 1 || q.Has("skoid") {
		return nil, errNoJob
	}
	sig := q.Get("sig")
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.Azure == nil {
			continue
		}
		key, _ := base64.StdEncoding.DecodeString(s.Placeholder)
		for _, sts := range azureSASForms(s.Azure.Account, r.Host, r.URL.Path, q) {
			if hmac.Equal([]byte(azureSign(key, sts)), []byte(sig)) {
				if err := sasOdd(r.URL.RawQuery, q); err != nil {
					return nil, resignRefusal(s, err.Error())
				}
				return &azureSASJob{s: s, sts: sts, client: sig}, nil
			}
		}
	}
	return nil, errNoJob
}

// sasSigned are the parameters a SAS's string-to-sign is made of.
var sasSigned = []string{"sv", "ss", "srt", "sp", "st", "se", "sip", "spr", "ses", "si", "sr", "snapshot", "rscc", "rscd", "rsce", "rscl", "rsct", "tn", "spk", "srk", "epk", "erk"}

// sasOdd refuses a SAS the server could read otherwise than the proxy
// signs it: a signed field twice (the two would pick different ones), a
// control character in one (a line break moves fields between the
// lines of the string-to-sign), or sig's name escaped (the proxy writes
// its own at sig=).
func sasOdd(raw string, q url.Values) error {
	for _, k := range sasSigned {
		switch {
		case len(q[k]) > 1:
			return errors.New("a SAS with its " + k + " parameter twice")
		case strings.ContainsFunc(q.Get(k), isCtl):
			return errors.New("a SAS with a control character in its " + k + " parameter")
		}
	}
	n := 0 // sig= as written: replaceParam's target
	for piece := range strings.SplitSeq(raw, "&") {
		if strings.HasPrefix(piece, "sig=") {
			n++
		}
	}
	if n != 1 {
		return errors.New("a SAS whose sig parameter's name is escaped (the proxy writes its own at sig=)")
	}
	return nil
}

// azureServices are the services a Storage host may be: the one its
// name says (blob for dfs, Data Lake), or all four for one that names
// none (an emulator, a custom domain).
func azureServices(host string) []string {
	h, _, _ := strings.Cut(host, ":")
	var services []string
	for _, svc := range []string{"blob", "file", "queue", "table"} {
		if strings.Contains(h, "."+svc+".") || h == svc || strings.HasPrefix(h, svc+".") {
			services = []string{svc}
		}
	}
	if strings.Contains(h, ".dfs.") {
		services = []string{"blob"}
	}
	if services == nil {
		services = []string{"blob", "file", "queue", "table"}
	}
	return services
}

// azureSASForms are the strings a SAS for account may sign: an account
// SAS (ss) with and without its encryption scope line (version
// 2020-12-06 on), or a service SAS for the service the host names (or
// any, on a host that names none), its resource the whole path or its
// first segment (a container SAS used on a blob), in the layouts of each
// version since 2015-04-05.
func azureSASForms(account, host, path string, q url.Values) []string {
	v := func(names ...string) string {
		var b strings.Builder
		for _, n := range names {
			b.WriteString(q.Get(n) + "\n")
		}
		return b.String()
	}
	if q.Has("ss") {
		base := account + "\n" + v("sp", "ss", "srt", "st", "se", "sip", "spr", "sv")
		return []string{base + v("ses"), base}
	}
	h, _, _ := strings.Cut(host, ":")
	// Path-style URLs (Azurite, other emulators) start with the account.
	if !strings.HasPrefix(h, account+".") {
		if p, ok := strings.CutPrefix(path, "/"+account); ok && (p == "" || p[0] == '/') {
			path = p
		}
	}
	var out []string
	for _, svc := range azureServices(h) {
		for _, res := range azureSASResources(svc, path, q) {
			head := v("sp", "st", "se") + "/" + svc + "/" + account + res + "\n" + v("si", "sip", "spr", "sv")
			var tails []string
			switch svc {
			case "queue":
				tails = []string{""}
			case "table":
				tails = []string{v("spk", "srk", "epk", "erk")}
			default:
				rs := v("rscc", "rscd", "rsce", "rscl", "rsct")
				tails = []string{v("sr", "snapshot", "ses") + rs, v("sr", "snapshot") + rs, rs}
			}
			for _, t := range tails {
				out = append(out, strings.TrimSuffix(head+t, "\n"))
			}
		}
	}
	return out
}

// azureSASResources are the resource paths a service SAS on path may
// name: the table (tn, lowercased) for Table; else the whole path and
// its first segment.
func azureSASResources(svc, path string, q url.Values) []string {
	if svc == "table" {
		t := q.Get("tn")
		if t == "" {
			t, _, _ = strings.Cut(strings.TrimPrefix(path, "/"), "(")
		}
		return []string{"/" + strings.ToLower(t)}
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if "/"+first == path {
		return []string{path}
	}
	return []string{path, "/" + first}
}
