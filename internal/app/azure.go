package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Azure Storage Shared Key: an azure secret's value is a storage
// account key (base64), and its placeholder is the key the client's SDK
// signs with (base64 too: the SDKs decode it). A request whose
// "SharedKey ACCOUNT:SIG" (or SharedKeyLite) verifies with the
// placeholder is signed again with the real key, in the same one of the
// four string-to-sign forms (Blob, Queue and File; Table; and the Lite
// form of each) the client's verified in. Nothing in the body is
// signed (Content-MD5 is a header the client set), so uploads stream.
// A SAS (a sig= query the client signed itself) goes out as it came.

// Azure is a secret's Shared Key location: the storage account whose key
// it holds.
type Azure struct {
	Account string `json:"account"`
}

func (s *Secret) validateAzure() error {
	a := s.Azure
	if a == nil {
		return nil
	}
	if !azureAccountName(a.Account) {
		return errors.New("azure needs account: the storage account name (3 to 24 lowercase letters and digits)")
	}
	if _, err := base64.StdEncoding.DecodeString(s.Placeholder); err != nil {
		return errors.New("an azure placeholder is base64, as an account key is (the SDKs decode it): letters, digits, + and /, padded with = to a multiple of 4")
	}
	return s.signerAlone("azure")
}

// signerAlone refuses what a signing secret can't also be: its value
// signs and never travels, so it has no location of its own.
func (s *Secret) signerAlone(kind string) error {
	n := 0
	for _, b := range []bool{s.Azure != nil, s.OCI != nil, s.HMAC != nil, s.NTLM != nil} {
		if b {
			n++
		}
	}
	switch {
	case n > 1:
		return errors.New("azure, oci, hmac and ntlm go one per secret")
	case s.travels():
		return errors.New("a " + kind + " secret has no other location (headers, query, ...): its value only signs, never travels")
	case s.tokenish() || s.SigV4 != nil || s.Digest != nil:
		return errors.New(kind + " goes only on a stored value (no oauth, issued_by, rotate, jwt, client_cert, websocket, sigv4 or digest)")
	}
	return nil
}

// travels: s has a place its value (or its placeholder's swap) goes in
// a request: header, query, path, json, json_base64, form, cookie,
// websocket, grpc or seal.
func (s *Secret) travels() bool {
	return len(s.Headers)+len(s.Query)+len(s.Path)+len(s.JSON)+len(s.JSONBase64)+len(s.Form)+len(s.Cookie)+len(s.WebSocket)+len(s.GRPC)+len(s.Seal) > 0 || s.WebSocketEvery
}

func azureAccountName(a string) bool {
	return len(a) >= 3 && len(a) <= 24 && strings.Trim(a, "abcdefghijklmnopqrstuvwxyz0123456789") == ""
}

// Azure's four string-to-sign forms.
const (
	azBlob      = iota // SharedKey: Blob, Queue, File (and Data Lake)
	azTable            // SharedKey: Table
	azBlobLite         // SharedKeyLite: Blob, Queue, File
	azTableLite        // SharedKeyLite: Table
)

type azureJob struct {
	s            *Secret
	scheme       string // SharedKey | SharedKeyLite
	account      string
	form         int
	client, ours string
}

func (j *azureJob) key() *Secret  { return j.s }
func (j *azureJob) pairs() []pair { return sigPairs(j.ours, j.client) }

// parseSharedKey reads "SharedKey ACCOUNT:SIGNATURE" (or SharedKeyLite).
func parseSharedKey(v string) (scheme, account, sig string, ok bool) {
	scheme, rest, ok := strings.Cut(v, " ")
	if !ok || scheme != "SharedKey" && scheme != "SharedKeyLite" {
		return "", "", "", false
	}
	account, sig, ok = strings.Cut(rest, ":")
	if b, err := base64.StdEncoding.DecodeString(sig); !ok || err != nil || len(b) != sha256.Size || account == "" {
		return scheme, "", "", false
	}
	return scheme, account, sig, true
}

// planAzure finds a Shared Key signature made with an azure secret's
// placeholder.
func planAzure(c *Config, here func(*Secret) bool, _ http.ResponseWriter, r *http.Request, _ *reqBody) (resignJob, error) {
	auths := r.Header.Values("Authorization")
	if len(auths) == 0 {
		return nil, errNoJob
	}
	scheme, account, sig, ok := parseSharedKey(auths[0])
	if !ok {
		return nil, errNoJob
	}
	forms := []int{azBlob, azTable}
	if scheme == "SharedKeyLite" {
		forms = []int{azBlobLite, azTableLite}
	}
	var mine *Secret
	for i := range c.Secrets {
		s := &c.Secrets[i]
		if s.Azure == nil || s.Azure.Account != account {
			continue
		}
		key, _ := base64.StdEncoding.DecodeString(s.Placeholder)
		for _, f := range forms {
			sts, ok := azureStringToSign(f, account, r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.ContentLength)
			if ok && hmac.Equal([]byte(azureSign(key, sts)), []byte(sig)) {
				j := &azureJob{s: s, scheme: scheme, account: account, form: f, client: sig}
				return j, j.check(r)
			}
		}
		if here(s) {
			mine = s
		}
	}
	if mine != nil {
		return nil, resignRefusal(mine, "sign with the placeholder `secret-proxy env` gives as the account key, never the real key: a Shared Key signature for "+account+" doesn't verify with it (if it was, compare the signed headers as sent)")
	}
	return nil, errNoJob
}

// check holds the request to what the proxy signs: a date due now.
func (j *azureJob) check(r *http.Request) error {
	d := r.Header.Values("X-Ms-Date")
	if len(d) == 0 {
		d = r.Header.Values("Date")
	}
	if len(d) != 1 {
		return resignRefusal(j.s, "a Shared Key request needs one x-ms-date (or Date)")
	}
	if err := checkDate(d[0]); err != nil {
		return resignRefusal(j.s, "Shared Key request with "+err.Error())
	}
	return nil
}

func (j *azureJob) sign(out *http.Request, value string, _ *outgoing) error {
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return errors.New("azure: the stored account key isn't base64")
	}
	sts, ok := azureStringToSign(j.form, j.account, out.Method, out.URL.EscapedPath(), out.URL.RawQuery, out.Header, out.ContentLength)
	if !ok {
		return errors.New("azure: the outgoing request can't be signed")
	}
	j.ours = azureSign(key, sts)
	out.Header.Set("Authorization", j.scheme+" "+j.account+":"+j.ours)
	return nil
}

func azureSign(key []byte, sts string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(sts))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// azureStringToSign is the string a Shared Key signature covers, in
// form f. Content-Length is the length Go writes (none for 0, as the
// service reads it since version 2015-02-21).
func azureStringToSign(f int, account, method, escPath, rawQuery string, h http.Header, length int64) (string, bool) {
	hv := func(name string) string { return strings.Join(h.Values(name), ",") }
	date := hv("X-Ms-Date")
	if date == "" {
		date = hv("Date")
	}
	res, ok := azureResource(f, account, escPath, rawQuery)
	if !ok {
		return "", false
	}
	switch f {
	case azTable:
		return method + "\n" + hv("Content-Md5") + "\n" + hv("Content-Type") + "\n" + date + "\n" + res, true
	case azTableLite:
		return date + "\n" + res, true
	case azBlobLite:
		return method + "\n" + hv("Content-Md5") + "\n" + hv("Content-Type") + "\n" + hv("Date") + "\n" + azureHeaders(h) + res, true
	}
	cl := ""
	if length > 0 {
		cl = strconv.FormatInt(length, 10)
	}
	var b strings.Builder
	b.WriteString(method + "\n")
	for _, n := range []string{"Content-Encoding", "Content-Language"} {
		b.WriteString(hv(n) + "\n")
	}
	b.WriteString(cl + "\n")
	for _, n := range []string{"Content-Md5", "Content-Type", "Date", "If-Modified-Since", "If-Match", "If-None-Match", "If-Unmodified-Since", "Range"} {
		b.WriteString(hv(n) + "\n")
	}
	return b.String() + azureHeaders(h) + res, true
}

// azureHeaders are the x-ms- headers, "name:value\n" each, sorted as the
// service sorts them (azureLess).
func azureHeaders(h http.Header) string {
	var names []string
	for k := range h {
		if l := strings.ToLower(k); strings.HasPrefix(l, "x-ms-") {
			names = append(names, l)
		}
	}
	slices.SortFunc(names, azureCompare)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(n + ":" + strings.Join(h.Values(n), ",") + "\n")
	}
	return b.String()
}

// azureResource is the canonicalized resource: /ACCOUNT/path, then each
// query parameter (Lite and Table forms: comp only).
func azureResource(f int, account, escPath, rawQuery string) (string, bool) {
	res := "/" + account + escPath
	kv, ok := queryValues(rawQuery)
	if !ok {
		return "", false
	}
	if f != azBlob {
		for _, p := range kv {
			if p[0] == "comp" {
				return res + "?comp=" + p[1], true
			}
		}
		return res, true
	}
	vals := map[string][]string{}
	var names []string
	for _, p := range kv {
		n := strings.ToLower(p[0])
		if _, ok := vals[n]; !ok {
			names = append(names, n)
		}
		vals[n] = append(vals[n], p[1])
	}
	slices.Sort(names)
	for _, n := range names {
		v := vals[n]
		slices.Sort(v)
		res += "\n" + n + ":" + strings.Join(v, ",")
	}
	return res, true
}

// azureCompare orders header names as the Storage service does (its
// SDKs carry the table): hyphens and apostrophes count only to break a
// tie (a word sort). Names are lowercase ASCII here.
func azureCompare(a, b string) int {
	weight := func(level int, c byte) int {
		if c >= 0x80 {
			return -1
		}
		if level == 0 {
			return azureLv0[c]
		}
		switch c {
		case '\'':
			return 0x8012
		case '-':
			return 0x8212
		}
		return 0
	}
	i, j := 0, 0
	for level := 0; level < 2; {
		if level == 1 && i != j {
			// Python's table compare: the shorter run of ignored
			// characters sorts later.
			if i > j {
				return -1
			}
			return 1
		}
		w1, w2 := 1, 1
		if i < len(a) {
			w1 = weight(level, a[i])
		}
		if j < len(b) {
			w2 = weight(level, b[j])
		}
		switch {
		case w1 < 0 || w2 < 0:
			return strings.Compare(a, b)
		case w1 == 1 && w2 == 1:
			i, j = 0, 0
			level++
		case w1 == w2:
			i++
			j++
		case w1 == 0:
			i++
		case w2 == 0:
			j++
		case w1 < w2:
			return -1
		default:
			return 1
		}
	}
	return 0
}

// azureLv0 is the first-level weight of each ASCII character (0:
// ignored at this level), from the Storage SDKs' header sort.
var azureLv0 = func() [128]int {
	var t [128]int
	set := func(from byte, ws ...int) {
		for i, w := range ws {
			t[int(from)+i] = w
		}
	}
	set('!', 0x71c, 0, 0x71f, 0x721, 0x723, 0x725)
	set('*', 0x72d, 0x803, 0, 0, 0x733, 0)
	set('0', 0xd03, 0xd1a, 0xd1c, 0xd1e, 0xd20, 0xd22, 0xd24, 0xd26, 0xd28, 0xd2a)
	letters := []int{
		0xe02, 0xe09, 0xe0a, 0xe1a, 0xe21, 0xe23, 0xe25, 0xe2c, 0xe32, 0xe35, 0xe36, 0xe48, 0xe51,
		0xe70, 0xe7c, 0xe7e, 0xe89, 0xe8a, 0xe91, 0xe99, 0xe9f, 0xea2, 0xea4, 0xea6, 0xea7, 0xea9,
	}
	set('A', letters...)
	set('a', letters...)
	set('^', 0x743, 0x744, 0x748)
	set('|', 0x74c)
	set('~', 0x750)
	return t
}()
