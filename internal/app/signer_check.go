package app

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// `check` for the signing kinds: it signs check_url's GET as their
// clients do, with the placeholder (Azure Shared Key, OCI, the declared
// HMAC), or logs in with it (NTLM), and the proxy signs or answers again
// with the real value, as for any client.

// signer: s signs requests or answers a login, never travels.
func (s *Secret) signer() bool {
	return s.Azure != nil || s.OCI != nil || s.HMAC != nil || s.NTLM != nil
}

// validateSignerCheck checks what only `check` and `add` read.
func (s *Secret) validateSignerCheck() error {
	if o := s.OCI; o != nil && (o.Tenancy == "") != (o.User == "") {
		return errors.New("oci: tenancy and user go together (the OCIDs in the SDK's config)")
	}
	if o := s.OCI; o != nil && strings.ContainsAny(o.Tenancy+o.User, "/ \"") {
		return errors.New("oci: tenancy and user are OCIDs (ocid1....), without / or spaces")
	}
	if o := s.OCI; o != nil && o.Tenancy != "" && (!strings.HasPrefix(o.Tenancy, "ocid1.") || !strings.HasPrefix(o.User, "ocid1.")) {
		return errors.New("oci: tenancy and user are OCIDs (ocid1.tenancy..., ocid1.user...), as in the SDK's config")
	}
	if h := s.HMAC; h != nil && h.TimestampFormat != "" && h.TimestampFormat != "unix_ms" && h.TimestampFormat != "unix" && h.TimestampFormat != "iso" {
		return fmt.Errorf("hmac: timestamp_format %q: unix_ms, unix or iso", h.TimestampFormat)
	}
	if h := s.HMAC; h != nil && h.TimestampFormat != "" && h.Timestamp == "" {
		return errors.New("hmac: timestamp_format goes with timestamp (where the time goes)")
	}
	if s.signer() && s.CheckMethod != "" && s.CheckMethod != http.MethodGet {
		return errors.New("check signs a GET for azure, oci, hmac and ntlm secrets: drop check_method and check_body")
	}
	return nil
}

// signerUncheckable says why check can't test s, with the fix ("" when
// it can).
func signerUncheckable(s *Secret, cfgPath string) error {
	if s.OCI != nil && s.OCI.Tenancy == "" {
		return fmt.Errorf("%s: check signs as the SDK does, which needs the key's tenancy and user OCIDs (its keyId): add \"tenancy\" and \"user\" to %s's \"oci\" in %s, as in the SDK's config", s.Name, s.Name, shellQuote(cfgPath))
	}
	return nil
}

// probeSigner signs req as s's client would, or logs in for it, and
// sends it. id is the check id of the request whose answer counts.
func probeSigner(client *http.Client, tr *http.Transport, req *http.Request, cfg *Config, s *Secret, id *string) (probeResult, error) {
	var err error
	switch {
	case s.Azure != nil:
		signAzureProbe(req, s)
	case s.OCI != nil:
		err = signOCIProbe(req, s)
	case s.HMAC != nil:
		err = signHMACProbe(req, cfg, s)
	case s.NTLM != nil:
		return probeNTLM(client, tr, req, s, id)
	}
	if err != nil {
		return probeResult{}, err
	}
	return sendProbe(client, req, id)
}

// sendProbe sends req: its status, and whether the proxy answered.
func sendProbe(client *http.Client, req *http.Request, id *string) (probeResult, error) {
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{}, err
	}
	defer resp.Body.Close()
	head := make([]byte, len("secret-proxy:"))
	n, _ := io.ReadFull(resp.Body, head)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return probeResult{resp.StatusCode, string(head[:n]) == "secret-proxy:", *id, ""}, nil
}

// azureProbeVersion is the x-ms-version check sends (the blob SDK's).
const azureProbeVersion = "2026-02-06"

func signAzureProbe(req *http.Request, s *Secret) {
	req.Header.Set("X-Ms-Date", time.Now().UTC().Format(http.TimeFormat))
	req.Header.Set("X-Ms-Version", azureProbeVersion)
	form := azBlob
	if svc := azureServices(req.URL.Hostname()); len(svc) == 1 && svc[0] == "table" {
		form = azTable
		req.Header.Set("Accept", "application/json;odata=nometadata")
	}
	key, _ := base64.StdEncoding.DecodeString(s.Placeholder)
	sts, _ := azureStringToSign(form, s.Azure.Account, req.Method, req.URL.EscapedPath(), req.URL.RawQuery, req.Header, 0)
	req.Header.Set("Authorization", "SharedKey "+s.Azure.Account+":"+azureSign(key, sts))
}

func signOCIProbe(req *http.Request, s *Secret) error {
	k := s.ociKey
	if k == nil {
		var err error
		if k, err = ociParseKey(s.Placeholder); err != nil {
			return errors.New("its placeholder isn't an RSA key")
		}
	}
	req.Header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	hs := []string{"date", "(request-target)", "host"}
	str, _ := ociSigningString(hs, req.Method, req.URL.RequestURI(), req.URL.Host, req.Header, 0)
	sum := sha256.Sum256([]byte(str))
	sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
	if err != nil {
		return err
	}
	keyID := s.OCI.Tenancy + "/" + s.OCI.User + "/" + ociFingerprint(k)
	req.Header.Set("Authorization", `Signature version="1",keyId="`+keyID+`",algorithm="rsa-sha256",headers="`+strings.Join(hs, " ")+`",signature="`+base64.StdEncoding.EncodeToString(sig)+`"`)
	return nil
}

// signHMACProbe signs req as the declared HMAC says, with the
// placeholder and a timestamp of now. A key the API wants beside the
// signature (another secret bound to the host, in a header) goes too, as
// its placeholder: the proxy swaps it as for any client.
func signHMACProbe(req *http.Request, cfg *Config, s *Secret) error {
	h := s.HMAC
	host, port := req.URL.Hostname(), or(req.URL.Port(), "443")
	var sb *Sandbox // where the probe goes (probeSocket)
	if s.SandboxOnly {
		sb = cfg.granting(s.Name)
	}
	for i := range cfg.Secrets {
		o := &cfg.Secrets[i]
		if o != s && len(o.Headers) > 0 && !o.signer() && o.TOTP == nil && usable(o, sb, host, port, true, req.URL) == nil && req.Header.Get(o.Headers[0]) == "" {
			req.Header.Set(o.Headers[0], o.Placeholder)
		}
	}
	if h.Timestamp != "" {
		kind, name, _ := strings.Cut(h.Timestamp, ":")
		now := time.Now().UTC()
		ts := strconv.FormatInt(now.UnixMilli(), 10)
		switch h.TimestampFormat {
		case "unix":
			ts = strconv.FormatInt(now.Unix(), 10)
		case "iso":
			ts = now.Format("2006-01-02T15:04:05.000Z")
		}
		if kind == "header" {
			req.Header.Set(name, ts)
		} else {
			req.URL.RawQuery = joinQuery(req.URL.RawQuery, url.QueryEscape(name)+"="+url.QueryEscape(ts))
		}
	}
	key, err := hmacKey(h, s.Placeholder)
	if err != nil {
		return errors.New("its placeholder isn't a " + h.Key + " key")
	}
	msg, _ := h.message(hmacView{req.Method, req.URL.Host, req.URL.EscapedPath(), req.URL.RawQuery, req.Header, nil, false})
	sig := h.encodeSig(h.mac(key, msg), "")
	if h.Header != "" {
		req.Header.Set(h.Header, h.Prefix+sig)
	} else {
		req.URL.RawQuery = joinQuery(req.URL.RawQuery, h.Param+"="+url.QueryEscape(sig))
	}
	return nil
}

func joinQuery(q, piece string) string {
	if q == "" {
		return piece
	}
	return q + "&" + piece
}

// probeNTLM logs in with the placeholder as the password, NTLMv2 on one
// connection: NEGOTIATE (no key: its 401 is marked like the keyless
// probe's), then the AUTHENTICATE the proxy makes again from the
// password. The second answer is check's.
func probeNTLM(client *http.Client, tr *http.Transport, req *http.Request, s *Secret, id *string) (probeResult, error) {
	tr.MaxConnsPerHost = 1 // the login holds on one connection
	*id = newCheckID()
	req.Header.Set(checkIDHeader, *id+checkKeyless)
	req.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(ntlmClientNegotiate()))
	resp, err := client.Do(req)
	if err != nil {
		return probeResult{}, err
	}
	head := make([]byte, len("secret-proxy:"))
	n, _ := io.ReadFull(resp.Body, head)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	switch {
	case string(head[:n]) == "secret-proxy:":
		return probeResult{resp.StatusCode, true, *id, ""}, nil
	case *id == "":
		return probeResult{resp.StatusCode, false, "", ""}, nil // redirected to another host
	case resp.StatusCode != http.StatusUnauthorized:
		return probeResult{}, fmt.Errorf("check_url answered %d to an NTLM login's first step; point check_url at a path that needs the login", resp.StatusCode)
	}
	var challenge []byte
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if m, t, _ := ntlmToken(v); t == ntlmChallenge {
			challenge = m
		}
	}
	if challenge == nil {
		return probeResult{}, errors.New("check_url answered 401 without an NTLM challenge (a server that offers only Negotiate/Kerberos can't take a proxied login)")
	}
	auth, err := ntlmClientAuthenticate(challenge, s.NTLM.Username, s.NTLM.Domain, s.Placeholder)
	if err != nil {
		return probeResult{}, fmt.Errorf("check_url's NTLM challenge: %w", err)
	}
	if req, err = http.NewRequestWithContext(req.Context(), http.MethodGet, resp.Request.URL.String(), nil); err != nil {
		return probeResult{}, err
	}
	*id = newCheckID()
	req.Header.Set(checkIDHeader, *id)
	req.Header.Set("Authorization", "NTLM "+base64.StdEncoding.EncodeToString(auth))
	return sendProbe(client, req, id)
}

// ntlmClientFlags: Unicode, NTLM, extended session security, target info,
// 128 and 56 bit, always sign; what common NTLMv2 clients ask.
const ntlmClientFlags = 0xa0888205

func ntlmClientNegotiate() []byte {
	m := make([]byte, 32)
	copy(m, ntlmSig)
	binary.LittleEndian.PutUint32(m[8:], ntlmNegotiate)
	binary.LittleEndian.PutUint32(m[12:], ntlmClientFlags)
	return m
}

// ntlmClientAuthenticate answers challenge as user in domain (the
// server's own when ""), NTLMv2 with no MIC and no key exchange.
func ntlmClientAuthenticate(challenge []byte, user, domain, password string) ([]byte, error) {
	sc, ok := ntlmChallengeOf(challenge)
	if !ok {
		return nil, errors.New("not an NTLM CHALLENGE")
	}
	t0, t1, ok1 := ntlmField(challenge, 12)
	i0, i1, ok2 := ntlmField(challenge, 40)
	if !ok1 || !ok2 || len(challenge) < 24 {
		return nil, errors.New("a CHALLENGE with a field out of bounds")
	}
	flags := binary.LittleEndian.Uint32(challenge[20:])
	if domain == "" {
		domain = ntlmString(challenge[t0:t1], flags&ntlmUnicode != 0)
	}
	info := challenge[i0:i1]
	stamp := make([]byte, 8)
	binary.LittleEndian.PutUint64(stamp, uint64(time.Now().UnixNano()/100+116444736000000000))
	for i := 0; i+4 <= len(info); {
		id, n := binary.LittleEndian.Uint16(info[i:]), int(binary.LittleEndian.Uint16(info[i+2:]))
		if id == 7 && n == 8 && i+12 <= len(info) { // MsvAvTimestamp: the server's clock
			copy(stamp, info[i+4:i+12])
		}
		if id == 0 {
			break
		}
		i += 4 + n
	}
	cc := make([]byte, 8)
	if _, err := rand.Read(cc); err != nil {
		return nil, err
	}
	var blob bytes.Buffer
	blob.Write([]byte{1, 1, 0, 0, 0, 0, 0, 0})
	blob.Write(stamp)
	blob.Write(cc)
	blob.Write(make([]byte, 4))
	blob.Write(info)
	blob.Write(make([]byte, 4))
	key := ntowfv2(password, user, domain)
	nt := append(hmacMD5(key, sc, blob.Bytes()), blob.Bytes()...)
	payload := [][]byte{make([]byte, 24), nt, utf16le(domain), utf16le(user), nil, nil} // LM, NT, domain, user, workstation, session key
	m := make([]byte, 64)
	copy(m, ntlmSig)
	binary.LittleEndian.PutUint32(m[8:], ntlmAuthenticate)
	off := 64
	for i, p := range payload {
		f := 12 + 8*i
		binary.LittleEndian.PutUint16(m[f:], uint16(len(p)))   //nolint:gosec // G115: NTLM fields are short
		binary.LittleEndian.PutUint16(m[f+2:], uint16(len(p))) //nolint:gosec // G115: NTLM fields are short
		binary.LittleEndian.PutUint32(m[f+4:], uint32(off))
		off += len(p)
	}
	binary.LittleEndian.PutUint32(m[60:], flags&ntlmClientFlags|ntlmUnicode)
	msg := bytes.NewBuffer(m)
	for _, p := range payload {
		msg.Write(p)
	}
	return msg.Bytes(), nil
}
