package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Real servers for json_base64 locations and for token answers in form
// and XML (locate_base64.go, respond_formats.go).

const (
	phKubeVal   = "kv-proxymanagedKUBEVAL0000000000"
	realKubeVal = "kv-REAL+/kube-value-0123456789"
)

// TestRigKubectlSecretData: kubectl create secret generic
// --from-literal sends data base64, as every client of a Secret does; the
// proxy swaps the placeholder in it, and the apiserver stores the realV
// value. What comes back through the proxy (the create's answer, a get)
// reads as the placeholder; read straight from the apiserver, it's realV.
func TestRigKubectlSecretData(t *testing.T) {
	r := needRig(t, "k3s")
	if _, err := exec.LookPath("kubectl"); err != nil {
		t.Skip("kubectl not installed")
	}
	admin := kubeconfigFields(t, filepath.Join(r.dir, "out", "k3s.yaml"))
	e := newTestEnv(t)
	const host = "k3s.rig.proxytest.invalid"
	r.routeTo(e, host+":8443", r.ports["k3s"])
	caPEM, _ := base64.StdEncoding.DecodeString(admin["certificate-authority-data"])
	certPEM, _ := base64.StdEncoding.DecodeString(admin["client-certificate-data"])
	keyPEM, _ := base64.StdEncoding.DecodeString(admin["client-key-data"])
	writeFile(t, filepath.Join(e.dir, "k3s-ca.pem"), caPEM)
	e.rebundle(t, caPEM) // kubectl's own trust, as in TestRigKubectl
	kubeconfig := filepath.Join(t.TempDir(), "agent.yaml")
	writeFile(t, kubeconfig, []byte(`apiVersion: v1
kind: Config
clusters:
- name: rig
  cluster:
    server: https://`+host+`:8443
    certificate-authority: `+e.bundle+`
users:
- name: agent
  user: {token: unused}
contexts:
- name: rig
  context: {cluster: rig, user: agent}
current-context: rig
`))
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "KUBECONFIG=" + kubeconfig}, e.optIn(t)...)
	kubectl := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "kubectl", args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	e.addClientCert(t, Secret{Name: "KUBE_ADMIN", Hosts: []string{host + ":8443"}, ClientCert: "kube-admin.crt", ServerCA: "k3s-ca.pem"},
		certPEM, admin["client-key-data"])
	e.store(t, "KUBE_VAL", realKubeVal)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{
			Name: "KUBE_VAL", Placeholder: phKubeVal, Hosts: []string{host + ":8443"},
			JSONBase64: []string{"/data/token"}, JSON: []string{"/stringData/token"},
		})
	})
	e.located = append(e.located, realKubeVal)
	e.rebundle(t)
	// The apiserver itself, not through the proxy, as its admin.
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	direct := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: host,
	}}}
	stored := func(name string) string {
		resp, err := direct.Get("https://" + r.ports["k3s"] + "/api/v1/namespaces/default/secrets/" + name)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var s struct {
			Data map[string]string `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
			t.Fatal(err)
		}
		v, _ := base64.StdEncoding.DecodeString(s.Data["token"])
		return string(v)
	}
	// A fresh k3s may still be bootstrapping: a moment's retry.
	var out string
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if out, err = kubectl("create", "secret", "generic", "rig-b64", "--from-literal=token="+phKubeVal, "-o", "json"); err == nil {
			break
		}
	}
	if err != nil || strings.Contains(out, base64.StdEncoding.EncodeToString([]byte(realKubeVal))) || !strings.Contains(out, base64.StdEncoding.EncodeToString([]byte(phKubeVal))) {
		t.Fatalf("create: %v %s\n%s", err, out, e.logBuf)
	}
	if v := stored("rig-b64"); v != realKubeVal {
		t.Fatalf("the apiserver stored %q, want the realV value\n%s\n%s", v, out, e.logBuf)
	}
	out, err = kubectl("get", "secret", "rig-b64", "-o", "jsonpath={.data.token}")
	if v, _ := base64.StdEncoding.DecodeString(out); err != nil || string(v) != phKubeVal {
		t.Errorf("get through the proxy: %v %q", err, out)
	}
	// stringData (plain) stores it too, and the create's answer, which
	// holds it in data (base64), reads as the placeholder.
	manifest := filepath.Join(t.TempDir(), "s.json")
	writeFile(t, manifest, []byte(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"rig-plain"},"stringData":{"token":"`+phKubeVal+`"}}`))
	if out, err := kubectl("create", "-f", manifest, "-o", "json"); err != nil || stored("rig-plain") != realKubeVal ||
		strings.Contains(out, base64.StdEncoding.EncodeToString([]byte(realKubeVal))) || !strings.Contains(out, base64.StdEncoding.EncodeToString([]byte(phKubeVal))) {
		t.Errorf("stringData: %v %s", err, out)
	}
	// A placeholder inside a bigger value: refused, nothing created.
	if out, err := kubectl("create", "secret", "generic", "rig-env", "--from-literal=token=export X="+phKubeVal); err == nil || !strings.Contains(out, "KUBE_VAL") {
		t.Errorf("a placeholder inside a value: %v %s", err, out)
	}
}

// TestRigSecretManagerCRC: Secret Manager's addVersion as gcloud sends it
// (payload.data base64, with an echo's newline, and its CRC32C as a
// decimal string): google-crc32c checks the checksum the proxy
// recomputes, and the stored bytes are the realV value's. Reading the
// version back through the proxy gives the placeholder.
func TestRigSecretManagerCRC(t *testing.T) {
	r := needRig(t, "pyapi")
	e := newTestEnv(t)
	const host = "api.rig.proxytest.invalid"
	r.route(e, host, "pyapi")
	e.withBase64(t)
	e.editConfig(t, func(c *Config) {
		for i := range c.Secrets {
			if c.Secrets[i].Name == "B64_KEY" || c.Secrets[i].Name == "TEST_KEY" {
				c.Secrets[i].Hosts = append(c.Secrets[i].Hosts, host)
			}
		}
	})
	const realV = "bk-REAL+/B64value-0123456789"
	hdr := map[string]string{"Authorization": "Bearer " + ph, "Content-Type": "application/json", "X-Rig-Id": "gsm-add"}
	body := `{"payload":{"data":"` + b64(phB64+"\n") + `","dataCrc32c":"` + crcS(phB64+"\n") + `"}}`
	code, out := e.status("POST", "https://"+host+"/v1/projects/p/secrets/s:addVersion", hdr, body)
	if v := r.view("pyapi", "gsm-add", 3*time.Second); code != 200 || fmt.Sprint(v["plain"]) != fmt.Sprint([]string{realV + "\n"}) || len(v["err"]) > 0 {
		t.Fatalf("addVersion: %d %s; the server read %v", code, out, v)
	}
	code, out = e.status("GET", "https://"+host+"/v1/projects/p/secrets/s/versions/latest:access", hdr, "")
	if code != 200 || !strings.Contains(out, b64(phB64+"\n")) || strings.Contains(out, b64(realV+"\n")) {
		t.Errorf("access: %d %s", code, out)
	}
	// The checksum is held to the bytes sent: a wrong one is refused
	// before it leaves.
	hdr["X-Rig-Id"] = "gsm-bad"
	bad := `{"payload":{"data":"` + b64(phB64) + `","dataCrc32c":"1"}}`
	if code, out := e.status("POST", "https://"+host+"/v1/projects/p/secrets/s:addVersion", hdr, bad); code != http.StatusForbidden || !strings.Contains(out, "CRC32C") {
		t.Errorf("wrong checksum: %d %s", code, out)
	}
}

// TestRigOAuthFormAnswer: GitHub's OAuth token endpoint answers
// form-encoded; the token in it is minted like a JSON one, the answer
// stays a form (url.ParseQuery reads it, as golang.org/x/oauth2 does), and
// the minted placeholder works toward the API.
func TestRigOAuthFormAnswer(t *testing.T) {
	r := needRig(t, "pyapi")
	e := newTestEnv(t)
	const host, apiH = "oauth.rig.proxytest.invalid", "api.rig.proxytest.invalid"
	r.route(e, host, "pyapi")
	r.route(e, apiH, "pyapi")
	const phCS = "cs-proxymanagedRIGCLIENT00000000"
	e.store(t, "GH_CS", "cs-RIGREAL-client-secret-0123456789")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "GH_CS", Placeholder: phCS, Hosts: []string{host}, Form: []string{"client_secret"}, Scope: []string{"/login/oauth/access_token"}},
			Secret{
				Name: "GH_AT", Placeholder: "at-proxymanagedRIGACCESS00000000", Hosts: []string{apiH}, Headers: []string{"Authorization"},
				IssuedBy: &IssuedBy{URL: "https://" + host + "/login/oauth/access_token", JSON: []string{"/access_token"}},
			})
	})
	code, out := e.status("POST", "https://"+host+"/login/oauth/access_token",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded", "X-Rig-Id": "gh-token"}, "client_id=x&client_secret="+phCS+"&code=c")
	q, err := url.ParseQuery(out)
	at := q.Get("access_token")
	if code != 200 || err != nil || !strings.HasPrefix(at, "minted-proxymanagedGH-AT-") || q.Get("scope") != "repo" || strings.Contains(out, "RIGREAL") {
		t.Fatalf("token answer: %d %q", code, out)
	}
	if code, out := e.status("GET", "https://"+apiH+"/user", map[string]string{"Authorization": "Bearer " + at, "X-Rig-Id": "gh-user"}, ""); code != 200 {
		t.Errorf("minted token toward the API: %d %s", code, out)
	}
}

// signAWS signs req (its body read and put back) as an AWS SDK would,
// with keyID and secret, for service in us-east-1.
func signAWS(req *http.Request, keyID, secret, service string) {
	now := time.Now().UTC()
	j := &sigJob{amzDate: now.Format(amzDateLayout), auth: sigAuth{
		keyID: keyID, date: now.Format("20060102"), region: "us-east-1", service: service,
		signed: []string{"content-type", "host", "x-amz-date"},
	}}
	if req.Header.Get("X-Amz-Target") != "" {
		j.auth.signed = append(j.auth.signed, "x-amz-target")
		slices.Sort(j.auth.signed)
	}
	req.Header.Set("X-Amz-Date", j.amzDate)
	var b []byte
	if req.Body != nil {
		b, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(strings.NewReader(string(b)))
	}
	j.payload = sha256Hex(b)
	sig := j.signature(deriveKey(secret, j.auth), req.Method, req.URL.EscapedPath(), req.URL.RawQuery, req.Header, req.Host)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keyID+"/"+j.auth.scope()+", SignedHeaders="+strings.Join(j.auth.signed, ";")+", Signature="+sig)
}

// TestRigMotoKMSAndIAM: moto checks every SigV4 signature against the
// keys its IAM issued.
//   - KMS Encrypt with Plaintext base64 (AWS's JSON protocol): the proxy
//     swaps the value and signs the new body; a Decrypt straight to moto
//     gives the realV value, one through the proxy the placeholder's.
//   - IAM CreateAccessKey answers XML: both halves of the new key are
//     stored, the client sees the placeholders, and a request signed with
//     them passes moto's check as the new key.
func TestRigMotoKMSAndIAM(t *testing.T) {
	r := needRig(t, "moto")
	e := newTestEnv(t)
	const host = "moto.rig.proxytest.invalid"
	r.route(e, host, "moto")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(r.caPEM())
	direct := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: host}}}
	send := func(c *http.Client, base, keyID, secret, service, target, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, base+"/", strings.NewReader(body))
		req.Host = host
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		if target != "" {
			req.Header.Set("Content-Type", "application/x-amz-json-1.1")
			req.Header.Set("X-Amz-Target", target)
		}
		signAWS(req, keyID, secret, service)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	moto := "https://" + r.ports["moto"]
	// The admin, in moto's 3 unsigned actions.
	for _, a := range []string{
		"Action=CreateUser&UserName=admin&Version=2010-05-08",
		"Action=PutUserPolicy&UserName=admin&PolicyName=all&Version=2010-05-08&PolicyDocument=" + url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`),
	} {
		if code, out := send(direct, moto, "AKIASETUP", "setup", "iam", "", a); code != 200 {
			t.Fatalf("setup: %d %s", code, out)
		}
	}
	code, out := send(direct, moto, "AKIASETUP", "setup", "iam", "", "Action=CreateAccessKey&UserName=admin&Version=2010-05-08")
	id, secret := xmlText(out, "AccessKeyId"), xmlText(out, "SecretAccessKey")
	if code != 200 || id == "" || secret == "" {
		t.Fatalf("admin key: %d %s", code, out)
	}
	if code, _ := send(direct, moto, id, "wrong", "iam", "", "Action=ListUsers&Version=2010-05-08"); code != http.StatusForbidden {
		t.Fatalf("moto doesn't check signatures: %d", code)
	}
	const phAdminID, phAdminSecret = "AKIAPROXYMANAGEDADMN", "as-proxymanagedADMINSECRET0000000000000"
	const phNewID, phNewSecret = "AKIAPROXYMANAGEDNEW0", "ns-proxymanagedNEWSECRET000000000000000"
	e.store(t, "ADMIN_ID", id)
	e.store(t, "ADMIN_SECRET", secret)
	e.store(t, "KMS_VAL", realKubeVal)
	akPath := "/CreateAccessKeyResponse/CreateAccessKeyResult/AccessKey/"
	e.editConfig(t, func(c *Config) {
		hosts := []string{host}
		c.Secrets = append(c.Secrets,
			Secret{Name: "ADMIN_ID", Placeholder: phAdminID, Hosts: hosts, SigV4: &SigV4{SecretKey: "ADMIN_SECRET"}},
			Secret{Name: "ADMIN_SECRET", Placeholder: phAdminSecret, Hosts: hosts},
			Secret{Name: "KMS_VAL", Placeholder: phKubeVal, Hosts: hosts, JSONBase64: []string{"/Plaintext"}},
			Secret{
				Name: "NEW_ID", Placeholder: phNewID, Hosts: hosts, SigV4: &SigV4{SecretKey: "NEW_SECRET"},
				IssuedBy: &IssuedBy{URL: "https://" + host + "/", Method: "POST", Store: true, Answer: "xml", JSON: []string{akPath + "AccessKeyId"}},
			},
			Secret{
				Name: "NEW_SECRET", Placeholder: phNewSecret, Hosts: hosts,
				IssuedBy: &IssuedBy{URL: "https://" + host + "/", Method: "POST", Store: true, Answer: "xml", JSON: []string{akPath + "SecretAccessKey"}},
			})
	})
	e.located = append(e.located, id, secret, realKubeVal)
	proxy := e.client()
	via := "https://" + host
	code, out = send(proxy, via, phAdminID, phAdminSecret, "kms", "TrentService.CreateKey", `{}`)
	var key struct {
		KeyMetadata struct {
			KeyID string `json:"KeyId"`
		} `json:"KeyMetadata"`
	}
	if err := json.Unmarshal([]byte(out), &key); err != nil || code != 200 || key.KeyMetadata.KeyID == "" {
		t.Fatalf("CreateKey through the proxy: %d %s\n%s", code, out, e.logBuf)
	}
	code, out = send(proxy, via, phAdminID, phAdminSecret, "kms", "TrentService.Encrypt",
		`{"KeyId":"`+key.KeyMetadata.KeyID+`","Plaintext":"`+b64(phKubeVal)+`"}`)
	var enc struct {
		CiphertextBlob string `json:"CiphertextBlob"`
	}
	if err := json.Unmarshal([]byte(out), &enc); err != nil || code != 200 || enc.CiphertextBlob == "" {
		t.Fatalf("Encrypt: %d %s", code, out)
	}
	decrypt := `{"CiphertextBlob":"` + enc.CiphertextBlob + `"}`
	code, out = send(direct, moto, id, secret, "kms", "TrentService.Decrypt", decrypt)
	var dec struct {
		Plaintext string `json:"Plaintext"`
	}
	if err := json.Unmarshal([]byte(out), &dec); err != nil || code != 200 || dec.Plaintext != b64(realKubeVal) {
		t.Fatalf("KMS encrypted %q, want the realV value", dec.Plaintext)
	}
	if code, out = send(proxy, via, phAdminID, phAdminSecret, "kms", "TrentService.Decrypt", decrypt); code != 200 || !strings.Contains(out, b64(phKubeVal)) {
		t.Errorf("Decrypt through the proxy: %d %s", code, out)
	}
	// IAM: a new key, stored whole; the client sees placeholders.
	code, out = send(proxy, via, phAdminID, phAdminSecret, "iam", "", "Action=CreateAccessKey&UserName=admin&Version=2010-05-08")
	if code != 200 || xmlText(out, "AccessKeyId") != phNewID || xmlText(out, "SecretAccessKey") != phNewSecret {
		t.Fatalf("CreateAccessKey through the proxy: %d %s\n%s", code, out, e.logBuf)
	}
	newID, newSecret := e.stored(t, "NEW_ID"), e.stored(t, "NEW_SECRET")
	e.located = append(e.located, newID, newSecret)
	if !strings.HasPrefix(newID, "AKIA") && !strings.HasPrefix(newID, "ASIA") || len(newSecret) < 20 {
		t.Fatalf("stored %d and %d characters", len(newID), len(newSecret))
	}
	// Another action at POST / passes, its answer under another root.
	if code, out = send(proxy, via, phAdminID, phAdminSecret, "iam", "", "Action=ListUsers&Version=2010-05-08"); code != 200 || !strings.Contains(out, "<ListUsersResponse") {
		t.Errorf("ListUsers: %d %s", code, out)
	}
	// The new key at work: signed with its placeholders, verified by moto.
	if code, out = send(proxy, via, phNewID, phNewSecret, "iam", "", "Action=GetUser&Version=2010-05-08"); code != 200 || strings.Contains(out, newID) {
		t.Errorf("the new key through the proxy: %d %s", code, out)
	}
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// xmlText is the text of the first <name> element in s.
func xmlText(s, name string) string {
	_, rest, ok := strings.Cut(s, "<"+name+">")
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, "</"+name+">")
	return v
}
