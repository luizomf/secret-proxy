package app

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestRigClientCert: curl, with no certificate of its own, reaches nginx
// requiring one (ssl_verify_client) over TLS 1.3 and 1.2, and nginx sees
// the certificate the proxy presented.
func TestRigClientCert(t *testing.T) {
	r := needRig(t, "nginx-mtls")
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	e := newTestEnv(t)
	host13, host12 := "mtls.rig.proxytest.invalid", "mtls12.rig.proxytest.invalid"
	r.routeTo(e, host13+":443", r.port(t, "nginx-mtls", "8443"))
	r.routeTo(e, host12+":443", r.port(t, "nginx-mtls", "8444"))
	e.rebundle(t, r.caPEM())
	curl := func(host string, args ...string) string {
		// optIn snapshots the bundle: after each rebundle, a fresh one.
		env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, e.optIn(t)...)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "curl", append([]string{"-sS", "--max-time", "10", "https://" + host + "/whoami"}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("curl %s: %v\n%s", host, err, out)
		}
		return string(out)
	}
	// Not bound yet: nginx sees no certificate (the tunnel is the
	// client's own TLS).
	if out := curl(host13); !strings.Contains(out, "verify=NONE") {
		t.Fatalf("before binding: %s", out)
	}
	certPEM, keyPEM := r.clientPair(t, "rig-agent")
	e.addClientCert(t, Secret{Name: "RIG_CERT", Hosts: []string{host13, host12}, ClientCert: filepath.Join(e.dir, "rig-agent.crt")}, certPEM, string(keyPEM))
	e.rebundle(t, r.caPEM())
	for host, proto := range map[string]string{host13: "TLSv1.3", host12: "TLSv1.2"} {
		if out := curl(host); !strings.Contains(out, "dn=CN=rig-agent verify=SUCCESS proto="+proto) {
			t.Errorf("%s: %s", host, out)
		}
	}
	// A second certificate for the same hosts: each client picks one by
	// its placeholder in Secret-Proxy-Cert; with none, both apply and
	// the request is refused.
	const phA, phB = "ra-proxymanagedRIGCERTA000000", "rb-proxymanagedRIGCERTB000000"
	e.editConfig(t, func(c *Config) { c.secret("RIG_CERT").Placeholder = phA })
	certB, keyB := r.clientPair(t, "rig-agent-b")
	e.addClientCert(t, Secret{Name: "RIG_CERT_B", Placeholder: phB, Hosts: []string{host13, host12}, ClientCert: filepath.Join(e.dir, "rig-agent-b.crt")}, certB, string(keyB))
	for ph, cn := range map[string]string{phA: "rig-agent", phB: "rig-agent-b"} {
		for host, proto := range map[string]string{host13: "TLSv1.3", host12: "TLSv1.2"} {
			if out := curl(host, "-H", "Secret-Proxy-Cert: "+ph); !strings.Contains(out, "dn=CN="+cn+" verify=SUCCESS proto="+proto) {
				t.Errorf("%s with %s's placeholder: %s", host, cn, out)
			}
		}
	}
	if out := curl(host13); !strings.Contains(out, "both apply") {
		t.Errorf("no header: %s", out)
	}
}

// TestRigKubectl: kubectl with a kubeconfig that holds no credentials (a
// dummy token, so kubectl doesn't stop to ask for a username; the proxy's
// CA) is the cluster's admin, through the proxy presenting
// the admin certificate of k3s's own kubeconfig, its key stored straight
// from client-key-data, and trusting the cluster's CA for it alone
// (server_ca).
func TestRigKubectl(t *testing.T) {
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
	if !x509.NewCertPool().AppendCertsFromPEM(caPEM) || len(certPEM) == 0 {
		t.Fatal("k3s.yaml: no CA or client certificate")
	}
	must(t, os.WriteFile(filepath.Join(e.dir, "k3s-ca.pem"), caPEM, 0o644))
	e.rebundle(t, caPEM) // kubectl's own trust, while the host is tunneled
	kubeconfig := filepath.Join(t.TempDir(), "agent.yaml")
	must(t, os.WriteFile(kubeconfig, []byte(`apiVersion: v1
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
`), 0o600))
	env := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "KUBECONFIG=" + kubeconfig}, e.optIn(t)...)
	kubectl := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "kubectl", args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// Not bound: tunneled, and the apiserver sees nobody (a 401, on which
	// kubectl asks for a username).
	if out, err := kubectl("auth", "whoami"); err == nil || !strings.Contains(out, "Unauthorized") && !strings.Contains(out, "Username") {
		t.Fatalf("before binding: %v %s", err, out)
	}
	e.addClientCert(t, Secret{Name: "KUBE_ADMIN", Hosts: []string{host + ":8443"}, ClientCert: "kube-admin.crt", ServerCA: "k3s-ca.pem"},
		certPEM, admin["client-key-data"])
	e.rebundle(t)
	// A fresh k3s may still be bootstrapping its RBAC and namespaces: a
	// moment's retry.
	var who, ns string
	var err error
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if who, err = kubectl("auth", "whoami", "-o", "jsonpath={.status.userInfo.username}"); err != nil {
			continue
		}
		if ns, err = kubectl("get", "namespaces", "-o", "name"); err == nil && strings.Contains(ns, "namespace/kube-system") {
			break
		}
	}
	if who != "system:admin" || !strings.Contains(ns, "namespace/kube-system") {
		t.Fatalf("whoami %q, namespaces %q: %v\n%s", who, ns, err, e.logBuf)
	}
	if out, err := kubectl("create", "configmap", "rig-check", "--from-literal=a=b"); err != nil {
		t.Errorf("create a configmap: %v %s", err, out)
	}
}

// kubeconfigFields reads the first value of each "key: value" line of a
// kubeconfig (k3s writes one cluster and one user), waiting for k3s to
// write it.
func kubeconfigFields(t *testing.T, path string) map[string]string {
	t.Helper()
	var b []byte
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if b, _ = os.ReadFile(path); strings.Contains(string(b), "client-key-data") {
			break
		}
	}
	out := map[string]string{}
	for line := range strings.SplitSeq(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if _, seen := out[k]; ok && !seen {
			out[k] = strings.TrimSpace(v)
		}
	}
	if out["client-key-data"] == "" {
		t.Fatalf("%s: no client-key-data", path)
	}
	return out
}
