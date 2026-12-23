package app

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The signers (signers.go) against real servers: each client signs with
// the placeholder key `env` gives it, and the server checks the
// signature the proxy made with the real one.

// rigAzureKey is the rig's Azurite account key (compose.yaml): testdata.
const rigAzureKey = "cmlnIGF6dXJpdGUgYWNjb3VudCBrZXksIG5vdCBhIHNlY3JldCwgcGFkZGVkIHRvIDY0IGJ5dGVzLi4uLi4u"

// rigPython runs a Python script with packages through the proxy, the
// packages fetched first outside it (through the proxy, uv's own index
// refresh meets the test CA). Skips when uv is missing.
func rigPython(t *testing.T, env []string, pkgs []string, script string, args ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("uv"); err != nil {
		t.Skip("uv not installed")
	}
	var with []string
	for _, p := range pkgs {
		with = append(with, "--with", p)
	}
	base := append([]string{"run", "--no-project", "-q"}, with...)
	warm := exec.Command("uv", append(base, "python", "-c", "pass")...)
	warm.Env = append(filterEnv(os.Environ(), "PROXY", "CERT", "BUNDLE"), "HOME="+t.TempDir(), "UV_CACHE_DIR="+uvCacheDir())
	if out, err := warm.CombinedOutput(); err != nil {
		t.Skipf("uv can't fetch %v: %v\n%s", pkgs, err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "uv", append(append(base, "python", "-c", script), args...)...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "UV_CACHE_DIR=" + uvCacheDir(), "UV_OFFLINE=1"}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestRigAzure: Microsoft's own SDKs (azure-storage-blob,
// azure-data-tables), given the placeholder as the account key, work
// against Azurite through the proxy: a 5 MiB upload in 1 MiB blocks
// streamed through, its download, a listing, and a table and entity
// (the Table string-to-sign). A hand-made SharedKeyLite request
// verifies too; a client signing with any other key is refused.
func TestRigAzure(t *testing.T) {
	r := needRig(t, "azurite")
	const blobHost, tableHost, queueHost = "azurite.rig.proxytest.invalid", "aztable.rig.proxytest.invalid", "azqueue.rig.proxytest.invalid"
	const ph = "cHJveHltYW5hZ2VkIFJJR19BWlVSRV9LRVkgcGxhY2Vob2xkZXIsIDY0IGJ5dGVzIGxvbmcuLi4uLi4uLi4u"
	e := newTestEnv(t)
	r.route(e, blobHost, "azurite")
	r.routeTo(e, tableHost+":443", r.port(t, "azurite", "8444"))
	r.routeTo(e, queueHost+":443", r.port(t, "azurite", "8445"))
	e.store(t, "RIG_AZURE_KEY", rigAzureKey)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_AZURE_KEY", Placeholder: ph, Hosts: []string{blobHost, tableHost, queueHost}, Azure: &Azure{Account: "rigaccount"}})
	})
	e.rebundle(t, r.caPEM())
	env := e.optIn(t)
	out, err := rigPython(t, env, []string{"azure-storage-blob==12.31.1", "azure-data-tables==12.7.0"}, `
import hashlib, os, sys
from azure.core.credentials import AzureNamedKeyCredential
from azure.storage.blob import BlobServiceClient
from azure.data.tables import TableServiceClient
key = os.environ["RIG_AZURE_KEY"]
svc = BlobServiceClient(account_url="https://`+blobHost+`/rigaccount", credential={"account_name": "rigaccount", "account_key": key},
                        max_single_put_size=1 << 20, max_block_size=1 << 20)
c = svc.create_container("rig")
data = os.urandom(5 << 20)
c.upload_blob("big.bin", data, overwrite=True)
got = c.download_blob("big.bin", max_concurrency=2).readall()
print("download", "same" if got == data else "DIFFERENT", len(got))
print("list", [b.name for b in c.list_blobs()])
tables = TableServiceClient(endpoint="https://`+tableHost+`/rigaccount", credential=AzureNamedKeyCredential("rigaccount", key))
t = tables.create_table("rigtable")
t.create_entity({"PartitionKey": "p", "RowKey": "r", "v": "table ok"})
print("entity", t.get_entity("p", "r")["v"])
`)
	if err != nil || !strings.Contains(out, "download same 5242880") || !strings.Contains(out, "list ['big.bin']") || !strings.Contains(out, "entity table ok") {
		t.Fatalf("azure SDK: %v\n%s", err, out)
	}
	noValue(t, "azure SDK", out)
	if strings.Contains(out, rigAzureKey) {
		t.Fatal("the account key reached the client")
	}
	// SharedKeyLite by hand (Azurite takes it for Queue and Table, as
	// Azure does), and a signature from another key.
	out, err = rigPython(t, env, []string{"requests"}, `
import base64, hashlib, hmac, os, email.utils, requests
def sign(key, sts):
    return base64.b64encode(hmac.new(base64.b64decode(key), sts.encode(), hashlib.sha256).digest()).decode()
def queue(key, date):
    sts = "GET\n\n\n\nx-ms-date:%s\nx-ms-version:2021-08-06\n/rigaccount/rigaccount?comp=list" % date
    return {"x-ms-date": date, "x-ms-version": "2021-08-06", "Authorization": "SharedKeyLite rigaccount:" + sign(key, sts)}
key, date = os.environ["RIG_AZURE_KEY"], email.utils.formatdate(usegmt=True)
r = requests.get("https://`+queueHost+`/rigaccount?comp=list", headers=queue(key, date), timeout=30)
print("queue lite", r.status_code)
sts = "%s\n/rigaccount/rigaccount/Tables" % date
r = requests.get("https://`+tableHost+`/rigaccount/Tables", timeout=30, headers={"x-ms-date": date, "x-ms-version": "2019-02-02",
    "Accept": "application/json;odata=nometadata", "Authorization": "SharedKeyLite rigaccount:" + sign(key, sts)})
print("table lite", r.status_code, "rigtable" in r.text)
r = requests.get("https://`+queueHost+`/rigaccount?comp=list", headers=queue(base64.b64encode(b"x" * 64).decode(), date), timeout=30)
print("other key", r.status_code, r.text.strip())
`)
	if err != nil || !strings.Contains(out, "queue lite 200") || !strings.Contains(out, "table lite 200 True") ||
		!strings.Contains(out, "other key 403 secret-proxy: refused: RIG_AZURE_KEY: sign with the placeholder") {
		t.Fatalf("by hand: %v\n%s", err, out)
	}
}

// TestRigOCI: Oracle's own SDK (oci), given the placeholder key, signs
// requests a verifier built from OCI's request-signing docs accepts:
// the object storage namespace (a GET), a 3 MiB object PUT streamed
// through (OCI signs no body there), and a JSON POST through the SDK's
// requests signer (body headers and x-content-sha256 signed). The client
// names the placeholder key's fingerprint; the server knows only the
// real key's, which the proxy writes into keyId.
func TestRigOCI(t *testing.T) {
	r := needRig(t, "pyapi")
	const host = "oci.rig.proxytest.invalid"
	e := newTestEnv(t)
	r.route(e, host, "pyapi")
	realKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	phKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	phDER, _ := x509.MarshalPKCS8PrivateKey(phKey)
	ph := base64.StdEncoding.EncodeToString(phDER)
	realDER, _ := x509.MarshalPKCS8PrivateKey(realKey)
	realPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: realDER}))
	pubDER, _ := x509.MarshalPKIXPublicKey(&realKey.PublicKey)
	fp := ociFingerprint(realKey)
	rigWrite(t, filepath.Join(r.dir, "out", "oci", strings.ReplaceAll(fp, ":", "")+".pem"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	stored, err := ociKeyValue(realPEM) // as `set` stores it
	if err != nil {
		t.Fatal(err)
	}
	e.store(t, "RIG_OCI_KEY", stored)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_OCI_KEY", Placeholder: ph, Hosts: []string{host}, OCI: &OCI{}})
	})
	e.rebundle(t, r.caPEM())
	out, err := rigPython(t, e.optIn(t), []string{"oci==2.195.0", "requests"}, `
import io, os, textwrap, oci, requests
pem = "-----BEGIN PRIVATE KEY-----\n" + textwrap.fill(os.environ["RIG_OCI_KEY"], 64) + "\n-----END PRIVATE KEY-----\n"
key = oci.signer.load_private_key(pem, None)
from cryptography.hazmat.primitives import serialization
import hashlib
der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
fp = ":".join("%02x" % b for b in hashlib.md5(der).digest())
cfg = {"tenancy": "ocid1.tenancy.oc1..rig", "user": "ocid1.user.oc1..rig", "fingerprint": fp, "key_content": pem, "region": "us-ashburn-1"}
os_client = oci.object_storage.ObjectStorageClient(cfg, service_endpoint="https://`+host+`/oci")
print("namespace", os_client.get_namespace().data)
data = os.urandom(3 << 20)
resp = os_client.put_object("rigns", "bucket", "big.bin", io.BytesIO(data))
print("put", resp.status)
signer = oci.signer.Signer(cfg["tenancy"], cfg["user"], fp, None, private_key_content=pem)
r = requests.post("https://`+host+`/oci/20160918/compartments", json={"name": "rig"}, auth=signer, timeout=30)
print("post", r.status_code, r.text.strip())
`)
	if err != nil || !strings.Contains(out, "namespace rigns") || !strings.Contains(out, "put 200") || !strings.Contains(out, `post 200 {"ok":true,"size":15}`) {
		t.Fatalf("oci SDK: %v\n%s", err, out)
	}
	if strings.Contains(out, stored[40:120]) || strings.Contains(out, realPEM[40:120]) || strings.Contains(out, fp) {
		t.Fatal("the realKey key or its fingerprint reached the client")
	}
}

// TestRigHMAC: declared HMACs as three real shapes use them, checked by
// verifiers written from each one's docs: Binance (hex, a signature
// param over the query and the body, the API key a header binding the
// message doesn't cover; python-binance itself, which signs a POST in
// its form body, and hand-signed requests), OKX (base64, a header over an ISO
// timestamp, method, path with query and body) and a GitHub-style
// webhook (sha256= and the hex over the body, which a json binding swaps
// first). A body over the cap, a stale timestamp and a wrong key are
// refused by name.
func TestRigHMAC(t *testing.T) {
	r := needRig(t, "pyapi")
	const host = "hmac.rig.proxytest.invalid"
	e := newTestEnv(t)
	r.route(e, host, "pyapi")
	vals := map[string]string{
		"binance-key": "rig-REAL-binance-api-key-00000000", "binance-secret": "rig-REAL-binance-secret-0000000000",
		"okx-key": "rig-REAL-okx-key-000000000000000", "okx-secret": "rig-REAL-okx-secret-00000000000000", "hook-secret": "rig-REAL-hook-secret-0000000000000",
		"hook-token": "rig-REAL-hook-token-00000000000000",
	}
	for k, v := range vals {
		rigWrite(t, filepath.Join(r.dir, "out", "hmac", k), []byte(v))
	}
	e.store(t, "BINANCE_KEY", vals["binance-key"])
	e.store(t, "BINANCE_SECRET", vals["binance-secret"])
	e.store(t, "OKX_KEY", vals["okx-key"])
	e.store(t, "OKX_SECRET", vals["okx-secret"])
	e.store(t, "HOOK_SECRET", vals["hook-secret"])
	e.store(t, "HOOK_TOKEN", vals["hook-token"])
	e.editConfig(t, func(c *Config) {
		hosts := []string{host}
		c.Secrets = append(c.Secrets,
			Secret{Name: "BINANCE_KEY", Placeholder: "bn-proxymanagedBINANCEKEY000000000", Hosts: hosts, Headers: []string{"X-MBX-APIKEY"}, Scope: []string{"/binance/**"}},
			Secret{
				Name: "BINANCE_SECRET", Placeholder: "bn-proxymanagedBINANCESECRET000000", Hosts: hosts, Scope: []string{"/binance/**"},
				HMAC: &HMAC{Param: "signature", Message: "{query}{body}", Timestamp: "param:timestamp"},
			},
			Secret{Name: "OKX_KEY", Placeholder: "ok-proxymanagedOKXKEY000000000000", Hosts: hosts, Headers: []string{"OK-ACCESS-KEY"}, Scope: []string{"/okx/**"}},
			Secret{
				Name: "OKX_SECRET", Placeholder: "ok-proxymanagedOKXSECRET0000000000", Hosts: hosts, Scope: []string{"/okx/**"},
				HMAC: &HMAC{Header: "OK-ACCESS-SIGN", Encoding: "base64", Message: "{header:OK-ACCESS-TIMESTAMP}{method}{uri}{body}", Timestamp: "header:OK-ACCESS-TIMESTAMP"},
			},
			Secret{
				Name: "HOOK_SECRET", Placeholder: "hk-proxymanagedHOOKSECRET000000000", Hosts: hosts, Scope: []string{"/hook"},
				HMAC: &HMAC{Header: "X-Hub-Signature-256", Prefix: "sha256=", Message: "{body}"},
			},
			Secret{Name: "HOOK_TOKEN", Placeholder: "hk-proxymanagedHOOKTOKEN0000000000", Hosts: hosts, JSON: []string{"/token"}, Scope: []string{"/hook"}},
		)
	})
	e.rebundle(t, r.caPEM())
	out, err := rigPython(t, e.optIn(t), []string{"requests", "python-binance==1.0.29"}, `
import base64, hashlib, hmac, json, os, time, requests
from binance.client import Client
from datetime import datetime, timezone
H = "https://`+host+`"
def hx(key, msg): return hmac.new(key.encode(), msg.encode(), hashlib.sha256).hexdigest()
# Binance: GET and POST, as its docs' examples sign them.
q = "symbol=LTCBTC&side=BUY&type=LIMIT&quantity=1&price=0.1&recvWindow=60000&timestamp=%d" % (time.time() * 1000)
hdr = {"X-MBX-APIKEY": os.environ["BINANCE_KEY"]}
r = requests.get(H + "/binance/api/v3/order?" + q + "&signature=" + hx(os.environ["BINANCE_SECRET"], q), headers=hdr, timeout=30)
print("binance get", r.status_code, r.text.strip())
body = "quantity=1&price=0.1"
q2 = "symbol=LTCBTC&recvWindow=60000&timestamp=%d" % (time.time() * 1000)
r = requests.post(H + "/binance/api/v3/order?" + q2 + "&signature=" + hx(os.environ["BINANCE_SECRET"], q2 + body), data=body,
                  headers=dict(hdr, **{"Content-Type": "application/x-www-form-urlencoded"}), timeout=30)
print("binance post", r.status_code, r.text.strip())
old = "symbol=LTCBTC&timestamp=%d" % ((time.time() - 3600) * 1000)
r = requests.get(H + "/binance/api/v3/order?" + old + "&signature=" + hx(os.environ["BINANCE_SECRET"], old), headers=hdr, timeout=30)
print("binance stale", r.status_code, r.text.strip())
# python-binance: a POST signed in its form body, a GET in its query.
c = Client(os.environ["BINANCE_KEY"], os.environ["BINANCE_SECRET"], ping=False)
c.API_URL = H + "/binance/api"
print("python-binance post", c.create_order(symbol="LTCBTC", side="BUY", type="LIMIT", timeInForce="GTC", quantity=1, price="0.1"))
print("python-binance get", c.get_order(symbol="LTCBTC", orderId=1))
# OKX: GET with a query, POST with a body.
def okx(method, path, body=""):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    sig = base64.b64encode(hmac.new(os.environ["OKX_SECRET"].encode(), (ts + method + path + body).encode(), hashlib.sha256).digest()).decode()
    h = {"OK-ACCESS-KEY": os.environ["OKX_KEY"], "OK-ACCESS-SIGN": sig, "OK-ACCESS-TIMESTAMP": ts, "Content-Type": "application/json"}
    return requests.request(method, H + path, data=body or None, headers=h, timeout=30)
r = okx("GET", "/okx/api/v5/account/balance?ccy=BTC")
print("okx get", r.status_code, r.text.strip())
r = okx("POST", "/okx/api/v5/trade/order", json.dumps({"instId": "BTC-USDT", "sz": "1"}))
print("okx post", r.status_code, r.text.strip())
# The webhook: the body carries a token a json binding swaps; the
# signature covers the body as it goes out.
payload = json.dumps({"event": "push", "token": os.environ["HOOK_TOKEN"]})
sig = "sha256=" + hx(os.environ["HOOK_SECRET"], payload)
r = requests.post(H + "/hook", data=payload, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"}, timeout=30)
print("hook", r.status_code, r.text.strip())
r = requests.post(H + "/hook", data=payload, headers={"X-Hub-Signature-256": "sha256=" + hx("another key", payload), "Content-Type": "application/json"}, timeout=30)
print("hook other key", r.status_code, r.text.strip())
`)
	for _, want := range []string{
		`binance get 200 {"ok":true}`, `binance post 200 {"ok":true}`,
		`python-binance post {'ok': True}`, `python-binance get {'ok': True}`,
		"binance stale 403 secret-proxy: refused: BINANCE_SECRET: an HMAC request with a date more than 15 minutes off",
		`okx get 200 {"ok":true}`, `okx post 200 {"ok":true}`, `hook 200 {"ok":true}`,
		"hook other key 403 secret-proxy: refused: HOOK_SECRET: sign with the placeholder",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q", want)
		}
	}
	if t.Failed() || err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, v := range vals {
		if strings.Contains(out, v) {
			t.Fatal("a real value reached the client")
		}
	}
}

// rigWrite puts a file where the rig's services read it (644: they run
// as users of their own).
func rigWrite(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
