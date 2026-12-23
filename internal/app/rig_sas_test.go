package app

import (
	"strings"
	"testing"
)

// TestRigAzureSAS: SAS tokens Microsoft's SDKs make with the placeholder
// as the account key work against Azurite through the proxy, which signs
// them again with the real key: an account SAS the blob SDK uses for a
// container, an upload and a listing; a blob SAS read with plain
// requests; a table SAS the tables SDK queries with. A SAS made with the
// real key (one the owner hands out) goes through untouched.
func TestRigAzureSAS(t *testing.T) {
	r := needRig(t, "azurite")
	const blobHost, tableHost = "azurite.rig.proxytest.invalid", "aztable.rig.proxytest.invalid"
	const ph = "cHJveHltYW5hZ2VkIFJJR19BWlVSRV9LRVkgcGxhY2Vob2xkZXIsIDY0IGJ5dGVzIGxvbmcuLi4uLi4uLi4u"
	e := newTestEnv(t)
	r.route(e, blobHost, "azurite")
	r.routeTo(e, tableHost+":443", r.port(t, "azurite", "8444"))
	e.store(t, "RIG_AZURE_KEY", rigAzureKey)
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_AZURE_KEY", Placeholder: ph, Hosts: []string{blobHost, tableHost}, Azure: &Azure{Account: "rigaccount"}})
	})
	e.rebundle(t, r.caPEM())
	out, err := rigPython(t, e.optIn(t), []string{"azure-storage-blob==12.31.1", "azure-data-tables==12.7.0", "requests"}, `
import os, sys, requests
from datetime import datetime, timedelta, timezone
from azure.core.credentials import AzureNamedKeyCredential, AzureSasCredential
from azure.storage.blob import BlobServiceClient, generate_account_sas, generate_blob_sas, ResourceTypes, AccountSasPermissions, BlobSasPermissions
from azure.data.tables import TableServiceClient, generate_table_sas, TableSasPermissions
key, real = os.environ["RIG_AZURE_KEY"], sys.argv[1]
B, T = "https://`+blobHost+`/rigaccount", "https://`+tableHost+`/rigaccount"
exp = datetime.now(timezone.utc) + timedelta(hours=1)
sas = generate_account_sas("rigaccount", key, ResourceTypes(service=True, container=True, object=True),
                           AccountSasPermissions(read=True, write=True, list=True, create=True), exp)
svc = BlobServiceClient(account_url=B, credential=sas)
c = svc.create_container("sas")
c.upload_blob("a.txt", b"sas ok", overwrite=True)
print("account sas", [b.name for b in c.list_blobs()])
bsas = generate_blob_sas("rigaccount", "sas", "a.txt", account_key=key, permission=BlobSasPermissions(read=True), expiry=exp)
r = requests.get(B + "/sas/a.txt?" + bsas, timeout=30)
print("blob sas", r.status_code, r.text)
owner = generate_blob_sas("rigaccount", "sas", "a.txt", account_key=real, permission=BlobSasPermissions(read=True), expiry=exp)
r = requests.get(B + "/sas/a.txt?" + owner, timeout=30)
print("owner sas", r.status_code, r.text)
TableServiceClient(endpoint=T, credential=AzureNamedKeyCredential("rigaccount", key)).create_table("sastable").create_entity({"PartitionKey": "p", "RowKey": "r", "v": "table sas ok"})
tsas = generate_table_sas(AzureNamedKeyCredential("rigaccount", key), "sastable", permission=TableSasPermissions(read=True), expiry=exp)
t = TableServiceClient(endpoint=T, credential=AzureSasCredential(tsas)).get_table_client("sastable")
print("table sas", t.get_entity("p", "r")["v"])
`, rigAzureKey)
	for _, want := range []string{"account sas ['a.txt']", "blob sas 200 sas ok", "owner sas 200 sas ok", "table sas table sas ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q", want)
		}
	}
	if t.Failed() || err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	noValue(t, "azure SAS", out)
}
