package app

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// TestAzureSASVectors: SAS tokens Microsoft's SDKs made with Azurite's
// published key (azure-storage-blob 12.31.1, azure-storage-queue,
// azure-data-tables 12.7.0) verify in the layout they were made in, and
// sign again to the same signature; with another key, only sig changes.
// One the placeholder didn't make goes as it came.
func TestAzureSASVectors(t *testing.T) {
	c := &Config{Secrets: []Secret{{Name: "AZ", Placeholder: azureDevKey, Hosts: []string{"*.core.windows.net:443", "azurite.test:443"}, Azure: &Azure{Account: "devstoreaccount1"}}}}
	const acct = "devstoreaccount1."
	tests := []struct{ name, url string }{
		{"account SAS", "https://" + acct + "blob.core.windows.net/?comp=list&st=2026-12-21T09%3A00%3A00Z&se=2026-12-22T10%3A00%3A00Z&sp=rl&sv=2026-10-06&ss=b&srt=sco&sig=" + "Z%2BnK5t2yCDqiVCiZDjF0NWEJmv/%2B3KBFb/w3fsKQzG8%3D"},
		{"blob SAS", "https://" + acct + "blob.core.windows.net/cont/dir/a%20b.txt?se=2026-12-22T10%3A00%3A00Z&sp=r&sv=2026-10-06&sr=b&rsct=text/plain&sig=" + "HRsy49lccf8tSj9k5NtAWxV%2Ba9ky81Dm/J%2BOS9NDfik%3D"},
		{"container SAS on a blob", "https://" + acct + "blob.core.windows.net/cont/x.txt?se=2026-12-22T10%3A00%3A00Z&sp=rl&sv=2026-10-06&sr=c&sig=" + "UXXSuhZe0KAqSVOY268/eVA8OjHykLfJuPM5lZkEMbM%3D"},
		{"queue SAS", "https://" + acct + "queue.core.windows.net/q1/messages?se=2026-12-22T10%3A00%3A00Z&sp=r&sv=2026-10-06&sig=" + "zIeMek6WoO77e3KpwLOEtp0it/B6t4CTIRtNvF1YPLg%3D"},
		{"table SAS", "https://" + acct + "table.core.windows.net/MyTable()?se=2026-12-22T10%3A00%3A00Z&sp=r&sv=2019-02-02&tn=MyTable&sig=" + "eQpnOjaZP81UDTPK3kqK63%2BuOt%2B15f2ozHLlSoZp%2Bvo%3D"},
		{"path-style (Azurite)", "https://azurite.test/devstoreaccount1/cont/dir/a%20b.txt?se=2026-12-22T10%3A00%3A00Z&sp=r&sv=2026-10-06&sr=b&rsct=text/plain&sig=" + "HRsy49lccf8tSj9k5NtAWxV%2Ba9ky81Dm/J%2BOS9NDfik%3D"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, _ := url.Parse(tt.url)
			raw := "GET " + u.RequestURI() + " HTTP/1.1\r\nHost: " + u.Host + "\r\n\r\n"
			j, r, err := planRaw(t, c, raw)
			if err != nil || j == nil {
				t.Fatalf("the SDK's SAS refused or missed: %v", err)
			}
			client, _ := url.ParseQuery(u.RawQuery)
			out := resignOut(r)
			if err := j.sign(out, azureDevKey, nil); err != nil {
				t.Fatal(err)
			}
			if same, _ := url.ParseQuery(out.URL.RawQuery); same.Get("sig") != client.Get("sig") {
				t.Errorf("signed again with the same key: %s", out.URL.RawQuery)
			}
			other := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 64)))
			out = resignOut(r)
			if err := j.sign(out, other, nil); err != nil {
				t.Fatal(err)
			}
			got, _ := url.ParseQuery(out.URL.RawQuery)
			if got.Get("sig") == client.Get("sig") || len(got) != len(client) || got.Get("se") != client.Get("se") {
				t.Errorf("another key: %s", out.URL.RawQuery)
			}
		})
	}
	// A SAS the owner signed with the real key (another key here): the
	// client's own, as it came.
	foreign := strings.Replace(tests[1].url, "sig=HRsy", "sig=XRsy", 1)
	u, _ := url.Parse(foreign)
	if j, _, err := planRaw(t, c, "GET "+u.RequestURI()+" HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n"); j != nil || err != nil {
		t.Errorf("a SAS the placeholder didn't make: %v %v", j, err)
	}
}

// TestAzureSASOdd: a SAS the placeholder made, but that the server could
// read otherwise than the proxy signs it, is refused by name, never
// signed with the real key.
func TestAzureSASOdd(t *testing.T) {
	c := &Config{Secrets: []Secret{{Name: "AZ", Placeholder: azureDevKey, Hosts: []string{"*.core.windows.net:443"}, Azure: &Azure{Account: "devstoreaccount1"}}}}
	const blob = "https://devstoreaccount1.blob.core.windows.net/cont/dir/a%20b.txt?se=2026-12-22T10%3A00%3A00Z&sp=r&sv=2026-10-06&sr=b&rsct=text/plain&sig=" + "HRsy49lccf8tSj9k5NtAWxV%2Ba9ky81Dm/J%2BOS9NDfik%3D"
	// A line break in a field, signed with the placeholder as it reads.
	q := url.Values{"sp": {"r\nw"}, "se": {"2026-12-22T10:00:00Z"}, "sv": {"2026-10-06"}, "sr": {"b"}}
	key, _ := base64.StdEncoding.DecodeString(azureDevKey)
	q.Set("sig", azureSign(key, azureSASForms("devstoreaccount1", "devstoreaccount1.blob.core.windows.net", "/cont/x", q)[0]))
	for name, c2 := range map[string]struct{ url, want string }{
		"a field twice":      {blob + "&sp=rw", "sp parameter twice"},
		"sig's name escaped": {strings.Replace(blob, "&sig=", "&si%67=", 1), "sig parameter's name is escaped"},
		"a line break":       {"https://devstoreaccount1.blob.core.windows.net/cont/x?" + q.Encode(), "control character in its sp"},
	} {
		u, _ := url.Parse(c2.url)
		_, _, err := planRaw(t, c, "GET "+u.RequestURI()+" HTTP/1.1\r\nHost: "+u.Host+"\r\n\r\n")
		if err == nil || !strings.Contains(err.Error(), c2.want) {
			t.Errorf("%s: got %v, want %q", name, err, c2.want)
		}
	}
}
