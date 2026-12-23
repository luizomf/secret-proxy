package app

import (
	"strings"
	"testing"
)

// Made-up keys, by shape only: base62 (mixed case), hex, and lowercase
// letters with digits.
var splitKeys = []string{
	"Zq9Wv8Xu7Ts6Rp5On4Ml3Kj2Ih1Gf0EdCbA9xYw",
	"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
	"k3j9x0q2m7v1p8z4w6t5r0n2b8c4d6f1",
}

// cut splits s every n characters with sep.
func cut(s string, n int, sep string) string {
	var parts []string
	for len(s) > n {
		parts, s = append(parts, s[:n]), s[n:]
	}
	return strings.Join(append(parts, s), sep)
}

// splitHosts are splitKeys cut every 8, 12 and 15 characters by dots, by
// hyphens, and by hyphens under a .com; and one cut by dots under a real
// domain, which -host-literal's form alone would take.
func splitHosts() []string {
	out := []string{cut(splitKeys[2], 8, ".") + ".example.com"}
	for _, k := range splitKeys {
		for _, n := range []int{8, 12, 15} {
			out = append(out, cut(k, n, "."), cut(k, n, "-"), cut(k, n, "-")+".com")
		}
	}
	return out
}

// Real hosts the rule lets through: account and resource ids in one
// label, regions, numbered names.
var realHosts = []string{
	"123456789012.dkr.ecr.us-east-1.amazonaws.com",
	"*.blob.core.windows.net",
	"myaccount.blob.core.windows.net",
	"myaccount.dfs.core.windows.net",
	"ec2-54-12-34-56.compute-1.amazonaws.com",
	"s3.dualstack.us-east-1.amazonaws.com",
	"my-lb-1234567890.us-west-2.elb.amazonaws.com",
	"d111111abcdef8.cloudfront.net",
	"a1b2c3d4e5.execute-api.us-east-1.amazonaws.com",
	"mydb.c9akciq32.us-east-1.rds.amazonaws.com",
	"abcdefghijklmnopqrst.supabase.co",
	"fuzzy-space-guacamole-x5v6g7w8h9.github.dev",
	"web01.example.com:8443",
	"api.openai.com",
	"10.0.0.12:9200",
}

// idHosts are real host shapes (made up) whose ids sit in pieces in one
// label, not among the last two: -host refuses them and names
// -host-literal, which takes them.
var idHosts = []string{
	"k8s-default-myingres-a1b2c3d4e5-1234567890.us-east-1.elb.amazonaws.com",
	"cdk-hnb659fds-assets-123456789012-us-east-1.s3.amazonaws.com",
	"aws-cloudtrail-logs-123456789012-20240115.s3.amazonaws.com",
	"3f2b8c1e-9a4d-4e7f-b6c5-0d1e2f3a4b5c.us-east4-0.gcp.cloud.qdrant.io",
	"7c9e6679-7425-40de-944b-e07fc1f90ae7-us-east1.apps.astra.datastax.com",
	"b-6a1f3e2d-8c4b-4f9a-a7e5-1d2c3b4a5f6e-1.mq.us-east-1.amazonaws.com",
	"5e2d1c3b-4a6f-4b8e-9d7c-2a1b3c4d5e6f.mock.pstmn.io",
	"fuzzy-space-guacamole-g4r5x6v7w8q9p0-8080.app.github.dev",
	"a1b2c3d4e5f6g7-8888.proxy.runpod.net",
	"20240115t123456-dot-myproject-2024.uc.r.appspot.com",
	"project2024-a1b2c3d4e-acme.vercel.app",
}

func TestSplitKey(t *testing.T) {
	for _, h := range idHosts {
		if !splitKey(h, false) || splitKey(h, true) || !literalHostOK(h) {
			t.Errorf("not an id host: %s (split %v, literal split %v, literal ok %v)", h, splitKey(h, false), splitKey(h, true), literalHostOK(h))
		}
	}
	for _, h := range splitHosts() {
		if !splitKey(h, false) && !hostLacksDot(h) {
			t.Errorf("passes as a host: %s", h)
		}
	}
	for _, h := range realHosts {
		if splitKey(h, false) || containsKey(h) {
			t.Errorf("refused: %s", h)
		}
	}
	if splitKey(r2Host, true) || !literalHostOK(r2Host) {
		t.Error("-host-literal refuses an R2 account endpoint")
	}
	if !splitKey(r2Account+"."+cut(splitKeys[2], 8, "."), true) {
		t.Error("-host-literal takes a split key beside an account id")
	}
}

// add -host refuses a split key before any lookup, never quoting it, and
// writes nothing, and names -host-literal for none (a key cut by dots
// spans labels; one cut by hyphens under .com sits in the last two);
// -host-literal, the dev's opt-in, takes it with a loud warning. Real
// hosts go through, and id hosts through -host-literal.
func TestAddHostSplitKey(t *testing.T) {
	for _, h := range splitHosts() {
		f := newAddFixture(t)
		looked := 0
		f.resolve = func(string) error { looked++; return nil }
		stdout, stderr, _, err := f.run(t, realVal, false, "-host", h, "SOME_KEY")
		all := stdout + stderr
		if err != nil {
			all += err.Error()
		}
		if err == nil || looked > 0 || strings.Contains(all, h) || strings.Contains(all, "-host-literal instead") {
			t.Errorf("-host %s: err %v, %d lookups", h, err, looked)
		}
		f.unchanged(t)
		literalKeyTaken(t, h, "")
	}
	for _, h := range idHosts {
		f := newAddFixture(t)
		looked := 0
		f.resolve = func(string) error { looked++; return nil }
		_, stderr, _, err := f.run(t, realVal, false, "-host", h, "SOME_KEY")
		if err == nil || !strings.Contains(err.Error(), "-host-literal instead") || strings.Contains(err.Error()+stderr, h) || looked > 0 {
			t.Errorf("-host %s: %v", h, err)
		}
		f.unchanged(t)
		f = newAddFixture(t)
		f.resolve = func(string) error { looked++; return nil }
		stdout, stderr, _, err := f.run(t, realVal, false, "-host-literal", h, "SOME_KEY")
		if err != nil || looked > 0 || strings.Contains(stdout+stderr, h) || strings.Contains(stderr, "WARNING") {
			t.Errorf("-host-literal %s: %v, %d lookups, stderr:\n%s", h, err, looked, stderr)
		}
	}
	for _, h := range realHosts {
		f := newAddFixture(t)
		f.resolve = func(string) error { return nil }
		if _, _, _, err := f.run(t, realVal, false, "-host", h, "SOME_KEY"); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
}
