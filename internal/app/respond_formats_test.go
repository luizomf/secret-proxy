package app

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestFormStrings(t *testing.T) {
	body := "access_token=gho_REALTOK%2Fx&scope=repo&token_type=bearer&access_token=again"
	vals, err := formStrings([]byte(body), []string{"/access_token", "/refresh_token"})
	if err != nil || len(vals) != 2 || vals[0].val != "gho_REALTOK/x" || body[vals[0].start:vals[0].end] != "gho_REALTOK%2Fx" || vals[1].val != "again" {
		t.Fatalf("%v %+v", err, vals)
	}
	for _, bad := range []string{`{"access_token":"x"}`, "access_token=%zz", "a b=c"} {
		if _, err := formStrings([]byte(bad), []string{"/access_token"}); err == nil {
			t.Errorf("%q read as a form", bad)
		}
	}
}

func TestXMLStrings(t *testing.T) {
	const p = "/R/Result/Key/Secret"
	ok := `<?xml version="1.0"?><R xmlns="https://iam.example/doc/"><Result><Key><Id>AKIA1</Id><Secret>REALTOK+/x</Secret></Key></Result></R>`
	vals, root, err := xmlStrings([]byte(ok), []string{p, "/R/Result/Key/Id"})
	if err != nil || root != "R" || len(vals) != 2 || vals[1].val != "REALTOK+/x" || ok[vals[1].start:vals[1].end] != "REALTOK+/x" {
		t.Fatalf("%v %q %+v", err, root, vals)
	}
	if vals, _, err := xmlStrings([]byte(`<R><Result><Key><Secret><x/></Secret></Key></Result></R>`), []string{p}); err != nil || len(vals) != 1 || vals[0].str {
		t.Errorf("an element holding elements: %v %+v", err, vals)
	}
	for name, bad := range map[string]string{
		"entity":   `<R><Result><Key><Secret>a&amp;b</Secret></Key></Result></R>`,
		"cdata":    `<R><Result><Key><Secret><![CDATA[ab]]></Secret></Key></Result></R>`,
		"comment":  `<R><Result><Key><Secret>a<!--x-->b</Secret></Key></Result></R>`,
		"doctype":  `<!DOCTYPE R [<!ENTITY e "x">]><R/>`,
		"two root": `<R/><R/>`,
		"broken":   `<R><Result>`,
		"json":     `{"a":1}`,
	} {
		if _, _, err := xmlStrings([]byte(bad), []string{p}); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// fakeIAM answers like AWS's query APIs: XML whose root names the action,
// every action at POST /. CreateAccessKey's new key is shown once; X-Answer
// asks for one written with an entity.
func fakeIAM(keys *[]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realVal {
			http.Error(w, "<ErrorResponse/>", http.StatusForbidden)
			return
		}
		// Another API on the host, in JSON; a form body is the query API's
		// whatever its headers say.
		if r.Header.Get("X-Amz-Target") != "" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			fmt.Fprint(w, `{"KeyMetadata":{"KeyId":"k1"}}`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		q, _ := url.ParseQuery(string(b))
		maps.Copy(q, r.URL.Query())
		for k, v := range q { // a lenient server: action= is Action=
			if strings.EqualFold(k, "Action") {
				q.Set("Action", v[0])
			}
		}
		w.Header().Set("Content-Type", "text/xml")
		switch q.Get("Action") {
		case "CreateAccessKey":
			k := fmt.Sprintf("REALTOK%d+/secret", len(*keys))
			*keys = append(*keys, k)
			id := fmt.Sprintf("<AccessKeyId>AKIAREALTOK%d</AccessKeyId>", len(*keys))
			switch r.Header.Get("X-Answer") {
			case "entity":
				k = strings.Replace(k, "+", "&#43;", 1)
			case "space": // a secret the store can't take
				k = strings.Replace(k, "+", " ", 1)
			case "id only":
				k = ""
			case "json": // AWS's query APIs answer JSON when asked to
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"CreateAccessKeyResponse":{"CreateAccessKeyResult":{"AccessKey":{"AccessKeyId":"AKIAREALTOK%d","SecretAccessKey":%q}}}}`, len(*keys), k)
				return
			case "json flat": // another shape, which no pointer finds
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"AccessKey":{"AccessKeyId":"AKIAREALTOK%d","SecretAccessKey":%q}}`, len(*keys), k)
				return
			case "other root":
				fmt.Fprintf(w, `<Other>%s<SecretAccessKey>%s</SecretAccessKey></Other>`, id, k)
				return
			}
			if k != "" {
				k = "<SecretAccessKey>" + k + "</SecretAccessKey>"
			}
			fmt.Fprintf(w, `<CreateAccessKeyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><CreateAccessKeyResult><AccessKey>%s%s</AccessKey></CreateAccessKeyResult></CreateAccessKeyResponse>`, id, k)
		default:
			fmt.Fprintf(w, `<%sResponse><Users/></%sResponse>`, q.Get("Action"), q.Get("Action"))
		}
	})
}

// xmlSpooled: a form body spooled to disk (past bodyMax) isn't read for
// Action: it may name the action, so a 2xx that isn't the binding's XML
// gets 502.
func xmlSpooled(t *testing.T, e *testEnv, host string, form map[string]string, secret string) {
	t.Helper()
	defer func(c, m, mb int64) { bodyCap, bodyMax, mib = c, m, mb }(bodyCap, bodyMax, mib)
	bodyCap, bodyMax, mib = 1024, 4096, 4096/32 // spools a few KiB; the answer stays under bodyCap
	sf := watchSpool(t)
	form["X-Answer"] = "json flat"
	if code, body := e.status("POST", "https://"+host+"/", form, "Action=CreateAccessKey&Pad="+strings.Repeat("p", 8<<10)); code != http.StatusBadGateway || strings.Contains(body, "REALTOK") {
		t.Errorf("spooled: %d %.300s", code, body)
	}
	keptPair(t, e, "spooled", secret)
	if len(sf.files) == 0 {
		t.Error("spooled: nothing was spooled")
	}
	waitSpool(t, e)
}

// keptPair checks the working IAM pair is still stored (secret: its
// secret half), and puts it back if not, so later cases start whole.
func keptPair(t *testing.T, e *testEnv, name, secret string) {
	t.Helper()
	if e.stored(t, "NEW_ID") != "AKIAREALTOK1" || e.stored(t, "NEW_SECRET") != secret {
		t.Errorf("%s: the working pair was replaced", name)
		e.store(t, "NEW_ID", "AKIAREALTOK1")
		e.store(t, "NEW_SECRET", secret)
	}
}

// xmlSlotsBusy: past bodyCap with every slot busy, the body goes on
// unread; it may name the action, so a 2xx that isn't the binding's XML
// gets 502.
func xmlSlotsBusy(t *testing.T, e *testEnv, host string, form map[string]string, secret string) {
	t.Helper()
	defer func(d time.Duration) { bodyReadTimeout = d }(bodyReadTimeout)
	bodyReadTimeout = 200 * time.Millisecond
	for range cap(bigBodies) {
		bigBodies <- struct{}{}
	}
	defer func() {
		for range cap(bigBodies) {
			<-bigBodies
		}
	}()
	form["X-Answer"] = "json flat"
	if code, body := e.status("POST", "https://"+host+"/", form, "Action=CreateAccessKey&Pad="+strings.Repeat("p", 1<<20+1000)); code != http.StatusBadGateway || strings.Contains(body, "REALTOK") {
		t.Errorf("slots busy: %d %.300s", code, body)
	}
	if !strings.Contains(e.logBuf.String(), "busy") {
		t.Error("slots busy: the body was read")
	}
	keptPair(t, e, "slots busy", secret)
}

func TestIssuedStoreXML(t *testing.T) {
	const host = "iam.proxytest.invalid"
	const phID, phSecret = "AKIAPROXYMANAGED0000", "sk-proxymanagedIAMSECRET000000000"
	e := newTestEnv(t)
	var keys []string
	e.altUpstream(t, host, multiLeaf(t, e.upCA, []string{host}), false, fakeIAM(&keys))
	e.bound[host] = true
	root := "/CreateAccessKeyResponse/CreateAccessKeyResult/AccessKey/"
	e.editConfig(t, func(c *Config) {
		c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, host)
		c.Secrets = append(c.Secrets,
			Secret{
				Name: "NEW_ID", Placeholder: phID, Hosts: []string{"elsewhere.proxytest.invalid"}, Headers: []string{"X-Id"},
				IssuedBy: &IssuedBy{URL: "https://" + host + "/", Method: "POST", Store: true, Answer: "xml", JSON: []string{root + "AccessKeyId"}},
			},
			Secret{
				Name: "NEW_SECRET", Placeholder: phSecret, Hosts: []string{"elsewhere.proxytest.invalid"}, Headers: []string{"X-Secret"},
				IssuedBy: &IssuedBy{URL: "https://" + host + "/", Method: "POST", Store: true, Answer: "xml", JSON: []string{root + "SecretAccessKey"}},
			})
	})
	form := map[string]string{"Authorization": "Bearer " + ph, "Content-Type": "application/x-www-form-urlencoded"}
	code, body := e.status("POST", "https://"+host+"/", form, "Action=CreateAccessKey&UserName=bot")
	if code != 200 || strings.Contains(body, "REALTOK") || !strings.Contains(body, "<AccessKeyId>"+phID+"<") || !strings.Contains(body, "<SecretAccessKey>"+phSecret+"<") {
		t.Fatalf("create: %d %s", code, body)
	}
	if e.stored(t, "NEW_ID") != "AKIAREALTOK1" || e.stored(t, "NEW_SECRET") != keys[0] {
		t.Fatal("the new pair wasn't stored")
	}
	// Another action at the same URL answers under another root: passed on.
	if code, body := e.status("POST", "https://"+host+"/", form, "Action=ListUsers"); code != 200 || !strings.Contains(body, "<ListUsersResponse>") {
		t.Errorf("another action: %d %s", code, body)
	}
	// Another API on the host answers JSON at the same URL: passed on.
	if code, body := e.status("POST", "https://"+host+"/", map[string]string{"Authorization": "Bearer " + ph, "X-Amz-Target": "TrentService.CreateKey"}, "{}"); code != 200 || !strings.Contains(body, "KeyMetadata") {
		t.Errorf("a JSON answer: %d %s", code, body)
	}
	// A value written with an entity can't be swapped in place: 502,
	// nothing stored.
	form["X-Answer"] = "entity"
	if code, body := e.status("POST", "https://"+host+"/", form, "Action=CreateAccessKey"); code != http.StatusBadGateway || strings.Contains(body, "REALTOK") {
		t.Errorf("entity: %d %s", code, body)
	}
	if e.stored(t, "NEW_SECRET") != keys[0] {
		t.Error("a value written with an entity was stored")
	}
	// Half a pair (one half unstorable, or missing), and a created key
	// answered in a format or under a root the binding doesn't read: 502,
	// and the working pair stays whole.
	for _, c := range []struct{ name, answer, query, body, target string }{
		{"space", "space", "", "Action=CreateAccessKey", ""},
		{"id only", "id only", "", "Action=CreateAccessKey", ""},
		{"json", "json", "", "Action=CreateAccessKey", ""},
		{"json flat", "json flat", "", "Action=CreateAccessKey", ""},
		{"action in the query", "json flat", "?Action=CreateAccessKey", "UserName=bot", ""},
		{"other root", "other root", "", "Action=CreateAccessKey", ""},
		{"action= in lower case", "json flat", "", "action=CreateAccessKey", ""},
		{"past bodyCap", "json flat", "", "Action=CreateAccessKey&Pad=" + strings.Repeat("p", 1<<20+1000), ""},
		{"X-Amz-Target on a form body", "json flat", "", "Action=CreateAccessKey", "IAM.CreateAccessKey"},
	} {
		form["X-Answer"] = c.answer
		delete(form, "X-Amz-Target")
		if c.target != "" {
			form["X-Amz-Target"] = c.target
		}
		if code, body := e.status("POST", "https://"+host+"/"+c.query, form, c.body); code != http.StatusBadGateway || strings.Contains(body, "REALTOK") {
			t.Errorf("%s: %d %.300s", c.name, code, body)
		}
		keptPair(t, e, c.name, keys[0])
	}
	delete(form, "X-Amz-Target")
	xmlSlotsBusy(t, e, host, form, keys[0])
	xmlSpooled(t, e, host, form, keys[0])
	// Another action answered in JSON passes, past bodyCap too.
	form["X-Answer"] = "json"
	for _, b := range []string{"Action=ListUsers", "Action=ListUsers&Pad=" + strings.Repeat("p", 1<<20+1000)} {
		if code, body := e.status("POST", "https://"+host+"/", form, b); code != 200 {
			t.Errorf("another action in JSON (%d bytes): %d %.200s", len(b), code, body)
		}
	}
	// A body the proxy doesn't read as a form (not form-encoded, no
	// X-Amz-Target) may name the action where a server finds it: a 2xx
	// that isn't the binding's XML gets 502.
	plain := map[string]string{"Authorization": "Bearer " + ph, "Content-Type": "text/plain", "X-Answer": "json flat"}
	if code, body := e.status("POST", "https://"+host+"/", plain, "Action=CreateAccessKey"); code != http.StatusBadGateway || strings.Contains(body, "REALTOK") {
		t.Errorf("unread body: %d %s", code, body)
	}
	if e.stored(t, "NEW_ID") != "AKIAREALTOK1" || e.stored(t, "NEW_SECRET") != keys[0] {
		t.Error("unread body: the working pair was replaced")
	}
}

// A token endpoint whose bindings read JSON fails an XML answer closed,
// as one that isn't JSON: it may carry a token no pointer finds.
func TestRotateXMLAnswerRefused(t *testing.T) {
	const host = "xmlauth.proxytest.invalid"
	const phRT = "rt-proxymanagedXMLREFRESH0000000"
	e := newTestEnv(t)
	e.altUpstream(t, host, multiLeaf(t, e.upCA, []string{host}), false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, `<r><refresh_token>REALTOK-next</refresh_token></r>`)
	}))
	e.bound[host] = true
	e.store(t, "XML_RT", "rt-REAL-first")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "XML_RT", Placeholder: phRT, Hosts: []string{host}, Form: []string{"refresh_token"}, Scope: []string{"/token"}, Rotate: []string{"/refresh_token"}})
	})
	code, body := e.status("POST", "https://"+host+"/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "grant_type=refresh_token&refresh_token="+phRT)
	if code != http.StatusBadGateway || strings.Contains(body, "REALTOK") {
		t.Errorf("%d %s", code, body)
	}
}

// A SigV4 pair an API creates is stored together: both halves name the
// same issued_by, or neither has one.
func TestSigV4IssuedPairValidated(t *testing.T) {
	ib := func(url string) *IssuedBy {
		return &IssuedBy{URL: url, Method: "POST", Store: true, Answer: "xml", JSON: []string{"/R/K"}}
	}
	withAlso := ib("https://a.example/")
	withAlso.Also = []IssuedBy{{URL: "https://a.example/rotate", Method: "POST", Answer: "xml", JSON: []string{"/R/K"}}}
	for name, sk := range map[string]*IssuedBy{"secret key without": nil, "another url": ib("https://b.example/"), "another also": withAlso} {
		c := &Config{Secrets: []Secret{
			{Name: "ID", Placeholder: "AKIAPROXYMANAGED0000", Hosts: []string{"a.example"}, SigV4: &SigV4{SecretKey: "SK", Region: "us-east-1", Service: "iam"}, IssuedBy: ib("https://a.example/")},
			{Name: "SK", Placeholder: "sk-proxymanagedSK", IssuedBy: sk},
		}}
		if err := c.validateSigV4(); err == nil || !strings.Contains(err.Error(), "stored together") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// GitHub's OAuth token endpoint answers form-encoded unless asked for
// JSON: the token is minted all the same, and the answer stays a form.
func TestIssuedMintedForm(t *testing.T) {
	const host = "gh.proxytest.invalid"
	const phCS = "cs-proxymanagedGHCLIENT000000000"
	e := newTestEnv(t)
	e.altUpstream(t, host, multiLeaf(t, e.upCA, []string{host}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.PostForm.Get("client_secret") != realVal {
			http.Error(w, "error=incorrect_client_credentials", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Accept") == "application/json" {
			fmt.Fprint(w, `{"access_token":"gho_REALTOK1","token_type":"bearer"}`)
			return
		}
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		fmt.Fprint(w, "access_token=gho_REALTOK%2F1&expires_in=28800&scope=repo&token_type=bearer")
	}))
	e.bound[host] = true
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets,
			Secret{Name: "GH_CS", Placeholder: phCS, Hosts: []string{host}, Form: []string{"client_secret"}, Scope: []string{"/login/oauth/access_token"}},
			Secret{
				Name: "GH_AT", Placeholder: "at-proxymanagedGHACCESS000000000", Hosts: []string{apiHost}, Headers: []string{"X-Gh"},
				IssuedBy: &IssuedBy{URL: "https://" + host + "/login/oauth/access_token", JSON: []string{"/access_token"}},
			})
	})
	e.store(t, "GH_CS", realVal)
	code, body := e.status("POST", "https://"+host+"/login/oauth/access_token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, "client_id=x&client_secret="+phCS+"&code=c")
	q, err := url.ParseQuery(body)
	if code != 200 || err != nil || !strings.HasPrefix(q.Get("access_token"), "minted-proxymanagedGH-AT-") || q.Get("scope") != "repo" || strings.Contains(body, "REALTOK") {
		t.Fatalf("form answer: %d %q", code, body)
	}
	// The minted token goes to the issued secret's host as the real one.
	if _, out := e.status("GET", "https://"+apiHost+"/echo", map[string]string{"X-Gh": q.Get("access_token")}, ""); strings.Contains(out, "REALTOK") {
		t.Errorf("echo: %s", out)
	}
	if s := e.allSeen(); len(s) == 0 || s[len(s)-1].header.Get("X-Gh") != "gho_REALTOK/1" {
		t.Errorf("minted token not swapped: %v", s)
	}
}

// An also endpoint's answer is checked as the main one's.
func TestValidateAnswerAlso(t *testing.T) {
	s := &Secret{IssuedBy: &IssuedBy{
		URL: "https://a.example/", Method: "POST", Store: true, JSON: []string{"/k"},
		Also: []IssuedBy{{URL: "https://a.example/r", Method: "POST", Answer: "yaml", JSON: []string{"/k"}}},
	}}
	if err := s.validateAnswer(); err == nil {
		t.Error("an also endpoint's unknown answer passed")
	}
	s.IssuedBy.Also[0].Answer, s.IssuedBy.Also[0].JSON = "xml", []string{"/R/a~1b"}
	if err := s.validateAnswer(); err == nil {
		t.Error("an also endpoint's XML pointer with ~ passed")
	}
}

// Another method at an XML endpoint's path (near it, so held to its
// guard): its XML answer is read as XML, under another root, and passes.
func TestIssuedXMLNear(t *testing.T) {
	const host = "iam2.proxytest.invalid"
	e := newTestEnv(t)
	var keys []string
	e.altUpstream(t, host, multiLeaf(t, e.upCA, []string{host}), false, fakeIAM(&keys))
	e.bound[host] = true
	e.editConfig(t, func(c *Config) {
		c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, host)
		c.Secrets = append(c.Secrets, Secret{
			Name: "NEW_KEY", Placeholder: "nk-proxymanagedNEWKEY00000000000", Hosts: []string{"elsewhere.proxytest.invalid"}, Headers: []string{"X-Key"},
			IssuedBy: &IssuedBy{URL: "https://" + host + "/keys", Method: "POST", Store: true, Answer: "xml", JSON: []string{"/CreateAccessKeyResponse/CreateAccessKeyResult/AccessKey/SecretAccessKey"}},
		})
	})
	if code, body := e.status("GET", "https://"+host+"/keys?Action=ListUsers", map[string]string{"Authorization": "Bearer " + ph}, ""); code != 200 || !strings.Contains(body, "<ListUsersResponse>") {
		t.Errorf("GET another action: %d %s", code, body)
	}
}
