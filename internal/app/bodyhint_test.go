package app

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// A body a binding declares a location in, which the proxy can't read
// (malformed, a duplicate at a declared spot, a media type or charset it
// doesn't read), goes out as it came, and the answer's Proxy-Status and
// the log say why, as a fixed token: an agent seeing only the 401 learns
// the swap was skipped.
func TestBodyNotInspectedNote(t *testing.T) {
	mp := func(nl string, fields ...string) string {
		var b strings.Builder
		for i := 0; i < len(fields); i += 2 {
			b.WriteString("--xYz" + nl + `Content-Disposition: form-data; name="` + fields[i] + `"` + nl + nl + fields[i+1] + nl)
		}
		b.WriteString("--xYz--" + nl)
		return b.String()
	}
	const mpType = "multipart/form-data; boundary=xYz"
	for _, tc := range []struct {
		name, ctype, body, why string
	}{
		{"invalid json", "application/json", `{"client_secret":"` + phLoc + `"`, "invalid-json"},
		{"two json documents", "application/json", `{"client_secret":"` + phLoc + `"}{}`, "invalid-json"},
		{"duplicate json key", "application/json", `{"client_secret":"` + phLoc + `","Client_Secret":"x"}`, "duplicate-key"},
		{"malformed form", "application/x-www-form-urlencoded", "client_secret=" + phLoc + "&a=b c", "malformed-form"},
		{"duplicate form field", "application/x-www-form-urlencoded", "client_secret=" + phLoc + "&client_secret=x", "duplicate-field"},
		{"malformed multipart", mpType, mp("\n", "client_secret", phLoc), "malformed-multipart"},
		{"duplicate multipart field", mpType, mp("\r\n", "client_secret", phLoc, "client_secret", "x"), "duplicate-field"},
		{"multipart boundary not taken", `multipart/form-data; boundary="xYz"`, mp("\r\n", "client_secret", phLoc), "malformed-multipart"},
		{"unread media type", "text/plain", `{"client_secret":"` + phLoc + `"}`, "unread-media-type"},
		{"no content type", "", `{"client_secret":"` + phLoc + `"}`, "unread-media-type"},
		{"unread charset", "application/json; charset=iso-8859-1", `{"client_secret":"` + phLoc + `"}`, "unread-charset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.withLocations(t)
			hdr := map[string]string{}
			if tc.ctype != "" {
				hdr["Content-Type"] = tc.ctype
			}
			resp, _ := e.do(http.MethodPost, "https://"+apiHost+"/t", hdr, tc.body)
			if s := e.allSeen(); resp.StatusCode != http.StatusOK || len(s) != 1 || s[0].body != tc.body {
				t.Fatalf("status %d; want the body to go out as it came", resp.StatusCode)
			}
			ps := resp.Header.Get("Proxy-Status")
			if !strings.Contains(ps, `details="request body not inspected: `+tc.why+`"`) || strings.Contains(ps, "error=") {
				t.Errorf("Proxy-Status %q, want the note with %s", ps, tc.why)
			}
			if !strings.Contains(e.logBuf.String(), `"msg":"request body not inspected"`) || !strings.Contains(e.logBuf.String(), `"reason":"`+tc.why+`"`) {
				t.Errorf("the log doesn't name %s", tc.why)
			}
		})
	}
}

// No note where nothing was skipped: a body swapped, a request without
// a body, or a host whose bindings declare no body location.
func TestBodyNotInspectedNoteQuiet(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	for _, tc := range []struct {
		name, method, url, ctype, body string
	}{
		{"swapped", http.MethodPost, "https://" + apiHost + "/t", "application/json", `{"client_secret":"` + phLoc + `"}`},
		{"no body", http.MethodGet, "https://" + apiHost + "/t", "", ""},
		{"no body location here", http.MethodPost, "https://a.wild.proxytest.invalid/t", "text/plain", "hello"},
		// Held in memory without a placeholder: a note would tell nothing.
		{"invalid json, no placeholder", http.MethodPost, "https://" + apiHost + "/t", "application/json", `{"a":`},
		{"malformed form, no placeholder", http.MethodPost, "https://" + apiHost + "/t", "application/x-www-form-urlencoded", "a=b c"},
		{"malformed multipart, no placeholder", http.MethodPost, "https://" + apiHost + "/t", "multipart/form-data; boundary=xYz", "--xYz\nx\n--xYz--\n"},
	} {
		hdr := map[string]string{}
		if tc.ctype != "" {
			hdr["Content-Type"] = tc.ctype
		}
		resp, _ := e.do(tc.method, tc.url, hdr, tc.body)
		if resp.StatusCode != http.StatusOK || strings.Contains(resp.Header.Get("Proxy-Status"), "not inspected") {
			t.Errorf("%s: %d %q", tc.name, resp.StatusCode, resp.Header.Get("Proxy-Status"))
		}
	}
}

// A sandbox learns nothing about bindings it isn't granted: a body it
// sends to a host bound only for others gets no note.
func TestBodyNotInspectedNoteUngranted(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	// TEST_KEY (headers only) granted: the box's connections to apiHost
	// are decrypted, while LOC_KEY's body locations there stay another's.
	c := e.sandboxed(t, Sandbox{Name: "box", Secrets: []string{"TEST_KEY"}})
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", strings.NewReader(`{"client_secret":"`+phLoc+`"}`))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(resp.Header.Get("Proxy-Status"), "not inspected") {
		t.Errorf("%d %q", resp.StatusCode, resp.Header.Get("Proxy-Status"))
	}
}

// A first WebSocket message holding a placeholder that its pointers
// can't reach (invalid JSON, a duplicate key) goes as it came, and the
// warning says why with a fixed token.
func TestWebSocketNotInspectedReason(t *testing.T) {
	sec := &Secret{Name: "WS_KEY", Placeholder: phWS, WebSocket: []string{"/access_token"}}
	for msg, why := range map[string]string{
		`{"access_token":"` + phWS + `"`:                     "invalid-json",
		`{"access_token":"` + phWS + `","access_token":"x"}`: "duplicate-key",
	} {
		var sink bytes.Buffer
		var warns []string
		st := newWSStream(nopRWC{&sink}, []*Secret{sec}, map[*Secret]string{sec: realWS}, nil,
			func(r string) { warns = append(warns, r) },
			func() map[string]armedWS { return map[string]armedWS{sec.Name: {sec, realWS}} })
		var in bytes.Buffer
		if err := wsWrite(&in, 0x81, []byte(msg), true); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write(in.Bytes()); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sink.Bytes(), in.Bytes()) || len(warns) != 1 || !strings.HasSuffix(warns[0], why) {
			t.Errorf("%s: warns %q, want one ending %s", why, warns, why)
		}
	}
}

// post sends body to rawURL through c: the answer's status and header.
func post(t *testing.T, c *http.Client, rawURL, ctype, body string) (int, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

// bodyNote is the token of an answer's "request body not inspected"
// note ("" for none).
func bodyNote(h http.Header) string {
	_, after, ok := strings.Cut(h.Get("Proxy-Status"), "request body not inspected: ")
	if !ok {
		return ""
	}
	tok, _, _ := strings.Cut(after, `"`)
	return tok
}

// A read body's note reports only the secrets the client may use: a
// duplicate or malformed spot of another's placeholder gets none.
func TestBodyNotInspectedNoteGrantedOnly(t *testing.T) {
	e := newTestEnv(t)
	e.withLocations(t)
	c := e.sandboxed(t, Sandbox{Name: "box", Secrets: []string{"ODD_KEY"}})
	const js, form = "application/json", "application/x-www-form-urlencoded"
	for _, tc := range []struct {
		name, ctype, body, want string
	}{
		{"another's duplicate key", js, `{"client_secret":"` + phLoc + `","client_secret":"x"}`, ""},
		{"another's duplicate field", form, "client_secret=" + phLoc + "&client_secret=x", ""},
		{"another's placeholder in invalid json", js, `{"client_secret":"` + phLoc + `"`, ""},
		{"its own duplicate key", js, `{"odd":"` + phOdd + `","odd":"x"}`, "duplicate-key"},
		{"its own duplicate field", form, "odd=" + phOdd + "&odd=x", "duplicate-field"},
		{"its own placeholder in invalid json", js, `{"odd":"` + phOdd + `"`, "invalid-json"},
	} {
		code, hdr := post(t, c, "https://"+apiHost+"/t", tc.ctype, tc.body)
		if got := bodyNote(hdr); code != http.StatusOK || got != tc.want {
			t.Errorf("%s: %d note %q, want %q", tc.name, code, got, tc.want)
		}
	}
}

// A media type or charset note needs a binding whose locations would
// read that kind of body, in scope; invalid JSON toward a json_base64
// binding is noted too.
func TestBodyNotInspectedNoteKind(t *testing.T) {
	e := newTestEnv(t)
	e.store(t, "B64_KEY", "real-b64-value-0000000000000000")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "B64_KEY", Placeholder: phB64, Hosts: []string{apiHost}, JSONBase64: []string{"/key"}, Scope: []string{"/in/**"}})
	})
	b64 := base64.StdEncoding.EncodeToString([]byte(`{"k":"` + phB64 + `"}`))
	cl := e.client()
	for _, tc := range []struct {
		name, path, ctype, body, want string
	}{
		{"multipart toward json only", "/in/x", `multipart/form-data; boundary="q"`, "x", ""},
		{"charset of a json body", "/in/x", "application/json; charset=iso-8859-1", "{}", "unread-charset"},
		{"media type outside the scope", "/t", "text/plain", "x", ""},
		{"media type in the scope", "/in/x", "text/plain", "x", "unread-media-type"},
		{"invalid json, base64 placeholder", "/in/x", "application/json", `{"key":"` + b64 + `"`, "invalid-json"},
		{"invalid json, none", "/in/x", "application/json", `{"key":"x"`, ""},
	} {
		code, hdr := post(t, cl, "https://"+apiHost+tc.path, tc.ctype, tc.body)
		if got := bodyNote(hdr); code != http.StatusOK || got != tc.want {
			t.Errorf("%s: %d note %q, want %q", tc.name, code, got, tc.want)
		}
	}
}

// A seal PUT's body is read for the seal, whatever its Content-Type: no
// note says it went unread.
func TestBodyNotInspectedNoteSealPut(t *testing.T) {
	e := withSeal(t)
	e.withLocations(t)
	auth := map[string]string{"Authorization": "Bearer " + ph}
	if resp, _ := e.do(http.MethodGet, sealURL+"public-key", auth, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("public key: %d", resp.StatusCode)
	}
	auth["Content-Type"] = "text/plain"
	resp, _ := e.do(http.MethodPut, sealURL+"NPM_TOKEN", auth, `{"encrypted_value":"`+phNPM+`","key_id":"K1"}`)
	if got := bodyNote(resp.Header); resp.StatusCode != http.StatusCreated || got != "" {
		t.Errorf("%d note %q", resp.StatusCode, got)
	}
}

// The first reason stands: a spooled body past what json_base64 reads
// in memory, which is also invalid JSON, says the first.
func TestBodyNotInspectedNoteFirstReason(t *testing.T) {
	spoolSmall(t)
	e := newTestEnv(t)
	e.store(t, "B64_KEY", "real-b64-value-0000000000000000")
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "B64_KEY", Placeholder: phB64, Hosts: []string{apiHost}, JSON: []string{"/plain"}, JSONBase64: []string{"/key"}})
	})
	body := `{"pad":"` + strings.Repeat("0123456789abcdef", 1200) + `","plain":"` + phB64 + `"`
	code, hdr := post(t, e.client(), "https://"+apiHost+"/t", "application/json", body)
	if got := bodyNote(hdr); code != http.StatusOK || !strings.HasPrefix(got, "past the") {
		t.Errorf("%d note %q, want the spool's", code, got)
	}
	waitSpool(t, e)
}

// Ordinary uploads of a media type no location reads can't push the
// log line of a limit (here, a coding it doesn't decode) out.
func TestBodyNotInspectedLogClasses(t *testing.T) {
	old := logMax
	logMax = 3
	t.Cleanup(func() { logMax = old })
	e := newTestEnv(t)
	e.withLocations(t)
	for range logMax + 2 {
		post(t, e.client(), "https://"+apiHost+"/upload", "application/octet-stream", "bytes")
	}
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", strings.NewReader(`{"client_secret":"`+phLoc+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "compress")
	resp, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(e.logBuf.String(), `"reason":"a Content-Encoding it doesn't decode"`) {
		t.Error("the coding skip's line was pushed out by the uploads'")
	}
}

// Over plain http, the same notes for a secret that swaps there
// (dangerously_allow_plaintext), and none for one that doesn't.
func TestBodyNotInspectedNotePlainHTTP(t *testing.T) {
	e := newTestEnv(t)
	e.withPlaintext(t)
	for _, tc := range []struct {
		name, ctype, body, want string
	}{
		{"opted in, media type", "text/plain", `{"token":"` + lanPH + `"}`, "unread-media-type"},
		{"opted in, invalid json", "application/json", `{"token":"` + lanPH + `"`, "invalid-json"},
		{"not opted in, invalid json", "application/json", `{"shut":"` + lanPH2 + `"`, ""},
	} {
		code, hdr := post(t, e.client(), "http://"+lanHost+"/t", tc.ctype, tc.body)
		if got := bodyNote(hdr); code != http.StatusOK || got != tc.want {
			t.Errorf("%s: %d note %q, want %q", tc.name, code, got, tc.want)
		}
	}
	// Only a secret that doesn't swap over plain http is bound here.
	e.editConfig(t, func(c *Config) {
		c.Secrets = slices.DeleteFunc(c.Secrets, func(s Secret) bool { return s.Name == "LAN_KEY" })
	})
	code, hdr := post(t, e.client(), "http://"+lanHost+"/t", "text/plain", "x")
	if got := bodyNote(hdr); got != "" {
		t.Errorf("not opted in, media type: %d note %q", code, got)
	}
}

// Over plain http, a body location of a secret that never swaps there
// (not opted in) brings no note, though a secret opted in only for a
// header is bound to the same host:port: no body location there would
// have been read.
func TestBodyNotInspectedNotePlainHTTPHeaderOnly(t *testing.T) {
	e := newTestEnv(t)
	e.withPlaintext(t)
	e.editConfig(t, func(c *Config) {
		for i := range c.Secrets {
			if c.Secrets[i].Name == "LAN_KEY" {
				c.Secrets[i].JSON = nil
			}
		}
	})
	for _, tc := range []struct{ name, ctype, body string }{
		{"media type", "text/plain", `{"shut":"` + lanPH2 + `"}`},
		{"charset", "application/json; charset=iso-8859-1", `{"shut":"` + lanPH2 + `"}`},
	} {
		code, hdr := post(t, e.client(), "http://"+lanHost+"/t", tc.ctype, tc.body)
		if got := bodyNote(hdr); code != http.StatusOK || got != "" {
			t.Errorf("%s: %d note %q, want none", tc.name, code, got)
		}
	}
	// A spooled body read for the opted-in secret's json location: the
	// other's json_base64, which never swaps here, brings no note.
	spoolSmall(t)
	e.editConfig(t, func(c *Config) {
		for i := range c.Secrets {
			switch c.Secrets[i].Name {
			case "LAN_KEY":
				c.Secrets[i].JSON = []string{"/token"}
			case "SHUT_KEY":
				c.Secrets[i].JSON, c.Secrets[i].JSONBase64 = nil, []string{"/shut"}
			}
		}
	})
	body := `{"pad":"` + strings.Repeat("0123456789abcdef", 1200) + `","token":"` + lanPH + `"}`
	code, hdr := post(t, e.client(), "http://"+lanHost+"/t", "application/json", body)
	if got := bodyNote(hdr); code != http.StatusOK || got != "" {
		t.Errorf("spooled: %d note %q, want none", code, got)
	}
	waitSpool(t, e)
}
