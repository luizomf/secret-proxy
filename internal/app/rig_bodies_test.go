package app

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// TestRigBodyCodings: request bodies the client compressed (gzip, br,
// zstd) as JSON, a form and a multipart form, decoded and swapped by the
// proxy, which sends them on decoded, through a real Envoy (its
// decompressor filter) for Flask to parse. Each coding is first sent
// straight to Envoy, with no proxy, so the coded form is known to reach
// Flask too.
func TestRigBodyCodings(t *testing.T) {
	r := needRig(t, "flask", "envoy")
	e := newTestEnv(t)
	const host = "codings.rig.proxytest.invalid"
	const ph, realV = "cd-proxymanagedCODINGS0000000000", "cd-REALCODINGS-abcdefghij-0123"
	r.route(e, host, "envoy")
	if err := (store.DirStore{Dir: e.storeDir}).Set("RIG_CODED", realV); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_CODED", Placeholder: ph, Hosts: []string{host}, JSON: []string{"/client_secret"}, Form: []string{"client_secret"}})
	})
	e.located = append(e.located, realV)
	bodies := []struct{ media, ct, field string }{
		{"json", "application/json", "json.client_secret"},
		{"form", "application/x-www-form-urlencoded", "form.client_secret"},
		{"multipart", mpCT, "form.client_secret"},
	}
	body := func(media, v string) string {
		switch media {
		case "json":
			return `{"client_secret":"` + v + `","note":"x"}`
		case "form":
			return "note=x&client_secret=" + v
		}
		return multipartBody(mpField("note", "x"), mpFile("upload", "data"), mpField("client_secret", v))
	}
	coded := func(enc, s string) string {
		var buf strings.Builder
		w := encoderFor(t, enc, &buf)
		_, _ = io.WriteString(w, s)
		w.Close()
		return buf.String()
	}
	direct := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	id := 0
	for _, enc := range []string{"gzip", "br", "zstd"} {
		for _, b := range bodies {
			t.Run(enc+"/"+b.media, func(t *testing.T) {
				// The control: Envoy inflates it, Flask parses it.
				id++
				rid := "codings-control-" + strconv.Itoa(id)
				req, _ := http.NewRequest(http.MethodPost, "https://"+r.ports["envoy"]+"/c", strings.NewReader(coded(enc, body(b.media, "plain"))))
				req.Header.Set("Content-Type", b.ct)
				req.Header.Set("Content-Encoding", enc)
				req.Header.Set("X-Rig-Id", rid)
				cresp, err := direct.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				cresp.Body.Close()
				if v := r.view("flask", rid, 3*time.Second); cresp.StatusCode != http.StatusOK || len(v[b.field]) != 1 || v[b.field][0] != "plain" {
					t.Fatalf("control, straight to Envoy: %d, Flask parsed %v", cresp.StatusCode, parsedOnly(v))
				}
				// Through the proxy: swapped, sent decoded, parsed.
				rid = "codings-" + strconv.Itoa(id)
				resp, out := e.do(http.MethodPost, "https://"+host+"/c", map[string]string{"Content-Type": b.ct, "Content-Encoding": enc, "X-Rig-Id": rid}, coded(enc, body(b.media, ph)))
				resp.Body.Close()
				v := r.view("flask", rid, 3*time.Second)
				if resp.StatusCode != http.StatusOK || len(v[b.field]) != 1 || v[b.field][0] != realV {
					t.Fatalf("through the proxy: %d %q, Flask parsed %v", resp.StatusCode, out, parsedOnly(v))
				}
				if b.media == "multipart" && (len(v["files.upload"]) != 1 || v["files.upload"][0] != "data") {
					t.Errorf("the file came through as %q", v["files.upload"])
				}
			})
		}
	}
}

// TestRigBigMultipart: a multipart upload past bodyCap (a 3 MiB file and
// the declared field after it) is swapped, and Flask gets the file whole.
func TestRigBigMultipart(t *testing.T) {
	r := needRig(t, "flask")
	e := newTestEnv(t)
	const host = "flask.rig.proxytest.invalid"
	const ph, realV = "bg-proxymanagedBIGBODY0000000000", "bg-REALBIGBODY-abcdefghij-0123"
	r.route(e, host, "flask")
	if err := (store.DirStore{Dir: e.storeDir}).Set("RIG_BIG", realV); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_BIG", Placeholder: ph, Hosts: []string{host}, Form: []string{"token"}})
	})
	e.located = append(e.located, realV)
	file := string(bytes.Repeat([]byte("0123456789abcdef"), 3<<16)) // 3 MiB
	resp, out := e.do(http.MethodPost, "https://"+host+"/up", map[string]string{"Content-Type": mpCT, "X-Rig-Id": "big-1"},
		multipartBody(mpFile("upload", file), mpField("token", ph)))
	resp.Body.Close()
	v := r.view("flask", "big-1", 5*time.Second)
	if resp.StatusCode != http.StatusOK || len(v["form.token"]) != 1 || v["form.token"][0] != realV {
		t.Fatalf("%d %q, Flask parsed token %q", resp.StatusCode, out, v["form.token"])
	}
	if len(v["files.upload"]) != 1 || v["files.upload"][0] != file {
		t.Errorf("the file came through changed (%d bytes)", len(strings.Join(v["files.upload"], "")))
	}
}

// TestRigMultipartLFOnly: Werkzeug reads a multipart body with bare LF
// line ends (as it reads a preamble or a quoted boundary), which is why
// the proxy reads one strictly or not at all: such a body goes out
// unswapped, and Flask parses the placeholder. (Tomcat answers 400.)
func TestRigMultipartLFOnly(t *testing.T) {
	r := needRig(t, "flask")
	e := newTestEnv(t)
	const host = "flask.rig.proxytest.invalid"
	const ph = "lf-proxymanagedLFONLY00000000000"
	r.route(e, host, "flask")
	if err := (store.DirStore{Dir: e.storeDir}).Set("RIG_LF", "lf-REALLFONLY-abcdefghij-0123"); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_LF", Placeholder: ph, Hosts: []string{host}, Form: []string{"token"}})
	})
	e.located = append(e.located, "lf-REALLFONLY-abcdefghij-0123")
	resp, out := e.do(http.MethodPost, "https://"+host+"/up", map[string]string{"Content-Type": mpCT, "X-Rig-Id": "lf-1"},
		"--xYz\nContent-Disposition: form-data; name=\"token\"\n\n"+ph+"\n--xYz--\n")
	resp.Body.Close()
	if v := r.view("flask", "lf-1", 3*time.Second); resp.StatusCode != http.StatusOK || len(v["form.token"]) != 1 || v["form.token"][0] != ph {
		t.Fatalf("%d %q, Flask parsed token %q; want the placeholder, unswapped", resp.StatusCode, out, v["form.token"])
	}
}

// TestRigSpooledUpload: a multipart upload of hundreds of MiB, the
// declared field after the file, is spooled (placeholder bytes only),
// swapped and streamed to Flask, which gets the file whole (its length
// and SHA-256) and the field swapped.
func TestRigSpooledUpload(t *testing.T) {
	r := needRig(t, "flask")
	e := newTestEnv(t)
	const host = "flask.rig.proxytest.invalid"
	const ph, realV = "sp-proxymanagedSPOOLED000000000", "sp-REALSPOOLED-abcdefghij-0123"
	r.route(e, host, "flask")
	if err := (store.DirStore{Dir: e.storeDir}).Set("RIG_SPOOL", realV); err != nil {
		t.Fatal(err)
	}
	e.editConfig(t, func(c *Config) {
		c.Secrets = append(c.Secrets, Secret{Name: "RIG_SPOOL", Placeholder: ph, Hosts: []string{host}, Form: []string{"token"}})
	})
	e.located = append(e.located, realV)
	const size = 300 << 20
	file := func() io.Reader { return io.LimitReader(repeatReader('A'), size) }
	sum := sha256.New()
	_, _ = io.Copy(sum, file())
	head := strings.TrimSuffix(mpFile("upload", ""), "\r\n")
	tail := "\r\n" + mpField("token", ph) + "--xYz--\r\n"
	req, _ := http.NewRequest(http.MethodPost, "https://"+host+"/up", io.MultiReader(strings.NewReader(head), file(), strings.NewReader(tail)))
	req.ContentLength = int64(len(head) + size + len(tail))
	req.Header.Set("Content-Type", mpCT)
	req.Header.Set("X-Rig-Id", "spooled-1")
	c := e.client()
	c.Timeout = 5 * time.Minute
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	v := r.view("flask", "spooled-1", 30*time.Second)
	if resp.StatusCode != http.StatusOK || len(v["form.token"]) != 1 || v["form.token"][0] != realV {
		t.Fatalf("%d %q, Flask parsed token %q", resp.StatusCode, out, v["form.token"])
	}
	want := fmt.Sprintf("len:%d sha256:%x", size, sum.Sum(nil))
	if len(v["files.upload"]) != 1 || v["files.upload"][0] != want {
		t.Errorf("the file came through as %q, want %q", v["files.upload"], want)
	}
	if names, _ := os.ReadDir(filepath.Join(e.dir, "state", "spool")); len(names) != 0 {
		t.Errorf("the spool dir lists %d entries after", len(names))
	}
}
