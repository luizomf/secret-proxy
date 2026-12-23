package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// spoolSmall shrinks the bodies so a few KiB spool: bodyMax 4 KiB, a
// bodies MiB 128 bytes (default max_mb 128 KiB, disk_mb 512 KiB).
func spoolSmall(t *testing.T) {
	t.Helper()
	smallBodies(t, 64, 4096)
}

// spoolFiles records the spool files opened while a test runs.
type spoolFiles struct {
	mu    sync.Mutex
	files []*os.File
}

func watchSpool(t *testing.T) *spoolFiles {
	t.Helper()
	sf := &spoolFiles{}
	old := spoolOpened
	spoolOpened = func(f *os.File) {
		sf.mu.Lock()
		sf.files = append(sf.files, f)
		sf.mu.Unlock()
	}
	t.Cleanup(func() { spoolOpened = old })
	return sf
}

// waitSpool waits for every spool slot and byte of disk to come back.
func waitSpool(t *testing.T, e *testEnv) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		e.proxy.spool.mu.Lock()
		used := e.proxy.spool.used
		e.proxy.spool.mu.Unlock()
		if len(spoolSlots) == 0 && used == 0 && len(bigBodies) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d spool slots, %d bytes of disk, %d memory slots still taken", len(spoolSlots), used, len(bigBodies))
		}
	}
}

// spoolBodies are bodies past bodyMax (spoolSmall's) with the declared
// field after the blob, as JSON, a form and multipart.
func spoolBodies(v string) map[string][2]string {
	blob := strings.Repeat("0123456789abcdef", 1200) // ~19 KiB
	return map[string][2]string{
		"json":      {"application/json", `{"blob":"` + blob + `","client_secret":"` + v + `"}`},
		"form":      {"application/x-www-form-urlencoded", "blob=" + blob + "&client_secret=" + v},
		"multipart": {mpCT, multipartBody(mpFile("upload", blob), mpField("client_secret", v))},
	}
}

// A body past bodyMax is spooled and swapped, with its new length, as
// JSON, a form and multipart, plain, gzip-coded (sent on decoded) or
// chunked. While it is in flight the spool dir (0700) lists nothing,
// and the file (0600) holds the placeholder, never the real value.
func TestSpoolSwapped(t *testing.T) {
	spoolSmall(t)
	sf := watchSpool(t)
	e := newTestEnv(t)
	e.withLocations(t)
	var seen []string
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		problem := spoolProblems(e, sf)
		seen = append(seen, fmt.Sprintf("%s|%d|%s|%s", problem, r.ContentLength, r.Header.Get("Content-Encoding"), b))
		_, _ = io.WriteString(w, "ok")
	}))
	want, sent := spoolBodies(realLoc), spoolBodies(phLoc)
	for media, ctBody := range sent {
		for _, mode := range []string{"plain", "gzip", "chunked"} {
			t.Run(media+"/"+mode, func(t *testing.T) {
				body := ctBody[1]
				var rd io.Reader = strings.NewReader(body)
				if mode == "gzip" {
					var buf bytes.Buffer
					zw := gzip.NewWriter(&buf)
					_, _ = io.WriteString(zw, body)
					_ = zw.Close()
					rd = &buf
				}
				req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", rd)
				if mode == "chunked" {
					req.Body = io.NopCloser(rd)
					req.ContentLength = -1
				}
				req.Header.Set("Content-Type", ctBody[0])
				if mode == "gzip" {
					req.Header.Set("Content-Encoding", "gzip")
				}
				n := len(seen)
				resp, err := e.client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK || len(seen) != n+1 {
					t.Fatalf("status %d", resp.StatusCode)
				}
				w := want[media][1]
				if got := seen[n]; got != fmt.Sprintf("|%d||%s", len(w), w) {
					t.Errorf("upstream got %.200q", got)
				}
				waitSpool(t, e)
			})
		}
	}
	if len(sf.files) == 0 {
		t.Error("nothing was spooled")
	}
}

// spoolProblems is what's wrong with the spool while a request is in
// flight: entries in the dir, its mode or a file's, a real value in a
// file, or no file holding the placeholder.
func spoolProblems(e *testEnv, sf *spoolFiles) string {
	problem := ""
	dir := filepath.Join(e.dir, "state", "spool")
	if names, _ := os.ReadDir(dir); len(names) != 0 {
		problem += fmt.Sprintf("spool dir lists %d entries; ", len(names))
	}
	if st, err := os.Stat(dir); err != nil {
		problem += err.Error() + "; "
	} else if st.Mode().Perm() != 0o700 {
		problem += fmt.Sprintf("spool dir %v; ", st.Mode())
	}
	sawPH := false
	sf.mu.Lock()
	for _, f := range sf.files {
		st, err := f.Stat()
		if err != nil {
			continue // closed: an earlier request's
		}
		if st.Mode().Perm() != 0o600 {
			problem += fmt.Sprintf("spool file %v; ", st.Mode())
		}
		all, _ := io.ReadAll(io.NewSectionReader(f, 0, st.Size()))
		if bytes.Contains(all, []byte(realLoc)) {
			problem += "a spool file holds the real value; "
		}
		sawPH = sawPH || bytes.Contains(all, []byte(phLoc))
	}
	sf.mu.Unlock()
	if !sawPH {
		problem += "no open spool file holds the placeholder; "
	}
	return problem
}

// Past bodies.max_mb (known up front, or found reading), past disk_mb,
// or with the disk nearly full, a body goes out unswapped, whole, and
// the log names the fix.
func TestSpoolRefusals(t *testing.T) {
	spoolSmall(t)
	body := spoolBodies(phLoc)["json"][1]
	for _, tc := range []struct {
		name, log string
		setup     func(e *testEnv)
	}{
		{"max_mb", "bodies.max_mb in the config raises it", func(e *testEnv) {
			e.editConfig(t, func(c *Config) { c.Bodies = &BodyLimits{MaxMB: 64} }) // 8 KiB
		}},
		{"disk_mb", "bodies.disk_mb in the config raises it", func(e *testEnv) {
			e.editConfig(t, func(c *Config) { c.Bodies = &BodyLimits{MaxMB: 1024, DiskMB: 1024} })
			e.proxy.spool.reserve(1024*mib-8192, 1024*mib) // another body holds all but 8 KiB
			t.Cleanup(func() { e.proxy.spool.give(1024*mib - 8192) })
		}},
		{"spool fails", skipSpoolFailed, func(e *testEnv) {
			// A file where the spool dir goes: the OS error names the path.
			if err := os.WriteFile(e.proxy.spool.dir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"free space", "the disk is nearly full", func(*testEnv) {
			old := spoolFreeFloor
			spoolFreeFloor = 1 << 62
			t.Cleanup(func() { spoolFreeFloor = old })
		}},
	} {
		for _, chunked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/chunked=%v", tc.name, chunked), func(t *testing.T) {
				e := newTestEnv(t)
				e.withLocations(t)
				tc.setup(e)
				req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", strings.NewReader(body))
				if chunked {
					req.Body = io.NopCloser(strings.NewReader(body))
					req.ContentLength = -1
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := e.client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if s := e.allSeen(); resp.StatusCode != http.StatusOK || len(s) != 1 || s[0].body != body {
					t.Errorf("status %d; want the body whole and unswapped", resp.StatusCode)
				}
				if !strings.Contains(e.logBuf.String(), tc.log) {
					t.Errorf("the log doesn't say %q", tc.log)
				}
				checkBodyNote(t, e, resp.Header.Get("Proxy-Status"), tc.log)
				if tc.name != "disk_mb" {
					waitSpool(t, e)
				}
			})
		}
	}
}

// checkBodyNote: the answer says a body wasn't inspected, the fix
// included, and never a path (the state dir names the owner's home).
func checkBodyNote(t *testing.T, e *testEnv, ps, why string) {
	t.Helper()
	if !strings.Contains(ps, "request body not inspected") || !strings.Contains(ps, why) || strings.Contains(ps, "error=") {
		t.Errorf("Proxy-Status %q", ps)
	}
	if strings.Contains(ps, e.dir) || strings.Contains(ps, "/spool") || strings.Contains(ps, string(os.PathSeparator)) {
		t.Errorf("Proxy-Status names a path: %q", ps)
	}
}

// A spooled body crawling in under spoolMinRate goes out unswapped,
// whole; its slot and disk come back.
func TestSpoolTooSlow(t *testing.T) {
	spoolSmall(t)
	r, g := spoolMinRate, bigBodyGrace
	t.Cleanup(func() { spoolMinRate, bigBodyGrace = r, g })
	spoolMinRate, bigBodyGrace = 1000, 200*time.Millisecond
	body := spoolBodies(phLoc)["json"][1]
	e := newTestEnv(t)
	e.withLocations(t)
	conn := e.rawConnect(t, apiHost+":443", apiHost)
	fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", apiHost, len(body), body[:100])
	for i := 100; i < 200; i += 10 {
		time.Sleep(100 * time.Millisecond)
		if _, err := io.WriteString(conn, body[i:i+10]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := io.WriteString(conn, body[200:]); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || e.seenCount() != 1 || e.allSeen()[0].body != body {
		t.Errorf("status %d; want 200 and the body whole and unswapped", resp.StatusCode)
	}
	if !strings.Contains(e.logBuf.String(), "too slow") {
		t.Error("not logged")
	}
	waitSpool(t, e)
}

// What a crash left in the spool dir is swept at start.
func TestSpoolSweep(t *testing.T) {
	state := t.TempDir()
	dir := filepath.Join(state, "spool")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "body-123")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "keep")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	newSpooler(state, nil)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("a stale spool file stayed: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file that isn't a spool's went: %v", err)
	}
}

// A spooled body goes nowhere a body of bodyMax wouldn't: a seal PUT or
// a refresh grant that big is refused, as one unread.
func TestSpooledNotSealedOrRotated(t *testing.T) {
	sp := &reqBody{spooled: &spooledBody{}}
	s := &Secret{Name: "RT", Placeholder: phLoc, Form: []string{"refresh_token"}, Rotate: []string{"/refresh_token"}}
	r, _ := http.NewRequest(http.MethodPost, "https://"+authHost+"/token", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := refreshGrant([]swap{{secret: s, part: partBody}}, sp, r); err == nil {
		t.Error("a spooled refresh grant passed")
	}
	// A signer over the body (HMAC's {body}) would sign an empty one.
	if raw, err := readSignedBody(httptest.NewRecorder(), r, sp, signBodyCap); !errors.Is(err, errBodySpooled) || raw != nil {
		t.Errorf("a spooled body to sign: %q, %v", raw, err)
	}
}

// panicReader yields n bytes, then panics.
type panicReader struct{ n int }

func (p *panicReader) Read(b []byte) (int, error) {
	if p.n <= 0 {
		panic("client body reader")
	}
	k := min(len(b), p.n)
	for i := range k {
		b[i] = 'A'
	}
	p.n -= k
	return k, nil
}

// A panic inside readBody gives back the disk and slots it held.
func TestSpoolPanicGivesBack(t *testing.T) {
	spoolSmall(t)
	sp := newSpooler(t.TempDir(), nil)
	r := httptest.NewRequest(http.MethodPost, "https://"+apiHost+"/t", io.NopCloser(&panicReader{n: 6000}))
	r.ContentLength = 20000
	r.Header.Set("Content-Type", "application/json")
	func() {
		defer func() { _ = recover() }()
		_, _, _ = readBody(r, http.NewResponseController(httptest.NewRecorder()), sp, spoolLimits{max: 1 << 20, disk: 1 << 20})
		t.Error("no panic")
	}()
	if sp.used != 0 || len(spoolSlots) != 0 || len(bigBodies) != 0 {
		t.Errorf("after a panic: %d bytes of disk, %d spool slots, %d memory slots held", sp.used, len(spoolSlots), len(bigBodies))
	}
}

// The stream a spooled body goes out as reads the same each time it is
// opened (a retry's GetBody), and refuses overlapping sites.
func TestSpoolStreamReopens(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "b")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	body := "a=" + phLoc + "&b=" + phLoc
	if _, err := io.WriteString(f, body); err != nil {
		t.Fatal(err)
	}
	sb := &spooledBody{plain: held{f: f, n: int64(len(body))}}
	s := &Secret{Name: "LOC_KEY"}
	sws := []swap{{secret: s, start: 2 + len(phLoc) + 3, end: len(body), put: queryEnc}, {secret: s, start: 2, end: 2 + len(phLoc), put: plainEnc}}
	value := func(*Secret) string { return "r&al" }
	open, n, err := sb.swappedStream(sws, value)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := splice(body, sws, value)
	for range 2 {
		got, _ := io.ReadAll(open())
		if string(got) != want || n != int64(len(want)) {
			t.Errorf("%q (%d), want %q", got, n, want)
		}
	}
	if _, _, err := sb.swappedStream(append(sws, swap{secret: s, start: 3, end: 5, put: plainEnc}), value); err == nil {
		t.Error("overlapping sites taken")
	}
}

// bodies' bounds: max_mb at least bodyMax's 32, disk_mb at least max_mb.
func TestBodyLimitsValidate(t *testing.T) {
	for _, tc := range []struct {
		b  BodyLimits
		ok bool
	}{
		{BodyLimits{}, true},
		{BodyLimits{MaxMB: 32}, true},
		{BodyLimits{MaxMB: 31}, false},
		{BodyLimits{MaxMB: bodyMBLimit + 1}, false},
		{BodyLimits{MaxMB: 2048, DiskMB: 1024}, false},
		{BodyLimits{DiskMB: 16}, false},
		{BodyLimits{DiskMB: 512}, false}, // under the default max_mb
		{BodyLimits{MaxMB: 2048, DiskMB: 2048}, true},
	} {
		if err := tc.b.validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.b, err)
		}
	}
	c := &Config{}
	if l := c.spoolLimits(); l.max != 1024<<20 || l.disk != 4096<<20 {
		t.Errorf("defaults %+v", l)
	}
	c.Bodies = &BodyLimits{MaxMB: 8192}
	if l := c.spoolLimits(); l.disk != 8192<<20 {
		t.Errorf("disk_mb under max_mb by default: %+v", l)
	}
}

// TestSpoolMemory: a body of 3x bodyMax, spooled, costs the proxy little
// memory (a copy buffer, the finders' buffers), not the body.
func TestSpoolMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("writes about 100 MiB")
	}
	e := newTestEnv(t)
	e.withLocations(t)
	got := make(chan string, 1)
	e.altUpstream(t, apiHost, multiLeaf(t, e.upCA, []string{apiHost}), false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := &tailWriter{keep: 200}
		n, _ := io.Copy(tw, r.Body)
		got <- fmt.Sprintf("%d %s", n, tw.b)
		_, _ = io.WriteString(w, "ok")
	}))
	size := 3 * bodyMax
	head := strings.TrimSuffix(mpFile("upload", ""), "\r\n") // the file's content follows
	tail := "\r\n" + mpField("client_secret", phLoc) + "--xYz--\r\n"
	open := func() io.Reader {
		return io.MultiReader(strings.NewReader(head), io.LimitReader(repeatReader('A'), size), strings.NewReader(tail))
	}
	n, _ := io.Copy(io.Discard, open())
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	base := ms.HeapInuse
	var peak uint64
	stop, sampled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampled)
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapInuse)
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", open())
	req.ContentLength = n
	req.Header.Set("Content-Type", mpCT)
	resp, err := e.client().Do(req)
	close(stop)
	<-sampled
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	t.Logf("a %d MiB body spooled: peak %d MiB over the baseline", n>>20, (peak-base)>>20)
	wantTail := strings.Replace(tail, phLoc, realLoc, 1)
	if g := <-got; resp.StatusCode != http.StatusOK || !strings.HasSuffix(g, wantTail) || !strings.HasPrefix(g, fmt.Sprint(n-int64(len(phLoc))+int64(len(realLoc)))+" ") {
		t.Errorf("status %d, upstream got %q", resp.StatusCode, g)
	}
	if grew := int64(peak - base); grew > bodyMax/2 {
		t.Errorf("peak %d MiB over the baseline for a spooled body", grew>>20)
	}
	waitSpool(t, e)
}

// tailWriter keeps the last keep bytes written to it.
type tailWriter struct {
	keep int
	b    []byte
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	if len(w.b) > w.keep {
		w.b = append(w.b[:0], w.b[len(w.b)-w.keep:]...)
	}
	return len(p), nil
}

// With every slot held, a body that needs one only once decoded (its
// coded form under bodyCap) or to be spooled goes out unswapped, whole,
// over HTTP/1.1 and HTTP/2: no read deadline runs out on it while it
// waits.
func TestBodyBusyDecodedOrSpooled(t *testing.T) {
	smallBodies(t, 8192, 1<<20)
	defer func(d time.Duration) { bodyReadTimeout = d }(bodyReadTimeout)
	bodyReadTimeout = 200 * time.Millisecond
	plain := `{"client_secret":"` + phLoc + `","pad":"` + strings.Repeat("x", 3<<20) + `"}`
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = io.WriteString(zw, plain)
	_ = zw.Close()
	for _, tc := range []struct {
		name  string
		slots chan struct{}
		enc   string
		body  string
	}{
		{"decoded", bigBodies, "gzip", gz.String()},
		{"spooled", spoolSlots, "", plain},
	} {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/h2=%v", tc.name, h2), func(t *testing.T) {
				e := newTestEnv(t)
				e.withLocations(t)
				c := e.client()
				if h2 {
					c = e.h2Client()
				}
				req, _ := http.NewRequest(http.MethodPost, "https://"+apiHost+"/t", strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
				if tc.enc != "" {
					req.Header.Set("Content-Encoding", tc.enc)
				}
				status, err := doHolding(c, req, tc.slots)
				if err != nil {
					t.Fatal(err)
				}
				if s := e.allSeen(); status != http.StatusOK || len(s) != 1 || s[0].body != tc.body {
					t.Errorf("status %d, %d requests upstream; want the body whole and unswapped", status, len(s))
				}
				if !strings.Contains(e.logBuf.String(), "busy") {
					t.Error("not logged")
				}
				waitSpool(t, e)
			})
		}
	}
}

// doHolding sends req with every one of slots held.
func doHolding(c *http.Client, req *http.Request, slots chan struct{}) (int, error) {
	for range cap(slots) {
		slots <- struct{}{}
	}
	defer func() {
		for range cap(slots) {
			<-slots
		}
	}()
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// A client gone mid-spool (a closed connection, a cancelled HTTP/2
// stream) gives back its slots and disk.
func TestSpoolAborted(t *testing.T) {
	spoolSmall(t)
	body := spoolBodies(phLoc)["json"][1]
	t.Run("h1 closed", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLocations(t)
		conn := e.rawConnect(t, apiHost+":443", apiHost)
		fmt.Fprintf(conn, "POST /t HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", apiHost, len(body), body[:8000])
		time.Sleep(200 * time.Millisecond)
		conn.Close()
		waitSpool(t, e)
		if n := e.seenCount(); n != 0 {
			t.Errorf("%d requests upstream", n)
		}
	})
	t.Run("h2 cancelled", func(t *testing.T) {
		e := newTestEnv(t)
		e.withLocations(t)
		pr, pw := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+apiHost+"/t", pr)
		req.Header.Set("Content-Type", "application/json")
		done := make(chan struct{})
		go func() {
			defer close(done)
			if resp, err := e.h2Client().Do(req); err == nil {
				resp.Body.Close()
			}
		}()
		_, _ = io.WriteString(pw, body[:8000])
		time.Sleep(200 * time.Millisecond)
		cancel()
		pw.CloseWithError(context.Canceled)
		<-done
		waitSpool(t, e)
		if n := e.seenCount(); n != 0 {
			t.Errorf("%d requests upstream", n)
		}
	})
}
