package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// grpcFrame is one length-prefixed gRPC message.
func grpcFrame(msg string) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...)
}

func readGRPCFrame(r io.Reader) (string, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return "", err
	}
	b := make([]byte, binary.BigEndian.Uint32(h[1:]))
	_, err := io.ReadFull(r, b)
	return string(b), err
}

// TestRigGRPC: an h2-only client speaks gRPC through the proxy to a real
// gRPC server (grpcio, HTTP/2 only). Its authorization metadata arrives
// swapped, the reply's trailers come back scrubbed, and a stream is
// answered message by message while the request is still open.
func TestRigGRPC(t *testing.T) {
	r := needRig(t, "grpc")
	e := newTestEnv(t)
	const host = "grpc.rig.proxytest.invalid"
	r.route(e, host, "grpc")
	e.editConfig(t, func(c *Config) { c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, host) })
	call := func(method string, body io.Reader) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, "https://"+host+"/rig.Echo/"+method, body)
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
		req.Header.Set("Authorization", "Bearer "+ph)
		req.Header.Set("X-Rig-Id", "grpc-"+method)
		resp, err := e.h2Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Fatalf("%s: %s %s", method, resp.Proto, resp.Status)
		}
		return resp
	}

	t.Run("unary", func(t *testing.T) {
		resp := call("Echo", bytes.NewReader(grpcFrame("hi")))
		defer resp.Body.Close()
		if msg, err := readGRPCFrame(resp.Body); err != nil || msg != "echo:hi" {
			t.Fatalf("reply %q, %v", msg, err)
		}
		io.Copy(io.Discard, resp.Body)
		if s := resp.Trailer.Get("Grpc-Status"); s != "0" {
			t.Errorf("grpc-status %q (%s)", s, resp.Trailer.Get("Grpc-Message"))
		}
		if a := resp.Trailer.Get("X-Echo-Auth"); a != "Bearer "+ph {
			t.Errorf("trailer x-echo-auth %q, want the placeholder back", a)
		}
		view := r.view("grpc", "grpc-Echo", 3*time.Second)
		if got := view["authorization"]; len(got) != 1 || got[0] != "Bearer "+realVal {
			t.Errorf("the server read authorization %q, want the real value", got)
		}
	})

	t.Run("stream", func(t *testing.T) {
		pr, pw := io.Pipe()
		got := make(chan *http.Response, 1)
		go func() { got <- call("Chat", pr) }() //nolint:bodyclose // call hands the response to the test, which closes it below
		pw.Write(grpcFrame("one"))
		resp := <-got
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		for _, m := range []string{"one", "two"} {
			if m == "two" {
				pw.Write(grpcFrame("two"))
			}
			if msg, err := readGRPCFrame(br); err != nil || msg != "echo:"+m {
				t.Fatalf("reply %q, %v; want the echo of %q while the stream is open", msg, err, m)
			}
		}
		pw.Close()
		io.Copy(io.Discard, br)
		if s := resp.Trailer.Get("Grpc-Status"); s != "0" {
			t.Errorf("grpc-status %q (%s)", s, resp.Trailer.Get("Grpc-Message"))
		}
	})
}

// TestRigGRPCurlSecretManager: grpcurl (pinned in testdata/rig/grpcurl),
// a real gRPC client on grpc-go,
// calls Secret Manager's AddSecretVersion, by its real names and field
// numbers (secretmanager.proto), with the placeholder as the payload and
// its CRC32C beside it, through the proxy to the grpcio server. The server
// reads the real value at payload.data and the checksum recomputed for
// it; the placeholder beside something else there is refused, and
// grpcurl reports the proxy's reason.
func TestRigGRPCurlSecretManager(t *testing.T) {
	r := needRig(t, "grpc")
	grpcurl := filepath.Join(t.TempDir(), "grpcurl")
	if out, err := exec.Command("go", "build", "-modfile=testdata/rig/grpcurl/go.mod", "-o", grpcurl, "github.com/fullstorydev/grpcurl/cmd/grpcurl").CombinedOutput(); err != nil {
		t.Fatalf("build grpcurl: %v\n%s", err, out)
	}
	e := newTestEnv(t)
	const host = "grpc.rig.proxytest.invalid"
	const method = "google.cloud.secretmanager.v1.SecretManagerService/AddSecretVersion"
	r.route(e, host, "grpc")
	e.editConfig(t, func(c *Config) {
		c.Secrets[0].Hosts = append(c.Secrets[0].Hosts, host)
		c.Secrets[0].GRPC = []string{"/" + method + "/2/1"}
	})
	e.rebundle(t) // the CA as issued again for the new host
	proto, _ := filepath.Abs("testdata/rig/grpc/secretmanager.proto")
	call := func(id, data string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		body := fmt.Sprintf(`{"parent": "projects/p/secrets/s", "payload": {"data": %q, "dataCrc32c": "%d"}}`, base64.StdEncoding.EncodeToString([]byte(data)), crc32c(data))
		cmd := exec.CommandContext(ctx, grpcurl, "-import-path", filepath.Dir(proto), "-proto", filepath.Base(proto), "-cacert", e.bundle,
			"-H", "x-rig-id: "+id, "-d", body, host+":443", method)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, e.optIn(t)...)
		out, err := cmd.CombinedOutput()
		if bytes.Contains(out, []byte(realVal)) {
			t.Fatal("grpcurl's output holds the real value")
		}
		return string(out), err
	}
	out, err := call("grpcurl-sm", ph)
	if err != nil || !strings.Contains(out, "projects/p/secrets/s/versions/1") {
		t.Fatalf("%v\n%s", err, out)
	}
	view := r.view("grpc", "grpcurl-sm", 3*time.Second)
	got, _ := base64.StdEncoding.DecodeString(strings.Join(view["request"], ""))
	if want := smMsg(realVal); !bytes.Equal(got, want) {
		t.Errorf("the server read %x\nwant %x (the real value and its CRC32C)", got, want)
	}
	out, err = call("grpcurl-sm-refused", "KEY="+ph)
	if err == nil || !strings.Contains(out, "PermissionDenied") || !strings.Contains(out, "TEST_KEY placeholder in field 2/1") {
		t.Errorf("a placeholder beside something else: %v\n%s", err, out)
	}
	if v := r.view("grpc", "grpcurl-sm-refused", 500*time.Millisecond); v != nil {
		t.Errorf("the refused message reached the server: %v", v)
	}
}
