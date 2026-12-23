// chunkclient PUTs one object with a chunk-signed aws-chunked body
// (STREAMING-AWS4-HMAC-SHA256-PAYLOAD, or its -TRAILER form with a
// CRC32C trailer), signed by minio-go's own streaming signer. Few clients
// pick that mode over TLS on their own, so the rig drives it directly.
// The body can stall for a while partway, as a slow disk or network
// would.
//
//	chunkclient [-trailer] [-mib N] [-stall-after MIB -stall SECONDS] [-rate MIB/S] URL
//
// Credentials from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY; proxy and
// trust from HTTPS_PROXY and SSL_CERT_FILE.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/minio/minio-go/v7/pkg/signer"
)

type sha struct{ hash.Hash }

func (sha) Close() {}

type stallReader struct {
	r        io.Reader
	n, after int64
	stall    time.Duration
	stalled  bool
	rate     int // bytes per second, 0 for no limit
}

func (s *stallReader) Read(p []byte) (int, error) {
	if !s.stalled && s.stall > 0 && s.n >= s.after {
		s.stalled = true
		fmt.Fprintf(os.Stderr, "stalling %s after %d bytes\n", s.stall, s.n)
		time.Sleep(s.stall)
	}
	if s.stall > 0 && !s.stalled && s.n+int64(len(p)) > s.after {
		p = p[:s.after-s.n]
	}
	if s.rate > 0 {
		p = p[:min(len(p), s.rate/10)]
		time.Sleep(100 * time.Millisecond)
	}
	n, err := s.r.Read(p)
	s.n += int64(n)
	return n, err
}

func main() {
	trailer := flag.Bool("trailer", false, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER with a CRC32C trailer")
	mib := flag.Int("mib", 8, "object size in MiB")
	stallAfter := flag.Int("stall-after", 0, "MiB sent before the stall")
	stall := flag.Duration("stall", 0, "how long the body stalls")
	rate := flag.Int("rate", 0, "MiB per second the body trickles at (0: no limit)")
	region := flag.String("region", "us-east-1", "")
	flag.Parse()
	data := bytes.Repeat([]byte("0123456789abcdef"), *mib<<16)
	req, err := http.NewRequest("PUT", flag.Arg(0), &stallReader{r: bytes.NewReader(data), after: int64(*stallAfter) << 20, stall: *stall, rate: *rate << 20})
	if err != nil {
		panic(err)
	}
	req.ContentLength = int64(len(data))
	if *trailer {
		sum := crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli))
		v := base64.StdEncoding.EncodeToString([]byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)})
		req.Trailer = http.Header{"x-amz-checksum-crc32c": {v}}
	}
	req = signer.StreamingSignV4(req, os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN"),
		*region, int64(len(data)), time.Now().UTC(), sha{sha256.New()})
	fmt.Fprintf(os.Stderr, "x-amz-content-sha256: %s\n", req.Header.Get("X-Amz-Content-Sha256"))
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Printf("error after %s: %v\n", time.Since(start).Round(time.Second), err)
		os.Exit(1)
	}
	b, _ := io.ReadAll(resp.Body)
	fmt.Printf("status %d after %s\n%s\n", resp.StatusCode, time.Since(start).Round(time.Second), b)
	if resp.StatusCode != 200 {
		os.Exit(1)
	}
}
