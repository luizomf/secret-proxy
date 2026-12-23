package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/luizomf/secret-proxy/internal/hostname"
)

// What `check` sends to check_url besides the placeholder: by default a
// GET with no body; check_method, check_body and check_content_type give
// one cheap request for an API no GET reaches auth on (a POST-only
// RPC). The keyless re-probe sends the same request without the key.

// checkMethods are the methods check may send: none of them changes
// anything on an API that follows HTTP's meanings.
var checkMethods = []string{http.MethodGet, http.MethodHead, http.MethodPost}

// maxCheckBody bounds check_body: one cheap request.
const maxCheckBody = 64 << 10

func (s *Secret) validateCheckRequest() error {
	if s.CheckURL == "" && s.CheckMethod+s.CheckBody+s.CheckContentType != "" {
		return errors.New("check_method, check_body and check_content_type go with check_url")
	}
	post := s.CheckMethod == http.MethodPost
	switch {
	case s.CheckMethod != "" && !slices.Contains(checkMethods, s.CheckMethod):
		return errors.New("check_method: GET, HEAD or POST (capitals), one cheap request that changes nothing")
	case !post && s.CheckBody+s.CheckContentType != "":
		return errors.New(`check_body and check_content_type go with "check_method": "POST"`)
	case len(s.CheckBody) > maxCheckBody:
		return errors.New("check_body: 64 KiB at most; check sends one cheap request")
	}
	if s.CheckContentType != "" {
		if _, _, err := mime.ParseMediaType(s.CheckContentType); err != nil || strings.ContainsFunc(s.CheckContentType, isCtl) {
			return errors.New("bad check_content_type: a media type like application/json")
		}
	}
	return nil
}

// checkRequest is the request check sends to s's check_url, before any
// key goes in.
func checkRequest(s *Secret, rawURL string) (*http.Request, error) {
	method := s.CheckMethod
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if s.CheckBody != "" {
		body = strings.NewReader(s.CheckBody) // NewRequest sets GetBody: a redirect resends it
	}
	req, err := http.NewRequestWithContext(context.Background(), method, rawURL, body)
	if err != nil {
		return nil, err
	}
	if s.CheckContentType != "" {
		req.Header.Set("Content-Type", s.CheckContentType)
	}
	if isGRPC(s.CheckContentType) {
		req.Header.Set("TE", "trailers") // gRPC servers want it
	}
	return req, nil
}

// signCheck signs req as a SigV4 client holding only the placeholders
// would: k's key id placeholder and the placeholder of the secret that
// signs for it. The proxy checks that signature and signs again with
// the real pair.
func signCheck(cfg *Config, k *Secret, req *http.Request) error {
	signer := cfg.secret(k.SigV4.SecretKey)
	if signer == nil {
		return errors.New("can't sign the check: its sigv4 secret_key is not in the config")
	}
	region, service := checkScope(k, req.URL.Hostname())
	body := ""
	if req.GetBody != nil {
		rc, err := req.GetBody()
		if err != nil {
			return err
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return err
		}
		body = string(b)
	}
	req.Header.Set("X-Amz-Content-Sha256", sha256Hex([]byte(body)))
	if tok := sessionToken(cfg, k, req); tok != nil {
		// Temporary credentials: the client sends the token's placeholder
		// too, which the proxy swaps before it signs.
		req.Header.Set("X-Amz-Security-Token", tok.Placeholder)
	}
	if err := signV4(req, k.Placeholder, signer.Placeholder, region, service, body, time.Now()); err != nil {
		return fmt.Errorf("can't sign the check: %w", err)
	}
	return nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// maxProbeRead is how much of an answer check reads: a gRPC verdict in
// a trailer past it goes unread.
const maxProbeRead = 1 << 20

// grpcUnread stands for a gRPC verdict check couldn't read: not a code,
// or in a trailer past maxProbeRead. Never OK.
const grpcUnread = "?"

// readProbe reads check's answer: whether its body starts as the
// proxy's own errors do, and its grpc-status.
func readProbe(resp *http.Response) (own bool, grpc string) {
	head := make([]byte, len("secret-proxy:"))
	n, _ := io.ReadFull(resp.Body, head)
	read, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeRead))
	grpc = grpcStatus(resp)
	// A HEAD answer has no body to tell, nor has a gRPC error with no
	// message (the proxy's are that, Trailers-Only): it may be the
	// proxy's, which only its access line can say (check reads it).
	own = string(head[:n]) == "secret-proxy:" ||
		resp.Request != nil && resp.Request.Method == http.MethodHead && resp.StatusCode >= 400 ||
		n == 0 && grpc != "" && grpc != "0"
	if read == maxProbeRead && grpc == "" && isGRPC(resp.Header.Get("Content-Type")) {
		grpc = grpcUnread
	}
	return own, grpc
}

// grpcStatus is a gRPC answer's grpc-status ("": not gRPC). gRPC answers
// HTTP 200 and puts its verdict there: a trailer, read once the body is,
// or a header in a trailers-only answer. A code is one or two digits;
// anything else is grpcUnread, never printed.
func grpcStatus(resp *http.Response) string {
	gs := resp.Header.Get("Grpc-Status")
	if gs == "" {
		gs = resp.Trailer.Get("Grpc-Status")
	}
	if gs == "" {
		return ""
	}
	if len(gs) > 2 || strings.ContainsFunc(gs, func(r rune) bool { return r < '0' || r > '9' }) {
		return grpcUnread
	}
	return gs
}

// checkBodyPlaceholders refuses a check_body holding a placeholder: the
// proxy would swap it in the keyless re-probe too, which would then
// seem to pass without a key.
func (c *Config) checkBodyPlaceholders() error {
	for _, s := range c.Secrets {
		if s.CheckBody != "" && placeholderIn(c, s.CheckBody) != nil {
			return fmt.Errorf("secret %s: check_body holds a placeholder; check puts the key in its location, and the keyless re-probe must carry none", s.Name)
		}
	}
	return nil
}

// sessionToken is the session token of k's pair (temporary credentials),
// or nil: the secret bound to req's host in the X-Amz-Security-Token
// header whose name starts with the same word as k's (AWS_SESSION_TOKEN
// for AWS_ACCESS_KEY_ID). The config doesn't tie a token to a pair, and
// another pair's would get the check refused. An assume_role binding
// takes none: the proxy adds its session's.
func sessionToken(cfg *Config, k *Secret, req *http.Request) *Secret {
	if k.SigV4.AssumeRole != nil {
		return nil
	}
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	host := hostname.Norm(req.URL.Hostname())
	word, _, _ := strings.Cut(k.Name, "_")
	for i := range cfg.Secrets {
		s := &cfg.Secrets[i]
		if w, _, _ := strings.Cut(s.Name, "_"); w == word && s.boundTo(host, port) &&
			slices.ContainsFunc(s.Headers, func(h string) bool { return strings.EqualFold(h, "X-Amz-Security-Token") }) {
			return s
		}
	}
	return nil
}

// awsRegion finds the region in an AWS endpoint name
// (s3.eu-west-1.amazonaws.com, bucket.s3-us-west-2.amazonaws.com).
var awsRegion = regexp.MustCompile(`[.-]([a-z]{2}(?:-[a-z]+)+-\d+)\.amazonaws\.com$`)

// checkScope is the region and service check signs for: the binding's,
// else the host's AWS region (us-east-1 when it names none, which
// MinIO and R2 take too) and s3.
func checkScope(k *Secret, host string) (region, service string) {
	region, service = k.SigV4.Region, k.SigV4.Service
	if region == "" {
		region = "us-east-1"
		if m := awsRegion.FindStringSubmatch(strings.ToLower(host)); m != nil {
			region = m[1]
		}
	}
	if service == "" {
		service = "s3"
	}
	return region, service
}
