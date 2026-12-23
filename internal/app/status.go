package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
)

// Every answer the proxy makes itself carries an RFC 9209 Proxy-Status
// header naming what failed, so a client that drops the body (Node's
// undici keeps only a failed CONNECT's status) or reads only headers
// still learns why. Its details are fixed text from the table below,
// never an error's own text: that can quote the resolver's address, the
// addresses dialed, the upstream's certificate names, or what the
// client sent.

// failure is how the proxy answers an upstream it couldn't reach or
// talk to: an RFC 9209 error type, the status that goes with it, and a
// fixed reason for the header's details and the access log.
type failure struct {
	errType string
	status  int
	reason  string
}

var (
	failClientGone   = failure{"connection_terminated", http.StatusBadGateway, "the client went away"}
	failDNS          = failure{"dns_error", http.StatusBadGateway, "name did not resolve"}
	failDNSTimeout   = failure{"dns_timeout", http.StatusGatewayTimeout, "name lookup timed out"}
	failRefused      = failure{"connection_refused", http.StatusBadGateway, "connection refused"}
	failConnTimeout  = failure{"connection_timeout", http.StatusGatewayTimeout, "connection timed out"}
	failUnroutable   = failure{"destination_ip_unroutable", http.StatusBadGateway, "no route to the host"}
	failTLSCert      = failure{"tls_certificate_error", http.StatusBadGateway, "the upstream's TLS certificate failed verification"}
	failTLSAlert     = failure{"tls_alert_received", http.StatusBadGateway, "the upstream sent a TLS alert"}
	failTLS          = failure{"tls_protocol_error", http.StatusBadGateway, "TLS with the upstream failed"}
	failRespTimeout  = failure{"http_response_timeout", http.StatusGatewayTimeout, "the upstream's response timed out"}
	failTerminated   = failure{"connection_terminated", http.StatusBadGateway, "the upstream closed the connection"}
	failProtocol     = failure{"http_protocol_error", http.StatusBadGateway, "the exchange with the upstream failed"}
	failConnectOther = failure{"destination_unavailable", http.StatusBadGateway, "upstream connection failed"}
	failCoding       = failure{"http_response_content_coding", http.StatusBadGateway, "the upstream compressed its answer in a way the proxy can't decode to scrub"}
)

// rank orders the failures a dial to several addresses can end in: the
// first is what the client hears. A refusal says more than a timeout
// (the host is up), a timeout more than no route (a v4-only host trying
// a name's v6 address first).
var rank = []failure{
	failClientGone, failDNS, failDNSTimeout, failRefused, failConnTimeout,
	failTLSCert, failTLSAlert, failTLS, failRespTimeout, failTerminated, failUnroutable,
	failProtocol, failConnectOther,
}

func rankOf(f failure) int {
	for i, r := range rank {
		if r == f {
			return i
		}
	}
	return len(rank)
}

// resolveError is a failed lookup by the proxy's resolver (Resolve), so
// it is classed as DNS whatever error type the resolver returned.
type resolveError struct{ err error }

func (e *resolveError) Error() string { return "resolve: " + e.err.Error() }
func (e *resolveError) Unwrap() error { return e.err }

// classify names what an upstream error was. dialing: err came from
// opening the connection (a CONNECT's dial); otherwise from a whole
// round trip, where a timeout past the dial and TLS is the response's.
// A dial that tried several addresses (errors.Join) is classed by its
// best-ranked error.
func classify(err error, dialing bool) failure {
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		best := failConnectOther
		for _, e := range joined.Unwrap() {
			if f := classify(e, dialing); rankOf(f) < rankOf(best) {
				best = f
			}
		}
		return best
	}
	var dnsErr *net.DNSError
	var resErr *resolveError
	var certErr *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var invalid x509.CertificateInvalidError
	var alert tls.AlertError
	var record tls.RecordHeaderError
	var op *net.OpError
	var coding *contentCodingError
	switch {
	case errors.As(err, &coding):
		return failCoding
	case errors.Is(err, context.Canceled):
		return failClientGone
	case errors.As(err, &dnsErr):
		if dnsErr.IsTimeout {
			return failDNSTimeout
		}
		return failDNS
	case errors.As(err, &resErr):
		if isTimeout(resErr.err) {
			return failDNSTimeout
		}
		return failDNS
	case errors.Is(err, syscall.ECONNREFUSED):
		return failRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return failUnroutable
	case errors.As(err, &certErr), errors.As(err, &unknownCA), errors.As(err, &hostErr), errors.As(err, &invalid):
		return failTLSCert
	case errors.As(err, &alert), errors.As(err, &op) && op.Op == "remote error":
		// crypto/tls reports an alert the peer sent as a "remote error"
		// (its alert type is unexported); AlertError is QUIC's.
		return failTLSAlert
	case errors.As(err, &record):
		return failTLS
	case errors.Is(err, syscall.ETIMEDOUT) && !dialing && !(errors.As(err, &op) && op.Op == "dial"):
		// The kernel ended an open connection: its keepalive or user
		// timeout went unanswered (tuneUpstream). Lost, like an
		// unanswered HTTP/2 ping, not a slow answer.
		return failTerminated
	case isTimeout(err):
		if dialing || errors.As(err, &op) && op.Op == "dial" || strings.Contains(err.Error(), "TLS handshake timeout") {
			return failConnTimeout
		}
		return failRespTimeout
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF),
		strings.Contains(err.Error(), "http2: client connection lost"): // an unanswered ping
		return failTerminated
	case strings.Contains(err.Error(), "tls: "):
		// crypto/tls's own checks fail with plain errors so prefixed.
		return failTLS
	case dialing:
		return failConnectOther
	}
	// Past the dial and TLS: a response the transport couldn't parse,
	// an HTTP/2 stream error, a request body it couldn't send.
	return failProtocol
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.As(err, &ne) && ne.Timeout()
}

// answerFailure is what a client hears for err: a refusal is a 403
// (http_request_denied) naming its fixed reason. For a sandbox, a quiet
// refusal (an internal address, an empty answer) is told exactly as a
// name that doesn't resolve: same status, header and body, so "*" can't
// map which internal names exist; and any failure's body is the shared
// unreachable text.
func answerFailure(w http.ResponseWriter, r *http.Request, sandboxed bool, err error, dialing bool, hostBody string) failure {
	if b, ok := errors.AsType[*blocked](err); ok {
		if !(b.quiet && sandboxed) {
			setProxyStatus(w.Header(), "http_request_denied", b.reason)
			proxyError(w, r, "secret-proxy: refused: "+b.reason, http.StatusForbidden)
			return failure{"http_request_denied", http.StatusForbidden, b.reason}
		}
		err = &resolveError{errors.New("no such host")}
	}
	f := classify(err, dialing)
	f.set(w.Header())
	if sandboxed {
		proxyError(w, r, unreachable, f.status)
	} else {
		proxyError(w, r, hostBody, f.status)
	}
	return f
}

func (f failure) set(h http.Header) { setProxyStatus(h, f.errType, f.reason) }

// setProxyStatus sets the Proxy-Status header of an answer the proxy
// made itself.
func setProxyStatus(h http.Header, errType, details string) {
	h.Set("Proxy-Status", proxyStatus(errType, details))
}

// proxyNote is a Proxy-Status value for an answer the proxy passed on
// (RFC 9209: no error, only details).
func proxyNote(details string) string {
	v := proxyStatus("x", details)
	return "secret-proxy" + strings.TrimPrefix(v, "secret-proxy; error=x")
}

// proxyStatus is a Proxy-Status value: this proxy, the error type and
// details as a structured-field string (RFC 8941: printable ASCII, with
// '"' and '\' escaped; anything else is dropped).
func proxyStatus(errType, details string) string {
	var b strings.Builder
	b.WriteString("secret-proxy; error=")
	b.WriteString(errType)
	if details != "" {
		b.WriteString(`; details="`)
		for _, c := range []byte(details) {
			switch {
			case c == '"' || c == '\\':
				b.WriteByte('\\')
				b.WriteByte(c)
			case c >= 0x20 && c <= 0x7e:
				b.WriteByte(c)
			}
		}
		b.WriteByte('"')
	}
	return b.String()
}
