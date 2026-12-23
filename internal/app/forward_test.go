package app

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"
)

// forward tells a cut-off response from any other panic, and passes the
// panic on either way.
func TestForwardStopReason(t *testing.T) {
	for _, c := range []struct {
		panic any
		want  string
	}{{nil, ""}, {http.ErrAbortHandler, reasonCutOff}, {"boom", reasonPanic}} {
		rp := &httputil.ReverseProxy{Rewrite: func(*httputil.ProxyRequest) {
			if c.panic != nil {
				panic(c.panic)
			}
		}, Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody}, nil
		})}
		got := "unset"
		func() {
			defer func() {
				if v := recover(); v != c.panic {
					t.Errorf("%v: re-panicked with %v", c.panic, v)
				}
			}()
			forward(rp, httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://x.example/", nil), func(stop string) { got = stop })
		}()
		if got != c.want {
			t.Errorf("%v: reason %q, want %q", c.panic, got, c.want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
