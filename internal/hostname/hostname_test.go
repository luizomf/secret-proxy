package hostname

import "testing"

// Match takes a pattern as the config normalizes it (name:port or
// *.suffix:port) and a normalized host.
func TestMatch(t *testing.T) {
	tests := []struct {
		pattern, host, port string
		want                bool
	}{
		{"api.x.com:443", "api.x.com", "443", true},
		{"api.x.com:443", "api.x.com", "8443", false},
		{"api.x.com:8443", "api.x.com", "8443", true},
		{"api.x.com:443", "x.com", "443", false},
		{"api.x.com:443", "evilapi.x.com", "443", false},
		{"*.x.com:443", "a.x.com", "443", true},
		{"*.x.com:443", "a.b.x.com", "443", true},
		{"*.x.com:443", "x.com", "443", false},
		{"*.x.com:443", "evilx.com", "443", false},
		{"*.x.com:443", "a.x.com.evil.net", "443", false},
		{"api.x.com:443", Norm("API.X.COM."), "443", true},
	}
	for _, tt := range tests {
		if got := Match(tt.pattern, tt.host, tt.port); got != tt.want {
			t.Errorf("Match(%q, %q, %q) = %v, want %v", tt.pattern, tt.host, tt.port, got, tt.want)
		}
	}
}
