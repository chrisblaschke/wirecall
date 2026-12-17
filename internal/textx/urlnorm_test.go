package textx

import "testing"

func TestSameSite(t *testing.T) {
	for _, tt := range []struct {
		host, seed string
		want       bool
	}{
		{"Shop.Acme.CO.UK.", "www.acme.co.uk", true},
		{"acme.co.uk", "blog.acme.co.uk", false},
		{"admin.example.com", "api.example.com", false},
		{"v2.api.example.com", "api.example.com", true},
		{"attacker.blogspot.com", "victim.blogspot.com", false},
		{"victim.blogspot.com", "blogspot.com", false},
		{"co.uk", "www.co.uk", false},
		{"api.example.com", "www.www.example.com", false},
		{"acme.co.uk", "other.co.uk", false},
		{"evilacme.co.uk", "acme.co.uk", false},
		{"bad..acme.co.uk", "acme.co.uk", false},
		{"a.com.au", "www.com.au", false},
		{"a.github.io", "b.github.io", false},
		{"a.github.io", "github.io", false},
		{"github.io", "github.io", false},
		{"x.a.github.io", "y.a.github.io", false},
		{"bucket.s3.amazonaws.com", "amazonaws.com", false},
		{"foo.s3.amazonaws.com", "bar.s3.amazonaws.com", false},
		{"a.example.org", "example.org", true},
		{"example.org.evil.com", "example.org", false},
		{"localhost", "localhost", false},
		{"", "", false},
		{"192.0.2.1", "192.0.2.1", true},
		{"192.0.2.1", "198.51.2.1", false},
		{"x.192.0.2.1", "192.0.2.1", false},
		{"::1", "::1", true},
	} {
		if got := SameSite(tt.host, tt.seed); got != tt.want {
			t.Errorf("SameSite(%q, %q) = %t, want %t", tt.host, tt.seed, got, tt.want)
		}
	}
}
