package domaintrie

import (
	"strings"
	"testing"

	"golang.org/x/net/idna"
)

// Pins the normalizeDomain ASCII fast path: for all-ASCII input without an
// "xn--" substring, idna.Lookup.ToASCII either returns the input unchanged
// or errors (and normalizeDomain returns the input on error too), so the
// observable result must be the identity on every such shape.
func TestNormalizeDomainASCIIFastPathMatchesIDNA(t *testing.T) {
	corpus := []string{
		"example.com",
		"EXAMPLE.COM",
		"ads.example.com",
		"a_b.com",
		"-a.com",
		"a-.com",
		"a..b.com",
		".example.com",
		"example.com.",
		"a b.com",
		"foo_bar.baz-qux.com",
		"123.456",
		"*.example.com",
		"example.com..",
		strings.Repeat("a", 70) + ".com",
	}
	for _, s := range corpus {
		if strings.Contains(s, "xn--") {
			t.Fatalf("corpus entry %q must not contain xn--", s)
		}
		want, err := idna.Lookup.ToASCII(s)
		if err != nil {
			want = s // normalizeDomain's error fallback
		}
		if got := normalizeDomain(s); got != want {
			t.Errorf("normalizeDomain(%q) = %q, ToASCII path = %q (err %v)", s, got, want, err)
		}
	}
}
