package store

import (
	"reflect"
	"strings"
	"testing"
)

// Pins the substring suffix walk against the previous Split+Join
// implementation, including degenerate shapes (empty labels, trailing dots).
func TestOverrideCandidatesEquivalence(t *testing.T) {
	reference := func(domain string, floor int) []string {
		parts := strings.Split(domain, ".")
		candidates := make([]string, 0, len(parts))
		for i := 0; i < len(parts) && i <= floor; i++ {
			candidates = append(candidates, strings.Join(parts[i:], "."))
		}
		return candidates
	}

	corpus := []string{
		"",
		"a",
		"example.com",
		"www.example.com",
		"a.b.example.com",
		"login.example.co.uk",
		"a.",
		"a.b.",
		".a",
		"a..b",
		"..",
		".",
	}
	for _, domain := range corpus {
		for _, floor := range []int{0, 1, 2, 3, 10} {
			want := reference(domain, floor)
			got := overrideCandidates(domain, floor)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("overrideCandidates(%q, %d) = %q, want %q", domain, floor, got, want)
			}
		}
	}
}
