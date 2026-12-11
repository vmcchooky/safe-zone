package risk

import (
	"reflect"
	"strings"
	"testing"
)

// Pins the substring-based ThreatFeedCandidates against the previous
// Split+Join implementation, including degenerate inputs (empty labels,
// trailing dots) where prefix boundaries are easy to get wrong.
func TestThreatFeedCandidatesEquivalence(t *testing.T) {
	splitJoin := func(domain string) []string {
		parts := strings.Split(domain, ".")
		candidates := make([]string, 0, len(parts))
		for i := 0; i < len(parts); i++ {
			candidate := strings.Join(parts[i:], ".")
			if candidate != "" {
				candidates = append(candidates, candidate)
			}
		}
		return candidates
	}

	for _, domain := range []string{
		"",
		"a",
		"com",
		"a.b",
		"a.b.c.d",
		"sub.evil.example.com",
		"a..b",
		".a",
		"a.",
		"a.b.",
		"..",
		".",
	} {
		want := splitJoin(domain)
		got := ThreatFeedCandidates(domain)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ThreatFeedCandidates(%q) = %q, want %q", domain, got, want)
		}
	}
}
