package risk

import (
	"reflect"
	"testing"
)

// Regression (algorithm audit): ThreatFeedCandidates used to walk all the
// way to the TLD, so a single broad member already in Redis (legacy sync,
// manual writer) — "co.uk", "com" — mass-blocked the whole namespace.
// Candidates now stop at the registrable domain, matching the floor every
// other parent-suffix lookup already enforces. Degenerate inputs keep the
// old exact-only behaviour (floor 0).
func TestThreatFeedCandidatesStopAtRegistrableFloor(t *testing.T) {
	cases := []struct {
		domain string
		want   []string
	}{
		{"", []string{}},
		{"a", []string{"a"}},
		{"com", []string{"com"}},
		{"a.b", []string{"a.b"}},
		{"a.b.c.d", []string{"a.b.c.d", "b.c.d", "c.d"}},
		{"sub.evil.example.com", []string{"sub.evil.example.com", "evil.example.com", "example.com"}},
		{"example.co.uk", []string{"example.co.uk"}},
		{"sub.example.co.uk", []string{"sub.example.co.uk", "example.co.uk"}},
		{"ec2-1-2-3-4.compute-1.amazonaws.com", []string{"ec2-1-2-3-4.compute-1.amazonaws.com"}},
		{"192.168.1.1", []string{"192.168.1.1"}},
		{"a..b", []string{"a..b"}},
		{".a", []string{".a"}},
		{"a.", []string{"a."}},
		{"a.b.", []string{"a.b."}},
		{"..", []string{".."}},
		{".", []string{"."}},
	}
	for _, tc := range cases {
		got := ThreatFeedCandidates(tc.domain)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ThreatFeedCandidates(%q) = %q, want %q", tc.domain, got, tc.want)
		}
	}
}
