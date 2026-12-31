package doh

import "testing"

func TestUpstreamGenerationBumpsWhenActiveEndpointChanges(t *testing.T) {
	pool := NewUpstreamResolver("https://one.example/dns-query,https://two.example/dns-query", nil)
	if got := pool.Generation(); got != 1 {
		t.Fatalf("initial generation = %d; want 1", got)
	}
	pool.markFailure("https://one.example/dns-query", errString("down"))
	if got := pool.Generation(); got != 2 {
		t.Fatalf("generation after failover = %d; want 2", got)
	}
	if got := pool.PrimaryURL(); got != "https://two.example/dns-query" {
		t.Fatalf("active upstream = %q; want the healthy failover", got)
	}
	pool.markSuccess("https://one.example/dns-query", 0)
	if got := pool.Generation(); got != 3 {
		t.Fatalf("generation after recovery = %d; want 3", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
