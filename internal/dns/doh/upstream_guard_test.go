package doh

import (
	"context"
	"errors"
	"testing"
	"time"

	"safe-zone/internal/netguard"
)

// TestForwardRejectsBlockedUpstreamBeforeAnyDial pins the pool-level guard:
// every endpoint of the upstream pool is validated per exchange, so a pool
// configured entirely with private/metadata endpoints fails closed before
// any dial happens (no network access, no fallback to an unguarded client).
// A mixed pool is deliberately not tested here: its healthy endpoint would
// dial for real, which the offline test contract forbids.
func TestForwardRejectsBlockedUpstreamBeforeAnyDial(t *testing.T) {
	pool := NewUpstreamResolver("http://127.0.0.1:5335/dns-query,http://169.254.169.254/dns-query", nil)
	if got := len(pool.endpoints); got != 2 {
		t.Fatalf("pool has %d endpoints, want 2 (the guard must not drop blocked URLs silently)", got)
	}

	_, _, err := pool.Forward(context.Background(), []byte{0x00, 0x00})
	if err == nil {
		t.Fatal("Forward succeeded against a fully private upstream pool")
	}
	if !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("error = %v, want it to wrap netguard.ErrBlockedAddress", err)
	}
}

func TestValidateEndpointCachesSuccessesOnly(t *testing.T) {
	pool := NewUpstreamResolver("https://example.com/dns-query", nil)

	// A fresh cached validation skips the DNS lookup entirely.
	pool.validatedHosts = map[string]time.Time{"example.com": time.Now().Add(time.Minute)}
	skip, err := pool.validateEndpoint(context.Background(), "https://example.com/dns-query")
	if err != nil || !skip {
		t.Fatalf("cached validation: skip=%v err=%v, want skip=true err=nil", skip, err)
	}

	// An expired entry falls through to real resolution and re-caches.
	pool.validatedHosts["example.com"] = time.Now().Add(-time.Minute)
	skip, err = pool.validateEndpoint(context.Background(), "https://example.com/dns-query")
	if err != nil || !skip {
		t.Fatalf("revalidation: skip=%v err=%v, want skip=true err=nil", skip, err)
	}
	if expiry := pool.validatedHosts["example.com"]; !time.Now().Before(expiry) {
		t.Fatalf("expired entry was not refreshed: %v", expiry)
	}

	// Failures are never cached: a blocked host keeps failing.
	for range 2 {
		if _, err := pool.validateEndpoint(context.Background(), "http://localhost/dns-query"); err == nil {
			t.Fatal("localhost endpoint must be rejected")
		}
	}
	if _, ok := pool.validatedHosts["localhost"]; ok {
		t.Fatal("failed validation must not be cached")
	}

	// IP literals never skip preflight (their check is local and cheap).
	skip, err = pool.validateEndpoint(context.Background(), "https://8.8.8.8/dns-query")
	if err != nil || skip {
		t.Fatalf("IP literal: skip=%v err=%v, want skip=false err=nil", skip, err)
	}
}

// TestExchangeRejectsNilClient closes the validate-then-dial seam where a
// nil client used to fall back to http.DefaultClient: pre-flight validation
// passes for a public URL, but the subsequent dial would run without the
// guarded transport, opening a rebinding window. Failing closed keeps every
// caller honest about which client performs the dial.
func TestExchangeRejectsNilClient(t *testing.T) {
	_, err := Exchange(context.Background(), nil, "https://cloudflare-dns.com/dns-query", []byte{0x00, 0x00})
	if err == nil {
		t.Fatal("Exchange accepted a nil client; it must fail closed")
	}
}
