package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Regression (algorithm audit): concurrent misses for the same domain
// each ran a full source fetch — no coalescing anywhere on the
// LOOKUP→ML→AI path. N simultaneous analyses of one domain meant N
// fetches (and, downstream, N AI calls).
func TestLookupCoalescesConcurrentMisses(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`<html><body>nothing here</body></html>`))
	}))
	defer server.Close()

	service := NewService(Options{
		Enabled:             true,
		Timeout:             5 * time.Second,
		CacheTTL:            time.Hour,
		Sources:             []string{server.URL},
		TrustedDomains:      []string{strings.TrimPrefix(server.URL, "http://")},
		AllowPrivateSources: true,
	})

	const goroutines = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := service.Lookup(context.Background(), "coalesce.test", false); err != nil {
				t.Errorf("Lookup: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("source fetches = %d, want 1 coalesced fetch", got)
	}
}
