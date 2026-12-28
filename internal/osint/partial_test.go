package osint

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func warningPageServer(t *testing.T, domain string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<html><body>`+domain+` là website giả mạo, lừa đảo.</body></html>`)
	}))
	t.Cleanup(server.Close)
	return server
}

func failingPageServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	return server
}

func hostOf(server *httptest.Server) string {
	return strings.TrimPrefix(server.URL, "http://")
}

// The partial-source label marks reports built without a successful fetch
// from every configured source; the block decision and caching behaviour
// stay unchanged.
func TestLookupPartialSourceLabel(t *testing.T) {
	t.Run("single successful source is complete", func(t *testing.T) {
		server := warningPageServer(t, "complete-probe.test")
		service := NewService(Options{
			Enabled:             true,
			Timeout:             time.Second,
			CacheTTL:            time.Hour,
			Sources:             []string{server.URL},
			TrustedDomains:      []string{hostOf(server)},
			AllowPrivateSources: true,
		})
		report, err := service.Lookup(context.Background(), "complete-probe.test", false)
		if err != nil {
			t.Fatal(err)
		}
		if report.Partial || report.SourcesTotal != 1 || report.SourcesChecked != 1 || report.SourcesFailed != 0 {
			t.Fatalf("single-source report = %+v, want complete 1/1/0", report)
		}
	})

	t.Run("failed source alongside a successful one is partial and cached with label", func(t *testing.T) {
		failing := failingPageServer(t)
		warning := warningPageServer(t, "partial-probe.test")
		service := NewService(Options{
			Enabled:             true,
			Timeout:             time.Second,
			CacheTTL:            time.Hour,
			Sources:             []string{failing.URL, warning.URL},
			TrustedDomains:      []string{hostOf(failing), hostOf(warning)},
			AllowPrivateSources: true,
		})
		report, err := service.Lookup(context.Background(), "partial-probe.test", false)
		if err != nil {
			t.Fatal(err)
		}
		if !report.Partial || report.SourcesTotal != 2 || report.SourcesChecked != 2 || report.SourcesFailed != 1 {
			t.Fatalf("partial report = %+v, want partial 2/2/1", report)
		}
		if !report.ShouldBlock || len(report.Evidence) != 1 {
			t.Fatalf("partial report must keep evidence and block decision: %+v", report)
		}
		cached, ok := service.Cached(context.Background(), "partial-probe.test")
		if !ok {
			t.Fatal("expected the partial report with a successful fetch to be cached")
		}
		if !cached.Partial || cached.SourcesTotal != 2 || cached.SourcesFailed != 1 || !cached.ShouldBlock {
			t.Fatalf("cached report lost partial label or decision: %+v", cached)
		}
	})

	t.Run("all sources failed is partial and not cached", func(t *testing.T) {
		failingA := failingPageServer(t)
		failingB := failingPageServer(t)
		service := NewService(Options{
			Enabled:             true,
			Timeout:             time.Second,
			CacheTTL:            time.Hour,
			Sources:             []string{failingA.URL, failingB.URL},
			TrustedDomains:      []string{hostOf(failingA), hostOf(failingB)},
			AllowPrivateSources: true,
		})
		report, err := service.Lookup(context.Background(), "all-failed.test", false)
		if err != nil {
			t.Fatal(err)
		}
		if !report.Partial || report.SourcesTotal != 2 || report.SourcesChecked != 2 || report.SourcesFailed != 2 {
			t.Fatalf("all-failed report = %+v, want partial 2/2/2", report)
		}
		if report.ShouldBlock || len(report.Evidence) != 0 {
			t.Fatalf("all-failed report must not carry evidence: %+v", report)
		}
		if _, ok := service.Cached(context.Background(), "all-failed.test"); ok {
			t.Fatal("all-sources-failed lookup must not be cached")
		}
		stats := service.Stats()
		if stats.LookupsTotal != 1 || stats.PartialReportsTotal != 1 || stats.SourcesFailedTotal != 2 || stats.EvidenceTotal != 0 {
			t.Fatalf("unexpected stats after all-failed lookup: %+v", stats)
		}
	})
}
