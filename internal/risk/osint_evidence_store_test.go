package risk

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/config"
	"safe-zone/internal/osint"
)

func TestStoredOSINTEvidencePreservesPartialLabelAndPublishedAt(t *testing.T) {
	warning := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<html><head><meta property="article:published_time" content="2024-05-01T10:30:00+07:00"></head><body>baohiem-online.com là website giả mạo, lừa đảo.</body></html>`)
	}))
	defer warning.Close()
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()

	db := newTestDB(t)
	service := NewService(Options{
		AnalysisConfig: config.DefaultAnalysisConfig(),
		RedisTimeout:   10 * time.Millisecond,
		Store:          db,
		OSINT: osint.NewService(osint.Options{
			Enabled:             true,
			Timeout:             time.Second,
			CacheTTL:            time.Hour,
			Sources:             []string{failing.URL, warning.URL},
			TrustedDomains:      []string{strings.TrimPrefix(failing.URL, "http://"), strings.TrimPrefix(warning.URL, "http://")},
			AllowPrivateSources: true,
		}),
	})
	t.Cleanup(func() { _ = service.Close() })

	report := service.lookupOSINT(context.Background(), "baohiem-online.com",
		analysis.Result{Domain: "baohiem-online.com", Verdict: analysis.VerdictSuspicious, Score: 50},
		osintLookupOnDemand, true)
	if !report.ShouldBlock || !report.Partial || report.SourcesFailed != 1 || len(report.Evidence) != 1 {
		t.Fatalf("live report = %+v", report)
	}
	if report.Evidence[0].PublishedAt != "2024-05-01T03:30:00Z" {
		t.Fatalf("live published_at = %q, want 2024-05-01T03:30:00Z", report.Evidence[0].PublishedAt)
	}

	stored, ok := service.storedOSINTEvidence("baohiem-online.com")
	if !ok {
		t.Fatal("expected stored OSINT evidence fallback")
	}
	if !stored.Partial || stored.SourcesTotal != 2 || stored.SourcesChecked != 2 || stored.SourcesFailed != 1 {
		t.Fatalf("stored partial metadata = %+v", stored)
	}
	if stored.CheckedAt != report.CheckedAt {
		t.Fatalf("stored checked_at = %q, want %q", stored.CheckedAt, report.CheckedAt)
	}
	if len(stored.Evidence) != 1 || stored.Evidence[0].PublishedAt != "2024-05-01T03:30:00Z" {
		t.Fatalf("stored evidence = %+v", stored.Evidence)
	}
	if !stored.ShouldBlock {
		t.Fatal("stored report must retain strong-warning blocking")
	}
}
