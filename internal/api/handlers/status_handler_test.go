package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"safe-zone/internal/cache"
	"safe-zone/internal/config"
	"safe-zone/internal/observability"
	"safe-zone/internal/osint"
	"safe-zone/internal/risk"
)

func TestStatusHandlerReportsConfiguredRateLimitingState(t *testing.T) {
	testCases := []struct {
		name    string
		enabled bool
	}{
		{name: "enabled", enabled: true},
		{name: "disabled", enabled: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			riskService := risk.NewService(risk.Options{
				AnalysisConfig:      config.DefaultAnalysisConfig(),
				RedisTimeout:        10 * time.Millisecond,
				ConfigReloadEnabled: true,
			})
			t.Cleanup(func() {
				_ = riskService.Close()
			})

			handler := New(riskService, observability.NewRegistry(), Config{
				DeploymentTier:      "budget-vps",
				RateLimitingEnabled: tc.enabled,
			})

			req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
			rec := httptest.NewRecorder()

			handler.StatusHandler(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected status 200, got %d", rec.Code)
			}

			var payload statusResponse
			if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
				t.Fatalf("decode status response: %v", err)
			}

			if payload.RateLimiting == nil {
				t.Fatal("expected rate limiting status in payload")
			}
			if payload.RateLimiting.Enabled != tc.enabled {
				t.Fatalf("expected rate limiting enabled=%t, got %#v", tc.enabled, payload.RateLimiting)
			}
		})
	}
}

// The decision_pipeline block must carry every counter the Service tracks.
// A hand-built literal once silently zeroed the consecutive/timestamp
// fields; this test drives a real feed failure and pins the payload.
func TestStatusHandlerReportsFeedFailureCounters(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	riskService := risk.NewService(risk.Options{
		AnalysisConfig:     config.DefaultAnalysisConfig(),
		Redis:              cache.NewRedis(server.Addr(), "", 0),
		DisableAdblockSync: true,
		RedisTimeout:       2 * time.Second,
	})
	t.Cleanup(func() {
		_ = riskService.Close()
	})
	// Make the feed key the wrong Redis type so the live read fails with
	// WRONGTYPE on the first command. Tearing the server down instead would
	// make go-redis burn its dial retry backoff on every later command.
	if err := server.Set("safe-zone:threat:feed", "not-a-sorted-set"); err != nil {
		t.Fatalf("seed wrong-type feed key: %v", err)
	}
	riskService.Analyze(context.Background(), "unreachable.test", risk.ClientInfo{})

	handler := New(riskService, observability.NewRegistry(), Config{
		DeploymentTier: "test",
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	rec := httptest.NewRecorder()
	handler.StatusHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	var payload statusResponse
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if payload.DecisionPipeline == nil {
		t.Fatal("expected decision_pipeline block in payload")
	}
	pipeline := payload.DecisionPipeline
	if pipeline.FeedLookupFailures < 1 {
		t.Fatalf("feed_lookup_failures = %d, want >= 1", pipeline.FeedLookupFailures)
	}
	if pipeline.FeedConsecutiveFailures != pipeline.FeedLookupFailures {
		t.Fatalf("consecutive = %d, total = %d: they must match with no success in between",
			pipeline.FeedConsecutiveFailures, pipeline.FeedLookupFailures)
	}
	if pipeline.FeedLastFailureAt == "" {
		t.Fatal("feed_last_failure_at must be stamped after failures")
	}
}

func TestStatusHandlerReportsSignalSchemaMetrics(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	riskService := risk.NewService(risk.Options{
		AnalysisConfig:     config.DefaultAnalysisConfig(),
		Redis:              cache.NewRedis(server.Addr(), "", 0),
		DisableAdblockSync: true,
		RedisTimeout:       2 * time.Second,
		TTLAllowed:         time.Hour,
		TTLSuspicious:      time.Hour,
		TTLBlocked:         time.Hour,
	})
	t.Cleanup(func() {
		_ = riskService.Close()
		server.Close()
	})
	ctx := context.Background()
	domain := "status-signal-schema-probe.test"
	riskService.Analyze(ctx, domain, risk.ClientInfo{})
	if hit := riskService.Analyze(ctx, domain, risk.ClientInfo{}); !hit.CacheHit {
		t.Fatal("expected second evaluation to hit the cache")
	}

	handler := New(riskService, observability.NewRegistry(), Config{
		DeploymentTier: "test",
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	rec := httptest.NewRecorder()
	handler.StatusHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	body := rec.Body.Bytes()
	var payload statusResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if payload.DecisionPipeline == nil {
		t.Fatal("expected decision_pipeline block in payload")
	}
	pipeline := payload.DecisionPipeline
	if pipeline.SignalSchemaVersion != 2 {
		t.Fatalf("signal_schema_version = %d, want 2", pipeline.SignalSchemaVersion)
	}
	if pipeline.SignalSchemaCurrentHits != 1 || pipeline.SignalSchemaLegacyHits != 0 || pipeline.SignalSchemaHitRate != 1 {
		t.Fatalf("unexpected signal schema metrics: %+v", pipeline)
	}

	// The enrichment shadow counters must be present as JSON keys even at
	// zero: this is the surface operators read before enabling enforce.
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode raw status response: %v", err)
	}
	pipelineRaw, ok := raw["decision_pipeline"].(map[string]any)
	if !ok {
		t.Fatal("decision_pipeline is not a JSON object")
	}
	for _, key := range []string{
		"enrichment_runs_total",
		"enrichment_complete_total",
		"enrichment_incomplete_total",
		"enrichment_incomplete_rate",
		"enrichment_would_retry_total",
		"enrichment_dns_incomplete_total",
		"enrichment_tls_timeout_total",
		"enrichment_tls_unavailable_total",
		"enrichment_whois_timeout_total",
		"enrichment_whois_unavailable_total",
		"enrichment_retry_incomplete_enabled",
		"sqlite_busy_total",
	} {
		if _, ok := pipelineRaw[key]; !ok {
			t.Errorf("decision_pipeline JSON is missing enrichment counter %q", key)
		}
	}
}

func TestStatusHandlerReportsOSINTShadowCounters(t *testing.T) {
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<html><head><meta name="pubdate" content="2020-01-02"></head><body>osint-status-probe.test là website giả mạo, lừa đảo.</body></html>`)
	}))
	defer source.Close()
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	riskService := risk.NewService(risk.Options{
		AnalysisConfig:     config.DefaultAnalysisConfig(),
		Redis:              cache.NewRedis(server.Addr(), "", 0),
		DisableAdblockSync: true,
		RedisTimeout:       2 * time.Second,
		OSINT: osint.NewService(osint.Options{
			Enabled:             true,
			Timeout:             time.Second,
			CacheTTL:            time.Hour,
			Sources:             []string{source.URL},
			TrustedDomains:      []string{strings.TrimPrefix(source.URL, "http://")},
			AllowPrivateSources: true,
		}),
	})
	t.Cleanup(func() {
		_ = riskService.Close()
		server.Close()
	})
	if _, err := riskService.OSINT().Lookup(context.Background(), "osint-status-probe.test", false); err != nil {
		t.Fatal(err)
	}

	handler := New(riskService, observability.NewRegistry(), Config{DeploymentTier: "test"})
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	rec := httptest.NewRecorder()
	handler.StatusHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	body := rec.Body.Bytes()
	var payload statusResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if payload.OSINT == nil {
		t.Fatal("expected osint block in payload")
	}
	status := payload.OSINT
	if status.LookupsTotal != 1 || status.EvidenceTotal != 1 || status.PublishedAtParsedTotal != 1 ||
		status.PublishedAtMissingTotal != 0 || status.PublishedAtOlderThan30d != 1 ||
		status.PublishedAtOlderThan90d != 1 || status.PublishedAtOlderThan365d != 1 ||
		status.PartialReportsTotal != 0 || status.SourcesFailedTotal != 0 {
		t.Fatalf("unexpected osint shadow counters: %+v", status)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("decode raw status response: %v", err)
	}
	osintRaw, ok := raw["osint"].(map[string]any)
	if !ok {
		t.Fatal("osint is not a JSON object")
	}
	for _, key := range []string{
		"enabled",
		"mode",
		"lookups_total",
		"partial_reports_total",
		"sources_failed_total",
		"evidence_total",
		"published_at_parsed_total",
		"published_at_missing_total",
		"published_at_older_30d_total",
		"published_at_older_90d_total",
		"published_at_older_365d_total",
	} {
		if _, ok := osintRaw[key]; !ok {
			t.Errorf("osint JSON is missing shadow counter %q", key)
		}
	}
}

func TestCacheFlushHandlerDeletesAnalysisAndOSINTKeys(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	t.Cleanup(func() { _ = redisCache.Close() })

	riskService := risk.NewService(risk.Options{
		AnalysisConfig: config.DefaultAnalysisConfig(),
		Redis:          redisCache,
		RedisTimeout:   time.Second,
	})
	t.Cleanup(func() { _ = riskService.Close() })

	ctx := context.Background()
	if err := redisCache.SetString(ctx, "safe-zone:analysis:flush.test", "{}", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := redisCache.SetString(ctx, "safe-zone:osint:evidence:v4:src:flush.test", "{}", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := redisCache.SetString(ctx, "safe-zone:threat:feed", "keep", time.Hour); err != nil {
		t.Fatal(err)
	}

	handler := New(riskService, observability.NewRegistry(), Config{DeploymentTier: "budget-vps"})
	req := httptest.NewRequest(http.MethodPost, "/v1/cache/flush", nil)
	rec := httptest.NewRecorder()
	handler.CacheFlushHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("flush status = %d body=%s", rec.Code, rec.Body.String())
	}
	if server.Exists("safe-zone:analysis:flush.test") {
		t.Fatal("analysis cache key survived flush")
	}
	if server.Exists("safe-zone:osint:evidence:v4:src:flush.test") {
		t.Fatal("OSINT evidence cache key survived flush")
	}
	if !server.Exists("safe-zone:threat:feed") {
		t.Fatal("feed key must not be deleted by analysis cache flush")
	}
}
