package handlers

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"safe-zone/internal/api/httputil"
	"safe-zone/internal/buildinfo"
	"safe-zone/internal/cache"
	"safe-zone/internal/feed"
	"safe-zone/internal/risk"
)

type RateLimitingStatus struct {
	Enabled bool `json:"enabled"`
}

// OSINTStatus reports the OSINT runtime contract: whether evidence lookups
// are enabled and which mode governs API on-demand vs background agent use,
// plus per-process shadow counters (partial source coverage and the
// publication-date parser prototype).
type OSINTStatus struct {
	Enabled                  bool   `json:"enabled"`
	Mode                     string `json:"mode"`
	LookupsTotal             int64  `json:"lookups_total"`
	PartialReportsTotal      int64  `json:"partial_reports_total"`
	SourcesFailedTotal       int64  `json:"sources_failed_total"`
	EvidenceTotal            int64  `json:"evidence_total"`
	PublishedAtParsedTotal   int64  `json:"published_at_parsed_total"`
	PublishedAtMissingTotal  int64  `json:"published_at_missing_total"`
	PublishedAtOlderThan30d  int64  `json:"published_at_older_30d_total"`
	PublishedAtOlderThan90d  int64  `json:"published_at_older_90d_total"`
	PublishedAtOlderThan365d int64  `json:"published_at_older_365d_total"`
}

type statusResponse struct {
	Service        string                           `json:"service"`
	Status         string                           `json:"status"`
	Mode           string                           `json:"mode,omitempty"`
	DeploymentTier string                           `json:"deployment_tier,omitempty"`
	Redis          *risk.CacheStatus                `json:"redis,omitempty"`
	AnalysisConfig *risk.AnalysisConfigReloadStatus `json:"analysis_config_reload,omitempty"`
	ML             *risk.MLStatus                   `json:"ml,omitempty"`
	FeedSync       *feed.StatusSummary              `json:"feed_sync,omitempty"`
	Adblock        *risk.AdblockStatus              `json:"adblock,omitempty"`
	OSINT          *OSINTStatus                     `json:"osint,omitempty"`
	Whitelist      *risk.WhitelistLoadStatus        `json:"whitelist,omitempty"`
	Endpoints      []string                         `json:"endpoints,omitempty"`
	RateLimiting   *RateLimitingStatus              `json:"rate_limiting,omitempty"`
	// DecisionPipeline reports fail-open degradations on the DNS hot path.
	// override_lookup_failures counts admin-override reads that failed after a
	// retry: the request was evaluated normally, so an operator-set block did
	// not apply. The counter is the only signal for that condition.
	DecisionPipeline *risk.DecisionPipelineStatus `json:"decision_pipeline,omitempty"`
	DecisionSnapshot *risk.DecisionSnapshotStatus `json:"decision_snapshot,omitempty"`
	Time             string                       `json:"time"`
}

func HealthHandler(service string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		httputil.WriteJSON(w, http.StatusOK, statusResponse{
			Service: service,
			Status:  "ok",
			Time:    time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
}

func (h *Handler) StatusHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/v1/status" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	cacheStatus, feedStatus, mlStatus, cacheAsOf := h.cachedStatusBlocks(r.Context())
	analysisConfigStatus := h.Risk.AnalysisConfigReloadStatus()
	adblockStatus := h.Risk.Adblock().AdblockStatus()
	osintStats := h.Risk.OSINT().Stats()
	osintStatus := &OSINTStatus{
		Enabled:                  h.Risk.OSINT().Enabled(),
		Mode:                     h.Risk.OSINT().Mode(),
		LookupsTotal:             osintStats.LookupsTotal,
		PartialReportsTotal:      osintStats.PartialReportsTotal,
		SourcesFailedTotal:       osintStats.SourcesFailedTotal,
		EvidenceTotal:            osintStats.EvidenceTotal,
		PublishedAtParsedTotal:   osintStats.PublishedAtParsedTotal,
		PublishedAtMissingTotal:  osintStats.PublishedAtMissingTotal,
		PublishedAtOlderThan30d:  osintStats.PublishedAtOlderThan30d,
		PublishedAtOlderThan90d:  osintStats.PublishedAtOlderThan90d,
		PublishedAtOlderThan365d: osintStats.PublishedAtOlderThan365d,
	}
	whitelistStatus := h.Risk.Whitelist().LoadStatus()
	httputil.WriteJSONConditional(w, r, http.StatusOK, statusResponse{
		Service:        "core-api",
		Status:         "ok",
		Mode:           "api",
		DeploymentTier: h.Config.DeploymentTier,
		Redis:          &cacheStatus,
		AnalysisConfig: &analysisConfigStatus,
		FeedSync:       &feedStatus,
		Adblock:        &adblockStatus,
		ML:             &mlStatus,
		OSINT:          osintStatus,
		Whitelist:      &whitelistStatus,
		// Built by the Service, not by hand: a partial literal here once
		// silently zeroed override_consecutive_failures,
		// outbound_proxy_enabled and every timestamp while the full
		// constructor reported them correctly.
		DecisionPipeline: pipelineStatus(h.Risk),
		DecisionSnapshot: decisionSnapshotStatus(h.Risk),
		Endpoints: []string{
			"/",
			"/app/",
			"/v1/status",
			"/healthz",
			"/readyz",
			"/block",
			"/v1/version",
			"/v1/analyze?domain=example.com",
			"/v1/osint/evidence?domain=example.com",
			"/v1/analysis/recent",
			"/v1/overrides",
			"/v1/overrides/review-false-positive",
			"/v1/brands",
			"/v1/telemetry/recent",
			"/v1/telemetry/stats",
			"/v1/agent/status",
			"/v1/agent/trigger?task=<name>",
			"/dashboard",
		},
		RateLimiting: &RateLimitingStatus{
			Enabled: h.Config.RateLimitingEnabled,
		},
		Time: cacheAsOf.UTC().Format(time.RFC3339Nano),
	})
}

const statusBlocksCacheTTL = 20 * time.Second

// cachedStatusBlocks serves the three IO-backed status blocks (Redis
// ping/INFO, feed status, ML status) from a 20s cache; the cheap RAM-only
// blocks are still computed fresh per request. The returned timestamp is
// when the cached blocks were computed, so conditional (ETag) responses
// stay stable within a cache window.
func (h *Handler) cachedStatusBlocks(ctx context.Context) (risk.CacheStatus, feed.StatusSummary, risk.MLStatus, time.Time) {
	h.statusCacheMu.Lock()
	defer h.statusCacheMu.Unlock()
	if h.cachedCacheStatus != nil && h.cachedFeedStatus != nil && h.cachedMLStatus != nil &&
		time.Since(h.statusCacheAt) < statusBlocksCacheTTL {
		return *h.cachedCacheStatus, *h.cachedFeedStatus, *h.cachedMLStatus, h.statusCacheAt
	}
	cacheStatus := h.Risk.Telemetry().CacheStatus(ctx)
	feedStatus := h.FeedStatus(ctx)
	mlStatus := h.Risk.ML().MLStatus(ctx)
	h.cachedCacheStatus = &cacheStatus
	h.cachedFeedStatus = &feedStatus
	h.cachedMLStatus = &mlStatus
	h.statusCacheAt = time.Now()
	return cacheStatus, feedStatus, mlStatus, h.statusCacheAt
}

// pipelineStatus builds the decision-pipeline block through the Service
// constructor so newly added counters cannot be silently dropped by a
// hand-maintained literal again.
func pipelineStatus(service *risk.Service) *risk.DecisionPipelineStatus {
	status := service.DecisionPipelineStatus()
	return &status
}

func decisionSnapshotStatus(service *risk.Service) *risk.DecisionSnapshotStatus {
	if service == nil {
		return nil
	}
	status := service.DecisionSnapshotStatus()
	return &status
}

func (h *Handler) MetricsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Public minimal surface for dashboards and scrapers: request counters
	// only. Runtime internals (heap, goroutines) and subsystem details
	// (redis, feed_sync, adblock, analysis_config_reload, ml) stay behind
	// authenticated /v1/status. Keeping ReadMemStats out of this path also
	// removes its stop-the-world cost from an unauthenticated endpoint.
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"service": "core-api",
		"status":  "ok",
		"metrics": h.Metrics.Snapshot(),
	})
}

func (h *Handler) VersionHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	httputil.WriteJSON(w, http.StatusOK, buildinfo.Snapshot("core-api", h.Config.DeploymentTier))
}

func (h *Handler) FeedStatus(ctx context.Context) feed.StatusSummary {
	return feed.ReadStatusSummary(ctx, h.Risk.RedisCache(), h.Config.FeedKey, h.Config.FeedPreset, h.Config.FeedSources, h.Config.FeedStaleAfter)
}

const cacheFlushScanBudget int64 = 100000

func (h *Handler) CacheFlushHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if h.Risk != nil && h.Risk.Whitelist() != nil {
		err := h.Risk.Whitelist().LoadFromDB()
		if err != nil {
			httputil.WriteStoreError(w, r, err, "failed to reload the whitelist")
			return
		}
	}
	deleted := int64(0)
	if h.Risk != nil {
		n, err := flushRuntimeCaches(r.Context(), h.Risk.RedisCache())
		if err != nil {
			httputil.WriteInternalError(w, r, http.StatusBadGateway, err, "failed to flush analysis caches")
			return
		}
		deleted = n
		if osintService := h.Risk.OSINT(); osintService != nil {
			osintService.FlushMemory()
		}
		if storeDB := h.Risk.StoreDB(); storeDB != nil {
			if err := storeDB.ClearWhoisCache(r.Context()); err != nil {
				httputil.WriteStoreError(w, r, err, "failed to flush the WHOIS cache")
				return
			}
		}
	}
	httputil.WriteJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"message": "Whitelist reloaded and analysis caches flushed",
		"deleted": deleted,
	})
}

func flushRuntimeCaches(ctx context.Context, redisCache *cache.Redis) (int64, error) {
	if redisCache == nil || !redisCache.Enabled() {
		return 0, nil
	}
	var deleted int64
	for _, pattern := range []string{"safe-zone:analysis:*", "safe-zone:osint:evidence:*"} {
		n, err := redisCache.ScanDelete(ctx, pattern, cacheFlushScanBudget)
		deleted += n
		if err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

func (h *Handler) LogsExportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Content-Disposition", "attachment; filename=\"safe-zone-diagnostics.log\"")

	_, _ = w.Write([]byte("Safe-Zone Diagnostic Logs\n=========================\n\n"))

	db := h.Risk.StoreDB()
	if db != nil {
		events, err := db.QueryAgentEvents(r.Context(), time.Now().Add(-7*24*time.Hour), []string{}, 1000)
		if err == nil {
			for _, ev := range events {
				_, _ = fmt.Fprintf(w, "[%s] %s: %s - %s (Domain: %s)\n", ev.CreatedAt, ev.TaskName, ev.EventType, ev.Details, ev.Domain)
			}
		} else {
			_, _ = w.Write([]byte("Error fetching events: " + err.Error() + "\n"))
		}
	} else {
		_, _ = w.Write([]byte("Store DB is disabled or unavailable.\n"))
	}
}

// MetricsPrometheusHandler serves the same request-summary surface as
// MetricsHandler in the Prometheus text exposition format, for scrapers that
// speak it natively. The route keeps the RequireAdmin gate the JSON /metrics
// handler has: the label set is identical, so it leaks the same API surface.
func (h *Handler) MetricsPrometheusHandler(w http.ResponseWriter, r *http.Request) {
	h.Metrics.PrometheusHandler()(w, r)
}
