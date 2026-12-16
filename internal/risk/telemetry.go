package risk

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/store"
)

func (e *TelemetryEngine) RecordRecent(ctx context.Context, item Analysis) {
	err := withRedisTimeout(ctx, e.redis, e.redisTimeout, func(redisCtx context.Context) error {
		return e.redis.PushJSONWithTTL(redisCtx, recentAnalysisKey, item, e.recentLimit, e.recentTTL)
	})
	if err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("recent analysis cache write failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"error":   err.Error(),
		}))
	}
}

func (e *TelemetryEngine) Recent(ctx context.Context) []Analysis {
	recent := make([]Analysis, 0, e.recentLimit)
	err := withRedisTimeout(ctx, e.redis, e.redisTimeout, func(redisCtx context.Context) error {
		return e.redis.ListJSON(redisCtx, recentAnalysisKey, 0, e.recentLimit-1, func(data []byte) error {
			var item Analysis
			if err := json.Unmarshal(data, &item); err != nil {
				return err
			}
			recent = append(recent, item)
			return nil
		})
	})
	if err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("recent analysis cache read failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"error":   err.Error(),
		}))
	}

	return recent
}

func (e *TelemetryEngine) CacheStatus(ctx context.Context) CacheStatus {
	if e == nil || e.redis == nil || !e.redis.Enabled() {
		return CacheStatus{
			Configured: false,
			Status:     "disabled",
		}
	}

	err := withRedisTimeout(ctx, e.redis, e.redisTimeout, func(redisCtx context.Context) error {
		return e.redis.Ping(redisCtx)
	})
	if err != nil {
		return CacheStatus{
			Configured: true,
			Status:     "unavailable",
			Error:      err.Error(),
		}
	}

	status := CacheStatus{
		Configured: true,
		Status:     "ok",
	}
	var runtimeStats cache.RedisRuntimeStats
	statsErr := withRedisTimeout(ctx, e.redis, e.redisTimeout, func(redisCtx context.Context) error {
		var err error
		runtimeStats, err = e.redis.RuntimeStats(redisCtx)
		return err
	})
	if statsErr != nil {
		status.ObservabilityError = statsErr.Error()
		return status
	}

	status.UsedMemoryBytes = runtimeStats.UsedMemoryBytes
	status.MaxMemoryBytes = runtimeStats.MaxMemoryBytes
	status.MaxMemoryPolicy = runtimeStats.MaxMemoryPolicy
	status.EvictedKeys = runtimeStats.EvictedKeys
	if safe, known := runtimeStats.ProtectsNonExpiringKeys(); known {
		status.EvictionPolicySafe = &safe
	}
	return status
}

func (e *TelemetryEngine) recordTelemetry(a Analysis, client ClientInfo) {
	if e == nil {
		return
	}
	e.recordTelemetryWithSource(a, client, "")
}

// recordTelemetryWithSource records telemetry with an explicit source,
// overriding the Reasons-based inference. Policy paths that do not inject
// their reason into Result.Reasons (e.g. the separated adblock branch) use
// this so the telemetry source stays accurate without polluting the security
// reasons.
//
// PR1 limitation: telemetry stores the security result (verdict/score/
// reasons) and the source label only. The policy action, category and
// assessment_mode carried by PolicyDecision are not persisted yet; adding
// columns would be a schema migration, deferred to a later PR.
func (e *TelemetryEngine) recordTelemetryWithSource(a Analysis, client ClientInfo, source string) {
	if e == nil || e.store == nil {
		return
	}
	// Presample mirrors the store sampler's verdict exemption: only SAFE
	// results are thinned, so suspicious/malicious rows always reach the
	// store (and from there the audit pipelines that consume them).
	if e.sampleConfigured && e.samplePercent < 100 && a.Verdict == analysis.VerdictSafe &&
		!store.SampleAccept(e.sampleSeq.Add(1), int(e.samplePercent)) {
		return
	}
	if source == "" {
		source = inferSource(a)
	}
	policyAction, policyCategory := "", ""
	if a.Decision != nil {
		policyAction, policyCategory = a.Decision.Action, a.Decision.Category
	}
	e.store.RecordAnalysis(store.TelemetryEntry{
		Domain:         a.Domain,
		Verdict:        string(a.Verdict),
		Score:          a.Score,
		Confidence:     a.Confidence,
		Reasons:        a.Reasons,
		CacheHit:       a.CacheHit,
		Source:         source,
		PolicyAction:   policyAction,
		PolicyCategory: policyCategory,
		DecisionID:     a.DecisionID,
		Presampled:     e.sampleConfigured,
		Trace:          encodeTrace(a.Assessment),
		AnalyzedAt:     a.AnalyzedAt,
		ClientIP:       client.IP,
		ClientID:       client.ClientID,
	})
}

func inferSource(a Analysis) string {
	if a.CacheHit {
		return "cache"
	}
	for _, r := range a.Reasons {
		if strings.HasPrefix(r, "admin override") {
			return "override"
		}
		if r == "whitelisted" {
			return "whitelist"
		}
		if r == threatFeedReason {
			return "feed"
		}
		if r == "adblock" {
			return "adblock"
		}
	}
	return "lexical"
}

// TelemetryRecentFiltered returns recent telemetry entries constrained at the store layer.
func (e *TelemetryEngine) TelemetryRecentFiltered(filter store.TelemetryFilter, limit, offset int) ([]store.TelemetryEntry, error) {
	if e == nil || e.store == nil {
		return nil, nil
	}
	return e.store.QueryRecentFiltered(context.Background(), filter, limit, offset)
}

// TelemetryStats returns aggregate telemetry statistics, cached per
// period for a few seconds so dashboard polls do not re-scan the
// analysis log on the single SQLite connection every request.
func (e *TelemetryEngine) TelemetryStats(period string) (store.Stats, error) {
	if e == nil || e.store == nil {
		return store.Stats{}, nil
	}
	e.statsCacheMu.Lock()
	if entry, ok := e.statsCache[period]; ok && time.Since(entry.at) < telemetryStatsCacheTTL {
		e.statsCacheMu.Unlock()
		return entry.stats, nil
	}
	e.statsCacheMu.Unlock()

	stats, err := e.store.QueryStats(context.Background(), period)
	if err != nil {
		return store.Stats{}, err
	}
	e.statsCacheMu.Lock()
	if e.statsCache == nil {
		e.statsCache = make(map[string]statsCacheEntry)
	}
	e.statsCache[period] = statsCacheEntry{stats: stats, at: time.Now()}
	e.statsCacheMu.Unlock()
	return stats, nil
}
