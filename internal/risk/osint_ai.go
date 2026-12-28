package risk

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"safe-zone/internal/ai"
	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/osint"
	"safe-zone/internal/store"
)

// geminiKeySyncReadTimeout bounds the key-sync DB read. The read runs
// OUTSIDE aiMu: holding the mutex across an unbounded store read let one
// slow SQLite call stall every AI refinement (and AIClient readers)
// behind it.
const geminiKeySyncReadTimeout = 2 * time.Second

func (s *Service) syncAIClient() {
	if s == nil || s.store == nil || !s.store.Enabled() {
		return
	}

	s.aiMu.Lock()
	now := time.Now()
	if !s.lastGeminiKeySync.IsZero() && now.Sub(s.lastGeminiKeySync) < geminiKeySyncCooldown {
		s.aiMu.Unlock()
		return
	}
	// Stamp before releasing the lock: concurrent callers coalesce onto
	// this attempt instead of stampeding the store.
	s.lastGeminiKeySync = now
	s.aiMu.Unlock()

	readCtx, cancel := context.WithTimeout(context.Background(), geminiKeySyncReadTimeout)
	customKey, err := s.store.GetSystemConfig(readCtx, "gemini_api_key")
	cancel()
	if err != nil {
		return
	}
	customKey = strings.TrimSpace(customKey)

	s.aiMu.Lock()
	defer s.aiMu.Unlock()

	if customKey == s.cachedGeminiKey {
		if customKey != "" && s.ai == nil {
			s.ai = ai.NewClient(ai.Config{Provider: "gemini"})
			s.ai.SetGeminiAPIKey(customKey)
		}
		return
	}

	if customKey == "" {
		if s.cachedGeminiKey != "" && s.ai != nil {
			s.ai.SetGeminiAPIKey("")
			if !s.ai.Enabled() && !s.aiShared {
				s.ai = nil
			}
		}
		s.cachedGeminiKey = ""
		return
	}

	if s.ai == nil {
		s.ai = ai.NewClient(ai.Config{Provider: "gemini"})
	}
	s.ai.SetGeminiAPIKey(customKey)
	s.cachedGeminiKey = customKey
}

// aiRefineCall is one in-flight provider refinement shared by concurrent
// callers with the same domain+verdict+score. Fields are written before
// done is closed; waiters read them only after observing the close.
type aiRefineCall struct {
	done   chan struct{}
	result analysis.Result
}

func (s *Service) refineWithAI(ctx context.Context, current analysis.Result) analysis.Result {
	if s == nil || current.Verdict != analysis.VerdictSuspicious {
		return current
	}

	key := current.Domain + "|" + string(current.Verdict) + "|" + strconv.Itoa(current.Score)
	s.aiRefineMu.Lock()
	if s.aiRefineFlights == nil {
		s.aiRefineFlights = make(map[string]*aiRefineCall)
	}
	if call, ok := s.aiRefineFlights[key]; ok {
		s.aiRefineMu.Unlock()
		select {
		case <-call.done:
			return call.result
		case <-ctx.Done():
			return current
		}
	}
	call := &aiRefineCall{done: make(chan struct{})}
	s.aiRefineFlights[key] = call
	s.aiRefineMu.Unlock()

	result := s.refineWithAIUncached(ctx, current)

	s.aiRefineMu.Lock()
	delete(s.aiRefineFlights, key)
	call.result = result
	close(call.done)
	s.aiRefineMu.Unlock()
	return result
}

func (s *Service) refineWithAIUncached(ctx context.Context, current analysis.Result) analysis.Result {
	if s == nil {
		return current
	}
	if current.Verdict != analysis.VerdictSuspicious {
		return current
	}
	s.syncAIClient()

	s.aiMu.Lock()
	client := s.ai
	s.aiMu.Unlock()
	if client == nil || !client.Enabled() {
		return current
	}
	aiResult, err := client.Refine(ctx, current.Domain, current)

	if err != nil {
		logjson.Warn("local ai refinement failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"domain":  current.Domain,
			"error":   err.Error(),
		}))
		return current
	}
	if aiResult.Verdict != analysis.VerdictMalicious {
		if len(aiResult.Reasons) > 0 {
			current.Reasons = append(current.Reasons, aiResult.Reasons...)
		}
		return current
	}

	current.Verdict = analysis.VerdictMalicious
	if aiResult.Score > current.Score {
		current.Score = aiResult.Score
	}
	if aiResult.Confidence > current.Confidence {
		current.Confidence = aiResult.Confidence
	}
	current.Reasons = append(current.Reasons, aiResult.Reasons...)
	return current
}

func (s *Service) trustedBrandSnapshot(ctx context.Context) ([]analysis.Brand, map[string]struct{}) {
	if s == nil || s.brandStore == nil {
		seed := analysis.DetectionBrands(analysis.DefaultTrustedBrands())
		return seed, analysis.TrustedSuffixSet(seed)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if provider, ok := s.brandStore.(interface {
		DetectionSnapshotContext(context.Context) ([]analysis.Brand, map[string]struct{})
	}); ok {
		if brands, suffixes := provider.DetectionSnapshotContext(ctx); len(brands) > 0 {
			return brands, suffixes
		}
	}
	if provider, ok := s.brandStore.(interface {
		DetectionSnapshot() ([]analysis.Brand, map[string]struct{})
	}); ok {
		if brands, suffixes := provider.DetectionSnapshot(); len(brands) > 0 {
			return brands, suffixes
		}
	}
	brands, err := s.brandStore.ListBrands(ctx)
	if err != nil || len(brands) == 0 {
		seed := analysis.DetectionBrands(analysis.DefaultTrustedBrands())
		return seed, analysis.TrustedSuffixSet(seed)
	}
	return analysis.DetectionBrands(brands), nil
}

// reconcileBrands applies brand writes made by the other process. The
// store-side snapshot serves from RAM inside its verification window, so
// this reconciler tick is what bounds a non-writer process's staleness.
func (s *Service) reconcileBrands(ctx context.Context) {
	if s == nil {
		return
	}
	provider, ok := s.brandStore.(interface {
		ReconcileBrands(context.Context) (bool, error)
	})
	if !ok {
		return
	}
	changed, err := provider.ReconcileBrands(ctx)
	if err != nil {
		logjson.Warn("brand snapshot reconciliation failed; keeping previous snapshot", map[string]any{
			"service": "risk",
			"error":   err.Error(),
		})
		return
	}
	if changed {
		logjson.Info("brand snapshot reconciled", map[string]any{
			"service": "risk",
			"source":  "reconciler",
		})
	}
}

func (s *Service) lookupOSINT(ctx context.Context, domain string, result analysis.Result, mode osintLookupMode, force bool) osint.Report {
	if s == nil || s.osint == nil || !s.osint.Enabled() || mode == osintLookupNone {
		return osint.Report{}
	}
	if !force && !osint.ShouldLookup(domain, result) {
		return osint.Report{}
	}

	switch mode {
	case osintLookupCachedOnly:
		report, ok := s.osint.Cached(ctx, domain)
		if !ok {
			return osint.Report{}
		}
		report.CacheHit = true
		return report
	case osintLookupOnDemand:
		report, err := s.osint.Lookup(ctx, domain, force)
		if err != nil {
			logjson.Warn("osint lookup failed", correlation.Fields(ctx, map[string]any{
				"service": "risk",
				"domain":  domain,
				"error":   err.Error(),
			}))
		}
		s.recordOSINTEvidence(report)
		return report
	default:
		return osint.Report{}
	}
}

func (s *Service) applyOSINT(ctx context.Context, domain string, result analysis.Result, report osint.Report, feedRevision string) analysis.Result {
	if s == nil || s.osint == nil || s.enforcer == nil || !report.ShouldBlock {
		return result
	}
	updated, _ := s.enforcer.EnforceOSINT(report, result)
	if updated.Verdict == result.Verdict && updated.Score == result.Score {
		return updated
	}

	modelRevision := s.ml.currentMLPolicyRevision()
	cacheKey := analysisCacheKey(domain, modelRevision)
	brandRevision, _ := s.currentBrandRevision(ctx)
	err := s.withRedis(ctx, func(redisCtx context.Context) error {
		entry := analysisCacheEntry{
			Result:              updated,
			FeedRevision:        feedRevision,
			BrandRevision:       brandRevision,
			AnalysisRevision:    analysisAlgorithmRevision,
			ConfigRevision:      s.currentConfigRevision(),
			ModelRevision:       modelRevision,
			OSINTCheckedAt:      report.CheckedAt,
			AssessedAt:          time.Now().UTC().Format(time.RFC3339Nano),
			SignalSchemaVersion: signalSchemaVersion,
		}
		// A promotion rewrites an existing entry: keep the enrichment
		// markers (and the re-enrichment base) the entry already carried.
		var current analysisCacheEntry
		if found, err := s.redis.GetJSON(redisCtx, cacheKey, &current); err == nil && found && current.Result.Domain != "" {
			entry.EnrichedAt = current.EnrichedAt
			entry.EnrichmentCompleteness = current.EnrichmentCompleteness
			entry.EnrichmentBase = current.EnrichmentBase
			entry.EnrichmentAttempts = current.EnrichmentAttempts
		}
		return s.redis.SetJSON(redisCtx, cacheKey, entry, s.ttlFor(updated.Verdict))
	})
	if err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("analysis cache osint write failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"domain":  domain,
			"error":   err.Error(),
		}))
	}
	return updated
}

func (s *Service) recordOSINTEvidence(report osint.Report) {
	if s == nil || s.store == nil || !s.store.Enabled() || len(report.Evidence) == 0 {
		return
	}
	expiresAt := report.ExpiresAt
	if expiresAt == "" {
		expiresAt = time.Now().Add(6 * time.Hour).UTC().Format(time.RFC3339Nano)
	}
	items := make([]store.OSINTEvidence, 0, len(report.Evidence))
	for _, ev := range report.Evidence {
		items = append(items, store.OSINTEvidence{
			Domain:       ev.Domain,
			SourceURL:    ev.SourceURL,
			SourceTitle:  ev.SourceTitle,
			SourceType:   ev.SourceType,
			Confidence:   ev.Confidence,
			MatchedTerms: ev.MatchedTerms,
			RetrievedAt:  ev.RetrievedAt,
			PublishedAt:  ev.PublishedAt,
			ExpiresAt:    expiresAt,
		})
	}
	meta := store.OSINTReportMeta{
		Partial:        report.Partial,
		SourcesTotal:   report.SourcesTotal,
		SourcesChecked: report.SourcesChecked,
		SourcesFailed:  report.SourcesFailed,
		CheckedAt:      report.CheckedAt,
	}
	if err := s.store.ReplaceOSINTReport(context.Background(), report.Domain, meta, items); err != nil {
		logjson.Warn("osint evidence store write failed", map[string]any{
			"service": "risk",
			"domain":  report.Domain,
			"error":   err.Error(),
		})
	}
}
