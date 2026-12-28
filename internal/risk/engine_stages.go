package risk

import (
	"context"
	"reflect"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/osint"
)

type engineSignals struct {
	fromCache     bool
	cachedResult  analysis.Result
	feedResult    analysis.Result
	lexicalResult analysis.Result
	mlResult      analysis.Result
	mlRan         bool
	aiResult      analysis.Result
	aiRan         bool
}

func replayEngineResult(sig engineSignals) analysis.Result {
	if sig.fromCache {
		return sig.cachedResult
	}
	result := sig.feedResult
	if result.Domain == "" {
		result = sig.lexicalResult
	}
	if sig.mlRan {
		result = sig.mlResult
		if sig.aiRan {
			result = sig.aiResult
		}
	}
	return result
}

func (s *Service) checkShadow(ctx context.Context, normalized string, sig engineSignals, live analysis.Result) {
	if s == nil || !s.decisionShadow {
		return
	}
	replayed := replayEngineResult(sig)
	if reflect.DeepEqual(replayed, live) {
		return
	}
	s.decisionShadowDiffs.Add(1)
	logjson.Warn("decision shadow mismatch", correlation.Fields(ctx, map[string]any{
		"service":        "risk",
		"domain":         normalized,
		"live_verdict":   string(live.Verdict),
		"shadow_verdict": string(replayed.Verdict),
		"live_score":     live.Score,
		"shadow_score":   replayed.Score,
	}))
}

type cachedFetch struct {
	entry         analysisCacheEntry
	found         bool
	feedRevision  string
	brandRevision string
	feedKnown     bool
	brandKnown    bool
}

func (s *Service) fetchCachedEntry(ctx context.Context, cacheKey, modelRevision, configRevision string, timer *layerTimer) (cachedFetch, error) {
	var out cachedFetch
	var err error
	timer.measure(LayerResultCache, func() {
		fetched, fetchErr := s.fetchCacheAndRevisions(ctx, cacheKey)
		err = fetchErr
		out.feedRevision = fetched.feedRevision
		out.brandRevision = fetched.brandRevision
		out.feedKnown = fetched.feedKnown
		out.brandKnown = fetched.brandKnown
		if fetchErr == nil {
			s.rememberCacheRevisions(fetched.feedRevision, fetched.brandRevision, fetched.feedKnown && fetched.brandKnown)
		}
		epoch := cacheEpoch{
			AnalysisRevision: analysisAlgorithmRevision,
			ConfigRevision:   configRevision,
			ModelRevision:    modelRevision,
			FeedRevision:     fetched.feedRevision,
			FeedKnown:        fetched.feedKnown,
			BrandRevision:    fetched.brandRevision,
			BrandKnown:       fetched.brandKnown,
		}
		if fetchErr == nil && fetched.found && entryMatchesRevision(fetched.entry, epoch) {
			out.entry = fetched.entry
			out.found = true
			s.observeSignalSchemaHit(fetched.entry.SignalSchemaVersion)
		}
	})
	return out, err
}

func (s *Service) finishCachedResult(ctx context.Context, normalized string, cachedEntry analysisCacheEntry, feedRevision string, lookupMode osintLookupMode, forceOSINT bool, timer *layerTimer) (analysis.Result, osint.Report, Assessment) {
	assess := newDomainAssessment()
	assess.Evaluated = append(assess.Evaluated, LayerResultCache)
	assess.Skipped = append(assess.Skipped,
		LayerThreatFeed, LayerLexical, LayerDomainML, LayerAIRefine)
	if lookupMode == osintLookupOnDemand {
		assess.Evaluated = append(assess.Evaluated, LayerOSINT)
	} else {
		assess.Skipped = append(assess.Skipped, skippedLayer(LayerOSINT, SkipCacheOnly))
	}
	var report osint.Report
	var updated analysis.Result
	timer.measure(LayerOSINT, func() {
		report = s.lookupOSINT(ctx, normalized, cachedEntry.Result, lookupMode, forceOSINT)
		updated = s.applyOSINT(ctx, normalized, cachedEntry.Result, report, feedRevision)
	})
	if shouldEnqueueEnrichment(updated) && cachedEntryNeedsEnrichment(cachedEntry) {
		s.enqueueEnrichment(ctx, enrichmentJob{
			Domain:             normalized,
			Result:             s.enrichmentRetryResult(cachedEntry, updated, report),
			FeedRevision:       cachedEntry.FeedRevision,
			BrandRevision:      cachedEntry.BrandRevision,
			ConfigRevision:     cachedEntry.ConfigRevision,
			ModelRevision:      cachedEntry.ModelRevision,
			EnrichmentAttempts: cachedEntry.EnrichmentAttempts,
			QueuedAt:           time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
	assess.Timings = timer.timings
	return updated, report, assess
}

// enrichmentRetryResult picks the input for a re-enrichment job. An
// incomplete enforce-mode entry stores the pre-enrichment base; re-applying
// enrichment to its own partial output would double-count scores and
// duplicate reasons. OSINT is applied to the base because applyOSINT only
// promoted the enriched result.
func (s *Service) enrichmentRetryResult(entry analysisCacheEntry, updated analysis.Result, report osint.Report) analysis.Result {
	if entry.EnrichmentBase == nil {
		return updated
	}
	base := *entry.EnrichmentBase
	base.Reasons = append([]string(nil), base.Reasons...)
	if report.ShouldBlock && s.enforcer != nil {
		base, _ = s.enforcer.EnforceOSINT(report, base)
	}
	return base
}

func (s *Service) stageFeedAndLexical(ctx context.Context, normalized string, timer *layerTimer, assess *Assessment) (analysis.Result, analysis.Result, analysis.Result) {
	assess.Evaluated = append(assess.Evaluated, LayerThreatFeed)
	brands, suffixes := s.trustedBrandSnapshot(ctx)
	var result analysis.Result
	var feedScope FeedScope
	timer.measure(LayerThreatFeed, func() {
		result, feedScope = s.feed.feedResult(ctx, normalized, brands, suffixes)
	})
	if feedHit := result.Domain != ""; feedHit || feedScope.TrustBypassed {
		assess.Feed = &feedScope
	}
	feedResult := result
	var lexicalResult analysis.Result
	if result.Domain == "" {
		timer.measure(LayerLexical, func() {
			result = s.analyzeLexicalWithBrands(normalized, brands, suffixes)
		})
		lexicalResult = result
		assess.Evaluated = append(assess.Evaluated, LayerLexical)
	} else {
		assess.Skipped = append(assess.Skipped, LayerLexical)
	}
	return result, feedResult, lexicalResult
}

func (s *Service) stageMLAndAI(ctx context.Context, result analysis.Result, timer *layerTimer, assess *Assessment) (analysis.Result, bool, analysis.Result, bool, analysis.Result, bool) {
	aiContributed := false
	mlPromoted := false
	var mlResult, aiResult analysis.Result
	mlRan := false
	aiRan := false
	if result.Verdict == analysis.VerdictSuspicious {
		mlRan = true
		assess.Evaluated = append(assess.Evaluated, LayerDomainML)
		timer.measure(LayerDomainML, func() {
			observation := s.ml.ObserveML(ctx, result)
			if s.enforcer != nil {
				result, mlPromoted = s.enforcer.EnforceML(observation, result)
			}
		})
		mlResult = result
		if !mlPromoted {
			aiRan = true
			assess.Evaluated = append(assess.Evaluated, LayerAIRefine)
			var refined analysis.Result
			timer.measure(LayerAIRefine, func() {
				refined = s.refineWithAI(ctx, result)
			})
			aiResult = refined
			if refined.Verdict != result.Verdict || len(refined.Reasons) > len(result.Reasons) {
				aiContributed = true
			}
			result = refined
			if s.ml.mlMode != analysis.MLModeDisabled && s.ml.mlClassifier != nil && s.ml.mlClassifier.Enabled() {
				s.ml.mlTelemetry.fallbacks.Add(1)
			}
		}
	}
	if !assessedLayer(assess.Evaluated, LayerDomainML) {
		assess.Skipped = append(assess.Skipped, LayerDomainML, LayerAIRefine)
	}
	return result, aiContributed, mlResult, mlRan, aiResult, aiRan
}

func (s *Service) stageOSINT(ctx context.Context, normalized string, result analysis.Result, lookupMode osintLookupMode, forceOSINT bool, feedRevision string, timer *layerTimer, assess *Assessment) (analysis.Result, osint.Report) {
	if lookupMode == osintLookupOnDemand {
		assess.Evaluated = append(assess.Evaluated, LayerOSINT)
	} else {
		assess.Skipped = append(assess.Skipped, skippedLayer(LayerOSINT, SkipCacheOnly))
	}
	var report osint.Report
	timer.measure(LayerOSINT, func() {
		report = s.lookupOSINT(ctx, normalized, result, lookupMode, forceOSINT)
		result = s.applyOSINT(ctx, normalized, result, report, feedRevision)
	})
	return result, report
}

func (s *Service) stageStoreCache(ctx context.Context, cacheKey string, result analysis.Result, aiContributed bool, feedRevision, brandRevision, configRevision, modelRevision string, timer *layerTimer) error {
	var err error
	timer.measure(LayerResultCache, func() {
		err = s.withRedis(ctx, func(redisCtx context.Context) error {
			ttl := s.ttlFor(result.Verdict)
			if !aiContributed && result.Verdict == analysis.VerdictSuspicious {
				ttl = negativeCacheTTL
			}
			return s.redis.SetJSON(redisCtx, cacheKey, analysisCacheEntry{
				Result:              result,
				FeedRevision:        feedRevision,
				BrandRevision:       brandRevision,
				AnalysisRevision:    analysisAlgorithmRevision,
				ConfigRevision:      configRevision,
				ModelRevision:       modelRevision,
				SignalSchemaVersion: signalSchemaVersion,
			}, ttl)
		})
	})
	return err
}

func (s *Service) stageEnqueueEnrichment(ctx context.Context, normalized string, result analysis.Result, feedRevision, brandRevision, configRevision, modelRevision string, assess *Assessment) {
	if shouldEnqueueEnrichment(result) {
		assess.Skipped = append(assess.Skipped, skippedLayer(LayerEnrichment, SkipAsync))
		s.enqueueEnrichment(ctx, enrichmentJob{
			Domain:         normalized,
			Result:         result,
			FeedRevision:   feedRevision,
			BrandRevision:  brandRevision,
			ConfigRevision: configRevision,
			ModelRevision:  modelRevision,
			QueuedAt:       time.Now().UTC().Format(time.RFC3339Nano),
		})
	} else {
		assess.Skipped = append(assess.Skipped, skippedLayer(LayerEnrichment, SkipOutOfRange))
	}
}
