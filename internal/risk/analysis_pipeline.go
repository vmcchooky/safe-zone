package risk

import (
	"context"
	"errors"
	"fmt"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/osint"
	"safe-zone/internal/store"
)

// resolvedLayer is the outcome of one of the administrative layers that both
// decision paths consult: an admin override or a whitelist match.
//
// The two paths build identical Results and identical Decisions from these
// layers, and each had grown its own copy of the construction. The Assessment
// bookkeeping stays with the caller on purpose: Analyze appends its layer list
// eagerly before consulting anything, while Policy appends per branch as it
// returns, and Assessment is serialized into API responses and telemetry. Sharing
// that would change output, so only the computation is shared here.
type resolvedLayer struct {
	result   analysis.Result
	cacheHit bool
	decision *PolicyDecision
}

// resolveClientGroup returns the policy group for a client, defaulting when the
// store is unavailable or the lookup fails.
//
// Client-supplied identifiers (DoH client_id) are unauthenticated, so policy is
// derived from the trusted client IP only. The request context bounds this lookup
// so a disconnected caller stops consuming database work.
//
// A failed lookup still returns the built-in default group: failing closed would
// block every client on a transient store error. But the client is then judged
// under a different policy than the one configured for it, so the failure is
// counted, logged and published rather than swallowed.
func (s *Service) resolveClientGroup(ctx context.Context, client ClientInfo, t *layerTimer) *store.ClientGroup {
	var group *store.ClientGroup
	if snap := s.policySnapshot.Load(); snap != nil {
		var found bool
		t.measure(LayerClientGroup, func() {
			group, found = snap.GroupForClient(client.IP, client.ClientID, false)
		})
		if found {
			s.recordGroupLookupSuccess()
			return group
		}
		group = nil
	}
	if s.store != nil && s.store.Enabled() {
		var g *store.ClientGroup
		var groupErr error
		t.measure(LayerClientGroup, func() {
			g, groupErr = s.store.GetGroupForClient(ctx, client.IP, client.ClientID, false)
		})
		if groupErr != nil {
			s.recordGroupLookupFailure(client, groupErr)
		} else {
			s.recordGroupLookupSuccess()
			group = g
		}
	}
	if group == nil {
		group = &store.ClientGroup{ID: 1, Name: "default", StrictMalware: true}
	}
	return group
}

// recordGroupLookupFailure makes a fail-open group resolution observable.
//
// The client_id is deliberately not logged: it is unauthenticated, attacker
// controlled, and ignored by this lookup anyway. The trusted IP is what selected
// (or failed to select) the group.
func (s *Service) recordGroupLookupFailure(client ClientInfo, err error) {
	s.groupLookupFailures.Add(1)
	s.groupConsecutiveFailures.Add(1)
	s.groupLastFailureUnix.Store(time.Now().Unix())
	logjson.Warn("client group lookup failed; using the built-in default group", map[string]any{
		"service":     "risk",
		"client_ip":   client.IP,
		"error":       err.Error(),
		"fail_open":   true,
		"consecutive": s.groupConsecutiveFailures.Load(),
	})
}

// recordGroupLookupSuccess resets the consecutive-failure streak on the first
// successful read. The total is left untouched: historical failures are still
// part of the record, and the last-success stamp only changes on recovery.
func (s *Service) recordGroupLookupSuccess() {
	if s.groupConsecutiveFailures.Load() > 0 {
		s.groupConsecutiveFailures.Store(0)
		s.groupLastSuccessUnix.Store(time.Now().Unix())
	}
}

// resolveOverride consults the administrative override chain. It returns nil when
// no override applies.
//
// A lookup error resolves to "no override" rather than propagating: the layer is
// fail-open by design so a transient store failure cannot block every domain for
// every client. lookupEffectiveOverride counts and publishes those failures.
func (s *Service) resolveOverride(ctx context.Context, group *store.ClientGroup, normalized string, t *layerTimer) *resolvedLayer {
	if s.store == nil || !s.store.Enabled() {
		return nil
	}
	var override *store.Override
	t.measure(LayerOverride, func() {
		if snap := s.policySnapshot.Load(); snap != nil {
			override = snap.EffectiveOverride(group.ID, normalized)
			return
		}
		var overrideErr error
		override, overrideErr = s.lookupEffectiveOverride(ctx, group.ID, normalized)
		if overrideErr != nil {
			override = nil
		}
	})
	if override == nil {
		return nil
	}

	verdict := analysis.VerdictSafe
	score := 0
	if override.Action == "block" {
		verdict = analysis.VerdictMalicious
		score = 100
	}
	reason := fmt.Sprintf("admin override: %s", override.Action)
	if override.Reason != "" {
		reason = fmt.Sprintf("admin override: %s (%s)", override.Action, override.Reason)
	}
	return &resolvedLayer{
		result: analysis.Result{
			Domain:     normalized,
			Verdict:    verdict,
			Confidence: 1.0,
			Score:      score,
			Reasons:    []string{reason},
			Category:   analysis.ClassifyCategory(normalized),
		},
		cacheHit: false,
		decision: adminPolicyDecision(override.Action),
	}
}

// resolveWhitelist consults the allowlist. It returns nil when the domain is not
// allowlisted.
func (s *Service) resolveWhitelist(ctx context.Context, normalized string, t *layerTimer) *resolvedLayer {
	whitelisted := false
	t.measure(LayerWhitelist, func() {
		whitelisted = s.whitelist.IsAllowed(ctx, normalized)
	})
	if !whitelisted {
		return nil
	}
	return &resolvedLayer{
		result: analysis.Result{
			Domain:     normalized,
			Verdict:    analysis.VerdictSafe,
			Confidence: 1.0,
			Score:      0,
			Reasons:    []string{"whitelisted"},
			Category:   "uncategorized",
		},
		cacheHit: false,
		decision: allowlistPolicyDecision(),
	}
}

func (s *Service) Analyze(ctx context.Context, domain string, client ClientInfo) Analysis {
	return s.AnalyzeWithOptions(ctx, domain, client, AnalyzeOptions{})
}

func (s *Service) AnalyzeWithOptions(ctx context.Context, domain string, client ClientInfo, options AnalyzeOptions) Analysis {
	s.ml.urlMLTelemetry.analyzeRequests.Add(1)
	if options.URLContext == nil {
		s.ml.urlMLTelemetry.noteMissingContext(options.MissingContextReason)
	}
	normalized, err := analysis.NormalizeDomain(domain)
	var result analysis.Result
	var cacheHit bool
	var evidence []osint.Evidence
	var decision *PolicyDecision
	assess := newDomainAssessment()
	s.stampDecisionSnapshot(&assess)
	decisionID := decisionIDFor(ctx)
	var preTimer layerTimer

	if err != nil {
		result = s.analyzeLexical(domain)
		cacheHit = false
		assess.Evaluated = append(assess.Evaluated, LayerIdentity)
		assess.Skipped = append(assess.Skipped, LayerOverride, LayerWhitelist,
			LayerAdblock, LayerGroupPolicy)
		assess.Skipped = append(assess.Skipped, engineSkippedLayers()...)
		assess.Timings = preTimer.timings
	} else {
		group := s.resolveClientGroupMemo(ctx, client, &preTimer)
		outcome := s.evaluateAnalyzeCore(ctx, normalized, group, &preTimer, options.ForceOSINT)
		result = outcome.result
		cacheHit = outcome.cacheHit
		evidence = outcome.evidence
		decision = outcome.decision
		assess = outcome.assessment
	}

	a := Analysis{
		Result:     result,
		CacheHit:   cacheHit,
		AnalyzedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Decision:   decision,
		DecisionID: decisionID,
		Assessment: assess,
	}
	a.Assessment.Timings = mergeTimings(preTimer.timings, assess.Timings)
	if options.IncludeEvidence {
		a.Evidence = evidence
	}
	if options.URLContext != nil {
		urlBrands, urlSuffixes := s.trustedBrandSnapshot(ctx)
		a.URLML = s.ml.observeURLML(ctx, normalized, result.Verdict, *options.URLContext, urlBrands, urlSuffixes, s.feed.matchExactThreatFeed)
		a.Assessment.Evaluated = append(a.Assessment.Evaluated, LayerURLML)
	} else {
		a.Assessment.Skipped = append(a.Assessment.Skipped, skippedLayer(LayerURLML, SkipNoURLContext))
	}
	s.stampDecisionSnapshot(&a.Assessment)
	s.telemetry.recordTelemetry(a, client)
	return a
}

func analysisCacheKey(domain, modelRevision string) string {
	base := fmt.Sprintf("safe-zone:analysis:%s", domain)
	if modelRevision == "" {
		return base
	}
	return base + ":model:" + modelRevision
}

func (s *Service) analyze(ctx context.Context, domain string, lookupMode osintLookupMode, forceOSINT bool) (analysis.Result, bool, []osint.Evidence, Assessment) {
	normalized, err := analysis.NormalizeDomain(domain)
	if err != nil {
		return s.analyzeLexical(domain), false, nil, newDomainAssessment()
	}

	var timer layerTimer
	modelRevision := s.ml.currentMLPolicyRevision()
	cacheKey := analysisCacheKey(normalized, modelRevision)
	currentConfigRevision := s.currentConfigRevision()
	fetched, err := s.fetchCachedEntry(ctx, cacheKey, modelRevision, currentConfigRevision, &timer)
	currentRevision := fetched.feedRevision
	currentBrandRevision := fetched.brandRevision
	if fetched.found {
		updated, report, assess := s.finishCachedResult(ctx, normalized, fetched.entry, currentRevision, lookupMode, forceOSINT, &timer)
		s.checkShadow(ctx, normalized, engineSignals{fromCache: true, cachedResult: fetched.entry.Result}, fetched.entry.Result)
		return updated, true, report.Evidence, assess
	}
	if err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("analysis cache read failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"domain":  normalized,
			"error":   err.Error(),
		}))
	}

	assess := newDomainAssessment()
	result, feedResult, lexicalResult := s.stageFeedAndLexical(ctx, normalized, &timer, &assess)
	result, aiContributed, mlResult, mlRan, aiResult, aiRan := s.stageMLAndAI(ctx, result, &timer, &assess)
	preOSINT := result
	result, report := s.stageOSINT(ctx, normalized, result, lookupMode, forceOSINT, currentRevision, &timer, &assess)
	sig := engineSignals{
		feedResult:    feedResult,
		lexicalResult: lexicalResult,
		mlResult:      mlResult,
		mlRan:         mlRan,
		aiResult:      aiResult,
		aiRan:         aiRan,
	}
	err = s.stageStoreCache(ctx, cacheKey, result, aiContributed, currentRevision, currentBrandRevision, currentConfigRevision, modelRevision, &timer)
	if err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("analysis cache write failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"domain":  normalized,
			"error":   err.Error(),
		}))
	}

	s.stageEnqueueEnrichment(ctx, normalized, result, currentRevision, currentBrandRevision, currentConfigRevision, modelRevision, &assess)
	assess.Timings = timer.timings
	s.checkShadow(ctx, normalized, sig, preOSINT)
	return result, false, report.Evidence, assess
}

type AnalyzeOptions struct {
	IncludeEvidence bool
	ForceOSINT      bool
	URLContext      *URLAnalysisContext
	// MissingContextReason classifies analysis requests that carry no URL
	// context (bounded set: get_domain_only|post_not_provided). It feeds the
	// aggregate coverage breakdown only; it never stores caller data.
	MissingContextReason string
}

type osintLookupMode int

const (
	osintLookupNone osintLookupMode = iota
	osintLookupCachedOnly
	osintLookupOnDemand
)

const negativeCacheTTL = 2 * time.Minute
