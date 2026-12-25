package risk

import (
	"context"
	"strings"

	"safe-zone/internal/analysis"
	"safe-zone/internal/domaintrie"
	"safe-zone/internal/osint"
	"safe-zone/internal/store"
)

type coreOutcome struct {
	domain            string
	policy            string
	result            analysis.Result
	cacheHit          bool
	evidence          []osint.Evidence
	decision          *PolicyDecision
	telemetryDecision *PolicyDecision
	telemetrySource   string
	assessment        Assessment
}

func (o coreOutcome) decisionForTelemetry() *PolicyDecision {
	if o.telemetryDecision != nil {
		return o.telemetryDecision
	}
	return o.decision
}

func legacyAdblockResult(normalized string) analysis.Result {
	return analysis.Result{
		Domain:     normalized,
		Verdict:    analysis.VerdictMalicious,
		Confidence: 1.0,
		Score:      100,
		Reasons:    []string{"adblock"},
		Category:   "adware",
	}
}

func applyGroupEnforcement(group *store.ClientGroup, result analysis.Result, timer *layerTimer) string {
	policy := "allow"
	timer.measure(LayerGroupPolicy, func() {
		if result.Verdict == analysis.VerdictMalicious && group.StrictMalware {
			policy = "block"
		}
		if group.StrictPhishing {
			isPhishing := false
			for _, r := range result.Reasons {
				if strings.Contains(strings.ToLower(r), "phishing") {
					isPhishing = true
					break
				}
			}
			if result.Score >= 40 && (isPhishing || result.Category == "phishing") {
				policy = "block"
			}
		}
		if len(group.BlockCategories) > 0 && result.Category != "" && result.Category != "uncategorized" {
			for _, blockedCat := range group.BlockCategories {
				if strings.EqualFold(strings.TrimSpace(blockedCat), result.Category) {
					policy = "block"
					break
				}
			}
		}
	})
	return policy
}

func (s *Service) evaluateAnalyzeCore(ctx context.Context, normalized string, group *store.ClientGroup, timer *layerTimer, forceOSINT bool) coreOutcome {
	assess := newDomainAssessment()
	s.stampDecisionSnapshot(&assess)
	var outcome coreOutcome

	assess.Evaluated = append(assess.Evaluated, LayerIdentity, LayerOverride)
	if override := s.resolveOverride(ctx, group, normalized, timer); override != nil {
		outcome.result = override.result
		outcome.cacheHit = override.cacheHit
		outcome.decision = override.decision
		assess.Skipped = append(assess.Skipped, LayerWhitelist, LayerAdblock)
		assess.Skipped = append(assess.Skipped, engineSkippedLayers()...)
	}

	if outcome.result.Domain == "" {
		if allow := s.resolveWhitelist(ctx, normalized, timer); allow != nil {
			outcome.result = allow.result
			outcome.cacheHit = allow.cacheHit
			outcome.decision = allow.decision
			assess.Evaluated = append(assess.Evaluated, LayerWhitelist)
			assess.Skipped = append(assess.Skipped, LayerAdblock)
			assess.Skipped = append(assess.Skipped, engineSkippedLayers()...)
		}
	}

	if outcome.result.Domain == "" {
		adTrie := s.adblock.adblockTrie.Load()
		assess.Evaluated = append(assess.Evaluated, LayerWhitelist, LayerAdblock)
		if s.adblock.isAdblockEnabled() && adTrie != nil && adTrie.Match(normalized) {
			if s.policySemantics == PolicySemanticsLegacy {
				outcome.result = legacyAdblockResult(normalized)
				outcome.cacheHit = false
				outcome.decision = legacyPolicyDecision()
				assess.Skipped = append(assess.Skipped, engineSkippedLayers()...)
				assess.Skipped = append(assess.Skipped, skippedLayer("security_assessment", SkipLegacyFused))
			}
		}
	}

	if outcome.result.Domain == "" {
		var engineAssess Assessment
		outcome.result, outcome.cacheHit, outcome.evidence, engineAssess = s.analyze(ctx, normalized, osintLookupOnDemand, forceOSINT)
		assess.Evaluated = prependLayers(engineAssess.Evaluated,
			[]string{LayerIdentity, LayerOverride, LayerWhitelist, LayerAdblock})
		assess.Skipped = engineAssess.Skipped
		assess.Timings = engineAssess.Timings
		assess.Feed = engineAssess.Feed
	}

	outcome.assessment = assess
	return outcome
}

func (s *Service) evaluatePolicyCore(ctx context.Context, normalized string, group *store.ClientGroup, timer *layerTimer) coreOutcome {
	assess := newDomainAssessment()
	s.stampDecisionSnapshot(&assess)

	if override := s.resolveOverride(ctx, group, normalized, timer); override != nil {
		a := assess
		a.Evaluated = append(a.Evaluated, LayerIdentity, LayerOverride)
		a.Skipped = append(a.Skipped, LayerWhitelist, LayerAdblock, LayerGroupPolicy)
		a.Skipped = append(a.Skipped, engineSkippedLayers()...)
		a.Timings = timer.timings
		return coreOutcome{
			domain:     normalized,
			policy:     override.decision.Action,
			result:     override.result,
			cacheHit:   override.cacheHit,
			decision:   override.decision,
			assessment: a,
		}
	}

	whitelistAllow := s.resolveWhitelist(ctx, normalized, timer)
	whitelisted := whitelistAllow != nil

	var adDetail domaintrie.MatchDetail
	if !whitelisted && s.adblock.isAdblockEnabled() {
		if adTrie := s.adblock.adblockTrie.Load(); adTrie != nil {
			adDetail = adTrie.MatchRuleDetail(normalized)
		}
	}
	adMatched := adDetail.Matched
	var excRule *domaintrie.Rule
	excID := ""
	if adMatched {
		if s.policySemantics == PolicySemanticsLegacy {
			a := assess
			a.Evaluated = append(a.Evaluated, LayerIdentity, LayerOverride, LayerWhitelist, LayerAdblock)
			a.Skipped = append(a.Skipped, LayerGroupPolicy)
			a.Skipped = append(a.Skipped, engineSkippedLayers()...)
			a.Skipped = append(a.Skipped, skippedLayer("security_assessment", SkipLegacyFused))
			a.Timings = timer.timings
			return coreOutcome{
				domain:            normalized,
				policy:            "block",
				result:            legacyAdblockResult(normalized),
				telemetryDecision: legacyPolicyDecision(),
				assessment:        a,
			}
		}

		excMatched := false
		if id, ok := s.adblock.matchAdblockException(normalized, &adDetail.Rule); ok {
			excRule = &adDetail.Rule
			excID = id
			excMatched = true
			s.adblock.adblockExcMatches.Add(1)
		}
		s.adblock.observeShadowExact(adDetail, excMatched)
		if !excMatched {
			decision := adblockDecision(adblockAssessmentLocalDefaultBrands, &adDetail.Rule)
			a := assess
			a.Evaluated = append(a.Evaluated, LayerIdentity, LayerOverride, LayerWhitelist, LayerAdblock,
				LayerLexicalLocal, LayerContentPolicy)
			a.Skipped = append(a.Skipped, LayerGroupPolicy)
			a.Skipped = append(a.Skipped, engineSkippedLayers()...)
			a.Timings = timer.timings
			return coreOutcome{
				domain:          normalized,
				policy:          "block",
				result:          s.analyzeLexicalLocal(normalized),
				decision:        &decision,
				telemetrySource: "adblock",
				assessment:      a,
			}
		}
	}

	result, cacheHit, _, engineAssess := s.analyze(ctx, normalized, osintLookupCachedOnly, false)
	policy := applyGroupEnforcement(group, result, timer)

	if whitelisted && policy == "allow" {
		a := assess
		a.Evaluated = append(a.Evaluated, LayerIdentity, LayerOverride, LayerWhitelist)
		a.Skipped = append(a.Skipped, LayerAdblock, LayerGroupPolicy)
		a.Skipped = append(a.Skipped, engineSkippedLayers()...)
		a.Timings = timer.timings
		return coreOutcome{
			domain:     normalized,
			policy:     "allow",
			result:     whitelistAllow.result,
			cacheHit:   whitelistAllow.cacheHit,
			decision:   whitelistAllow.decision,
			assessment: a,
		}
	}

	var decision *PolicyDecision
	if excRule != nil {
		d := adblockExceptionDecision(excRule, excID)
		decision = &d
	}
	a := Assessment{
		Evaluated: prependLayers(engineAssess.Evaluated,
			[]string{LayerIdentity, LayerOverride, LayerWhitelist, LayerAdblock, LayerGroupPolicy}),
		Coverage:   engineAssess.Coverage,
		Skipped:    engineAssess.Skipped,
		Timings:    mergeTimings(timer.timings, engineAssess.Timings),
		Feed:       engineAssess.Feed,
		SnapshotID: assess.SnapshotID,
	}
	return coreOutcome{
		domain:     result.Domain,
		policy:     policy,
		result:     result,
		cacheHit:   cacheHit,
		decision:   decision,
		assessment: a,
	}
}
