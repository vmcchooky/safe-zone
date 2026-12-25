package risk

import (
	"context"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/store"
)

type policyGroupMemoKey struct{}

type policyGroupMemo struct {
	group *store.ClientGroup
}

// WithPolicyGroupMemo shares one client-group resolution across every
// Policy call made with the returned context (one DNS resolution may
// evaluate the qname plus several CNAME targets for the same client).
func WithPolicyGroupMemo(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(policyGroupMemoKey{}).(*policyGroupMemo); ok {
		return ctx
	}
	return context.WithValue(ctx, policyGroupMemoKey{}, &policyGroupMemo{})
}

func (s *Service) resolveClientGroupMemo(ctx context.Context, client ClientInfo, t *layerTimer) *store.ClientGroup {
	if memo, ok := ctx.Value(policyGroupMemoKey{}).(*policyGroupMemo); ok && memo != nil {
		if memo.group == nil {
			memo.group = s.resolveClientGroup(ctx, client, t)
		}
		return memo.group
	}
	return s.resolveClientGroup(ctx, client, t)
}

func (s *Service) Policy(ctx context.Context, domain string, client ClientInfo) Policy {
	normalized, err := analysis.NormalizeDomain(domain)
	assess := newDomainAssessment()
	s.stampDecisionSnapshot(&assess)
	decisionID := decisionIDFor(ctx)
	var preTimer layerTimer
	if err != nil {
		res := s.analyzeLexical(domain)
		assess.Evaluated = append(assess.Evaluated, LayerIdentity)
		assess.Skipped = append(assess.Skipped, LayerOverride, LayerWhitelist,
			LayerAdblock, LayerGroupPolicy)
		assess.Skipped = append(assess.Skipped, engineSkippedLayers()...)
		assess.Timings = preTimer.timings
		return Policy{
			Domain:     domain,
			Policy:     "block",
			Result:     res,
			CacheHit:   false,
			DecisionID: decisionID,
			Assessment: assess,
		}
	}

	group := s.resolveClientGroupMemo(ctx, client, &preTimer)
	outcome := s.evaluatePolicyCore(ctx, normalized, group, &preTimer)
	result := Policy{
		Domain:     outcome.domain,
		Policy:     outcome.policy,
		Result:     outcome.result,
		Decision:   outcome.decision,
		CacheHit:   outcome.cacheHit,
		DecisionID: decisionID,
		Assessment: outcome.assessment,
	}
	s.recordPolicyTelemetry(client, decisionID, outcome)
	return result
}

func (s *Service) recordPolicyTelemetry(client ClientInfo, decisionID string, outcome coreOutcome) {
	a := Analysis{
		Result:     outcome.result,
		CacheHit:   outcome.cacheHit,
		AnalyzedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Decision:   outcome.decisionForTelemetry(),
		DecisionID: decisionID,
		Assessment: outcome.assessment,
	}
	if outcome.telemetrySource != "" {
		s.telemetry.recordTelemetryWithSource(a, client, outcome.telemetrySource)
		return
	}
	s.telemetry.recordTelemetry(a, client)
}
