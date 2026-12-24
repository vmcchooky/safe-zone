package resolver

import (
	"testing"

	"safe-zone/internal/analysis"
	"safe-zone/internal/risk"
)

func TestBlockReasonLabel(t *testing.T) {
	cases := []struct {
		name   string
		policy risk.Policy
		want   string
	}{
		{"adblock", risk.Policy{Decision: &risk.PolicyDecision{Action: "block", Source: "adblock"}}, "adblock"},
		{"override", risk.Policy{Decision: &risk.PolicyDecision{Action: "block", Source: "override"}}, "override"},
		{"feed", risk.Policy{Assessment: risk.Assessment{Feed: &risk.FeedScope{ExactMatch: true}}}, "feed"},
		{"group", risk.Policy{Result: analysis.Result{Verdict: analysis.VerdictSuspicious}}, "group"},
		{"lexical", risk.Policy{Result: analysis.Result{Verdict: analysis.VerdictMalicious}}, "lexical"},
		{"invalid", risk.Policy{Result: analysis.Result{Verdict: analysis.VerdictInvalid}}, "lexical"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := blockReasonLabel(tc.policy); got != tc.want {
				t.Fatalf("label = %q, want %q", got, tc.want)
			}
		})
	}
}
