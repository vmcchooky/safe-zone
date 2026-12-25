package risk

import (
	"context"
	"reflect"
	"testing"

	"safe-zone/internal/analysis"
)

func shadowResult(domain string, verdict analysis.Verdict, score int) analysis.Result {
	return analysis.Result{Domain: domain, Verdict: verdict, Score: score, Confidence: 0.9, Reasons: []string{"test"}}
}

func TestReplayEngineResult(t *testing.T) {
	feedHit := shadowResult("a.example", analysis.VerdictMalicious, 100)
	feedSuspicious := shadowResult("a.example", analysis.VerdictSuspicious, 60)
	lexical := shadowResult("b.example", analysis.VerdictSuspicious, 55)
	lexicalSafe := shadowResult("b.example", analysis.VerdictSafe, 10)
	mlPromoted := shadowResult("b.example", analysis.VerdictMalicious, 70)
	aiRefined := shadowResult("b.example", analysis.VerdictSafe, 20)
	cached := shadowResult("c.example", analysis.VerdictSuspicious, 60)

	cases := []struct {
		name string
		sig  engineSignals
		want analysis.Result
	}{
		{"feed hit", engineSignals{feedResult: feedHit}, feedHit},
		{"feed hit suspicious ml promoted", engineSignals{feedResult: feedSuspicious, mlRan: true, mlResult: mlPromoted}, mlPromoted},
		{"feed hit suspicious ai refined", engineSignals{feedResult: feedSuspicious, mlRan: true, mlResult: feedSuspicious, aiRan: true, aiResult: aiRefined}, aiRefined},
		{"lexical safe no ml ai", engineSignals{lexicalResult: lexicalSafe}, lexicalSafe},
		{"ml promoted", engineSignals{lexicalResult: lexical, mlRan: true, mlResult: mlPromoted}, mlPromoted},
		{"ai refined", engineSignals{lexicalResult: lexical, mlRan: true, mlResult: lexical, aiRan: true, aiResult: aiRefined}, aiRefined},
		{"from cache", engineSignals{fromCache: true, cachedResult: cached}, cached},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := replayEngineResult(tc.sig); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("replay = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestCheckShadowCountsDrift(t *testing.T) {
	service := &Service{decisionShadow: true}
	live := shadowResult("b.example", analysis.VerdictSuspicious, 55)
	service.checkShadow(context.Background(), "b.example", engineSignals{lexicalResult: live}, live)
	if diffs := service.decisionShadowDiffs.Load(); diffs != 0 {
		t.Fatalf("matching shadow diffs = %d, want 0", diffs)
	}
	service.checkShadow(context.Background(), "b.example", engineSignals{lexicalResult: live}, shadowResult("b.example", analysis.VerdictSafe, 20))
	if diffs := service.decisionShadowDiffs.Load(); diffs != 1 {
		t.Fatalf("mismatched shadow diffs = %d, want 1", diffs)
	}
	off := &Service{}
	off.checkShadow(context.Background(), "b.example", engineSignals{lexicalResult: live}, shadowResult("b.example", analysis.VerdictSafe, 20))
	if diffs := off.decisionShadowDiffs.Load(); diffs != 0 {
		t.Fatalf("disabled shadow diffs = %d, want 0", diffs)
	}
}

func TestAnalyzeWithShadowEnabledHasNoDiffs(t *testing.T) {
	service, cleanup := newTestServiceWithRedis(t)
	defer cleanup()
	service.decisionShadow = true

	for _, domain := range []string{"example.com", "secure-login-wallet-example.com"} {
		first := service.Analyze(context.Background(), domain, ClientInfo{})
		if first.Result.Domain == "" {
			t.Fatalf("empty result for %s", domain)
		}
		second := service.Policy(context.Background(), domain, ClientInfo{})
		if second.Result.Domain == "" {
			t.Fatalf("empty policy result for %s", domain)
		}
	}
	if diffs := service.DecisionPipelineStatus().DecisionShadowDiffs; diffs != 0 {
		t.Fatalf("shadow diffs = %d, want 0", diffs)
	}
}
