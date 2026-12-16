package risk

import (
	"context"
	"testing"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/store"
)

// Regression (algorithm audit): the risk layer presamples telemetry
// uniformly before the store sampler, also verdict-blind. At a 0%
// configured rate a SUSPICIOUS finding never reached analysis_log and
// could never become an OSINT-audit candidate. Non-SAFE verdicts are
// exempt at this layer too.
func TestTelemetryPresampleExemptsNonSafeVerdicts(t *testing.T) {
	svc, db := newDecisionPathService(t)
	svc.telemetry.sampleConfigured = true
	svc.telemetry.samplePercent = 0

	now := time.Now().UTC().Format(time.RFC3339Nano)
	svc.telemetry.recordTelemetry(Analysis{
		Result:     analysis.Result{Domain: "presample-keep.test", Verdict: analysis.VerdictSuspicious},
		AnalyzedAt: now,
	}, ClientInfo{})
	svc.telemetry.recordTelemetry(Analysis{
		Result:     analysis.Result{Domain: "presample-drop.test", Verdict: analysis.VerdictSafe},
		AnalyzedAt: now,
	}, ClientInfo{})

	deadline := time.Now().Add(2 * time.Second)
	for {
		entries, err := db.QueryRecentFiltered(context.Background(), store.TelemetryFilter{Domain: "presample-keep"}, 10, 0)
		if err != nil {
			t.Fatalf("query suspicious: %v", err)
		}
		if len(entries) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("suspicious telemetry entry was presampled away (entries=%d)", len(entries))
		}
		time.Sleep(20 * time.Millisecond)
	}

	time.Sleep(200 * time.Millisecond)
	entries, err := db.QueryRecentFiltered(context.Background(), store.TelemetryFilter{Domain: "presample-drop"}, 10, 0)
	if err != nil {
		t.Fatalf("query safe: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("SAFE entry at 0%% sampling: got %d entries, want 0", len(entries))
	}
}
