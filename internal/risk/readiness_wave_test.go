package risk

import (
	"context"
	"testing"

	"safe-zone/internal/serve"
)

func TestReadinessChecksIncludeFeedAdblockML(t *testing.T) {
	s := &Service{}
	report := serve.EvaluateReadiness(context.Background(), s.ReadinessChecks()...)
	for _, name := range []string{"feed_freshness", "adblock_sync", "ml_bundle"} {
		if report.Checks[name] != "ok" {
			t.Fatalf("check %s = %q, want ok on unconfigured service: %+v", name, report.Checks[name], report.Checks)
		}
	}
	if report.Status != "ok" {
		t.Fatalf("status = %q, want ok: %+v", report.Status, report.Checks)
	}
}
