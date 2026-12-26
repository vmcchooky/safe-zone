package risk

import (
	"context"
	"testing"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/osint"
)

func TestSignalSchemaStampedAndHitRateTracked(t *testing.T) {
	service, closeService := newTestServiceWithRedis(t)
	defer closeService()
	ctx := context.Background()

	domain := "schema-probe-flex.test"
	first := service.Analyze(ctx, domain, ClientInfo{})
	if first.CacheHit {
		t.Fatal("cold evaluation must not report a cache hit")
	}
	key := analysisCacheKey(domain, service.ml.currentMLPolicyRevision())
	var entry analysisCacheEntry
	found, err := service.redis.GetJSON(ctx, key, &entry)
	if err != nil || !found {
		t.Fatalf("expected cache entry, found=%v err=%v", found, err)
	}
	if entry.SignalSchemaVersion != signalSchemaVersion {
		t.Fatalf("signal_schema_version = %d, want %d", entry.SignalSchemaVersion, signalSchemaVersion)
	}

	status := service.DecisionPipelineStatus()
	if status.SignalSchemaVersion != signalSchemaVersion || status.SignalSchemaCurrentHits != 0 ||
		status.SignalSchemaLegacyHits != 0 || status.SignalSchemaHitRate != 0 {
		t.Fatalf("unexpected initial signal schema status: %+v", status)
	}

	hit := service.Analyze(ctx, domain, ClientInfo{})
	if !hit.CacheHit {
		t.Fatal("expected second evaluation to be a cache hit")
	}
	status = service.DecisionPipelineStatus()
	if status.SignalSchemaCurrentHits != 1 || status.SignalSchemaLegacyHits != 0 || status.SignalSchemaHitRate != 1 {
		t.Fatalf("unexpected current-schema hit status: %+v", status)
	}

	legacyDomain := "legacy-schema-probe-flex.test"
	service.Analyze(ctx, legacyDomain, ClientInfo{})
	legacyKey := analysisCacheKey(legacyDomain, service.ml.currentMLPolicyRevision())
	var legacy analysisCacheEntry
	found, err = service.redis.GetJSON(ctx, legacyKey, &legacy)
	if err != nil || !found {
		t.Fatalf("expected legacy cache entry, found=%v err=%v", found, err)
	}
	legacy.SignalSchemaVersion = 0
	if err := service.redis.SetJSON(ctx, legacyKey, legacy, time.Hour); err != nil {
		t.Fatal(err)
	}

	legacyHit := service.Analyze(ctx, legacyDomain, ClientInfo{})
	if !legacyHit.CacheHit {
		t.Fatal("legacy schema entry must still be served as a cache hit")
	}
	status = service.DecisionPipelineStatus()
	if status.SignalSchemaCurrentHits != 1 || status.SignalSchemaLegacyHits != 1 || status.SignalSchemaHitRate != 0.5 {
		t.Fatalf("unexpected mixed-schema hit status: %+v", status)
	}
}

func TestSignalSchemaStampedByOSINTAndEnrichmentWrites(t *testing.T) {
	service, closeService := newTestServiceWithRedis(t)
	defer closeService()
	ctx := context.Background()

	service.osint = osint.NewService(osint.Options{Enabled: true})
	service.enrichEnabled = true
	service.enrichTimeout = time.Second
	domain := "schema-osint-write.test"
	base := analysis.Result{
		Domain: domain, Verdict: analysis.VerdictSafe, Score: 0,
		Confidence: 0.45, Category: "uncategorized",
	}
	updated := service.applyOSINT(ctx, domain, base, osint.Report{Domain: domain, ShouldBlock: true}, "")
	if updated.Verdict != analysis.VerdictMalicious {
		t.Fatalf("expected OSINT promotion, got %s", updated.Verdict)
	}
	key := analysisCacheKey(domain, service.ml.currentMLPolicyRevision())
	var entry analysisCacheEntry
	found, err := service.redis.GetJSON(ctx, key, &entry)
	if err != nil || !found {
		t.Fatalf("expected OSINT cache write, found=%v err=%v", found, err)
	}
	if entry.SignalSchemaVersion != signalSchemaVersion {
		t.Fatalf("OSINT cache signal_schema_version = %d, want %d", entry.SignalSchemaVersion, signalSchemaVersion)
	}

	enrichDomain := "schema-enrich-write.test"
	enrichBase := service.analyzeLexical(enrichDomain)
	service.enrichmentLookup = func(context.Context, string) enrichmentSignals {
		return enrichmentSignals{DNS: DNSOutcomeTimeout}
	}
	service.processEnrichmentJob(enrichmentJob{
		Domain:         enrichDomain,
		Result:         enrichBase,
		ConfigRevision: service.currentConfigRevision(),
	})
	enrichKey := analysisCacheKey(enrichDomain, service.ml.currentMLPolicyRevision())
	var enrichEntry analysisCacheEntry
	found, err = service.redis.GetJSON(ctx, enrichKey, &enrichEntry)
	if err != nil || !found {
		t.Fatalf("expected enrichment cache write, found=%v err=%v", found, err)
	}
	if enrichEntry.SignalSchemaVersion != signalSchemaVersion {
		t.Fatalf("enrichment cache signal_schema_version = %d, want %d", enrichEntry.SignalSchemaVersion, signalSchemaVersion)
	}
}
