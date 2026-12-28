package risk

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/config"
	"safe-zone/internal/osint"
	"safe-zone/internal/probe"
	"safe-zone/internal/tlsinspect"
	"safe-zone/internal/whois"
)

func newTristateService(t *testing.T, retryIncomplete bool) *Service {
	t.Helper()
	t.Setenv("SAFE_ZONE_ADBLOCK_ENABLED", "false")
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)

	svc := NewService(Options{
		AnalysisConfig:        config.DefaultAnalysisConfig(),
		Redis:                 cache.NewRedis(server.Addr(), "", 0),
		RedisTimeout:          time.Second,
		TTLAllowed:            time.Hour,
		TTLSuspicious:         time.Hour,
		TTLBlocked:            time.Hour,
		EnrichEnabled:         true,
		EnrichTimeout:         time.Second,
		EnrichRetryIncomplete: retryIncomplete,
		DisableAdblockSync:    true,
		ConfigReloadEnabled:   false,
	})
	t.Cleanup(func() { _ = svc.Close() })
	return svc
}

func TestEnrichmentCompletenessMask(t *testing.T) {
	cases := map[string]struct {
		signals enrichmentSignals
		want    uint8
	}{
		"zero value is complete": {
			signals: enrichmentSignals{},
			want:    enrichmentCompleteAll,
		},
		"nxdomain is definitive": {
			signals: enrichmentSignals{DNS: DNSOutcomeNXDOMAIN},
			want:    enrichmentCompleteAll,
		},
		"nodata is definitive": {
			signals: enrichmentSignals{DNS: DNSOutcomeNoData},
			want:    enrichmentCompleteAll,
		},
		"dns timeout leaves dns incomplete": {
			signals: enrichmentSignals{DNS: DNSOutcomeTimeout},
			want:    enrichmentCompleteTLS | enrichmentCompleteWHOIS,
		},
		"dns server failure leaves dns incomplete": {
			signals: enrichmentSignals{DNS: DNSOutcomeServerFailure},
			want:    enrichmentCompleteTLS | enrichmentCompleteWHOIS,
		},
		"tls timeout": {
			signals: enrichmentSignals{DNS: DNSOutcomeOK, TLS: tlsinspect.Result{Status: probe.StatusTimeout}},
			want:    enrichmentCompleteDNS | enrichmentCompleteWHOIS,
		},
		"tls unavailable": {
			signals: enrichmentSignals{DNS: DNSOutcomeOK, TLS: tlsinspect.Result{Status: probe.StatusUnavailable}},
			want:    enrichmentCompleteDNS | enrichmentCompleteWHOIS,
		},
		"whois timeout": {
			signals: enrichmentSignals{DNS: DNSOutcomeOK, WHOIS: whois.Result{Status: probe.StatusTimeout}},
			want:    enrichmentCompleteDNS | enrichmentCompleteTLS,
		},
		"whois unavailable": {
			signals: enrichmentSignals{DNS: DNSOutcomeOK, WHOIS: whois.Result{Status: probe.StatusUnavailable}},
			want:    enrichmentCompleteDNS | enrichmentCompleteTLS,
		},
		"everything missing": {
			signals: enrichmentSignals{
				DNS:   DNSOutcomeTimeout,
				TLS:   tlsinspect.Result{Status: probe.StatusUnavailable},
				WHOIS: whois.Result{Status: probe.StatusTimeout},
			},
			want: 0,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := enrichmentCompleteness(tc.signals); got != tc.want {
				t.Fatalf("completeness = %b, want %b", got, tc.want)
			}
		})
	}
}

// Shadow mode keeps the current write behaviour and measures what enforce
// mode would retry: runs with incomplete signals whose enriched verdict is
// still inside the enrichment band (20..69).
func TestEnrichmentShadowCountersQuantifyIncompleteRuns(t *testing.T) {
	svc := newTristateService(t, false)
	ctx := context.Background()
	base := analysis.Result{
		Domain:     "enrich-shadow-probe.example",
		Verdict:    analysis.VerdictSafe,
		Score:      25,
		Confidence: 0.6,
		Category:   "uncategorized",
		Reasons:    []string{"test"},
	}
	job := func(domain string, result analysis.Result) enrichmentJob {
		return enrichmentJob{
			Domain:         domain,
			Result:         result,
			ConfigRevision: svc.currentConfigRevision(),
			ModelRevision:  svc.ml.currentMLPolicyRevision(),
		}
	}

	svc.enrichmentLookup = func(context.Context, string) enrichmentSignals {
		return enrichmentSignals{
			DNS:   DNSOutcomeOK,
			TLS:   tlsinspect.Result{Status: probe.StatusTimeout},
			WHOIS: whois.Result{Status: probe.StatusUnavailable},
		}
	}
	svc.processEnrichmentJob(job(base.Domain, base))

	key := analysisCacheKey(base.Domain, svc.ml.currentMLPolicyRevision())
	var entry analysisCacheEntry
	found, err := svc.redis.GetJSON(ctx, key, &entry)
	if err != nil || !found {
		t.Fatalf("expected enrichment cache write, found=%v err=%v", found, err)
	}
	if entry.EnrichedAt == "" {
		t.Fatal("shadow mode must keep stamping EnrichedAt on incomplete runs")
	}
	if entry.EnrichmentCompleteness != enrichmentCompleteDNS {
		t.Fatalf("enrichment_completeness = %b, want %b", entry.EnrichmentCompleteness, enrichmentCompleteDNS)
	}
	status := svc.DecisionPipelineStatus()
	if status.EnrichmentRunsTotal != 1 || status.EnrichmentCompleteTotal != 0 ||
		status.EnrichmentIncompleteTotal != 1 || status.EnrichmentWouldRetryTotal != 1 ||
		status.EnrichmentTLSTimeoutTotal != 1 || status.EnrichmentWHOISUnavailableTotal != 1 ||
		status.EnrichmentDNSIncompleteTotal != 0 || status.EnrichmentIncompleteRate != 1 ||
		status.EnrichmentRetryIncompleteEnabled {
		t.Fatalf("unexpected shadow status after incomplete run: %+v", status)
	}

	svc.enrichmentLookup = func(context.Context, string) enrichmentSignals {
		return enrichmentSignals{DNS: DNSOutcomeOK}
	}
	svc.processEnrichmentJob(job(base.Domain, base))
	status = svc.DecisionPipelineStatus()
	if status.EnrichmentRunsTotal != 2 || status.EnrichmentCompleteTotal != 1 ||
		status.EnrichmentIncompleteTotal != 1 || status.EnrichmentWouldRetryTotal != 1 ||
		status.EnrichmentIncompleteRate != 0.5 {
		t.Fatalf("unexpected shadow status after complete run: %+v", status)
	}

	malicious := base
	malicious.Domain = "enrich-shadow-malicious.example"
	malicious.Verdict = analysis.VerdictMalicious
	malicious.Score = 80
	svc.enrichmentLookup = func(context.Context, string) enrichmentSignals {
		return enrichmentSignals{
			DNS: DNSOutcomeTimeout,
			TLS: tlsinspect.Result{Status: probe.StatusTimeout},
		}
	}
	svc.processEnrichmentJob(job(malicious.Domain, malicious))
	status = svc.DecisionPipelineStatus()
	if status.EnrichmentRunsTotal != 3 || status.EnrichmentIncompleteTotal != 2 ||
		status.EnrichmentWouldRetryTotal != 1 || status.EnrichmentDNSIncompleteTotal != 1 ||
		status.EnrichmentTLSTimeoutTotal != 2 {
		t.Fatalf("a run whose verdict left the enrichment band must not count as a retry: %+v", status)
	}
}

// Fault-injection leg for enforce mode: the first probe times out while
// WHOIS already produced a partial score, the entry is written without
// EnrichedAt and with the pre-enrichment base, the next cache hit re-enqueues
// from that base (never from the partial output), and a complete second probe
// replaces the entry with base + latest signals — no double-counted scores or
// duplicated WHOIS reasons.
func TestEnrichmentRetryIncompleteRechecksUntilSignalsComplete(t *testing.T) {
	svc := newTristateService(t, true)
	ctx := context.Background()

	domain := "zshopeevod.v.baishan-cloud.net"
	lexical := svc.analyzeLexical(domain)
	if lexical.Verdict != analysis.VerdictSafe || lexical.Score != 25 {
		t.Fatalf("fixture lexical changed: %+v", lexical)
	}

	const whoisReason = "whois: fault-injection partial"
	const tlsReason = "tls: fault-injection complete"
	var lookups atomic.Int32
	svc.enrichmentLookup = func(context.Context, string) enrichmentSignals {
		if lookups.Add(1) == 1 {
			return enrichmentSignals{
				DNS:   DNSOutcomeOK,
				TLS:   tlsinspect.Result{Status: probe.StatusTimeout},
				WHOIS: whois.Result{Score: 15, Reasons: []string{whoisReason}},
			}
		}
		return enrichmentSignals{
			DNS:   DNSOutcomeOK,
			TLS:   tlsinspect.Result{Score: 20, Reasons: []string{tlsReason}},
			WHOIS: whois.Result{Score: 15, Reasons: []string{whoisReason}},
		}
	}

	key := analysisCacheKey(domain, svc.ml.currentMLPolicyRevision())
	first := svc.Analyze(ctx, domain, ClientInfo{})
	if first.CacheHit {
		t.Fatal("first evaluation must miss the cache")
	}

	incompleteMask := enrichmentCompleteDNS | enrichmentCompleteWHOIS
	waitForCondition(t, asyncPollBudget, func() bool {
		var entry analysisCacheEntry
		found, err := svc.redis.GetJSON(ctx, key, &entry)
		return err == nil && found && entry.AssessedAt != "" && entry.EnrichmentCompleteness == incompleteMask
	}, "expected the first incomplete enrichment write")

	var incomplete analysisCacheEntry
	if found, err := svc.redis.GetJSON(ctx, key, &incomplete); err != nil || !found {
		t.Fatalf("read incomplete entry: found=%v err=%v", found, err)
	}
	if incomplete.EnrichedAt != "" {
		t.Fatal("enforce mode must not stamp EnrichedAt on an incomplete run")
	}
	if incomplete.Result.Score != 40 {
		t.Fatalf("incomplete entry score = %d, want 40 (25 base + 15 WHOIS)", incomplete.Result.Score)
	}
	if incomplete.EnrichmentBase == nil || incomplete.EnrichmentBase.Score != 25 {
		t.Fatalf("incomplete entry must carry the pre-enrichment base, got %+v", incomplete.EnrichmentBase)
	}
	if incomplete.EnrichmentAttempts != 1 {
		t.Fatalf("enrichment attempts = %d, want 1", incomplete.EnrichmentAttempts)
	}

	second := svc.Analyze(ctx, domain, ClientInfo{})
	if !second.CacheHit || second.Score != 40 {
		t.Fatalf("second request = hit:%v score:%d, want cached score 40", second.CacheHit, second.Score)
	}
	waitForCondition(t, asyncPollBudget, func() bool {
		// A hit can race the worker's in-flight clear; re-driving hits until
		// the retry is admitted mirrors repeated traffic on that domain.
		_ = svc.Analyze(ctx, domain, ClientInfo{})
		return lookups.Load() >= 2
	}, "next cache hit must re-enqueue enrichment while EnrichedAt is empty")
	waitForCondition(t, asyncPollBudget, func() bool {
		var entry analysisCacheEntry
		found, err := svc.redis.GetJSON(ctx, key, &entry)
		return err == nil && found && entry.EnrichedAt != "" &&
			entry.EnrichmentCompleteness == enrichmentCompleteAll && entry.Result.Score == 60
	}, "complete enrichment must replace the incomplete entry")

	var complete analysisCacheEntry
	if found, err := svc.redis.GetJSON(ctx, key, &complete); err != nil || !found {
		t.Fatalf("read complete entry: found=%v err=%v", found, err)
	}
	if complete.EnrichmentBase != nil {
		t.Fatal("a complete entry must drop the re-enrichment base")
	}
	if complete.EnrichmentAttempts != 2 {
		t.Fatalf("enrichment attempts = %d, want 2", complete.EnrichmentAttempts)
	}
	if got := countReasons(complete.Result.Reasons, whoisReason); got != 1 {
		t.Fatalf("WHOIS reason appears %d times, want 1 (duplicated on retry?): %v", got, complete.Result.Reasons)
	}
	if got := countReasons(complete.Result.Reasons, tlsReason); got != 1 {
		t.Fatalf("TLS reason appears %d times, want 1: %v", got, complete.Result.Reasons)
	}

	third := svc.Analyze(ctx, domain, ClientInfo{})
	if !third.CacheHit || third.Score != 60 || third.Verdict != analysis.VerdictSuspicious {
		t.Fatalf("third request = hit:%v score:%d verdict:%s, want cached 60 SUSPICIOUS",
			third.CacheHit, third.Score, third.Verdict)
	}
	if got := lookups.Load(); got != 2 {
		t.Fatalf("enrichment lookups = %d, want exactly 2 (one retry)", got)
	}
	status := svc.DecisionPipelineStatus()
	if status.EnrichmentRunsTotal != 2 || status.EnrichmentCompleteTotal != 1 ||
		status.EnrichmentIncompleteTotal != 1 || status.EnrichmentWouldRetryTotal != 1 ||
		!status.EnrichmentRetryIncompleteEnabled {
		t.Fatalf("unexpected status after enforce retry: %+v", status)
	}
}

func countReasons(reasons []string, needle string) int {
	count := 0
	for _, reason := range reasons {
		if reason == needle {
			count++
		}
	}
	return count
}

// A permanently unavailable signal (no TLS listener, blocked IP, NXDOMAIN)
// must not re-trigger probes on every cache hit: the enforce retry stops
// after maxEnrichmentAttempts and stamps EnrichedAt.
func TestEnrichmentRetryStopsAfterAttemptCap(t *testing.T) {
	svc := newTristateService(t, true)
	ctx := context.Background()

	domain := "enrich-retry-cap.example"
	base := analysis.Result{
		Domain:     domain,
		Verdict:    analysis.VerdictSafe,
		Score:      25,
		Confidence: 0.6,
		Category:   "uncategorized",
		Reasons:    []string{"test"},
	}
	svc.enrichmentLookup = func(context.Context, string) enrichmentSignals {
		return enrichmentSignals{
			DNS: DNSOutcomeOK,
			TLS: tlsinspect.Result{Status: probe.StatusUnavailable},
		}
	}
	key := analysisCacheKey(domain, svc.ml.currentMLPolicyRevision())

	attempts := uint8(0)
	for i := 0; i < maxEnrichmentAttempts; i++ {
		svc.processEnrichmentJob(enrichmentJob{
			Domain:             domain,
			Result:             base,
			ConfigRevision:     svc.currentConfigRevision(),
			ModelRevision:      svc.ml.currentMLPolicyRevision(),
			EnrichmentAttempts: attempts,
			QueuedAt:           time.Now().UTC().Format(time.RFC3339Nano),
		})
		var entry analysisCacheEntry
		found, err := svc.redis.GetJSON(ctx, key, &entry)
		if err != nil || !found {
			t.Fatalf("attempt %d: read entry found=%v err=%v", i+1, found, err)
		}
		attempts = entry.EnrichmentAttempts
		if i+1 < maxEnrichmentAttempts {
			if entry.EnrichedAt != "" {
				t.Fatalf("attempt %d must keep EnrichedAt empty so the retry happens", i+1)
			}
		} else if entry.EnrichedAt == "" {
			t.Fatalf("attempt %d must stamp EnrichedAt once the cap is reached", i+1)
		}
	}
	if attempts != maxEnrichmentAttempts {
		t.Fatalf("attempts = %d, want %d", attempts, maxEnrichmentAttempts)
	}
	status := svc.DecisionPipelineStatus()
	if status.EnrichmentRunsTotal != int64(maxEnrichmentAttempts) ||
		status.EnrichmentIncompleteTotal != int64(maxEnrichmentAttempts) ||
		status.EnrichmentWouldRetryTotal != int64(maxEnrichmentAttempts-1) {
		t.Fatalf("unexpected status after capped retries: %+v", status)
	}
}

// An OSINT promotion rewrites the cached entry; the enrichment markers
// (including the re-enrichment base) must survive the rewrite.
func TestOSINTPromotionPreservesEnrichmentMarkers(t *testing.T) {
	svc := newTristateService(t, false)
	ctx := context.Background()
	svc.osint = osint.NewService(osint.Options{Enabled: true})

	domain := "osint-marker-probe.test"
	key := analysisCacheKey(domain, svc.ml.currentMLPolicyRevision())
	base := analysis.Result{
		Domain:     domain,
		Verdict:    analysis.VerdictSafe,
		Score:      25,
		Confidence: 0.6,
		Category:   "uncategorized",
		Reasons:    []string{"test"},
	}
	seeded := analysisCacheEntry{
		Result:                 base,
		EnrichedAt:             "2026-01-01T00:00:00Z",
		EnrichmentCompleteness: enrichmentCompleteDNS | enrichmentCompleteTLS,
		EnrichmentBase:         &base,
		EnrichmentAttempts:     1,
	}
	if err := svc.redis.SetJSON(ctx, key, seeded, time.Hour); err != nil {
		t.Fatal(err)
	}

	updated := svc.applyOSINT(ctx, domain, base, osint.Report{
		Domain:      domain,
		ShouldBlock: true,
		CheckedAt:   "2026-01-01T00:00:00Z",
	}, "")
	if updated.Verdict != analysis.VerdictMalicious {
		t.Fatalf("expected OSINT promotion, got %s", updated.Verdict)
	}

	var after analysisCacheEntry
	found, err := svc.redis.GetJSON(ctx, key, &after)
	if err != nil || !found {
		t.Fatalf("read rewritten entry found=%v err=%v", found, err)
	}
	if after.EnrichedAt != seeded.EnrichedAt ||
		after.EnrichmentCompleteness != seeded.EnrichmentCompleteness ||
		after.EnrichmentAttempts != seeded.EnrichmentAttempts ||
		after.EnrichmentBase == nil || after.EnrichmentBase.Score != base.Score {
		t.Fatalf("OSINT rewrite dropped enrichment markers: %+v", after)
	}
}
