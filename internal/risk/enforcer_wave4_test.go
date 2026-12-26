package risk

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/config"
	"safe-zone/internal/osint"
	"safe-zone/internal/tlsinspect"
	"safe-zone/internal/whois"
)

func TestVerdictEnforcerDisabledIsNoOp(t *testing.T) {
	disabled := &verdictEnforcer{enabled: false}
	var nilEnforcer *verdictEnforcer
	for name, enforcer := range map[string]*verdictEnforcer{
		"disabled": disabled,
		"nil":      nilEnforcer,
	} {
		t.Run(name, func(t *testing.T) {
			if enforcer.Enabled() {
				t.Fatal("enforcer must report disabled")
			}
			suspicious := analysis.Result{
				Domain: "advisory-noop.test", Verdict: analysis.VerdictSuspicious,
				Score: 55, Confidence: 0.8, Reasons: []string{"lexical"},
			}
			ml := MLObservation{
				Mode: analysis.MLModeEnforce, Action: analysis.MLActionPromoteMalicious,
				Probability: 0.99, ModelVersion: "m1", CanarySelected: true,
			}
			got, ok := enforcer.EnforceML(ml, suspicious)
			if ok || !reflect.DeepEqual(got, suspicious) {
				t.Fatalf("EnforceML mutated result without enforcer: ok=%v got=%+v", ok, got)
			}
			got, ok = enforcer.EnforceOSINT(osint.Report{
				Domain: "advisory-noop.test", ShouldBlock: true,
				Evidence: []osint.Evidence{{SourceType: osint.TypeOfficialWarning, Confidence: 0.95}},
			}, suspicious)
			if ok || !reflect.DeepEqual(got, suspicious) {
				t.Fatalf("EnforceOSINT mutated result without enforcer: ok=%v got=%+v", ok, got)
			}
			signals := enrichmentSignals{
				DNS:   DNSOutcomeTimeout,
				TLS:   tlsinspect.Result{Score: 45, Reasons: []string{"tls: test"}},
				WHOIS: whois.Result{Score: 50, Reasons: []string{"whois: test"}},
			}
			got, ok = enforcer.EnforceEnrichment(signals, suspicious)
			if ok || !reflect.DeepEqual(got, suspicious) {
				t.Fatalf("EnforceEnrichment mutated result without enforcer: ok=%v got=%+v", ok, got)
			}
		})
	}
}

func TestMLAdvisoryWithoutEnforcerLeavesResultUnchanged(t *testing.T) {
	cases := map[string]VerdictEnforcer{
		"nil-enforcer":      nil,
		"disabled-enforcer": &verdictEnforcer{enabled: false},
	}
	for name, enforcer := range cases {
		t.Run(name, func(t *testing.T) {
			fake := &fakeMLClassifier{decision: analysis.MLDecision{
				Probability:  0.93,
				Action:       analysis.MLActionPromoteMalicious,
				ModelVersion: "test-model",
			}}
			service := newMLPolicyTestService(fake, analysis.MLModeEnforce)
			defer func() { _ = service.Close() }()
			service.enforcer = enforcer

			result := service.Analyze(context.Background(), "login-security-example.com", ClientInfo{}).Result
			if result.Verdict != analysis.VerdictSuspicious {
				t.Fatalf("advisory ML without enforcer promoted verdict to %s", result.Verdict)
			}
			if containsReason(result.Reasons, mlClassifierReason) {
				t.Fatalf("advisory ML without enforcer mutated reasons: %v", result.Reasons)
			}
			if fake.calls != 1 {
				t.Fatalf("observer must still run once, got %d calls", fake.calls)
			}
			status := service.ml.MLStatus(t.Context())
			if status.PredictionAttempts != 1 || status.EnforcePromotions != 0 {
				t.Fatalf("unexpected telemetry: %+v", status)
			}
		})
	}
}

func TestEnforceOSINTEscalatesStrongEvidence(t *testing.T) {
	result := analysis.Result{
		Domain:     "baohiem-online.com",
		Verdict:    analysis.VerdictSafe,
		Score:      0,
		Confidence: 0.45,
		Category:   "uncategorized",
	}
	report := osint.Report{
		Domain:      "baohiem-online.com",
		ShouldBlock: true,
		Evidence: []osint.Evidence{{
			SourceType: osint.TypeOfficialWarning,
			Confidence: 0.95,
		}},
	}
	enforcer := newVerdictEnforcer(nil)
	updated, ok := enforcer.EnforceOSINT(report, result)
	if !ok {
		t.Fatal("expected enforcer to promote strong OSINT evidence")
	}
	if updated.Verdict != analysis.VerdictMalicious {
		t.Fatalf("expected malicious verdict, got %s", updated.Verdict)
	}
	if updated.Category != "phishing" {
		t.Fatalf("expected phishing category, got %s", updated.Category)
	}
	if updated.Score < 90 || updated.Confidence < 0.92 {
		t.Fatalf("expected score >= 90 and confidence >= 0.92, got %d/%v", updated.Score, updated.Confidence)
	}
	again, _ := enforcer.EnforceOSINT(report, updated)
	count := 0
	for _, reason := range again.Reasons {
		if reasonContains([]string{reason}, "public warning evidence") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("public warning reason appended %d times: %v", count, again.Reasons)
	}
}

func TestApplyOSINTRequiresEnforcer(t *testing.T) {
	service := &Service{osint: osint.NewService(osint.Options{Enabled: true})}
	result := analysis.Result{
		Domain: "baohiem-online.com", Verdict: analysis.VerdictSafe,
		Score: 0, Confidence: 0.45, Category: "uncategorized",
	}
	report := osint.Report{Domain: "baohiem-online.com", ShouldBlock: true}
	got := service.applyOSINT(context.Background(), "baohiem-online.com", result, report, "")
	if !reflect.DeepEqual(got, result) {
		t.Fatalf("applyOSINT mutated result without enforcer: %+v", got)
	}
	service.enforcer = &verdictEnforcer{enabled: false}
	got = service.applyOSINT(context.Background(), "baohiem-online.com", result, report, "")
	if !reflect.DeepEqual(got, result) {
		t.Fatalf("applyOSINT mutated result with disabled enforcer: %+v", got)
	}
}

func TestEnrichmentJobRequiresEnforcer(t *testing.T) {
	cases := map[string]VerdictEnforcer{
		"nil-enforcer":      nil,
		"disabled-enforcer": &verdictEnforcer{enabled: false},
	}
	for name, enforcer := range cases {
		t.Run(name, func(t *testing.T) {
			server, err := miniredis.Run()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			service := NewService(Options{
				AnalysisConfig: config.DefaultAnalysisConfig(),
				Redis:          cache.NewRedis(server.Addr(), "", 0),
				RedisTimeout:   time.Second,
				EnrichEnabled:  true,
			})
			defer func() { _ = service.Close() }()
			service.enforcer = enforcer

			domain := "enrichment-no-enforcer.test"
			base := service.analyzeLexical(domain)
			service.processEnrichmentJob(enrichmentJob{
				Domain:         domain,
				Result:         base,
				ConfigRevision: service.currentConfigRevision(),
			})
			key := analysisCacheKey(domain, service.ml.currentMLPolicyRevision())
			var entry analysisCacheEntry
			found, err := service.redis.GetJSON(context.Background(), key, &entry)
			if err != nil {
				t.Fatal(err)
			}
			if found {
				t.Fatalf("enrichment wrote Result without enforcer: %+v", entry)
			}
		})
	}
}
