package analysis

import (
	"testing"

	"safe-zone/internal/config"
)

func TestBenignIDNNotScoredAsDGA(t *testing.T) {
	analyzer := NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), nil)
	for _, domain := range []string{
		"cà-phê-sữa-đá-ngon.vn",
		"nhà-hàng-phở-hà-nội-quận-1.vn",
		"bảo-hiểm-xã-hội-trực-tuyến.gov.vn",
		"münchen.de",
		"café-paris-bistro.fr",
		"thànhphốhồchíminh.vn",
		"trườngđạihọc.vn",
		"viễnthông.vn",
	} {
		result := analyzer.Analyze(domain)
		if result.Verdict == VerdictMalicious {
			t.Fatalf("%s scored MALICIOUS %d reasons=%v", domain, result.Score, result.Reasons)
		}
		for _, reason := range result.Reasons {
			if reason == highEntropyDGAReason {
				t.Fatalf("%s still carries DGA reason: %v", domain, result.Reasons)
			}
		}
	}
}

func TestHomoglyphIDNStillMalicious(t *testing.T) {
	analyzer := NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), NewMemoryBrandStore(DefaultTrustedBrands()))
	result := analyzer.Analyze("xn--pple-43d.com")
	if result.Score < 85 {
		t.Fatalf("homoglyph apple IDN score = %d reasons=%v, want >= 85", result.Score, result.Reasons)
	}
}

func TestASCIIDGAStillSuspected(t *testing.T) {
	if !isDGASuspected("qxzvjkwrmp", 3.0) {
		t.Fatal("ASCII DGA label must still be suspected")
	}
}

func TestMixedScriptIDNDetectedAfterDecode(t *testing.T) {
	analyzer := NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), nil)
	// Latin 'a' plus Cyrillic 'р' in one label. The A-label is ASCII-only,
	// so mixed-script scoring must run on the decoded Unicode form.
	result := analyzer.Analyze("xn--p-7sbp6b.com")
	found := false
	for _, reason := range result.Reasons {
		if reason == "mixed script characters" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("mixed-script IDN reasons = %v, want mixed script characters", result.Reasons)
	}
}

func TestKeywordOnHighRiskTLDLeavesSafeBand(t *testing.T) {
	analyzer := NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), NewMemoryBrandStore(DefaultTrustedBrands()))
	result := analyzer.Analyze("vcb-direct-login.xyz")
	if result.Verdict != VerdictSuspicious || result.Score < 40 {
		t.Fatalf("vcb-direct-login.xyz = %s %d %v, want SUSPICIOUS >= 40", result.Verdict, result.Score, result.Reasons)
	}
}

func TestBenignVietnameseIDNIsNotMixedScript(t *testing.T) {
	analyzer := NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), nil)
	result := analyzer.Analyze("nhà-hàng-phở-hà-nội-quận-1.vn")
	for _, reason := range result.Reasons {
		if reason == "mixed script characters" {
			t.Fatalf("benign Vietnamese IDN scored mixed script: %v", result.Reasons)
		}
	}
}
