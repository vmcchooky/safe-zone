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
