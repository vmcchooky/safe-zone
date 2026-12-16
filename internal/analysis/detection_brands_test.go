package analysis

import (
	"testing"

	"safe-zone/internal/config"
)

// Detection extras extend lexical spoof checking without entering the
// ML-frozen default seed or the DB seed.
func TestDetectionBrandsExtendDefaults(t *testing.T) {
	base := DefaultTrustedBrands()
	extended := DetectionBrands(base)
	if len(extended) != len(base)+2 {
		t.Fatalf("extended brands = %d; want %d", len(extended), len(base)+2)
	}
	names := map[string]string{}
	for _, b := range extended {
		names[b.Name] = b.OfficialDomain
	}
	if names["allegro"] != "allegro.pl" || names["spotify"] != "spotify.com" {
		t.Fatalf("missing detection extras: %v", names)
	}
	// Operator-managed names win: no duplicates.
	withExisting := append(append([]Brand(nil), base...),
		Brand{Name: "Allegro", OfficialDomain: "custom.example"})
	merged := DetectionBrands(withExisting)
	count := 0
	for _, b := range merged {
		if b.Name == "allegro" {
			count++
			if b.OfficialDomain != "custom.example" {
				t.Fatalf("operator brand must win, got %+v", b)
			}
		}
	}
	if count != 1 {
		t.Fatalf("allegro appears %d times; want 1", count)
	}
}

func TestDetectionBrandsDriveLexicalVerdicts(t *testing.T) {
	a := NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), NewMemoryBrandStore(DefaultTrustedBrands()))
	// Campaign/impersonation shapes move out of SAFE into SUSPICIOUS
	// routing (ML/enrichment eligible). The two shapes whose registrable
	// label is also high-entropy DGA-like additionally earn the entropy
	// evidence and reach MALICIOUS on lexical alone — matching their
	// truth labels in corpus v2 (previously label-gaps).
	cases := []struct {
		domain  string
		verdict Verdict
		score   int
	}{
		{"ahshyallegrolokalnie.pl-835347547.click", VerdictMalicious, 90},
		{"allegro.pl-oferta64457.click", VerdictSuspicious, 55},
		{"allegrolokalnie.pl-oferta019262910002726170.shop", VerdictMalicious, 100},
		{"pl.spotify-original.com", VerdictSuspicious, 50},
	}
	for _, tc := range cases {
		r := a.Analyze(tc.domain)
		if r.Verdict != tc.verdict || r.Score != tc.score {
			t.Errorf("Analyze(%q) = %s %d; want %s %d (%q)", tc.domain, r.Verdict, r.Score, tc.verdict, tc.score, r.Reasons)
		}
	}
}
