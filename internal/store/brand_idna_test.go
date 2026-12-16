package store

import (
	"testing"

	"safe-zone/internal/analysis"
)

// Regression (algorithm audit): brand records persisted the operator's
// Unicode spelling verbatim, so a Unicode official domain could never
// match a punycode-A-label query (and vice versa) after NormalizeDomain
// canonicalized to ASCII. Storage normalization canonicalizes too.
func TestNormalizeBrandForStoreCanonicalizesIDNA(t *testing.T) {
	brand := normalizeBrandForStore(analysis.Brand{
		Name:           "München",
		OfficialDomain: "MÜNCHEN.DE",
		AltDomains:     []string{"WWW.München.de", "www.münchen.de"},
	})
	if brand.OfficialDomain != "xn--mnchen-3ya.de" {
		t.Fatalf("official domain = %q, want punycode canonical", brand.OfficialDomain)
	}
	if len(brand.AltDomains) != 1 || brand.AltDomains[0] != "www.xn--mnchen-3ya.de" {
		t.Fatalf("alt domains = %v, want single canonical www.xn--mnchen-3ya.de (dedup after canonicalization)", brand.AltDomains)
	}
}
