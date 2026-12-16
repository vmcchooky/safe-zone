package analysis

import (
	"reflect"
	"testing"
)

// Regression (algorithm audit): the brand loop returned on the FIRST hit,
// so the penalty depended on seed order. google.vietcombank.xyz hit the
// google subdomain rule (50-10+20=60) before the vietcombank main-label
// rule (50+20=70) could be considered. Evidence selection must take the
// strongest match across brands.
func TestBrandSpoofingTakesMaxEvidenceAcrossBrands(t *testing.T) {
	for _, domain := range []string{"google.vietcombank.xyz", "vietcombank.google.xyz"} {
		spoof, reason, penalty := CheckBrandSpoofing(domain, 50)
		if !spoof || penalty != 70 {
			t.Errorf("CheckBrandSpoofing(%q) = %v/%d (%q); want spoof penalty 70 (max evidence)", domain, spoof, penalty, reason)
		}
	}
}

// Regression (algorithm audit): the substring brand-keyword rule required
// brand length >= 6, so glued payment brands shorter than that evaded
// detection entirely (momopay.com scored 0 SAFE while momo-pay.com was
// caught). Short brands now match as a glued prefix/suffix of the label.
func TestShortBrandGluedPrefixSuffixDetected(t *testing.T) {
	for _, domain := range []string{"momopay.com", "bidvpay.com", "applepay.com", "paymomo.com"} {
		if spoof, reason, _ := CheckBrandSpoofing(domain, 50); !spoof {
			t.Errorf("CheckBrandSpoofing(%q) = clean (%q); want glued short-brand spoof", domain, reason)
		}
		if result := analyzeDefault(domain); result.Verdict == VerdictSafe {
			t.Errorf("Analyze(%q) = SAFE (%v); want non-SAFE", domain, result.Reasons)
		}
	}

	// A short brand merely embedded mid-label (neither prefix nor suffix)
	// stays clean: the widened rule is glued composition, not substring.
	if spoof, reason, _ := CheckBrandSpoofing("xmomox.com", 50); spoof {
		t.Errorf("CheckBrandSpoofing(xmomox.com) = spoof (%q); want clean", reason)
	}
}

// Regression (algorithm audit): NormalizeDomain preserved Unicode, so
// the same IDN was two different identities to every downstream lookup
// (feed, whitelist, overrides, caches) depending on the wire form the
// client sent. Canonical form is now the punycode A-label form.
func TestNormalizeDomainCanonicalizesIDNAToASCII(t *testing.T) {
	cases := map[string]string{
		"münchen.de":            "xn--mnchen-3ya.de",
		"MÜNCHEN.DE":            "xn--mnchen-3ya.de",
		"xn--MNCHEN-3YA.DE":     "xn--mnchen-3ya.de",
		"mu\u0308nchen.de":      "xn--mnchen-3ya.de", // decomposed u + combining diaeresis
		"bücher.example":        "xn--bcher-kva.example",
		"sub.münchen.de":        "sub.xn--mnchen-3ya.de",
		"example.com":           "example.com",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
	}
	for in, want := range cases {
		got, err := NormalizeDomain(in)
		if err != nil {
			t.Errorf("NormalizeDomain(%q) err = %v, want %q", in, err, want)
			continue
		}
		if got != want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}

	// Convergence: both wire forms score identically end to end.
	unicodeResult := analyzeDefault("münchen.de")
	punyResult := analyzeDefault("xn--mnchen-3ya.de")
	if unicodeResult.Domain != punyResult.Domain ||
		unicodeResult.Verdict != punyResult.Verdict ||
		unicodeResult.Score != punyResult.Score ||
		!reflect.DeepEqual(unicodeResult.Reasons, punyResult.Reasons) {
		t.Errorf("IDN forms diverge: unicode=%+v punycode=%+v", unicodeResult, punyResult)
	}
}

// Regression (algorithm audit): a brand whose official domain was written
// in Unicode never matched the (Unicode) normalized query either once
// queries arrive punycoded from the wire. Brand records canonicalize
// their domains the same way NormalizeDomain does.
func TestBrandOfficialDomainCanonicalizedFromUnicode(t *testing.T) {
	brands := []Brand{{Name: "münchen", OfficialDomain: "münchen.de", AltDomains: []string{"www.münchen.de"}}}
	for _, domain := range []string{"münchen.de", "xn--mnchen-3ya.de", "www.xn--mnchen-3ya.de"} {
		if spoof, reason, _ := checkBrandSpoofing(domain, 50, brands, nil); spoof {
			t.Errorf("checkBrandSpoofing(%q) = spoof (%q); want official clean", domain, reason)
		}
	}
}

// Regression (algorithm audit): the entropy-DGA gate excluded any main
// label containing "-" or a suspicious keyword, so inserting one hyphen
// into a DGA label (aaaaaaaabbbbbbbb.qxzv-jkwrmp.com) silently dropped
// the +35 entropy evidence and crossed the verdict back to SAFE.
func TestEntropyDGAIgnoresHyphenAndKeywordExclusions(t *testing.T) {
	for _, domain := range []string{
		"aaaaaaaabbbbbbbb.qxzv-jkwrmp.com", // hyphenated DGA main label
		"verify-qxzvjkwrmp.com",            // keyword-bearing DGA main label
	} {
		result := analyzeDefault(domain)
		if !containsReason(result.Reasons, highEntropyDGAReason) {
			t.Errorf("Analyze(%q) reasons = %v; want high-entropy DGA reason", domain, result.Reasons)
		}
	}
}
