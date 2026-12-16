package analysis

import (
	"math"
	"reflect"
	"strings"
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

// Regression (algorithm audit): ShannonEntropy divided rune frequencies
// by the BYTE length, so a 10-rune all-distinct CJK label scored ~1.64
// instead of log2(10)=3.32 and entropy-DGA could never fire on it.
func TestShannonEntropyUsesRuneDenominator(t *testing.T) {
	got := ShannonEntropy("一二三四五六七八九十")
	if math.Abs(got-math.Log2(10)) > 0.01 {
		t.Fatalf("ShannonEntropy(CJK distinct runes) = %f, want ~%f", got, math.Log2(10))
	}

	// Digit ratio had the same byte-denominator bug (Arabic-Indic digits
	// are 2 bytes each): 3 digits in 6 runes is 0.5, not 3/13 bytes.
	if ratio := digitRatio("١٢٣abc"); math.Abs(ratio-0.5) > 1e-9 {
		t.Fatalf("digitRatio(arabic-indic) = %f, want 0.5", ratio)
	}
}

// Regression (algorithm audit): digit ratio was computed over the whole
// FQDN, so a digit-heavy registrable label diluted below threshold by a
// long benign subdomain never fired. The scorer now uses the main label,
// like the entropy scorer already did.
func TestDigitRatioUsesMainLabel(t *testing.T) {
	domain := strings.Repeat("a", 50) + ".ab12cd.com"
	result := analyzeDefault(domain)
	if !containsReason(result.Reasons, "high digit ratio") {
		t.Fatalf("Analyze(%q) reasons = %v; want high digit ratio from main label ab12cd", domain, result.Reasons)
	}
}

// Regression (algorithm audit): malformed A-labels ("xn--a") passed
// normalization and earned a flat +35 "punycode detected" SAFE. An
// xn-- label that does not decode as valid IDNA is not a domain.
func TestNormalizeDomainRejectsMalformedPunycode(t *testing.T) {
	for _, domain := range []string{"xn--a.com", "xn--.com", "sub.xn--a.com"} {
		if _, err := NormalizeDomain(domain); err == nil {
			t.Errorf("NormalizeDomain(%q) succeeded; want invalid A-label error", domain)
		}
	}
	for _, domain := range []string{"xn--mnchen-3ya.de", "example.xn--p1ai", "xn--bcher-kva.example"} {
		if _, err := NormalizeDomain(domain); err != nil {
			t.Errorf("NormalizeDomain(%q) err = %v; want valid A-label", domain, err)
		}
	}
}

// Regression (algorithm audit): the protected dichvucong floor matched
// the raw substring only, so a Cyrillic-homoglyph twin (punycode on the
// wire) and a dichvucong *subdomain* under an attacker root both walked
// around the forced-75 floor.
func TestProtectedPublicServiceFloorHomoglyphAndSubdomain(t *testing.T) {
	for _, domain := range []string{
		"dichvuc\u043Eng.com", // Cyrillic о (U+043E) homoglyph
		"dichvucong.evil.com",
	} {
		result := analyzeDefault(domain)
		if !containsReason(result.Reasons, protectedPublicServiceReason) {
			t.Errorf("Analyze(%q) reasons = %v; want protected public-service reason", domain, result.Reasons)
		}
		if result.Verdict != VerdictMalicious {
			t.Errorf("Analyze(%q) verdict = %s; want MALICIOUS via floor", domain, result.Verdict)
		}
	}
}

// Regression (algorithm audit): the suspicious-TLD bonus list predates the
// cheap-TLD phishing era; .click/.shop/.online impersonations scored the
// base brand penalty without the +20 every older cheap TLD received.
func TestSuspiciousTLDListCoversModernCheapTLDs(t *testing.T) {
	for _, domain := range []string{"paypal-secure.click", "paypal-secure.shop", "paypal-secure.online"} {
		if spoof, reason, penalty := CheckBrandSpoofing(domain, 50); !spoof || penalty != 70 {
			t.Errorf("CheckBrandSpoofing(%q) = %v/%d (%q); want spoof penalty 70 (suspicious TLD bonus)", domain, spoof, penalty, reason)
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
