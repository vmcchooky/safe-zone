package analysis

import (
	"strings"
	"testing"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"safe-zone/internal/config"
)

// The optimization pass added ASCII fast paths to the distance, skeleton,
// normalization and keyword-matching code. These tests pin the contract
// that each fast path returns exactly what the general path returned:
// capped distances keep their "exact at or below cap, cap+1 above"
// contract, and the IDNA shortcut preserves ToUnicode's observable result
// (including its error fallback) on every eligible input shape.

func TestCappedDistancesMatchUncappedContract(t *testing.T) {
	pairs := [][2]string{
		{"google", "goofle"},
		{"GOOGLE", "goofle"},
		{"AbC", "aBc"},
		{"google", "google"},
		{"facebook", "faceb0ok"},
		{"vietcombank", "bietcombamk"},
		{"secure-login-wallet", "google"},
		{"", "abc"},
		{"abc", ""},
		{"", ""},
		{"аpple", "apple"}, // Cyrillic а: exercises the rune path
		{"münchen", "munchen"},
		{"g\xabogle", "google"},
	}
	for _, pair := range pairs {
		uncapped := LevenshteinDistance(pair[0], pair[1])
		for _, limit := range []int{0, 1, 2, 5} {
			want := uncapped
			if uncapped > limit {
				want = limit + 1
			}
			if got := LevenshteinDistanceCapped(pair[0], pair[1], limit); got != want {
				t.Errorf("LevenshteinDistanceCapped(%q, %q, %d) = %d, want %d (uncapped %d)",
					pair[0], pair[1], limit, got, want, uncapped)
			}
		}
		uncappedW := WeightedLevenshteinDistance(pair[0], pair[1])
		for _, limit := range []float64{0, 0.5, 1, 1.5, 3} {
			want := uncappedW
			if uncappedW > limit {
				want = limit + 1
			}
			if got := WeightedLevenshteinDistanceCapped(pair[0], pair[1], limit); got != want {
				t.Errorf("WeightedLevenshteinDistanceCapped(%q, %q, %v) = %v, want %v (uncapped %v)",
					pair[0], pair[1], limit, got, want, uncappedW)
			}
		}
	}
}

func TestNormalizeDomainFastPathCorpus(t *testing.T) {
	longLabel := strings.Repeat("a", 64) + ".com"
	maxLabel := strings.Repeat("a", 63) + ".com"
	tooLong := strings.Repeat("a.", 200) + "com"
	cases := []struct {
		in      string
		want    string
		wantErr string
	}{
		{in: "example.com", want: "example.com"},
		{in: "sub.example.co.uk", want: "sub.example.co.uk"},
		{in: "example.com.", want: "example.com"},
		{in: "EXAMPLE.COM", want: "example.com"},
		{in: "xn--bcher-kva.example", want: "xn--bcher-kva.example"},
		{in: maxLabel, want: maxLabel},
		{in: "a..b.com", wantErr: "domain contains an empty label"},
		{in: "..", wantErr: "domain contains an empty label"},
		{in: "a..", wantErr: "domain contains an empty label"},
		{in: ".example.com", wantErr: "domain contains an empty label"},
		{in: longLabel, wantErr: "domain label exceeds 63 bytes"},
		{in: tooLong, wantErr: "domain exceeds 253 bytes"},
		{in: "", wantErr: "domain is empty"},
		{in: ".", wantErr: "domain is empty"},
		{in: "a_b.com", wantErr: "domain contains invalid characters"},
		{in: "exam ple.com", wantErr: "domain contains invalid characters"},
		{in: "münchen.de", want: "xn--mnchen-3ya.de"},
		{in: "MÜNCHEN.DE", want: "xn--mnchen-3ya.de"},
		{in: "-a.com", want: "-a.com"},
		{in: "example.com..", wantErr: "domain contains an empty label"},
		{in: "https://Example.COM:8080/login", want: "example.com"},
		{in: "example.com/login", want: "example.com"},
	}
	for _, tc := range cases {
		got, err := NormalizeDomain(tc.in)
		if tc.wantErr != "" {
			if err == nil || err.Error() != tc.wantErr {
				t.Errorf("NormalizeDomain(%q) err = %v, want %q", tc.in, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeDomain(%q) unexpected err: %v", tc.in, err)
		} else if got != tc.want {
			t.Errorf("NormalizeDomain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The brand-spoof IDNA shortcut: for all-ASCII input without an "xn--"
// substring, the previous behavior (idna.ToUnicode with fallback to the
// input on error) must be the identity. This pins that assumption against
// the vendored idna version for every eligible shape, including ones the
// general NormalizeDomain path would reject.
func TestIDNAFastPathIdentityAssumption(t *testing.T) {
	corpus := []string{
		"example.com",
		"EXAMPLE.COM",
		"a_b.com",
		"-a.com",
		"a-.com",
		"a..b.com",
		".example.com",
		"example.com.",
		"a b.com",
		"foo_bar.baz-qux.com",
		"123.456",
		"*.example.com",
		"secure-login-wallet.example.com",
		"example.com..",
		strings.Repeat("a", 70) + ".com",
	}
	for _, s := range corpus {
		if !isASCIIString(s) || strings.Contains(s, "xn--") {
			t.Fatalf("corpus entry %q is not fast-path eligible", s)
		}
		got, err := idna.ToUnicode(s)
		if err != nil {
			got = s // the caller's fallback
		}
		if got != s {
			t.Errorf("ToUnicode(%q) = %q (err %v); fast path would return %q", s, got, err, s)
		}
	}
}

func TestSkeletonASCIIIdentity(t *testing.T) {
	// Includes the letters with identity entries in the v1 map
	// (f, g, k, l, q, u, v, w, x, y, z): the no-op fast path must treat an
	// identity mapping as "unchanged" and still return the input string.
	for _, s := range []string{
		"google.com",
		"paypal-login.example",
		"fgklquvwxyz.com",
		"secure-login-wallet-example.com",
		"l\uFFFDx.com", // genuine U+FFFD (valid UTF-8) is also unchanged
	} {
		if got := ToSkeleton(s); got != s {
			t.Errorf("ToSkeleton(%q) = %q, want identity", s, got)
		}
		if got := ToSkeletonExtended(s); got != s {
			t.Errorf("ToSkeletonExtended(%q) = %q, want identity", s, got)
		}
	}

	if got, want := ToSkeleton("f\u0430ce"), "face"; got != want {
		t.Errorf("ToSkeleton(mixed identity+mapped) = %q, want %q", got, want)
	}
	if got, want := ToSkeletonExtended("\u0430pple"), "apple"; got != want {
		t.Errorf("ToSkeletonExtended(Cyrillic) = %q, want %q", got, want)
	}

	// Invalid UTF-8 bytes must take the slow path: the []rune conversion
	// replaces each invalid byte with U+FFFD, so returning the input
	// unchanged would differ byte-wise (DNS labels are octet strings).
	if got, want := ToSkeleton("l\xabx.com"), "l\uFFFDx.com"; got != want {
		t.Errorf("ToSkeleton(invalid UTF-8) = %q, want %q", got, want)
	}
	if got, want := ToSkeletonExtended("l\xabx.com"), "l\uFFFDx.com"; got != want {
		t.Errorf("ToSkeletonExtended(invalid UTF-8) = %q, want %q", got, want)
	}
}

func TestDomainTokensMatchCategoryKeywordMatch(t *testing.T) {
	domains := []string{
		"secure-login.example.com",
		"sussex.ac.uk",
		"java.com",
		"sloth.com",
		"a.-b.com",
		"-lead.trail-.com",
		"under_score.example.net",
		"poker108.example.com",
		"",
		"nodots",
		"a..b.com",
		".lead.com",
		"trail.",
		"a--b.com",
		"a__b.com",
		"a_-b.example.com",
		"trail_.com",
	}
	keywords := []string{"", "login", "secure", "sex", "jav", "poker", "example", "com", "a", "b", "under", "score", "lead", "trail", "poker108", "108"}
	for _, domain := range domains {
		tokens := domainTokens(domain)
		for _, kw := range keywords {
			want := categoryKeywordMatch(domain, kw)
			if got := keywordMatchesTokens(tokens, kw); got != want {
				t.Errorf("domain %q kw %q: tokenized match = %v, categoryKeywordMatch = %v", domain, kw, got, want)
			}
		}
	}
}

func TestHasLabelSuffixEquivalence(t *testing.T) {
	pairs := [][2]string{
		{"google.com", "google.com"},
		{"mail.google.com", "google.com"},
		{"notgoogle.com", "google.com"},
		{"google.com", "com"},
		{"google.com", "oogle.com"},
		{"a.b", ""},
		{"a.", ""},
		{"a", ""},
		{"", ""},
		{"com", "com"},
		{"xcom", "com"},
	}
	for _, pair := range pairs {
		want := pair[0] == pair[1] || strings.HasSuffix(pair[0], "."+pair[1])
		if got := hasLabelSuffix(pair[0], pair[1]); got != want {
			t.Errorf("hasLabelSuffix(%q, %q) = %v, want %v", pair[0], pair[1], got, want)
		}
	}
}

func TestTrustedSuffixSetEquivalence(t *testing.T) {
	brandSets := [][]Brand{
		localBrandSeed,
		DetectionBrands(DefaultTrustedBrands()),
		{{Name: "Example", OfficialDomain: "EXAMPLE.com", AltDomains: []string{"Alt.Example.com", "example.com"}}},
		{{Name: "", OfficialDomain: "", AltDomains: nil}},
		nil,
	}
	domains := []string{
		"google.com", "mail.google.com", "notgoogle.com", "google.com.vn",
		"example.com", "sub.alt.example.com", "evil-example.com",
		"secure-login-wallet-example.com", "", "com",
	}
	for bi, brands := range brandSets {
		set := TrustedSuffixSet(brands)
		for _, domain := range domains {
			want := IsTrustedBrandSuffix(domain, brands)
			if got := IsTrustedBrandSuffixSet(domain, set); got != want {
				t.Errorf("brandSet %d domain %q: set=%v scan=%v", bi, domain, got, want)
			}
		}
	}
}

// registrableFromSuffix must reproduce EffectiveTLDPlusOne ("" on error)
// across ICANN/private, wildcard, exception, unknown and single-label shapes.
func TestRegistrableFromSuffixEquivalence(t *testing.T) {
	corpus := []string{
		"example.com", "www.example.com", "a.b.example.com",
		"example.co.uk", "www.example.co.uk", "a.example.co.uk",
		"repo.github.io", "github.io", "a.b.github.io",
		"a.b.ck", "www.ck", "b.ck", "ck",
		"example.unknown", "a.example.unknown",
		"localhost", "com", "co.uk",
		"deep.a.b.c.example.org",
	}
	for _, domain := range corpus {
		suffix, _ := publicsuffix.PublicSuffix(domain)
		want, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			want = ""
		}
		if got := registrableFromSuffix(domain, suffix); got != want {
			t.Errorf("registrableFromSuffix(%q, %q) = %q, want %q", domain, suffix, got, want)
		}
	}
}

// Keywords are snapshotted at construction (see NewAnalyzerWithBrandStore);
// a zero-value Analyzer has no snapshot and computes per call.
func TestAnalyzerKeywordsSnapshotContract(t *testing.T) {
	cfg := config.DefaultAnalysisConfig()
	analyzer := NewAnalyzerWithBrandStore(cfg, nil)
	cfg.Keywords[0] = "zzzznotpresent"
	if got := analyzer.keywords()[0]; got != "login" {
		t.Errorf("constructed Analyzer saw in-place keyword edit: %q", got)
	}

	liveCfg := config.DefaultAnalysisConfig()
	live := &Analyzer{config: liveCfg}
	liveCfg.Keywords[0] = "zzzznotpresent"
	if got := live.keywords()[0]; got != "zzzznotpresent" {
		t.Errorf("zero-value Analyzer should compute keywords per call, got %q", got)
	}
}

// matchesSuspiciousLabel assumes a normalized (lowercase) brand name; the
// public spoof entry must guarantee it for unnormalized operator brands.
func TestCheckBrandSpoofingUnnormalizedBrandName(t *testing.T) {
	brands := []Brand{{Name: "  GOOGLE ", OfficialDomain: "google.com"}}
	isSpoof, reason, _ := CheckBrandSpoofingWithBrands("evilgoogle.com", 50, brands)
	if !isSpoof {
		t.Fatalf("expected spoof for unnormalized brand name, reason=%q", reason)
	}
}
