package analysis

import (
	"context"
	"math"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"safe-zone/internal/config"
)

// domainIDNAProfile canonicalizes internationalized names to their ASCII
// A-label form for lookup. It is deliberately permissive (no STD3 hyphen
// or label-validity enforcement): NormalizeDomain already rejects
// underscores/control characters and enforces wire lengths itself, and
// the mapping step is what makes the Unicode and punycode spellings of
// the same name converge to one identity everywhere downstream.
var domainIDNAProfile = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.ValidateLabels(false),
	idna.CheckHyphens(false),
	idna.CheckJoiners(false),
)

// canonicalDomainASCII converts a validated domain to punycode A-label
// form. ASCII input is returned unchanged.
func canonicalDomainASCII(value string) (string, error) {
	return domainIDNAProfile.ToASCII(value)
}

// Verdict is the closed set of analysis outcomes, from INVALID input
// through SAFE and SUSPICIOUS to MALICIOUS.
type Verdict string

const (
	// VerdictInvalid marks input that cannot be analyzed at all.
	VerdictInvalid    Verdict = "INVALID"
	VerdictSafe       Verdict = "SAFE"
	VerdictSuspicious Verdict = "SUSPICIOUS"
	VerdictMalicious  Verdict = "MALICIOUS"
)

// Result is one analyzed domain: the verdict with score, confidence,
// human-readable reasons and an optional content category.
type Result struct {
	Domain     string   `json:"domain"`
	Verdict    Verdict  `json:"verdict"`
	Confidence float64  `json:"confidence"`
	Score      int      `json:"score"`
	Reasons    []string `json:"reasons"`
	Category   string   `json:"category,omitempty"` // e.g., "social_media", "adult", "gambling", "gaming", "advertising", "malware", "phishing", "uncategorized"
}

const (
	protectedPublicServiceReason = "protected Vietnamese public-service keyword abuse (dichvucong)"
	highEntropyDGAReason         = "high_entropy_dga_suspected"
)

// Analyzer is the deterministic lexical analysis engine. Brand-aware
// checks consult its BrandStore; a nil store falls back to the built-in
// trusted-brand seed.
type Analyzer struct {
	config     config.AnalysisConfig
	brandStore BrandStore
	// Cached at construction (reloads rebuild the Analyzer); nil computes per call.
	keywordsLower []string
}

// NewAnalyzerWithBrandStore builds an Analyzer over cfg, substituting the
// built-in trusted-brand seed when brandStore is nil. Keywords are
// snapshotted (lowercased) at construction; later in-place edits to
// cfg.Keywords are not seen — build a new Analyzer to apply them.
func NewAnalyzerWithBrandStore(cfg config.AnalysisConfig, brandStore BrandStore) *Analyzer {
	if brandStore == nil {
		brandStore = NewMemoryBrandStore(DefaultTrustedBrands())
	}
	return &Analyzer{
		config:        cfg,
		brandStore:    brandStore,
		keywordsLower: cfg.GetKeywords(),
	}
}

func (a *Analyzer) keywords() []string {
	if a.keywordsLower != nil {
		return a.keywordsLower
	}
	return a.config.GetKeywords()
}

// ClassifyCategory assigns a content category (social_media, adult,
// gambling, phishing, malware, uncategorized and others) from the domain
// itself. It never performs I/O.
func ClassifyCategory(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return "uncategorized"
	}

	// Helper to check suffix
	hasSuffix := func(d, parent string) bool {
		return d == parent || strings.HasSuffix(d, "."+parent)
	}

	// 1. Social Media
	socialDomains := []string{
		"facebook.com", "fb.com", "messenger.com", "instagram.com", "tiktok.com",
		"twitter.com", "x.com", "youtube.com", "youtu.be", "reddit.com",
		"linkedin.com", "pinterest.com", "snapchat.com", "tumblr.com",
		"whatsapp.com", "telegram.org", "t.me", "discord.com", "discord.gg",
	}
	for _, sd := range socialDomains {
		if hasSuffix(domain, sd) {
			return "social_media"
		}
	}

	// 2. Advertising / Tracker
	adDomains := []string{
		"doubleclick.net", "adservice.google.com", "adnxs.com", "adsrvr.org",
		"rubiconproject.com", "adcolony.com", "unityads.com", "applovin.com",
		"criteo.com", "taboola.com", "outbrain.com", "google-analytics.com",
		"scorecardresearch.com", "hotjar.com", "mixpanel.com",
	}
	for _, ad := range adDomains {
		if hasSuffix(domain, ad) {
			return "advertising"
		}
	}
	// Safely check specific tracking subdomains (must be exact label match)
	parts := strings.Split(domain, ".")
	if len(parts) >= 3 {
		first := parts[0]
		if first == "ads" || first == "adserver" || first == "telemetry" {
			return "advertising"
		}
	}

	// 3. Adult Content
	adultTLDs := []string{".xxx", ".adult", ".sexy", ".porn"}
	for _, tld := range adultTLDs {
		if strings.HasSuffix(domain, tld) {
			return "adult"
		}
	}
	adultKeywords := []string{"porn", "sex", "xvideos", "xnxx", "pornhub", "redtube", "onlyfans", "erotic", "hentai", "jav"}
	tokens := domainTokens(domain)
	for _, kw := range adultKeywords {
		if keywordMatchesTokens(tokens, kw) {
			return "adult"
		}
	}

	// 4. Gambling
	gamblingKeywords := []string{"casino", "gamble", "lottery", "poker", "slot", "slots", "w88", "w88vn", "fun88", "m88", "188bet", "kubet", "bet88", "blackjack", "roulette"}
	for _, kw := range gamblingKeywords {
		if keywordMatchesTokens(tokens, kw) {
			return "gambling"
		}
	}

	// 5. Gaming
	gamingDomains := []string{
		"roblox.com", "minecraft.net", "twitch.tv", "steamcommunity.com",
		"steampowered.com", "playstation.com", "xbox.com", "nintendo.com",
		"pubg.com", "epicgames.com", "riotgames.com", "blizzard.com",
		"origin.com", "ubisoft.com", "ea.com",
	}
	for _, gd := range gamingDomains {
		if hasSuffix(domain, gd) {
			return "gaming"
		}
	}
	gamingKeywords := []string{"gaming", "arcade", "playgame"}
	for _, kw := range gamingKeywords {
		if keywordMatchesTokens(tokens, kw) {
			return "gaming"
		}
	}

	return "uncategorized"
}

// categoryKeywordMatch reports whether kw appears in domain as a complete DNS
// label or as a complete "-"/"_" separated token inside one. Short keywords
// ("sex", "jav", "slot") only match a whole token, so sussex.ac.uk, java.com
// and sloth.com stay uncategorized. Keywords of five characters or more may
// also match a prefix or suffix of a token, which keeps playpoker.net and
// fun88vietnam.com classified without a domain-by-domain exception list.
// Production paths use domainTokens+keywordMatchesTokens; this is their oracle.
func categoryKeywordMatch(domain, kw string) bool {
	for domain != "" {
		label := domain
		if i := strings.IndexByte(label, '.'); i >= 0 {
			label, domain = label[:i], label[i+1:]
		} else {
			domain = ""
		}
		for label != "" {
			token := label
			if i := strings.IndexAny(token, "-_"); i >= 0 {
				token, label = token[:i], label[i+1:]
			} else {
				label = ""
			}
			if token == kw {
				return true
			}
			if len(kw) >= 5 && (strings.HasPrefix(token, kw) || strings.HasSuffix(token, kw)) {
				return true
			}
		}
	}
	return false
}

// domainTokens mirrors categoryKeywordMatch's walk (incl. empty tokens).
func domainTokens(domain string) []string {
	var tokens []string
	for domain != "" {
		label := domain
		if i := strings.IndexByte(label, '.'); i >= 0 {
			label, domain = label[:i], label[i+1:]
		} else {
			domain = ""
		}
		for label != "" {
			token := label
			if i := strings.IndexAny(token, "-_"); i >= 0 {
				token, label = token[:i], label[i+1:]
			} else {
				label = ""
			}
			tokens = append(tokens, token)
		}
	}
	return tokens
}

// keywordMatchesTokens applies the categoryKeywordMatch rule to pre-tokenized input.
func keywordMatchesTokens(tokens []string, kw string) bool {
	for _, token := range tokens {
		if token == kw {
			return true
		}
		if len(kw) >= 5 && (strings.HasPrefix(token, kw) || strings.HasSuffix(token, kw)) {
			return true
		}
	}
	return false
}

// Analyze scores a domain using the analyzer's BrandStore. The store may
// serve from memory but can also reach Redis or SQLite on a cold/expired
// cache, so this path is only appropriate where backend I/O is acceptable.
func (a *Analyzer) Analyze(input string) Result {
	brands, suffixes := a.trustedBrandSnapshot()
	return a.analyzeWithBrandsSet(input, brands, suffixes)
}

// AnalyzeWithBrands scores input against caller-supplied detection brands
// (and an optional TrustedSuffixSet built from them; nil falls back to the
// per-brand suffix scan).
func (a *Analyzer) AnalyzeWithBrands(input string, brands []Brand, suffixes map[string]struct{}) Result {
	return a.analyzeWithBrandsSet(input, brands, suffixes)
}

// localBrandSeed is the built-in brand seed captured once at startup and
// treated as immutable by the scoring path; nothing in analyzeWithBrands
// mutates the slice or its brands. Records are normalized once here so the
// per-query fast path in normalizeBrandRecord applies (nil AltDomains
// would force the slow path every time).
var localBrandSeed = func() []Brand {
	seed := DefaultTrustedBrands()
	for i := range seed {
		seed[i] = normalizeBrandRecord(seed[i])
	}
	return DetectionBrands(seed)
}()

var localBrandSuffixSet = TrustedSuffixSet(localBrandSeed)

// AnalyzeLocal scores a domain without touching any BrandStore: no Redis, no
// SQLite, no HTTP, no context, no AI/OSINT. Brand spoofing is evaluated
// against the immutable built-in brand seed only, so operator-managed brands
// from the store are NOT considered — results may differ from Analyze for
// custom brands. This is the entry point for zero-backend request paths such
// as the DNS adblock fast path.
func (a *Analyzer) AnalyzeLocal(input string) Result {
	return a.analyzeWithBrandsSet(input, localBrandSeed, localBrandSuffixSet)
}

func (a *Analyzer) analyzeWithBrandsSet(input string, brands []Brand, suffixes map[string]struct{}) Result {
	domain, err := NormalizeDomain(input)
	if err != nil {
		return Result{
			Domain:     strings.TrimSpace(input),
			Verdict:    VerdictInvalid,
			Confidence: 1,
			Score:      100,
			Reasons:    []string{err.Error()},
			Category:   "uncategorized",
		}
	}

	score := 0
	reasons := make([]string, 0, 6)

	if strings.HasPrefix(domain, "xn--") || strings.Contains(domain, ".xn--") {
		score += a.config.PunycodeScore
		reasons = append(reasons, "punycode detected")
	}

	if domainScoringLength(domain) > a.config.LongDomainLength {
		score += a.config.LongDomainScore
		reasons = append(reasons, "domain is long")
	}

	if hyphenCount := domainHyphenCount(domain); hyphenCount >= a.config.HyphenCountThreshold {
		score += a.config.HyphenScore
		reasons = append(reasons, "many hyphens")
	}

	// Main label only, like the entropy scorer: a whole-FQDN ratio lets a
	// long benign subdomain dilute a digit-heavy registrable label (and
	// vice versa) below/above the threshold for the wrong reason.
	if digitRatio(getMainLabel(domain)) > a.config.DigitRatioThreshold {
		score += a.config.DigitRatioScore
		reasons = append(reasons, "high digit ratio")
	}

	if mixedScripts(decodedLexicalDomain(domain)) {
		score += a.config.MixedScriptScore
		reasons = append(reasons, "mixed script characters")
	}

	if keywordCount, keywordScore := a.suspiciousKeywordStats(decodedLexicalDomain(domain)); keywordScore > 0 {
		score += keywordScore
		reasons = append(reasons, "phishing keyword pattern")
		if keywordCount >= 2 {
			reasons = append(reasons, "multiple phishing keywords")
		}
	}

	if isProtectedVietnamPublicServiceAbuse(domain) {
		if score < 75 {
			score = 75
		}
		reasons = append(reasons, protectedPublicServiceReason)
	}

	// 7. Advanced Brand Spoofing Detection
	if isSpoof, reason, penalty := checkBrandSpoofing(domain, a.config.BrandSpoofingScore, brands, suffixes); isSpoof {
		score += penalty
		reasons = append(reasons, reason)
	}

	// 8. DGA detection: Shannon entropy combined with English bigram
	// likelihood. Entropy alone flags legitimate brandable names ("zoom",
	// "flickr") whose character spread happens to be uniform; their letter
	// pairs stay English-like, so requiring irregular bigram pairs too keeps
	// the flag on genuinely algorithmic labels. The soft branch extends the
	// same evidence below the operator threshold for small-alphabet DGAs.
	rootDomain := getRootDomain(domain)
	mainLabel := getMainLabel(domain)
	// Hyphens and phishing keywords inside the label used to suppress this
	// check entirely, so one inserted "-" switched the DGA evidence off.
	// Only shared-hosting and trusted-brand roots stay exempt (FP guards).
	if len(mainLabel) >= 10 &&
		!strings.Contains(domain, "xn--") &&
		// Self-service and delegated hosting roots both need entropy
		// suppression; only the delegated subset receives CDN FP/TLS caps.
		!IsSharedHostingRoot(rootDomain) &&
		!isTrustedBrandSuffix(domain, brands, suffixes) {
		if isDGASuspected(mainLabel, a.config.EntropyThreshold) {
			score += a.config.EntropyScore
			reasons = append(reasons, highEntropyDGAReason)
			// Strong DGA evidence alone must reach the SUSPICIOUS band:
			// the flat entropy score (35) otherwise leaves textbook
			// random labels at SAFE. English-like high-entropy names do
			// not take this floor (their bigram ratio is regular).
			if isDGAStronglySuspected(mainLabel, a.config.EntropyThreshold) && score < 40 {
				score = 40
			}
		}
	}

	if score > 100 {
		score = 100
	}

	// A single phishing keyword on a cheap TLD used to stay SAFE 25
	// (`vcb-direct-login.xyz`). Lift only that still-SAFE composition into
	// the SUSPICIOUS band; already-scored brand hits keep their own totals.
	if score < 40 && suspiciousTLDs[tldOfDomain(domain)] {
		for _, reason := range reasons {
			if reason == "phishing keyword pattern" {
				score = 40
				reasons = append(reasons, "phishing keyword on high-risk TLD")
				break
			}
		}
	}

	verdict := VerdictSafe
	switch {
	case score >= 70:
		verdict = VerdictMalicious
	case score >= 40:
		verdict = VerdictSuspicious
	}

	category := ClassifyCategory(domain)
	if category == "uncategorized" {
		if verdict == VerdictMalicious {
			category = "malware"
			for _, r := range reasons {
				if strings.Contains(strings.ToLower(r), "phishing") {
					category = "phishing"
					break
				}
			}
		} else if verdict == VerdictSuspicious {
			category = "suspicious"
		}
	}

	return Result{
		Domain:     domain,
		Verdict:    verdict,
		Confidence: math.Min(1, 0.45+float64(score)/120),
		Score:      score,
		Reasons:    reasons,
		Category:   category,
	}
}

func isTrustedBrandSuffix(domain string, brands []Brand, suffixes map[string]struct{}) bool {
	if suffixes != nil {
		return IsTrustedBrandSuffixSet(domain, suffixes)
	}
	return IsTrustedBrandSuffix(domain, brands)
}

type detectionSnapshotProvider interface {
	DetectionSnapshot() ([]Brand, map[string]struct{})
}

func (a *Analyzer) trustedBrandSnapshot() ([]Brand, map[string]struct{}) {
	if a == nil || a.brandStore == nil {
		return DetectionBrands(DefaultTrustedBrands()), nil
	}
	if provider, ok := a.brandStore.(detectionSnapshotProvider); ok {
		if brands, suffixes := provider.DetectionSnapshot(); len(brands) > 0 {
			return brands, suffixes
		}
	}
	brands, err := a.brandStore.ListBrands(context.Background())
	if err != nil || len(brands) == 0 {
		return DetectionBrands(DefaultTrustedBrands()), nil
	}
	return DetectionBrands(brands), nil
}

func (a *Analyzer) trustedBrands() []Brand {
	brands, _ := a.trustedBrandSnapshot()
	return brands
}

func isProtectedVietnamPublicServiceAbuse(domain string) bool {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}

	// Match on the homoglyph skeleton of the decoded name: the raw
	// substring check missed Cyrillic twins (punycode on the wire) and
	// dichvucong used as a subdomain label under an attacker root.
	unicodeDomain := domain
	if !isASCIIString(domain) || strings.Contains(domain, "xn--") {
		if decoded, err := idna.ToUnicode(domain); err == nil {
			unicodeDomain = decoded
		}
	}
	skeleton := ToSkeletonExtended(unicodeDomain)
	if !strings.Contains(skeleton, "dichvucong") {
		return false
	}

	root := getRootDomain(skeleton)
	if root == "dichvucong.gov.vn" || strings.HasSuffix(root, ".gov.vn") || strings.HasSuffix(skeleton, ".gov.vn") {
		return false
	}

	return true
}

// DNS wire bounds (RFC 1035) enforced by NormalizeDomain.
const (
	maxDomainLength      = 253
	maxDomainLabelLength = 63
)

// tryNormalizeDomainASCII handles already-canonical ASCII input with the
// general path's checks and errors; handled=false defers to that path.
func tryNormalizeDomainASCII(input string) (string, bool, error) {
	// Punycode-shaped input defers to the general path, which validates
	// that every xn-- label actually decodes as an A-label.
	if strings.Contains(input, "xn--") {
		return "", false, nil
	}
	for i := 0; i < len(input); i++ {
		c := input[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			continue
		}
		return "", false, nil
	}
	value := strings.TrimSuffix(input, ".")
	if value == "" {
		return "", true, errInvalidDomain("domain is empty")
	}
	if len(value) > maxDomainLength {
		return "", true, errInvalidDomain("domain exceeds 253 bytes")
	}
	labelLen := 0
	for i := 0; i <= len(value); i++ {
		if i == len(value) || value[i] == '.' {
			if labelLen == 0 {
				return "", true, errInvalidDomain("domain contains an empty label")
			}
			if labelLen > maxDomainLabelLength {
				return "", true, errInvalidDomain("domain label exceeds 63 bytes")
			}
			labelLen = 0
			continue
		}
		labelLen++
	}
	return value, true, nil
}

// NormalizeDomain lowercases, trims and validates a domain or URL into its
// canonical bare-domain form, enforcing the RFC 1035 wire length limits
// (253/63). Internationalized names canonicalize to punycode A-labels, so
// the Unicode and punycode spellings of one name are a single identity to
// every downstream lookup (feed, whitelist, overrides, caches).
func NormalizeDomain(input string) (string, error) {
	if value, handled, err := tryNormalizeDomainASCII(input); handled {
		return value, err
	}
	value := strings.TrimSpace(strings.ToLower(input))
	if value == "" {
		return "", errInvalidDomain("domain is empty")
	}

	// Support URLs without scheme but containing a path (e.g., ebank.tpb.vn/retail/vx/)
	if strings.Contains(value, "/") && !strings.Contains(value, "://") && !strings.HasPrefix(value, "/") {
		value = "http://" + value
	}

	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil || parsed.Hostname() == "" {
			return "", errInvalidDomain("domain could not be parsed from url")
		}
		value = parsed.Hostname()
	}

	if strings.Count(value, ":") == 1 {
		parts := strings.SplitN(value, ":", 2)
		if parts[0] != "" {
			value = parts[0]
		}
	}

	value = strings.TrimSuffix(value, ".")
	if value == "" {
		return "", errInvalidDomain("domain is empty")
	}

	for _, r := range value {
		if r == '.' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		if r > utf8.RuneSelf {
			continue
		}
		return "", errInvalidDomain("domain contains invalid characters")
	}

	// Canonicalize to ASCII A-labels before the wire bounds: punycode
	// expansion is what the 63/253 octet limits actually bind on, and the
	// ASCII form is the identity every downstream match compares against.
	ascii, err := canonicalDomainASCII(value)
	if err != nil {
		return "", errInvalidDomain("domain is not a valid internationalized domain name")
	}
	value = ascii

	// H4: DNS wire bounds (RFC 1035) before any suffix expansion or store
	// work downstream.
	if len(value) > maxDomainLength {
		return "", errInvalidDomain("domain exceeds 253 bytes")
	}
	for _, label := range strings.Split(value, ".") {
		if label == "" {
			return "", errInvalidDomain("domain contains an empty label")
		}
		if len(label) > maxDomainLabelLength {
			return "", errInvalidDomain("domain label exceeds 63 bytes")
		}
		// An xn-- label that does not decode as valid IDNA ("xn--a") is
		// not a domain: the permissive canonicalization above passes it
		// through verbatim, where it used to earn a flat punycode score
		// instead of being rejected.
		if strings.HasPrefix(label, "xn--") {
			if _, err := idna.Lookup.ToUnicode(label); err != nil {
				return "", errInvalidDomain("domain contains an invalid punycode label")
			}
		}
	}

	return value, nil
}

func tldOfDomain(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if i := strings.LastIndex(domain, "."); i >= 0 && i+1 < len(domain) {
		return domain[i+1:]
	}
	return domain
}

// decodedLexicalDomain returns the Unicode form used for lexical signals
// that should follow the name a user sees. Identity, cache keys, and feed
// matching stay on the ASCII A-label.
func decodedLexicalDomain(domain string) string {
	if !strings.Contains(domain, "xn--") {
		return domain
	}
	decoded, err := idna.ToUnicode(domain)
	if err != nil || decoded == "" {
		return domain
	}
	return decoded
}

// domainHyphenCount counts attacker-chosen hyphens on the decoded Unicode
// name. Punycode A-label payloads contain encoding hyphens that the
// registrant never published, and counting those pushed benign Vietnamese
// IDNs over the hyphen threshold.
func domainHyphenCount(domain string) int {
	count := 0
	for _, label := range strings.Split(decodedLexicalDomain(domain), ".") {
		count += strings.Count(label, "-")
	}
	return count
}

// domainScoringLength measures the name a user actually sees: for
// punycode domains the decoded Unicode length, because A-label expansion
// alone would push benign IDNs over the long-domain threshold.
func domainScoringLength(domain string) int {
	if strings.Contains(domain, "xn--") {
		if decoded, err := idna.ToUnicode(domain); err == nil {
			return utf8.RuneCountInString(decoded)
		}
	}
	return len(domain)
}

func digitRatio(value string) float64 {
	if value == "" {
		return 0
	}

	// Denominator is runes, matching the per-rune digit count: byte
	// length undercounts multibyte digits (Arabic-Indic digits are
	// 2 bytes each) and skews the ratio.
	digitCount := 0
	runeCount := 0
	for _, r := range value {
		runeCount++
		if unicode.IsDigit(r) {
			digitCount++
		}
	}

	return float64(digitCount) / float64(runeCount)
}

func mixedScripts(value string) bool {
	hasLatin := false
	hasOther := false

	for _, r := range value {
		if r == '.' || r == '-' || unicode.IsDigit(r) {
			continue
		}
		if unicode.Is(unicode.Latin, r) {
			hasLatin = true
			continue
		}
		if unicode.Is(unicode.Common, r) || unicode.Is(unicode.Inherited, r) {
			continue
		}
		hasOther = true
	}

	return hasLatin && hasOther
}

// suspiciousKeywordStats uses token-boundary matching (the same matcher the
// category classifier is pinned by) instead of substring matching. A raw
// strings.Contains turned every embedded occurrence into a hit — "sex" inside
// "sussex", "update" inside "updated", "secure" inside "ssecure" — so an
// unrelated domain could collect keyword penalties and, with two embedded
// substrings, the multiple-keyword bonus. Tokens delimited by label, hyphen
// or underscore boundaries still match, and keywords of five characters or
// more also match as a token prefix/suffix, so "secure-login",
// "nganhang247.com" and "myaccount-help" keep scoring.
func (a *Analyzer) suspiciousKeywordStats(value string) (int, int) {
	keywords := a.keywords()
	tokens := domainTokens(value)
	keywordCount := 0
	matched := make(map[string]bool, len(keywords))
	for _, keyword := range keywords {
		if keywordMatchesTokens(tokens, keyword) {
			keywordCount++
			matched[keyword] = true
		}
	}

	// Multi-keyword infix embedding (xsecurexloginxverify): several
	// distinct keywords buried mid-token are an attacker composition,
	// while a single embedded substring ("unsecurable") stays free.
	lowerValue := strings.ToLower(value)
	infixCount := 0
	for _, keyword := range keywords {
		if matched[keyword] || len(keyword) < 5 {
			continue
		}
		if strings.Contains(lowerValue, keyword) {
			infixCount++
		}
	}
	if infixCount >= 2 {
		keywordCount += infixCount
	}

	if keywordCount == 0 {
		return 0, 0
	}

	keywordScore := a.config.KeywordBaseScore + keywordCount*a.config.KeywordMatchScore
	if keywordCount >= 2 {
		keywordScore += a.config.KeywordMultipleBonus
	}

	return keywordCount, keywordScore
}

type invalidDomainError string

func (e invalidDomainError) Error() string {
	return string(e)
}

func errInvalidDomain(message string) error {
	return invalidDomainError(message)
}
