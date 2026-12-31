package osint

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/netguard"

	"golang.org/x/net/idna"
)

const (
	TypeOfficialWarning    = "official_warning"
	TypeTrustedNewsWarning = "trusted_news_warning"
	TypeSearchSnippet      = "search_snippet"
	TypeSafeBrowsingMatch  = "safe_browsing_match"
	TypeDomainAge          = "domain_age"
	TypeTLSSuspicious      = "tls_suspicious"
)

const (
	defaultMaxBytes = 512 * 1024
	strongEvidence  = 0.85
	roleAttacker    = "attacker"
	roleVictim      = "victim"
	roleUnclear     = "unclear"
	contextRadius   = 220
	maxRoleContexts = 4
	cacheRevision   = "v4"
	// maxMemoryReports bounds the in-memory evidence map. Expired reports
	// are evicted first; if the map is still full the oldest report (by
	// check time) is dropped. Reports also live in Redis with TTL, so an
	// eviction only costs a refetch, never evidence.
	maxMemoryReports = 4096
)

// evictForInsertLocked makes room for one more entry. Callers must hold s.mu.
func (s *Service) evictForInsertLocked() {
	if len(s.memory) < maxMemoryReports {
		return
	}
	for domain, report := range s.memory {
		if expired(report) {
			delete(s.memory, domain)
		}
	}
	if len(s.memory) < maxMemoryReports {
		return
	}
	oldestDomain := ""
	var oldest time.Time
	for domain, report := range s.memory {
		checked, err := time.Parse(time.RFC3339Nano, report.CheckedAt)
		if err != nil {
			checked = time.Time{}
		}
		if oldestDomain == "" || checked.Before(oldest) {
			oldestDomain, oldest = domain, checked
		}
	}
	if oldestDomain != "" {
		delete(s.memory, oldestDomain)
	}
}

// ModeBackgroundOnDemand is the only supported OSINT mode. It describes the
// combined contract: the public API performs on-demand evidence lookups for a
// requested domain while the background agent task audits recent candidates.
const ModeBackgroundOnDemand = "background_on_demand"

// NormalizeMode validates and normalizes an OSINT mode value. An empty value
// falls back to the supported default; anything else is rejected so a
// mistyped mode fails at startup instead of silently changing behavior.
func NormalizeMode(value string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(value))
	if mode == "" {
		return ModeBackgroundOnDemand, nil
	}
	if mode != ModeBackgroundOnDemand {
		return "", fmt.Errorf("unsupported OSINT mode %q; only %q is supported", value, ModeBackgroundOnDemand)
	}
	return mode, nil
}

var warningTerms = []string{
	"gia mao", "giả mạo", "lua dao", "lừa đảo", "phishing", "scam",
	"mao danh", "mạo danh", "canh bao", "cảnh báo", "khong truy cap", "không truy cập",
}

var sensitiveDomainTerms = []string{
	"dichvucong", "congdichvu", "nganhang", "bank", "thuethunhap", "thue",
	"baohiem", "bhxh", "congan", "police", "dvc", "vneid", "govvn",
	"ngân-hàng", "ngan-hang", "dịch-vụ-công", "dich-vu-cong",
	"bảo-hiểm", "bao-hiem", "công-an", "cong-an",
}

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

type Evidence struct {
	Domain       string   `json:"domain"`
	SourceURL    string   `json:"source_url"`
	SourceTitle  string   `json:"source_title,omitempty"`
	SourceType   string   `json:"source_type"`
	Confidence   float64  `json:"confidence"`
	MatchedTerms []string `json:"matched_terms,omitempty"`
	RetrievedAt  string   `json:"retrieved_at"`
	// PublishedAt is parsed from source page metadata (shadow-only: it is
	// recorded for measurement and never affects confidence or blocking).
	PublishedAt string `json:"published_at,omitempty"`
}

type Report struct {
	Domain         string     `json:"domain"`
	Enabled        bool       `json:"enabled"`
	CacheHit       bool       `json:"cache_hit"`
	CheckedAt      string     `json:"checked_at,omitempty"`
	ExpiresAt      string     `json:"expires_at,omitempty"`
	ShouldBlock    bool       `json:"should_block"`
	VerdictImpact  string     `json:"verdict_impact,omitempty"`
	Evidence       []Evidence `json:"evidence,omitempty"`
	Error          string     `json:"error,omitempty"`
	SourcesChecked int        `json:"sources_checked"`
	SourcesTotal   int        `json:"sources_total,omitempty"`
	SourcesFailed  int        `json:"sources_failed,omitempty"`
	Partial        bool       `json:"partial,omitempty"`
}

// Stats holds per-process OSINT shadow counters. Lookup counters cover
// uncached lookups only; cache hits do not change them.
type Stats struct {
	LookupsTotal             int64 `json:"lookups_total"`
	PartialReportsTotal      int64 `json:"partial_reports_total"`
	SourcesFailedTotal       int64 `json:"sources_failed_total"`
	EvidenceTotal            int64 `json:"evidence_total"`
	PublishedAtParsedTotal   int64 `json:"published_at_parsed_total"`
	PublishedAtMissingTotal  int64 `json:"published_at_missing_total"`
	PublishedAtOlderThan30d  int64 `json:"published_at_older_30d_total"`
	PublishedAtOlderThan90d  int64 `json:"published_at_older_90d_total"`
	PublishedAtOlderThan365d int64 `json:"published_at_older_365d_total"`
}

type DomainRoleClassifier interface {
	Enabled() bool
	ClassifyDomainRole(ctx context.Context, domain string, contexts []string) (string, error)
}

type hostResolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

type validatedSource struct {
	host string
	port string
	ips  []net.IP
}

type Options struct {
	Enabled             bool
	Mode                string
	Timeout             time.Duration
	CacheTTL            time.Duration
	TrustedDomains      []string
	Sources             []string
	Redis               *cache.Redis
	RedisTimeout        time.Duration
	HTTPClient          *http.Client
	MaxBytes            int64
	AllowPrivateSources bool
	RoleClassifier      DomainRoleClassifier
	Resolver            hostResolver
}

type Service struct {
	enabled             bool
	mode                string
	timeout             time.Duration
	cacheTTL            time.Duration
	trustedDomains      []string
	sources             []string
	sourceRev           string
	redis               *cache.Redis
	redisTimeout        time.Duration
	httpClient          *http.Client
	maxBytes            int64
	allowPrivateSources bool
	roleClassifier      DomainRoleClassifier
	resolver            hostResolver
	mu                  sync.RWMutex
	memory              map[string]Report
	flightMu            sync.Mutex
	flights             map[string]*lookupCall
	statLookups         atomic.Int64
	statPartialReports  atomic.Int64
	statSourcesFailed   atomic.Int64
	statEvidence        atomic.Int64
	statPublishedParsed atomic.Int64
	statPublishedMiss   atomic.Int64
	statPublishedOld30  atomic.Int64
	statPublishedOld90  atomic.Int64
	statPublishedOld365 atomic.Int64
}

func NewService(options Options) *Service {
	timeout := options.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	cacheTTL := options.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 6 * time.Hour
	}
	redisTimeout := options.RedisTimeout
	if redisTimeout <= 0 {
		redisTimeout = 250 * time.Millisecond
	}
	maxBytes := options.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resolver := options.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	trusted := normalizeList(options.TrustedDomains)
	if len(trusted) == 0 {
		trusted = DefaultTrustedDomains()
	}

	mode, modeErr := NormalizeMode(options.Mode)
	if modeErr != nil {
		// The env loader rejects invalid modes at startup; direct callers
		// get a defensive fallback so the service never runs in an
		// undefined mode.
		logjson.Warn("invalid OSINT mode; using default", map[string]any{
			"service": "osint",
			"mode":    options.Mode,
		})
		mode = ModeBackgroundOnDemand
	}

	sources := normalizeList(options.Sources)
	return &Service{
		enabled:             options.Enabled,
		mode:                mode,
		timeout:             timeout,
		cacheTTL:            cacheTTL,
		trustedDomains:      trusted,
		sources:             sources,
		sourceRev:           producerRevision(sources, trusted, roleClassifierID(options.RoleClassifier), options.AllowPrivateSources, timeout, maxBytes),
		redis:               options.Redis,
		redisTimeout:        redisTimeout,
		httpClient:          client,
		maxBytes:            maxBytes,
		allowPrivateSources: options.AllowPrivateSources,
		roleClassifier:      options.RoleClassifier,
		resolver:            resolver,
		memory:              make(map[string]Report),
	}
}

func DefaultTrustedDomains() []string {
	return []string{
		"gov.vn",
		"bocongan.gov.vn",
		"mps.gov.vn",
		"baochinhphu.vn",
		"thanhnien.vn",
		"tuoitre.vn",
		"vnexpress.net",
		"vietnamnet.vn",
		"nhandan.vn",
		"vtv.vn",
		"vov.vn",
	}
}

func SplitList(value string) []string {
	return normalizeList(strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t'
	}))
}

func (s *Service) Enabled() bool {
	return s != nil && s.enabled
}

// Mode reports the active OSINT mode. It is surfaced through /v1/status so
// the configured contract is observable at runtime.
func (s *Service) Mode() string {
	if s == nil {
		return ""
	}
	return s.mode
}

// Stats reports the OSINT shadow counters accumulated by this process.
func (s *Service) Stats() Stats {
	if s == nil {
		return Stats{}
	}
	return Stats{
		LookupsTotal:             s.statLookups.Load(),
		PartialReportsTotal:      s.statPartialReports.Load(),
		SourcesFailedTotal:       s.statSourcesFailed.Load(),
		EvidenceTotal:            s.statEvidence.Load(),
		PublishedAtParsedTotal:   s.statPublishedParsed.Load(),
		PublishedAtMissingTotal:  s.statPublishedMiss.Load(),
		PublishedAtOlderThan30d:  s.statPublishedOld30.Load(),
		PublishedAtOlderThan90d:  s.statPublishedOld90.Load(),
		PublishedAtOlderThan365d: s.statPublishedOld365.Load(),
	}
}

func (s *Service) observeReport(report Report, now time.Time) {
	s.statLookups.Add(1)
	if report.Partial {
		s.statPartialReports.Add(1)
	}
	s.statSourcesFailed.Add(int64(report.SourcesFailed))
	s.statEvidence.Add(int64(len(report.Evidence)))
	for _, item := range report.Evidence {
		if item.PublishedAt == "" {
			s.statPublishedMiss.Add(1)
			continue
		}
		published, err := time.Parse(time.RFC3339, item.PublishedAt)
		if err != nil {
			s.statPublishedMiss.Add(1)
			continue
		}
		s.statPublishedParsed.Add(1)
		age := now.Sub(published)
		if age > 30*24*time.Hour {
			s.statPublishedOld30.Add(1)
		}
		if age > 90*24*time.Hour {
			s.statPublishedOld90.Add(1)
		}
		if age > 365*24*time.Hour {
			s.statPublishedOld365.Add(1)
		}
	}
}

// lookupCall is one in-flight uncached lookup shared by concurrent
// callers for the same domain (singleflight). Fields are written before
// done is closed; waiters read them only after observing the close.
type lookupCall struct {
	done   chan struct{}
	report Report
	err    error
}

func (s *Service) Lookup(ctx context.Context, domain string, force bool) (Report, error) {
	if s == nil || !s.enabled {
		return Report{Domain: domain, Enabled: false}, nil
	}
	normalized, err := analysis.NormalizeDomain(domain)
	if err != nil {
		return Report{Domain: strings.TrimSpace(domain), Enabled: true, Error: err.Error()}, err
	}
	if !force {
		if report, ok := s.Cached(ctx, normalized); ok {
			report.CacheHit = true
			return report, nil
		}
	}
	if force {
		return s.lookupUncached(ctx, normalized)
	}

	// Coalesce concurrent misses: without this, N simultaneous analyses
	// of one domain each ran a full sequential source fetch.
	s.flightMu.Lock()
	if s.flights == nil {
		s.flights = make(map[string]*lookupCall)
	}
	if call, ok := s.flights[normalized]; ok {
		s.flightMu.Unlock()
		select {
		case <-call.done:
			return call.report, call.err
		case <-ctx.Done():
			return Report{Domain: normalized, Enabled: true}, ctx.Err()
		}
	}
	call := &lookupCall{done: make(chan struct{})}
	s.flights[normalized] = call
	s.flightMu.Unlock()

	report, lookupErr := s.lookupUncached(ctx, normalized)

	s.flightMu.Lock()
	delete(s.flights, normalized)
	call.report = report
	call.err = lookupErr
	close(call.done)
	s.flightMu.Unlock()
	return report, lookupErr
}

func (s *Service) lookupUncached(ctx context.Context, normalized string) (Report, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	report := Report{
		Domain:       normalized,
		Enabled:      true,
		CheckedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt:    time.Now().Add(s.cacheTTL).UTC().Format(time.RFC3339Nano),
		SourcesTotal: len(s.sources),
	}
	successfulFetches := 0
	for _, source := range s.sources {
		select {
		case <-lookupCtx.Done():
			report.Error = lookupCtx.Err().Error()
			report.Partial = true
			// Finalize before storing: evidence from earlier sources may
			// already cross the strong-warning threshold, and serving it
			// with the zero-value ShouldBlock would invert the verdict
			// for the full cache TTL.
			finalizeReport(&report)
			s.observeReport(report, time.Now().UTC())
			if len(report.Evidence) > 0 {
				s.store(ctx, normalized, report)
			}
			return report, lookupCtx.Err()
		default:
		}
		evidence, err := s.fetchSource(lookupCtx, normalized, source)
		report.SourcesChecked++
		if err == nil {
			successfulFetches++
		} else {
			report.SourcesFailed++
			logjson.Warn("osint source lookup failed", correlation.Fields(ctx, map[string]any{
				"service": "osint",
				"domain":  normalized,
				"source":  source,
				"error":   err.Error(),
			}))
			continue
		}
		if evidence.SourceURL != "" {
			report.Evidence = append(report.Evidence, evidence)
		}
	}
	report.Partial = report.SourcesFailed > 0 || report.SourcesChecked < report.SourcesTotal
	finalizeReport(&report)
	s.observeReport(report, time.Now().UTC())
	// A report backed by no successful fetch (every source failed, or no
	// sources are configured) proves nothing about the domain. Caching it
	// for cacheTTL would make a transient outage indistinguishable from a
	// completed clean check, so the next lookup is free to retry.
	if successfulFetches > 0 {
		s.store(ctx, normalized, report)
	}
	return report, nil
}

func finalizeReport(report *Report) {
	sort.SliceStable(report.Evidence, func(i, j int) bool {
		return report.Evidence[i].Confidence > report.Evidence[j].Confidence
	})
	report.ShouldBlock = HasStrongWarning(report.Evidence)
	report.VerdictImpact = ""
	if report.ShouldBlock {
		report.VerdictImpact = "escalate_malicious"
	}
}

func (s *Service) Cached(ctx context.Context, domain string) (Report, bool) {
	if s == nil || !s.enabled {
		return Report{}, false
	}
	normalized, err := analysis.NormalizeDomain(domain)
	if err != nil {
		return Report{}, false
	}

	if s.redis != nil && s.redis.Enabled() {
		var report Report
		err := s.withRedis(ctx, func(redisCtx context.Context) error {
			found, err := s.redis.GetJSON(redisCtx, s.evidenceCacheKey(normalized), &report)
			if err != nil || !found {
				return err
			}
			return nil
		})
		if err == nil && report.Domain != "" && !expired(report) {
			return report, true
		}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	report, ok := s.memory[normalized]
	if !ok || expired(report) {
		return Report{}, false
	}
	return report, true
}

// FlushMemory drops process-local OSINT reports so an operator cache flush
// cannot keep serving evidence that Redis has already deleted.
func (s *Service) FlushMemory() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.memory = make(map[string]Report)
	s.mu.Unlock()
}

func ShouldLookup(domain string, result analysis.Result) bool {
	normalized, err := analysis.NormalizeDomain(domain)
	if err != nil {
		return false
	}
	if isGovVN(normalized) {
		return false
	}
	decoded := normalized
	if strings.Contains(normalized, "xn--") {
		if unicodeName, err := idna.ToUnicode(normalized); err == nil && unicodeName != "" {
			decoded = unicodeName
		}
	}
	for _, term := range sensitiveDomainTerms {
		if strings.Contains(normalized, term) || strings.Contains(decoded, term) {
			return true
		}
	}
	if result.Verdict == analysis.VerdictSuspicious || result.Score > 35 {
		return true
	}
	// A SAFE score of 35 is the flat punycode penalty on an otherwise clean
	// IDN. That alone is not enough to spend an outbound OSINT lookup.
	if result.Score >= 35 && !punycodeOnlySafe(result) {
		return true
	}
	return false
}

func punycodeOnlySafe(result analysis.Result) bool {
	if result.Verdict != analysis.VerdictSafe || result.Score != 35 {
		return false
	}
	return len(result.Reasons) == 1 && result.Reasons[0] == "punycode detected"
}

func HasStrongWarning(evidence []Evidence) bool {
	for _, item := range evidence {
		if item.Confidence >= strongEvidence &&
			(item.SourceType == TypeOfficialWarning || item.SourceType == TypeTrustedNewsWarning || item.SourceType == TypeSafeBrowsingMatch) {
			return true
		}
	}
	return false
}

func (s *Service) fetchSource(ctx context.Context, domain, source string) (Evidence, error) {
	parsed, err := url.Parse(strings.TrimSpace(source))
	if err != nil || parsed.Hostname() == "" {
		return Evidence{}, fmt.Errorf("invalid source url")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return Evidence{}, err
	}
	req.Header.Set("User-Agent", "SafeRoad-OSINT/1.0")
	client := *s.httpClient
	client.Transport = s.validatedSourceTransport(client.Transport)
	client.CheckRedirect = netguard.RedirectPolicy(s.allowPrivateSources)

	resp, err := client.Do(req)
	if err != nil {
		return Evidence{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return Evidence{}, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	var body bytes.Buffer
	if _, err := io.Copy(&body, io.LimitReader(resp.Body, s.maxBytes)); err != nil {
		return Evidence{}, err
	}
	content := body.String()
	matches := warningMatches(content)
	if !strings.Contains(strings.ToLower(content), strings.ToLower(domain)) || len(matches) == 0 {
		return Evidence{}, nil
	}

	role := s.classifyDomainRole(ctx, domain, content)
	if role == roleVictim {
		return Evidence{}, nil
	}

	sourceType, confidence := s.sourceTrust(parsed.Hostname())
	if role == roleUnclear {
		confidence *= 0.6
	}
	now := time.Now().UTC()
	evidence := Evidence{
		Domain:       domain,
		SourceURL:    parsed.String(),
		SourceTitle:  extractTitle(content),
		SourceType:   sourceType,
		Confidence:   confidence,
		MatchedTerms: matches,
		RetrievedAt:  now.Format(time.RFC3339Nano),
	}
	if published, ok := extractPublishedAt(content, now); ok {
		evidence.PublishedAt = published.UTC().Format(time.RFC3339)
	}
	return evidence, nil
}

func (s *Service) classifyDomainRole(ctx context.Context, domain, content string) string {
	contexts := extractContext(content, domain)
	if len(contexts) == 0 {
		return roleUnclear
	}

	if role := heuristicDomainRole(domain, contexts); role != roleUnclear {
		return role
	}
	if s == nil || s.roleClassifier == nil || !s.roleClassifier.Enabled() {
		return roleUnclear
	}

	role, err := s.roleClassifier.ClassifyDomainRole(ctx, domain, contexts)
	if err != nil {
		logjson.Warn("osint ai context classification failed; using heuristic fallback", correlation.Fields(ctx, map[string]any{
			"service": "osint",
			"domain":  domain,
			"error":   err.Error(),
		}))
		return roleUnclear
	}
	switch strings.ToLower(strings.TrimSpace(role)) {
	case roleAttacker:
		return roleAttacker
	case roleVictim:
		return roleVictim
	default:
		return roleUnclear
	}
}

func extractContext(content, domain string) []string {
	lower := strings.ToLower(content)
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || len(domain) > len(lower) {
		return nil
	}

	contexts := make([]string, 0, 2)
	for start := 0; start+len(domain) <= len(lower); {
		index := strings.Index(lower[start:], domain)
		if index < 0 {
			break
		}
		index += start
		left := index - contextRadius
		if left < 0 {
			left = 0
		}
		for left < index && !utf8.RuneStart(lower[left]) {
			left++
		}
		right := index + len(domain) + contextRadius
		if right > len(lower) {
			right = len(lower)
		}
		for right < len(lower) && !utf8.RuneStart(lower[right]) {
			right--
		}
		contexts = append(contexts, strings.Join(strings.Fields(lower[left:right]), " "))
		if len(contexts) >= maxRoleContexts {
			break
		}
		start = index + len(domain)
	}
	return normalizeList(contexts)
}

func heuristicDomainRole(domain string, contexts []string) string {
	quotedDomain := regexp.QuoteMeta(strings.ToLower(strings.TrimSpace(domain)))
	attackerPatterns := []*regexp.Regexp{
		regexp.MustCompile(`\b` + quotedDomain + `\b\s*(?:là|la|:|-)?[^.\n<>]{0,100}(?:giả mạo|gia mao|lừa đảo|lua dao|phishing|scam|mạo danh|mao danh)`),
		regexp.MustCompile(`\b(?:cảnh báo|canh bao)[^.\n<>]{0,100}\b` + quotedDomain + `\b`),
	}
	victimPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?:giả mạo|gia mao|mạo danh|mao danh)[^.\n<>]{0,100}\b` + quotedDomain + `\b`),
		regexp.MustCompile(`\b` + quotedDomain + `\b[^.\n<>]{0,100}(?:chính thức|chinh thuc|hợp pháp|hop phap|bị giả mạo|bi gia mao)`),
		regexp.MustCompile(`\b` + quotedDomain + `\b[^.\n<>]{0,60}(?:không phải|khong phai)[^.\n<>]{0,60}(?:giả mạo|gia mao|lừa đảo|lua dao|phishing|scam)`),
		regexp.MustCompile(`(?:chính thức|chinh thuc|hợp pháp|hop phap)[^.\n<>]{0,60}\b` + quotedDomain + `\b`),
	}

	var attackerScore, victimScore int
	for _, context := range contexts {
		lower := strings.ToLower(context)
		for _, pattern := range attackerPatterns {
			if pattern.MatchString(lower) {
				attackerScore++
			}
		}
		for _, pattern := range victimPatterns {
			if pattern.MatchString(lower) {
				// An explicit "giả mạo <domain>" or legitimate-site marker is
				// stronger than a broad warning term elsewhere in the excerpt.
				victimScore += 3
			}
		}
	}

	switch {
	case attackerScore > victimScore:
		return roleAttacker
	case victimScore > attackerScore:
		return roleVictim
	default:
		return roleUnclear
	}
}

func (s *Service) validatedSourceTransport(base http.RoundTripper) http.RoundTripper {
	return &validatedSourceTransport{
		service: s,
		base:    base,
	}
}

type validatedSourceTransport struct {
	service *Service
	base    http.RoundTripper
}

func (t *validatedSourceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	validated, err := t.service.validateSource(req.Context(), req.URL)
	if err != nil {
		return nil, err
	}
	originalHost := req.URL.Host
	var lastErr error
	for _, ip := range validated.ips {
		pinnedReq := req.Clone(req.Context())
		pinnedURL := *req.URL
		pinnedURL.Host = net.JoinHostPort(ip.String(), validated.port)
		pinnedReq.URL = &pinnedURL
		pinnedReq.Host = originalHost

		transport := cloneValidatedTransport(t.base, validated.host, req.URL.Scheme)
		resp, err := transport.RoundTrip(pinnedReq)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("resolve source host: no usable addresses")
	}
	return nil, lastErr
}

func cloneValidatedTransport(base http.RoundTripper, serverName, scheme string) *http.Transport {
	var transport *http.Transport
	if existing, ok := base.(*http.Transport); ok && existing != nil {
		transport = existing.Clone()
	} else {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	transport.DisableKeepAlives = true
	// Match netguard: ambient HTTP_PROXY would send the pinned request to
	// the proxy, so DialContext would never see the validated destination.
	if !netguard.OutboundProxyEnabled() {
		transport.Proxy = nil
	}
	//nolint:staticcheck // Clear the legacy hook too so a cloned transport cannot bypass validated IP pinning.
	transport.DialTLS = nil
	transport.DialTLSContext = nil
	if scheme == "https" {
		tlsConfig := transport.TLSClientConfig
		if tlsConfig != nil {
			tlsConfig = tlsConfig.Clone()
		} else {
			tlsConfig = &tls.Config{}
		}
		tlsConfig.ServerName = serverName
		transport.TLSClientConfig = tlsConfig
	}
	return transport
}

func (s *Service) validateSource(ctx context.Context, parsed *url.URL) (validatedSource, error) {
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return validatedSource{}, fmt.Errorf("unsupported source scheme")
	}
	host := strings.ToLower(parsed.Hostname())
	if !s.isTrustedHost(host) {
		return validatedSource{}, fmt.Errorf("untrusted source host %q", host)
	}
	port := parsed.Port()
	if port == "" {
		switch parsed.Scheme {
		case "https":
			port = "443"
		default:
			port = "80"
		}
	}

	if ip := net.ParseIP(host); ip != nil {
		if !s.allowPrivateSources && isBlockedIP(ip) {
			return validatedSource{}, fmt.Errorf("blocked private source address")
		}
		return validatedSource{host: host, port: port, ips: []net.IP{ip}}, nil
	}

	ips, err := s.resolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return validatedSource{}, fmt.Errorf("resolve source host: %w", err)
	}
	if len(ips) == 0 {
		return validatedSource{}, fmt.Errorf("resolve source host: no addresses")
	}
	for _, ip := range ips {
		if !s.allowPrivateSources && isBlockedIP(ip) {
			return validatedSource{}, fmt.Errorf("blocked private source address")
		}
	}
	return validatedSource{
		host: host,
		port: port,
		ips:  append([]net.IP(nil), ips...),
	}, nil
}

func (s *Service) sourceTrust(host string) (string, float64) {
	host = strings.ToLower(strings.TrimSpace(host))
	if isOfficialHost(host) {
		return TypeOfficialWarning, 0.95
	}
	return TypeTrustedNewsWarning, 0.88
}

func (s *Service) isTrustedHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, trusted := range s.trustedDomains {
		trusted = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(trusted)), "*.")
		if parsed, err := url.Parse(trusted); err == nil && parsed.Hostname() != "" {
			trusted = parsed.Hostname()
		}
		if h, _, err := net.SplitHostPort(trusted); err == nil {
			trusted = h
		}
		if host == trusted || strings.HasSuffix(host, "."+trusted) {
			return true
		}
	}
	return false
}

func (s *Service) store(ctx context.Context, domain string, report Report) {
	if report.Domain == "" {
		report.Domain = domain
	}
	s.mu.Lock()
	s.evictForInsertLocked()
	s.memory[domain] = report
	s.mu.Unlock()

	if s.redis == nil || !s.redis.Enabled() {
		return
	}
	if err := s.withRedis(ctx, func(redisCtx context.Context) error {
		return s.redis.SetJSON(redisCtx, s.evidenceCacheKey(domain), report, s.cacheTTL)
	}); err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("osint cache write failed", correlation.Fields(ctx, map[string]any{
			"service": "osint",
			"domain":  domain,
			"error":   err.Error(),
		}))
	}
}

func (s *Service) withRedis(parent context.Context, fn func(context.Context) error) error {
	if s.redis == nil || !s.redis.Enabled() {
		return cache.ErrDisabled
	}
	ctx, cancel := context.WithTimeout(parent, s.redisTimeout)
	defer cancel()
	return fn(ctx)
}

// sourceRevision fingerprints the producer configuration (sources plus
// trusted domains) so evidence fetched under one configuration is never
// reused after the operator changes what the service trusts or reads.
// The two sections are hashed separately: a combined sorted hash let
// Sources=[x],Trusted=[y] collide with Sources=[y],Trusted=[x].
func computeSourceRevision(sources, trustedDomains []string) string {
	src := append([]string(nil), sources...)
	sort.Strings(src)
	trusted := append([]string(nil), trustedDomains...)
	sort.Strings(trusted)
	h := sha256.New()
	_, _ = io.WriteString(h, "sources\x00"+strings.Join(src, "\x00"))
	_, _ = io.WriteString(h, "\x01trusted\x00"+strings.Join(trusted, "\x00"))
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// roleClassifierID identifies the role-classification regime a report was
// produced under. A nil or disabled classifier is the heuristic-only
// regime; an enabled one is scoped by its concrete type.
func roleClassifierID(c DomainRoleClassifier) string {
	if c == nil || !c.Enabled() {
		return "heuristic"
	}
	return fmt.Sprintf("%T", c)
}

// producerRevision fingerprints everything that changes how evidence is
// produced: source/trust sections, role classification, private-source
// allowance, and the fetch bounds that decide partial evidence.
func producerRevision(sources, trustedDomains []string, roleID string, allowPrivate bool, timeout time.Duration, maxBytes int64) string {
	material := fmt.Sprintf("%s|role=%s|private=%v|timeout=%s|maxbytes=%d",
		computeSourceRevision(sources, trustedDomains), roleID, allowPrivate, timeout, maxBytes)
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])[:12]
}

func (s *Service) sourceRevision() string {
	if s != nil && s.sourceRev != "" {
		return s.sourceRev
	}
	if s == nil {
		return producerRevision(nil, nil, "heuristic", false, 0, 0)
	}
	return producerRevision(s.sources, s.trustedDomains, roleClassifierID(s.roleClassifier), s.allowPrivateSources, s.timeout, s.maxBytes)
}

// evidenceCacheKey scopes the evidence cache by producer configuration
// in addition to the shared cache revision.
func (s *Service) evidenceCacheKey(domain string) string {
	return "safe-zone:osint:evidence:" + cacheRevision + ":" + s.sourceRevision() + ":" + domain
}

func expired(report Report) bool {
	if report.ExpiresAt == "" {
		return false
	}
	expires, err := time.Parse(time.RFC3339Nano, report.ExpiresAt)
	if err != nil {
		return true
	}
	return time.Now().After(expires)
}

func warningMatches(content string) []string {
	lower := strings.ToLower(content)
	matches := make([]string, 0, 4)
	seen := map[string]bool{}
	for _, term := range warningTerms {
		if strings.Contains(lower, term) && !seen[term] {
			matches = append(matches, term)
			seen[term] = true
		}
	}
	return matches
}

func extractTitle(content string) string {
	match := titlePattern.FindStringSubmatch(content)
	if len(match) < 2 {
		return ""
	}
	title := strings.Join(strings.Fields(match[1]), " ")
	title = strings.ReplaceAll(title, "&amp;", "&")
	if len(title) > 180 {
		title = title[:180]
	}
	return title
}

func normalizeList(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func isGovVN(domain string) bool {
	return domain == "gov.vn" || strings.HasSuffix(domain, ".gov.vn")
}

func isOfficialHost(host string) bool {
	return isGovVN(host) || strings.Contains(host, "bocongan") || strings.Contains(host, "congan")
}

// isBlockedIP defers to netguard so the two cannot drift.
//
// This was a third copy of the rule, and it had already drifted: it omitted
// the CGNAT check, so an OSINT source (or a DNS record flipping under one)
// resolving into 100.64.0.0/10 — the carrier-NAT and Tailscale range — was
// accepted and fetched, where netguard would have rejected the same address.
func isBlockedIP(ip net.IP) bool {
	return netguard.IsBlockedIP(ip)
}

func (r Report) MarshalJSON() ([]byte, error) {
	type alias Report
	if r.Evidence == nil {
		r.Evidence = []Evidence{}
	}
	return json.Marshal(alias(r))
}
