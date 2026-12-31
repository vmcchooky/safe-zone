package osint

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/config"

	"golang.org/x/net/idna"
)

type stubResolver struct {
	records map[string][]net.IP
	err     error
}

func (r *stubResolver) LookupIP(_ context.Context, _ string, host string) ([]net.IP, error) {
	if r.err != nil {
		return nil, r.err
	}
	ips := r.records[host]
	return append([]net.IP(nil), ips...), nil
}

// Regression: when the shared lookup context expires mid-loop, the
// partial report was stored and returned BEFORE ShouldBlock was computed,
// so a strong warning collected from source #1 was cached as
// ShouldBlock=false for the full TTL.
func TestLookupTimeoutAfterStrongEvidenceStillBlocks(t *testing.T) {
	warningHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><title>Cảnh báo giả mạo</title><body>dichvucong-timeout.test là website giả mạo, lừa đảo.</body></html>`))
	})
	fast := httptest.NewServer(warningHandler)
	defer fast.Close()
	// Distinct URL (not a duplicate source string): normalizeList dedupes
	// identical sources, and the finalizer path is already covered by the
	// ordinary lookup tests.
	fastAfterSlow := httptest.NewServer(warningHandler)
	defer fastAfterSlow.Close()
	// The middle source outlives the shared lookup deadline: its fetch
	// errors out, and the NEXT loop iteration observes the expired
	// context at the top-of-loop check — the path that stored the
	// partial report without computing ShouldBlock. A third source is
	// required for that check to run at all.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		_, _ = w.Write([]byte(`<html><body>slow</body></html>`))
	}))
	defer slow.Close()

	service := NewService(Options{
		Enabled:             true,
		Timeout:             time.Second,
		CacheTTL:            time.Hour,
		Sources:             []string{fast.URL, slow.URL, fastAfterSlow.URL},
		TrustedDomains:      []string{strings.TrimPrefix(fast.URL, "http://"), strings.TrimPrefix(fastAfterSlow.URL, "http://")},
		AllowPrivateSources: true,
	})

	_, _ = service.Lookup(context.Background(), "dichvucong-timeout.test", false)

	cached, ok := service.Cached(context.Background(), "dichvucong-timeout.test")
	if !ok {
		t.Fatal("expected the partial report to be cached")
	}
	if !cached.ShouldBlock {
		t.Fatalf("cached partial report must retain the strong warning's block decision, got %#v", cached)
	}
	if !cached.Partial || cached.SourcesTotal != 3 || cached.SourcesChecked != 2 || cached.SourcesFailed != 1 || cached.Error == "" {
		t.Fatalf("timeout-interrupted report must carry the partial-source label, got %#v", cached)
	}
	stats := service.Stats()
	if stats.LookupsTotal != 1 || stats.PartialReportsTotal != 1 || stats.SourcesFailedTotal != 1 || stats.EvidenceTotal != 1 {
		t.Fatalf("unexpected stats after timeout-interrupted lookup: %+v", stats)
	}
}

// Regression: when every source fails, the empty report was stored for the
// full TTL, indistinguishable from a clean check. A later Lookup must be
// free to retry the sources instead of serving the failure from cache.
func TestLookupAllSourcesFailedIsNotCached(t *testing.T) {
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()

	service := NewService(Options{
		Enabled:             true,
		Timeout:             time.Second,
		CacheTTL:            time.Hour,
		Sources:             []string{failing.URL},
		AllowPrivateSources: true,
	})

	report, err := service.Lookup(context.Background(), "unchecked.test", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Evidence) != 0 {
		t.Fatalf("expected no evidence from a failing source, got %#v", report.Evidence)
	}
	if _, ok := service.Cached(context.Background(), "unchecked.test"); ok {
		t.Fatal("all-sources-failed lookup must not be cached")
	}
}

func TestLookupOfficialWarningEvidence(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><title>Cảnh báo giả mạo</title><body>dichvucong-vn.com là website giả mạo, lừa đảo.</body></html>`))
	}))
	defer server.Close()

	service := NewService(Options{
		Enabled:             true,
		Timeout:             time.Second,
		CacheTTL:            time.Hour,
		Sources:             []string{server.URL},
		TrustedDomains:      []string{strings.TrimPrefix(server.URL, "http://")},
		AllowPrivateSources: true,
	})

	report, err := service.Lookup(context.Background(), "dichvucong-vn.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if !report.ShouldBlock {
		t.Fatalf("expected strong warning to block, got %#v", report)
	}
	if len(report.Evidence) != 1 {
		t.Fatalf("expected one evidence item, got %d", len(report.Evidence))
	}
	if report.Evidence[0].SourceType != TypeTrustedNewsWarning {
		t.Fatalf("expected trusted news warning for test host, got %s", report.Evidence[0].SourceType)
	}
}

func TestUntrustedSourceRejected(t *testing.T) {
	service := NewService(Options{
		Enabled:             true,
		Sources:             []string{"https://untrusted.example/warning"},
		TrustedDomains:      []string{"gov.vn"},
		AllowPrivateSources: true,
	})

	_, err := service.fetchSource(context.Background(), "dichvucong-vn.com", "https://untrusted.example/warning")
	if err == nil {
		t.Fatal("expected untrusted source to be rejected")
	}
}

func TestValidateSourceRejectsPrivateResolvedIP(t *testing.T) {
	service := NewService(Options{
		Enabled:        true,
		TrustedDomains: []string{"trusted.example"},
		Resolver: &stubResolver{
			records: map[string][]net.IP{
				"trusted.example": {net.ParseIP("127.0.0.1")},
			},
		},
	})

	parsed, err := url.Parse("https://trusted.example/warning")
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.validateSource(context.Background(), parsed)
	if err == nil || !strings.Contains(err.Error(), "blocked private source address") {
		t.Fatalf("expected blocked private source address, got %v", err)
	}
}

func TestFetchSourcePinsValidatedIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><title>Cảnh báo giả mạo</title><body>evil.example là website giả mạo, lừa đảo.</body></html>`))
	}))
	defer server.Close()

	var dialedAddr string
	baseTransport := http.DefaultTransport.(*http.Transport).Clone()
	baseTransport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedAddr = addr
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}

	service := NewService(Options{
		Enabled:        true,
		Timeout:        time.Second,
		HTTPClient:     &http.Client{Timeout: time.Second, Transport: baseTransport},
		TrustedDomains: []string{"trusted.example"},
		Resolver: &stubResolver{
			records: map[string][]net.IP{
				"trusted.example": {net.ParseIP("93.184.216.34")},
			},
		},
	})

	evidence, err := service.fetchSource(context.Background(), "evil.example", "http://trusted.example/warning")
	if err != nil {
		t.Fatalf("fetch source: %v", err)
	}
	if evidence.SourceURL == "" {
		t.Fatalf("expected evidence to be returned, got %#v", evidence)
	}
	if dialedAddr == "" {
		t.Fatal("expected dialed address to be captured")
	}
	host, port, err := net.SplitHostPort(dialedAddr)
	if err != nil {
		t.Fatalf("split dialed address: %v", err)
	}
	if host != "93.184.216.34" || port != "80" {
		t.Fatalf("expected pinned dial to 93.184.216.34:80, got %s", dialedAddr)
	}
}

func TestOfficialGovDomainDoesNotNeedKeywordLookup(t *testing.T) {
	result := analyzeWithDefaultConfig("dichvucong.gov.vn")
	if ShouldLookup("dichvucong.gov.vn", result) {
		t.Fatal("official gov.vn domain should not trigger protected keyword OSINT lookup")
	}
	if ShouldLookup("dichvucong.hanoi.gov.vn", analyzeWithDefaultConfig("dichvucong.hanoi.gov.vn")) {
		t.Fatal("official gov.vn subdomain should not trigger protected keyword OSINT lookup")
	}
}

func TestSensitiveTermMatchesVietnameseIDN(t *testing.T) {
	result := analysis.Result{Domain: "ngan-hang.example", Verdict: analysis.VerdictSafe, Score: 10}
	encoded, err := idna.ToASCII("ngân-hàng.example")
	if err != nil {
		t.Fatal(err)
	}
	if !ShouldLookup(encoded, result) {
		t.Fatalf("Vietnamese banking IDN %s must trigger OSINT lookup", encoded)
	}
}

func TestCloneValidatedTransportClearsAmbientProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("SAFE_ZONE_OUTBOUND_PROXY", "false")
	transport := cloneValidatedTransport(http.DefaultTransport, "trusted.example", "https")
	if transport.Proxy != nil {
		t.Fatal("OSINT transport must ignore ambient HTTP_PROXY unless outbound proxy is opted in")
	}
}

func TestSensitiveTermMatchesDecodedIDN(t *testing.T) {
	result := analysis.Result{Domain: "xn--bank-example", Verdict: analysis.VerdictSafe, Score: 10}
	encoded, err := idna.ToASCII("bank-пример.com")
	if err != nil {
		t.Fatal(err)
	}
	if !ShouldLookup(encoded, result) {
		t.Fatalf("decoded sensitive term in %s must trigger OSINT lookup", encoded)
	}
}

func TestPunycodeOnlySafeDoesNotTriggerOSINT(t *testing.T) {
	result := analyzeWithDefaultConfig("münchen.de")
	if result.Score != 35 || result.Verdict != analysis.VerdictSafe {
		t.Fatalf("münchen.de = %s %d %v, want SAFE 35", result.Verdict, result.Score, result.Reasons)
	}
	if ShouldLookup("münchen.de", result) {
		t.Fatal("punycode-only SAFE IDN must not trigger OSINT lookup")
	}
}

func TestNormalizeMode(t *testing.T) {
	mode, err := NormalizeMode("")
	if err != nil || mode != ModeBackgroundOnDemand {
		t.Fatalf("empty mode should default to %q, got %q (err %v)", ModeBackgroundOnDemand, mode, err)
	}
	mode, err = NormalizeMode("  Background_On_Demand  ")
	if err != nil || mode != ModeBackgroundOnDemand {
		t.Fatalf("supported mode should normalize cleanly, got %q (err %v)", mode, err)
	}
	if _, err := NormalizeMode("turbo"); err == nil {
		t.Fatal("unsupported mode must be rejected")
	}
}

func TestNewServiceModeFallback(t *testing.T) {
	service := NewService(Options{Enabled: true, Mode: ModeBackgroundOnDemand})
	if service.Mode() != ModeBackgroundOnDemand {
		t.Fatalf("expected supported mode to be kept, got %q", service.Mode())
	}
	service = NewService(Options{Enabled: true})
	if service.Mode() != ModeBackgroundOnDemand {
		t.Fatalf("expected empty mode to default, got %q", service.Mode())
	}
}

// analyzeWithDefaultConfig runs the production analyzer with the default
// configuration.
func analyzeWithDefaultConfig(input string) analysis.Result {
	return analysis.NewAnalyzerWithBrandStore(config.DefaultAnalysisConfig(), nil).Analyze(input)
}
