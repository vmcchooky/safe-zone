package osint

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func publishedTestNow() time.Time {
	return time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
}

func TestExtractPublishedAtSources(t *testing.T) {
	now := publishedTestNow()
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "json-ld datePublished with offset",
			content: `<html><head><script type="application/ld+json">{"@type":"NewsArticle","datePublished":"2024-05-01T10:30:00+07:00"}</script></head></html>`,
			want:    "2024-05-01T03:30:00Z",
		},
		{
			name:    "json-ld graph traversal",
			content: `<script type="application/ld+json">{"@graph":[{"@type":"Organization"},{"@type":"Article","datePublished":"2023-01-02T00:00:00Z"}]}</script>`,
			want:    "2023-01-02T00:00:00Z",
		},
		{
			name:    "json-ld escaped slashes",
			content: `<script type="application/ld+json">{"datePublished":"2024\/05\/01"}</script>`,
			want:    "2024-05-01T00:00:00Z",
		},
		{
			name:    "json-ld type with charset",
			content: `<script type="application/ld+json; charset=utf-8">{"datePublished":"2024-05-02"}</script>`,
			want:    "2024-05-02T00:00:00Z",
		},
		{
			name:    "meta og property first",
			content: `<meta property="article:published_time" content="2024-03-04T05:06:07Z">`,
			want:    "2024-03-04T05:06:07Z",
		},
		{
			name:    "meta og property content first",
			content: `<meta content="2024-03-04T05:06:07Z" property="article:published_time">`,
			want:    "2024-03-04T05:06:07Z",
		},
		{
			name:    "meta itemprop datePublished",
			content: `<meta itemprop="datePublished" content="2024-04-05">`,
			want:    "2024-04-05T00:00:00Z",
		},
		{
			name:    "meta name pubdate with time",
			content: `<meta name="pubdate" content="2024-04-06 08:00:00">`,
			want:    "2024-04-06T08:00:00Z",
		},
		{
			name:    "meta name DC.date.issued",
			content: `<meta name="DC.date.issued" content="2024-04-07">`,
			want:    "2024-04-07T00:00:00Z",
		},
		{
			name:    "time datetime",
			content: `<time datetime="2024-04-08T09:00:00+07:00">8 April</time>`,
			want:    "2024-04-08T02:00:00Z",
		},
		{
			name:    "vietnamese dd/mm/yyyy",
			content: `<meta name="pubdate" content="13/05/2024">`,
			want:    "2024-05-13T00:00:00Z",
		},
		{
			name:    "single quoted attributes",
			content: `<meta content='2024-06-07' name='publish-date'>`,
			want:    "2024-06-07T00:00:00Z",
		},
		{
			name:    "json-ld beats meta",
			content: `<meta property="article:published_time" content="2024-01-01T00:00:00Z"><script type="application/ld+json">{"datePublished":"2024-02-02T00:00:00Z"}</script>`,
			want:    "2024-02-02T00:00:00Z",
		},
		{
			name:    "invalid higher priority falls back",
			content: `<meta property="article:published_time" content="not-a-date"><meta name="pubdate" content="2024-03-03">`,
			want:    "2024-03-03T00:00:00Z",
		},
		{
			name:    "meta beats time",
			content: `<meta property="article:published_time" content="2024-02-02T00:00:00Z"><time datetime="2024-04-04T00:00:00Z">x</time>`,
			want:    "2024-02-02T00:00:00Z",
		},
		{
			name:    "no metadata",
			content: `<html><body>hello</body></html>`,
			want:    "",
		},
		{
			name:    "future date rejected",
			content: `<meta name="pubdate" content="2099-01-01">`,
			want:    "",
		},
		{
			name:    "before 1995 rejected",
			content: `<meta name="pubdate" content="1990-01-01">`,
			want:    "",
		},
		{
			name:    "malformed json-ld ignored",
			content: `<script type="application/ld+json">{bad json</script>`,
			want:    "",
		},
		{
			name:    "non-json-ld script ignored",
			content: `<script type="text/javascript">{"datePublished":"2024-01-01"}</script>`,
			want:    "",
		},
		{
			name:    "invalid datePublished falls through to next JSON-LD node",
			content: `<script type="application/ld+json">{"@graph":[{"datePublished":"not-a-date"},{"datePublished":"2024-07-08T00:00:00Z"}]}</script>`,
			want:    "2024-07-08T00:00:00Z",
		},
		{
			name:    "oversized json-ld script is truncated and skipped",
			content: `<script type="application/ld+json">{"datePublished":"2024-05-01","padding":"` + strings.Repeat("a", maxPublishedScriptBytes+16) + `"}</script><meta name="pubdate" content="2024-09-10">`,
			want:    "2024-09-10T00:00:00Z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := extractPublishedAt(tc.content, now)
			if tc.want == "" {
				if ok {
					t.Fatalf("got %v, want no date", got)
				}
				return
			}
			if !ok {
				t.Fatalf("got no date, want %s", tc.want)
			}
			if got.UTC().Format(time.RFC3339) != tc.want {
				t.Fatalf("date = %s, want %s", got.UTC().Format(time.RFC3339), tc.want)
			}
		})
	}
}

func TestPublishedAtIsShadowOnly(t *testing.T) {
	const warning = `baohiem-online.com là website giả mạo, lừa đảo.`
	withDate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<html><head><meta property="article:published_time" content="2024-05-01T10:30:00+07:00"></head><body>`+warning+`</body></html>`)
	}))
	defer withDate.Close()
	withoutDate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<html><body>`+warning+`</body></html>`)
	}))
	defer withoutDate.Close()

	lookup := func(server *httptest.Server) Report {
		t.Helper()
		service := NewService(Options{
			Enabled:             true,
			Timeout:             time.Second,
			CacheTTL:            time.Hour,
			Sources:             []string{server.URL},
			TrustedDomains:      []string{strings.TrimPrefix(server.URL, "http://")},
			AllowPrivateSources: true,
		})
		report, err := service.Lookup(context.Background(), "baohiem-online.com", false)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}

	dated := lookup(withDate)
	plain := lookup(withoutDate)
	if len(dated.Evidence) != 1 || len(plain.Evidence) != 1 {
		t.Fatalf("evidence counts dated=%d plain=%d, want 1/1", len(dated.Evidence), len(plain.Evidence))
	}
	if dated.Evidence[0].PublishedAt != "2024-05-01T03:30:00Z" {
		t.Fatalf("published_at = %q, want 2024-05-01T03:30:00Z", dated.Evidence[0].PublishedAt)
	}
	if plain.Evidence[0].PublishedAt != "" {
		t.Fatalf("plain page must have no published_at, got %q", plain.Evidence[0].PublishedAt)
	}
	if dated.ShouldBlock != plain.ShouldBlock || !dated.ShouldBlock {
		t.Fatalf("published date changed blocking: dated=%v plain=%v", dated.ShouldBlock, plain.ShouldBlock)
	}
	if dated.Evidence[0].Confidence != plain.Evidence[0].Confidence ||
		dated.Evidence[0].SourceType != plain.Evidence[0].SourceType ||
		dated.ShouldBlock != plain.ShouldBlock {
		t.Fatalf("published date changed evidence scoring: dated=%+v plain=%+v", dated.Evidence[0], plain.Evidence[0])
	}
	if dated.Partial || plain.Partial {
		t.Fatalf("single successful source must not be partial: dated=%v plain=%v", dated.Partial, plain.Partial)
	}
}

func TestLookupStatsRecordPublishedAtAndPartial(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<html><head><meta property="article:published_time" content="2020-01-02T00:00:00Z"></head><body>stats-probe.test là website giả mạo, lừa đảo.</body></html>`)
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
	if _, err := service.Lookup(context.Background(), "stats-probe.test", false); err != nil {
		t.Fatal(err)
	}
	stats := service.Stats()
	if stats.LookupsTotal != 1 || stats.PartialReportsTotal != 0 || stats.SourcesFailedTotal != 0 ||
		stats.EvidenceTotal != 1 || stats.PublishedAtParsedTotal != 1 || stats.PublishedAtMissingTotal != 0 ||
		stats.PublishedAtOlderThan30d != 1 || stats.PublishedAtOlderThan90d != 1 || stats.PublishedAtOlderThan365d != 1 {
		t.Fatalf("unexpected stats after dated lookup: %+v", stats)
	}

	// Cache hits must not move lookup counters.
	if _, err := service.Lookup(context.Background(), "stats-probe.test", false); err != nil {
		t.Fatal(err)
	}
	if got := service.Stats(); got != stats {
		t.Fatalf("cache hit changed stats: before=%+v after=%+v", stats, got)
	}

	// Shadow counters for a partial report with a failing source.
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	partialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<html><body>partial-probe.test là website giả mạo, lừa đảo.</body></html>`)
	}))
	defer partialServer.Close()
	partialService := NewService(Options{
		Enabled:             true,
		Timeout:             time.Second,
		CacheTTL:            time.Hour,
		Sources:             []string{failing.URL, partialServer.URL},
		TrustedDomains:      []string{strings.TrimPrefix(failing.URL, "http://"), strings.TrimPrefix(partialServer.URL, "http://")},
		AllowPrivateSources: true,
	})
	report, err := partialService.Lookup(context.Background(), "partial-probe.test", false)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Partial || report.SourcesTotal != 2 || report.SourcesChecked != 2 || report.SourcesFailed != 1 {
		t.Fatalf("partial report fields = %+v", report)
	}
	stats = partialService.Stats()
	if stats.LookupsTotal != 1 || stats.PartialReportsTotal != 1 || stats.SourcesFailedTotal != 1 ||
		stats.EvidenceTotal != 1 || stats.PublishedAtParsedTotal != 0 || stats.PublishedAtMissingTotal != 1 {
		t.Fatalf("unexpected stats after partial lookup: %+v", stats)
	}
}
