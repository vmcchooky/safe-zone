package feed

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"safe-zone/internal/cache"
	"safe-zone/internal/netguard"
)

// policySourceURL rewrites a loopback httptest URL to a public RFC 5737
// documentation IP so the source passes the outbound policy checks, while
// the returned client still dials the real loopback listener. This keeps
// end-to-end HTTP behavior and exercises the same validation path as
// production traffic.
func policySourceURL(t *testing.T, srv *httptest.Server) (string, *http.Client) {
	t.Helper()

	serverURL := strings.TrimSuffix(srv.URL, "/")
	host := serverURL[len("http://"):]
	_, port, err := net.SplitHostPort(host)
	if err != nil {
		t.Fatalf("split httptest host: %v", err)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, dialPort, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", dialPort))
			},
		},
	}
	return "http://" + net.JoinHostPort("198.51.100.10", port), client
}

func TestOpenSourceHandlesGzipHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		writer := gzip.NewWriter(w)
		_, _ = writer.Write([]byte("bad.test\n"))
		_ = writer.Close()
	}))
	defer server.Close()

	sourceURL, client := policySourceURL(t, server)
	reader, closeReader, err := OpenSourceWithin(context.Background(), sourceURL, client, t.TempDir(), DefaultMaxFeedBytes, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()

	domains, stats := collectParsed(t, reader)

	if stats.Valid != 1 {
		t.Fatalf("expected 1 valid domain, got %d", stats.Valid)
	}
	if len(domains) != 1 || domains[0] != "bad.test" {
		t.Fatalf("unexpected parsed domains: %#v", domains)
	}
}

func TestOpenSourceLimitsDecompressedHTTPFeed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		writer := gzip.NewWriter(w)
		_, _ = writer.Write([]byte("one.test\ntwo.test\n"))
		_ = writer.Close()
	}))
	defer server.Close()

	sourceURL, client := policySourceURL(t, server)
	reader, closeReader, err := OpenSourceWithin(context.Background(), sourceURL, client, t.TempDir(), 8, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()

	var stats ParseStats
	err = ParseEach(reader, func(string) error { return nil }, &stats)
	if err == nil || !strings.Contains(err.Error(), "maximum size") {
		t.Fatalf("expected max-size error, got %v", err)
	}
}

func TestOpenSourceRejectsPrivateHTTPFeedSource(t *testing.T) {
	// The feed layer must reject private sources even when the caller
	// supplies an unguarded client: policy enforcement cannot depend on
	// caller discipline.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("bad.test\n"))
	}))
	defer server.Close()

	_, closeReader, err := OpenSourceWithin(context.Background(), server.URL, server.Client(), t.TempDir(), DefaultMaxFeedBytes, false)
	if closeReader != nil {
		defer closeReader()
	}
	if err == nil || !strings.Contains(err.Error(), "blocked private or local address") {
		t.Fatalf("expected feed layer to reject private feed URL, got %v", err)
	}
}

func TestOpenSourceRejectsRedirectToBlockedTarget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Redirect từ source "hợp lệ" sang đích bị cấm (CGNAT): phải bị chặn.
		http.Redirect(w, r, "http://100.64.0.1/hosts.txt", http.StatusFound)
	}))
	defer server.Close()

	sourceURL, client := policySourceURL(t, server)
	_, closeReader, err := OpenSourceWithin(context.Background(), sourceURL, client, t.TempDir(), DefaultMaxFeedBytes, false)
	if closeReader != nil {
		defer closeReader()
	}
	if err == nil {
		t.Fatal("expected redirect to blocked target to fail")
	}
	if !errors.Is(err, netguard.ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress, got %v", err)
	}
}

func TestOpenSourceFollowsRedirectToAllowedTarget(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&requests, 1) == 1 {
			// Redirect hop trỏ về chính endpoint public-mapped (r.Host là
			// 198.51.100.10:port) — hợp lệ theo policy nên phải được theo.
			http.Redirect(w, r, "http://"+r.Host+"/hosts.txt", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("bad.test\n"))
	}))
	defer server.Close()

	sourceURL, client := policySourceURL(t, server)
	reader, closeReader, err := OpenSourceWithin(context.Background(), sourceURL, client, t.TempDir(), DefaultMaxFeedBytes, false)
	if err != nil {
		t.Fatalf("expected valid redirect to be followed, got %v", err)
	}
	defer closeReader()

	domains, _ := collectParsed(t, reader)
	if len(domains) != 1 || domains[0] != "bad.test" {
		t.Fatalf("expected 1 valid domain after redirect, got %#v", domains)
	}
	if atomic.LoadInt32(&requests) != 2 {
		t.Fatalf("expected 2 requests (initial + redirect), got %d", requests)
	}
}

func TestSyncDryRunWithGzipFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt.gz")
	writeGzipFile(t, path, "# comment\nbad.test\nbad.test\nhttps://evil.test/path\n")

	report, err := Sync(context.Background(), SyncOptions{
		Source:   path,
		FileRoot: dir,
		DryRun:   true,
		Timeout:  time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	if report.Stats.Valid != 2 {
		t.Fatalf("expected 2 valid domains, got %d", report.Stats.Valid)
	}
	if report.Stats.Duplicates != 1 {
		t.Fatalf("expected 1 duplicate, got %d", report.Stats.Duplicates)
	}
	if report.Written != 0 {
		t.Fatalf("expected dry-run to write 0 domains, got %d", report.Written)
	}
	if report.RedisAddr != "" {
		t.Fatalf("expected empty redis addr in dry-run, got %q", report.RedisAddr)
	}
}

func TestSyncAdmissionShadowReportsWithoutFiltering(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("https://single.test/login\nhttps://repeated.test/a\nhttps://repeated.test/b\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := Sync(context.Background(), SyncOptions{
		Source:        path,
		FileRoot:      dir,
		DryRun:        true,
		AdmissionMode: AdmissionShadow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Admission == nil || report.Admission.AuthoritativeHosts != 1 || report.Admission.ContextualHosts != 1 {
		t.Fatalf("unexpected admission report: %#v", report.Admission)
	}
	if report.Stats.Valid != 2 {
		t.Fatalf("expected legacy-valid count 2, got %d", report.Stats.Valid)
	}
}

func TestSyncRejectsAdmissionFilterOutsideDryRun(t *testing.T) {
	_, err := Sync(context.Background(), SyncOptions{
		Source:        "unused.test",
		AdmissionMode: AdmissionFilter,
	})
	if err == nil || !strings.Contains(err.Error(), "evaluation-only") {
		t.Fatalf("expected evaluation-only admission error, got %v", err)
	}
}

func TestSyncAdmissionShadowWritesLegacyMembership(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("https://single.test/login\nhttps://repeated.test/a\nhttps://repeated.test/b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Sync(context.Background(), SyncOptions{
		Source:        path,
		FileRoot:      dir,
		RedisAddr:     server.Addr(),
		Key:           DefaultThreatFeedKey,
		AdmissionMode: AdmissionShadow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Written != 2 {
		t.Fatalf("expected both legacy hosts written in shadow mode, got %d", report.Written)
	}
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() { _ = redisCache.Close() }()
	for _, domain := range []string{"single.test", "repeated.test"} {
		if _, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), domain); err != nil {
			t.Fatalf("expected %s in shadow membership: %v", domain, err)
		}
	}
}

func TestSyncWritesToRedis(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("bad.test\nhttps://evil.test/path\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := Sync(context.Background(), SyncOptions{
		Source:        path,
		FileRoot:      dir,
		RedisAddr:     server.Addr(),
		RedisPassword: "",
		RedisDB:       0,
		Key:           DefaultThreatFeedKey,
		Replace:       true,
		Timeout:       time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	if report.Written != 2 {
		t.Fatalf("expected 2 written domains, got %d", report.Written)
	}

	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() {
		if err := redisCache.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	if score, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), "bad.test"); err != nil || score == 0 {
		t.Fatalf("expected bad.test in redis feed set with score, score=%v err=%v", score, err)
	}
	if score, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), "evil.test"); err != nil || score == 0 {
		t.Fatalf("expected evil.test in redis feed set with score, score=%v err=%v", score, err)
	}
	revision, err := redisCache.GetInt64(context.Background(), RevisionKey(DefaultThreatFeedKey))
	if err != nil {
		t.Fatal(err)
	}
	if revision != 1 {
		t.Fatalf("expected feed revision 1, got %d", revision)
	}
	var status SourceStatus
	found, err := redisCache.GetJSON(context.Background(), StatusKey(DefaultThreatFeedKey, path), &status)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("expected source status metadata to be written")
	}
	if status.Status != "ok" {
		t.Fatalf("expected source status ok, got %s", status.Status)
	}
	if status.LastSuccessAt == "" {
		t.Fatal("expected last success timestamp")
	}
	if status.FeedRevision != 1 {
		t.Fatalf("expected source revision 1, got %d", status.FeedRevision)
	}
}

// Regression: an additive sync that writes nothing new (every member
// already present) but deletes expired members changed the live feed
// without bumping the revision, so analysis-cache entries stamped with
// the old revision kept serving verdicts for the deleted members until
// their TTL. Cleanup-only changes must invalidate too.
func TestSyncBumpsRevisionWhenOnlyExpiredCleanupRemoves(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	ctx := context.Background()
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() { _ = redisCache.Close() }()

	future := float64(time.Now().Add(24 * time.Hour).Unix())
	if _, err := redisCache.ZAdd(ctx, DefaultThreatFeedKey,
		redis.Z{Score: future, Member: "keep.test"},
		redis.Z{Score: 1, Member: "expired.test"},
	); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("keep.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := Sync(ctx, SyncOptions{
		Source:        path,
		FileRoot:      dir,
		RedisAddr:     server.Addr(),
		RedisPassword: "",
		RedisDB:       0,
		Key:           DefaultThreatFeedKey,
		Replace:       false,
		Timeout:       time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Written != 0 {
		t.Fatalf("expected 0 newly written domains (member already live), got %d", report.Written)
	}
	if _, err := redisCache.ZScore(ctx, mustActiveFeedKey(t, redisCache), "expired.test"); err == nil {
		t.Fatal("expired member should have been cleaned up")
	}
	if !report.CacheInvalidated || report.FeedRevision != 2 {
		t.Fatalf("cleanup-only sync must bump the revision: invalidated=%v revision=%d, want true/2",
			report.CacheInvalidated, report.FeedRevision)
	}
}

// Security guard (F1): a replace sync that parses zero valid domains
// (HTTP 200 with garbage/captive-portal/empty body) must fail WITHOUT
// deleting the live feed generation.
func TestReplaceSyncWithZeroValidPreservesLiveFeed(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	ctx := context.Background()
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() {
		if err := redisCache.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	liveScore := float64(time.Now().Add(time.Hour).Unix())
	if _, err := redisCache.ZAdd(ctx, DefaultThreatFeedKey, redis.Z{Score: liveScore, Member: "keep.test"}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("!!! not a domain !!!\n\n   \n<captive>portal</captive>\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = Sync(ctx, SyncOptions{
		Source:    path,
		FileRoot:  dir,
		RedisAddr: server.Addr(),
		Key:       DefaultThreatFeedKey,
		Replace:   true,
		Timeout:   time.Second,
	})
	if err == nil {
		t.Fatal("expected replace sync with zero valid domains to fail")
	}

	if score, serr := redisCache.ZScore(ctx, DefaultThreatFeedKey, "keep.test"); serr != nil || score != liveScore {
		t.Fatalf("live feed member lost or rescored: score=%v err=%v", score, serr)
	}
	if rev, rerr := redisCache.GetInt64(ctx, RevisionKey(DefaultThreatFeedKey)); rerr == nil && rev != 0 {
		t.Fatalf("feed revision must not bump on refused replace, got %d", rev)
	}
	for _, key := range server.Keys() {
		if strings.Contains(key, "staging:") {
			t.Fatalf("refused replace leaked staging key %q", key)
		}
	}
}

// Security gate (F2): plain-HTTP sources are refused by default before
// any network or parsing happens — proven by an unroutable host with a
// live Redis behind it: refusal must be the fast gate error, not a
// dial timeout and not a write.
func TestSyncRejectsPlainHTTPByDefault(t *testing.T) {
	redisServer, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer redisServer.Close()

	_, err = Sync(context.Background(), SyncOptions{
		Source:    "http://198.51.100.10/feed.txt",
		RedisAddr: redisServer.Addr(),
		Key:       DefaultThreatFeedKey,
		Timeout:   5 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "plain-HTTP") {
		t.Fatalf("expected plain-HTTP refusal, got %v", err)
	}
	if n := len(redisServer.Keys()); n != 0 {
		t.Fatalf("refused sync must write nothing, keys=%v", redisServer.Keys())
	}
}

func TestSyncAllowsPlainHTTPWithExplicitOptIn(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("bad.test\n"))
	}))
	defer server.Close()
	sourceURL, client := policySourceURL(t, server)

	redisServer, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer redisServer.Close()

	report, err := Sync(context.Background(), SyncOptions{
		Source:            sourceURL,
		Client:            client,
		RedisAddr:         redisServer.Addr(),
		Key:               DefaultThreatFeedKey,
		AllowInsecureHTTP: true,
		Timeout:           5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Written != 1 {
		t.Fatalf("expected 1 written domain, got %d", report.Written)
	}
}

// tlsPolicyClient dials the real loopback listener while presenting a
// public TEST-NET address to the outbound policy, mirroring
// policySourceURL for TLS servers (self-signed → skip verify, test only).
func tlsPolicyClient(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // #nosec G402 -- test local với cert tự ký
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, dialPort, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", dialPort))
			},
		},
	}
}

func tlsPolicySourceURL(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatalf("split httptest TLS host: %v", err)
	}
	return "https://" + net.JoinHostPort("198.51.100.10", port)
}

// Security (F2 redirect): an https source must never downgrade to a plain
// http hop, even though the initial string passed the Sync gate.
func TestOpenSourceBlocksHTTPSDowngrade(t *testing.T) {
	payload := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("evil.test\n"))
	}))
	defer payload.Close()
	_, payloadPort, err := net.SplitHostPort(strings.TrimPrefix(payload.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+net.JoinHostPort("198.51.100.10", payloadPort)+"/feed.txt", http.StatusFound)
	}))
	defer redirector.Close()

	_, _, err = OpenSourceWithin(context.Background(), tlsPolicySourceURL(t, redirector), tlsPolicyClient(t), t.TempDir(), DefaultMaxFeedBytes, false)
	if err == nil || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("expected blocked https->http downgrade, got %v", err)
	}
}

func TestOpenSourceAllowsHTTPStoHTTPSRedirect(t *testing.T) {
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("good.test\n"))
	}))
	defer target.Close()
	_, targetPort, err := net.SplitHostPort(strings.TrimPrefix(target.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+net.JoinHostPort("198.51.100.10", targetPort)+"/feed.txt", http.StatusFound)
	}))
	defer redirector.Close()

	reader, closeReader, err := OpenSourceWithin(context.Background(), tlsPolicySourceURL(t, redirector), tlsPolicyClient(t), t.TempDir(), DefaultMaxFeedBytes, false)
	if err != nil {
		t.Fatal(err)
	}
	defer closeReader()
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "good.test") {
		t.Fatalf("expected upstream body, got %q", body)
	}
}

func TestParseOpenPhishCommunityFeed(t *testing.T) {
	domains, stats := collectParsed(t, bytes.NewBufferString("https://a.example/login https://b.example/pay http://a.example/retry"))

	if stats.Valid != 2 {
		t.Fatalf("expected 2 valid domains, got %d", stats.Valid)
	}
	if stats.Duplicates != 1 {
		t.Fatalf("expected 1 duplicate domain, got %d", stats.Duplicates)
	}
	if len(domains) != 2 {
		t.Fatalf("expected 2 normalized domains, got %d", len(domains))
	}
}

func TestReadStatusSummaryMarksStale(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() {
		if err := redisCache.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	source := "https://example.test/feed.txt"
	status := SourceStatus{
		Source:        source,
		SourceID:      "abc123",
		FeedKey:       DefaultThreatFeedKey,
		Status:        "ok",
		LastAttemptAt: time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339Nano),
		LastSuccessAt: time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339Nano),
	}
	if err := redisCache.SetJSON(context.Background(), StatusKey(DefaultThreatFeedKey, source), status, 0); err != nil {
		t.Fatal(err)
	}
	if err := redisCache.SetString(context.Background(), RevisionKey(DefaultThreatFeedKey), "3", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(context.Background(), DefaultThreatFeedKey, redis.Z{
		Score:  float64(time.Now().Add(time.Hour).Unix()),
		Member: "active.test",
	}); err != nil {
		t.Fatal(err)
	}

	summary := ReadStatusSummary(context.Background(), redisCache, DefaultThreatFeedKey, ProductionFreePreset, []string{source}, 24*time.Hour)
	if summary.Status != "stale" {
		t.Fatalf("expected stale summary status, got %s", summary.Status)
	}
	if !summary.Stale {
		t.Fatal("expected summary stale flag")
	}
	if summary.Revision != 3 {
		t.Fatalf("expected revision 3, got %d", summary.Revision)
	}
	if summary.ActiveEntries != 1 {
		t.Fatalf("expected one active feed entry, got %d", summary.ActiveEntries)
	}
	if len(summary.Sources) != 1 || !summary.Sources[0].Stale {
		t.Fatalf("expected one stale source, got %#v", summary.Sources)
	}
}

func TestReadStatusSummaryDetectsMissingFeedAfterSuccessfulSync(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() {
		if err := redisCache.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	source := "https://example.test/feed.txt"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	status := SourceStatus{
		Source:        source,
		SourceID:      "abc123",
		FeedKey:       DefaultThreatFeedKey,
		Status:        "ok",
		LastAttemptAt: now,
		LastSuccessAt: now,
	}
	if err := redisCache.SetJSON(context.Background(), StatusKey(DefaultThreatFeedKey, source), status, 0); err != nil {
		t.Fatal(err)
	}
	if err := redisCache.SetString(context.Background(), RevisionKey(DefaultThreatFeedKey), "3", 0); err != nil {
		t.Fatal(err)
	}

	summary := ReadStatusSummary(context.Background(), redisCache, DefaultThreatFeedKey, ProductionFreePreset, []string{source}, 24*time.Hour)
	if summary.Status != "missing" {
		t.Fatalf("expected missing summary status, got %s", summary.Status)
	}
	if !summary.Stale {
		t.Fatal("expected a missing feed to be marked stale")
	}
	if summary.ActiveEntries != 0 {
		t.Fatalf("expected zero active entries, got %d", summary.ActiveEntries)
	}
	if !strings.Contains(summary.Error, "no active entries") {
		t.Fatalf("expected actionable missing-feed error, got %q", summary.Error)
	}
}

func TestResolveProductionVNPreset(t *testing.T) {
	sources, err := ResolveSources("", ProductionVNPreset)
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 4 {
		t.Fatalf("expected 4 production-vn sources, got %d", len(sources))
	}
	joined := strings.Join(sources, "\n")
	if !strings.Contains(joined, "phishdestroy/destroylist") {
		t.Fatal("expected production-vn preset to include PhishDestroy")
	}
	if !strings.Contains(joined, "Phishing-Database/Phishing.Database") {
		t.Fatal("expected production-vn preset to include Phishing.Database")
	}
	assertNoRetiredURLHausFeed(t, joined)
}

// TestProductionPresetsDoNotUseRetiredURLHausFeed pins the replacement for the
// anonymous URLhaus downloads: every /downloads/ path returns HTTP 410, so a
// preset that still points there leaves the feed stale on a fresh deploy.
func TestProductionPresetsDoNotUseRetiredURLHausFeed(t *testing.T) {
	for _, preset := range []string{ProductionFreePreset, ProductionVNPreset} {
		sources, err := ResolveSources("", preset)
		if err != nil {
			t.Fatalf("%s: %v", preset, err)
		}
		if len(sources) < 2 {
			t.Fatalf("%s: expected at least two sources, got %d", preset, len(sources))
		}
		assertNoRetiredURLHausFeed(t, strings.Join(sources, "\n"))
	}
}

func assertNoRetiredURLHausFeed(t *testing.T, sources string) {
	t.Helper()
	if strings.Contains(sources, "urlhaus.abuse.ch/downloads/") {
		t.Fatal("preset still references the retired anonymous URLhaus downloads")
	}
	if !strings.Contains(sources, "phishing-filter-domains.txt") {
		t.Fatal("expected preset to include the phishing-filter domain feed")
	}
}

func writeGzipFile(t *testing.T, path string, content string) {
	t.Helper()

	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// collectParsed drains a feed through the production ParseEach pipeline and
// returns every accepted domain with its stats.
func collectParsed(t *testing.T, reader io.Reader) ([]string, ParseStats) {
	t.Helper()
	var (
		domains []string
		stats   ParseStats
	)
	err := ParseEach(reader, func(domain string) error {
		domains = append(domains, domain)
		return nil
	}, &stats)
	if err != nil {
		t.Fatal(err)
	}
	return domains, stats
}

func TestReplaceDropFloorIsShadowOnly(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	t.Cleanup(func() { _ = redisCache.Close() })
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	for _, member := range []string{"a.test", "b.test", "c.test", "d.test"} {
		if _, err := redisCache.ZAdd(ctx, DefaultThreatFeedKey, redis.Z{Score: live, Member: member}); err != nil {
			t.Fatal(err)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("only.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Sync(ctx, SyncOptions{
		Source:    path,
		FileRoot:  dir,
		RedisAddr: server.Addr(),
		Key:       DefaultThreatFeedKey,
		Replace:   true,
		Timeout:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.DropFloor {
		t.Fatalf("expected shadow drop-floor flag, report=%+v", report)
	}
	if _, err := redisCache.ZScore(ctx, mustActiveFeedKey(t, redisCache), "only.test"); err != nil {
		t.Fatalf("shadow drop floor must not refuse replace: %v", err)
	}
}

func TestSyncRecordsSourceChecksum(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	t.Cleanup(func() { _ = redisCache.Close() })
	ctx := context.Background()

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("one.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := Sync(ctx, SyncOptions{
		Source:    path,
		FileRoot:  dir,
		RedisAddr: server.Addr(),
		Key:       DefaultThreatFeedKey,
		Timeout:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if first.Checksum == "" {
		t.Fatal("expected source checksum")
	}
	if err := os.WriteFile(path, []byte("two.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second, err := Sync(ctx, SyncOptions{
		Source:    path,
		FileRoot:  dir,
		RedisAddr: server.Addr(),
		Key:       DefaultThreatFeedKey,
		Timeout:   time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Checksum == "" || second.Checksum == first.Checksum || !second.ChecksumChanged {
		t.Fatalf("checksum change not recorded: first=%q second=%q changed=%v", first.Checksum, second.Checksum, second.ChecksumChanged)
	}
}
