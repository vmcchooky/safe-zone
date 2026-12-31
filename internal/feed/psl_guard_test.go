package feed

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/alicebob/miniredis/v2"

	"safe-zone/internal/cache"
)

const pslGuardFixture = "github.io\nevil.github.io\nworkers.dev\nco.uk\nevil.com\n"

// Regression (algorithm audit): a wildcard PSL rule (*.compute-1.amazonaws.com)
// makes the PARENT of the wildcard a shared namespace root even though it
// is not itself a public suffix and is not on any hard-coded shared list.
// Admitting compute-1.amazonaws.com let the parent-walk matcher block
// every tenant host beneath it MALICIOUS/100.
func TestIsAdmissibleDomainRefusesWildcardSuffixParents(t *testing.T) {
	for _, domain := range []string{
		"compute-1.amazonaws.com",
		"ec2-1-2-3-4.compute-1.amazonaws.com",
	} {
		if IsAdmissibleDomain(domain) {
			t.Errorf("IsAdmissibleDomain(%q) = true; want refused (wildcard PSL namespace)", domain)
		}
	}
	for _, domain := range []string{"evil.com", "sub.evil.com", "example.co.uk"} {
		if !IsAdmissibleDomain(domain) {
			t.Errorf("IsAdmissibleDomain(%q) = false; want admitted", domain)
		}
	}
}

// A feed member that IS a public suffix must never become a host IOC:
// admitting github.io would block every tenant beneath it via the
// parent-walk matcher. Subdomains of shared roots stay admissible.
func TestSyncDryRunSkipsPublicSuffixMembers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte(pslGuardFixture), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := Sync(context.Background(), SyncOptions{
		Source:   path,
		FileRoot: dir,
		DryRun:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Stats.SkippedPublicSuffix != 3 {
		t.Fatalf("expected 3 public-suffix skips (github.io, workers.dev, co.uk), got %#v", report.Stats)
	}
	if report.Stats.SkippedSharedHost != 2 {
		t.Fatalf("expected 2 shared-root skips (github.io, workers.dev), got %#v", report.Stats)
	}
}

func TestSyncRefusesSelfServiceRootsButAdmitsTenants(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() { _ = redisCache.Close() }()

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	fixture := "pages.dev\nworkers.dev\nvercel.app\npaypal.pages.dev\nattacker.vercel.app\n"
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := Sync(context.Background(), SyncOptions{
		Source:    path,
		FileRoot:  dir,
		RedisAddr: server.Addr(),
		Key:       DefaultThreatFeedKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Written != 2 {
		t.Fatalf("expected two self-service tenants admitted, got %d (%#v)", report.Written, report.Stats)
	}
	if report.Stats.SkippedSharedHost != 3 {
		t.Fatalf("expected three self-service roots refused, got %d (%#v)", report.Stats.SkippedSharedHost, report.Stats)
	}
	for _, allowed := range []string{"paypal.pages.dev", "attacker.vercel.app"} {
		if _, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), allowed); err != nil {
			t.Fatalf("expected tenant %s in feed: %v", allowed, err)
		}
	}
	for _, refused := range []string{"pages.dev", "workers.dev", "vercel.app"} {
		if _, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), refused); err == nil {
			t.Fatalf("self-service root %s must not be admitted", refused)
		}
	}
}

func TestSyncWriteSkipsPublicSuffixMembers(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte(pslGuardFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Sync(context.Background(), SyncOptions{
		Source:    path,
		FileRoot:  dir,
		RedisAddr: server.Addr(),
		Key:       DefaultThreatFeedKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Written != 2 {
		t.Fatalf("expected only evil.github.io and evil.com written, got %d (%#v)", report.Written, report.Stats)
	}
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() { _ = redisCache.Close() }()
	for _, blocked := range []string{"github.io", "workers.dev", "co.uk"} {
		if _, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), blocked); err == nil {
			t.Fatalf("public suffix %s must not be admitted to the feed", blocked)
		}
	}
	for _, allowed := range []string{"evil.github.io", "evil.com"} {
		if _, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), allowed); err != nil {
			t.Fatalf("expected %s in feed: %v", allowed, err)
		}
	}
}

func TestSyncShadowAdmissionSkipsPublicSuffixMembers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	if err := os.WriteFile(path, []byte("https://evil.github.io/a\nhttps://workers.dev/b\n"), 0o600); err != nil {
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
	if report.Stats.SkippedPublicSuffix != 1 {
		t.Fatalf("expected workers.dev filtered from shadow plan, got %#v", report.Stats)
	}
}

// Multi-tenant shared serving hosts must never enter the threat feed:
// blocking them at the host level would cause collateral damage for all tenants.
func TestSyncSkipsSharedServingHosts(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "feed.txt")
	fixture := "docs.google.com\nraw.githubusercontent.com\ncdn.jsdelivr.net\ns3.amazonaws.com\nevil-real-phish.com\n"
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := Sync(context.Background(), SyncOptions{
		Source:    path,
		FileRoot:  dir,
		RedisAddr: server.Addr(),
		Key:       DefaultThreatFeedKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Written != 1 {
		t.Fatalf("expected only evil-real-phish.com written, got %d (%#v)", report.Written, report.Stats)
	}
	if report.Stats.SkippedSharedHost != 4 {
		t.Fatalf("expected 4 shared-host skips, got %d (%#v)", report.Stats.SkippedSharedHost, report.Stats)
	}

	redisCache := cache.NewRedis(server.Addr(), "", 0)
	defer func() { _ = redisCache.Close() }()
	for _, skipped := range []string{"docs.google.com", "raw.githubusercontent.com", "cdn.jsdelivr.net", "s3.amazonaws.com"} {
		if _, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), skipped); err == nil {
			t.Fatalf("shared serving host %s must not be admitted to the threat feed", skipped)
		}
	}
	if _, err := redisCache.ZScore(context.Background(), mustActiveFeedKey(t, redisCache), "evil-real-phish.com"); err != nil {
		t.Fatalf("expected evil-real-phish.com in feed: %v", err)
	}
}
