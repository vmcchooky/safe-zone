package agent

import (
	"context"
	"testing"
	"time"

	"safe-zone/internal/cache"
	"safe-zone/internal/feed"
	"safe-zone/internal/risk"
	"safe-zone/internal/store"
)

var (
	_ ProposalWriter  = (*store.DB)(nil)
	_ OverrideWriter  = (*store.DB)(nil)
	_ WhitelistWriter = (*store.DB)(nil)
	_ FeedWriter      = (*cache.Redis)(nil)
)

func TestAuditTaskDefaultHasProposalCapabilityOnly(t *testing.T) {
	db := newTestStore(t)
	task := NewAuditTask(db, nil, nil, AuditConfig{})
	if task.proposals == nil {
		t.Fatal("expected ProposalWriter by default")
	}
	if task.overrides != nil {
		t.Fatal("OverrideWriter must be absent when AutoEnforce is off")
	}
	enforced := NewAuditTask(db, nil, nil, AuditConfig{AutoEnforce: true})
	if enforced.overrides == nil {
		t.Fatal("expected OverrideWriter when AutoEnforce is on")
	}
}

func TestOSINTTaskFeedWriterAbsentWhenDisabled(t *testing.T) {
	_, redisCache := newTestRedis(t)
	db := newTestStore(t)
	disabled := NewOSINTTask(db, nil, redisCache, OSINTConfig{})
	if disabled.feed != nil {
		t.Fatal("FeedWriter must be absent when OSINT is disabled")
	}
	if ok, written := disabled.promote(context.Background(), "feed-capability.test", 1); ok || written {
		t.Fatalf("disabled OSINT task must not write the feed: ok=%v written=%v", ok, written)
	}
	if err := disabled.bumpFeedRevision(context.Background(), 1); err != nil {
		t.Fatalf("disabled OSINT task bump must be a no-op: %v", err)
	}
	if _, err := redisCache.ZScore(context.Background(), testThreatKey, "feed-capability.test"); err == nil {
		t.Fatal("disabled OSINT task must not promote into the feed")
	}
	if rev, err := redisCache.GetString(context.Background(), feed.RevisionKey(testThreatKey)); err != nil || rev != "" {
		t.Fatalf("disabled OSINT task must not bump the feed revision: rev=%q err=%v", rev, err)
	}

	enabled := NewOSINTTask(db, nil, redisCache, OSINTConfig{
		Enabled: true, ThreatKey: testThreatKey, TTL: time.Hour,
	})
	if enabled.feed == nil {
		t.Fatal("expected FeedWriter when OSINT is enabled")
	}
}

func TestWhitelistTaskWriterAbsentWhenDisabled(t *testing.T) {
	db := newTestStore(t)
	wl := risk.NewWhitelist(db)
	disabled := NewWhitelistUpdateTask(db, wl, WhitelistUpdateConfig{})
	if disabled.writer != nil {
		t.Fatal("WhitelistWriter must be absent when the task is disabled")
	}
	if err := disabled.Run(context.Background()); err != nil {
		t.Fatalf("disabled whitelist task must be a no-op: %v", err)
	}
	enabled := NewWhitelistUpdateTask(db, wl, WhitelistUpdateConfig{Enabled: true})
	if enabled.writer == nil {
		t.Fatal("expected WhitelistWriter when the task is enabled")
	}
	missingStore := NewWhitelistUpdateTask(nil, wl, WhitelistUpdateConfig{Enabled: true})
	if missingStore.writer != nil {
		t.Fatal("WhitelistWriter must be absent without an enabled store")
	}
	if err := missingStore.Run(context.Background()); err == nil {
		t.Fatal("enabled whitelist task without a store must fail loudly")
	}
}
