package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"safe-zone/internal/cache"
	"safe-zone/internal/feed"
)

// Regression (algorithm audit): promote() reported failure when the
// exact-domain cache invalidation failed AFTER the feed ZAdd succeeded,
// and Run only bumped the feed revision when at least one promotion
// fully succeeded. With every promotion failing this way, the feed
// members were live but no bump was ever attempted, so cached child
// verdicts stayed stale for their full TTL. The bump must key off feed
// writes, not counted promotions. The invalidation failure is injected
// through the task's seam (miniredis SCAN never trips the scan budget).
func TestOSINTTaskBumpsFeedRevisionWhenInvalidationFailsAfterZAdd(t *testing.T) {
	_, redisCache := newTestRedis(t)
	db := newTestStore(t)
	ctx := context.Background()

	// "bank" sensitive term: ShouldLookup gates candidates on it.
	parent := "promotebank-flood.test"
	seedSuspiciousDomains(t, db, parent, 2)

	task := newOSINTTestTask(db, redisCache, &fakeEvidence{enabled: true, report: newBlockedReport()}, 48*time.Hour)
	task.invalidateCache = func(context.Context, *cache.Redis, string) error {
		return errors.New("simulated invalidation failure")
	}
	if err := task.Run(ctx); err != nil {
		t.Fatalf("run osint task: %v", err)
	}

	member, err := redisCache.ZScore(ctx, activeThreatKey(t, redisCache), parent)
	if err != nil || member == 0 {
		t.Fatalf("expected promoted feed member %q in ZSET, score=%v err=%v", parent, member, err)
	}
	rev, err := redisCache.GetString(ctx, feed.RevisionKey(testThreatKey))
	if err != nil || rev == "" {
		t.Fatalf("expected feed revision bump after ZAdd-success/invalidate-failure, got %q (err: %v)", rev, err)
	}
}
