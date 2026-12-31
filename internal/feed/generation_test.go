package feed

import (
	"context"
	"testing"
	"time"

	"safe-zone/internal/cache"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newGenerationRedis(t *testing.T) (*miniredis.Miniredis, *cache.Redis) {
	t.Helper()
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	redisCache := cache.NewRedis(server.Addr(), "", 0)
	t.Cleanup(func() { _ = redisCache.Close() })
	return server, redisCache
}

func mustSet(t *testing.T, server *miniredis.Miniredis, key, value string) {
	t.Helper()
	if err := server.Set(key, value); err != nil {
		t.Fatal(err)
	}
}

func mustActiveFeedKey(t *testing.T, redisCache *cache.Redis) string {
	t.Helper()
	key, _, err := ResolveActiveKey(context.Background(), redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestResolveActiveKeyFallsBackToLegacy(t *testing.T) {
	_, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := redisCache.ZAdd(ctx, DefaultThreatFeedKey, redis.Z{Score: live, Member: "legacy.test"}); err != nil {
		t.Fatal(err)
	}

	key, gen, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if key != DefaultThreatFeedKey || gen != 0 {
		t.Fatalf("legacy resolve = %q gen=%d, want %q gen=0", key, gen, DefaultThreatFeedKey)
	}
}

func TestEnsureGenerationAdoptsLegacyZSet(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := redisCache.ZAdd(ctx, DefaultThreatFeedKey, redis.Z{Score: live, Member: "legacy.test"}); err != nil {
		t.Fatal(err)
	}

	gen, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if gen != 1 {
		t.Fatalf("adopted generation = %d, want 1", gen)
	}
	if server.Exists(DefaultThreatFeedKey) {
		t.Fatal("legacy logical key must not remain a ZSET after adoption")
	}
	active, activeGen, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if active != GenerationKey(DefaultThreatFeedKey, 1) || activeGen != 1 {
		t.Fatalf("active = %q gen=%d", active, activeGen)
	}
	if _, err := redisCache.ZScore(ctx, active, "legacy.test"); err != nil {
		t.Fatalf("adopted member missing: %v", err)
	}
	rev, err := redisCache.GetInt64(ctx, RevisionKey(DefaultThreatFeedKey))
	if err != nil {
		t.Fatal(err)
	}
	if rev != 1 {
		t.Fatalf("adoption must bump revision, got %d", rev)
	}
}

func TestPublishGenerationKeepsPreviousAndCleansOlder(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())

	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "gen1.test"}); err != nil {
		t.Fatal(err)
	}

	rev, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"gen2.test": live})
	if err != nil {
		t.Fatal(err)
	}
	if rev < 1 {
		t.Fatalf("publish revision = %d", rev)
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 1), "gen1.test"); err != nil {
		t.Fatalf("previous generation must be retained: %v", err)
	}
	active, gen, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if gen != 2 {
		t.Fatalf("current generation = %d, want 2", gen)
	}
	if _, err := redisCache.ZScore(ctx, active, "gen2.test"); err != nil {
		t.Fatalf("new generation missing member: %v", err)
	}

	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"gen3.test": live}); err != nil {
		t.Fatal(err)
	}
	if server.Exists(GenerationKey(DefaultThreatFeedKey, 1)) {
		t.Fatal("generation older than previous must be deleted")
	}
	if !server.Exists(GenerationKey(DefaultThreatFeedKey, 2)) {
		t.Fatal("previous generation 2 must be retained")
	}
}

func TestRollbackRestoresPreviousMembershipAndBumpsRevision(t *testing.T) {
	_, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())

	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "old.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"new.test": live}); err != nil {
		t.Fatal(err)
	}
	before, err := redisCache.GetInt64(ctx, RevisionKey(DefaultThreatFeedKey))
	if err != nil {
		t.Fatal(err)
	}

	if err := Rollback(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	active, gen, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if gen != 1 {
		t.Fatalf("after rollback generation = %d, want 1", gen)
	}
	if _, err := redisCache.ZScore(ctx, active, "old.test"); err != nil {
		t.Fatalf("rollback lost previous membership: %v", err)
	}
	if _, err := redisCache.ZScore(ctx, active, "new.test"); err == nil {
		t.Fatal("rollback left new-generation member on the live key")
	}
	after, err := redisCache.GetInt64(ctx, RevisionKey(DefaultThreatFeedKey))
	if err != nil {
		t.Fatal(err)
	}
	if after <= before {
		t.Fatalf("rollback must bump revision: before=%d after=%d", before, after)
	}
}

func TestRollbackRefusesMissingOrEmptyPrevious(t *testing.T) {
	_, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	if err := Rollback(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected rollback without previous generation to fail")
	}

	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "live.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"next.test": live}); err != nil {
		t.Fatal(err)
	}
	expired := float64(time.Now().Add(-time.Hour).Unix())
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: expired, Member: "live.test"}); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected rollback onto a generation with zero live members to fail")
	}
	_, gen, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if gen != 2 {
		t.Fatalf("refused rollback moved current generation to %d", gen)
	}
}

func TestResolvedZAddWritesActiveGeneration(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := redisCache.ZAdd(ctx, DefaultThreatFeedKey, redis.Z{Score: live, Member: "legacy.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ZAddActive(ctx, redisCache, DefaultThreatFeedKey, redis.Z{Score: live, Member: "promoted.test"}); err != nil {
		t.Fatal(err)
	}
	if server.Exists(DefaultThreatFeedKey) {
		t.Fatal("resolved write must not recreate the legacy logical ZSET")
	}
	active, _, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZScore(ctx, active, "promoted.test"); err != nil {
		t.Fatalf("promoted member missing from active generation: %v", err)
	}
	if _, err := redisCache.ZScore(ctx, active, "legacy.test"); err != nil {
		t.Fatalf("adopted member missing after resolved write: %v", err)
	}
}

func TestZScoresActiveSurvivesDoubleFlipAndCleanup(t *testing.T) {
	_, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())

	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "keep.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"keep.test": live, "gen2.test": live}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"keep.test": live, "gen3.test": live}); err != nil {
		t.Fatal(err)
	}

	scores, ok, err := ZScoresActive(ctx, redisCache, DefaultThreatFeedKey, []string{"keep.test", "gen2.test"})
	if err != nil {
		t.Fatal(err)
	}
	if !ok[0] || scores[0] < live-1 {
		t.Fatalf("listed domain must still match after two flips, scores=%v ok=%v", scores, ok)
	}
	if ok[1] {
		t.Fatal("retired generation member must not match after cleanup")
	}
}

func TestZScoresActiveLegacyMode(t *testing.T) {
	_, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := redisCache.ZAdd(ctx, DefaultThreatFeedKey, redis.Z{Score: live, Member: "legacy.test"}); err != nil {
		t.Fatal(err)
	}
	scores, ok, err := ZScoresActive(ctx, redisCache, DefaultThreatFeedKey, []string{"legacy.test", "missing.test"})
	if err != nil {
		t.Fatal(err)
	}
	if !ok[0] || ok[1] || scores[0] < live-1 {
		t.Fatalf("legacy scores=%v ok=%v", scores, ok)
	}
}

func TestResolveActiveKeyRejectsCorruptPointer(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	mustSet(t, server, CurrentPointerKey(DefaultThreatFeedKey), "nope")
	if _, _, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected invalid pointer to fail")
	}
	mustSet(t, server, CurrentPointerKey(DefaultThreatFeedKey), "0")
	if _, _, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected non-positive pointer to fail")
	}
	mustSet(t, server, CurrentPointerKey(DefaultThreatFeedKey), "3")
	if _, _, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected missing generation target to fail")
	}
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected EnsureGeneration to fail when current target is missing")
	}
}

func TestCleanupIgnoresGlobCharactersAndRemovesStrayLegacyKey(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	feedKey := "safe-zone:threat:feed*"
	live := float64(time.Now().Add(time.Hour).Unix())

	if _, err := EnsureGeneration(ctx, redisCache, feedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(feedKey, 1), redis.Z{Score: live, Member: "one.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, feedKey, map[string]float64{"two.test": live}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, feedKey, map[string]float64{"three.test": live}); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, feedKey, redis.Z{Score: live, Member: "stray.test"}); err != nil {
		t.Fatal(err)
	}
	if err := cleanupGenerations(ctx, redisCache, feedKey); err != nil {
		t.Fatal(err)
	}
	if server.Exists(GenerationKey(feedKey, 1)) {
		t.Fatal("retired generation must be deleted for glob-bearing keys")
	}
	if !server.Exists(GenerationKey(feedKey, 2)) || !server.Exists(GenerationKey(feedKey, 3)) {
		t.Fatal("current and previous generations must be retained")
	}
	if server.Exists(feedKey) {
		t.Fatal("stray legacy key must be removed after adoption")
	}
	scores, ok, err := ZScoresActive(ctx, redisCache, feedKey, []string{"three.test", "stray.test"})
	if err != nil {
		t.Fatal(err)
	}
	if !ok[0] || ok[1] {
		t.Fatalf("reader must use active generation, scores=%v ok=%v", scores, ok)
	}
}

func TestPublishFailureBeforeFlipPreservesLiveGeneration(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "live.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishStagingGeneration(ctx, redisCache, DefaultThreatFeedKey, DefaultThreatFeedKey+":missing-staging"); err == nil {
		t.Fatal("expected publish of a missing staging key to fail")
	}
	_, gen, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if gen != 1 {
		t.Fatalf("failed publish moved generation to %d", gen)
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 1), "live.test"); err != nil {
		t.Fatalf("live generation lost member: %v", err)
	}
	if server.Exists(DefaultThreatFeedKey + ":missing-staging") {
		t.Fatal("missing staging key should stay absent")
	}
}

func TestStatusOmitsPreviousGenerationWhenTargetMissing(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	mustSet(t, server, PreviousPointerKey(DefaultThreatFeedKey), "9")
	summary := ReadStatusSummary(ctx, redisCache, DefaultThreatFeedKey, "", []string{"https://example.test/feed"}, time.Hour)
	if summary.PreviousGeneration != 0 {
		t.Fatalf("previous_generation = %d, want omitted/zero when target is missing", summary.PreviousGeneration)
	}
}

func TestResolvedWriteAfterFlipLandsOnActiveGeneration(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "old.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"new.test": live}); err != nil {
		t.Fatal(err)
	}
	if _, err := ZAddActive(ctx, redisCache, DefaultThreatFeedKey, redis.Z{Score: live, Member: "promoted.test"}); err != nil {
		t.Fatal(err)
	}
	if server.Exists(DefaultThreatFeedKey) {
		t.Fatal("resolved write must not recreate the legacy logical ZSET")
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 1), "promoted.test"); err == nil {
		t.Fatal("promotion landed in retired generation")
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 2), "promoted.test"); err != nil {
		t.Fatalf("promotion missing from active generation: %v", err)
	}
}

func TestFirstReplaceOnEmptyFeedDoesNotKeepPlaceholderPrevious(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"first.test": live}); err != nil {
		t.Fatal(err)
	}
	if server.Exists(PreviousPointerKey(DefaultThreatFeedKey)) {
		t.Fatal("placeholder-only generation must not become previous")
	}
	summary := ReadStatusSummary(ctx, redisCache, DefaultThreatFeedKey, "", []string{"https://example.test/feed"}, time.Hour)
	if summary.PreviousGeneration != 0 {
		t.Fatalf("previous_generation = %d, want 0", summary.PreviousGeneration)
	}
	if err := Rollback(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected rollback without a live previous generation to fail")
	}
}

func TestFlipRejectsCorruptCurrentPointer(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "live.test"}); err != nil {
		t.Fatal(err)
	}
	mustSet(t, server, CurrentPointerKey(DefaultThreatFeedKey), "abc")
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"next.test": live}); err == nil {
		t.Fatal("expected publish with corrupt current pointer to fail")
	}
	got, err := server.Get(CurrentPointerKey(DefaultThreatFeedKey))
	if err != nil {
		t.Fatal(err)
	}
	if got != "abc" {
		t.Fatalf("corrupt pointer mutated to %q", got)
	}
}

func TestCleanupLeavesKeysUntouchedOnCorruptPointers(t *testing.T) {
	cases := []string{"0", "-3", "abc", "9223372036854775807"}
	for _, pointer := range cases {
		server, redisCache := newGenerationRedis(t)
		ctx := context.Background()
		live := float64(time.Now().Add(time.Hour).Unix())
		if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
			t.Fatal(err)
		}
		if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "live.test"}); err != nil {
			t.Fatal(err)
		}
		mustSet(t, server, CurrentPointerKey(DefaultThreatFeedKey), pointer)
		if err := cleanupGenerations(ctx, redisCache, DefaultThreatFeedKey); err == nil {
			t.Fatalf("cleanup accepted corrupt pointer %q", pointer)
		}
		if !server.Exists(GenerationKey(DefaultThreatFeedKey, 1)) {
			t.Fatalf("cleanup deleted live generation for pointer %q", pointer)
		}
	}

	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "live.test"}); err != nil {
		t.Fatal(err)
	}
	if err := redisCache.Delete(ctx, GenerationKey(DefaultThreatFeedKey, 1)); err != nil {
		t.Fatal(err)
	}
	mustSet(t, server, PreviousPointerKey(DefaultThreatFeedKey), "1")
	if err := cleanupGenerations(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("cleanup accepted missing current generation")
	}
}

func TestRollbackRejectsCorruptPointersWithoutMutation(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "old.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"new.test": live}); err != nil {
		t.Fatal(err)
	}
	mustSet(t, server, CurrentPointerKey(DefaultThreatFeedKey), "abc")
	if err := Rollback(ctx, redisCache, DefaultThreatFeedKey); err == nil {
		t.Fatal("expected corrupt current pointer rollback to fail")
	}
	current, err := server.Get(CurrentPointerKey(DefaultThreatFeedKey))
	if err != nil {
		t.Fatal(err)
	}
	previous, err := server.Get(PreviousPointerKey(DefaultThreatFeedKey))
	if err != nil {
		t.Fatal(err)
	}
	if current != "abc" || previous != "1" {
		t.Fatalf("rollback mutated pointers current=%q previous=%q", current, previous)
	}
}

func TestAdditiveFlushFollowsFlipToNewGeneration(t *testing.T) {
	server, redisCache := newGenerationRedis(t)
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())
	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "seed.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ZAddActive(ctx, redisCache, DefaultThreatFeedKey, redis.Z{Score: live, Member: "before.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"replaced.test": live}); err != nil {
		t.Fatal(err)
	}
	if _, err := ZAddActive(ctx, redisCache, DefaultThreatFeedKey, redis.Z{Score: live, Member: "after.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ZRemRangeByScoreActive(ctx, redisCache, DefaultThreatFeedKey, "-inf", "0"); err != nil {
		t.Fatal(err)
	}
	if server.Exists(DefaultThreatFeedKey) {
		t.Fatal("additive flush recreated legacy key")
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 1), "after.test"); err == nil {
		t.Fatal("post-flip flush landed in retired generation")
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 2), "after.test"); err != nil {
		t.Fatalf("post-flip flush missing from active generation: %v", err)
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 1), "before.test"); err != nil {
		t.Fatalf("previous generation lost retained member: %v", err)
	}
}
