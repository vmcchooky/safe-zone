package feed

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"safe-zone/internal/cache"

	"github.com/redis/go-redis/v9"
)

const generationPlaceholder = "_generation"

func CurrentPointerKey(feedKey string) string {
	return normalizedFeedKey(feedKey) + ":current"
}

func PreviousPointerKey(feedKey string) string {
	return normalizedFeedKey(feedKey) + ":previous"
}

func GenerationKey(feedKey string, generation int64) string {
	return normalizedFeedKey(feedKey) + ":gen:" + strconv.FormatInt(generation, 10)
}

func ResolveActiveKey(ctx context.Context, redisCache *cache.Redis, feedKey string) (string, int64, error) {
	feedKey = normalizedFeedKey(feedKey)
	if redisCache == nil || !redisCache.Enabled() {
		return feedKey, 0, cache.ErrDisabled
	}
	raw, err := redisCache.GetString(ctx, CurrentPointerKey(feedKey))
	if err != nil {
		return "", 0, err
	}
	if raw == "" {
		return feedKey, 0, nil
	}
	generation, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || generation <= 0 {
		return "", 0, fmt.Errorf("invalid feed generation pointer %q", raw)
	}
	active := GenerationKey(feedKey, generation)
	keyType, err := redisCache.Type(ctx, active)
	if err != nil {
		return "", 0, err
	}
	if keyType != "zset" {
		return "", 0, fmt.Errorf("active feed generation %s is %s, expected zset", active, keyType)
	}
	return active, generation, nil
}

func EnsureGeneration(ctx context.Context, redisCache *cache.Redis, feedKey string) (int64, error) {
	feedKey = normalizedFeedKey(feedKey)
	if redisCache == nil || !redisCache.Enabled() {
		return 0, cache.ErrDisabled
	}
	return redisCache.EnsureFeedGeneration(
		ctx,
		CurrentPointerKey(feedKey),
		feedKey,
		GenerationKey(feedKey, 1),
		RevisionKey(feedKey),
		generationPlaceholder,
	)
}

func ZAddActive(ctx context.Context, redisCache *cache.Redis, feedKey string, members ...redis.Z) (int64, error) {
	feedKey = normalizedFeedKey(feedKey)
	if redisCache == nil || !redisCache.Enabled() {
		return 0, cache.ErrDisabled
	}
	if _, err := EnsureGeneration(ctx, redisCache, feedKey); err != nil {
		return 0, err
	}
	return redisCache.ZAddActiveFeedBatch(ctx, CurrentPointerKey(feedKey), feedKey, members)
}

func ZRemRangeByScoreActive(ctx context.Context, redisCache *cache.Redis, feedKey, minScore, maxScore string) (int64, error) {
	feedKey = normalizedFeedKey(feedKey)
	if redisCache == nil || !redisCache.Enabled() {
		return 0, cache.ErrDisabled
	}
	return redisCache.ZRemRangeByScoreActiveFeed(ctx, CurrentPointerKey(feedKey), feedKey, minScore, maxScore)
}

func ZScoresActive(ctx context.Context, redisCache *cache.Redis, feedKey string, members []string) ([]float64, []bool, error) {
	feedKey = normalizedFeedKey(feedKey)
	if redisCache == nil || !redisCache.Enabled() {
		return nil, nil, cache.ErrDisabled
	}
	return redisCache.ZScoresActiveFeed(ctx, CurrentPointerKey(feedKey), feedKey, members)
}

func PublishGeneration(ctx context.Context, redisCache *cache.Redis, feedKey string, members map[string]float64) (int64, error) {
	feedKey = normalizedFeedKey(feedKey)
	if err := purgeOrphanGenerations(ctx, redisCache, feedKey); err != nil {
		return 0, err
	}
	stagingKey := fmt.Sprintf("%s:staging:%d", feedKey, time.Now().UnixNano())
	batch := make([]redis.Z, 0, len(members))
	for member, score := range members {
		batch = append(batch, redis.Z{Score: score, Member: member})
	}
	if len(batch) == 0 {
		return 0, fmt.Errorf("refusing to publish an empty feed generation")
	}
	if _, err := redisCache.ZAdd(ctx, stagingKey, batch...); err != nil {
		return 0, err
	}
	revision, err := PublishStagingGeneration(ctx, redisCache, feedKey, stagingKey)
	if err != nil {
		_ = redisCache.Delete(ctx, stagingKey)
		return 0, err
	}
	return revision, nil
}

func PublishStagingGeneration(ctx context.Context, redisCache *cache.Redis, feedKey, stagingKey string) (int64, error) {
	feedKey = normalizedFeedKey(feedKey)
	if err := purgeOrphanGenerations(ctx, redisCache, feedKey); err != nil {
		return 0, err
	}
	current, err := EnsureGeneration(ctx, redisCache, feedKey)
	if err != nil {
		return 0, err
	}
	next := current + 1
	nextKey := GenerationKey(feedKey, next)
	if err := redisCache.Rename(ctx, stagingKey, nextKey); err != nil {
		return 0, err
	}
	revision, err := redisCache.FlipFeedGeneration(
		ctx,
		RevisionKey(feedKey),
		CurrentPointerKey(feedKey),
		PreviousPointerKey(feedKey),
		feedKey,
		next,
		strconv.FormatInt(time.Now().Unix(), 10),
	)
	if err != nil {
		_ = redisCache.Delete(ctx, nextKey)
		return 0, err
	}
	if err := cleanupGenerations(ctx, redisCache, feedKey); err != nil {
		return revision, err
	}
	return revision, nil
}

func Rollback(ctx context.Context, redisCache *cache.Redis, feedKey string) error {
	feedKey = normalizedFeedKey(feedKey)
	if redisCache == nil || !redisCache.Enabled() {
		return cache.ErrDisabled
	}
	currentRaw, err := redisCache.GetString(ctx, CurrentPointerKey(feedKey))
	if err != nil {
		return err
	}
	previousRaw, err := redisCache.GetString(ctx, PreviousPointerKey(feedKey))
	if err != nil {
		return err
	}
	if previousRaw == "" {
		return fmt.Errorf("no previous feed generation for %s", feedKey)
	}
	if currentRaw == "" {
		return fmt.Errorf("no current feed generation for %s", feedKey)
	}
	if current, parseErr := strconv.ParseInt(currentRaw, 10, 64); parseErr != nil || current <= 0 {
		return fmt.Errorf("invalid feed generation pointer %q", currentRaw)
	}
	if previous, parseErr := strconv.ParseInt(previousRaw, 10, 64); parseErr != nil || previous <= 0 {
		return fmt.Errorf("invalid previous feed generation pointer %q", previousRaw)
	}
	_, err = redisCache.RollbackFeedGeneration(
		ctx,
		RevisionKey(feedKey),
		CurrentPointerKey(feedKey),
		PreviousPointerKey(feedKey),
		feedKey,
		currentRaw,
		previousRaw,
		strconv.FormatInt(time.Now().Unix(), 10),
	)
	return err
}

func purgeOrphanGenerations(ctx context.Context, redisCache *cache.Redis, feedKey string) error {
	raw, err := redisCache.GetString(ctx, CurrentPointerKey(feedKey))
	if err != nil {
		return err
	}
	if raw == "" {
		return nil
	}
	return cleanupGenerations(ctx, redisCache, feedKey)
}

func cleanupGenerations(ctx context.Context, redisCache *cache.Redis, feedKey string) error {
	_, current, err := ResolveActiveKey(ctx, redisCache, feedKey)
	if err != nil {
		return err
	}
	if current <= 0 {
		return nil
	}
	previousRaw, err := redisCache.GetString(ctx, PreviousPointerKey(feedKey))
	if err != nil {
		return err
	}
	var previous int64
	if previousRaw != "" {
		previous, err = strconv.ParseInt(previousRaw, 10, 64)
		if err != nil || previous <= 0 {
			return fmt.Errorf("invalid previous feed generation pointer %q", previousRaw)
		}
		previousType, typeErr := redisCache.Type(ctx, GenerationKey(feedKey, previous))
		if typeErr != nil {
			return typeErr
		}
		if previousType != "zset" {
			return fmt.Errorf("previous feed generation %s is %s, expected zset", GenerationKey(feedKey, previous), previousType)
		}
	}
	keys, err := redisCache.ScanKeys(ctx, escapeRedisGlob(feedKey)+":gen:*", 10000)
	if err != nil {
		return err
	}
	prefix := feedKey + ":gen:"
	for _, key := range keys {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		generation, parseErr := strconv.ParseInt(strings.TrimPrefix(key, prefix), 10, 64)
		if parseErr != nil || generation <= 0 || GenerationKey(feedKey, generation) != key {
			continue
		}
		if generation == current || generation == previous {
			continue
		}
		if err := redisCache.Delete(ctx, key); err != nil {
			return err
		}
	}
	return redisCache.Delete(ctx, feedKey)
}

func escapeRedisGlob(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`, `]`, `\]`)
	return replacer.Replace(value)
}

func PreviousGenerationIfPresent(ctx context.Context, redisCache *cache.Redis, feedKey string) (int64, error) {
	feedKey = normalizedFeedKey(feedKey)
	previous, err := redisCache.GetInt64(ctx, PreviousPointerKey(feedKey))
	if err != nil || previous <= 0 {
		return 0, err
	}
	keyType, err := redisCache.Type(ctx, GenerationKey(feedKey, previous))
	if err != nil {
		return 0, err
	}
	if keyType != "zset" {
		return 0, nil
	}
	return previous, nil
}

func ActiveKeyType(ctx context.Context, redisCache *cache.Redis, feedKey string) (string, string, error) {
	active, _, err := ResolveActiveKey(ctx, redisCache, feedKey)
	if err != nil {
		return "", "", err
	}
	keyType, err := redisCache.Type(ctx, active)
	return active, keyType, err
}
