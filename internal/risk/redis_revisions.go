package risk

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"

	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
)

func (s *Service) withRedis(parent context.Context, fn func(context.Context) error) error {
	if s == nil {
		return cache.ErrDisabled
	}
	return withRedisTimeout(parent, s.redis, s.redisTimeout, fn)
}

// withRedisTimeout runs fn with a timeout-bounded context when the given
// Redis handle is usable, or reports cache.ErrDisabled otherwise. It is a
// free function (not a method) so both Service behavior and the FeedEngine
// share the single guard-and-timeout semantics instead of duplicating
// them; the two pass their own handle and timeout, both written once at
// construction and never reassigned.
func withRedisTimeout(parent context.Context, r *cache.Redis, timeout time.Duration, fn func(context.Context) error) error {
	if r == nil || !r.Enabled() {
		return cache.ErrDisabled
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	return fn(ctx)
}

// cacheFetchResult carries one pipelined read of the two revision keys
// and the analysis-cache entry.
type cacheFetchResult struct {
	feedRevision  string
	feedKnown     bool
	brandRevision string
	brandKnown    bool
	entry         analysisCacheEntry
	found         bool
}

// fetchCacheAndRevisions reads the feed/brand revision keys and the cache
// entry in one round trip. Revision semantics match currentFeedRevision
// and currentBrandRevision: a missing key is known with an empty value,
// an unreadable one is unknown (fail-closed to a cache miss).
func (s *Service) fetchCacheAndRevisions(ctx context.Context, cacheKey string) (cacheFetchResult, error) {
	if s == nil {
		return cacheFetchResult{feedKnown: true, brandKnown: true}, cache.ErrDisabled
	}
	var result cacheFetchResult
	err := s.withRedis(ctx, func(redisCtx context.Context) error {
		keys := make([]string, 0, 3)
		feedPos := -1
		if s.feedRevisionKey != "" {
			feedPos = len(keys)
			keys = append(keys, s.feedRevisionKey)
		}
		brandPos := len(keys)
		keys = append(keys, brandRevisionKey)
		entryPos := len(keys)
		keys = append(keys, cacheKey)

		values, found, err := s.redis.MGetStrings(redisCtx, keys...)
		if err != nil {
			return err
		}
		if feedPos >= 0 {
			result.feedRevision = values[feedPos]
		}
		result.feedKnown = true
		result.brandRevision = values[brandPos]
		result.brandKnown = true
		if !found[entryPos] {
			return nil
		}
		if err := json.Unmarshal([]byte(values[entryPos]), &result.entry); err != nil {
			return err
		}
		result.found = true
		return nil
	})
	return result, err
}

func (s *Service) currentFeedRevision(ctx context.Context) (string, bool) {
	if s == nil || s.feedRevisionKey == "" {
		return "", true
	}

	var revision string
	err := s.withRedis(ctx, func(redisCtx context.Context) error {
		value, err := s.redis.GetString(redisCtx, s.feedRevisionKey)
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return nil
			}
			return err
		}
		revision = value
		return nil
	})
	if err != nil {
		return "", false
	}
	return revision, true
}

func (s *Service) currentBrandRevision(ctx context.Context) (string, bool) {
	if s == nil {
		return "", true
	}
	var revision string
	err := s.withRedis(ctx, func(redisCtx context.Context) error {
		value, err := s.redis.GetString(redisCtx, brandRevisionKey)
		if err != nil {
			if errors.Is(err, redis.Nil) {
				return nil
			}
			return err
		}
		revision = value
		return nil
	})
	if err != nil {
		return "", false
	}
	return revision, true
}

// bumpBrandRevision rotates the analysis-cache brand epoch. The epoch now
// carries the durable brands sequence the write just committed, so a
// cached entry can only be served while the brand state it was evaluated
// against is still current. The wall-clock value remains the fallback
// for a store that cannot be read back: an epoch no entry was tagged with
// invalidates every entry, which is the safe direction.
func (s *Service) bumpBrandRevision(ctx context.Context) {
	if s == nil {
		return
	}
	revision := time.Now().UTC().Format(time.RFC3339Nano)
	if s.store != nil && s.store.Enabled() {
		if seq, err := s.store.GetBrandsRevision(ctx); err == nil && seq > 0 {
			revision = strconv.FormatInt(seq, 10)
		}
	}
	err := s.withRedis(ctx, func(redisCtx context.Context) error {
		return s.redis.SetString(redisCtx, brandRevisionKey, revision, 0)
	})
	if err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("brand revision cache write failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"error":   err.Error(),
		}))
	}
}
