package cache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
)

var ErrDisabled = errors.New("redis cache disabled")

// ErrCASConflict reports a compare-and-swap that lost every attempt to a
// concurrent writer. Callers treat it as a skipped write, not a failure:
// the surviving entry is fresher by construction.
var ErrCASConflict = errors.New("redis cas conflict")

type Redis struct {
	client *redis.Client
}

// RedisRuntimeStats contains the bounded subset of Redis INFO fields used by
// Safe Zone's JSON status endpoints. The presence flag distinguishes an
// explicitly unlimited maxmemory value (0) from an INFO response that omitted
// the field (for example, a restricted or test Redis implementation).
type RedisRuntimeStats struct {
	UsedMemoryBytes uint64
	MaxMemoryBytes  uint64
	MaxMemoryPolicy string
	EvictedKeys     uint64
	HasMaxMemory    bool
}

// ProtectsNonExpiringKeys reports whether Redis memory configuration protects
// keys without a TTL, such as the threat-feed ZSET. The second return value is
// false when INFO did not expose enough policy data to make that determination.
func (s RedisRuntimeStats) ProtectsNonExpiringKeys() (safe bool, known bool) {
	if !s.HasMaxMemory {
		return false, false
	}
	if s.MaxMemoryBytes == 0 {
		return true, true
	}

	switch strings.ToLower(strings.TrimSpace(s.MaxMemoryPolicy)) {
	case "noeviction", "volatile-lru", "volatile-lfu", "volatile-random", "volatile-ttl":
		return true, true
	case "allkeys-lru", "allkeys-lfu", "allkeys-random":
		return false, true
	default:
		return false, false
	}
}

func NewRedis(addr, password string, db int) *Redis {
	if addr == "" {
		return &Redis{}
	}

	poolSize := 10 * runtime.GOMAXPROCS(0)
	if poolSize < 32 {
		poolSize = 32
	}
	return &Redis{
		client: redis.NewClient(&redis.Options{
			Addr:             addr,
			Password:         password,
			DB:               db,
			DialTimeout:      500 * time.Millisecond,
			ReadTimeout:      500 * time.Millisecond,
			WriteTimeout:     500 * time.Millisecond,
			PoolSize:         poolSize,
			PipelinePoolSize: poolSize,
		}),
	}
}

func (r *Redis) Enabled() bool {
	return r != nil && r.client != nil
}

func (r *Redis) Close() error {
	if !r.Enabled() {
		return nil
	}

	return r.client.Close()
}

func (r *Redis) Ping(ctx context.Context) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	return r.client.Ping(ctx).Err()
}

// RuntimeStats reads Redis INFO without requiring CONFIG permissions. This is
// intentionally a single read so status polling remains cheap.
func (r *Redis) RuntimeStats(ctx context.Context) (RedisRuntimeStats, error) {
	if !r.Enabled() {
		return RedisRuntimeStats{}, ErrDisabled
	}

	info, err := r.client.Info(ctx).Result()
	if err != nil {
		return RedisRuntimeStats{}, err
	}
	return parseRedisRuntimeStats(info)
}

func parseRedisRuntimeStats(info string) (RedisRuntimeStats, error) {
	var stats RedisRuntimeStats
	for _, rawLine := range strings.Split(info, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "used_memory":
			parsed, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return RedisRuntimeStats{}, fmt.Errorf("parse Redis INFO used_memory: %w", err)
			}
			stats.UsedMemoryBytes = parsed
		case "maxmemory":
			parsed, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return RedisRuntimeStats{}, fmt.Errorf("parse Redis INFO maxmemory: %w", err)
			}
			stats.MaxMemoryBytes = parsed
			stats.HasMaxMemory = true
		case "maxmemory_policy":
			stats.MaxMemoryPolicy = value
		case "evicted_keys":
			parsed, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return RedisRuntimeStats{}, fmt.Errorf("parse Redis INFO evicted_keys: %w", err)
			}
			stats.EvictedKeys = parsed
		}
	}
	return stats, nil
}

// MGetStrings fetches keys in one round trip. found[i] is false when key i
// is missing; values[i] is empty then.
func (r *Redis) MGetStrings(ctx context.Context, keys ...string) ([]string, []bool, error) {
	if !r.Enabled() {
		return nil, nil, ErrDisabled
	}
	if len(keys) == 0 {
		return nil, nil, nil
	}
	values, err := r.client.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, nil, err
	}
	out := make([]string, len(keys))
	found := make([]bool, len(keys))
	for i, v := range values {
		if s, ok := v.(string); ok {
			out[i] = s
			found[i] = true
		}
	}
	return out, found, nil
}

func (r *Redis) GetJSON(ctx context.Context, key string, target any) (bool, error) {
	if !r.Enabled() {
		return false, ErrDisabled
	}

	value, err := r.client.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	if err := json.Unmarshal(value, target); err != nil {
		return false, err
	}

	return true, nil
}

func (r *Redis) SetJSON(ctx context.Context, key string, value any, ttl time.Duration) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}

	return r.client.Set(ctx, key, encoded, ttl).Err()
}

func (r *Redis) PublishJSON(ctx context.Context, channel string, value any) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}

	return r.client.Publish(ctx, channel, encoded).Err()
}

func (r *Redis) Subscribe(ctx context.Context, channel string) (<-chan string, func() error, error) {
	if !r.Enabled() {
		return nil, nil, ErrDisabled
	}

	pubsub := r.client.Subscribe(ctx, channel)
	if _, err := pubsub.Receive(ctx); err != nil {
		_ = pubsub.Close()
		return nil, nil, err
	}

	source := pubsub.Channel()
	messages := make(chan string, 100)
	done := make(chan struct{})

	var (
		closeOnce sync.Once
		closeErr  error
	)
	closeSub := func() error {
		closeOnce.Do(func() {
			close(done)
			closeErr = pubsub.Close()
		})
		return closeErr
	}

	go func() {
		defer close(messages)

		for {
			select {
			case <-done:
				return
			case msg, ok := <-source:
				if !ok {
					return
				}

				select {
				case <-done:
					return
				case messages <- msg.Payload:
				}
			}
		}
	}()

	return messages, closeSub, nil
}

func (r *Redis) GetString(ctx context.Context, key string) (string, error) {
	if !r.Enabled() {
		return "", ErrDisabled
	}

	value, err := r.client.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	return value, nil
}

func (r *Redis) SetString(ctx context.Context, key string, value string, ttl time.Duration) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	return r.client.Set(ctx, key, value, ttl).Err()
}

func (r *Redis) Increment(ctx context.Context, key string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}

	return r.client.Incr(ctx, key).Result()
}

func (r *Redis) GetInt64(ctx context.Context, key string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}

	value, err := r.GetString(ctx, key)
	if err != nil || value == "" {
		return 0, err
	}

	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, err
	}
	return parsed, nil
}

func (r *Redis) Delete(ctx context.Context, key string) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	return r.client.Del(ctx, key).Err()
}

// ErrScanIncomplete reports that the scan budget ran out before the whole
// matching keyspace was visited. A partial delete is not a success: callers
// must treat it as a failure and retry (a retry rescans from the start and
// eventually finds nothing left to delete).
var ErrScanIncomplete = errors.New("scan delete: scan budget exhausted before the keyspace was fully scanned")

// ScanDelete deletes keys matching pattern using bounded incremental SCAN
// iterations (never KEYS) and returns how many keys were deleted. Scanning
// stops after maxScan keys have been seen so a pathological keyspace cannot
// pin the caller; stopping early with a non-exhausted cursor is reported as
// ErrScanIncomplete instead of success. Reaching the cursor end exactly at
// the budget boundary is still a complete pass.
func (r *Redis) ScanDelete(ctx context.Context, pattern string, maxScan int64) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	if maxScan <= 0 {
		return 0, fmt.Errorf("scan delete: maxScan must be positive")
	}

	var deleted int64
	var scanned int64
	var cursor uint64
	for {
		keys, next, err := r.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return deleted, err
		}
		scanned += int64(len(keys))
		if len(keys) > 0 {
			n, delErr := r.client.Del(ctx, keys...).Result()
			deleted += n
			if delErr != nil {
				return deleted, delErr
			}
		}
		if scanned >= maxScan {
			if next != 0 {
				return deleted, fmt.Errorf("%w (pattern %q, scanned %d keys, %d deleted)", ErrScanIncomplete, pattern, scanned, deleted)
			}
			// The cursor ended exactly at the budget: the whole keyspace
			// matching the pattern was visited and deleted.
			return deleted, nil
		}
		cursor = next
		if cursor == 0 {
			return deleted, nil
		}
	}
}

func (r *Redis) ScanKeys(ctx context.Context, pattern string, maxScan int64) ([]string, error) {
	if !r.Enabled() {
		return nil, ErrDisabled
	}
	if maxScan <= 0 {
		return nil, fmt.Errorf("scan keys: maxScan must be positive")
	}
	var keys []string
	var scanned int64
	var cursor uint64
	for {
		batch, next, err := r.client.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return keys, err
		}
		scanned += int64(len(batch))
		keys = append(keys, batch...)
		if scanned >= maxScan {
			if next != 0 {
				return keys, fmt.Errorf("%w (pattern %q, scanned %d keys)", ErrScanIncomplete, pattern, scanned)
			}
			return keys, nil
		}
		cursor = next
		if cursor == 0 {
			return keys, nil
		}
	}
}

func (r *Redis) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if !r.Enabled() {
		return ErrDisabled
	}
	return r.client.Expire(ctx, key, ttl).Err()
}

// RenameAndIncrement atomically increments revisionKey and renames
// fromKey over toKey, returning the new revision. The increment runs
// first on purpose: if the rename then fails, the revision has still
// moved, which over-invalidates analysis caches (safe) instead of
// leaving cached verdicts stamped with the pre-swap epoch (stale).
var renameAndIncrementScript = redis.NewScript(`
local revision = redis.call('INCR', KEYS[1])
redis.call('RENAME', KEYS[2], KEYS[3])
return revision
`)

func (r *Redis) RenameAndIncrement(ctx context.Context, revisionKey, fromKey, toKey string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	return renameAndIncrementScript.Run(ctx, r.client, []string{revisionKey, fromKey, toKey}).Int64()
}

func (r *Redis) Rename(ctx context.Context, fromKey, toKey string) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	return r.client.Rename(ctx, fromKey, toKey).Err()
}

func (r *Redis) SetAdd(ctx context.Context, key string, members ...string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	if len(members) == 0 {
		return 0, nil
	}

	return r.client.SAdd(ctx, key, members).Result()
}

// Type reports the Redis type of a key ("none" when the key does not exist).
func (r *Redis) Type(ctx context.Context, key string) (string, error) {
	if !r.Enabled() {
		return "", ErrDisabled
	}

	return r.client.Type(ctx, key).Result()
}

func (r *Redis) ZAdd(ctx context.Context, key string, members ...redis.Z) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	if len(members) == 0 {
		return 0, nil
	}

	return r.client.ZAdd(ctx, key, members...).Result()
}

// casMaxAttempts bounds WATCH retries so sustained contention degrades to
// a skipped write instead of a hot loop.
const casMaxAttempts = 5

// CompareAndSwapJSON atomically replaces key when swap approves the
// current value. The read and the conditional write execute inside one
// WATCH transaction, closing the cross-process read-modify-write race
// that a separate GET+SET leaves open (PR-05/M1). It returns swapped=true
// when the write landed. A swap refusal (false, nil) and an exhausted
// conflict budget (false, ErrCASConflict) both mean "leave it": the
// surviving entry is newer or an equivalent writer won.
func (r *Redis) CompareAndSwapJSON(
	ctx context.Context,
	key string,
	swap func(current []byte, found bool) (bool, error),
	value any,
	ttl time.Duration,
) (bool, error) {
	if !r.Enabled() {
		return false, ErrDisabled
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return false, err
	}

	for attempt := 0; attempt < casMaxAttempts; attempt++ {
		swapped, conflict, err := r.casOnce(ctx, key, swap, encoded, ttl)
		if err != nil {
			return false, err
		}
		if swapped || !conflict {
			return swapped, nil
		}
	}
	return false, ErrCASConflict
}

func (r *Redis) casOnce(
	ctx context.Context,
	key string,
	swap func(current []byte, found bool) (bool, error),
	encoded []byte,
	ttl time.Duration,
) (swapped, conflict bool, err error) {
	err = r.client.Watch(ctx, func(tx *redis.Tx) error {
		raw, err := tx.Get(ctx, key).Bytes()
		if err != nil && !errors.Is(err, redis.Nil) {
			return err
		}
		approve, err := swap(raw, err == nil)
		if err != nil {
			return err
		}
		if !approve {
			return nil
		}
		_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
			pipe.Set(ctx, key, encoded, ttl)
			return nil
		})
		swapped = err == nil
		return err
	}, key)
	if errors.Is(err, redis.TxFailedErr) {
		return false, true, nil
	}
	return swapped, false, err
}

func (r *Redis) ZScore(ctx context.Context, key, member string) (float64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}

	return r.client.ZScore(ctx, key, member).Result()
}

// ZScores fetches scores for many members in a single round trip, so an
// input-controlled fan-out (parent-suffix walk) cannot multiply Redis
// round trips (PR-02/H4, OWASP input-based function interaction). ok[i] is
// false when the member is missing (redis.Nil); any other error fails the
// whole batch so callers keep fail-open semantics.
func (r *Redis) ZScores(ctx context.Context, key string, members []string) ([]float64, []bool, error) {
	if !r.Enabled() {
		return nil, nil, ErrDisabled
	}
	if len(members) == 0 {
		return nil, nil, nil
	}

	cmds := make([]*redis.FloatCmd, len(members))
	// A missing member surfaces as redis.Nil at both levels: the pipeline
	// reports the first command error, and each command keeps its own.
	// Nil here is data (absence), not failure — only non-Nil errors fail
	// the batch so callers keep fail-open semantics.
	if _, err := r.client.Pipelined(ctx, func(pipe redis.Pipeliner) error {
		for i, member := range members {
			cmds[i] = pipe.ZScore(ctx, key, member)
		}
		return nil
	}); err != nil && !errors.Is(err, redis.Nil) {
		return nil, nil, err
	}
	scores := make([]float64, len(members))
	ok := make([]bool, len(members))
	for i, cmd := range cmds {
		value, err := cmd.Result()
		if err != nil {
			if errors.Is(err, redis.Nil) {
				continue
			}
			return nil, nil, err
		}
		scores[i], ok[i] = value, true
	}
	return scores, ok, nil
}

func (r *Redis) ZCount(ctx context.Context, key, minScore, maxScore string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}

	return r.client.ZCount(ctx, key, minScore, maxScore).Result()
}

func (r *Redis) ZRemRangeByScore(ctx context.Context, key string, minScore, maxScore string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}

	return r.client.ZRemRangeByScore(ctx, key, minScore, maxScore).Result()
}

func (r *Redis) PushJSON(ctx context.Context, key string, value any, maxLen int64) error {
	return r.PushJSONWithTTL(ctx, key, value, maxLen, 0)
}

// PushJSONWithTTL is PushJSON plus TTL refresh, only after a successful push.
func (r *Redis) PushJSONWithTTL(ctx context.Context, key string, value any, maxLen int64, ttl time.Duration) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}

	pipe := r.client.TxPipeline()
	pipe.LPush(ctx, key, encoded)
	if maxLen > 0 {
		pipe.LTrim(ctx, key, 0, maxLen-1)
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return err
	}
	if ttl > 0 {
		return r.Expire(ctx, key, ttl)
	}
	return nil
}

func (r *Redis) ListJSON(ctx context.Context, key string, start, stop int64, appendItem func([]byte) error) error {
	if !r.Enabled() {
		return ErrDisabled
	}

	values, err := r.client.LRange(ctx, key, start, stop).Result()
	if err != nil {
		return err
	}

	for _, value := range values {
		if err := appendItem([]byte(value)); err != nil {
			logjson.Warn("skip malformed cached item", correlation.Fields(ctx, map[string]any{
				"key":   key,
				"error": err.Error(),
			}))
		}
	}

	return nil
}
