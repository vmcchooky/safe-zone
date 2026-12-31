package cache

import (
	"context"
	"fmt"
	"strconv"

	"github.com/redis/go-redis/v9"
)

var ensureFeedGenerationScript = redis.NewScript(`
local function redisType(key)
  local keyType = redis.call('TYPE', key)
  if type(keyType) == 'table' then
    keyType = keyType['ok']
  end
  return keyType
end

local current = redis.call('GET', KEYS[1])
if current then
  local gen = tonumber(current)
  if (not gen) or gen < 1 or gen ~= math.floor(gen) then
    return redis.error_reply('invalid feed generation pointer')
  end
  local genKey = KEYS[2] .. ':gen:' .. current
  local genType = redisType(genKey)
  if genType ~= 'zset' then
    return redis.error_reply('active feed generation missing or wrong type')
  end
  return current
end
local keyType = redisType(KEYS[2])
if keyType == 'zset' then
  redis.call('RENAME', KEYS[2], KEYS[3])
  redis.call('SET', KEYS[1], '1')
  redis.call('INCR', KEYS[4])
  return '1'
end
if keyType == 'none' then
  redis.call('ZADD', KEYS[3], 0, ARGV[1])
  redis.call('SET', KEYS[1], '1')
  return '1'
end
return redis.error_reply('threat feed key has incompatible type')
`)

var flipFeedGenerationScript = redis.NewScript(`
local function redisType(key)
  local keyType = redis.call('TYPE', key)
  if type(keyType) == 'table' then
    keyType = keyType['ok']
  end
  return keyType
end

local nextGen = tonumber(ARGV[1])
if (not nextGen) or nextGen < 1 or nextGen ~= math.floor(nextGen) then
  return redis.error_reply('invalid next feed generation')
end
local nextKey = KEYS[4] .. ':gen:' .. ARGV[1]
if redisType(nextKey) ~= 'zset' then
  return redis.error_reply('next feed generation missing or wrong type')
end
local current = redis.call('GET', KEYS[2])
if current then
  local gen = tonumber(current)
  if (not gen) or gen < 1 or gen ~= math.floor(gen) then
    return redis.error_reply('invalid feed generation pointer')
  end
end
local revision = redis.call('INCR', KEYS[1])
if current then
  local currentKey = KEYS[4] .. ':gen:' .. current
  if redisType(currentKey) == 'zset' and redis.call('ZCOUNT', currentKey, ARGV[2], '+inf') > 0 then
    redis.call('SET', KEYS[3], current)
  else
    redis.call('DEL', KEYS[3])
  end
else
  redis.call('DEL', KEYS[3])
end
redis.call('SET', KEYS[2], ARGV[1])
return revision
`)

var rollbackFeedGenerationScript = redis.NewScript(`
local function redisType(key)
  local keyType = redis.call('TYPE', key)
  if type(keyType) == 'table' then
    keyType = keyType['ok']
  end
  return keyType
end

local current = redis.call('GET', KEYS[2]) or ''
local previous = redis.call('GET', KEYS[3])
if not previous then
  return redis.error_reply('no previous feed generation')
end
if current ~= ARGV[1] or previous ~= ARGV[2] then
  return redis.error_reply('feed generation pointers changed')
end
local previousGen = tonumber(previous)
if (not previousGen) or previousGen < 1 or previousGen ~= math.floor(previousGen) then
  return redis.error_reply('invalid previous feed generation pointer')
end
if current ~= '' then
  local currentGen = tonumber(current)
  if (not currentGen) or currentGen < 1 or currentGen ~= math.floor(currentGen) then
    return redis.error_reply('invalid feed generation pointer')
  end
end
local previousKey = KEYS[4] .. ':gen:' .. previous
if redisType(previousKey) ~= 'zset' then
  return redis.error_reply('previous feed generation missing or wrong type')
end
local live = redis.call('ZCOUNT', previousKey, ARGV[3], '+inf')
if live == 0 then
  return redis.error_reply('previous feed generation has no live members')
end
local revision = redis.call('INCR', KEYS[1])
redis.call('SET', KEYS[2], previous)
if current ~= '' then
  redis.call('SET', KEYS[3], current)
end
return revision
`)

var zaddActiveFeedScript = redis.NewScript(`
local current = redis.call('GET', KEYS[1])
local key = KEYS[2]
if current then
  local gen = tonumber(current)
  if (not gen) or gen < 1 or gen ~= math.floor(gen) then
    return redis.error_reply('invalid feed generation pointer')
  end
  key = KEYS[2] .. ':gen:' .. current
end
return redis.call('ZADD', key, ARGV[1], ARGV[2])
`)

var zaddActiveFeedBatchScript = redis.NewScript(`
local function redisType(key)
  local keyType = redis.call('TYPE', key)
  if type(keyType) == 'table' then
    keyType = keyType['ok']
  end
  return keyType
end

local current = redis.call('GET', KEYS[1])
local key = KEYS[2]
if current then
  local gen = tonumber(current)
  if (not gen) or gen < 1 or gen ~= math.floor(gen) then
    return redis.error_reply('invalid feed generation pointer')
  end
  key = KEYS[2] .. ':gen:' .. current
  if redisType(key) ~= 'zset' then
    return redis.error_reply('active feed generation missing or wrong type')
  end
end
if #ARGV == 0 then
  return 0
end
return redis.call('ZADD', key, unpack(ARGV))
`)

var zremActiveFeedScript = redis.NewScript(`
local function redisType(key)
  local keyType = redis.call('TYPE', key)
  if type(keyType) == 'table' then
    keyType = keyType['ok']
  end
  return keyType
end

local current = redis.call('GET', KEYS[1])
local key = KEYS[2]
if current then
  local gen = tonumber(current)
  if (not gen) or gen < 1 or gen ~= math.floor(gen) then
    return redis.error_reply('invalid feed generation pointer')
  end
  key = KEYS[2] .. ':gen:' .. current
  if redisType(key) ~= 'zset' then
    return redis.error_reply('active feed generation missing or wrong type')
  end
end
return redis.call('ZREMRANGEBYSCORE', key, ARGV[1], ARGV[2])
`)

var zscoresActiveFeedScript = redis.NewScript(`
local function redisType(key)
  local keyType = redis.call('TYPE', key)
  if type(keyType) == 'table' then
    keyType = keyType['ok']
  end
  return keyType
end

local current = redis.call('GET', KEYS[1])
local key = KEYS[2]
if current then
  local gen = tonumber(current)
  if (not gen) or gen < 1 or gen ~= math.floor(gen) then
    return redis.error_reply('invalid feed generation pointer')
  end
  key = KEYS[2] .. ':gen:' .. current
  local genType = redisType(key)
  if genType ~= 'zset' then
    return redis.error_reply('active feed generation missing or wrong type')
  end
else
  local keyType = redisType(key)
  if keyType ~= 'none' and keyType ~= 'zset' then
    return redis.error_reply('threat feed key has incompatible type')
  end
end
local out = {}
for i = 1, #ARGV do
  out[i] = redis.call('ZSCORE', key, ARGV[i])
end
return out
`)

func (r *Redis) EnsureFeedGeneration(ctx context.Context, currentKey, logicalKey, gen1Key, revisionKey, placeholder string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	value, err := ensureFeedGenerationScript.Run(ctx, r.client, []string{currentKey, logicalKey, gen1Key, revisionKey}, placeholder).Text()
	if err != nil {
		return 0, err
	}
	gen, err := strconv.ParseInt(value, 10, 64)
	if err != nil || gen <= 0 {
		return 0, fmt.Errorf("parse feed generation %q", value)
	}
	return gen, nil
}

func (r *Redis) FlipFeedGeneration(ctx context.Context, revisionKey, currentKey, previousKey, logicalKey string, next int64, minLiveScore string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	return flipFeedGenerationScript.Run(ctx, r.client, []string{revisionKey, currentKey, previousKey, logicalKey}, strconv.FormatInt(next, 10), minLiveScore).Int64()
}

func (r *Redis) RollbackFeedGeneration(ctx context.Context, revisionKey, currentKey, previousKey, logicalKey, expectedCurrent, expectedPrevious, minLiveScore string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	return rollbackFeedGenerationScript.Run(ctx, r.client, []string{revisionKey, currentKey, previousKey, logicalKey}, expectedCurrent, expectedPrevious, minLiveScore).Int64()
}

func (r *Redis) ZAddActiveFeed(ctx context.Context, currentKey, logicalKey string, member redis.Z) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	return zaddActiveFeedScript.Run(ctx, r.client, []string{currentKey, logicalKey}, member.Score, member.Member).Int64()
}

func (r *Redis) ZAddActiveFeedBatch(ctx context.Context, currentKey, logicalKey string, members []redis.Z) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	if len(members) == 0 {
		return 0, nil
	}
	args := make([]interface{}, 0, len(members)*2)
	for _, member := range members {
		args = append(args, member.Score, member.Member)
	}
	return zaddActiveFeedBatchScript.Run(ctx, r.client, []string{currentKey, logicalKey}, args...).Int64()
}

func (r *Redis) ZRemRangeByScoreActiveFeed(ctx context.Context, currentKey, logicalKey, minScore, maxScore string) (int64, error) {
	if !r.Enabled() {
		return 0, ErrDisabled
	}
	return zremActiveFeedScript.Run(ctx, r.client, []string{currentKey, logicalKey}, minScore, maxScore).Int64()
}

func (r *Redis) ZScoresActiveFeed(ctx context.Context, currentKey, logicalKey string, members []string) ([]float64, []bool, error) {
	if !r.Enabled() {
		return nil, nil, ErrDisabled
	}
	if len(members) == 0 {
		return nil, nil, nil
	}
	args := make([]interface{}, len(members))
	for i, member := range members {
		args[i] = member
	}
	raw, err := zscoresActiveFeedScript.Run(ctx, r.client, []string{currentKey, logicalKey}, args...).Slice()
	if err != nil {
		return nil, nil, err
	}
	if len(raw) != len(members) {
		return nil, nil, fmt.Errorf("active feed score count %d, want %d", len(raw), len(members))
	}
	scores := make([]float64, len(members))
	ok := make([]bool, len(members))
	for i, item := range raw {
		if item == nil {
			continue
		}
		switch value := item.(type) {
		case string:
			parsed, parseErr := strconv.ParseFloat(value, 64)
			if parseErr != nil {
				return nil, nil, parseErr
			}
			scores[i], ok[i] = parsed, true
		case float64:
			scores[i], ok[i] = value, true
		case int64:
			scores[i], ok[i] = float64(value), true
		default:
			return nil, nil, fmt.Errorf("unexpected active feed score type %T", item)
		}
	}
	return scores, ok, nil
}
