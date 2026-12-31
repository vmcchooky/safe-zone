package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/feed"
	"safe-zone/internal/logjson"
	"safe-zone/internal/osint"
	"safe-zone/internal/store"
)

// DefaultOSINTPromotionTTL mirrors the feed.Sync default and the
// SAFE_ZONE_FEED_TTL_DAYS fallback so promoted members expire on the same
// schedule as feed-synced ones.
const DefaultOSINTPromotionTTL = 14 * 24 * time.Hour

type OSINTConfig struct {
	Enabled     bool
	MaxPerCycle int
	Lookback    time.Duration
	ThreatKey   string
	// TTL is the expiry window scored into every promoted member. It must
	// mirror the threat-feed TTL (SAFE_ZONE_FEED_TTL_DAYS): risk.Service
	// only matches members whose score is still in the future.
	TTL time.Duration
	// ChurnTTL is the shortened window for churn-prone tenants. It must mirror
	// SAFE_ZONE_FEED_CHURN_TTL_DAYS and is applied per member through
	// feed.MemberTTL, exactly as the feed sync path applies it.
	//
	// It was absent here, so a promoted recycled-label tenant such as
	// something.ddns.net got the full base window instead of the churn window.
	// That is the precise harm the churn split exists to bound: an over-block on a
	// label that gets recycled within days.
	ChurnTTL time.Duration
}

// evidenceLookup decouples the task from the concrete OSINT service so tests
// can inject deterministic reports.
type evidenceLookup interface {
	Enabled() bool
	Lookup(ctx context.Context, domain string, force bool) (osint.Report, error)
}

type OSINTTask struct {
	store  *store.DB
	osint  evidenceLookup
	redis  *cache.Redis
	feed   FeedWriter
	config OSINTConfig
	// invalidateCache deletes cached analysis entries for one promoted
	// domain. Nil means the real invalidateAnalysisCache; tests substitute
	// a failing implementation to exercise the ZAdd-ok/invalidate-fail path.
	invalidateCache func(ctx context.Context, redisCache *cache.Redis, domain string) error
}

func (t *OSINTTask) invalidateDomainCache(ctx context.Context, domain string) error {
	if t.invalidateCache != nil {
		return t.invalidateCache(ctx, t.redis, domain)
	}
	return invalidateAnalysisCache(ctx, t.redis, domain)
}

func NewOSINTTask(db *store.DB, evidence *osint.Service, redis *cache.Redis, cfg OSINTConfig) *OSINTTask {
	if cfg.MaxPerCycle <= 0 {
		cfg.MaxPerCycle = 50
	}
	if cfg.Lookback <= 0 {
		cfg.Lookback = 24 * time.Hour
	}
	if cfg.ThreatKey == "" {
		cfg.ThreatKey = "safe-zone:threat:feed"
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultOSINTPromotionTTL
	}
	task := &OSINTTask{store: db, osint: evidence, redis: redis, config: cfg}
	if cfg.Enabled && redis != nil && redis.Enabled() {
		task.feed = redis
	}
	return task
}

func (t *OSINTTask) Name() string { return "osint-audit" }

func (t *OSINTTask) Run(ctx context.Context) error {
	if t.store == nil || !t.store.Enabled() || t.osint == nil || !t.osint.Enabled() || t.feed == nil {
		return nil
	}

	// The threat feed contract is a ZSET scored by expiry epoch. A key left
	// by an older build may be a plain SET; fail loudly instead of either
	// silently skipping promotion or corrupting feed matching.
	if t.redis != nil && t.redis.Enabled() {
		if err := t.preflightThreatKey(ctx); err != nil {
			return err
		}
	}

	candidates, err := t.store.QueryRecentAllowedOrSuspiciousDomains(ctx, time.Now().Add(-t.config.Lookback), t.config.MaxPerCycle*3)
	if err != nil {
		return err
	}

	var checked, promoted, skipped, failed, feedWrites int
	for _, candidate := range candidates {
		if checked >= t.config.MaxPerCycle {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if !osint.ShouldLookup(candidate.Domain, analysis.Result{
			Domain:  candidate.Domain,
			Verdict: analysis.Verdict(candidate.Verdict),
			Score:   candidate.Score,
		}) {
			skipped++
			continue
		}
		checked++
		report, err := t.osint.Lookup(ctx, candidate.Domain, false)
		if err != nil {
			logjson.Warn("agent osint lookup failed", correlation.Fields(ctx, map[string]any{
				"service": "core-api",
				"task":    "osint-audit",
				"domain":  candidate.Domain,
				"error":   err.Error(),
			}))
			continue
		}
		if !report.ShouldBlock || t.redis == nil || !t.redis.Enabled() {
			continue
		}
		promotedOK, feedWritten := t.promote(ctx, report.Domain, len(report.Evidence))
		if promotedOK {
			promoted++
		} else {
			failed++
		}
		if feedWritten {
			feedWrites++
		}
	}

	summary := fmt.Sprintf(`{"checked":%d,"promoted":%d,"skipped":%d,"promotion_failures":%d}`, checked, promoted, skipped, failed)
	recordAgentEventBestEffort(ctx, t.store, "osint-audit", "osint_audit_completed", "", summary)
	// The bump keys off feed WRITES, not counted promotions: a promotion
	// whose exact-domain invalidation failed still put a live member in
	// the ZSET, and skipping the bump would leave child entries stale
	// for their full TTL (previously every promotion failing this way
	// meant no bump at all).
	if feedWrites > 0 {
		// PR-08a/M2 parent-child coherence: threat-feed matching walks
		// parents at read time, but a cached SAFE verdict on a *child*
		// would shadow a freshly promoted parent. Exact-domain keys are
		// already invalidated per promotion; bumping the feed revision
		// once per cycle retires every stale child entry through the
		// normal epoch check — the same contract feed.Sync uses when it
		// writes members. At most one bump per hourly cycle.
		if err := t.bumpFeedRevision(ctx, feedWrites); err != nil {
			return fmt.Errorf("bump feed revision after %d feed writes: %w", feedWrites, err)
		}
	}
	return nil
}

// bumpFeedRevision retires cached verdicts taken before this cycle's feed
// writes. It retries briefly (a transient Redis blip must not strand child
// entries for their full TTL) and returns the final error so the engine
// surfaces the cycle as failed instead of recording a clean completion.
func (t *OSINTTask) bumpFeedRevision(ctx context.Context, feedWrites int) error {
	if t.feed == nil {
		return nil
	}
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		var revision int64
		revision, err = t.feed.Increment(ctx, feed.RevisionKey(t.config.ThreatKey))
		if err == nil {
			recordAgentEventBestEffort(ctx, t.store, "osint-audit", "threat_feed_revision_bump", "",
				fmt.Sprintf(`{"promoted":%d,"revision":%d}`, feedWrites, revision))
			return nil
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt+1) * 25 * time.Millisecond):
			}
		}
	}
	logjson.Error("agent osint feed revision bump failed after retries", correlation.Fields(ctx, map[string]any{
		"service":  "core-api",
		"task":     "osint-audit",
		"promoted": feedWrites,
		"error":    err.Error(),
	}))
	recordAgentEventBestEffort(ctx, t.store, "osint-audit", "threat_feed_revision_bump_failed", "",
		fmt.Sprintf(`{"promoted":%d,"error":%q}`, feedWrites, err.Error()))
	return err
}

// preflightThreatKey verifies the threat key is compatible before any
// promotion. Valid types are "none" (missing) and "zset". The key is never
// deleted automatically — recovery is a manual operator action described in
// docs/runbooks/redis-outage.md.
func (t *OSINTTask) preflightThreatKey(ctx context.Context) error {
	if t.feed == nil {
		return nil
	}
	checkKey := t.config.ThreatKey
	if t.redis != nil && t.redis.Enabled() {
		active, _, err := feed.ResolveActiveKey(ctx, t.redis, t.config.ThreatKey)
		if err != nil {
			return fmt.Errorf("threat feed key type check failed: %w", err)
		}
		checkKey = active
	}
	keyType, err := t.feed.Type(ctx, checkKey)
	if err != nil {
		return fmt.Errorf("threat feed key type check failed: %w", err)
	}
	switch keyType {
	case "", "none", "zset":
		return nil
	default:
		recordAgentEventBestEffort(ctx, t.store, "osint-audit", "threat_feed_key_wrong_type", "",
			fmt.Sprintf(`{"key":%q,"type":%q}`, checkKey, keyType))
		logjson.Error("threat feed key has incompatible type; OSINT promotion disabled", correlation.Fields(ctx, map[string]any{
			"service":  "core-api",
			"task":     "osint-audit",
			"key":      checkKey,
			"key_type": keyType,
			"recovery": "back up or rename the key, then run a feed sync to recreate the ZSET (docs/runbooks/redis-outage.md)",
		}))
		return fmt.Errorf("threat feed key %q has incompatible type %q; expected none or zset", checkKey, keyType)
	}
}

// promote adds a domain to the threat feed ZSET with an expiry score and
// invalidates the cached analysis for that exact domain. It reports
// (promoted, feedWritten): promoted only when both steps succeed, so
// partial promotions are never counted as promotions — but feedWritten
// is true as soon as the ZAdd lands, which is what Run keys the revision
// bump off. Child-domain coherence is handled separately: Run bumps the
// feed revision once per cycle with feed writes, retiring stale child
// entries via the normal cache epoch check.
func (t *OSINTTask) promote(ctx context.Context, domain string, evidence int) (bool, bool) {
	if t.feed == nil {
		return false, false
	}
	normalized, err := analysis.NormalizeDomain(domain)
	if err != nil {
		t.logPromotionFailure(ctx, domain, "normalize", err)
		return false, false
	}
	if !feed.IsAdmissibleDomain(normalized) {
		err := errors.New("domain refused by shared-host/public-suffix admission policy")
		logjson.Warn("agent osint promotion refused by feed admission policy", correlation.Fields(ctx, map[string]any{
			"service": "core-api",
			"task":    "osint-audit",
			"domain":  normalized,
			"reason":  "feed_admission_policy",
		}))
		recordAgentEventBestEffort(ctx, t.store, "osint-audit", "threat_feed_promote_refused", normalized, err.Error())
		return false, false
	}
	expiryScore := float64(time.Now().Add(feed.MemberTTL(normalized, t.config.TTL, t.config.ChurnTTL)).Unix())
	var zaddErr error
	if t.redis != nil && t.redis.Enabled() {
		_, zaddErr = feed.ZAddActive(ctx, t.redis, t.config.ThreatKey, redis.Z{Score: expiryScore, Member: normalized})
	} else {
		_, zaddErr = t.feed.ZAdd(ctx, t.config.ThreatKey, redis.Z{Score: expiryScore, Member: normalized})
	}
	if zaddErr != nil {
		t.logPromotionFailure(ctx, normalized, "zadd", zaddErr)
		return false, false
	}
	if err := t.invalidateDomainCache(ctx, normalized); err != nil {
		// The feed entry is live, but a stale cached verdict (base key or
		// a model-revision variant) would shadow it, so this must not be
		// reported as a clean promotion. feedWritten still reports true:
		// Run must bump the revision so children retire, and the exact
		// domain recomputes on epoch mismatch afterwards.
		t.logPromotionFailure(ctx, normalized, "cache_invalidate", err)
		return false, true
	}
	recordAgentEventBestEffort(ctx, t.store, "osint-audit", "threat_feed_promote", normalized,
		fmt.Sprintf(`{"evidence":%d,"ttl_seconds":%d}`, evidence, int(t.config.TTL.Seconds())))
	return true, true
}

func (t *OSINTTask) logPromotionFailure(ctx context.Context, domain, stage string, err error) {
	logjson.Warn("agent osint promotion failed", correlation.Fields(ctx, map[string]any{
		"service": "core-api",
		"task":    "osint-audit",
		"domain":  domain,
		"stage":   stage,
		"error":   err.Error(),
	}))
	recordAgentEventBestEffort(ctx, t.store, "osint-audit", "threat_feed_promote_failed", domain,
		fmt.Sprintf(`{"stage":%q,"error":%q}`, stage, err.Error()))
}
