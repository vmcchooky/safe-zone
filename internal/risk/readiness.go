package risk

import (
	"context"
	"errors"
	"fmt"

	"safe-zone/internal/analysis"
	"safe-zone/internal/feed"
	"safe-zone/internal/serve"
)

// ReadinessChecks returns the dependency checks for a service that uses this
// decision engine.
//
// SQLite is mandatory: the operator's overrides, the allow list, the
// telemetry and the block reports all live there, and the decision pipeline
// reads the overrides on every request. Without it an operator-set block
// silently stops applying, so the service is not ready.
//
// Redis is optional. A Redis outage takes the threat feed and the result
// cache away, but the service still answers with the layers that do not need
// Redis. Marking it mandatory would make an orchestrator restart a service
// that is working, and the restart would not bring Redis back.
//
// The allow list is optional for the same reason, but it is reported so an
// operator sees that the allow list is not in effect.
func (s *Service) ReadinessChecks() []serve.ReadinessCheck {
	if s == nil {
		return nil
	}

	return []serve.ReadinessCheck{
		{
			Name:      "sqlite",
			Mandatory: true,
			Check:     func(ctx context.Context) error { return s.checkStore(ctx) },
		},
		{
			Name:      "redis",
			Mandatory: false,
			Check:     func(ctx context.Context) error { return s.checkRedis(ctx) },
		},
		{
			Name:      "whitelist",
			Mandatory: false,
			Check: func(context.Context) error {
				if loadErr := s.Whitelist().LoadError(); loadErr != nil {
					return fmt.Errorf("allow list is not in effect: %w", loadErr)
				}
				return nil
			},
		},
		{
			Name:      "feed_freshness",
			Mandatory: false,
			Check:     func(ctx context.Context) error { return s.checkFeedFreshness(ctx) },
		},
		{
			Name:      "adblock_sync",
			Mandatory: false,
			Check: func(context.Context) error {
				if s.adblock == nil {
					return nil
				}
				status := s.adblock.AdblockStatus()
				if !status.Enabled {
					return nil
				}
				if !status.LastSyncOK {
					return errors.New("adblock last sync failed")
				}
				return nil
			},
		},
		{
			Name:      "ml_bundle",
			Mandatory: false,
			Check: func(context.Context) error {
				if s.ml == nil || s.ml.mlMode == analysis.MLModeDisabled {
					return nil
				}
				if s.ml.mlClassifier == nil || !s.ml.mlClassifier.Enabled() {
					return errors.New("ml classifier not ready")
				}
				return nil
			},
		},
	}
}

// checkStore verifies that the durable store is reachable.
func (s *Service) checkStore(ctx context.Context) error {
	db := s.StoreDB()
	if db == nil {
		// A disabled store is a valid local configuration. In production the
		// service refuses to start without it.
		return nil
	}
	return db.Ping(ctx)
}

func (s *Service) FeedStatus(ctx context.Context) feed.StatusSummary {
	if s == nil {
		return feed.StatusSummary{Status: "disabled"}
	}
	key := defaultThreatFeedKey
	if s.feed != nil && s.feed.threatFeedKey != "" {
		key = s.feed.threatFeedKey
	}
	return feed.ReadStatusSummary(ctx, s.redis, key, s.feedPreset, s.feedSources, s.feedStaleAfter)
}

func (s *Service) checkFeedFreshness(ctx context.Context) error {
	if s.redis == nil || !s.redis.Enabled() || len(s.feedSources) == 0 {
		return nil
	}
	summary := s.FeedStatus(ctx)
	if summary.Error != "" {
		return fmt.Errorf("threat feed status unavailable: %s", summary.Error)
	}
	if summary.Stale {
		return errors.New("threat feed is stale")
	}
	return nil
}

// checkRedis verifies that the cache and feed store is reachable.
func (s *Service) checkRedis(ctx context.Context) error {
	redis := s.RedisCache()
	if redis == nil || !redis.Enabled() {
		// Redis is optional in the single-node profile.
		return nil
	}
	return redis.Ping(ctx)
}
