package risk

import (
	"context"
	"errors"
	"strconv"
	"time"

	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
)

// RefreshPolicySnapshot rebuilds the in-memory group/mapping/override
// snapshot from the store and publishes it atomically. A disabled store
// is a no-op (lookups fall back to the DB paths).
func (s *Service) RefreshPolicySnapshot(ctx context.Context) error {
	if s == nil || s.store == nil || !s.store.Enabled() {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	snap, err := s.store.LoadPolicySnapshot(ctx)
	if err != nil {
		s.policySnapshotRefreshFailures.Add(1)
		s.policySnapshotConsecutiveRefreshFailures.Add(1)
		s.policySnapshotLastFailureUnix.Store(time.Now().Unix())
		return err
	}
	s.policySnapshot.Store(snap)
	s.policySnapshotRevision.Store(snap.Revision)
	s.policySnapshotConsecutiveRefreshFailures.Store(0)
	s.policySnapshotLastSuccessUnix.Store(time.Now().Unix())
	return nil
}

func (s *Service) runPolicySnapshotReconciler() {
	defer s.configReloadWG.Done()

	ticker := time.NewTicker(policySnapshotPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.lifecycleCtx.Done():
			return
		case <-ticker.C:
			if err := s.RefreshPolicySnapshot(s.lifecycleCtx); err != nil {
				logjson.Warn("policy snapshot refresh failed; keeping previous snapshot", map[string]any{
					"service": "risk",
					"error":   err.Error(),
				})
			}
			s.reconcileBrands(s.lifecycleCtx)
		}
	}
}

func (s *Service) handlePolicySnapshotReloadEvent(event analysisConfigReloadEvent) {
	if err := s.RefreshPolicySnapshot(context.Background()); err != nil {
		logjson.Warn("policy snapshot reload from pubsub failed", map[string]any{
			"service":        "risk",
			"channel":        s.configReloadChan,
			"event_revision": event.Revision,
			"event_source":   event.Source,
			"error":          err.Error(),
		})
	}
}

// currentPolicySnapshotRevision reports the durable policy_revision the
// published snapshot was loaded from. Callers refresh before publishing,
// so the event normally carries the sequence the write bumped.
func (s *Service) currentPolicySnapshotRevision() int64 {
	if s == nil {
		return 0
	}
	if snap := s.policySnapshot.Load(); snap != nil {
		return snap.Revision
	}
	return s.policySnapshotRevision.Load()
}

// PublishPolicySnapshotReload tells peer processes to rebuild their policy
// snapshot now. Redis being disabled is not an error: the 10s poll
// reconciler is the fallback bound.
func (s *Service) PublishPolicySnapshotReload(ctx context.Context) (bool, error) {
	if s == nil || s.redis == nil || !s.redis.Enabled() {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	channel := s.configReloadChan
	if channel == "" {
		channel = defaultAnalysisConfigReloadChannel
	}
	eventSource := configReloadSourceLocalWrite
	if s.nodeRole != "" {
		eventSource = s.nodeRole
	}
	event := analysisConfigReloadEvent{
		Type:      policySnapshotReloadEventType,
		Revision:  strconv.FormatInt(s.currentPolicySnapshotRevision(), 10),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Source:    eventSource,
	}
	err := s.withRedis(ctx, func(redisCtx context.Context) error {
		return s.redis.PublishJSON(redisCtx, channel, event)
	})
	if err != nil {
		if errors.Is(err, cache.ErrDisabled) {
			return false, nil
		}
		logjson.Warn("policy snapshot reload publish failed", correlation.Fields(ctx, map[string]any{
			"service": "risk",
			"channel": channel,
			"error":   err.Error(),
		}))
		return false, err
	}
	return true, nil
}
