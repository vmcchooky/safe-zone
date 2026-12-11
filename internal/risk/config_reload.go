package risk

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/config"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/store"
)

func configDuration(value, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}
	return value
}

func (s *Service) shouldRunConfigReloadSubscriber() bool {
	if s == nil {
		return false
	}
	if !s.configReloadOn || s.configReloadChan == "" || s.subscribeReload == nil {
		return false
	}
	if s.redis == nil || !s.redis.Enabled() {
		return false
	}
	if s.store == nil || !s.store.Enabled() {
		return false
	}
	return true
}

func (s *Service) shouldRunConfigReloadReconciler() bool {
	if s == nil {
		return false
	}
	if !s.configReloadOn {
		return false
	}
	if s.store == nil || !s.store.Enabled() {
		return false
	}
	return configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval) > 0
}

func (s *Service) runConfigReloadSubscriber() {
	defer s.configReloadWG.Done()

	backoff := configDuration(s.reloadBackoffMin, analysisConfigReloadBackoffFloor)
	maxBackoff := configDuration(s.reloadBackoffMax, analysisConfigReloadBackoffCap)
	if maxBackoff < backoff {
		maxBackoff = backoff
	}

	for {
		if s.lifecycleCtx.Err() != nil {
			return
		}

		messages, closeSub, err := s.subscribeReload(s.lifecycleCtx, s.configReloadChan)
		if err != nil {
			if s.lifecycleCtx.Err() != nil {
				return
			}
			logjson.Warn("analysis config reload subscribe failed; retrying", map[string]any{
				"service":   "risk",
				"channel":   s.configReloadChan,
				"backoff":   backoff.String(),
				"error":     err.Error(),
				"node_role": s.nodeRole,
			})
			if !waitForContextOrTimeout(s.lifecycleCtx, backoff) {
				return
			}
			backoff = nextConfigReloadBackoff(backoff, maxBackoff)
			continue
		}

		backoff = configDuration(s.reloadBackoffMin, analysisConfigReloadBackoffFloor)
		err = s.consumeConfigReloadMessages(messages)
		if closeSub != nil {
			_ = closeSub()
		}
		if s.lifecycleCtx.Err() != nil {
			return
		}

		logFields := map[string]any{
			"service":   "risk",
			"channel":   s.configReloadChan,
			"backoff":   backoff.String(),
			"node_role": s.nodeRole,
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			logFields["error"] = err.Error()
		}
		logjson.Warn("analysis config reload subscriber disconnected; retrying", logFields)

		if !waitForContextOrTimeout(s.lifecycleCtx, backoff) {
			return
		}
		backoff = nextConfigReloadBackoff(backoff, maxBackoff)
	}
}

func (s *Service) consumeConfigReloadMessages(messages <-chan string) error {
	for {
		select {
		case <-s.lifecycleCtx.Done():
			return s.lifecycleCtx.Err()
		case raw, ok := <-messages:
			if !ok {
				return errors.New("subscription closed")
			}
			s.handleConfigReloadMessage(raw)
		}
	}
}

func (s *Service) runConfigReloadReconciler() {
	defer s.configReloadWG.Done()

	interval := configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval)
	if interval <= 0 {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-s.lifecycleCtx.Done():
			return
		case <-ticker.C:
			s.reconcileAnalysisConfig()
			s.reconcileWhitelist()
			s.reconcileClientMappings()
		}
	}
}

func (s *Service) handleConfigReloadMessage(raw string) {
	if s == nil {
		return
	}

	var event analysisConfigReloadEvent
	if err := json.Unmarshal([]byte(raw), &event); err != nil {
		logjson.Warn("config reload event decode failed", map[string]any{
			"service": "risk",
			"channel": s.configReloadChan,
			"error":   err.Error(),
		})
		return
	}
	switch event.Type {
	case analysisConfigReloadEventType:
		s.handleAnalysisConfigReloadEvent(event)
	case whitelistConfigReloadEventType:
		s.handleWhitelistConfigReloadEvent(event)
	case clientMappingsReloadEventType:
		s.handleClientMappingsReloadEvent(event)
	case policySnapshotReloadEventType:
		s.handlePolicySnapshotReloadEvent(event)
	}
}

func (s *Service) handleAnalysisConfigReloadEvent(event analysisConfigReloadEvent) {
	if event.Revision == "" {
		return
	}
	currentRevision := s.currentConfigRevision()
	if event.Revision == currentRevision {
		logjson.Info("analysis config reload ignored", map[string]any{
			"service":          "risk",
			"channel":          s.configReloadChan,
			"event_revision":   event.Revision,
			"current_revision": currentRevision,
			"event_source":     event.Source,
			"event_time":       event.UpdatedAt,
			"ignore_reason":    "duplicate_or_self_loop",
			"node_role":        s.nodeRole,
		})
		return
	}

	oldRevision, newRevision, applied, err := s.reloadAnalysisConfigFromStore(configReloadSourcePubSub)
	if err != nil {
		logjson.Warn("analysis config reload from store failed", map[string]any{
			"service":        "risk",
			"channel":        s.configReloadChan,
			"event_revision": event.Revision,
			"event_source":   event.Source,
			"error":          err.Error(),
		})
		return
	}
	if !applied {
		return
	}

	logjson.Info("analysis config reload applied", map[string]any{
		"service":       "risk",
		"channel":       s.configReloadChan,
		"old_revision":  oldRevision,
		"new_revision":  newRevision,
		"event_source":  event.Source,
		"event_time":    event.UpdatedAt,
		"reload_source": configReloadSourcePubSub,
		"node_role":     s.nodeRole,
	})
}

func (s *Service) handleWhitelistConfigReloadEvent(event analysisConfigReloadEvent) {
	revision, err := strconv.ParseInt(strings.TrimSpace(event.Revision), 10, 64)
	if err != nil || revision <= 0 {
		logjson.Warn("whitelist reload event has an invalid revision", map[string]any{
			"service":        "risk",
			"channel":        s.configReloadChan,
			"event_revision": event.Revision,
			"error":          "revision must be a positive integer",
		})
		return
	}
	if current := s.whitelist.Revision(); revision == current {
		logjson.Info("whitelist reload ignored", map[string]any{
			"service":          "risk",
			"channel":          s.configReloadChan,
			"event_revision":   revision,
			"current_revision": current,
			"event_source":     event.Source,
			"ignore_reason":    "duplicate_or_self_loop",
			"node_role":        s.nodeRole,
		})
		return
	}

	oldRevision, newRevision, applied, err := s.reloadWhitelistFromStore()
	if err != nil {
		logjson.Warn("whitelist reload from store failed", map[string]any{
			"service":        "risk",
			"channel":        s.configReloadChan,
			"event_revision": revision,
			"event_source":   event.Source,
			"error":          err.Error(),
		})
		return
	}
	if !applied {
		return
	}

	logjson.Info("whitelist reload applied", map[string]any{
		"service":       "risk",
		"channel":       s.configReloadChan,
		"old_revision":  oldRevision,
		"new_revision":  newRevision,
		"event_source":  event.Source,
		"event_time":    event.UpdatedAt,
		"reload_source": configReloadSourcePubSub,
		"node_role":     s.nodeRole,
	})
}

func (s *Service) handleClientMappingsReloadEvent(event analysisConfigReloadEvent) {
	revision, err := strconv.ParseInt(strings.TrimSpace(event.Revision), 10, 64)
	if err != nil || revision <= 0 {
		logjson.Warn("client mappings reload event has an invalid revision", map[string]any{
			"service":        "risk",
			"channel":        s.configReloadChan,
			"event_revision": event.Revision,
			"error":          "revision must be a positive integer",
		})
		return
	}
	if s.store == nil || !s.store.Enabled() {
		return
	}
	if current := s.store.CIDRMappingRevision(); revision == current {
		logjson.Info("client mappings reload ignored", map[string]any{
			"service":          "risk",
			"channel":          s.configReloadChan,
			"event_revision":   revision,
			"current_revision": current,
			"event_source":     event.Source,
			"ignore_reason":    "duplicate_or_self_loop",
			"node_role":        s.nodeRole,
		})
		return
	}

	oldRevision, newRevision, applied, err := s.reloadClientMappingsFromStore()
	if err != nil {
		logjson.Warn("client mappings reload from store failed", map[string]any{
			"service":        "risk",
			"channel":        s.configReloadChan,
			"event_revision": revision,
			"event_source":   event.Source,
			"error":          err.Error(),
		})
		return
	}
	if !applied {
		return
	}

	logjson.Info("client mappings reload applied", map[string]any{
		"service":       "risk",
		"channel":       s.configReloadChan,
		"old_revision":  oldRevision,
		"new_revision":  newRevision,
		"event_source":  event.Source,
		"event_time":    event.UpdatedAt,
		"reload_source": configReloadSourcePubSub,
		"node_role":     s.nodeRole,
	})
}

func (s *Service) reconcileAnalysisConfig() {
	if s == nil {
		return
	}

	oldRevision, newRevision, applied, err := s.reloadAnalysisConfigFromStore(configReloadSourceReconcile)
	if err != nil {
		logjson.Warn("analysis config reconciliation failed", map[string]any{
			"service":       "risk",
			"poll_interval": configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval).String(),
			"error":         err.Error(),
			"node_role":     s.nodeRole,
		})
		return
	}
	if !applied {
		return
	}

	logjson.Info("analysis config reconciliation applied", map[string]any{
		"service":       "risk",
		"old_revision":  oldRevision,
		"new_revision":  newRevision,
		"poll_interval": configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval).String(),
		"reload_source": configReloadSourceReconcile,
		"node_role":     s.nodeRole,
	})
}

func (s *Service) reloadAnalysisConfigFromStore(source string) (string, string, bool, error) {
	if s == nil || s.store == nil || !s.store.Enabled() {
		return "", "", false, store.ErrDisabled
	}

	raw, err := s.store.GetSystemConfig(context.Background(), "analysis_config")
	if err != nil {
		return "", "", false, err
	}
	if raw == "" {
		currentRevision := s.currentConfigRevision()
		return currentRevision, currentRevision, false, nil
	}

	s.analyzerMu.RLock()
	cachedRaw := s.lastAnalysisConfigRaw
	currentRevision := s.configRevision
	s.analyzerMu.RUnlock()
	if cachedRaw != "" && raw == cachedRaw {
		return currentRevision, currentRevision, false, nil
	}

	var cfg config.AnalysisConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return "", "", false, fmt.Errorf("decode analysis config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return "", "", false, fmt.Errorf("validate stored analysis config: %w", err)
	}
	cfg = cfg.Clone()

	nextRevision := analysisConfigRevision(cfg)
	if nextRevision == currentRevision {
		s.analyzerMu.Lock()
		s.lastAnalysisConfigRaw = raw
		s.analyzerMu.Unlock()
		return currentRevision, nextRevision, false, nil
	}

	appliedRevision := s.applyAnalysisConfig(cfg, source)
	s.analyzerMu.Lock()
	s.lastAnalysisConfigRaw = raw
	s.analyzerMu.Unlock()
	return currentRevision, appliedRevision, true, nil
}

// reconcileWhitelist compares the durable allow-list revision with the one the
// in-process index was built from. This is the path that works with Redis
// disabled: no pub/sub is involved, only the same store both services already
// open.
func (s *Service) reconcileWhitelist() {
	if s == nil {
		return
	}

	oldRevision, newRevision, applied, err := s.reloadWhitelistFromStore()
	if err != nil {
		logjson.Warn("whitelist reconciliation failed", map[string]any{
			"service":       "risk",
			"poll_interval": configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval).String(),
			"error":         err.Error(),
			"node_role":     s.nodeRole,
		})
		return
	}
	if !applied {
		return
	}

	logjson.Info("whitelist reconciliation applied", map[string]any{
		"service":       "risk",
		"old_revision":  oldRevision,
		"new_revision":  newRevision,
		"poll_interval": configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval).String(),
		"reload_source": configReloadSourceReconcile,
		"node_role":     s.nodeRole,
	})
}

// reloadWhitelistFromStore rebuilds the RAM index when the store revision is
// ahead of the local one. A failed rebuild leaves the previous index and the
// previous revision in place, so the next tick retries instead of marking a
// stale set as current.
func (s *Service) reloadWhitelistFromStore() (int64, int64, bool, error) {
	if s == nil || s.store == nil || !s.store.Enabled() {
		return 0, 0, false, store.ErrDisabled
	}
	if s.whitelist == nil {
		return 0, 0, false, errors.New("whitelist is not configured")
	}

	revision, err := s.store.GetWhitelistRevision(context.Background())
	if err != nil {
		return 0, 0, false, err
	}
	current := s.whitelist.Revision()
	if revision == current {
		return current, revision, false, nil
	}

	if err := s.whitelist.LoadFromDB(); err != nil {
		return current, revision, false, err
	}
	// LoadFromDB records the revision it actually read. If a replace commits
	// while the load is in flight, that can be newer than the revision this
	// call compared against; reporting the applied value keeps the log
	// truthful either way.
	return current, s.whitelist.Revision(), true, nil
}

// reconcileClientMappings compares the durable client_mappings revision with
// the one this process's CIDR index was built from. core-api and dns-resolver
// share the SQLite file but not the cache, so this is the path that applies a
// mapping written by the other process when Redis is disabled.
func (s *Service) reconcileClientMappings() {
	if s == nil {
		return
	}

	oldRevision, newRevision, applied, err := s.reloadClientMappingsFromStore()
	if err != nil {
		logjson.Warn("client mappings reconciliation failed", map[string]any{
			"service":       "risk",
			"poll_interval": configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval).String(),
			"error":         err.Error(),
			"node_role":     s.nodeRole,
		})
		return
	}
	if !applied {
		return
	}

	logjson.Info("client mappings reconciliation applied", map[string]any{
		"service":       "risk",
		"old_revision":  oldRevision,
		"new_revision":  newRevision,
		"poll_interval": configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval).String(),
		"reload_source": configReloadSourceReconcile,
		"node_role":     s.nodeRole,
	})
}

// reloadClientMappingsFromStore rebuilds the in-process CIDR index when the
// durable revision is ahead of the loaded one. A failed rebuild leaves the
// previous index and revision in place, so the next tick retries.
func (s *Service) reloadClientMappingsFromStore() (int64, int64, bool, error) {
	if s == nil || s.store == nil || !s.store.Enabled() {
		return 0, 0, false, store.ErrDisabled
	}

	current := s.store.CIDRMappingRevision()
	revision, err := s.store.GetClientMappingsRevision(context.Background())
	if err != nil {
		return current, 0, false, err
	}
	if revision == current {
		return current, revision, false, nil
	}

	if _, err := s.store.ReconcileCIDRMappings(context.Background()); err != nil {
		return current, revision, false, err
	}
	// The reload records the revision it actually read, which can be newer
	// than the one this call compared against if another mutation committed
	// in flight; report the applied value.
	return current, s.store.CIDRMappingRevision(), true, nil
}

// PublishWhitelistReload tells the other process to reload its allow list.
//
// It returns whether a message was actually published. Redis being disabled is
// not an error: the poll reconciler is the fallback, and a rollback must not
// fail because the optional cache is down.
func (s *Service) PublishWhitelistReload(ctx context.Context, revision int64) (bool, error) {
	if s == nil || revision <= 0 {
		return false, nil
	}
	if s.redis == nil || !s.redis.Enabled() {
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
		Type:      whitelistConfigReloadEventType,
		Revision:  strconv.FormatInt(revision, 10),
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
		logjson.Warn("whitelist reload publish failed", correlation.Fields(ctx, map[string]any{
			"service":  "risk",
			"channel":  channel,
			"revision": revision,
			"error":    err.Error(),
		}))
		return false, err
	}

	logjson.Info("whitelist reload published", correlation.Fields(ctx, map[string]any{
		"service":      "risk",
		"channel":      channel,
		"revision":     revision,
		"event_source": eventSource,
		"node_role":    s.nodeRole,
	}))
	return true, nil
}

// PublishClientMappingsReload tells the other process to rebuild its CIDR
// index. It returns whether a message was actually published; Redis being
// disabled is not an error because the poll reconciler is the fallback.
func (s *Service) PublishClientMappingsReload(ctx context.Context, revision int64) (bool, error) {
	if s == nil || revision <= 0 {
		return false, nil
	}
	if s.redis == nil || !s.redis.Enabled() {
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
		Type:      clientMappingsReloadEventType,
		Revision:  strconv.FormatInt(revision, 10),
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
		logjson.Warn("client mappings reload publish failed", correlation.Fields(ctx, map[string]any{
			"service":  "risk",
			"channel":  channel,
			"revision": revision,
			"error":    err.Error(),
		}))
		return false, err
	}

	logjson.Info("client mappings reload published", correlation.Fields(ctx, map[string]any{
		"service":      "risk",
		"channel":      channel,
		"revision":     revision,
		"event_source": eventSource,
		"node_role":    s.nodeRole,
	}))
	return true, nil
}

func nextConfigReloadBackoff(current, maxBackoff time.Duration) time.Duration {
	if current <= 0 {
		return maxBackoff
	}
	next := current * 2
	if next < current || next > maxBackoff {
		return maxBackoff
	}
	return next
}

func waitForContextOrTimeout(ctx context.Context, delay time.Duration) bool {
	if delay <= 0 {
		return ctx.Err() == nil
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func analysisConfigRevision(cfg config.AnalysisConfig) string {
	encoded, _ := json.Marshal(cfg.Clone())
	sum := sha256.Sum256(encoded)
	return fmt.Sprintf("%x", sum[:8])
}

func (s *Service) applyAnalysisConfigLocked(cfg config.AnalysisConfig) {
	s.analysisConfig = cfg
	s.configRevision = analysisConfigRevision(cfg)
	s.analyzer = analysis.NewAnalyzerWithBrandStore(cfg, s.brandStore)
}

func (s *Service) applyAnalysisConfig(cfg config.AnalysisConfig, source string) string {
	if s == nil {
		return ""
	}
	cfg = cfg.Clone()
	appliedAt := time.Now().UTC()

	s.analyzerMu.Lock()
	defer s.analyzerMu.Unlock()

	s.applyAnalysisConfigLocked(cfg)
	s.lastReloadSource = source
	s.lastReloadTime = appliedAt
	return s.configRevision
}

func (s *Service) currentConfigRevision() string {
	s.analyzerMu.RLock()
	defer s.analyzerMu.RUnlock()
	return s.configRevision
}

func (s *Service) currentConfigReloadState() (string, string, time.Time) {
	if s == nil {
		return "", "", time.Time{}
	}
	s.analyzerMu.RLock()
	defer s.analyzerMu.RUnlock()
	return s.configRevision, s.lastReloadSource, s.lastReloadTime
}

func (s *Service) GetAnalysisConfig() config.AnalysisConfig {
	if s == nil {
		return config.DefaultAnalysisConfig()
	}
	s.analyzerMu.RLock()
	defer s.analyzerMu.RUnlock()
	return s.analysisConfig.Clone()
}

func (s *Service) AnalysisConfigReloadStatus() AnalysisConfigReloadStatus {
	if s == nil {
		return AnalysisConfigReloadStatus{}
	}

	revision, source, reloadedAt := s.currentConfigReloadState()
	status := AnalysisConfigReloadStatus{
		Enabled:          s.configReloadOn,
		Channel:          s.configReloadChan,
		PollInterval:     configDuration(s.configReloadPoll, defaultAnalysisConfigReloadPollInterval).String(),
		NodeRole:         s.nodeRole,
		Revision:         revision,
		LastReloadSource: source,
		RedisConfigured:  s.redis != nil && s.redis.Enabled(),
		StoreConfigured:  s.store != nil && s.store.Enabled(),
		SubscriberActive: s.shouldRunConfigReloadSubscriber(),
		ReconcilerActive: s.shouldRunConfigReloadReconciler(),
	}
	if !reloadedAt.IsZero() {
		status.LastReloadAt = reloadedAt.UTC().Format(time.RFC3339Nano)
	}
	return status
}

func (s *Service) publishAnalysisConfigReloadEvent(ctx context.Context, revision string) {
	if s == nil || revision == "" {
		return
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
		Type:      analysisConfigReloadEventType,
		Revision:  revision,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Source:    eventSource,
	}
	err := s.withRedis(ctx, func(redisCtx context.Context) error {
		return s.redis.PublishJSON(redisCtx, channel, event)
	})
	if err != nil && !errors.Is(err, cache.ErrDisabled) {
		logjson.Warn("analysis config reload publish failed", correlation.Fields(ctx, map[string]any{
			"service":  "risk",
			"channel":  channel,
			"revision": revision,
			"error":    err.Error(),
		}))
		return
	}
	if err == nil {
		logjson.Info("analysis config reload published", correlation.Fields(ctx, map[string]any{
			"service":      "risk",
			"channel":      channel,
			"revision":     revision,
			"event_source": eventSource,
			"node_role":    s.nodeRole,
		}))
	}
}

func (s *Service) UpdateAnalysisConfig(ctx context.Context, cfg config.AnalysisConfig) error {
	if s == nil {
		return fmt.Errorf("risk service not configured")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cfg = cfg.Clone()
	if s.store == nil || !s.store.Enabled() {
		return store.ErrDisabled
	}
	if err := s.store.SetAnalysisConfig(ctx, cfg); err != nil {
		return err
	}
	revision := s.applyAnalysisConfig(cfg, configReloadSourceLocalWrite)
	s.publishAnalysisConfigReloadEvent(ctx, revision)
	return nil
}

func (s *Service) ResetAnalysisConfig(ctx context.Context) (config.AnalysisConfig, error) {
	defaults := config.DefaultAnalysisConfig()
	if err := s.UpdateAnalysisConfig(ctx, defaults); err != nil {
		return config.AnalysisConfig{}, err
	}
	return defaults.Clone(), nil
}

type analysisConfigReloadEvent struct {
	Type      string `json:"type"`
	Revision  string `json:"revision"`
	UpdatedAt string `json:"updated_at"`
	Source    string `json:"source"`
}
