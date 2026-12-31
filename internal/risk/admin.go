package risk

import (
	"context"
	"fmt"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/logjson"
	"safe-zone/internal/netguard"
	"safe-zone/internal/store"
)

// AdblockStatus holds runtime telemetry for the adblock subsystem.
// lookupEffectiveOverride reads the operator override for a domain.
//
// The previous code assigned the error to a variable that was never read: a
// SQLite lock, a busy database, or any I/O failure silently turned "this
// domain is administratively blocked" into "evaluate it normally", with no log,
// no counter, and no signal anywhere. That is a fail-open on the one control an
// operator set deliberately, on the DNS hot path.
//
// Failing closed instead is not an option: a transient store error would then
// block every domain for every client, which is a self-inflicted outage. So the
// policy is fail-open but loud — count it, log it, and publish it.
//
// An earlier version retried once after a short pause. That was removed: SQLite
// is opened with a single connection and busy_timeout=5000, so genuine lock
// contention already resolves inside the driver and the retry almost never
// helped. Meanwhile a *sustained* store failure — a full disk, a stuck WAL — is
// exactly the case where it hurt most, adding the delay to every request on
// the hot path. Measured at 16 ms per failed request, which under load means
// thousands of goroutines sleeping to fail anyway.
//
// consecutiveOverrideFailures is what lets an operator tell "broken right now"
// from "broke three times since Tuesday", and it is reset by the first
// success.
func (s *Service) lookupEffectiveOverride(ctx context.Context, groupID int64, domain string) (*store.Override, error) {
	override, err := s.readEffectiveOverride(ctx, groupID, domain)
	if err == nil {
		if s.overrideConsecutiveFailures.Load() > 0 {
			s.overrideConsecutiveFailures.Store(0)
			s.overrideLastSuccessUnix.Store(time.Now().Unix())
		}
		return override, nil
	}

	s.overrideLookupFailures.Add(1)
	s.overrideConsecutiveFailures.Add(1)
	s.overrideLastFailureUnix.Store(time.Now().Unix())
	logjson.Warn("override lookup failed; evaluating without the operator override", map[string]any{
		"service":     "risk",
		"domain":      domain,
		"group_id":    groupID,
		"error":       err.Error(),
		"fail_open":   true,
		"consecutive": s.overrideConsecutiveFailures.Load(),
	})
	return nil, err
}

func (s *Service) OverrideLookupFailures() int64 {
	if s == nil {
		return 0
	}
	return s.overrideLookupFailures.Load()
}

// FeedLookupFailures counts failed threat-feed Redis reads since start-up.
// FeedConsecutiveLookupFailures and FeedLastLookupFailureUnix make the
// outage alertable. All three read through the feed engine, which Service
// always constructs in NewService.
func (s *Service) FeedLookupFailures() int64 {
	if s == nil || s.feed == nil {
		return 0
	}
	return s.feed.feedLookupFailures.Load()
}

func (s *Service) FeedConsecutiveLookupFailures() int64 {
	if s == nil || s.feed == nil {
		return 0
	}
	return s.feed.feedConsecutiveFailures.Load()
}

func (s *Service) FeedLastLookupFailureUnix() int64 {
	if s == nil || s.feed == nil {
		return 0
	}
	return s.feed.feedLastFailureUnix.Load()
}

// overrideReader is what the override seam must satisfy. *store.DB implements
// it directly, so production reads through the store with no wrapper.
type overrideReader interface {
	GetEffectiveOverride(ctx context.Context, groupID int64, domain string) (*store.Override, error)
}

// readEffectiveOverride is the seam the override lookup goes through. It exists
// so a test can drive the failure path directly: closing the store is not a
// usable substitute, because GetEffectiveOverride returns (nil, nil) once
// Enabled() is false rather than an error, and a cancelled context only
// exercises the caller's own context. Without this seam the failure branch of
// the hot path had no coverage at all.
func (s *Service) readEffectiveOverride(ctx context.Context, groupID int64, domain string) (*store.Override, error) {
	// Both halves are checked, and the interface type does not remove the need.
	// atomic.Pointer can only hold *T, so a pointer to a nil interface value
	// is representable, and calling through it panics on the DNS hot path.
	// Store(nil) is the only way to clear the seam.
	if injected := s.overrideLookup.Load(); injected != nil && *injected != nil {
		return (*injected).GetEffectiveOverride(ctx, groupID, domain)
	}
	return s.store.GetEffectiveOverride(ctx, groupID, domain)
}

// DecisionPipelineStatus reports fail-open degradations on the hot path.
type DecisionPipelineStatus struct {
	// OverrideLookupFailures counts every admin-override read that failed
	// since start-up. Each one means a domain the operator had blocked was
	// evaluated normally, because failing closed would block all traffic
	// instead of just this. Zero is the healthy state.
	OverrideLookupFailures int64 `json:"override_lookup_failures"`
	// OverrideConsecutiveFailures is the number that actually distinguishes
	// "currently broken" from "failed a few times since last boot": it resets
	// on the first success. Alert on this being non-zero for a sustained
	// period, not on the total.
	OverrideConsecutiveFailures int64 `json:"override_consecutive_failures"`
	// LastFailureAt and LastSuccessAt are RFC3339 stamps, empty until the
	// corresponding event has happened at least once.
	LastFailureAt string `json:"last_failure_at,omitempty"`
	LastSuccessAt string `json:"last_success_at,omitempty"`
	// GroupLookupFailures counts client-group lookups that failed since
	// start-up. Each one means the client was evaluated under the built-in
	// default group instead of the policy group mapped to its IP, because
	// failing closed would block that client entirely. Zero is healthy.
	GroupLookupFailures int64 `json:"group_lookup_failures"`
	// GroupConsecutiveFailures resets on the first successful lookup and is
	// therefore the field to alert on for an active store problem.
	GroupConsecutiveFailures int64  `json:"group_consecutive_failures"`
	GroupLastFailureAt       string `json:"group_last_failure_at,omitempty"`
	GroupLastSuccessAt       string `json:"group_last_success_at,omitempty"`
	// OutboundProxyEnabled reports whether the address guard has been
	// deliberately switched off. With a proxy configured, netguard validates
	// the proxy's address instead of the destination's, so every outbound
	// fetch runs unchecked. That is a deliberate operator choice, but it is
	// invisible in logs alone — a transport is built per fetch for the agent
	// paths, so the one-shot warning is easy to miss. Publish it as state.
	OutboundProxyEnabled bool `json:"outbound_proxy_enabled"`
	// FeedLookupFailures counts threat-feed Redis reads that failed since
	// start-up. Each one means the IOC layer was blind for that evaluation
	// (fail-open by design). FeedConsecutiveFailures and FeedLastFailureAt
	// make it alertable; zero and empty are the healthy state.
	FeedLookupFailures      int64  `json:"feed_lookup_failures"`
	FeedConsecutiveFailures int64  `json:"feed_consecutive_failures"`
	FeedLastFailureAt       string `json:"feed_last_failure_at,omitempty"`
	// PolicySnapshotRefreshFailures counts snapshot rebuilds that failed
	// since start-up; each one keeps the previous snapshot in force. The
	// consecutive counter and LoadedAt stamp distinguish "currently
	// failing, snapshot possibly stale" from a healthy pipeline: a
	// non-zero consecutive count, or a LoadedAt far in the past, is the
	// alertable state.
	PolicySnapshotRefreshFailures            int64 `json:"policy_snapshot_refresh_failures"`
	PolicySnapshotConsecutiveRefreshFailures int64 `json:"policy_snapshot_consecutive_refresh_failures"`
	// PolicySnapshotRevision and PolicySnapshotChecksum identify the
	// durable state the served snapshot was built from. Two processes
	// publishing the same pair are converged; a split pair is a stale
	// window made visible without reading the database.
	PolicySnapshotRevision      int64   `json:"policy_snapshot_revision"`
	PolicySnapshotChecksum      string  `json:"policy_snapshot_checksum,omitempty"`
	DecisionShadowDiffs         int64   `json:"decision_shadow_diffs"`
	SignalSchemaVersion         int     `json:"signal_schema_version"`
	SignalSchemaCurrentHits     int64   `json:"signal_schema_current_hits"`
	SignalSchemaLegacyHits      int64   `json:"signal_schema_legacy_hits"`
	SignalSchemaHitRate         float64 `json:"signal_schema_hit_rate"`
	PolicySnapshotLastFailureAt string  `json:"policy_snapshot_last_failure_at,omitempty"`
	PolicySnapshotLoadedAt      string  `json:"policy_snapshot_loaded_at,omitempty"`
	// Enrichment shadow counters: how many enrichment runs completed with
	// definitive signals, how many missed at least one (tri-state timeout or
	// unavailable), and how many of those would be re-checked on the next
	// cache hit if SAFE_ZONE_ENRICH_RETRY_INCOMPLETE were enabled.
	EnrichmentRunsTotal              int64   `json:"enrichment_runs_total"`
	EnrichmentCompleteTotal          int64   `json:"enrichment_complete_total"`
	EnrichmentIncompleteTotal        int64   `json:"enrichment_incomplete_total"`
	EnrichmentIncompleteRate         float64 `json:"enrichment_incomplete_rate"`
	EnrichmentWouldRetryTotal        int64   `json:"enrichment_would_retry_total"`
	EnrichmentDNSIncompleteTotal     int64   `json:"enrichment_dns_incomplete_total"`
	EnrichmentTLSTimeoutTotal        int64   `json:"enrichment_tls_timeout_total"`
	EnrichmentTLSUnavailableTotal    int64   `json:"enrichment_tls_unavailable_total"`
	EnrichmentWHOISTimeoutTotal      int64   `json:"enrichment_whois_timeout_total"`
	EnrichmentWHOISUnavailableTotal  int64   `json:"enrichment_whois_unavailable_total"`
	EnrichmentRetryIncompleteEnabled bool    `json:"enrichment_retry_incomplete_enabled"`
	SQLiteBusyTotal                  int64   `json:"sqlite_busy_total"`
}

func (s *Service) DecisionPipelineStatus() DecisionPipelineStatus {
	if s == nil {
		return DecisionPipelineStatus{}
	}
	status := DecisionPipelineStatus{
		OverrideLookupFailures:                   s.overrideLookupFailures.Load(),
		OverrideConsecutiveFailures:              s.overrideConsecutiveFailures.Load(),
		GroupLookupFailures:                      s.groupLookupFailures.Load(),
		GroupConsecutiveFailures:                 s.groupConsecutiveFailures.Load(),
		OutboundProxyEnabled:                     netguard.OutboundProxyEnabled(),
		FeedLookupFailures:                       s.FeedLookupFailures(),
		FeedConsecutiveFailures:                  s.FeedConsecutiveLookupFailures(),
		DecisionShadowDiffs:                      s.decisionShadowDiffs.Load(),
		SignalSchemaVersion:                      signalSchemaVersion,
		SignalSchemaCurrentHits:                  s.signalSchemaCurrentHits.Load(),
		SignalSchemaLegacyHits:                   s.signalSchemaLegacyHits.Load(),
		PolicySnapshotRefreshFailures:            s.policySnapshotRefreshFailures.Load(),
		PolicySnapshotConsecutiveRefreshFailures: s.policySnapshotConsecutiveRefreshFailures.Load(),
		EnrichmentRunsTotal:                      s.enrichmentRunsTotal.Load(),
		EnrichmentCompleteTotal:                  s.enrichmentCompleteTotal.Load(),
		EnrichmentIncompleteTotal:                s.enrichmentIncompleteTotal.Load(),
		EnrichmentWouldRetryTotal:                s.enrichmentWouldRetryTotal.Load(),
		EnrichmentDNSIncompleteTotal:             s.enrichmentDNSIncompleteTotal.Load(),
		EnrichmentTLSTimeoutTotal:                s.enrichmentTLSTimeoutTotal.Load(),
		EnrichmentTLSUnavailableTotal:            s.enrichmentTLSUnavailableTotal.Load(),
		EnrichmentWHOISTimeoutTotal:              s.enrichmentWHOISTimeoutTotal.Load(),
		EnrichmentWHOISUnavailableTotal:          s.enrichmentWHOISUnavailableTotal.Load(),
		EnrichmentRetryIncompleteEnabled:         s.enrichRetryIncomplete,
	}
	if s.store != nil {
		status.SQLiteBusyTotal = s.store.SQLiteBusyTotal()
	}
	if snap := s.policySnapshot.Load(); snap != nil {
		status.PolicySnapshotRevision = snap.Revision
		status.PolicySnapshotChecksum = snap.Checksum
	}
	if total := status.SignalSchemaCurrentHits + status.SignalSchemaLegacyHits; total > 0 {
		status.SignalSchemaHitRate = float64(status.SignalSchemaCurrentHits) / float64(total)
	}
	if status.EnrichmentRunsTotal > 0 {
		status.EnrichmentIncompleteRate = float64(status.EnrichmentIncompleteTotal) / float64(status.EnrichmentRunsTotal)
	}
	if unix := s.overrideLastFailureUnix.Load(); unix > 0 {
		status.LastFailureAt = time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}
	if unix := s.FeedLastLookupFailureUnix(); unix > 0 {
		status.FeedLastFailureAt = time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}
	if unix := s.overrideLastSuccessUnix.Load(); unix > 0 {
		status.LastSuccessAt = time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}
	if unix := s.groupLastFailureUnix.Load(); unix > 0 {
		status.GroupLastFailureAt = time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}
	if unix := s.groupLastSuccessUnix.Load(); unix > 0 {
		status.GroupLastSuccessAt = time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}
	if unix := s.policySnapshotLastFailureUnix.Load(); unix > 0 {
		status.PolicySnapshotLastFailureAt = time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}
	if unix := s.policySnapshotLastSuccessUnix.Load(); unix > 0 {
		status.PolicySnapshotLoadedAt = time.Unix(unix, 0).UTC().Format(time.RFC3339)
	}
	return status
}

// ListOverrides returns all local overrides, optionally filtered by action.
// ListOverrides returns the configured overrides, optionally filtered by
// action. ctx bounds the query so an operator who navigated away does not leave
// it running on the single store connection.
func (s *Service) ListOverrides(ctx context.Context, action string) ([]store.Override, error) {
	if s.store == nil {
		return nil, nil
	}
	return s.store.ListOverrides(ctx, action)
}

// ListOverridesPage returns one window of overrides plus the total count.
func (s *Service) ListOverridesPage(ctx context.Context, action string, limit, offset int) ([]store.Override, int64, error) {
	if s.store == nil {
		return []store.Override{}, 0, nil
	}
	return s.store.ListOverridesPage(ctx, action, limit, offset)
}

// UpsertOverride creates or updates a local override for a domain.
// UpsertOverride creates or updates a local override for a domain. ctx bounds
// the write; see ListOverrides.
func (s *Service) UpsertOverride(ctx context.Context, domain, action, reason string) error {
	if s.store == nil {
		return store.ErrDisabled
	}
	normalized, err := analysis.NormalizeDomain(domain)
	if err != nil {
		return fmt.Errorf("invalid domain: %w", err)
	}
	if err := s.store.UpsertOverride(ctx, normalized, action, reason); err != nil {
		return err
	}
	_ = s.RefreshPolicySnapshot(ctx)
	_, _ = s.PublishPolicySnapshotReload(ctx)
	return nil
}

// DeleteOverride removes a local override for a domain.
// DeleteOverride removes a local override. ctx bounds the write; see
// ListOverrides.
func (s *Service) DeleteOverride(ctx context.Context, domain string) error {
	if s.store == nil {
		return store.ErrDisabled
	}
	normalized, err := analysis.NormalizeDomain(domain)
	if err != nil {
		return fmt.Errorf("invalid domain: %w", err)
	}
	if err := s.store.DeleteOverride(ctx, normalized); err != nil {
		return err
	}
	_ = s.RefreshPolicySnapshot(ctx)
	_, _ = s.PublishPolicySnapshotReload(ctx)
	return nil
}

func (s *Service) ListBrands(ctx context.Context) ([]analysis.Brand, error) {
	if s == nil || s.brandStore == nil {
		return nil, fmt.Errorf("brand store not configured")
	}
	return s.brandStore.ListBrands(ctx)
}

// ListBrandsPage returns one window of the brand list plus the total count.
func (s *Service) ListBrandsPage(ctx context.Context, limit, offset int) ([]analysis.Brand, int64, error) {
	if s == nil || s.brandStore == nil {
		return nil, 0, fmt.Errorf("brand store not configured")
	}
	if paged, ok := s.brandStore.(interface {
		ListBrandsPage(ctx context.Context, limit, offset int) ([]analysis.Brand, int64, error)
	}); ok {
		return paged.ListBrandsPage(ctx, limit, offset)
	}
	brands, err := s.brandStore.ListBrands(ctx)
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(brands))
	if offset >= len(brands) {
		return []analysis.Brand{}, total, nil
	}
	end := offset + limit
	if end > len(brands) {
		end = len(brands)
	}
	return brands[offset:end], total, nil
}

func (s *Service) GetBrand(ctx context.Context, id int64) (analysis.Brand, error) {
	if s == nil || s.brandStore == nil {
		return analysis.Brand{}, fmt.Errorf("brand store not configured")
	}
	return s.brandStore.GetBrand(ctx, id)
}

func (s *Service) CreateBrand(ctx context.Context, brand analysis.Brand) (analysis.Brand, error) {
	if s == nil || s.brandStore == nil {
		return analysis.Brand{}, fmt.Errorf("brand store not configured")
	}
	created, err := s.brandStore.CreateBrand(ctx, brand)
	if err != nil {
		return analysis.Brand{}, err
	}
	s.bumpBrandRevision(ctx)
	return created, nil
}

func (s *Service) UpdateBrand(ctx context.Context, id int64, brand analysis.Brand) (analysis.Brand, error) {
	if s == nil || s.brandStore == nil {
		return analysis.Brand{}, fmt.Errorf("brand store not configured")
	}
	updated, err := s.brandStore.UpdateBrand(ctx, id, brand)
	if err != nil {
		return analysis.Brand{}, err
	}
	s.bumpBrandRevision(ctx)
	return updated, nil
}

func (s *Service) DeleteBrand(ctx context.Context, id int64) error {
	if s == nil || s.brandStore == nil {
		return fmt.Errorf("brand store not configured")
	}
	if err := s.brandStore.DeleteBrand(ctx, id); err != nil {
		return err
	}
	s.bumpBrandRevision(ctx)
	return nil
}
