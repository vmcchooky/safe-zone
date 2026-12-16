package handlers

import (
	"context"
	"sync"
	"time"

	"safe-zone/internal/feed"
	"safe-zone/internal/logjson"
	"safe-zone/internal/observability"
	"safe-zone/internal/risk"
)

type Config struct {
	DeploymentTier      string
	RateLimitingEnabled bool
	SessionSecret       []byte
	// AdminUsername is the login name for the administrator account. An empty
	// value keeps the backwards-compatible default of "admin".
	AdminUsername string
	// AdminPasswordHash is the bcrypt hash loaded once at startup; login
	// compares against it instead of any plaintext secret.
	AdminPasswordHash string
	AdminAPIKey       string
	PublicHost        string
	FeedKey           string
	FeedPreset        string
	FeedSources       []string
	FeedStaleAfter    time.Duration
}

type Handler struct {
	Risk    *risk.Service
	Metrics *observability.Registry
	Config  Config

	statusCacheMu     sync.Mutex
	statusCacheAt     time.Time
	cachedCacheStatus *risk.CacheStatus
	cachedFeedStatus  *feed.StatusSummary
	cachedMLStatus    *risk.MLStatus
}

func New(riskService *risk.Service, metrics *observability.Registry, cfg Config) *Handler {
	return &Handler{
		Risk:    riskService,
		Metrics: metrics,
		Config:  cfg,
	}
}

// refreshPolicySnapshotAfterWrite rebuilds the RAM policy snapshot in this
// process and tells peers to do the same. Handlers that persist groups,
// mappings or overrides must call it after the write commits: Policy reads
// the snapshot first, so without it the new policy only applies at the 10s
// poll (or later, while loads keep failing). A refresh failure is logged
// and left to the reconciler rather than failing a request whose write
// already succeeded.
func (h *Handler) refreshPolicySnapshotAfterWrite(ctx context.Context) {
	if h == nil || h.Risk == nil {
		return
	}
	if err := h.Risk.RefreshPolicySnapshot(ctx); err != nil {
		logjson.Warn("policy snapshot refresh after write failed; reconciler will retry", map[string]any{
			"service": "api",
			"error":   err.Error(),
		})
	}
	_, _ = h.Risk.PublishPolicySnapshotReload(ctx)
}
