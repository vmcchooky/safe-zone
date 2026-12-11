package handlers

import (
	"sync"
	"time"

	"safe-zone/internal/feed"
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
