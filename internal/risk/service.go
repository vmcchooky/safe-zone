package risk

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"safe-zone/internal/ai"
	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/config"
	"safe-zone/internal/domaintrie"
	"safe-zone/internal/feed"
	"safe-zone/internal/logjson"
	"safe-zone/internal/osint"
	"safe-zone/internal/store"
)

const recentAnalysisKey = "safe-zone:analysis:recent"
const defaultThreatFeedKey = "safe-zone:threat:feed"
const brandRevisionKey = "safe-zone:analysis:trusted-brands:revision"
const defaultAnalysisConfigReloadChannel = "safe-zone:config:analysis:updated"
const threatFeedReason = "matched local threat feed"

// sharedFeedApexReason marks an exact feed IOC on shared infrastructure as
// contextual evidence (FP-guard 2026-09, M7): the host was reported, but a
// whole CDN apex is never host-blocked on that alone.
const sharedFeedApexReason = "shared infrastructure host in threat feed (contextual, needs corroboration)"
const analysisAlgorithmRevision = "2026-10-tr39-skeleton-v1"
const geminiKeySyncCooldown = 10 * time.Second
const defaultAnalysisConfigReloadPollInterval = 30 * time.Second
const policySnapshotPollInterval = 10 * time.Second
const analysisConfigReloadBackoffFloor = 250 * time.Millisecond
const analysisConfigReloadBackoffCap = 5 * time.Second

// Fallbacks for the durations a caller can supply through Options without also
// supplying a default.
//
// The cache TTLs and the Redis timeout are used as-is, so a zero or negative value
// has a real and opposite effect at each site. go-redis attaches no expiry when the
// duration is not positive, so a zero TTL turns the analysis-verdict cache into a set
// of immortal keys; the config helper that supplies these values only falls back when
// the variable is unset or unparseable, so an explicit "0" reaches us intact. A zero
// Redis timeout is worse still: every cache call is wrapped in
// context.WithTimeout(ctx, 0), which is already expired.
//
// These match the defaults in env.go, and match the treatment RecentTTL and
// BrandCacheTTL already receive a few lines below in NewService.
const (
	defaultRedisTimeout       = 250 * time.Millisecond
	defaultCacheTTLAllowed    = 3 * time.Hour
	defaultCacheTTLSuspicious = time.Hour
	defaultCacheTTLBlocked    = 6 * time.Hour
)

const (
	analysisConfigReloadEventType = "analysis_config_updated"
	// whitelistConfigReloadEventType shares the config reload channel: the
	// payload carries a decimal revision instead of the analysis fingerprint.
	// A rollback publishes it so a separate dns-resolver process reloads
	// immediately; the poll reconciler covers Redis being disabled.
	whitelistConfigReloadEventType = "whitelist_updated"
	// clientMappingsReloadEventType shares the config reload channel too. A
	// client mapping change bumps the durable revision; dns-resolver keeps its
	// own CIDR index, so core-api publishes this to make it rebuild now
	// instead of waiting for the poll reconciler or a restart.
	clientMappingsReloadEventType = "client_mappings_updated"
	policySnapshotReloadEventType = "policy_snapshot_updated"
	configReloadSourceStartup     = "startup"
	configReloadSourceLocalWrite  = "local_write"
	configReloadSourcePubSub      = "pubsub"
	configReloadSourceReconcile   = "reconcile"
)

var replaceFileLocks sync.Map

type Options struct {
	Redis           *cache.Redis
	RedisTimeout    time.Duration
	TTLAllowed      time.Duration
	TTLSuspicious   time.Duration
	TTLBlocked      time.Duration
	RecentLimit     int64
	RecentTTL       time.Duration
	ThreatFeedKey   string
	FeedPreset      string
	FeedSources     []string
	FeedStaleAfter  time.Duration
	DecisionShadow  bool
	AIClient        *ai.Client
	AIProvider      string
	GeminiBaseURL   string
	GeminiAPIKey    string
	GeminiModel     string
	GeminiTimeout   time.Duration
	OllamaBaseURL   string
	OllamaModel     string
	OllamaTimeout   time.Duration
	WhitelistPath   string
	AdblockFileRoot string
	// AdblockHTTPClient optionally overrides the HTTP client used to fetch
	// remote adblock sources (tests inject a loopback-dialing client). When
	// nil, a shared outbound-guarded client is used.
	AdblockHTTPClient *http.Client
	// DisableAdblockSync prevents background source/cache synchronization for
	// isolated replay and tests that must not perform external I/O.
	DisableAdblockSync bool
	AnalysisConfig     config.AnalysisConfig
	Store              *store.DB
	BrandCacheTTL      time.Duration
	// Analysis config hot-reload orchestration.
	ConfigReloadChannel      string
	ConfigReloadPollInterval time.Duration
	ConfigReloadEnabled      bool
	NodeRole                 string
	// Enrichment (TLS + WHOIS)
	EnrichEnabled   bool
	EnrichTimeout   time.Duration
	EnrichQueueSize int
	WhoisCacheTTL   time.Duration
	// EnrichRetryIncomplete withholds EnrichedAt when a probe timed out or
	// was unavailable, so the next cache hit retries instead of waiting for
	// the entry TTL. Default false: the status counters measure how often
	// that would happen before enforcement is enabled.
	EnrichRetryIncomplete bool
	// OSINT evidence lookup for API/dashboard paths.
	OSINT *osint.Service
	// Enrichment worker pool size. Defaults to 1 if not set.
	EnrichWorkers int
	// Immutable model bundle classifier and merge policy.
	MLClassifier analysis.DomainClassifier
	MLMode       analysis.MLMode
	MLCanary     MLCanaryConfig
	// URL ML is an independent, shadow-only specialist for caller-supplied URL
	// context. It never changes DNS or domain-only decisions.
	URLMLClassifier analysis.URLClassifier
	URLMLMode       analysis.MLMode
	URLMLShadow     URLMLShadowConfig
	// URLOpsBaseline is an optional frozen operational monitoring reference
	// (real shadow traffic, never the offline proxy). Nil means drift
	// monitoring falls back to the bundle reference.
	URLOpsBaseline *URLOperationalBaseline
	// URLOpsBaselineFailed marks a configured-but-unloadable baseline so the
	// status endpoint can report fail_open with a stable error class. The
	// failure state is injected by the env loader instead of a mutable global.
	URLOpsBaselineFailed     bool
	URLOpsBaselineErrorClass string
	// URLMLFeedback configures durable, privacy-safe label correlation. An
	// empty secret keeps the legacy ephemeral in-memory buffer.
	URLMLFeedback URLMLFeedbackConfig
	// PolicySemantics selects between fused adblock/security reporting
	// (legacy) and the separated content-policy decision (default).
	PolicySemantics PolicySemantics
	// AdblockExceptionsFile optionally pins the scoped content-exception
	// config path. Empty means the env loader decides
	// (SAFE_ZONE_ADBLOCK_EXCEPTIONS_FILE); empty/unset disables exceptions.
	AdblockExceptionsFile string
	// AdblockShadowExactEnabled turns on shadow exact/suffix observation
	// (PR3B-lite). Startup-only: read once at construction from this option
	// or SAFE_ZONE_ADBLOCK_SHADOW_EXACT_ENABLED (default false). Observation
	// never changes enforcement.
	AdblockShadowExactEnabled bool
}

type Service struct {
	lifecycleCtx    context.Context
	lifecycleCancel context.CancelFunc
	redis           *cache.Redis
	redisTimeout    time.Duration
	ttlAllowed      time.Duration
	ttlSuspicious   time.Duration
	ttlBlocked      time.Duration
	// telemetry owns the recent-analysis ring and persisted telemetry:
	// ring bounds plus the platform handles to serve them. See
	// TelemetryEngine; all telemetry behavior lives there, constructed
	// once in NewService.
	telemetry *TelemetryEngine
	// feed owns threat-feed matching: the live-feed Redis key plus the
	// platform handles to read it. See FeedEngine; all feed matching
	// behavior lives there, constructed once in NewService.
	feed              *FeedEngine
	feedRevisionKey   string
	feedPreset        string
	feedSources       []string
	feedStaleAfter    time.Duration
	aiMu              sync.Mutex
	ai                *ai.Client
	aiShared          bool
	cachedGeminiKey   string
	lastGeminiKeySync time.Time
	// aiRefineFlights coalesces concurrent refinements of the same
	// domain+verdict+score into one provider call (singleflight).
	aiRefineMu                      sync.Mutex
	aiRefineFlights                 map[string]*aiRefineCall
	whitelist                       *Whitelist
	policySnapshot                  atomic.Pointer[store.PolicySnapshot]
	policySnapshotRevision          atomic.Int64
	decisionShadow                  bool
	decisionShadowDiffs             atomic.Int64
	signalSchemaCurrentHits         atomic.Int64
	signalSchemaLegacyHits          atomic.Int64
	enforcer                        VerdictEnforcer
	lastRevisionMu                  sync.Mutex
	lastFeedRevision                string
	lastBrandRevision               string
	lastRevisionsKnown              bool
	analyzer                        *analysis.Analyzer
	analyzerMu                      sync.RWMutex
	analysisConfig                  config.AnalysisConfig
	configRevision                  string
	lastAnalysisConfigRaw           string
	lastReloadSource                string
	lastReloadTime                  time.Time
	configReloadWG                  sync.WaitGroup
	configReloadChan                string
	configReloadPoll                time.Duration
	configReloadOn                  bool
	nodeRole                        string
	subscribeReload                 func(context.Context, string) (<-chan string, func() error, error)
	reloadBackoffMin                time.Duration
	reloadBackoffMax                time.Duration
	store                           *store.DB
	brandStore                      analysis.BrandStore
	enrichEnabled                   bool
	enrichTimeout                   time.Duration
	enrichRetryIncomplete           bool
	enrichQueue                     chan enrichmentJob
	enrichDone                      chan struct{}
	enrichWG                        sync.WaitGroup
	enrichMu                        sync.Mutex
	enrichInFlight                  map[string]struct{}
	enrichmentLookup                func(context.Context, string) enrichmentSignals
	enrichmentRunsTotal             atomic.Int64
	enrichmentCompleteTotal         atomic.Int64
	enrichmentIncompleteTotal       atomic.Int64
	enrichmentWouldRetryTotal       atomic.Int64
	enrichmentDNSIncompleteTotal    atomic.Int64
	enrichmentTLSTimeoutTotal       atomic.Int64
	enrichmentTLSUnavailableTotal   atomic.Int64
	enrichmentWHOISTimeoutTotal     atomic.Int64
	enrichmentWHOISUnavailableTotal atomic.Int64
	whoisCacheTTL                   time.Duration
	osint                           *osint.Service

	// adblock owns the entire adblock subsystem: rule trie, sync metadata,
	// per-source policies, shadow observation and content exceptions. All
	// adblock behavior lives on AdblockEngine; Service only constructs it
	// in NewService and hands it a lifecycle context plus the store for
	// the goroutines that need them.
	adblock *AdblockEngine

	// ml owns the entire machine-learning subsystem: domain classifier
	// plus URL classifier with shadow sampling, telemetry, operational
	// baseline and feedback. See MLEngine; all ML behavior lives there,
	// constructed once in NewService.
	ml *MLEngine

	policySemantics PolicySemantics

	// overrideLookupFailures counts admin-override reads that failed. The
	// decision pipeline stays fail-open so a store error cannot block all
	// traffic, but every failure used to be invisible; this makes "my block
	// did not take effect" a number the operator can alert on.
	//
	// overrideConsecutiveFailures and the two timestamps are what make that
	// number actionable: a monotonic total cannot distinguish "broken right
	// now" from "broke three times since Tuesday", and the last-failure stamp
	// is what an alert rule can compare against.
	overrideLookupFailures      atomic.Int64
	overrideConsecutiveFailures atomic.Int64
	overrideLastFailureUnix     atomic.Int64
	overrideLastSuccessUnix     atomic.Int64

	// groupLookupFailures counts client-group resolution reads that failed.
	// The fallback to the built-in default group is deliberate: a store error
	// must not block every client, but it silently moved that client to a
	// different policy group. Counting and publishing the failure is what
	// turns "the wrong policy applied" into something an operator can see.
	//
	// groupConsecutiveFailures and the timestamps mirror the override
	// counters: the consecutive value resets on the first successful read, so
	// it distinguishes an active outage from historical blips.
	groupLookupFailures      atomic.Int64
	groupConsecutiveFailures atomic.Int64
	groupLastFailureUnix     atomic.Int64
	groupLastSuccessUnix     atomic.Int64

	// Policy-snapshot refresh health, published via DecisionPipelineStatus.
	// A failed refresh keeps serving the previous snapshot indefinitely, so
	// without these counters and the loaded-at stamp that staleness is
	// invisible to operators.
	policySnapshotRefreshFailures            atomic.Int64
	policySnapshotConsecutiveRefreshFailures atomic.Int64
	policySnapshotLastFailureUnix            atomic.Int64
	policySnapshotLastSuccessUnix            atomic.Int64

	// closeMu and closed make Close idempotent; a second call would otherwise
	// panic on the already-closed enrichDone channel.
	closeMu sync.Mutex
	closed  bool

	// overrideLookup is the seam through which override reads are made. It is
	// nil in production, so readEffectiveOverride calls the store directly; a
	// test installs a reader to drive the failure path, which is otherwise
	// unreachable because GetEffectiveOverride reports (nil, nil) — not an
	// error — once the store is disabled.
	//
	// It holds an interface rather than a bare func for a specific reason:
	// atomic.Pointer[T] can only store *T, so a func-typed T means "pointer to
	// nil func" is representable, and a caller that checks only the pointer
	// would invoke a nil function on the DNS hot path. An interface value
	// stored behind a pointer is nil only when the pointer is nil, which is
	// the state Store(nil) produces. Mirrors the counters above, which are
	// atomic for the same family of reasons.
	overrideLookup atomic.Pointer[overrideReader]
}

type ClientInfo struct {
	IP       string `json:"ip"`
	ClientID string `json:"client_id"`
}

type Analysis struct {
	analysis.Result
	CacheHit   bool              `json:"cache_hit"`
	AnalyzedAt string            `json:"analyzed_at"`
	Evidence   []osint.Evidence  `json:"evidence,omitempty"`
	URLML      *URLMLObservation `json:"url_ml,omitempty"`
	// Decision carries a policy action when this response already resolved
	// one (admin override/allowlist admission, legacy fused adblock). Nil
	// on pure engine paths: no content or admin policy was involved.
	Decision *PolicyDecision `json:"decision,omitempty"`
	// DecisionID identifies this evaluation. It reuses the request
	// correlation ID when present, otherwise a generated eval ID, so logs
	// join to telemetry rows carrying the same value.
	DecisionID string `json:"decision_id"`
	// Assessment declares what was evaluated for the security verdict.
	// Coverage is always "domain_only" until website inspection exists;
	// Skipped uses bare layer names for short-circuited stages and
	// "layer:reason" for conditional ones.
	Assessment Assessment `json:"assessment"`
}

type Policy struct {
	Domain string          `json:"domain"`
	Policy string          `json:"policy"`
	Result analysis.Result `json:"result"`
	// Decision explains the policy action independently of the security
	// verdict. Nil on paths that have not adopted the separated decision
	// model yet, and absent from legacy serialized payloads.
	Decision *PolicyDecision `json:"decision,omitempty"`
	CacheHit bool            `json:"cache_hit"`
	// DecisionID mirrors Analysis.DecisionID for the same evaluation.
	DecisionID string `json:"decision_id"`
	// Assessment mirrors Analysis.Assessment for the security Result.
	Assessment Assessment `json:"assessment"`
}

// Assessment coverage. Only domain_only exists today: no request path
// observes website content yet.
const AssessmentCoverageDomainOnly = "domain_only"

// Evaluation layers named in assessments. Bounded vocabulary so coverage
// stays measurable across API and DNS paths.
const (
	LayerIdentity      = "identity"
	LayerOverride      = "override"
	LayerWhitelist     = "whitelist"
	LayerAdblock       = "adblock"
	LayerContentPolicy = "content_policy"
	LayerThreatFeed    = "threat_feed"
	LayerLexical       = "lexical"
	LayerLexicalLocal  = "lexical_local"
	LayerDomainML      = "domain_ml"
	LayerAIRefine      = "ai_refine"
	LayerEnrichment    = "enrichment"
	LayerOSINT         = "osint"
	LayerURLML         = "url_ml"
	LayerGroupPolicy   = "group_policy"
	LayerResultCache   = "result_cache"
	LayerWebsite       = "website_content"
	// LayerClientGroup times client-to-group resolution (SQLite lookup).
	LayerClientGroup = "client_group"
)

// Skipped-layer reasons. Bare layer names mean short-circuited.
const (
	SkipNotObserved   = "not_observed"
	SkipNoURLContext  = "no_url_context"
	SkipLegacyFused   = "legacy_policy_fused"
	SkipAsync         = "async_background"
	SkipOutOfRange    = "score_out_of_range"
	SkipCacheOnly     = "cache_only"
	SkipNotApplicable = "not_applicable"
)

// Assessment describes which layers produced a security Result.
type Assessment struct {
	Coverage  string           `json:"coverage"`
	Evaluated []string         `json:"evaluated_layers"`
	Skipped   []string         `json:"skipped_layers"`
	Timings   map[string]int64 `json:"timings_us,omitempty"`
	// Feed records how the threat-feed layer resolved this evaluation:
	// exact hit, parent hit at a depth, or trusted-suffix bypass.
	// Nil when the layer missed without a bypass (miss-vs-skip already
	// lives in Evaluated/Skipped) or when the verdict came from cache.
	// Observability only; never gates a verdict (PR-08b/M7 shadow).
	Feed       *FeedScope `json:"feed_scope,omitempty"`
	SnapshotID string     `json:"snapshot_id,omitempty"`
}

// FeedScope describes one threat-feed layer resolution. Depth counts
// labels from the queried domain: 0 is the exact host.
type FeedScope struct {
	ExactMatch    bool   `json:"exact_match,omitempty"`
	Candidate     string `json:"candidate,omitempty"`
	Depth         int    `json:"depth,omitempty"`
	TrustBypassed bool   `json:"trust_bypassed,omitempty"`
	// SharedApex marks an exact IOC on shared infrastructure that was
	// downgraded to contextual evidence (FP-guard 2026-09, M7).
	SharedApex bool `json:"shared_apex,omitempty"`
}

func NewService(options Options) *Service {
	analysisConfig := options.AnalysisConfig
	if err := analysisConfig.Validate(); err != nil {
		analysisConfig = config.DefaultAnalysisConfig()
	}
	if options.Store != nil && options.Store.Enabled() {
		if storedConfig, err := options.Store.GetAnalysisConfig(context.Background()); err == nil && storedConfig != nil {
			analysisConfig = storedConfig.Clone()
		} else if err != nil {
			logjson.Warn("stored analysis config invalid; using configured defaults", map[string]any{
				"service": "risk",
				"error":   err.Error(),
			})
		}
	}

	recentLimit := options.RecentLimit
	if recentLimit <= 0 {
		recentLimit = 25
	}
	configReloadChannel := strings.TrimSpace(options.ConfigReloadChannel)
	if configReloadChannel == "" {
		configReloadChannel = defaultAnalysisConfigReloadChannel
	}
	threatFeedKey := options.ThreatFeedKey
	if threatFeedKey == "" {
		threatFeedKey = defaultThreatFeedKey
	}
	adblockDataRoot := strings.TrimSpace(options.AdblockFileRoot)
	if adblockDataRoot == "" {
		adblockDataRoot = config.FeedFileRoot()
	}
	aiClient := options.AIClient
	aiShared := aiClient != nil
	if aiClient == nil {
		aiClient = ai.NewClient(ai.Config{
			Provider:      options.AIProvider,
			GeminiBaseURL: options.GeminiBaseURL,
			GeminiAPIKey:  options.GeminiAPIKey,
			GeminiModel:   options.GeminiModel,
			GeminiTimeout: options.GeminiTimeout,
			OllamaBaseURL: options.OllamaBaseURL,
			OllamaModel:   options.OllamaModel,
			OllamaTimeout: options.OllamaTimeout,
		})
	}
	if !aiClient.Enabled() && !aiShared {
		aiClient = nil
	}
	mlMode := options.MLMode
	if mlMode != analysis.MLModeShadow && mlMode != analysis.MLModeEnforce {
		mlMode = analysis.MLModeDisabled
	}
	if options.MLClassifier == nil || !options.MLClassifier.Enabled() {
		mlMode = analysis.MLModeDisabled
	}
	mlCanary := options.MLCanary
	if err := mlCanary.validate(); err != nil {
		mlCanary = MLCanaryConfig{}
	}
	// Direct constructor callers cannot return a startup error. Degrade an
	// unbounded enforce request to shadow; env-based startup rejects it earlier.
	if mlMode == analysis.MLModeEnforce && !mlCanary.enabled() {
		mlMode = analysis.MLModeShadow
	}
	urlMLMode := options.URLMLMode
	if urlMLMode != analysis.MLModeShadow {
		urlMLMode = analysis.MLModeDisabled
	}
	urlMLShadow := options.URLMLShadow
	if urlMLShadow.Percent == 0 {
		urlMLShadow.Percent = 100
	}
	if err := urlMLShadow.validate(); err != nil {
		urlMLShadow = URLMLShadowConfig{Percent: 100}
	}
	urlFeedback := options.URLMLFeedback
	// Created before the feedback backend so the backend can be handed the
	// service lifecycle: the durable store's background prune stops on
	// shutdown rather than outliving the service.
	lifecycleCtx, lifecycleCancel := context.WithCancel(context.Background())
	var urlFeedbackBackendImpl urlFeedbackBackend
	switch urlFeedback.Secret {
	case "":
		// No secret injected: keep the ephemeral in-memory buffer. Labels are
		// best-effort diagnostics and never survive a restart.
		urlFeedbackBackendImpl = newURLFeedbackStore(8192)
	default:
		if urlFeedback.KeyVersion == 0 {
			urlFeedback.KeyVersion = 1
		}
		if urlFeedback.Retention == 0 {
			urlFeedback.Retention = defaultURLFeedbackRetentionHours * time.Hour
		}
		if urlFeedback.MaxRows == 0 {
			urlFeedback.MaxRows = defaultURLFeedbackMaxRows
		}
		if err := urlFeedback.validate(); err != nil {
			logjson.Warn("invalid URL ML feedback configuration; feedback fails closed", map[string]any{
				"service": "risk",
				"error":   err.Error(),
			})
			urlFeedbackBackendImpl = newDurableURLFeedbackStore(lifecycleCtx, nil, URLMLFeedbackConfig{
				KeyVersion: 1,
				Retention:  defaultURLFeedbackRetentionHours * time.Hour,
				MaxRows:    defaultURLFeedbackMaxRows,
			})
		} else {
			// Durable mode. A nil/disabled store keeps failing closed for
			// labels while analysis stays unaffected.
			urlFeedbackBackendImpl = newDurableURLFeedbackStore(lifecycleCtx, options.Store, urlFeedback)
		}
	}

	wl := NewWhitelist(options.Store)
	// A failed load keeps the previous (empty) index, which means the allow
	// list is not what the operator configured. The error used to be
	// discarded here, so the service started with an empty allow list and
	// nothing said so: whitelisted domains fell through to the decision
	// pipeline and could be blocked. Report it, and let the caller decide
	// whether it is fatal for its environment.
	useWhitelistFile := options.WhitelistPath != ""
	if useWhitelistFile && options.NodeRole == "dns-resolver" && options.Store != nil && options.Store.Enabled() {
		// The file import is core-api's job; the resolver loads the
		// imported set from the shared store (reconciler converges it).
		useWhitelistFile = false
	}
	if useWhitelistFile {
		if err := wl.LoadFromFile(options.WhitelistPath); err != nil {
			logjson.Error("whitelist load failed; the allow list is not in effect", map[string]any{
				"service":     "risk",
				"source":      "file",
				"path":        options.WhitelistPath,
				"error":       err.Error(),
				"consequence": "whitelisted domains are scored by the decision pipeline and can be blocked",
			})
		}
	} else if options.Store != nil && options.Store.Enabled() {
		if err := wl.LoadFromDB(); err != nil {
			logjson.Error("whitelist load failed; the allow list is not in effect", map[string]any{
				"service":     "risk",
				"source":      "database",
				"error":       err.Error(),
				"consequence": "whitelisted domains are scored by the decision pipeline and can be blocked",
			})
		}
	}

	brandStore := analysis.BrandStore(store.NewBrandStore(
		options.Store,
		options.Redis,
		options.RedisTimeout,
		configDuration(options.BrandCacheTTL, 5*time.Minute),
	))

	enrichQueueSize := options.EnrichQueueSize
	if enrichQueueSize <= 0 {
		enrichQueueSize = 256
	}
	enrichWorkers := options.EnrichWorkers
	if enrichWorkers <= 0 {
		enrichWorkers = 1
	}

	svc := &Service{
		lifecycleCtx:    lifecycleCtx,
		lifecycleCancel: lifecycleCancel,
		redis:           options.Redis,
		redisTimeout:    configDuration(options.RedisTimeout, defaultRedisTimeout),
		ttlAllowed:      configDuration(options.TTLAllowed, defaultCacheTTLAllowed),
		ttlSuspicious:   configDuration(options.TTLSuspicious, defaultCacheTTLSuspicious),
		ttlBlocked:      configDuration(options.TTLBlocked, defaultCacheTTLBlocked),
		telemetry: &TelemetryEngine{
			recentLimit:      recentLimit,
			recentTTL:        configDuration(options.RecentTTL, 24*time.Hour),
			redis:            options.Redis,
			redisTimeout:     configDuration(options.RedisTimeout, defaultRedisTimeout),
			store:            options.Store,
			samplePercent:    int32(store.TelemetryWritePercentFromEnv()), // #nosec G115 -- helper bounds the value to [0,100].
			sampleConfigured: true,
		},
		feed: &FeedEngine{
			threatFeedKey: threatFeedKey,
			redis:         options.Redis,
			redisTimeout:  configDuration(options.RedisTimeout, defaultRedisTimeout),
		},
		feedRevisionKey:       feed.RevisionKey(threatFeedKey),
		feedPreset:            options.FeedPreset,
		feedSources:           append([]string(nil), options.FeedSources...),
		feedStaleAfter:        options.FeedStaleAfter,
		decisionShadow:        options.DecisionShadow,
		ai:                    aiClient,
		aiShared:              aiShared,
		whitelist:             wl,
		store:                 options.Store,
		brandStore:            brandStore,
		configReloadChan:      configReloadChannel,
		configReloadPoll:      configDuration(options.ConfigReloadPollInterval, defaultAnalysisConfigReloadPollInterval),
		configReloadOn:        options.ConfigReloadEnabled,
		nodeRole:              strings.TrimSpace(options.NodeRole),
		reloadBackoffMin:      analysisConfigReloadBackoffFloor,
		reloadBackoffMax:      analysisConfigReloadBackoffCap,
		enrichEnabled:         options.EnrichEnabled,
		enrichTimeout:         options.EnrichTimeout,
		enrichRetryIncomplete: options.EnrichRetryIncomplete,
		enrichDone:            make(chan struct{}),
		enrichInFlight:        make(map[string]struct{}),
		whoisCacheTTL:         configDuration(options.WhoisCacheTTL, 7*24*time.Hour),
		osint:                 options.OSINT,
		adblock: &AdblockEngine{
			adblockDataRoot:   adblockDataRoot,
			adblockHTTPClient: options.AdblockHTTPClient,
		},
		ml: &MLEngine{
			mlClassifier:               options.MLClassifier,
			mlMode:                     mlMode,
			mlCanary:                   mlCanary,
			urlMLClassifier:            options.URLMLClassifier,
			urlMLMode:                  urlMLMode,
			urlMLShadow:                urlMLShadow,
			urlMLOpsBaseline:           options.URLOpsBaseline,
			urlMLOpsBaselineFailed:     options.URLOpsBaselineFailed,
			urlMLOpsBaselineErrorClass: options.URLOpsBaselineErrorClass,
			urlMLFeedback:              urlFeedbackBackendImpl,
		},
		policySemantics: NormalizePolicySemantics(string(options.PolicySemantics)),
	}
	svc.adblock.adblockMatchMode.Store(string(parseAdblockMatchMode(config.String(envAdblockMatchMode, string(adblockMatchModeSuffix)))))
	svc.adblock.adblockSourcePolicies.Store(&adblockSourcePolicySet{})
	svc.adblock.adblockTrie.Store(domaintrie.NewTrie())
	svc.adblock.adblockResync = make(chan struct{}, 1)
	svc.adblock.adblockShadowExactEnabled = options.AdblockShadowExactEnabled || config.Bool(envAdblockShadowExactEnabled, false)
	svc.adblock.adblockExceptionsFile = strings.TrimSpace(options.AdblockExceptionsFile)
	if svc.adblock.adblockExceptionsFile == "" {
		svc.adblock.adblockExceptionsFile = strings.TrimSpace(config.String(envAdblockExceptionsFile, ""))
	} else {
		svc.adblock.adblockExceptionsPinned = true
	}
	svc.adblock.adblockExceptions.Store(newEmptyAdblockExceptionSnapshot())
	svc.adblock.policySemantics = svc.policySemantics
	svc.adblock.reloadAdblockExceptions()
	svc.adblock.refreshAdblockEnabled(svc.store)
	// Reconcile the persisted match mode at startup so an operator change
	// survives a restart instead of reverting to the environment default.
	svc.adblock.refreshAdblockMatchMode(svc.store)
	// Same reconciliation for per-source policies: a persisted change must
	// survive a restart, and the periodic refresh keeps both processes in step
	// afterwards so the policy no longer needs a two-service restart to apply.
	svc.adblock.refreshAdblockSourcePolicies(svc.store)
	if svc.redis != nil {
		svc.subscribeReload = svc.redis.Subscribe
	}
	svc.enforcer = newVerdictEnforcer(&svc.ml.mlTelemetry)
	svc.enrichmentLookup = svc.defaultEnrichmentLookup
	svc.applyAnalysisConfig(analysisConfig, configReloadSourceStartup)
	if svc.enrichEnabled && svc.redis != nil && svc.redis.Enabled() && svc.enrichTimeout > 0 {
		svc.enrichQueue = make(chan enrichmentJob, enrichQueueSize)
		svc.enrichWG.Add(enrichWorkers)
		for i := 0; i < enrichWorkers; i++ {
			go svc.enrichmentWorker()
		}
	}
	if svc.shouldRunConfigReloadSubscriber() {
		svc.configReloadWG.Add(1)
		go svc.runConfigReloadSubscriber()
	}
	if svc.shouldRunConfigReloadReconciler() {
		svc.configReloadWG.Add(1)
		go svc.runConfigReloadReconciler()
	}
	if svc.store != nil && svc.store.Enabled() {
		if err := svc.RefreshPolicySnapshot(context.Background()); err != nil {
			logjson.Warn("policy snapshot initial load failed; falling back to DB lookups", map[string]any{
				"service": "risk",
				"error":   err.Error(),
			})
		}
		svc.configReloadWG.Add(1)
		go svc.runPolicySnapshotReconciler()
	}

	// Clean crash orphans from replaceFile's remove-then-rename window before
	// the sync goroutines start writing new temp files. Synchronous so the
	// count is logged once at startup rather than racing the sync loop.
	if removed := svc.adblock.sweepAdblockTempFiles(); removed > 0 {
		logjson.Info("removed orphaned adblock temp files", map[string]any{"removed": removed})
	}

	if !options.DisableAdblockSync {
		go svc.adblock.runAdblockSync(svc.lifecycleCtx)
		go svc.adblock.runAdblockConfigSync(svc.lifecycleCtx, svc.store)
	}

	return svc
}

// Close stops background work and releases resources. It is safe to call more
// than once.
//
// It used to be a bare `close(s.enrichDone)`, so a second call panicked with
// "close of closed channel". That is reachable in practice: the enrichment
// goroutine closes the channel on its own error path, and several tests plus
// the deferred cleanup in the constructors call Close as well.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	s.closeMu.Unlock()

	s.lifecycleCancel()
	if s.enrichDone != nil {
		close(s.enrichDone)
	}
	s.enrichWG.Wait()
	s.configReloadWG.Wait()
	// The durable URL-feedback prune runs on its own goroutine and holds the
	// SQLite connection; wait for it before closing the store, or it observes
	// a closed database and records a spurious persistence error.
	s.ml.urlMLFeedback.waitForPrune()
	var err error
	if s.redis != nil {
		err = s.redis.Close()
	}
	if s.store != nil {
		err = errors.Join(err, s.store.Close())
	}
	return err
}
