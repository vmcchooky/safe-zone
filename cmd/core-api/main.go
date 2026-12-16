package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"safe-zone/internal/agent"
	apiapp "safe-zone/internal/api/app"
	apiassets "safe-zone/internal/api/assets"
	"safe-zone/internal/api/handlers"
	"safe-zone/internal/api/httputil"
	"safe-zone/internal/api/server"
	"safe-zone/internal/auth"
	"safe-zone/internal/config"
	"safe-zone/internal/feed"
	"safe-zone/internal/logjson"
	"safe-zone/internal/observability"
	"safe-zone/internal/ratelimit"
	"safe-zone/internal/risk"
	"safe-zone/internal/serve"
)

func main() {
	os.Exit(run())
}

func run() int {
	addr := config.String("SAFE_ZONE_CORE_API_ADDR", ":8080")
	shutdownTimeout := config.DurationMillis("SAFE_ZONE_SHUTDOWN_TIMEOUT_MS", 10*time.Second)

	security, err := loadRuntimeSecurity()
	if err != nil {
		logjson.Error("core-api security bootstrap failed", map[string]any{
			"service": "core-api",
			"error":   err.Error(),
		})
		return 1
	}

	feedPreset := config.String("SAFE_ZONE_AGENT_FEED_PRESET", "")
	feedSources, err := feed.ResolveSources(config.String("SAFE_ZONE_AGENT_FEED_SOURCES", ""), feedPreset)
	if err != nil {
		logjson.Error("core-api invalid threat feed configuration", map[string]any{
			"service": "core-api",
			"error":   err.Error(),
		})
		return 1
	}
	// A deployment with no threat feed is not a deployment with less
	// protection: the feed is the only layer that knows about a domain
	// that is already listed as malicious. The default configuration had no
	// source at all, so a stock production install blocked nothing that
	// the lexical heuristics did not catch, and the alert rules that watch
	// feed staleness could never fire because "configured" was false.
	//
	// The guard is on the configuration, not on the feed being populated:
	// at start-up the first sync may not have run yet. So it asks the
	// question that configuration can answer: is there a source, and is
	// there something that will sync it?
	//
	// A source set alone is not enough. The agent task is opt-in
	// (SAFE_ZONE_AGENT_ENABLED defaults to false), and the daemon reads a
	// different variable, so a preset with neither the agent nor the
	// daemon configured would satisfy the check while nothing ever
	// populates the feed.
	daemonSource := strings.TrimSpace(config.String("SAFE_ZONE_THREAT_FEED_SOURCE", ""))
	agentEnabled := config.Bool("SAFE_ZONE_AGENT_ENABLED", false)
	if problem := feedConfigurationProblem(feedSources, agentEnabled, daemonSource); problem != nil {
		logjson.Error("core-api threat feed configuration is not usable in production", map[string]any{
			"service": "core-api",
			"error":   problem.Error(),
		})
		return 1
	}
	feedKey := config.String("SAFE_ZONE_THREAT_FEED_KEY", feed.DefaultThreatFeedKey)
	feedTTL, feedTTLErr := feed.TTLFromDays(config.Int("SAFE_ZONE_FEED_TTL_DAYS", 14))
	if feedTTLErr != nil {
		logjson.Error("core-api invalid feed TTL configuration", map[string]any{
			"service": "core-api",
			"error":   feedTTLErr.Error(),
		})
		return 1
	}
	feedChurnTTL, feedChurnTTLErr := feed.ChurnTTLFromDays(config.Int("SAFE_ZONE_FEED_CHURN_TTL_DAYS", 0))
	if feedChurnTTLErr != nil {
		logjson.Error("core-api invalid feed churn TTL configuration", map[string]any{
			"service": "core-api",
			"error":   feedChurnTTLErr.Error(),
		})
		return 1
	}
	// The agent runs its own sync loop, so the same interval guard the daemon
	// applies has to be enforced here too or a short churn window would quietly
	// punch holes in feed coverage between cycles.
	if err := feed.CheckChurnTTLAgainstInterval(
		feedChurnTTL,
		config.DurationSeconds("SAFE_ZONE_FEED_SYNC_INTERVAL_SECONDS", 24*time.Hour),
	); err != nil {
		logjson.Error("core-api invalid feed churn TTL configuration", map[string]any{
			"service": "core-api",
			"error":   err.Error(),
		})
		return 1
	}
	feedStaleAfter := config.DurationSeconds("SAFE_ZONE_AGENT_FEED_STALE_AFTER_SECONDS", 36*time.Hour)
	feedAdmissionMode, err := feed.NormalizeAdmissionMode(config.String("SAFE_ZONE_AGENT_FEED_ADMISSION_MODE", string(feed.AdmissionLegacy)))
	if err != nil || feedAdmissionMode == feed.AdmissionFilter {
		if err == nil {
			err = fmt.Errorf("feed admission mode %q is evaluation-only", feedAdmissionMode)
		}
		logjson.Error("core-api invalid feed admission configuration", map[string]any{
			"service": "core-api",
			"error":   err.Error(),
		})
		return 1
	}

	riskService := risk.NewServiceFromEnvForRole("core-api")
	// The allow list is the primary safety valve: a whitelisted domain
	// short-circuits the feed, lexical, ML, AI, OSINT and group enforcement
	// layers. Starting with a failed allow list means the service runs with
	// protection the operator did not configure, so production refuses to
	// start instead of degrading silently.
	if loadErr := riskService.Whitelist().LoadError(); loadErr != nil {
		logjson.Error("whitelist failed to load; refusing to start in production", map[string]any{
			"service":     "core-api",
			"error":       loadErr.Error(),
			"consequence": "whitelisted domains are scored by the decision pipeline and can be blocked",
		})
		if config.IsProduction() {
			return 1
		}
	}
	metrics := observability.NewRegistry()
	cfg := handlers.Config{

		DeploymentTier:      config.String("SAFE_ZONE_DEPLOYMENT_TIER", "budget-vps"),
		RateLimitingEnabled: config.Bool("SAFE_ZONE_RATELIMIT_ENABLED", true),
		SessionSecret:       security.sessionSecret,
		AdminUsername:       config.String("SAFE_ZONE_ADMIN_USERNAME", auth.RoleAdmin),
		AdminPasswordHash:   security.adminPasswordHash,
		AdminAPIKey:         security.adminAPIKey,
		PublicHost:          config.String("SAFE_ZONE_PUBLIC_HOST", ""),
		FeedKey:             feedKey,
		FeedPreset:          feedPreset,
		FeedSources:         feedSources,
		FeedStaleAfter:      feedStaleAfter,
	}
	defer func() {
		if err := riskService.Close(); err != nil {
			logjson.Warn("risk service close failed", map[string]any{
				"service": "core-api",
				"error":   err.Error(),
			})
		}
	}()
	/* logCacheStatus removed */
	/* logAnalysisConfigReloadStatus removed */

	// --- Rate limiting ---
	rlEnabled := config.Bool("SAFE_ZONE_RATELIMIT_ENABLED", true)
	var tiered *ratelimit.TieredMiddleware
	var stopLimiters func()
	if rlEnabled {
		tiered, stopLimiters = newTieredMiddleware()
		defer stopLimiters()
		logjson.Info("rate limiting enabled", map[string]any{
			"service":     "core-api",
			"analyze_rpm": config.Float64("SAFE_ZONE_RATELIMIT_ANALYZE_RPM", 10),
			"default_rpm": config.Float64("SAFE_ZONE_RATELIMIT_DEFAULT_RPM", 60),
		})
	}

	// --- Agent Engine ---
	var agentEngine *agent.Engine
	if config.Bool("SAFE_ZONE_AGENT_ENABLED", false) {
		agentEngine = agent.NewEngine()

		// Audit Task
		auditTask := agent.NewAuditTask(
			riskService.StoreDB(),
			riskService.AIClient(),
			riskService.RedisCache(),
			agent.AuditConfig{
				MinOccurrences:      config.Int("SAFE_ZONE_AGENT_AUDIT_MIN_OCCURRENCES", 3),
				MaxPerCycle:         config.Int("SAFE_ZONE_AGENT_AUDIT_MAX_PER_CYCLE", 50),
				ConfidenceThreshold: config.Float64("SAFE_ZONE_AGENT_AUDIT_CONFIDENCE_THRESHOLD", 0.7),
				EnrichTimeout:       config.DurationSeconds("SAFE_ZONE_AGENT_ENRICH_TIMEOUT_SECONDS", 5*time.Second),
				Lookback:            config.DurationSeconds("SAFE_ZONE_AGENT_AUDIT_LOOKBACK_SECONDS", 24*time.Hour),
				// AutoEnforce restores direct audit-to-override writes. It
				// defaults to false: findings become reviewable proposals
				// at /v1/agent/proposals instead of durable global blocks.
				AutoEnforce: config.Bool("SAFE_ZONE_AGENT_AUDIT_AUTO_ENFORCE", false),
			},
		)
		auditTask.SetOnOverrideWrittenHook(func(ctx context.Context) {
			_ = riskService.RefreshPolicySnapshot(ctx)
			_, _ = riskService.PublishPolicySnapshotReload(ctx)
		})
		agentEngine.Register(
			auditTask,
			config.DurationSeconds("SAFE_ZONE_AGENT_AUDIT_INTERVAL_SECONDS", 1*time.Hour),
			config.DurationSeconds("SAFE_ZONE_AGENT_AUDIT_TIMEOUT_SECONDS", 5*time.Minute),
			true,
		)

		// Feed Sync Task
		feedSyncTask := agent.NewFeedSyncTask(
			riskService.StoreDB(),
			agent.FeedSyncConfig{
				Sources:                    feedSources,
				FileRoot:                   config.FeedFileRoot(),
				MaxBytes:                   int64(config.Int("SAFE_ZONE_FEED_MAX_BYTES", int(feed.DefaultMaxFeedBytes))),
				RedisAddr:                  config.String("SAFE_ZONE_REDIS_ADDR", ""),
				RedisPassword:              config.SecretString("SAFE_ZONE_REDIS_PASSWORD", ""),
				RedisDB:                    config.Int("SAFE_ZONE_REDIS_DB", 0),
				FeedKey:                    feedKey,
				Timeout:                    config.DurationSeconds("SAFE_ZONE_AGENT_FEED_TIMEOUT_SECONDS", 2*time.Minute),
				ParserDriftInvalidRatio:    config.Float64("SAFE_ZONE_AGENT_FEED_DRIFT_INVALID_RATIO", 0.20),
				ParserDriftMinInvalid:      config.Int("SAFE_ZONE_AGENT_FEED_DRIFT_MIN_INVALID", 25),
				CacheInvalidationMinWrites: int64(config.Int("SAFE_ZONE_AGENT_FEED_CACHE_INVALIDATION_MIN_WRITES", 1)),
				TTL:                        feedTTL,
				ChurnTTL:                   feedChurnTTL,
				AdmissionMode:              feedAdmissionMode,
				AllowInsecureHTTP:          config.Bool("SAFE_ZONE_FEED_ALLOW_INSECURE_HTTP", false),
			},
		)
		agentEngine.Register(
			feedSyncTask,
			config.DurationSeconds("SAFE_ZONE_AGENT_FEED_INTERVAL_SECONDS", 24*time.Hour),
			config.DurationSeconds("SAFE_ZONE_AGENT_FEED_TIMEOUT_SECONDS", 2*time.Minute),
			len(feedSources) > 0,
		)

		osintInterval := config.DurationSeconds("SAFE_ZONE_AGENT_OSINT_INTERVAL_SECONDS", 1*time.Hour)
		// The churn split is only safe while the shortened window outlives the
		// interval at which members get re-scored, otherwise an entry that is still
		// live expires in the gap between cycles. feed.CheckChurnTTLAgainstInterval
		// refuses the process for the feed entrypoints; this one degrades to the base
		// TTL with a warning instead, because the OSINT audit task is optional and
		// currently disabled, and a bad value in an unused task must not keep
		// core-api from serving DNS.
		if err := feed.CheckChurnTTLAgainstInterval(feedChurnTTL, osintInterval); err != nil {
			logjson.Warn("osint promotion churn TTL unusable; falling back to the base feed TTL", map[string]any{
				"service":   "core-api",
				"task":      "osint-audit",
				"churn_ttl": feedChurnTTL.String(),
				"interval":  osintInterval.String(),
				"error":     err.Error(),
			})
			feedChurnTTL = 0
		}

		osintTask := agent.NewOSINTTask(
			riskService.StoreDB(),
			riskService.OSINT(),
			riskService.RedisCache(),
			agent.OSINTConfig{
				MaxPerCycle: config.Int("SAFE_ZONE_AGENT_OSINT_MAX_PER_CYCLE", 50),
				Lookback:    config.DurationSeconds("SAFE_ZONE_AGENT_OSINT_LOOKBACK_SECONDS", 24*time.Hour),
				ThreatKey:   feedKey,
				TTL:         feedTTL,
				ChurnTTL:    feedChurnTTL,
			},
		)
		agentEngine.Register(
			osintTask,
			osintInterval,
			config.DurationSeconds("SAFE_ZONE_AGENT_OSINT_TIMEOUT_SECONDS", 2*time.Minute),
			config.Bool("SAFE_ZONE_OSINT_ENABLED", false),
		)

		// Alert Task
		alertTask := agent.NewAlertTask(
			riskService.StoreDB(),
			agent.AlertConfig{
				WebhookURL:        config.SecretString("SAFE_ZONE_AGENT_WEBHOOK_URL", ""),
				MinEvents:         config.Int("SAFE_ZONE_AGENT_ALERT_MIN_EVENTS", 1),
				Timeout:           config.DurationSeconds("SAFE_ZONE_AGENT_ALERT_TIMEOUT_SECONDS", 30*time.Second),
				TelegramEnabled:   config.Bool("SAFE_ZONE_ALERT_TELEGRAM_ENABLED", false),
				TelegramToken:     config.SecretString("SAFE_ZONE_ALERT_TELEGRAM_TOKEN", ""),
				TelegramChatID:    config.String("SAFE_ZONE_ALERT_TELEGRAM_CHAT_ID", ""),
				SlackEnabled:      config.Bool("SAFE_ZONE_ALERT_SLACK_ENABLED", false),
				SlackWebhookURL:   config.SecretString("SAFE_ZONE_ALERT_SLACK_WEBHOOK_URL", ""),
				EmailEnabled:      config.Bool("SAFE_ZONE_ALERT_EMAIL_ENABLED", false),
				EmailSMTPHost:     config.String("SAFE_ZONE_ALERT_EMAIL_SMTP_HOST", ""),
				EmailSMTPPort:     config.Int("SAFE_ZONE_ALERT_EMAIL_SMTP_PORT", 0),
				EmailSMTPUsername: config.String("SAFE_ZONE_ALERT_EMAIL_USERNAME", ""),
				EmailFrom:         config.String("SAFE_ZONE_ALERT_EMAIL_FROM", ""),
				EmailPassword:     config.SecretString("SAFE_ZONE_ALERT_EMAIL_PASSWORD", ""),
				EmailTo:           config.String("SAFE_ZONE_ALERT_EMAIL_TO", ""),
			},
		)
		webhookURL := config.SecretString("SAFE_ZONE_AGENT_WEBHOOK_URL", "")
		alertEnabled := webhookURL != "" ||
			config.Bool("SAFE_ZONE_ALERT_TELEGRAM_ENABLED", false) ||
			config.Bool("SAFE_ZONE_ALERT_SLACK_ENABLED", false) ||
			config.Bool("SAFE_ZONE_ALERT_EMAIL_ENABLED", false)

		agentEngine.Register(
			alertTask,
			config.DurationSeconds("SAFE_ZONE_AGENT_ALERT_INTERVAL_SECONDS", 15*time.Minute),
			config.DurationSeconds("SAFE_ZONE_AGENT_ALERT_TIMEOUT_SECONDS", 30*time.Second),
			alertEnabled,
		)

		// Whitelist Update Task
		//
		// Disabled by default. The task replaces the entire allow list and
		// rebuilds the Bloom filter from a downloaded file, so enabling it
		// without a controlled import/backup/rollback drill first means one
		// bad download rewrites the allow list the operator curated. The
		// canonical plan and the production checklist both ask for this to
		// stay off until that drill has passed.
		whitelistUpdateTask := agent.NewWhitelistUpdateTask(
			riskService.StoreDB(),
			riskService.Whitelist(),
			agent.WhitelistUpdateConfig{
				SourceURL: config.String("SAFE_ZONE_AGENT_WHITELIST_SOURCE_URL", "https://tranco-list.eu/download/L/1000000"),
				Timeout:   config.DurationSeconds("SAFE_ZONE_AGENT_WHITELIST_TIMEOUT_SECONDS", 10*time.Minute),
				Enabled:   config.Bool("SAFE_ZONE_AGENT_WHITELIST_ENABLED", false),
				// The digest of the expected source file. Without it a
				// truncated download or a tampered response reaches the
				// import path and replaces the allow list.
				SHA256: config.String("SAFE_ZONE_AGENT_WHITELIST_SHA256", ""),
			},
		)
		agentEngine.Register(
			whitelistUpdateTask,
			config.DurationSeconds("SAFE_ZONE_AGENT_WHITELIST_INTERVAL_SECONDS", 7*24*time.Hour),
			config.DurationSeconds("SAFE_ZONE_AGENT_WHITELIST_TIMEOUT_SECONDS", 10*time.Minute),
			config.Bool("SAFE_ZONE_AGENT_WHITELIST_ENABLED", true),
		)

		agentEngine.Start()
		defer agentEngine.Stop()
		logjson.Info("agent engine enabled", map[string]any{"service": "core-api"})
	}

	h := handlers.New(riskService, metrics, cfg)
	mux := server.NewRouter(h, agentEngine, apiassets.FS, apiapp.StaticFS)

	var handler http.Handler = mux
	if tiered != nil {
		handler = tiered.Wrap(mux)
	}

	recoveryHandler := serve.Recovery(handler, metrics)
	securityHeadersHandler := serve.SecurityHeaders(recoveryHandler)
	requestIDHandler := serve.WithRequestID(httputil.LogRequests("core-api", metrics)(securityHeadersHandler))

	srv := &http.Server{
		Addr:              addr,
		Handler:           requestIDHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	logjson.Info("service listening", map[string]any{
		"service": "core-api",
		"addr":    addr,
	})
	if err := serve.RunHTTPServer(srv, shutdownTimeout); err != nil {
		logjson.Error("core-api server stopped with error", map[string]any{
			"service": "core-api",
			"error":   err.Error(),
		})
		return 1
	}
	return 0
}
