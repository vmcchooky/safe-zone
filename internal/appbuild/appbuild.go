package appbuild

import (
	"net/http"
	"time"

	"safe-zone/internal/api/httputil"
	"safe-zone/internal/config"
	"safe-zone/internal/logjson"
	"safe-zone/internal/observability"
	"safe-zone/internal/risk"
	"safe-zone/internal/serve"
)

func NewRiskService(service string) *risk.Service {
	return risk.NewServiceFromEnvForRole(service)
}

func NewMetrics() *observability.Registry {
	return observability.NewRegistry()
}

func RateLimitingEnabled() bool {
	return config.Bool("SAFE_ZONE_RATELIMIT_ENABLED", true)
}

func RefuseOnWhitelistError(service string, svc *risk.Service) bool {
	if svc == nil {
		return true
	}
	loadErr := svc.Whitelist().LoadError()
	if loadErr == nil {
		return false
	}
	logjson.Error("whitelist failed to load; refusing to start in production", map[string]any{
		"service":     service,
		"error":       loadErr.Error(),
		"consequence": "whitelisted domains are scored by the decision pipeline and can be blocked",
	})
	return config.IsProduction()
}

func CloseRisk(service string, svc *risk.Service) {
	if svc == nil {
		return
	}
	if err := svc.Close(); err != nil {
		logjson.Warn("risk service close failed", map[string]any{
			"service": service,
			"error":   err.Error(),
		})
	}
}

func Wrap(service string, metrics *observability.Registry, handler http.Handler) http.Handler {
	return serve.WithRequestID(httputil.LogRequests(service, metrics)(
		serve.SecurityHeaders(serve.Recovery(handler, metrics))))
}

func HTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
