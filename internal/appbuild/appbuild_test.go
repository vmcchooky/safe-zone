package appbuild

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"safe-zone/internal/observability"
	"safe-zone/internal/risk"
)

func TestHTTPServerTimeouts(t *testing.T) {
	for _, service := range []string{"core-api", "dns-resolver"} {
		srv := HTTPServer(":8080", http.NotFoundHandler())
		if srv.ReadHeaderTimeout != 5*time.Second || srv.ReadTimeout != 10*time.Second ||
			srv.WriteTimeout != 10*time.Second || srv.IdleTimeout != 60*time.Second ||
			srv.MaxHeaderBytes != 64<<10 {
			t.Fatalf("%s server timeouts = %v/%v/%v/%v/%d", service,
				srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout, srv.MaxHeaderBytes)
		}
		if srv.Addr != ":8080" || srv.Handler == nil {
			t.Fatalf("%s server addr/handler not set", service)
		}
	}
}

func TestWrapAppliesSecurityHeadersAndRequestID(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, service := range []string{"core-api", "dns-resolver"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		Wrap(service, observability.NewRegistry(), inner).ServeHTTP(rec, req)
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s missing security headers: %v", service, rec.Header())
		}
		if rec.Header().Get("X-Request-Id") == "" {
			t.Fatalf("%s missing request ID header", service)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d, want 200", service, rec.Code)
		}
	}
}

func TestWrapRecoversPanics(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	Wrap("dns-resolver", observability.NewRegistry(), inner).ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 after recovery", rec.Code)
	}
}

func TestNilGuards(t *testing.T) {
	if !RefuseOnWhitelistError("core-api", nil) {
		t.Fatal("nil service must refuse startup")
	}
	CloseRisk("core-api", nil)
}

func TestRefuseOnWhitelistErrorHealthyService(t *testing.T) {
	if RefuseOnWhitelistError("core-api", &risk.Service{}) {
		t.Fatal("healthy zero service must not refuse startup")
	}
}

func TestRateLimitingEnabledFromEnv(t *testing.T) {
	t.Setenv("SAFE_ZONE_RATELIMIT_ENABLED", "false")
	if RateLimitingEnabled() {
		t.Fatal("expected disabled from env")
	}
	t.Setenv("SAFE_ZONE_RATELIMIT_ENABLED", "true")
	if !RateLimitingEnabled() {
		t.Fatal("expected enabled from env")
	}
}
