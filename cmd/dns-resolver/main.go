package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"safe-zone/internal/api/httputil"
	"safe-zone/internal/config"
	"safe-zone/internal/dns/doh"
	"safe-zone/internal/dns/resolver"
	"safe-zone/internal/dns/server"
	"safe-zone/internal/logjson"
	"safe-zone/internal/netguard"
	"safe-zone/internal/observability"
	"safe-zone/internal/ratelimit"
	"safe-zone/internal/risk"
	"safe-zone/internal/serve"
)

func main() {
	os.Exit(run())
}

func run() int {
	// Loopback by default. Caddy fronts /dns-query over 443 (see Caddyfile) and
	// docker-compose.production.yml publishes 8081 on 127.0.0.1, so nothing
	// legitimate needs this listener on a public interface. Binding 0.0.0.0 by
	// default turned any host that ran the binary directly into an open
	// resolver reachable by anyone, which is a reflection and amplification
	// vector. An operator exposing DoH to the network sets
	// SAFE_ZONE_DNS_RESOLVER_ADDR explicitly.
	addr := config.String("SAFE_ZONE_DNS_RESOLVER_ADDR", "127.0.0.1:8081")
	shutdownTimeout := config.DurationMillis("SAFE_ZONE_SHUTDOWN_TIMEOUT_MS", 10*time.Second)

	adminAPIKey, err := config.SecretStringE("SAFE_ZONE_ADMIN_API_KEY")
	if err != nil {
		logjson.Error("failed to load the admin API key", map[string]any{
			"service": "dns-resolver",
			"error":   err.Error(),
		})
		return 1
	}
	if adminAPIKey == "" {
		logjson.Warn("SAFE_ZONE_ADMIN_API_KEY is not set; /metrics will reject every request", map[string]any{
			"service": "dns-resolver",
			"env":     "SAFE_ZONE_ADMIN_API_KEY",
			"impact":  "monitoring scrapes of /metrics receive 401 until a key is configured",
		})
	}

	ttlVal := config.Int("SAFE_ZONE_DNS_BLOCK_TTL_SECONDS", 60)
	if ttlVal < 0 || ttlVal > 86400 {
		logjson.Error("SAFE_ZONE_DNS_BLOCK_TTL_SECONDS out of valid range", map[string]any{
			"service": "dns-resolver",
			"value":   ttlVal,
		})
		return 1
	}

	// The in-process response cache is optional. It never caches policy
	// verdicts: overrides, whitelist, group policy and CNAME uncloaking are
	// evaluated on every query, so zero both disables it cleanly and is a
	// supported operator choice for troubleshooting upstream behaviour.
	cacheEntries := config.Int("SAFE_ZONE_DNS_CACHE_ENTRIES", resolver.DefaultDNSCacheEntries)
	if cacheEntries < 0 || cacheEntries > 65536 {
		logjson.Error("SAFE_ZONE_DNS_CACHE_ENTRIES out of valid range", map[string]any{
			"service": "dns-resolver",
			"value":   cacheEntries,
			"min":     0,
			"max":     65536,
		})
		return 1
	}
	if cacheEntries > 0 {
		logjson.Info("dns response cache enabled", map[string]any{
			"service":         "dns-resolver",
			"entries":         cacheEntries,
			"max_ttl_seconds": resolver.DNSCacheMaxTTLSeconds,
		})
	} else {
		logjson.Info("dns response cache disabled", map[string]any{
			"service": "dns-resolver",
		})
	}

	blockStrategy := strings.ToLower(strings.TrimSpace(config.String("SAFE_ZONE_DNS_BLOCK_STRATEGY", resolver.BlockStrategySinkhole)))
	if blockStrategy != resolver.BlockStrategySinkhole && blockStrategy != resolver.BlockStrategyNXDomain && blockStrategy != resolver.BlockStrategyRefused && blockStrategy != resolver.BlockStrategyNullIP {
		logjson.Error("invalid SAFE_ZONE_DNS_BLOCK_STRATEGY", map[string]any{
			"service": "dns-resolver",
			"value":   blockStrategy,
			"allowed": []string{resolver.BlockStrategySinkhole, resolver.BlockStrategyNXDomain, resolver.BlockStrategyRefused, resolver.BlockStrategyNullIP},
		})
		return 1
	}

	// A malformed block page address used to be swallowed: the resolver
	// parsed it to nil and skipped the answer, so a blocked domain came
	// back as NOERROR/NODATA and the client reached the origin. Reject the
	// misconfiguration at startup instead of discovering it during an
	// incident.
	blockPageIP := config.String("SAFE_ZONE_BLOCK_PAGE_IP", "127.0.0.1")
	if _, ipErr := config.ValidateIP(blockPageIP); ipErr != nil {
		logjson.Error("invalid SAFE_ZONE_BLOCK_PAGE_IP", map[string]any{
			"service":     "dns-resolver",
			"value":       blockPageIP,
			"error":       ipErr.Error(),
			"consequence": "blocked domains would resolve to the origin instead of the block page",
		})
		if config.IsProduction() {
			return 1
		}
		logjson.Warn("falling back to the null IP for blocked answers outside production", map[string]any{
			"service": "dns-resolver",
		})
	}

	// Sinkhole production answers must point at a routable block page. A
	// loopback or documentation-range address parses fine but sends every
	// blocked client to a dead end, which looks exactly like an outage of
	// the whole resolver. Other strategies never emit the address, so the
	// policy only applies to sinkhole. Private ranges are allowed with a
	// warning: internal deployments sinkhole to a private host on purpose.
	if config.IsProduction() && blockStrategy == resolver.BlockStrategySinkhole {
		warning, policyErr := config.ValidateProductionBlockPageIP(blockPageIP)
		if policyErr != nil {
			logjson.Error("unsafe SAFE_ZONE_BLOCK_PAGE_IP for production sinkhole", map[string]any{
				"service":     "dns-resolver",
				"value":       blockPageIP,
				"error":       policyErr.Error(),
				"consequence": "every blocked domain would fail to reach a block page",
			})
			return 1
		}
		if warning != "" {
			logjson.Warn("SAFE_ZONE_BLOCK_PAGE_IP is a private address", map[string]any{
				"service": "dns-resolver",
				"detail":  warning,
			})
		}
	}

	// Upstream fetches go through the shared outbound guard: every dial —
	// including those caused by redirects — is validated against the
	// deny-private policy. Exchange additionally validates the configured
	// URL and each redirect hop before following it.
	upstreamClient := netguard.NewHTTPClient(&http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 50,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 5 * time.Second,
			ForceAttemptHTTP2:   true,
		},
	}, config.DurationMillis("SAFE_ZONE_UPSTREAM_DOH_TIMEOUT_MS", 3*time.Second), false)
	upstreamURLs := config.String("SAFE_ZONE_UPSTREAM_DOH_URLS",
		config.String("SAFE_ZONE_UPSTREAM_DOH_URL", "https://cloudflare-dns.com/dns-query"))
	upstreams := doh.NewUpstreamResolver(upstreamURLs, upstreamClient)
	probeInterval := config.DurationMillis("SAFE_ZONE_UPSTREAM_DOH_PROBE_INTERVAL_MS", 30*time.Second)
	probeCtx, stopProbes := context.WithCancel(context.Background())
	defer stopProbes()
	if probeInterval > 0 {
		go upstreams.ProbeLoop(probeCtx, probeInterval)
	}

	riskService := risk.NewServiceFromEnvForRole("dns-resolver")
	// The allow list is the primary safety valve: a whitelisted domain
	// short-circuits the feed, lexical, ML, AI, OSINT and group enforcement
	// layers. Starting with a failed allow list means the resolver blocks
	// domains the operator explicitly allowed, so production refuses to
	// start instead of degrading silently.
	if loadErr := riskService.Whitelist().LoadError(); loadErr != nil {
		logjson.Error("whitelist failed to load; refusing to start in production", map[string]any{
			"service":     "dns-resolver",
			"error":       loadErr.Error(),
			"consequence": "whitelisted domains are scored by the decision pipeline and can be blocked",
		})
		if config.IsProduction() {
			return 1
		}
	}
	defer func() {
		if err := riskService.Close(); err != nil {
			logjson.Warn("risk service close failed", map[string]any{
				"service": "dns-resolver",
				"error":   err.Error(),
			})
		}
	}()

	metrics := observability.NewRegistry()

	// --- Rate limiting ---
	rlEnabled := config.Bool("SAFE_ZONE_RATELIMIT_ENABLED", true)
	var tiered *ratelimit.TieredMiddleware
	var dotLimiter *ratelimit.Limiter
	if rlEnabled {
		dohLimiter := ratelimit.NewConfigured(config.Float64("SAFE_ZONE_RATELIMIT_DOH_RPM", 100), config.Int("SAFE_ZONE_RATELIMIT_DOH_BURST", 20))
		defaultLimiter := ratelimit.NewConfigured(config.Float64("SAFE_ZONE_RATELIMIT_DEFAULT_RPM", 60), config.Int("SAFE_ZONE_RATELIMIT_DEFAULT_BURST", 15))
		dotLimiter = ratelimit.NewConfigured(config.Float64("SAFE_ZONE_RATELIMIT_DOT_RPM", 100), config.Int("SAFE_ZONE_RATELIMIT_DOT_BURST", 20))

		defer dohLimiter.Close()
		defer defaultLimiter.Close()
		defer dotLimiter.Close()

		tiered = ratelimit.NewTieredMiddleware(
			defaultLimiter,
			ratelimit.Tier{PathPrefix: "/dns-query", Limiter: dohLimiter},
		)
		logjson.Info("rate limiting enabled", map[string]any{
			"service":     "dns-resolver",
			"doh_rpm":     config.Float64("SAFE_ZONE_RATELIMIT_DOH_RPM", 100),
			"dot_rpm":     config.Float64("SAFE_ZONE_RATELIMIT_DOT_RPM", 100),
			"default_rpm": config.Float64("SAFE_ZONE_RATELIMIT_DEFAULT_RPM", 60),
		})
	}

	res := resolver.New(riskService, metrics, upstreams, resolver.Config{
		BlockPageIP:     blockPageIP,
		BlockStrategy:   blockStrategy,
		DNSTTL:          uint32(ttlVal), // #nosec G115 -- bounds validated above
		DeploymentTier:  config.String("SAFE_ZONE_DEPLOYMENT_TIER", "budget-vps"),
		DNSCacheEntries: cacheEntries,
	}, dotLimiter)

	mux := server.NewRouter(res, adminAPIKey, riskService.ReadinessChecks()...)

	var handler http.Handler = mux
	if tiered != nil {
		handler = tiered.Wrap(mux)
	}

	recoveryHandler := serve.Recovery(handler, metrics)
	requestIDHandler := serve.WithRequestID(httputil.LogRequests("dns-resolver", metrics)(recoveryHandler))

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           requestIDHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	// --- DNS-over-TLS (DoT) Server ---
	dotEnabled := config.Bool("SAFE_ZONE_DNS_DOT_ENABLED", true)
	var dotServer *dns.Server

	if dotEnabled {
		// DoT keeps an all-interface default, unlike the DoH listener above.
		// DoT has no reverse-proxy path in this stack: Caddy terminates 443
		// for the operator UI and DoH, and DoT clients connect straight to
		// :8533 (the opt-in DoT overlay publishes it as :853). Binding
		// it to loopback would make the feature unreachable rather than safer.
		// The exposure is bounded by the per-client-IP DoT rate limiter
		// configured above; an operator who does not need DoT should set
		// SAFE_ZONE_DNS_DOT_ENABLED=false.
		dotAddr := config.String("SAFE_ZONE_DNS_DOT_ADDR", ":8533")
		certFile := config.String("SAFE_ZONE_DNS_DOT_CERT_FILE", "")
		keyFile := config.String("SAFE_ZONE_DNS_DOT_KEY_FILE", "")

		cert, certErr := resolveDotCertificate(certFile, keyFile)
		if certErr != nil {
			logjson.Error("failed to prepare the DoT certificate", map[string]any{
				"service":   "dns-resolver",
				"cert_file": certFile,
				"key_file":  keyFile,
				"error":     certErr.Error(),
			})
			return 1
		}

		tlsConfig := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}

		dotServer = &dns.Server{
			Addr:         dotAddr,
			Net:          "tcp-tls",
			TLSConfig:    tlsConfig,
			Handler:      dns.HandlerFunc(res.DoTHandler),
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
		}
	}

	// Channel to catch server run errors and OS signals
	errCh := make(chan error, 2)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	// Run HTTP DoH Server
	go func() {
		logjson.Info("service listening", map[string]any{
			"service": "dns-resolver",
			"mode":    "doh",
			"addr":    addr,
		})
		if err := serve.RunHTTPServer(httpServer, shutdownTimeout); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("DoH server error: %w", err)
		} else {
			errCh <- nil
		}
	}()

	// Run DoT Server
	if dotServer != nil {
		go func() {
			logjson.Info("service listening", map[string]any{
				"service": "dns-resolver",
				"mode":    "dot",
				"addr":    dotServer.Addr,
			})
			if err := dotServer.ListenAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
				errCh <- fmt.Errorf("DoT server error: %w", err)
			} else {
				errCh <- nil
			}
		}()
	}

	// Wait for OS signals or server errors
	select {
	case sig := <-sigCh:
		logjson.Info("shutdown requested", map[string]any{
			"service": "dns-resolver",
			"signal":  sig.String(),
		})
	case err := <-errCh:
		if err != nil {
			logjson.Error("server error", map[string]any{
				"service": "dns-resolver",
				"error":   err.Error(),
			})
		}
	}

	// Graceful Shutdown
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	logjson.Info("stopping HTTP (DoH) server", map[string]any{"service": "dns-resolver"})
	if err := httpServer.Shutdown(ctx); err != nil {
		logjson.Warn("HTTP server shutdown error", map[string]any{
			"service": "dns-resolver",
			"error":   err.Error(),
		})
	}

	if dotServer != nil {
		logjson.Info("stopping DNS-over-TLS (DoT) server", map[string]any{"service": "dns-resolver"})
		if err := dotServer.ShutdownContext(ctx); err != nil {
			logjson.Warn("DoT server shutdown error", map[string]any{
				"service": "dns-resolver",
				"error":   err.Error(),
			})
		}
	}

	logjson.Info("all services stopped gracefully", map[string]any{"service": "dns-resolver"})
	return 0
}

// generateSelfSignedCert sinh chứng chỉ SSL tự ký 2048-bit RSA trực tiếp trên RAM làm fallback
func generateSelfSignedCert() (tls.Certificate, error) {
	certPEM, keyPEM, err := generateSelfSignedCertPEM()
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// generateSelfSignedCertPEM returns the PEM encoding of a throwaway
// certificate and its private key.
func generateSelfSignedCertPEM() (certPEM, keyPEM []byte, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Safe Zone Security"},
			CommonName:   "safezone.local",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return certPEM, keyPEM, nil
}
