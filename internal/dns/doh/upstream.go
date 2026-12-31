package doh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"safe-zone/internal/netguard"
)

// UpstreamResolver maintains the pool of upstream DoH endpoints with
// latency-ordered failover and background health probing.
const upstreamValidationCacheTTL = 5 * time.Minute
const maxValidatedHosts = 64

type UpstreamResolver struct {
	mu        sync.RWMutex
	endpoints []UpstreamEndpoint
	client    *http.Client

	validatedMu    sync.Mutex
	validatedHosts map[string]time.Time

	generation uint64
	activeURL  string
}

type UpstreamEndpoint struct {
	URL       string        `json:"url"`
	Healthy   bool          `json:"healthy"`
	LatencyMS int64         `json:"latency_ms"`
	Failures  int           `json:"failures"`
	LastError string        `json:"last_error,omitempty"`
	latency   time.Duration `json:"-"`
}

func NewUpstreamResolver(raw string, client *http.Client) *UpstreamResolver {
	urls := parseUpstreamURLs(raw)
	if len(urls) == 0 {
		urls = []string{"https://cloudflare-dns.com/dns-query"}
	}
	endpoints := make([]UpstreamEndpoint, 0, len(urls))
	for _, endpointURL := range urls {
		endpoints = append(endpoints, UpstreamEndpoint{URL: endpointURL, Healthy: true})
	}
	resolver := &UpstreamResolver{endpoints: endpoints, client: client, generation: 1}
	if len(endpoints) > 0 {
		resolver.activeURL = endpoints[0].URL
	}
	return resolver
}

// Generation reports the upstream-pool generation. It increments whenever the
// active endpoint changes, so the DNS cache can drop answers from the previous
// resolver.
func (u *UpstreamResolver) Generation() uint64 {
	if u == nil {
		return 0
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.generation
}

func parseUpstreamURLs(raw string) []string {
	seen := map[string]struct{}{}
	var urls []string
	for _, part := range strings.Split(raw, ",") {
		value := strings.TrimSpace(part)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		urls = append(urls, value)
	}
	return urls
}

func (u *UpstreamResolver) PrimaryURL() string {
	status := u.Status()
	if active, _ := status["active"].(string); active != "" {
		return active
	}
	return "https://cloudflare-dns.com/dns-query"
}

func (u *UpstreamResolver) Status() map[string]any {
	if u == nil {
		return map[string]any{}
	}
	endpoints := u.orderedEndpoints()
	active := ""
	if len(endpoints) > 0 {
		active = endpoints[0].URL
	}
	for i := range endpoints {
		endpoints[i].LatencyMS = endpoints[i].latency.Milliseconds()
	}
	return map[string]any{
		"active":    active,
		"endpoints": endpoints,
	}
}

func (u *UpstreamResolver) orderedEndpoints() []UpstreamEndpoint {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.orderedEndpointsLocked()
}

func (u *UpstreamResolver) orderedEndpointsLocked() []UpstreamEndpoint {
	endpoints := append([]UpstreamEndpoint(nil), u.endpoints...)
	sort.SliceStable(endpoints, func(i, j int) bool {
		if endpoints[i].Healthy != endpoints[j].Healthy {
			return endpoints[i].Healthy
		}
		if endpoints[i].latency == 0 {
			return false
		}
		if endpoints[j].latency == 0 {
			return true
		}
		return endpoints[i].latency < endpoints[j].latency
	})
	return endpoints
}

func (u *UpstreamResolver) refreshGenerationLocked() {
	active := ""
	if endpoints := u.orderedEndpointsLocked(); len(endpoints) > 0 {
		active = endpoints[0].URL
	}
	if active != u.activeURL {
		u.activeURL = active
		u.generation++
	}
}

// validateEndpoint runs the outbound URL/DNS validation for an endpoint,
// caching successful hostname validations for upstreamValidationCacheTTL.
// skipPreflight reports whether exchange may skip its own pre-flight (the
// guarded dial still re-resolves and checks every connection). IP literals
// never skip: their validation is a local range check with no DNS cost.
func (u *UpstreamResolver) validateEndpoint(ctx context.Context, rawURL string) (skipPreflight bool, err error) {
	parsed, err := netguard.ValidateURL(rawURL, false)
	if err != nil {
		return false, fmt.Errorf("blocked upstream DoH URL: %w", err)
	}
	host := parsed.Hostname()
	if net.ParseIP(host) != nil {
		return false, nil
	}
	now := time.Now()
	u.validatedMu.Lock()
	if expiresAt, ok := u.validatedHosts[host]; ok && now.Before(expiresAt) {
		u.validatedMu.Unlock()
		return true, nil
	}
	u.validatedMu.Unlock()

	if _, err := netguard.ResolveAllowedIPs(ctx, host, false); err != nil {
		return false, fmt.Errorf("blocked upstream DoH host: %w", err)
	}
	u.validatedMu.Lock()
	if u.validatedHosts == nil {
		u.validatedHosts = make(map[string]time.Time)
	}
	if len(u.validatedHosts) >= maxValidatedHosts {
		u.validatedHosts = make(map[string]time.Time)
	}
	u.validatedHosts[host] = now.Add(upstreamValidationCacheTTL)
	u.validatedMu.Unlock()
	return true, nil
}

func (u *UpstreamResolver) exchangeEndpoint(ctx context.Context, endpointURL string, wire []byte) ([]byte, error) {
	skipPreflight, err := u.validateEndpoint(ctx, endpointURL)
	if err != nil {
		return nil, err
	}
	return exchange(ctx, u.client, endpointURL, wire, skipPreflight)
}

// Forward sends the DNS wire message to the first healthy upstream,
// falling over to the remaining endpoints on failure.
func (u *UpstreamResolver) Forward(ctx context.Context, wire []byte) ([]byte, string, error) {
	var endpoints []UpstreamEndpoint
	u.mu.RLock()
	if len(u.endpoints) == 1 {
		endpoints = []UpstreamEndpoint{u.endpoints[0]}
	}
	u.mu.RUnlock()
	if endpoints == nil {
		endpoints = u.orderedEndpoints()
	}
	var lastErr error
	for _, endpoint := range endpoints {
		started := time.Now()
		response, err := u.exchangeEndpoint(ctx, endpoint.URL, wire)
		if err == nil {
			u.markSuccess(endpoint.URL, time.Since(started))
			return response, endpoint.URL, nil
		}
		lastErr = err
		u.markFailure(endpoint.URL, err)
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream DoH resolvers configured")
	}
	return nil, "", lastErr
}

func (u *UpstreamResolver) markSuccess(endpointURL string, latency time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for i := range u.endpoints {
		if u.endpoints[i].URL == endpointURL {
			u.endpoints[i].Healthy = true
			u.endpoints[i].LatencyMS = latency.Milliseconds()
			u.endpoints[i].latency = latency
			u.endpoints[i].Failures = 0
			u.endpoints[i].LastError = ""
			u.refreshGenerationLocked()
			return
		}
	}
}

func (u *UpstreamResolver) markFailure(endpointURL string, err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for i := range u.endpoints {
		if u.endpoints[i].URL == endpointURL {
			u.endpoints[i].Healthy = false
			u.endpoints[i].Failures++
			if err != nil {
				u.endpoints[i].LastError = err.Error()
			}
			u.refreshGenerationLocked()
			return
		}
	}
}

// ProbeLoop re-checks every endpoint health on a fixed interval until the
// context is cancelled, so failed-over endpoints recover automatically.
func (u *UpstreamResolver) ProbeLoop(ctx context.Context, interval time.Duration) {
	u.probeAll(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			u.probeAll(ctx)
		case <-ctx.Done():
			return
		}
	}
}

func (u *UpstreamResolver) probeAll(ctx context.Context) {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn("example.com"), dns.TypeA)
	wire, err := query.Pack()
	if err != nil {
		return
	}
	for _, endpoint := range u.orderedEndpoints() {
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		started := time.Now()
		_, err := u.exchangeEndpoint(probeCtx, endpoint.URL, wire)
		cancel()
		if err != nil {
			u.markFailure(endpoint.URL, err)
			continue
		}
		u.markSuccess(endpoint.URL, time.Since(started))
	}
}
