package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"safe-zone/internal/analysis"
	"safe-zone/internal/correlation"
	"safe-zone/internal/dns/doh"
	"safe-zone/internal/logjson"
	"safe-zone/internal/observability"
	"safe-zone/internal/ratelimit"
	"safe-zone/internal/risk"
)

const (
	BlockStrategySinkhole = "sinkhole"
	BlockStrategyNXDomain = "nxdomain"
	BlockStrategyRefused  = "refused"
	BlockStrategyNullIP   = "nullip"
)

// maxCNAMEPolicyChecks bounds how many CNAME targets of one upstream
// response are policy-evaluated. Real chains are a handful of records; an
// unbounded walk lets a hostile upstream turn one query into N full
// evaluations. Overflow fails closed: truncated evaluation must not
// silently allow, so callers surface SERVFAIL like any upstream failure.
const maxCNAMEPolicyChecks = 8

type Config struct {
	BlockPageIP    string
	BlockStrategy  string
	DNSTTL         uint32
	DeploymentTier string
	// MaxConcurrentQueries bounds in-flight ResolveQuery calls across all
	// transports. Per-IP rate limits stop single actors; this stops the
	// aggregate from exhausting goroutines and upstream budget under a
	// distributed flood. Zero means DefaultMaxConcurrentQueries.
	MaxConcurrentQueries int
	// DNSCacheEntries bounds the in-process upstream response cache. Zero
	// disables it. New clamps nothing; callers validate operator input.
	DNSCacheEntries int
}

// DefaultMaxConcurrentQueries caps simultaneous DNS evaluations. A
// household bursts dozens of queries; hundreds concurrent is already far
// beyond legitimate peaks on a budget VPS.
const DefaultMaxConcurrentQueries = 256

// Resolver là tầng chính sách trung tâm: mọi transport (DoH, DoT) đều gọi
// ResolveQuery thay vì tự triển khai logic chặn/forward/uncloak riêng.
type Resolver struct {
	Risk      *risk.Service
	Metrics   *observability.Registry
	Upstreams *doh.UpstreamResolver
	Config    Config
	// DotLimiter giới hạn tần suất riêng cho transport DoT; DoH đi qua
	// TieredMiddleware ở cạnh HTTP.
	DotLimiter *ratelimit.Limiter
	// Cache is optional; nil disables upstream response caching. Policy is
	// still evaluated on every hit, so the cache never serves a stale verdict.
	Cache    *ResponseCache
	inflight atomic.Int64

	blockIPMu  sync.Mutex
	blockIPKey string
	blockIPv4  net.IP
	blockIPv6  net.IP
}

func New(riskService *risk.Service, metrics *observability.Registry, upstreams *doh.UpstreamResolver, cfg Config, dotLimiter *ratelimit.Limiter) *Resolver {
	if cfg.BlockStrategy == "" {
		cfg.BlockStrategy = BlockStrategySinkhole
	}
	resolver := &Resolver{
		Risk:       riskService,
		Metrics:    metrics,
		Upstreams:  upstreams,
		Config:     cfg,
		DotLimiter: dotLimiter,
		Cache:      NewResponseCache(cfg.DNSCacheEntries),
	}
	resolver.syncCacheGeneration()
	return resolver
}

func (r *Resolver) syncCacheGeneration() {
	if r == nil || r.Cache == nil || r.Upstreams == nil {
		return
	}
	r.Cache.SetGeneration(r.Upstreams.Generation())
}

// ResolveQuery thực thi pipeline xử lý truy vấn dùng chung cho mọi transport:
// đánh giá policy theo client → chặn theo block strategy → forward upstream
// DoH → uncloaking CNAME. Trả về response hoàn chỉnh, hoặc error khi upstream
// thất bại (transport sẽ phản hồi SERVFAIL theo đúng chuẩn của từng giao thức).
func (r *Resolver) ResolveQuery(ctx context.Context, query *dns.Msg, client doh.ClientInfo) (*dns.Msg, error) {
	maxInflight := r.Config.MaxConcurrentQueries
	if maxInflight <= 0 {
		maxInflight = DefaultMaxConcurrentQueries
	}
	if r.inflight.Add(1) > int64(maxInflight) {
		r.inflight.Add(-1)
		if r.Metrics != nil {
			r.Metrics.IncCounter("dns_inflight_rejected_total")
		}
		logjson.Warn("dns concurrency limit exceeded", correlation.Fields(ctx, map[string]any{
			"service": "dns-resolver",
			"limit":   maxInflight,
		}))
		return nil, fmt.Errorf("too many concurrent dns queries (limit %d)", maxInflight)
	}
	defer r.inflight.Add(-1)

	if len(query.Question) == 0 {
		// An empty question has no name to apply policy to, and the indexing
		// below would panic. Both current callers guard this, but ResolveQuery
		// is exported and implements a public interface, so the check belongs
		// at its own boundary rather than in every caller.
		if r.Metrics != nil {
			r.Metrics.IncCounter("malformed_dns_queries_total")
		}
		return nil, errors.New("dns query has no question")
	}

	questionDomain := strings.TrimSuffix(query.Question[0].Name, ".")
	riskClient := risk.ClientInfo{IP: client.IP, ClientID: client.ClientID}
	ctx = risk.WithPolicyGroupMemo(ctx)

	policy := r.Risk.Policy(ctx, questionDomain, riskClient)
	if policy.Policy == "block" {
		r.recordBlocked(policy)
		return r.BlockedDNSMessage(query)
	}

	responseMsg, cacheHit := r.lookupCache(ctx, query, questionDomain)
	staleServed := false
	claimedMiss := false
	if responseMsg == nil && r.Cache != nil && r.Cache.Cacheable(query) {
		for responseMsg == nil {
			if r.Cache.BeginRefresh(query) {
				claimedMiss = true
				break
			}
			if err := r.Cache.WaitRefresh(ctx, query); err != nil {
				return nil, err
			}
			if r.Metrics != nil {
				r.Metrics.IncCounter("dns_cache_miss_coalesced_total")
			}
			responseMsg, cacheHit = r.lookupCache(ctx, query, questionDomain)
		}
	}
	if claimedMiss {
		defer r.Cache.EndRefresh(query)
	}
	if responseMsg == nil {
		wire, err := query.Pack()
		if err != nil {
			return nil, err
		}

		responseWire, err := r.ForwardDoH(ctx, wire)
		if err != nil {
			// RFC 8767 serve-stale: an expired-but-recent cached answer is
			// better than SERVFAIL during an upstream outage. The answer
			// still runs through the CNAME policy checks below, and its
			// records carry a short TTL so clients re-ask soon.
			if stale := r.lookupStale(query, questionDomain); stale != nil {
				responseMsg = stale
				staleServed = true
			} else {
				if r.Metrics != nil {
					r.Metrics.IncCounter("upstream_doh_failures_total")
				}
				logjson.Warn("upstream DoH failed", correlation.Fields(ctx, map[string]any{
					"service": "dns-resolver",
					"domain":  questionDomain,
					"error":   err.Error(),
				}))
				return nil, err
			}
		} else {
			responseMsg = new(dns.Msg)
			if err := responseMsg.Unpack(responseWire); err != nil {
				return nil, err
			}
		}

		// The upstream reply is untrusted input. A response whose ID or question
		// does not match what was asked is either a misbehaving resolver or an
		// attempt to slip an answer past the policy check that follows, and neither
		// is something to forward to the client.
		if err := validateUpstreamResponse(query, responseMsg); err != nil {
			if r.Metrics != nil {
				r.Metrics.IncCounter("upstream_doh_mismatched_total")
			}
			logjson.Warn("upstream DoH response did not match the query", correlation.Fields(ctx, map[string]any{
				"service": "dns-resolver",
				"domain":  questionDomain,
				"error":   err.Error(),
			}))
			return nil, err
		}
		if r.Metrics != nil && !staleServed {
			r.Metrics.IncCounter("dns_upstream_success_total")
		}
	}

	// CNAME uncloaking: the policy has to be applied to the final target of a
	// CNAME, not just to the name the client asked for. Every section is
	// scanned, not only Answer: a CNAME placed in Additional or Authority by a
	// resolver that happens to do so is still a redirection the client will
	// follow, and restricting the walk to Answer meant such a chain was never
	// policy-checked at all.
	checked := 0
	evaluated := map[string]string{strings.ToLower(questionDomain): ""}
	for _, section := range [][]dns.RR{responseMsg.Answer, responseMsg.Ns, responseMsg.Extra} {
		for _, answer := range section {
			cname, ok := answer.(*dns.CNAME)
			if !ok || cname.Target == "" {
				continue
			}
			checked++
			if checked > maxCNAMEPolicyChecks {
				logjson.Warn("cname policy check limit exceeded", correlation.Fields(ctx, map[string]any{
					"service": "dns-resolver",
					"domain":  questionDomain,
					"checked": checked,
				}))
				return nil, fmt.Errorf("cname policy check limit exceeded (%d targets)", maxCNAMEPolicyChecks)
			}
			target := strings.TrimSuffix(cname.Target, ".")
			key := strings.ToLower(target)
			if label, seen := evaluated[key]; seen {
				if label != "" {
					r.recordCNAMEBlockedLabel(label)
					return r.BlockedDNSMessage(query)
				}
				continue
			}
			cnamePolicy := r.Risk.Policy(ctx, target, riskClient)
			label := ""
			if cnamePolicy.Policy == "block" {
				label = blockReasonLabel(cnamePolicy)
				r.recordCNAMEBlockedLabel(label)
			}
			evaluated[key] = label
			if label != "" {
				return r.BlockedDNSMessage(query)
			}
		}
	}

	// A stale answer is already a cache entry; re-storing it would replace the
	// original lifetime with the 30-second stale TTL and cut the RFC 8767
	// window short on the next outage.
	if !cacheHit && !staleServed {
		if clamped, stored := r.storeCacheClamped(query, responseMsg); stored && clamped != nil {
			return clamped, nil
		}
	}
	return responseMsg, nil
}

// lookupCache serves a validated upstream answer from the in-process cache.
// A stored entry is revalidated against the caller's query before it is
// counted as a hit; a mismatch is treated as a miss so a corrupt entry cannot
// be forwarded or pin the cache forever.
func (r *Resolver) lookupCache(ctx context.Context, query *dns.Msg, domain string) (*dns.Msg, bool) {
	if r.Cache == nil {
		return nil, false
	}
	r.syncCacheGeneration()
	response, cacheable, ok, refreshClaimed := r.Cache.LookupWithRefreshClaim(query)
	launched := false
	defer func() {
		if refreshClaimed && !launched {
			r.Cache.EndRefresh(query)
		}
	}()
	if !cacheable {
		return nil, false
	}
	if !ok {
		if r.Metrics != nil {
			r.Metrics.IncCounter("dns_cache_misses_total")
		}
		return nil, false
	}
	if err := validateUpstreamResponse(query, response); err != nil {
		if r.Metrics != nil {
			r.Metrics.IncCounter("dns_cache_invalid_total")
			r.Metrics.IncCounter("dns_cache_misses_total")
		}
		logjson.Warn("cached DNS response did not match the query", correlation.Fields(ctx, map[string]any{
			"service": "dns-resolver",
			"domain":  domain,
			"error":   err.Error(),
		}))
		return nil, false
	}
	if r.Metrics != nil {
		r.Metrics.IncCounter("dns_cache_hits_total")
	}
	launched = true
	r.maybeRefreshAhead(query, refreshClaimed)
	return response, true
}

// maybeRefreshAhead launches a single-flight background re-query for a
// popular, half-expired cache entry (BIND-style prefetch). The current
// answer is still served from cache, so the client never waits on the
// refresh; a failure simply leaves the entry to expire normally. The
// refresh slot was already claimed atomically by the cache lookup.
func (r *Resolver) maybeRefreshAhead(query *dns.Msg, refreshClaimed bool) {
	if !refreshClaimed {
		return
	}
	go func() {
		defer r.Cache.EndRefresh(query)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		wire, err := query.Pack()
		if err != nil {
			return
		}
		responseWire, err := r.ForwardDoH(ctx, wire)
		if err != nil {
			if r.Metrics != nil {
				r.Metrics.IncCounter("dns_cache_refresh_failures_total")
			}
			return
		}
		response := new(dns.Msg)
		if err := response.Unpack(responseWire); err != nil {
			if r.Metrics != nil {
				r.Metrics.IncCounter("dns_cache_refresh_failures_total")
			}
			return
		}
		if err := validateUpstreamResponse(query, response); err != nil {
			if r.Metrics != nil {
				r.Metrics.IncCounter("dns_cache_refresh_failures_total")
			}
			return
		}
		if r.Metrics != nil {
			r.Metrics.IncCounter("dns_cache_refreshes_total")
		}
		r.storeCache(query, response)
	}()
}

// lookupStale serves an RFC 8767 stale answer when the upstream is down.
// The stale message is revalidated against the query exactly like a fresh
// hit, so a mismatched entry is never forwarded.
func (r *Resolver) lookupStale(query *dns.Msg, domain string) *dns.Msg {
	r.syncCacheGeneration()
	stale := r.Cache.GetStale(query)
	if stale == nil {
		return nil
	}
	if err := validateUpstreamResponse(query, stale); err != nil {
		if r.Metrics != nil {
			r.Metrics.IncCounter("dns_cache_invalid_total")
		}
		return nil
	}
	if r.Metrics != nil {
		r.Metrics.IncCounter("dns_cache_stale_served_total")
	}
	logjson.Warn("serving stale DNS answer; upstream unavailable", correlation.Fields(context.Background(), map[string]any{
		"service": "dns-resolver",
		"domain":  domain,
	}))
	return stale
}

func blockReasonLabel(policy risk.Policy) string {
	if policy.Decision != nil && policy.Decision.Action == "block" {
		switch policy.Decision.Source {
		case "adblock":
			return "adblock"
		case "override":
			return "override"
		}
	}
	if policy.Decision == nil && len(policy.Result.Reasons) == 1 && policy.Result.Reasons[0] == "adblock" {
		return "adblock"
	}
	if policy.Assessment.Feed != nil && policy.Assessment.Feed.ExactMatch && !policy.Assessment.Feed.SharedApex {
		return "feed"
	}
	if policy.Result.Verdict != analysis.VerdictMalicious && policy.Result.Verdict != analysis.VerdictInvalid {
		return "group"
	}
	return "lexical"
}

func (r *Resolver) recordBlocked(policy risk.Policy) {
	if r.Metrics != nil {
		r.Metrics.IncCounter("dns_blocked_reason_" + blockReasonLabel(policy) + "_total")
	}
}

func (r *Resolver) recordCNAMEBlockedLabel(label string) {
	if r.Metrics != nil {
		r.Metrics.IncCounter("dns_cname_blocked_reason_" + label + "_total")
	}
}

func (r *Resolver) storeCacheClamped(query, response *dns.Msg) (*dns.Msg, bool) {
	if r.Cache == nil {
		return nil, false
	}
	r.syncCacheGeneration()
	clamped, stored, evicted := r.Cache.PutClamped(query, response)
	if evicted && r.Metrics != nil {
		r.Metrics.IncCounter("dns_cache_evictions_total")
	}
	return clamped, stored
}

func (r *Resolver) storeCache(query, response *dns.Msg) {
	if r.Cache == nil {
		return
	}
	r.syncCacheGeneration()
	if _, evicted := r.Cache.Put(query, response); evicted && r.Metrics != nil {
		r.Metrics.IncCounter("dns_cache_evictions_total")
	}
}

// validateUpstreamResponse checks that a reply belongs to the query that was
// sent. Without it, a resolver that returns a mismatched message has its
// contents forwarded to the client after the policy check above, so the
// uncloaking guarantee applies to a message that was never asked for.
func validateUpstreamResponse(query, response *dns.Msg) error {
	if response == nil {
		return errors.New("nil upstream response")
	}
	if !response.Response {
		return errors.New("upstream message is not a response")
	}
	if response.Id != query.Id {
		return fmt.Errorf("upstream id %d does not match query id %d", response.Id, query.Id)
	}
	if query.Opcode == dns.OpcodeQuery && response.Opcode != dns.OpcodeQuery {
		return fmt.Errorf("upstream opcode %d does not match query opcode %d", response.Opcode, query.Opcode)
	}
	if len(response.Question) != 1 || len(query.Question) != 1 {
		return fmt.Errorf("upstream question count %d does not match query count %d",
			len(response.Question), len(query.Question))
	}
	// Case-insensitive per RFC 4343: 0x20 randomisation exists precisely so
	// names differing only in case are still the same question.
	if !strings.EqualFold(response.Question[0].Name, query.Question[0].Name) {
		return fmt.Errorf("upstream question %q does not match query %q",
			response.Question[0].Name, query.Question[0].Name)
	}
	if response.Question[0].Qtype != query.Question[0].Qtype ||
		response.Question[0].Qclass != query.Question[0].Qclass {
		return errors.New("upstream question type or class does not match")
	}
	return nil
}

func (r *Resolver) EffectiveBlockStrategy() string {
	if r.Config.BlockStrategy == "" {
		return BlockStrategySinkhole
	}
	return r.Config.BlockStrategy
}

// BlockIPv4 returns the address a blocked A query resolves to.
//
// A malformed or IPv6-only SAFE_ZONE_BLOCK_PAGE_IP must never turn a block
// into a silent allow. net.ParseIP returns nil for such a value, and a nil
// answer used to be skipped in BlockedDNSMessage, which produced
// NOERROR/NODATA and let the client reach the origin anyway. Falling back to
// the null IP keeps the domain blocked; the startup guard in
// cmd/dns-resolver rejects the misconfiguration in production.
func (r *Resolver) BlockIPv4() net.IP {
	if r.EffectiveBlockStrategy() == BlockStrategyNullIP {
		return net.IPv4zero
	}
	v4, _ := r.parsedBlockIPs()
	return v4
}

func (r *Resolver) parsedBlockIPs() (net.IP, net.IP) {
	key := r.Config.BlockPageIP + "|" + r.EffectiveBlockStrategy()
	r.blockIPMu.Lock()
	defer r.blockIPMu.Unlock()
	if r.blockIPKey == key && r.blockIPv4 != nil {
		return r.blockIPv4, r.blockIPv6
	}
	v4, v6 := net.IPv4zero, net.IPv6zero
	if parsed := net.ParseIP(r.Config.BlockPageIP); parsed != nil {
		if p4 := parsed.To4(); p4 != nil {
			v4 = p4
		}
		if p6 := parsed.To16(); p6 != nil {
			v6 = p6
		}
	}
	r.blockIPKey = key
	r.blockIPv4, r.blockIPv6 = v4, v6
	return v4, v6
}

// BlockIPv6 returns the address a blocked AAAA query resolves to. It never
// returns nil for the same reason BlockIPv4 never does.
func (r *Resolver) BlockIPv6() net.IP {
	if r.EffectiveBlockStrategy() == BlockStrategyNullIP {
		return net.IPv6zero
	}
	_, v6 := r.parsedBlockIPs()
	return v6
}

func (r *Resolver) BlockedDNSMessage(query *dns.Msg) (*dns.Msg, error) {
	response := new(dns.Msg)
	response.SetReply(query)
	response.Authoritative = true
	response.RecursionAvailable = true

	switch r.EffectiveBlockStrategy() {
	case BlockStrategyNXDomain:
		response.Rcode = dns.RcodeNameError
		return response, nil
	case BlockStrategyRefused:
		response.Rcode = dns.RcodeRefused
		return response, nil
	}

	for _, question := range query.Question {
		switch question.Qtype {
		case dns.TypeA:
			ip := r.BlockIPv4()
			if ip == nil {
				continue
			}
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: question.Qclass, Ttl: r.Config.DNSTTL},
				A:   ip,
			})
		case dns.TypeAAAA:
			ip := r.BlockIPv6()
			if ip == nil {
				continue
			}
			response.Answer = append(response.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: question.Qclass, Ttl: r.Config.DNSTTL},
				AAAA: ip,
			})
		}
	}

	return response, nil
}

func (r *Resolver) ForwardDoH(ctx context.Context, wire []byte) ([]byte, error) {
	response, _, err := r.Upstreams.Forward(ctx, wire)
	return response, err
}

// SendServfail trả lời SERVFAIL trực tiếp trên transport DNS (DoT).
func SendServfail(w dns.ResponseWriter, req *dns.Msg) {
	response := new(dns.Msg)
	response.SetRcode(req, dns.RcodeServerFailure)
	response.RecursionAvailable = true
	_ = w.WriteMsg(response)
}
