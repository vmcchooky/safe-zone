package resolver

import (
	"container/list"
	"context"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	// DefaultDNSCacheEntries bounds the in-process upstream response cache.
	// A household generates far fewer distinct questions than this; the bound
	// exists so a hostile or broken client cannot grow the cache without limit.
	DefaultDNSCacheEntries = 4096

	// DNSCacheMaxTTLSeconds caps how long one upstream response is reused even
	// when its records carry a longer TTL. Policy is re-evaluated on every
	// query, but DNS data such as a hijacked CNAME target can change; five
	// minutes keeps the network saving without pinning an answer for hours.
	DNSCacheMaxTTLSeconds = 300

	// maxDNSCacheMessageSize bounds one cached message so the entry count also
	// bounds memory. Ordinary answers are far smaller; this only excludes
	// unusually large DNSSEC or ANY replies.
	maxDNSCacheMessageSize = 8192

	// DNSCacheKeyVersion is part of every cache key. Bump it when admission
	// or key construction changes so mixed rules cannot share an entry.
	DNSCacheKeyVersion uint16 = 1

	// DefaultDNSCacheBytes caps the total packed size of cached messages next
	// to the entry LRU. 16 MiB is well above a household working set and still
	// bounds a hostile fill of 8 KiB outliers.
	DefaultDNSCacheBytes = 16 << 20
)

// responseCacheKey identifies one upstream response. It includes every query
// property that can change the answer (name, type, class, DNSSEC/CD/AD flags,
// whether EDNS was present, and the DO bit). Queries carrying client-specific
// EDNS options are not cached at all.
type responseCacheKey struct {
	name       string
	qtype      uint16
	qclass     uint16
	do         bool
	cd         bool
	ad         bool
	rd         bool
	edns       bool
	version    uint16
	generation uint64
}

type responseCacheEntry struct {
	key      responseCacheKey
	message  *dns.Msg
	storedAt time.Time
	ttl      uint32
	hits     int
	bytes    int
}

// ResponseCache is a bounded LRU cache for validated upstream DNS responses.
// It only stores answers that the resolver is allowed to serve to any client:
// policy, overrides, whitelist and CNAME uncloaking are still applied to the
// caller on every hit, so a cache hit can never bypass a policy change.
type ResponseCache struct {
	mu         sync.Mutex
	maxEntries int
	maxBytes   int
	maxTTL     uint32
	now        func() time.Time
	entries    map[responseCacheKey]*list.Element
	lru        *list.List
	refreshing map[responseCacheKey]bool
	waiters    map[responseCacheKey]chan struct{}
	bytes      int
	generation uint64
}

// ResponseCacheStats is the operator-facing view of the cache. It reports
// occupancy only; hit and miss counts live in the metrics registry.
type ResponseCacheStats struct {
	Enabled    bool `json:"enabled"`
	Entries    int  `json:"entries"`
	MaxEntries int  `json:"max_entries"`
	Bytes      int  `json:"bytes"`
	MaxBytes   int  `json:"max_bytes"`
}

// Stats returns the current cache occupancy. A nil or disabled cache reports
// enabled=false rather than a partially valid object.
func (c *ResponseCache) Stats() ResponseCacheStats {
	if c == nil || c.maxEntries <= 0 {
		return ResponseCacheStats{Enabled: false}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return ResponseCacheStats{
		Enabled:    true,
		Entries:    c.lru.Len(),
		MaxEntries: c.maxEntries,
		Bytes:      c.bytes,
		MaxBytes:   c.maxBytes,
	}
}

// SetGeneration drops cached answers when the upstream pool's active endpoint
// changes, so a failover cannot keep serving the previous resolver's data.
func (c *ResponseCache) SetGeneration(generation uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.generation == generation {
		return
	}
	c.generation = generation
	c.entries = make(map[responseCacheKey]*list.Element, c.maxEntries)
	c.lru = list.New()
	c.bytes = 0
}

func (c *ResponseCache) cacheKey(query *dns.Msg) (responseCacheKey, bool) {
	key, ok := responseCacheKeyFor(query)
	if !ok || c == nil {
		return responseCacheKey{}, false
	}
	c.mu.Lock()
	key.version = DNSCacheKeyVersion
	key.generation = c.generation
	c.mu.Unlock()
	return key, true
}

// NewResponseCache returns a cache bounded to maxEntries, or nil when
// maxEntries <= 0. A nil cache is valid and disables caching.
func NewResponseCache(maxEntries int) *ResponseCache {
	return newResponseCache(maxEntries, DNSCacheMaxTTLSeconds, time.Now)
}

func newResponseCache(maxEntries int, maxTTL uint32, now func() time.Time) *ResponseCache {
	if maxEntries <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &ResponseCache{
		maxEntries: maxEntries,
		maxBytes:   DefaultDNSCacheBytes,
		maxTTL:     maxTTL,
		now:        now,
		entries:    make(map[responseCacheKey]*list.Element, maxEntries),
		lru:        list.New(),
		refreshing: make(map[responseCacheKey]bool),
		waiters:    make(map[responseCacheKey]chan struct{}),
	}
}

// Cacheable reports whether query can participate in the cache at all. It is
// separated from Get so hit/miss metrics do not count uncacheable traffic as a
// miss.
func (c *ResponseCache) Cacheable(query *dns.Msg) bool {
	_, ok := responseCacheKeyFor(query)
	return c != nil && c.maxEntries > 0 && ok
}

// Get returns a copy of the cached response for query with the caller's ID and
// question spelling restored, and record TTLs reduced by the entry's age. An
// expired entry is retained inside the RFC 8767 stale window so GetStale can
// still use it; past that window it is evicted.
func (c *ResponseCache) Get(query *dns.Msg) (*dns.Msg, bool) {
	response, _, hit := c.Lookup(query)
	return response, hit
}

// Lookup is Get with the cacheability decision exposed. The resolver's hot
// path uses it to avoid building the cache key twice: once to decide whether
// the query is cacheable and again to fetch the entry. The second return value
// is false for a query that can never be cached (so it must not be counted as
// a miss), and the third reports whether an entry was actually served.
func (c *ResponseCache) Lookup(query *dns.Msg) (*dns.Msg, bool, bool) {
	response, cacheable, hit, _ := c.lookup(query, false)
	return response, cacheable, hit
}

// LookupWithRefreshClaim is Lookup plus an atomic refresh-ahead claim.
// A claimed slot MUST be released with EndRefresh if not launched.
func (c *ResponseCache) LookupWithRefreshClaim(query *dns.Msg) (*dns.Msg, bool, bool, bool) {
	return c.lookup(query, true)
}

func (c *ResponseCache) lookup(query *dns.Msg, claimRefresh bool) (response *dns.Msg, cacheable bool, hit bool, claimed bool) {
	if c == nil || c.maxEntries <= 0 {
		return nil, false, false, false
	}
	key, ok := c.cacheKey(query)
	if !ok {
		return nil, false, false, false
	}

	message, cachedName, ageSeconds, snapshotHit, snapshotClaimed := c.snapshotHit(key, claimRefresh)
	if !snapshotHit {
		return nil, true, false, false
	}
	if snapshotClaimed {
		defer func() {
			if response == nil {
				c.EndRefresh(query)
			}
		}()
	}

	// Copy outside the lock: published messages are never mutated in place
	// (Put swaps the pointer for a fresh copy).
	response = message.Copy()
	response.Id = query.Id
	response.Question[0].Name = query.Question[0].Name
	for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range section {
			// A 0x20 client expects its own spelling in the reply, while the
			// upstream answer was stored with the first caller's spelling.
			if strings.EqualFold(rr.Header().Name, cachedName) {
				rr.Header().Name = query.Question[0].Name
			}
			ageRecordTTL(rr, ageSeconds)
		}
	}
	return response, true, true, snapshotClaimed
}

// snapshotHit counts and promotes a fresh hit, optionally claims the
// refresh slot, and returns the published message for copying outside the lock.
func (c *ResponseCache) snapshotHit(key responseCacheKey, claimRefresh bool) (*dns.Msg, string, uint32, bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[key]
	if !ok {
		return nil, "", 0, false, false
	}
	entry := element.Value.(*responseCacheEntry)
	now := c.now()
	age := now.Sub(entry.storedAt)
	if age < 0 {
		age = 0
	}
	if age >= time.Duration(entry.ttl)*time.Second {
		// RFC 8767 serve-stale needs the expired entry to survive until the
		// upstream-down path asks for it. Deleting it here made GetStale
		// unreachable in practice: every lookup first passes through Get, so
		// the stale window was always emptied before it could be used. Keep
		// the entry until it is older than TTL + stale window, then evict it.
		if age > time.Duration(entry.ttl)*time.Second+DNSCacheStaleWindow {
			c.lru.Remove(element)
			delete(c.entries, key)
			c.bytes -= entry.bytes
		}
		return nil, "", 0, false, false
	}
	entry.hits++
	c.lru.MoveToFront(element)
	claimed := false
	if claimRefresh && !c.refreshing[key] && refreshDue(entry, now) {
		c.claimRefreshLocked(key)
		claimed = true
	}
	return entry.message, entry.message.Question[0].Name, uint32(age / time.Second), true, claimed
}

func (c *ResponseCache) Put(query, response *dns.Msg) (stored, evicted bool) {
	_, stored, evicted = c.put(query, response, false)
	return stored, evicted
}

func (c *ResponseCache) PutClamped(query, response *dns.Msg) (*dns.Msg, bool, bool) {
	return c.put(query, response, true)
}

func (c *ResponseCache) put(query, response *dns.Msg, wantCopy bool) (*dns.Msg, bool, bool) {
	if c == nil || c.maxEntries <= 0 || response == nil {
		return nil, false, false
	}
	key, ok := c.cacheKey(query)
	if !ok || !cacheableResponse(response) {
		return nil, false, false
	}
	message := response.Copy()
	ttl := clampResponseTTLs(message, c.maxTTL)
	if ttl == 0 {
		return nil, false, false
	}
	var clamped *dns.Msg
	if wantCopy {
		clamped = message.Copy()
	}
	size := message.Len()
	if c.maxBytes > 0 && size > c.maxBytes {
		return nil, false, false
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.entries[key]; ok {
		entry := element.Value.(*responseCacheEntry)
		c.bytes -= entry.bytes
		entry.message = message
		entry.storedAt = now
		entry.ttl = ttl
		entry.bytes = size
		c.bytes += size
		c.lru.MoveToFront(element)
		return clamped, true, c.evictOverflowLocked()
	}
	element := c.lru.PushFront(&responseCacheEntry{
		key:      key,
		message:  message,
		storedAt: now,
		ttl:      ttl,
		bytes:    size,
	})
	c.entries[key] = element
	c.bytes += size
	return clamped, true, c.evictOverflowLocked()
}

func (c *ResponseCache) evictOverflowLocked() bool {
	evicted := false
	for c.lru.Len() > c.maxEntries || (c.maxBytes > 0 && c.bytes > c.maxBytes) {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*responseCacheEntry)
		c.lru.Remove(oldest)
		delete(c.entries, entry.key)
		c.bytes -= entry.bytes
		evicted = true
	}
	return evicted
}

func responseCacheKeyFor(query *dns.Msg) (responseCacheKey, bool) {
	if query == nil || query.Response || query.Truncated ||
		query.Opcode != dns.OpcodeQuery || len(query.Question) != 1 {
		return responseCacheKey{}, false
	}
	if query.IsTsig() != nil {
		return responseCacheKey{}, false
	}

	question := query.Question[0]
	if strings.TrimSpace(question.Name) == "" {
		return responseCacheKey{}, false
	}

	key := responseCacheKey{
		name:   strings.ToLower(dns.Fqdn(question.Name)),
		qtype:  question.Qtype,
		qclass: question.Qclass,
		cd:     query.CheckingDisabled,
		ad:     query.AuthenticatedData,
		rd:     query.RecursionDesired,
	}

	optCount := 0
	for _, rr := range query.Extra {
		opt, ok := rr.(*dns.OPT)
		if !ok {
			return responseCacheKey{}, false
		}
		optCount++
		if optCount > 1 || opt.Version() != 0 {
			return responseCacheKey{}, false
		}
		// Padding is random-length but does not influence the answer. Any
		// other option (cookie, client subnet, NSID, ...) can make the answer
		// client-specific, so that query bypasses the shared cache.
		for _, option := range opt.Option {
			if option.Option() != dns.EDNS0PADDING {
				return responseCacheKey{}, false
			}
		}
		key.do = opt.Do()
	}
	key.edns = optCount == 1
	return key, true
}

func cacheableResponse(response *dns.Msg) bool {
	if response == nil || response.Truncated || response.IsTsig() != nil ||
		len(response.Question) != 1 || response.Len() > maxDNSCacheMessageSize {
		return false
	}
	// SERVFAIL, REFUSED and friends are failure states, not answers. Caching
	// them would keep an outage alive after the upstream recovered.
	if response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
		return false
	}
	if response.Rcode == dns.RcodeNameError || len(response.Answer) == 0 {
		hasSOA := false
		for _, rr := range response.Ns {
			if _, ok := rr.(*dns.SOA); ok {
				hasSOA = true
				break
			}
		}
		if !hasSOA {
			return false
		}
	}
	for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range section {
			if opt, ok := rr.(*dns.OPT); ok && len(opt.Option) > 0 {
				// A cookie or EDE belongs to the exchange that produced it.
				return false
			}
		}
	}
	return true
}

// clampResponseTTLs caps every cacheable record at maxTTL and returns the
// lifetime of the whole message: the smallest record TTL, additionally capped
// by the SOA MINIMUM for negative answers (RFC 2308). It returns 0 when the
// response has no cacheable record or must not be cached.
func clampResponseTTLs(message *dns.Msg, maxTTL uint32) uint32 {
	ttl := uint32(0)
	found := false
	for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
		for _, rr := range section {
			switch rr.(type) {
			case *dns.OPT, *dns.TSIG:
				continue
			}
			if maxTTL > 0 && rr.Header().Ttl > maxTTL {
				rr.Header().Ttl = maxTTL
			}
			if !found || rr.Header().Ttl < ttl {
				ttl = rr.Header().Ttl
				found = true
			}
		}
	}
	if !found {
		return 0
	}
	// RFC 2308 applies the SOA MINIMUM to NXDOMAIN as well as NODATA. An
	// NXDOMAIN can carry a CNAME chain in Answer, so checking only for an
	// empty Answer would let the negative entry outlive the SOA minimum.
	if message.Rcode == dns.RcodeNameError || len(message.Answer) == 0 {
		for _, rr := range message.Ns {
			if soa, ok := rr.(*dns.SOA); ok && soa.Minttl < ttl {
				ttl = soa.Minttl
			}
		}
	}

	// One whole-message lifetime is simpler to age and safer for policy than
	// independent RRset TTLs: every record expires with the entry, and the DoH
	// Cache-Control lifetime computed from the reply cannot outlive it.
	for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
		for _, rr := range section {
			switch rr.(type) {
			case *dns.OPT, *dns.TSIG:
				continue
			}
			if rr.Header().Ttl > ttl {
				rr.Header().Ttl = ttl
			}
		}
	}
	return ttl
}

func ageRecordTTL(rr dns.RR, age uint32) {
	switch rr.(type) {
	case *dns.OPT, *dns.TSIG:
		// OPT uses the TTL field for extended flags; TSIG requires zero.
		return
	}
	ttl := rr.Header().Ttl
	if age >= ttl {
		ttl = 0
	} else {
		ttl -= age
	}
	rr.Header().Ttl = ttl
}

// Stale window constants for RFC 8767-style serve-stale. A capped window
// keeps very old entries from masking a long upstream outage as "success".
const (
	// DNSCacheStaleWindow is how long past TTL an entry may still be served
	// when the upstream is unreachable.
	DNSCacheStaleWindow = time.Hour
	// DNSCacheStaleTTL is the short TTL stamped onto a stale answer so
	// clients re-ask soon instead of pinning possibly-stale data.
	DNSCacheStaleTTL = 30
	// refreshAheadFraction is the consumed-lifetime fraction past which a
	// popular entry becomes eligible for a background refresh.
	refreshAheadFraction = 0.5
	// refreshAheadMinHits guards refresh-ahead to entries that are actually
	// hot; one-off queries refresh lazily as before.
	refreshAheadMinHits = 3
)

// GetStale returns an expired-but-within-window entry for query, with record
// TTLs clamped to DNSCacheStaleTTL per RFC 8767 §5.1. The entry is kept in
// the cache (unlike Get) so the next successful upstream answer replaces it.
// A nil result means no stale data is available.
func (c *ResponseCache) GetStale(query *dns.Msg) *dns.Msg {
	if c == nil || c.maxEntries <= 0 {
		return nil
	}
	key, ok := c.cacheKey(query)
	if !ok {
		return nil
	}

	message := c.snapshotStale(key)
	if message == nil {
		return nil
	}

	// Copy outside the lock (see lookup).
	cachedName := message.Question[0].Name
	response := message.Copy()
	response.Id = query.Id
	response.Question[0].Name = query.Question[0].Name
	for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range section {
			switch rr.(type) {
			case *dns.OPT, *dns.TSIG:
				// The OPT TTL field carries EDNS flags (including DO), and a
				// TSIG TTL must stay zero. Rewriting either to the stale TTL
				// would corrupt the message a client is about to parse.
				continue
			}
			// A 0x20 client expects its own spelling in the reply, while the
			// cached answer carries the first caller's spelling.
			if strings.EqualFold(rr.Header().Name, cachedName) {
				rr.Header().Name = query.Question[0].Name
			}
			rr.Header().Ttl = DNSCacheStaleTTL
		}
	}
	return response
}

func (c *ResponseCache) snapshotStale(key responseCacheKey) *dns.Msg {
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[key]
	if !ok {
		return nil
	}
	entry := element.Value.(*responseCacheEntry)
	age := c.now().Sub(entry.storedAt)
	if age < 0 {
		age = 0
	}
	if age < time.Duration(entry.ttl)*time.Second || age > time.Duration(entry.ttl)*time.Second+DNSCacheStaleWindow {
		return nil
	}
	return entry.message
}

// ShouldRefresh reports whether the entry for query is popular enough and old
// enough to warrant a refresh-ahead lookup (BIND-style prefetch): more than
// refreshAheadMinHits hits and over half its TTL consumed.
func (c *ResponseCache) ShouldRefresh(query *dns.Msg) bool {
	if c == nil || c.maxEntries <= 0 {
		return false
	}
	key, ok := c.cacheKey(query)
	if !ok {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[key]
	if !ok {
		return false
	}
	return refreshDue(element.Value.(*responseCacheEntry), c.now())
}

func refreshDue(entry *responseCacheEntry, now time.Time) bool {
	if entry.hits < refreshAheadMinHits {
		return false
	}
	age := now.Sub(entry.storedAt)
	if age < 0 {
		return false
	}
	return age >= time.Duration(float64(entry.ttl)*refreshAheadFraction)*time.Second
}

// BeginRefreshIfDue combines ShouldRefresh and BeginRefresh under one lock and
// one cache-key construction. The resolver calls it on every cache hit, so the
// combined form removes two key builds and two lock round-trips from that path.
func (c *ResponseCache) BeginRefreshIfDue(query *dns.Msg) bool {
	if c == nil || c.maxEntries <= 0 {
		return false
	}
	key, ok := c.cacheKey(query)
	if !ok {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[key]
	if !ok {
		return false
	}
	entry := element.Value.(*responseCacheEntry)
	if !refreshDue(entry, c.now()) || c.refreshing[key] {
		return false
	}
	c.claimRefreshLocked(key)
	return true
}

// BeginRefresh claims the refresh slot for query so concurrent requests for
// the same name do not stampede the upstream. It reports whether the caller
// owns the refresh.
func (c *ResponseCache) BeginRefresh(query *dns.Msg) bool {
	if c == nil {
		return false
	}
	key, ok := c.cacheKey(query)
	if !ok {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refreshing[key] {
		return false
	}
	c.claimRefreshLocked(key)
	return true
}

func (c *ResponseCache) claimRefreshLocked(key responseCacheKey) {
	c.refreshing[key] = true
	c.waiters[key] = make(chan struct{})
}

// WaitRefresh blocks until the in-flight refresh or cache-miss lookup for
// query finishes, or until ctx is cancelled. A query that is not currently
// claimed returns immediately.
func (c *ResponseCache) WaitRefresh(ctx context.Context, query *dns.Msg) error {
	if c == nil {
		return nil
	}
	key, ok := c.cacheKey(query)
	if !ok {
		return nil
	}
	c.mu.Lock()
	ch := c.waiters[key]
	refreshing := c.refreshing[key]
	c.mu.Unlock()
	if !refreshing || ch == nil {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// EndRefresh releases the refresh slot claimed by BeginRefresh.
func (c *ResponseCache) EndRefresh(query *dns.Msg) {
	if c == nil {
		return
	}
	if key, ok := c.cacheKey(query); ok {
		c.mu.Lock()
		if ch, waiting := c.waiters[key]; waiting {
			close(ch)
			delete(c.waiters, key)
		}
		delete(c.refreshing, key)
		c.mu.Unlock()
	}
}
