package feed

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/netguard"
	"safe-zone/internal/safefile"

	"github.com/redis/go-redis/v9"
	"golang.org/x/net/publicsuffix"
)

const DefaultThreatFeedKey = "safe-zone:threat:feed"
const DefaultMaxFeedBytes int64 = 50 * 1024 * 1024

// DefaultSyncTTL is the expiry window applied when a sync is requested
// without a TTL. The CLI tools, the daemon and the OSINT promotion all
// resolve their configured TTL through feed.TTLFromDays and share this
// fallback so members never expire on diverging schedules.
const DefaultSyncTTL = 14 * 24 * time.Hour
const defaultRedisBatchSize = 1000

// isPublicSuffixMember reports whether domain is itself a public suffix
// (shared infrastructure root such as github.io, or a PSL-wildcard leaf
// such as ec2-1-2-3.compute-1.amazonaws.com) or the parent of a wildcard
// rule (compute-1.amazonaws.com, whose tenants are themselves public
// suffixes). Admitting any of these as a host IOC lets the parent-walk
// matcher block everything at or beneath it, so sync refuses such members
// in every admission mode. This deliberately trades a small exact-match
// recall loss on ephemeral single-tenant leaves (which lexical scoring
// still evaluates) for zero risk of blocking a shared region endpoint or
// tenant root for the full entry TTL. IP literals are never public
// suffixes: an address is already the narrowest host-level identity
// available.
func isPublicSuffixMember(domain string) bool {
	value := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if value == "" || net.ParseIP(value) != nil {
		return false
	}
	suffix, _ := publicsuffix.PublicSuffix(value)
	// Both ICANN and private sections count: either one marks a shared
	// root whose tenants must not inherit a host block.
	if suffix != "" && strings.EqualFold(suffix, value) {
		return true
	}
	// Wildcard parent: probe with a synthetic tenant label. If the probe
	// itself becomes a public suffix, a *.value rule exists in the PSL
	// and every tenant beneath value shares this namespace root.
	probe := "x." + value
	probeSuffix, _ := publicsuffix.PublicSuffix(probe)
	return strings.EqualFold(probeSuffix, probe)
}

// isSharedServingRefused reports whether a host is refused by the feed
// admission policy because it is a shared serving hostname or a shared root.
// It deliberately keeps exact path-shared hosts such as cdn.jsdelivr.net
// separate from root namespaces such as pages.dev.
func isSharedServingRefused(domain string) bool {
	return analysis.IsSharedServingHost(domain) || analysis.IsSharedHostingRoot(domain)
}

func IsAdmissibleDomain(domain string) bool {
	return !isPublicSuffixMember(domain) && !isSharedServingRefused(domain)
}

type admissionVerdict struct {
	pslRefused    bool
	sharedRefused bool
}

func admissionVerdictFor(domain string) admissionVerdict {
	return admissionVerdict{
		pslRefused:    isPublicSuffixMember(domain),
		sharedRefused: isSharedServingRefused(domain),
	}
}

func (v admissionVerdict) refused() bool {
	return v.pslRefused || v.sharedRefused
}

// admitFeedDomain reports whether domain may enter the threat feed,
// counting refused public-suffix members and shared serving hosts in stats.
// Subdomains of shared roots (evil.github.io) stay admissible: only the
// shared root itself or shared serving hosts (docs.google.com, etc.) are
// refused.
func admitFeedDomain(domain string, stats *ParseStats) bool {
	return admitWithVerdict(domain, admissionVerdictFor(domain), stats)
}

func admitWithVerdict(domain string, verdict admissionVerdict, stats *ParseStats) bool {
	if verdict.refused() {
		if stats != nil {
			if verdict.pslRefused {
				stats.SkippedPublicSuffix++
			}
			if verdict.sharedRefused {
				stats.SkippedSharedHost++
			}
		}
		logjson.Warn("threat feed member is a public suffix or shared host; refusing to admit", map[string]any{
			"service": "feed",
			"domain":  domain,
		})
		return false
	}
	return true
}

// filterPublicSuffixMembers drops shared roots from a planned domain list
// while recording how many were refused. It returns the per-domain verdicts
// so later pipeline stages (shadow-gap summary, queueing) reuse this single
// computation instead of re-running the PSL/shared checks per domain.
func filterPublicSuffixMembers(domains []string, stats *ParseStats) ([]string, map[string]admissionVerdict) {
	kept := domains[:0]
	verdicts := make(map[string]admissionVerdict, len(domains))
	for _, domain := range domains {
		verdict := admissionVerdictFor(domain)
		verdicts[domain] = verdict
		if admitWithVerdict(domain, verdict, stats) {
			kept = append(kept, domain)
		}
	}
	return kept, verdicts
}

type SyncOptions struct {
	Source        string
	FileRoot      string
	MaxBytes      int64
	RedisAddr     string
	RedisPassword string
	RedisDB       int
	Key           string
	DryRun        bool
	Replace       bool
	// AllowInsecureHTTP opts a single operator-controlled source out of
	// the plain-HTTP refusal below. Default false: HTTP feed fetches
	// are MITM-able and a poisoned feed maps directly to mass
	// MALICIOUS/100 blocks, so insecurity must be explicit, never
	// accidental.
	AllowInsecureHTTP          bool
	Timeout                    time.Duration
	Client                     *http.Client
	ParserDriftInvalidRatio    float64
	ParserDriftMinInvalid      int
	DropFloorRatio             float64
	CacheInvalidationMinWrites int64
	TTL                        time.Duration
	// ChurnTTL is the shortened expiry window applied to members whose
	// label is recycled after the campaign ends (see feed.MemberTTL). A
	// non-positive value disables the split and every member expires on
	// TTL. It must stay above the sync interval; both entrypoints resolve
	// it through feed.ChurnTTLFromDays, which refuses too-small values.
	ChurnTTL      time.Duration
	AdmissionMode AdmissionMode
}

type SyncReport struct {
	Source            string          `json:"source"`
	Key               string          `json:"key"`
	DryRun            bool            `json:"dry_run"`
	Replace           bool            `json:"replace"`
	Stats             ParseStats      `json:"stats"`
	Written           int64           `json:"written"`
	RedisAddr         string          `json:"redis_addr,omitempty"`
	FinishedAt        string          `json:"finished_at"`
	ParserDrift       bool            `json:"parser_drift"`
	ParserDriftReason string          `json:"parser_drift_reason,omitempty"`
	DropFloor         bool            `json:"drop_floor,omitempty"`
	DropFloorReason   string          `json:"drop_floor_reason,omitempty"`
	PreviousLive      int64           `json:"previous_live,omitempty"`
	Checksum          string          `json:"checksum,omitempty"`
	ChecksumChanged   bool            `json:"checksum_changed,omitempty"`
	CacheInvalidated  bool            `json:"cache_invalidated"`
	FeedRevision      int64           `json:"feed_revision,omitempty"`
	Admission         *AdmissionStats `json:"admission,omitempty"`
	Shadow            *ShadowDiff     `json:"shadow,omitempty"`
	// ChurnTTLDays echoes the effective shortened window so a sync report
	// states which expiry policy actually ran, instead of leaving the
	// operator to infer it from the environment.
	ChurnTTLDays int `json:"churn_ttl_days,omitempty"`
}

type OpenSourceResponse struct {
	Reader     io.ReadCloser
	Close      func()
	StatusCode int
	Header     http.Header
}

// isPlainHTTPSource reports whether source is a remote fetch over
// unencrypted HTTP. Local files, gzip paths, and https:// are not
// affected; matching is case-insensitive on the trimmed source.
func isPlainHTTPSource(source string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(source)), "http://")
}

func Sync(parent context.Context, options SyncOptions) (SyncReport, error) {
	if strings.TrimSpace(options.Source) == "" {
		return SyncReport{}, errors.New("feed source is required")
	}
	// Security gate (F2): refuse plain-HTTP fetches unless the operator
	// explicitly opts out. This runs before any network or dry-run
	// parsing so a misconfigured source fails closed and loud.
	if isPlainHTTPSource(options.Source) && !options.AllowInsecureHTTP {
		return SyncReport{}, fmt.Errorf("refusing plain-HTTP feed source %q: serve it over https:// or set AllowInsecureHTTP explicitly", strings.TrimSpace(options.Source))
	}
	if strings.TrimSpace(options.Key) == "" {
		options.Key = DefaultThreatFeedKey
	}
	if strings.TrimSpace(options.FileRoot) == "" {
		options.FileRoot = "./data"
	}
	if options.MaxBytes <= 0 {
		options.MaxBytes = DefaultMaxFeedBytes
	}
	admissionMode, err := NormalizeAdmissionMode(string(options.AdmissionMode))
	if err != nil {
		return SyncReport{}, err
	}
	if admissionMode == AdmissionFilter && !options.DryRun {
		return SyncReport{}, errors.New("corroborated URL-host filter is evaluation-only; use shadow mode for runtime sync")
	}

	ctx := parent
	var cancel context.CancelFunc = func() {}
	if options.Timeout > 0 {
		ctx, cancel = context.WithTimeout(parent, options.Timeout)
	}
	defer cancel()

	var redisCache *cache.Redis
	if !options.DryRun && strings.TrimSpace(options.RedisAddr) != "" {
		redisCache = cache.NewRedis(options.RedisAddr, options.RedisPassword, options.RedisDB)
		defer func() {
			_ = redisCache.Close()
		}()
	}

	fail := func(syncErr error) (SyncReport, error) {
		if redisCache != nil {
			// Same reasoning as the success path: recording the failure must
			// not be defeated by a context that already expired, or the
			// feed_error never lands and the source looks un-synced.
			statusCtx, statusCancel := context.WithTimeout(context.WithoutCancel(ctx), statusWriteTimeout)
			defer statusCancel()
			_ = recordSyncFailure(statusCtx, redisCache, options.Key, options.Source, syncErr)
		}
		return SyncReport{}, syncErr
	}

	reader, closeReader, err := OpenSourceWithin(ctx, options.Source, options.Client, options.FileRoot, options.MaxBytes, options.AllowInsecureHTTP)
	if err != nil {
		return fail(err)
	}
	defer closeReader()
	hasher := sha256.New()
	reader = io.NopCloser(io.TeeReader(reader, hasher))

	report := SyncReport{
		Source:     options.Source,
		Key:        options.Key,
		DryRun:     options.DryRun,
		Replace:    options.Replace,
		FinishedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	if !options.DryRun && redisCache == nil {
		return fail(errors.New("redis address is required unless dry-run is set"))
	}

	var plannedDomains []string
	if admissionMode != AdmissionLegacy {
		plan, planErr := PlanAdmission(reader, admissionMode)
		if planErr != nil {
			return fail(planErr)
		}
		report.Stats = plan.ParseStats
		report.Admission = &plan.Stats
		plannedDomains = plan.Authoritative
		if admissionMode == AdmissionShadow {
			plannedDomains = append(plannedDomains, plan.Contextual...)
		}
		// Refuse shared roots before they reach dry-run reports or the
		// runtime queue below. The verdicts from this single pass also
		// feed the Shadow gap summary and let the queue skip re-admission.
		var verdicts map[string]admissionVerdict
		plannedDomains, verdicts = filterPublicSuffixMembers(plannedDomains, &report.Stats)
		if admissionMode == AdmissionShadow {
			// Observability only; the loaded set above is unchanged.
			report.Shadow = summarizeShadowGapFromVerdicts(plan.Contextual, verdicts)
		}
	}

	if options.DryRun {
		if admissionMode != AdmissionLegacy {
			report.ParserDrift, report.ParserDriftReason = parserDriftStatus(
				report.Stats,
				options.ParserDriftInvalidRatio,
				options.ParserDriftMinInvalid,
			)
			return report, nil
		}
		var stats ParseStats
		err := ParseEach(reader, func(domain string) error {
			admitFeedDomain(domain, &stats)
			return nil
		}, &stats)
		if err != nil {
			return fail(err)
		}
		report.Stats = stats
		report.ParserDrift, report.ParserDriftReason = parserDriftStatus(
			report.Stats,
			options.ParserDriftInvalidRatio,
			options.ParserDriftMinInvalid,
		)
		return report, nil
	}
	targetKey := options.Key
	stagingKey := ""
	if options.Replace {
		if err := purgeOrphanGenerations(ctx, redisCache, options.Key); err != nil {
			return fail(err)
		}
		stagingKey = fmt.Sprintf("%s:staging:%d", options.Key, time.Now().UnixNano())
		targetKey = stagingKey
	} else {
		if _, err := EnsureGeneration(ctx, redisCache, options.Key); err != nil {
			return fail(err)
		}
		activeKey, _, err := ResolveActiveKey(ctx, redisCache, options.Key)
		if err != nil {
			return fail(err)
		}
		targetKey = activeKey
	}

	var (
		stats   ParseStats
		written int64
		batch   []redis.Z
	)

	baseTTL := options.TTL
	if baseTTL <= 0 {
		baseTTL = DefaultSyncTTL
	}
	// One clock read for the whole batch: members synced together must not
	// land on visibly different expiry schedules because a slow parse
	// straddled a second boundary.
	syncNow := time.Now()
	if options.ChurnTTL > 0 {
		report.ChurnTTLDays = int(options.ChurnTTL / (24 * time.Hour))
	}

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		var n int64
		var err error
		if stagingKey != "" {
			n, err = redisCache.ZAdd(ctx, targetKey, batch...)
		} else {
			n, err = ZAddActive(ctx, redisCache, options.Key, batch...)
		}
		if err != nil {
			return err
		}
		written += n
		batch = batch[:0]
		return nil
	}

	// Non-legacy plans are already filtered above; only the legacy
	// streaming path still admits per domain here.
	preAdmitted := admissionMode != AdmissionLegacy
	queueDomain := func(domain string) error {
		if !preAdmitted && !admitFeedDomain(domain, &stats) {
			return nil
		}
		memberTTL := MemberTTL(domain, baseTTL, options.ChurnTTL)
		if memberTTL < baseTTL {
			stats.ChurnProneTenants++
		}
		batch = append(batch, redis.Z{Score: float64(syncNow.Add(memberTTL).Unix()), Member: domain})
		if len(batch) >= defaultRedisBatchSize {
			return flush()
		}
		return nil
	}
	if admissionMode == AdmissionLegacy {
		err = ParseEach(reader, queueDomain, &stats)
		if err != nil {
			if stagingKey != "" {
				_ = redisCache.Delete(ctx, stagingKey)
			}
			return fail(err)
		}
	} else {
		stats = report.Stats
		for _, domain := range plannedDomains {
			if err := queueDomain(domain); err != nil {
				if stagingKey != "" {
					_ = redisCache.Delete(ctx, stagingKey)
				}
				return fail(err)
			}
		}
	}
	if err := flush(); err != nil {
		if stagingKey != "" {
			_ = redisCache.Delete(ctx, stagingKey)
		}
		return fail(err)
	}

	// Clean up expired items. The removed count matters below: deleting
	// members is a live-feed change even when nothing new was written,
	// so a cleanup-only sync must still bump the revision or cached
	// verdicts for the deleted members keep matching the old epoch.
	var expiredRemoved int64
	currentScore := fmt.Sprintf("%d", time.Now().Unix())
	var removed int64
	if stagingKey != "" {
		removed, err = redisCache.ZRemRangeByScore(ctx, targetKey, "-inf", currentScore)
	} else {
		removed, err = ZRemRangeByScoreActive(ctx, redisCache, options.Key, "-inf", currentScore)
	}
	if err != nil {
		logjson.Warn("failed to cleanup expired feed domains", correlation.Fields(ctx, map[string]any{
			"error": err.Error(),
			"key":   targetKey,
		}))
	} else {
		expiredRemoved = removed
	}

	revisionBumped := false
	var bumpedRevision int64
	if stagingKey != "" {
		// Security guard (F1): never wipe the live feed on an empty
		// parse. A 200 with garbage/captive-portal/empty body yields
		// Valid==0; deleting the live key here would drop all
		// feed-backed blocking in one sync. Fail instead and keep
		// serving the previous generation.
		if stats.Valid == 0 {
			_ = redisCache.Delete(ctx, stagingKey)
			return fail(fmt.Errorf("refusing replace sync with zero valid domains from %q (live feed preserved)", options.Source))
		}
		if activeKey, _, resolveErr := ResolveActiveKey(ctx, redisCache, options.Key); resolveErr == nil {
			if previousLive, countErr := redisCache.ZCount(ctx, activeKey, strconv.FormatInt(time.Now().Unix(), 10), "+inf"); countErr == nil {
				report.PreviousLive = previousLive
				report.DropFloor, report.DropFloorReason = dropFloorStatus(previousLive, stats.Valid, options.DropFloorRatio)
			}
		}
		// Swap the generation and bump its revision in one script: a
		// crash between a separate rename and increment would leave the
		// new feed live under the old epoch, so cached verdicts would
		// keep matching it.
		revision, err := PublishStagingGeneration(ctx, redisCache, options.Key, stagingKey)
		if err != nil {
			_ = redisCache.Delete(ctx, stagingKey)
			return fail(err)
		}
		revisionBumped = true
		bumpedRevision = revision
	}

	report.Written = written
	report.Stats = stats
	report.RedisAddr = options.RedisAddr
	report.Checksum = hex.EncodeToString(hasher.Sum(nil))
	if redisCache != nil {
		var previous SourceStatus
		if found, getErr := redisCache.GetJSON(ctx, StatusKey(options.Key, options.Source), &previous); getErr == nil && found && previous.Checksum != "" {
			report.ChecksumChanged = previous.Checksum != report.Checksum
		}
	}
	report.ParserDrift, report.ParserDriftReason = parserDriftStatus(
		report.Stats,
		options.ParserDriftInvalidRatio,
		options.ParserDriftMinInvalid,
	)
	switch {
	case revisionBumped:
		report.CacheInvalidated = true
		report.FeedRevision = bumpedRevision
	case report.Written >= cacheInvalidationMinWrites(options.CacheInvalidationMinWrites) || report.Replace || expiredRemoved > 0:
		revision, err := redisCache.Increment(ctx, RevisionKey(options.Key))
		if err != nil {
			return fail(err)
		}
		report.CacheInvalidated = true
		report.FeedRevision = revision
	default:
		revision, err := redisCache.GetInt64(ctx, RevisionKey(options.Key))
		if err == nil {
			report.FeedRevision = revision
		}
	}
	// The status write gets its own short budget, not the sync's.
	//
	// A sync that downloads and writes every member successfully but overruns
	// options.Timeout arrives here with an already-expired context. The status
	// write then fails, fail() runs, and the caller records a feed_error event —
	// which is the event type the alert task pages on. The feed is live and
	// healthy; the operator is paged about a timeout that actually only
	// overran while recording the fact that nothing went wrong.
	//
	// Shutdown is still honoured: WithoutCancel drops the deadline and the
	// cancellation of the *sync*, and the lifecycle signal is the caller's
	// parent, which is what a shutdown cancels.
	statusCtx, statusCancel := context.WithTimeout(context.WithoutCancel(ctx), statusWriteTimeout)
	defer statusCancel()

	if err := recordSyncSuccess(statusCtx, redisCache, report); err != nil {
		return fail(err)
	}
	return report, nil
}

// statusWriteTimeout bounds the status write that closes a sync. It is separate
// from the sync budget on purpose: the record of a successful sync must be
// writable even when the sync itself overran.
const statusWriteTimeout = 5 * time.Second

func OpenSourceWithin(ctx context.Context, source string, client *http.Client, fileRoot string, maxBytes int64, allowInsecureHTTP bool) (io.ReadCloser, func(), error) {
	resp, err := OpenSourceResponseWithin(ctx, source, client, fileRoot, maxBytes, nil, allowInsecureHTTP)
	if err != nil {
		return nil, func() {}, err
	}
	return resp.Reader, resp.Close, nil
}

func OpenSourceResponseWithin(ctx context.Context, source string, client *http.Client, fileRoot string, maxBytes int64, requestHeaders http.Header, allowInsecureHTTP bool) (OpenSourceResponse, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFeedBytes
	}

	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		// Every remote feed source — the configured URL and each redirect
		// hop — must pass the shared outbound policy, regardless of the
		// client the caller supplied. Without this a hostile or compromised
		// feed could redirect fetches into loopback, private, link-local or
		// CGNAT address space.
		if _, err := netguard.ValidateURL(source, false); err != nil {
			return OpenSourceResponse{}, err
		}
		client = netguard.NewHTTPClient(client, 30*time.Second, false)
		// Downgrade protection: a source fetched over https must never
		// slide to plain http mid-redirect (the F2 gate only sees the
		// initial string). Explicit opt-out via allowInsecureHTTP.
		basePolicy := netguard.CheckRedirect
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(source)), "https://") && !allowInsecureHTTP {
			basePolicy = netguard.RedirectPolicyHTTPS(false)
		}
		client.CheckRedirect = basePolicy

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			return OpenSourceResponse{}, err
		}
		for key, values := range requestHeaders {
			for _, value := range values {
				req.Header.Add(key, value)
			}
		}

		resp, err := client.Do(req)
		if err != nil {
			return OpenSourceResponse{}, err
		}
		if resp.StatusCode == http.StatusNotModified {
			_ = resp.Body.Close()
			return OpenSourceResponse{
				Close:      func() {},
				StatusCode: resp.StatusCode,
				Header:     resp.Header.Clone(),
			}, nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return OpenSourceResponse{}, fmt.Errorf("feed source returned HTTP %d", resp.StatusCode)
		}

		reader, closeReader, err := wrapMaybeCompressedReadCloser(resp.Body, source, resp.Header.Get("Content-Encoding"))
		if err != nil {
			return OpenSourceResponse{}, err
		}
		return OpenSourceResponse{
			Reader:     limitReadCloser(reader, maxBytes),
			Close:      closeReader,
			StatusCode: resp.StatusCode,
			Header:     resp.Header.Clone(),
		}, nil
	}

	file, err := safefile.OpenWithin(fileRoot, source)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return OpenSourceResponse{}, fmt.Errorf("feed source file does not exist: %s", source)
		}
		return OpenSourceResponse{}, err
	}

	reader, closeReader, err := wrapMaybeCompressedReadCloser(file, source, "")
	if err != nil {
		_ = file.Close()
		return OpenSourceResponse{}, err
	}

	return OpenSourceResponse{
		Reader:     limitReadCloser(reader, maxBytes),
		Close:      closeReader,
		StatusCode: 0,
		Header:     nil,
	}, nil
}

func wrapMaybeCompressedReadCloser(body io.ReadCloser, source string, contentEncoding string) (io.ReadCloser, func(), error) {
	isCompressed := strings.EqualFold(strings.TrimSpace(contentEncoding), "gzip") || strings.HasSuffix(strings.ToLower(source), ".gz")
	if !isCompressed {
		return body, func() { _ = body.Close() }, nil
	}

	gzipReader, err := gzip.NewReader(body)
	if err != nil {
		_ = body.Close()
		return nil, func() {}, err
	}

	return gzipReader, func() {
		_ = gzipReader.Close()
		_ = body.Close()
	}, nil
}

type maxBytesReadCloser struct {
	reader    io.ReadCloser
	limit     int64
	remaining int64
}

func limitReadCloser(reader io.ReadCloser, limit int64) io.ReadCloser {
	return &maxBytesReadCloser{reader: reader, limit: limit, remaining: limit}
}

func (r *maxBytesReadCloser) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		var one [1]byte
		n, err := r.reader.Read(one[:])
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		if err != nil {
			return 0, err
		}
		if n > 0 {
			return 0, fmt.Errorf("feed source exceeds maximum size of %d bytes", r.limit)
		}
		return 0, nil
	}
	if int64(len(p)) > r.remaining {
		p = p[:int(r.remaining)]
	}
	n, err := r.reader.Read(p)
	r.remaining -= int64(n)
	return n, err
}

func (r *maxBytesReadCloser) Close() error {
	return r.reader.Close()
}
