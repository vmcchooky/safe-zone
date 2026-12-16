package risk

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"safe-zone/internal/config"
	"safe-zone/internal/domaintrie"
	"safe-zone/internal/feed"
	"safe-zone/internal/logjson"
	"safe-zone/internal/netguard"
	"safe-zone/internal/store"
)

func (e *AdblockEngine) isAdblockEnabled() bool {
	return e.adblockEnabled.Load()
}

// refreshAdblockEnabled reads the adblock_enabled flag from store/env
// and caches it atomically. Safe to call from any goroutine.
func (e *AdblockEngine) refreshAdblockEnabled(st *store.DB) {
	if st == nil || !st.Enabled() {
		e.storeAdblockEnabled(config.Bool(envAdblockEnabled, true))
		return
	}
	val, err := st.GetSystemConfig(context.Background(), "adblock_enabled")
	if err != nil {
		// Keep the current value. Falling back to the environment here
		// re-enabled adblock 30 seconds after an operator disabled it, and a
		// read error must never move an operator's switch in either
		// direction.
		logjson.Warn("adblock enabled refresh failed; keeping the value in force", map[string]any{
			"service": "risk",
			"error":   err.Error(),
		})
		return
	}
	if val == "" {
		e.storeAdblockEnabled(config.Bool(envAdblockEnabled, true))
		return
	}
	e.storeAdblockEnabled(val == "true" || val == "1")
}

// storeAdblockEnabled publishes a refreshed switch value. The peer
// process observes an operator's enable here rather than through
// SetAdblockEnabled, so the false->true transition must request the same
// rebuild: this process may have emptied its trie while disabled.
func (e *AdblockEngine) storeAdblockEnabled(enabled bool) {
	previous := e.isAdblockEnabled()
	e.adblockEnabled.Store(enabled)
	if enabled && !previous {
		e.RequestAdblockResync()
	}
}

// refreshAdblockMatchMode reconciles the persisted match mode with the
// process default and caches the result.
//
// The store wins over the environment for the same reason the enable flag
// does: an operator switching the mode at runtime must not have it silently
// reverted by the next refresh. A read error keeps the current value rather
// than reverting to the environment.
//
// A mode change is not just a flag flip: every rule's effective scope
// (suffix vs exact) is decided at trie-rebuild time. The stored value is
// picked up here within one 30s config tick even in a process that did not
// make the change, so this path also requests a rebuild — without it, the
// non-writer process kept the old scope until the 12h source-rebuild ticker
// fired (found in the 2026-10-29 cache-invalidation audit,
// docs/architecture/cache-invalidation.md).
func (e *AdblockEngine) refreshAdblockMatchMode(st *store.DB) {
	previous, _ := e.adblockMatchMode.Load().(string)
	next := ""
	if st == nil || !st.Enabled() {
		next = string(parseAdblockMatchMode(config.String(envAdblockMatchMode, string(adblockMatchModeSuffix))))
	} else if val, err := st.GetSystemConfig(context.Background(), systemConfigAdblockMatchMode); err != nil {
		logjson.Warn("adblock match mode refresh failed; keeping the mode in force", map[string]any{
			"service": "risk",
			"error":   err.Error(),
		})
		return
	} else if val == "" {
		next = string(parseAdblockMatchMode(config.String(envAdblockMatchMode, string(adblockMatchModeSuffix))))
	} else {
		next = string(parseAdblockMatchMode(val))
	}
	if next == previous {
		return
	}
	e.adblockMatchMode.Store(next)
	e.RequestAdblockResync()
}

// runAdblockConfigSync periodically refreshes the adblock_enabled flag and
// the scoped content-exception snapshot. No extra goroutine is needed for
// exception reloads.
func (e *AdblockEngine) runAdblockConfigSync(ctx context.Context, st *store.DB) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.refreshAdblockEnabled(st)
			e.refreshAdblockMatchMode(st)
			e.refreshAdblockSourcePolicies(st)
			e.reloadAdblockExceptions()
		}
	}
}

func (e *AdblockEngine) loadAdblockCacheFresh(maxAge time.Duration) bool {
	info, err := os.Stat(e.adblockCachePath())
	if err != nil || time.Since(info.ModTime()) > maxAge {
		return false
	}
	trie := domaintrie.NewTrie()
	if !e.loadAdblockCache(trie) {
		return false
	}
	// The cache is only valid under the configuration it was built with.
	// A match-mode or source-policy change while stopped must trigger a
	// real sync instead of enforcing the old semantics until the ticker.
	buildKey, err := os.ReadFile(e.adblockCachePath() + ".buildkey") // #nosec G304 -- path is constructed safely internally
	if err != nil || string(buildKey) != e.currentAdblockConfigKey(e.currentAdblockSourceList()) {
		logjson.Info("adblock fresh cache built under a different configuration; initial sync required", map[string]any{
			"domains": trie.Count(),
		})
		return false
	}
	e.adblockTrie.Store(trie)
	e.adblockLastSyncOK.Store(true)
	logjson.Info("adblock trie loaded from fresh cache; initial sync skipped", map[string]any{
		"domains": trie.Count(),
	})
	return true
}

func (e *AdblockEngine) runAdblockSync(ctx context.Context) {
	interval := config.DurationSeconds("SAFE_ZONE_ADBLOCK_INTERVAL_SECONDS", 12*time.Hour)
	// First initial sync immediately if enabled, unless a fresh cache
	// from the previous run already covers this startup.
	if e.isAdblockEnabled() && !e.loadAdblockCacheFresh(interval) {
		e.syncAdblockLists(ctx)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-e.adblockResync:
			// An operator changed a switch that only takes effect on a rebuilt
			// rule set. Rebuild now instead of making them wait out the
			// interval, which is hours in the default configuration.
			e.rebuildAdblockRules(ctx)
		case <-ticker.C:
			e.rebuildAdblockRules(ctx)
		}
	}
}

// rebuildAdblockRules rebuilds the trie with the switches currently in force.
//
// The match mode is deliberately NOT re-read from the environment here. The
// environment is process-scoped, so re-reading it returns the value the
// process started with and would silently revert an operator change that came
// from the store. refreshAdblockMatchMode already reconciles the two, and the
// resync path runs after that setter.
//
// When adblock is disabled the trie is emptied so a stale rule set cannot
// keep matching.
func (e *AdblockEngine) rebuildAdblockRules(ctx context.Context) {
	if !e.isAdblockEnabled() {
		e.adblockTrie.Store(domaintrie.NewTrie())
		return
	}
	e.syncAdblockLists(ctx)
}

func (e *AdblockEngine) syncAdblockLists(ctx context.Context) {
	sources := config.String("SAFE_ZONE_ADBLOCK_SOURCES", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts")
	sourceList := splitAdblockSources(sources)
	if len(sourceList) == 0 {
		return
	}
	// #nosec G115 -- len(sourceList) will never exceed max int32
	e.adblockSrcCount.Store(int32(len(sourceList)))

	// Outbound fetches for adblock sources go through the shared outbound
	// guard; feed.OpenSourceResponseWithin validates every URL and redirect
	// hop against the same policy.
	client := e.adblockHTTPClient
	if client == nil {
		client = netguard.NewHTTPClient(nil, 60*time.Second, false)
	}
	metaPath := e.adblockMetaPath()
	currentMeta := loadAdblockMeta(metaPath)

	adTrie := e.adblockTrie.Load()
	currentCount := 0
	if adTrie != nil {
		currentCount = adTrie.Count()
	}

	rebuildKey := e.currentAdblockConfigKey(sourceList)

	newTrie := domaintrie.NewTrie()
	successCount := 0
	networkCount := 0
	cachedCount := 0
	nextMeta := make(map[string]adblockSourceMeta, len(sourceList))
	// The config key above cannot see source CONTENT: with a shared data
	// root, a peer can fetch v2 into the shared cache while this process
	// keeps serving v1 if the unchanged-key skip fires after a 304. Hash
	// every successfully read source into the publish fingerprint so the
	// skip only fires when the rules really are unchanged.
	contentHash := sha256.New()

	for _, source := range sourceList {
		sourceID := canonicalSourceID(source)
		sourceCategory, sourceScope, sourceOrigin := e.resolveAdblockSourcePolicy(source)
		sourceHash := ""
		func() {
			if !isRemoteAdblockSource(source) {
				reader, closeReader, err := feed.OpenSourceWithin(ctx, source, client, e.adblockDataRoot, 100*1024*1024, false)
				if err != nil {
					logjson.Warn("failed to fetch adblock source", map[string]any{"source": source, "error": err.Error()})
					return
				}
				defer closeReader()
				sourceBytes := sha256.New()
				if err := e.parseAdblockSource(io.TeeReader(reader, sourceBytes), newTrie, sourceID, sourceCategory, sourceScope, sourceOrigin); err != nil {
					logjson.Warn("error while scanning adblock source", map[string]any{"source": source, "error": err.Error()})
					return
				}
				sourceHash = hex.EncodeToString(sourceBytes.Sum(nil))
				successCount++
				return
			}

			requestHeaders := make(http.Header)
			meta := currentMeta[source]
			if meta.ETag != "" {
				requestHeaders.Set("If-None-Match", meta.ETag)
			}
			if meta.LastModified != "" {
				requestHeaders.Set("If-Modified-Since", meta.LastModified)
			}

			response, err := feed.OpenSourceResponseWithin(ctx, source, client, e.adblockDataRoot, 100*1024*1024, requestHeaders, false)
			if err == nil && response.StatusCode == http.StatusNotModified {
				if e.loadAdblockSourceCache(source, newTrie, sourceID, sourceCategory, sourceScope, sourceOrigin) {
					sourceHash = hashAdblockSourceCacheFile(e.adblockSourceCachePath(source))
					successCount++
					cachedCount++
					nextMeta[source] = meta
					return
				}
				response, err = feed.OpenSourceResponseWithin(ctx, source, client, e.adblockDataRoot, 100*1024*1024, nil, false)
			}

			if err == nil {
				if response.Close != nil {
					defer response.Close()
				}
				if response.Reader != nil {
					sourceBytes := sha256.New()
					if err := e.saveAdblockSourceCache(source, io.TeeReader(response.Reader, sourceBytes), newTrie, sourceID, sourceCategory, sourceScope, sourceOrigin); err != nil {
						logjson.Warn("failed to refresh adblock source cache", map[string]any{"source": source, "error": err.Error()})
						return
					}
					sourceHash = hex.EncodeToString(sourceBytes.Sum(nil))
					successCount++
					networkCount++
					nextMeta[source] = adblockSourceMetaFromHeader(response.Header)
					return
				}
			} else {
				logjson.Warn("failed to fetch adblock source", map[string]any{"source": source, "error": err.Error()})
			}

			if e.loadAdblockSourceCache(source, newTrie, sourceID, sourceCategory, sourceScope, sourceOrigin) {
				sourceHash = hashAdblockSourceCacheFile(e.adblockSourceCachePath(source))
				successCount++
				cachedCount++
				nextMeta[source] = meta
				return
			}
		}()
		if sourceHash == "" {
			sourceHash = "failed"
		}
		_, _ = io.WriteString(contentHash, source+"\x00"+sourceHash+"\n")
	}

	effectiveKey := rebuildKey + "|" + hex.EncodeToString(contentHash.Sum(nil))

	// Publish only on at least one fully successful source. A non-zero rule
	// count alone never counts as success: failed sources contribute zero
	// rules through staging, and a scanner error must not publish a partial
	// trie with sources_ok=0.
	if successCount > 0 {
		if successCount == len(sourceList) && networkCount == 0 && cachedCount == len(sourceList) &&
			adTrie != nil && currentCount > 0 {
			if prev, ok := e.adblockSyncedFP.Load().(string); ok && prev == effectiveKey {
				e.adblockOKCount.Store(int32(successCount))
				e.adblockLastSync.Store(time.Now())
				e.adblockLastSyncOK.Store(true)
				logjson.Info("adblock trie unchanged; skipping rebuild publish", map[string]any{
					"domains":    currentCount,
					"sources_ok": successCount,
				})
				return
			}
		}
		e.adblockTrie.Store(newTrie)
		e.adblockOKCount.Store(int32(successCount))
		e.adblockLastSync.Store(time.Now())
		e.adblockLastSyncOK.Store(true)

		e.saveAdblockCache(newTrie)
		e.saveAdblockMeta(metaPath, nextMeta)
		e.adblockSyncedFP.Store(effectiveKey)

		logjson.Info("adblock trie synchronized", map[string]any{
			"domains":              newTrie.Count(),
			"sources_ok":           successCount,
			"sources_network":      networkCount,
			"sources_cached_reuse": cachedCount,
		})
	} else {
		e.adblockOKCount.Store(int32(successCount))
		e.adblockLastSync.Store(time.Now())
		if currentCount == 0 {
			if e.loadAdblockCache(newTrie) {
				e.adblockTrie.Store(newTrie)
				e.adblockLastSyncOK.Store(true)
				logjson.Info("adblock trie loaded from cache", map[string]any{"domains": newTrie.Count()})
			} else {
				e.adblockLastSyncOK.Store(false)
				logjson.Warn("adblock synchronization failed entirely", nil)
			}
		} else {
			e.adblockLastSyncOK.Store(false)
			logjson.Warn("adblock network sync failed, retaining existing rules", map[string]any{"domains": currentCount})
		}
	}
}

// currentAdblockConfigKey identifies the configuration a trie was built
// under: source list, match mode, per-source policies and exceptions
// revision. It deliberately excludes source content (see effectiveKey in
// syncAdblockLists); the warm-start cache check compares against this key.
func (e *AdblockEngine) currentAdblockConfigKey(sourceList []string) string {
	matchMode := ""
	if v := e.adblockMatchMode.Load(); v != nil {
		matchMode, _ = v.(string)
	}
	exceptionsRevision := ""
	if snap := e.adblockExceptions.Load(); snap != nil {
		exceptionsRevision = snap.revision
	}
	return strings.Join(sourceList, "\n") + "|" + matchMode + "|" +
		e.currentAdblockSourcePoliciesFingerprint() + "|" + exceptionsRevision
}

func (e *AdblockEngine) currentAdblockSourceList() []string {
	return splitAdblockSources(config.String("SAFE_ZONE_ADBLOCK_SOURCES", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"))
}

func hashAdblockSourceCacheFile(path string) string {
	f, err := os.Open(path) // #nosec G304 -- path is constructed safely internally
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (e *AdblockEngine) saveAdblockCache(trie *domaintrie.Trie) {
	if err := e.ensureAdblockDataRoot(); err != nil {
		logjson.Warn("failed to create adblock data root", map[string]any{"error": err.Error()})
		return
	}
	finalPath := e.adblockCachePath()
	f, tmpPath, err := createReplaceTempFile(finalPath)
	if err != nil {
		logjson.Warn("failed to create adblock cache temp file", map[string]any{"error": err.Error()})
		return
	}
	_, err = trie.WriteToV2(f)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		logjson.Warn("failed to write adblock cache temp file", map[string]any{"error": err.Error()})
		return
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		logjson.Warn("failed to sync adblock cache temp file", map[string]any{"error": err.Error()})
		return
	}
	_ = f.Close()
	if err := replaceFile(tmpPath, finalPath); err != nil {
		logjson.Warn("failed to rename adblock cache temp file", map[string]any{"error": err.Error()})
		_ = os.Remove(tmpPath)
		return
	}
	// Record the configuration this trie was built under so a warm start
	// can reject a cache built with a different match mode / source
	// policies instead of enforcing stale semantics for up to 12h. A
	// missing or torn sidecar is safe: the loader treats it as mismatch
	// and falls back to a full sync.
	buildKey := e.currentAdblockConfigKey(e.currentAdblockSourceList())
	if err := os.WriteFile(finalPath+".buildkey", []byte(buildKey), 0o600); err != nil {
		logjson.Warn("failed to write adblock cache build key", map[string]any{"error": err.Error()})
	}
}

func (e *AdblockEngine) loadAdblockCache(trie *domaintrie.Trie) bool {
	f, err := os.Open(e.adblockCachePath())
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	// parseAdblockCache detects the v2 header; a legacy domains-only file
	// reloads with suffix/unknown/block/legacy-cache semantics so a degraded
	// network sync can never silently flip match behavior.
	return e.parseAdblockCache(f, trie)
}
