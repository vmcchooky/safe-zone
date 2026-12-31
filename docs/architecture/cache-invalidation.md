# Cross-process cache invalidation

Safe Zone runs two long-lived Go services (`core-api`, `dns-resolver`) plus the
opt-in `feed-syncd` daemon against **one shared SQLite file and one shared
Redis**. Both Go services construct a full `risk.Service`
(`cmd/core-api/main.go`, `cmd/dns-resolver/main.go`), so every cache below
exists once **per process**. This document is the contract for how a change
written by one process reaches the others, and the worst-case staleness an
operator should expect from each layer.

Audited 2026-10-29 against `main`; the audit's findings and their resolution
are recorded at the bottom.

## Invalidation mechanisms

| Mechanism | Where used | Worst-case staleness |
|---|---|---|
| Redis pub/sub (`safe-zone:config:analysis:updated`) | analysis config, whitelist, client mappings, policy snapshot | immediate (bounded by the poll fallback below when Redis is down) |
| Revision epoch, read live per request | analysis result cache (feed + brand revisions from Redis, config + model revisions in-process); brand and policy revisions are durable SQLite sequences (`brands_revision`, `policy_revision`) mirrored into the epoch keys | 0 (a write bumps the revision before the next read) |
| Poll fallback (30s reconciler tick) | analysis config, whitelist, client mappings — works with Redis disabled | ≤ 30s (`SAFE_ZONE_CONFIG_RELOAD_POLL_SECONDS`) |
| Policy/brand snapshot poll (10s tick) | policy snapshot and brand list in non-writer processes — revision compare against the shared store, works with Redis disabled | ≤ 10s |
| Adblock config poll (30s tick) | adblock enabled flag, match mode, per-source policies, content-exception file | ≤ 30s + trie rebuild duration |
| TTL only | analysis cache entries, brand list inside its verification window, OSINT evidence, WHOIS cache, recent list | the entry's TTL (table below) |
| Restart only | ML bundle, ML mode/canary, URL-ML ops baseline | by design; cache entries stay coherent because the model revision participates in the epoch check |

Pub/sub is an optimization, never a correctness requirement: every pub/sub
event is gated by a durable revision, and the 30s reconciler
(`internal/risk/config_reload.go`) delivers the same change from the shared
store alone. Tests pin this in `internal/risk/config_reload_test.go`
(`TestReconcilerConvergesWithoutRedis`,
`TestPubSubReloadEventsApplyAndDeduplicate`).

## Inventory

| # | Cache / derived state | Storage | Writer(s) | Invalidation | Worst-case staleness |
|---|---|---|---|---|---|
| 1 | DNS upstream response cache (`internal/dns/resolver/cache.go`) | in-process LRU, ≤4096 entries | every upstream answer | TTL (capped 300s) + LRU; serve-stale extends to TTL+1h at TTL 30s during upstream outage; policy/overrides/whitelist are re-evaluated on **every** hit, so a hit never bypasses a policy change | ≤300s fresh; ≤1h stale under outage |
| 2 | DoH upstream health pool (`internal/dns/doh/upstream.go`) | in-process | traffic + probe loop | active probe every 30s | ≤30s |
| 3 | Analysis result cache (`internal/risk/analysis_pipeline.go`) | Redis JSON per domain | `analyze()`, enrichment worker (CAS), OSINT rewrite | revision epoch checked on every read: `analysis_revision` (algorithm, const), `config_revision` (in-process), `model_revision` (in-process), `feed_revision` + `brand_revision` (read live from Redis, fail-closed on read error; `brand_revision` carries the durable `brands_revision` sequence); agent promotions additionally delete the entry | ≤ entry TTL (3h/1h/6h by verdict) after a revision bump; immediate for agent promote/override |
| 4 | Analysis config (`internal/risk/config_reload.go`) | SQLite `system_config:analysis_config` + in-process | `PUT /v1/config/analysis` (core-api) | pub/sub + revision compare + 30s poll | ≤30s (restart-only if poll=0 **and** Redis down at write time — keep poll enabled) |
| 5 | Whitelist RAM index (`internal/risk/whitelist.go`) | SQLite `whitelist_domains` + `whitelist_revision`; RAM Bloom+exact index | API restore (publishes), agent auto-update task (poll-only), file import at startup | pub/sub + revision compare + 30s poll; the revision, rows and row digest are read in one read transaction, so a load that races a replace retries next tick; failed rebuild keeps the old index and retries next tick | ≤30s |
| 6 | Client-mappings CIDR index (`internal/store/groups.go`) | SQLite `client_mappings` + `client_mappings_revision`; per-handle RAM cache | mapping/group CRUD (core-api) | pub/sub + revision compare + 30s poll (per store handle); revision, rows and digest read in one read transaction | ≤30s |
| 7 | Brand list (`internal/store/brand.go`) | SQLite `trusted_brands` + `brands_revision`; in-process snapshot + Redis copy tagged with the revision | brand CRUD (core-api) | writer commits the `brands_revision` bump in the write transaction, then invalidates locally + Redis; non-writers compare the durable revision on a 10s tick and reload on change (Redis copies are only served when their revision matches); analysis-cache entries stay coherent via the `brand_revision` epoch | ≤10s in non-writer processes (was TTL-only 300s); immediate in the writer |
| 8 | Threat feed generations (`internal/feed/generation.go`) | Redis ZSET `feed:gen:<n>` behind `feed:current` / `feed:previous`; legacy `feed` key only when no pointer exists | feed-syncd daemon / `feed-sync` / agent tasks | match path resolves the pointer and scores candidates in one Redis script; replace flips the pointer and bumps `feed_revision`; additive/OSINT mutate the active generation in place | 0 for coherence; feed data freshness = sync interval (24h default) |
| 9 | OSINT evidence cache (`internal/osint/osint.go`) | Redis + SQLite mirror (`osint_evidence` + `osint_reports` meta) | lookup on demand | TTL, keyspace scoped by source-config fingerprint (revision v4 after the partial-label/publication-date fields); report carries `partial`/`sources_*` labels and evidence carries shadow-only `published_at`, both preserved through the SQLite fallback; `/v1/status` `osint` publishes shadow counters | ≤6h |
| 10 | WHOIS cache (`internal/whois/lookup.go`) | SQLite table | lookup on demand | TTL only; the query domain is canonicalized (`NormalizeDomain`, cache key in A-label form) and the TCP dial is netguard-checked, so a server hostname resolving into non-routable space fails open uncached | ≤7 days |
| 11 | Adblock rule trie (`internal/risk/adblock_engine.go`) | in-process RAM trie + warm-start files under `data/` | source sync (12h ticker), operator actions | 12h rebuild ticker; resync request on operator changes; **match-mode changes in another process now rescope within 30s** (see findings) | ≤12h for source content; ≤30s for operator switches |
| 12-15 | Adblock enabled flag / match mode value / per-source policies / content exceptions | in-process atomics; source of truth in `system_config` or the exceptions file | operator writes; out-of-band file edit | 30s config poll (`runAdblockConfigSync`); policies additionally fingerprint-compared and resynced on change | ≤30s each |
| 16 | Telemetry recent ring (`internal/risk/telemetry_engine.go`) | Redis list | write-through on every analysis | write-through, TTL 24h | 0 |
| 17 | ML bundle + URL-ML baseline (`internal/analysis/ml_classifier.go`) | in-process, loaded once | deployment (bundle swap + restart) | restart-only by design; `model_revision` participates in the analysis-cache epoch | n/a |
| 18 | URL-ML feedback store (`internal/risk/url_feedback_durable.go`) | SQLite or memory | feedback API | retention prune every 10min | n/a (operational data) |
| 19-20 | Enrichment queue, rate-limit buckets | in-process | internal / traffic | drained at shutdown / idle-key eviction | n/a (process-local) |
| 21 | Overrides, group overrides, client groups, guest access, other `system_config` | SQLite | API writes | read through on every request (DB path) | 0 |
| 22 | Policy snapshot (`internal/risk/policy_snapshot.go`) | SQLite groups/mappings/overrides + `policy_revision`; in-process snapshot via `atomic.Pointer` | group/mapping/override CRUD, proposal review, false-positive review (core-api) — every policy write commits the revision bump in its own transaction | writer refreshes + publishes; peers refresh on the pub/sub event and on the 10s tick; revision, rows and digest are read in one read transaction; `/v1/status` publishes the revision + checksum so a split state is visible | ≤10s in non-writer processes; immediate in the writer |

## Audit findings (2026-10-29)

**Fixed in the same change as this document:**

- **Match-mode rescope crossed processes through the 12h rebuild ticker.**
  `refreshAdblockMatchMode` picked up a persisted `adblock_match_mode` change
  within 30s but never requested a trie rebuild, and rule scope
  (suffix vs exact) is decided at rebuild time — so a mode flip applied from
  the dashboard left the *other* process enforcing the old scope for up to
  12 hours. The refresh now compares the mode and requests a resync on change
  (`TestMatchModePollTriggersResync` pins the contract). Residual: a process
  that starts between the write and its first 30s tick briefly builds its
  startup trie from the environment default; the first tick rescopes it.

**Accepted and bounded (no change required):**

- **Agent-driven whitelist import relies on the 30s poll** instead of
  publishing a reload event
  (`internal/agent/whitelist_update.go`). Bounded at 30s; a publish would be
  a nice-to-have, not a correctness fix.
- **`SAFE_ZONE_CONFIG_RELOAD_POLL_SECONDS=0` with Redis down at write time**
  makes analysis config, whitelist and client-mapping changes restart-only.
  The default (30s) is safe; operators who disable polling accept the
  documented trade-off.
- **Whitelist reload with SQLite disabled is restart-only** (the startup
  file-loaded index never refreshes). SQLite is a deployment requirement for
  multi-process staleness bounds; single-process deployments are unaffected.

**Changed by Wave 5 (2026-12, propagation correctness):**

- **Brand list in the non-writer process was TTL-only (300s).** Brand writes
  now bump a durable `brands_revision` inside the write transaction, the
  snapshot is tagged with it, Redis copies are only served on a revision
  match, and the 10s policy-snapshot tick reconciles the brand list too —
  the non-writer bound drops from 300s to one tick. The analysis-cache
  `brand_revision` epoch now carries that sequence instead of a wall-clock
  timestamp. (`TestBrandSnapshotConvergesAcrossHandlesOnReconcile`,
  `TestBrandReconcilerAppliesCrossProcessBrandWrites` pin the contract.)
- **Policy, whitelist and CIDR snapshots were assembled from separate reads.**
  A write committing between the reads could pair new rows with an old
  revision, or an old snapshot with a new revision, and the poll would then
  suppress the reload. Each loader now reads the revision and the rows in
  one read transaction and records a row digest; the policy reload event
  carries the durable sequence instead of a fabricated `UnixNano` value,
  and `/v1/status` publishes policy-snapshot revision + checksum and the
  whitelist checksum so a split state between core-api and dns-resolver is
  observable.
- **Schema safety.** The store stamps `PRAGMA user_version` and refuses to
  open a database written by a newer binary before running migrations
  (`ErrSchemaNewer`); the default-group seed is a single atomic
  `INSERT … ON CONFLICT DO NOTHING`.

**Changed by Wave 7A (shadow phase, 2026-12):**

- **Enrichment failures were indistinguishable from zero-score answers.**
  TLS and WHOIS probes now report a tri-state status (`ok`/`timeout`/
  `unavailable`), each enriched entry records the `enrichment_completeness`
  bitmask of signals that answered definitively, and `/v1/status`
  `decision_pipeline` counts incomplete runs, per-signal timeouts/
  unavailability and `enrichment_would_retry_total` (incomplete entries that
  would be re-checked on the next cache hit). The re-check itself is opt-in
  (`SAFE_ZONE_ENRICH_RETRY_INCOMPLETE`, default false): when enabled, an
  incomplete run leaves `enriched_at` unstamped, so a cache hit sees
  `cachedEntryNeedsEnrichment` and re-enqueues the job from the stored
  pre-enrichment base (`enrichment_base`) instead of waiting for the entry
  TTL; the retry stops after `maxEnrichmentAttempts` (3) so a permanently
  unavailable signal cannot re-trigger probes on every hit. The counters are
  the evidence gate for turning that on.

**Changed by Wave 7C (OSINT shadow phase, 2026-12):**

- **Partial OSINT reports had no label.** A source fetch failure was only
  logged and the report was cached/labelled like a complete check whenever at
  least one source succeeded. `Report` now carries `partial`,
  `sources_total` and `sources_failed`; the SQLite fallback keeps them in
  `osint_reports`, and `/v1/status` `osint` counts partial reports and failed
  sources. Caching and blocking behaviour are unchanged.
- **Publication dates were not recorded.** A shadow-only parser
  (`internal/osint/published.go`) extracts a publication date from JSON-LD /
  meta / `<time>` metadata into `Evidence.published_at` (persisted in
  `osint_evidence.published_at`) without affecting confidence or blocking.
  Shadow counters (`published_at_parsed_total`, `published_at_missing_total`,
  age buckets) are the evidence gate before any enforcement is approved.
  `schemaVersion` is now 2 and `cacheRevision` v4.

**Follow-ups (tracked, not yet fixed):**

- A failed per-domain analysis-cache delete during an agent promotion leaves
  the feed entry live while a stale cached verdict can shadow it until the
  entry TTL (mitigated: the OSINT cycle bumps `feed_revision`, which
  invalidates entries older than the bump).
  `internal/agent/osint.go` (`promote`), `internal/agent/audit.go`.
- Both Go processes run the adblock sync and write the same warm-start files
  under `SAFE_ZONE_FEED_FILE_ROOT` (last-writer-wins). Harmless today because
  the files are warm-start fallbacks only; if they ever become a source of
  truth, give one process ownership.

## Testing the contract

```sh
# Poll-fallback convergence, pub/sub delivery + dedupe, match-mode rescope:
go test ./internal/risk/ -run 'TestReconcilerConvergesWithoutRedis|TestPubSubReloadEventsApplyAndDeduplicate|TestMatchModePollTriggersResync' -count=1

# Cross-process brand convergence, durable policy/whitelist revisions:
go test ./internal/store/ -run 'TestBrandSnapshotConvergesAcrossHandlesOnReconcile|TestPolicyRevisionBumpsOnEveryPolicyWrite|TestLoadWhitelistStatePairsRevisionRowsAndChecksum' -count=1
go test ./internal/risk/ -run 'TestBrandReconcilerAppliesCrossProcessBrandWrites|TestPolicySnapshotRevisionTracksDurableSequence' -count=1

# Response-cache semantics (TTL cap, LRU bound, serve-stale):
go test ./internal/dns/resolver/ -count=1

# Cross-surface replay (core /v1/analyze vs resolver /v1/policy + DoH) and
# snapshot-shape parity for /readyz, /v1/version, /v1/policy:
go test ./internal/crossreplay/ ./internal/openapi/ -count=1
```
