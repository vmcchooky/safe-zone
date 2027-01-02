# Changelog

Notable changes to Safe Zone. Dates are UTC. Entries land here when their
PR merges to `main`, oldest batch first.

## [Unreleased]

### Changed
- OSINT fetches now ignore ambient `HTTP_PROXY` unless
  `SAFE_ZONE_OUTBOUND_PROXY` is opted in, matching the other guarded clients.
- Guest cookies are bound to a credential epoch, so rotating the guest
  password invalidates outstanding guest sessions.
- UI-less `GET /` now requires the admin role, matching `/v1/status`.
- Compose trusted proxies default to the Compose network `172.18.0.0/16`
  instead of the whole Docker pool `172.16.0.0/12`.
- `/v1/cache/flush` also drops process-local OSINT reports and the SQLite
  WHOIS cache. Block-page query values are length-capped, and Slack alerts
  escape interpolated fields.
- OSINT sensitive-term matching now includes Vietnamese banking and public
  service spellings on the decoded IDN.
- A phishing keyword on a high-risk TLD now leaves the SAFE band, so names
  such as `vcb-direct-login.xyz` score SUSPICIOUS instead of SAFE 25.
- Mixed-script scoring and OSINT sensitive-term matching now run on the
  decoded Unicode form of an IDN, so a mixed-script A-label is no longer
  invisible to those checks. Benign Vietnamese IDNs stay single-script Latin.
- WHOIS registrable-domain extraction now uses the ICANN Public Suffix List,
  so names such as `example.ne.jp` resolve to the registry apex. PRIVATE
  suffixes such as `github.io` stay at the ICANN boundary.
- `/v1/cache/flush` now reloads the whitelist and deletes analysis and OSINT
  evidence cache keys. The response reports how many keys were removed.
- `/v1/status` `decision_pipeline` now reports `sqlite_busy_total` so lock
  contention can be measured before any SQLite read-connection split.
- DNS cache keys now carry a version and the upstream-pool generation, and
  the cache evicts by total packed bytes as well as entry count. A failover
  drops answers from the previous resolver. Verdicts are unchanged.
- Concurrent DNS cache misses for the same question now share one upstream
  lookup. Each waiter still re-runs policy and CNAME uncloaking on the shared
  answer. Verdicts are unchanged.
- Background OSINT audit now uses each candidate's stored verdict and score.
  Suspicious domains without a sensitive keyword are no longer skipped.
- Gaming category matching now uses whole DNS tokens, so substrings such as
  `notgamingrelated.com` are no longer classified as gaming and blocked by
  category policy.
- Lexical scoring no longer treats punycode A-labels as DGA input, counts
  hyphens on the decoded Unicode name, and matches keywords on that decoded
  form. Benign Vietnamese IDNs such as
  `nhà-hàng-phở-hà-nội-quận-1.vn` are no longer blocked as MALICIOUS solely
  because of punycode encoding. Homoglyph brand detection is unchanged.
- `/v1/analyze?include_evidence=1` now returns OSINT evidence only for admin callers.
  Guest and anonymous lookups still receive the verdict, without the evidence array.
- OSINT `ShouldLookup` no longer treats a SAFE punycode-only score of 35 as enough
  to start an outbound lookup.
- URL shadow guard tests now allow a 1s Redis timeout so CI race load does not
  fail-open the trusted-host hold and trip the pinned false-positive ceiling.
- dns-resolver `GET /` now requires the admin bearer key, matching `/metrics`.
  The snapshot exposes upstream, whitelist, feed, and pipeline state. Public
  liveness remains on `/healthz` and `/readyz`. Local/test stacks reuse the
  generated core-api admin key from `/app/tmp/local_admin_secrets.txt`.
- Guest dashboard sessions can open only the link-lookup Analysis page.
  Telemetry, endpoints, overrides, reports, system, and settings redirect to
  analysis. Guest cookies cannot force OSINT, fetch raw inspection, or read
  operator APIs; those requests return 403.
- Threat-feed generations (Wave 8A): replace publishes an immutable
  `feed:<gen>` ZSET and flips `feed:current` atomically, retaining the
  previous generation for rollback. Additive sync and OSINT promotion still
  mutate the active generation in place through the resolved pointer, never a
  retired generation. Match reads resolve the pointer and score candidates in
  one Redis script. Verdicts, scoring, and admission are unchanged.
- Feed sync now records a SHA-256 checksum of each source body and a
  shadow-only replace drop-floor flag when the next valid set falls below
  half of the current live members. Replace still publishes; admission and
  verdicts are unchanged. Filter admission remains NO-GO (ADR 0008).

- Mobile UI polish — compact phone header, safe-area padding, touch dock that
  stays visible on touch devices, 16px inputs to avoid iOS zoom, responsive
  card heights/padding, horizontally scrollable tables on telemetry, endpoints,
  overrides, snapshots and raw inspection, wrapping action rows/pagination,
  touch-visible row actions, and mobile-safe toast/modal placement.
- Mobile UI refinement — settings no longer overflow on phones, the guest
  notice popover stays on-screen and clears the page heading, policy-group and
  report dialogs keep viewport margins, row actions stay pinned on narrow
  tables, reports render as mobile cards, telemetry stats use a 2-column phone
  grid, tap targets meet touch sizing, and verbose labels/copy are trimmed on
  small screens.

- OSINT partial-source label + publication-date shadow prototype (Wave 7C) —
  no verdict or scoring change: `Report` now carries `partial`, `sources_total`
  and `sources_failed` (partial = at least one configured source failed or was
  skipped, including the timeout-interrupted path); the labels are preserved
  through the OSINT cache and the SQLite fallback (`osint_reports` table, and
  `/v1/osint/evidence` returns them from either path). Source pages are
  scanned for a publication date (`internal/osint/published.go`): JSON-LD
  `datePublished`, `<meta property="article:published_time">`, `<meta
  itemprop="datePublished">`, common `name` variants and `<time datetime>`,
  with RFC3339/ISO, timestamp and `dd/mm/yyyy` formats; the parsed date is
  recorded on `Evidence.published_at` and persisted in
  `osint_evidence.published_at`, but is shadow-only and never affects
  confidence, blocking or promotion. `/v1/status` `osint` publishes shadow
  counters (`lookups_total`, `partial_reports_total`, `sources_failed_total`,
  `evidence_total`, `published_at_parsed_total`, `published_at_missing_total`,
  and `published_at_older_30d/90d/365d_total`) as the evidence gate before any
  enforcement is approved. `schemaVersion` bumps 1 → 2 (additive
  `published_at` column migration; older binaries refuse the newer database
  as designed) and `cacheRevision` bumps v3 → v4 so cached reports without the
  new labels/date are refetched once (pre-v4 SQLite fallback rows keep serving
  with empty `published_at` until their expiry, at most the 6h cache TTL).
- Enrichment probe tri-state + shadow measurement (Wave 7A, shadow phase) —
  no default verdict change: TLS and WHOIS probes now carry a tri-state
  `status` (omitted for an `ok` definitive answer — data found or not —
  `timeout`, or `unavailable`) instead of collapsing every failure into a
  zero score, and every enriched cache entry records
  `enrichment_completeness`, a bitmask of the signals that produced
  definitive answers (DNS/TLS/WHOIS; NXDOMAIN and NODATA count as definitive
  for DNS). `/v1/status` `decision_pipeline` publishes shadow counters:
  `enrichment_runs_total`, `enrichment_complete_total`,
  `enrichment_incomplete_total` (+ rate), per-signal timeout/unavailable
  counts, and `enrichment_would_retry_total` — incomplete runs whose
  enriched verdict is still inside the enrichment band, i.e. the entries
  that would be re-checked on the next cache hit. The behaviour change is
  opt-in: `SAFE_ZONE_ENRICH_RETRY_INCOMPLETE=true` withholds `enriched_at`
  when a probe timed out or was unavailable so the next cache hit
  re-enqueues enrichment (fault-injection test pins the re-check). A retry
  starts from the stored pre-enrichment base (`enrichment_base`), so partial
  enrichment is never applied twice; it stops after three attempts
  (`enrichment_attempts`) so a permanently unavailable signal cannot
  re-trigger probes until the entry TTL. The default stays false, so
  production keeps stamping `enriched_at` while the counters measure how
  large the affected share is before enforcement is approved.
  `signal_schema_version` bumps 1 → 2 so the schema-hit metric shows v1
  entries draining.
- WHOIS lookup hardening (Wave 7B security slice), verdicts unchanged on the
  eval corpora: WHOIS TCP dials now go through netguard's address check
  (resolve, refuse loopback/private/link-local/CGNAT/reserved answers, then
  dial the validated IP) instead of a plain dialer, so a registry hostname
  rebound to an internal address can no longer reach port 43 of an internal
  host. The looked-up domain is canonicalized with `NormalizeDomain` at the
  boundary — internationalized names are queried as A-labels instead of raw
  Unicode bytes that match nothing server-side — and a query containing
  CR/LF is rejected before dialing, closing a second-query smuggling hole
  on the line-oriented WHOIS protocol. Behaviour diffs, all fail-open:
  domains whose WHOIS server now resolves into blocked space lose the WHOIS
  contribution (same zero result as a network error today); IDN domains on
  supported TLDs may now return real WHOIS data (age/privacy score
  contributions can appear in enrichment evaluations); IDN cache keys move
  to the A-label form. The 12-suffix registered-domain heuristic is
  unchanged (PSL replacement remains a separate sub-wave). The agent audit
  path is also WHOIS-sensitive (`agentScore` counts the WHOIS score at full
  weight): a blocked WHOIS server can only lower that score (a missed
  proposal, the safe direction; auto-enforce remains opt-in).
- Cross-surface contract (Wave 9.1), no verdict or threshold changes: a new
  replay suite (`internal/crossreplay`) runs one frozen corpus through the
  real HTTP surfaces of both binaries — core-api `GET /v1/analyze`,
  dns-resolver `GET /v1/policy` and `GET /dns-query` — over two services
  sharing one SQLite file, and pins that the analyze verdict, the policy
  verdict/action and the DoH wire answer (forwarded vs sinkholed) agree,
  including after an operator block written through core-api's admin HTTP
  surface. The OpenAPI parity test now also pins the snapshot shapes of
  `/readyz`, `/v1/version` and `/v1/policy`: their responses reference
  schemas (`ReadinessReport`, `VersionInfo`, `PolicyResponse` +
  `Assessment`/`FeedScope`, including the nested policy `result`) whose
  properties and required fields must equal the serialized structs' JSON
  fields and `omitempty` tags, so a field added to a wire struct without
  updating the spec fails CI. The `/readyz` 503 response now documents the readiness
  payload it actually returns instead of the generic error envelope, and
  `PolicyResponse` gained the `decision_id` and `assessment` fields the
  resolver has always emitted.
- Propagation correctness (Wave 5), no verdict or threshold changes: brand
  writes now bump a durable `brands_revision` inside the write transaction,
  the in-process snapshot and the Redis copy are tagged with it, a Redis
  copy is only served on a revision match, and the 10s snapshot tick
  reconciles the brand list in non-writer processes — the stale window for
  brand data drops from the 300s TTL to one tick, and the analysis-cache
  `brand_revision` epoch carries the sequence instead of a wall-clock
  timestamp. The policy, whitelist and CIDR snapshot loaders read the
  revision and the rows in one read transaction and record a row digest, so
  a load can no longer pair rows with a foreign revision and then suppress
  the next reload; the policy-snapshot reload event carries the durable
  sequence instead of a fabricated `UnixNano` value; `/v1/status` publishes
  the policy-snapshot revision + checksum and the whitelist checksum so a
  split state between core-api and dns-resolver is observable. Every policy
  writer (groups, mappings, overrides, proposal review, false-positive
  review) commits its revision bump in its own transaction. Verdicts are
  unchanged; this closes the window where a decision could briefly run on
  the pre-write policy state.
- The store stamps `PRAGMA user_version` and refuses to open a database
  written by a newer binary before running any migration (`ErrSchemaNewer`),
  and the default-policy-group seed is a single atomic
  `INSERT … ON CONFLICT DO NOTHING` instead of a check-then-insert.
- The toolchain used by CI now matches the one release images already used:
  Go 1.27.4 (`mise.toml`, `go.mod`, `Dockerfile`) and Node 26 (`mise.toml`,
  `security.yml`, `Dockerfile`). CI had been running Go 1.26.11 and Node 24
  while the `Dockerfile` built release images with 1.27.4 and 26, so the gates
  did not exercise the compiler and runtime that ship. `golangci-lint` moves
  to 2.15.0 because 2.12.2 is built with Go 1.26 and refuses a module that
  targets a newer Go. `gosec` moves to 2.30.0, and both security scanners now
  run through `go run pkg@version` instead of being installed by mise: 2.28.0's
  `go/packages` cannot decode Go 1.27 export data, and a cached `go:`-installed
  binary was compiled by the runner's older system Go even when mise had
  already installed 1.27.4. The mise cache key now includes `mise.toml`, so a
  tool change starts from a fresh install.

### Security
- Corpus-v3 follow-up fixes (measured on the 120-case pattern-expanded
  corpus, FP-guard unchanged): strongly DGA-suspected labels (high
  entropy with wildly irregular bigrams) now floor to the SUSPICIOUS
  band instead of resting at the flat entropy score of 35 — all 10
  constructed DGA cases now flag at SUSPICIOUS or above; multiple
  phishing keywords embedded mid-token (`xsecurexloginxverify`) now
  count, while a single infix substring stays free; punycode encoding
  hyphens (the `xn--` prefix and delimiter) no longer count toward
  the hyphen threshold and long-domain length is measured on the
  decoded name, so legitimate IDNs (`münchen.de`,
  `café-paris-bistro.fr`) score SAFE; short-brand glued matching now
  requires a service-token remainder (pay/login/bank/...), so
  ordinary words ending or starting with a short brand token
  (`pineapple.com`, `momoshop.vn`) stay clean while `momopay` /
  `bidvpay` detection is unchanged. On corpus v3 every safe-labeled
  case now reads SAFE, 45/46 malicious cases flag at SUSPICIOUS or
  above (the one full miss is the bank-abbreviation construction),
  and corpus v2 recall is unchanged at 0.8333.
- Algorithm audit, remaining P2 items: digit-ratio and Shannon entropy
  now use rune denominators (multibyte digits/labels no longer skew
  both scorers), digit ratio is scoped to the registrable main label,
  malformed punycode A-labels are rejected by normalization instead of
  earning a flat punycode score, the protected `dichvucong` floor
  matches on the homoglyph skeleton and at subdomain placement, and
  the suspicious-TLD bonus covers the modern cheap TLDs (`.click`,
  `.shop`, `.online`, …) — corpus v2 recall reaches 0.8333 at FPR
  0.0000 with one pre-existing label-gap left. OSINT evidence cache
  keys now scope the role-classifier regime, the private-source
  allowance and fetch bounds (revision v3), concurrent OSINT lookups
  and AI refinements coalesce into one fetch/provider call per domain,
  the Gemini key sync no longer holds its mutex across the DB read,
  OSINT promotion bumps the feed revision from feed writes rather
  than counted promotions (with retries and an error return), and
  telemetry write sampling exempts non-SAFE verdicts at both layers
  so suspicious findings cannot be sampled away before audit.
- Algorithm audit (semantics fixes, each with a characterization test):
  `NormalizeDomain` canonicalizes internationalized names to punycode
  A-labels, so the Unicode and punycode spellings of one name are a
  single identity to the feed, whitelist, overrides, brand records and
  every cache key (previously a Unicode feed entry or whitelist row
  silently missed punycode wire queries). The brand matcher now takes
  the strongest evidence across brands instead of the first hit in seed
  order, glued short-brand compositions (`momopay.com`, `bidvpay.com`)
  are detected, and the entropy-DGA check no longer switches off when
  the label contains a hyphen or a phishing keyword (two corpus-v2
  phishing cases move from label-gap SUSPICIOUS to MALICIOUS; recall
  0.3333 → 0.6667 at FPR 0.0000, FP-guard unchanged). Threat-feed
  admission refuses wildcard-PSL namespace roots
  (`compute-1.amazonaws.com`) whose tenants would otherwise inherit a
  host block, and the runtime matcher stops its parent walk at the
  registrable domain so a broad member already in Redis cannot
  mass-block a namespace. In `Policy`, a whitelist hit no longer
  bypasses group enforcement: category/strict group policy blocks even
  whitelisted domains, while the whitelist still wins over adblock and
  over the bare verdict for clients whose group does not act.
- Algorithm audit (correctness fixes, no verdict-semantics changes):
  the policy snapshot now sorts CIDR mappings longest-prefix-first like
  the DB cache, so a broad mapping no longer shadows a narrower one;
  group, mapping and agent-proposal handlers refresh the snapshot
  synchronously after writes (and the agent auto-enforce path hooks the
  same refresh), with refresh failures and the last successful load
  published in `decision_pipeline`; OSINT lookups finalize `ShouldBlock`
  before caching a timeout-truncated partial report and no longer cache
  all-sources-failed results for the full TTL; re-enabling adblock
  requests a trie rebuild in both the writer and peer processes; the
  adblock publish-skip fingerprint now includes source content hashes
  so a second process cannot stay on a stale trie after a peer updates
  the shared cache, and the warm-start trie cache is rejected when it
  was built under a different match mode/source policies; threat-feed
  replace sync swaps the generation and bumps its revision atomically,
  and cleanup-only syncs bump the revision when they delete expired
  members.
- The Go toolchain moves to 1.27.5 across `mise.toml`, `go.mod`, the
  `Dockerfile`, and the documented prerequisite, and `golang.org/x/net`
  moves to v0.64.0 (with `x/crypto` v0.60.0). `govulncheck` flagged five
  standard-library vulnerabilities fixed in Go 1.27.5 and `x/net`
  findings fixed in v0.64.0. The root npm audit likewise picks up the
  patched `ws` (GHSA-37g9-w4hg-h9qr) via `npm audit fix`.
- The Go toolchain moves to 1.26.11 across `mise.toml`, `go.mod`, the
  `Dockerfile`, and the documented prerequisite. `govulncheck` flagged
  GO-2026-6859 (HTTP/1 server crash from a `MaxBytesReader` header race in
  `net/http`), fixed in Go 1.26.11. The release preflight fails on the
  vulnerable toolchain, so this is a release-gate fix, not a routine bump.
- Serve-stale DNS answers are re-checked through CNAME uncloaking before they
  are returned. The upstream-down path used to return the cached message
  directly, so a CNAME target that became blocked after the answer was cached
  stayed reachable for the whole stale window. Stale answers now follow the
  same policy path as fresh cache hits, and they are not re-stored with the
  short stale TTL.
- The ML test and training environment no longer pins three published
  vulnerabilities: `pyarrow` 19.0.0 (use-after-free when reading an IPC file,
  patched in 23.0.1), `lightgbm` 4.5.0 (remote code execution, patched in
  4.6.0) and `pytest` 8.3.4 (temporary-directory handling, patched in 9.0.3).
  Dependabot now watches `ml/pyproject.toml` through the pip ecosystem, so the
  next advisory produces a patch PR instead of an alert nobody owns.

### Performance
- Whitelist suffix matching walks the domain string instead of splitting and
  rejoining it for every label. The old path allocated twice per lookup even
  when the Bloom filter rejected the domain; the benchmark drops from roughly
  1.2µs and 4 allocations to 0.8µs and 2 allocations.
- Metric counters are per-key atomics instead of one registry mutex. The DNS
  hot path increments several counters per query, so every resolver goroutine
  used to serialize behind the same lock; `Counter(name)` also lets status
  handlers read one value without copying the whole registry.
- A cache hit builds the response key twice instead of four times: `Lookup`
  combines the cacheability decision with the fetch, and
  `BeginRefreshIfDue` combines the refresh-eligibility check with the
  single-flight claim under one lock.
- The lexical hot path no longer converts strings to runes for brands that
  are plain ASCII, and capped edit distances skip the DP entirely when the
  length gap alone exceeds the cap. Skeleton conversion returns its input
  unchanged when nothing maps, `NormalizeDomain` has an allocation-free
  fast path for already-canonical ASCII input, keywords are tokenized once
  per domain instead of per keyword, and loop-invariant label work is
  hoisted out of the per-brand spoof loop (42 brands). Locally,
  `BenchmarkAnalyzeSuspiciousDomain` drops from ~360µs/396 allocs to
  ~62µs/24 allocs and the no-Redis service benchmark from ~313µs/512 allocs
  to ~80µs/125 allocs. Early-exit IDNA conversions in the trie and brand
  checks are identity fast paths for ASCII input without a punycode label.
- Per-query overhead on the DNS path shrinks across the board: the
  response cache copies messages outside its mutex and claims
  refresh-ahead during the lookup (one key build instead of two);
  request metrics record into per-series atomics instead of one registry
  mutex; the per-request info log is skipped for DoH (metrics and
  decision telemetry still record every query); the analysis cache no
  longer pays a second, unused Redis read on a miss; threat-feed suffixes
  are substrings built once per query; and the Redis pools are floored at
  32 connections for resolver concurrency.
- SQLite background writes batch instead of committing per row: the
  telemetry writer drains already-queued entries into one transaction,
  and retention deletes run in bounded 1000-row batches (same rows, same
  predicates) so a backlog sweep no longer holds the single connection
  for one long delete; the incremental vacuum now runs only when a sweep
  actually deleted rows.
- The analysis cache check now reads the feed/brand revision keys and the
  cached entry in one pipelined round trip instead of three sequential
  reads, and immutable ML/OSINT revision fingerprints are computed once
  instead of being re-hashed on every query.
- Brand detection brands and their trusted-suffix set are precomputed in
  the brand snapshot at publish time and threaded through feed, lexical
  and URL-ML evaluation, replacing per-query `DetectionBrands` rebuilds
  (~44µs each) and repeated per-brand normalization during suffix scans.
  The no-Redis service benchmark's allocation volume drops from ~17.8KB/op
  to ~6KB/op locally.
- Group resolution joins `client_mappings` to `client_groups` in one
  query on the client-id/exact-IP hit paths, and override lookups walk
  domain suffixes as substrings instead of Split/Join copies.
- The 30s config reconciler compares the raw stored analysis config
  before unmarshalling or hashing it, and the adblock config tick caches
  the source-policy fingerprint and raw document so unchanged ticks skip
  both parsing and rebuild requests.
- CNAME uncloaking evaluates each distinct target once per DNS
  resolution (the fail-closed cap still counts raw records, so duplicate
  floods still fail closed) and resolves the client policy group once
  per resolution instead of once per target.
- Telemetry write sampling is now decided once, before the assessment
  trace is encoded, instead of after it at the store layer; entries the
  risk layer already sampled are marked presampled so the store does
  not sample a second time.
- A DNS cache hit claims refresh-ahead under the same lock acquisition
  as the entry snapshot (one lock, one key hash), releasing the claim
  if the copy or caller validation does not proceed.
- Client policy groups, mappings and overrides are served from an
  in-memory snapshot instead of 4–10 serialized SQLite queries per
  resolution. The snapshot rebuilds on a 10s poll (the visibility bound
  when Redis is down), immediately on a pub/sub reload event, and
  synchronously after writes through the risk service; on load failure
  the previous snapshot (or the DB paths, before first load) keeps
  serving. Locally `BenchmarkPolicyWithStore` drops from ~1050µs/op to
  ~98µs/op (no-store baseline ~72µs/op).
- Threat-feed evaluation reads every candidate suffix in one ZScores
  round trip and applies exact/trust/parent precedence in memory,
  instead of separate exact and parent pipelines; lookup success/error
  counters now increment once per evaluation instead of once per stage.
- Feed sync computes each domain's public-suffix/shared-host admission
  verdict once, reusing it for the shadow-gap summary and the runtime
  queue instead of re-checking two to three times per domain.
- Adblock syncs where every remote source answers 304 and the rebuild
  fingerprint (sources, match mode, source policies, exceptions
  revision) is unchanged skip the trie publish and the cache/meta
  rewrite instead of re-parsing, re-staging and fsyncing identical
  rules every cycle.
- Startup work is deduplicated between core-api and dns-resolver: the
  whitelist file import runs only in core-api (the resolver loads the
  imported set from the shared store), the whitelist index sorts and
  dedupes its streamed slice in place, the schema migration reads
  `analysis_log` table info once, and a fresh on-disk adblock cache
  skips the initial network sync.
- Composite indexes on `analysis_log` (verdict/domain/time and
  time/verdict/score), `agent_audit_log` and `block_reports` serve the
  agent audit pagination, telemetry stats and retention sweeps as
  index-only scans; the audit task's WHOIS enrichment now uses the
  shared WHOIS cache like the other enrichment paths.
- `/v1/status` cache/feed/ML blocks are served from a 5s cache and
  `/v1/telemetry/stats` from a 15s per-period cache, instead of
  re-running Redis INFO parsing and full-period SQL aggregates on
  every dashboard poll.
- ML feature extraction (when enabled) uses capped brand distances
  bounded by the current best, iterates only present TF-IDF terms in
  vocabulary order, skips both IDNA conversions for strict LDH
  domains, and derives the registrable domain from the public suffix
  it already computed. Golden feature vectors are unchanged.
- AI refinement no longer holds the service AI mutex across the
  provider HTTP call (the client snapshots its configuration under
  its own locks), and OSINT's in-memory cache read path uses a read
  lock.
- Upstream DoH endpoints cache a successful outbound validation per
  hostname for five minutes instead of resolving the hostname again
  on every cache miss, probe and failover attempt. Only successes are
  cached, IP literals always take the local check, and the guarded
  dial still re-resolves and validates every connection, so rebinding
  protection is unchanged. Single-endpoint pools also skip the
  endpoint copy/sort in the forward path.
- Pollable status endpoints (`/v1/status`, `/v1/agent/status`,
  `/v1/telemetry/stats`) now answer conditional requests with ETag/304
  and the dashboard reuses its last body on 304 instead of
  re-downloading identical payloads every poll; the status IO-block
  cache aligns with the UI's 15s poll (was 5s), and every API request
  gets a 60s timeout with caller abort signals honored.
- Login returns the session payload alongside the cookie, so the UI no
  longer spends a second round trip on `/v1/auth/session` after a
  successful sign-in.
- Dashboard mutations feel instant: override/group/mapping deletes
  update locally first with rollback on error, the emergency adblock
  toggle flips optimistically with rollback and resync, brand saves
  refetch before the confirmation dialog, report reviews close before
  the list refetch, the agent-trigger artificial 1s delay is gone,
  and Allow/Block buttons lock while an override is being saved.
- Loading states use per-card skeletons instead of whole-page spinners
  on System/Endpoints/Settings, and telemetry stat cards show a
  placeholder instead of spring-animating from a false zero.
- List endpoints (`/v1/overrides`, `/v1/groups`, `/v1/mappings`,
  `/v1/brands`, `/v1/whitelist/snapshots`) accept optional
  `limit`/`offset` windows and answer with `total` alongside `items`;
  requests without the parameters keep the legacy full-list response, so
  existing API clients are unaffected. The dashboard pages overrides,
  brands, mappings and snapshots server-side instead of downloading and
  rendering whole tables.
- `/v1/telemetry/recent?compact=1` serves a slim DTO with only the fields
  the dashboard table renders (no trace, reasons or policy columns); the
  default response is unchanged.
- The app background now ships as a hashed `/assets/` file served with
  the immutable cache policy instead of an unhashed public file, the
  login screen is its own lazy chunk, and the boot-loader styles live in
  a separate sheet from the shell styles. The legacy
  `/app-background.avif` redirect is removed with the move.
- Interaction polish: every dock link preloads its route chunk on
  hover/focus, `transition-all` gives way to explicit
  color/background/border/shadow/transform/opacity property lists in
  Tailwind classes and the shell/button CSS, table-row `layout`
  animations and the login error's height animation are gone so motion
  stays on composited properties, and the ETag cache returns the
  identical parsed payload on 304s so telemetry's stable-value check
  skips its `JSON.stringify` on unchanged polls.
- The shared confirm/alert dialog gains the modal contract the group
  modal already had: `role="dialog"` with `aria-modal`/labelledby,
  initial focus on the safe button (Cancel for confirms), a Tab trap,
  Escape as cancel, and focus restoration to the invoker on close.
- The dashboard's cold load drops from ~1.12MB of preloaded JS to
  ~560KB: recharts is no longer forced into the entry preload graph
  (it loads lazily with the Telemetry route), the lottie player and
  its 1.2MB wasm load only when a loader is still visible after
  300ms, the artificial 2.2s loader floor is now 300ms, and the
  background image no longer gates authentication. Built assets ship
  precompressed `.br`/`.gz` siblings that the embedded file server
  negotiates by `Accept-Encoding`. On the Telemetry page, background
  polls no longer dim or disable the table, charts animate only on
  mount/period change instead of every 5s poll, and the threat bar
  animates by width instead of flex layout.
- Production services now carry memory ceilings (`mem_limit` plus
  `GOMEMLIMIT` on the Go services) sized from documented footprints —
  whitelist RAM index, adblock trie, feed parse peak — so one
  service's heap growth fails in its own cgroup instead of OOM-killing
  the host. Container healthchecks run every 30s with a 60s start
  period (was 10s with none), and both HTTP servers cap request
  headers at 64KiB instead of Go's 1MiB default.

### Fixed
- `core-api` and `dns-resolver` no longer lose SQLite persistence when they
  start together on a fresh volume. Switching a new database to WAL returns
  `SQLITE_BUSY` immediately when both processes race it, before `busy_timeout`
  applies, so the loser used to continue without a session store and admin
  login returned 503. The WAL PRAGMA now retries for up to five seconds.
- RFC 8767 serve-stale now works in practice. A normal lookup always calls
  `Get` before the upstream-down path, and `Get` deleted an expired entry on
  the first miss, so the stale window was empty by the time `GetStale` ran.
  Expired entries are now retained until the stale window itself expires.
- A stale answer no longer rewrites the EDNS OPT TTL field (which carries the
  DO flag) or a TSIG TTL to the serve-stale TTL.
- The response cache restores the caller's 0x20 spelling in stale answers,
  matching the fresh-hit path.
- `feed-syncd` is no longer reported unhealthy after a successful sync. The
  image-level `/readyz` healthcheck applies to the HTTP services; the feed
  daemon is a worker with no HTTP listener, so the production Compose stack
  now disables that inherited check for `feed-syncd` and the one-shot
  `feed-sync` job. Liveness remains visible through `/v1/status` and the sync
  log.
- The `production-free` and `production-vn` feed presets no longer point at
  the retired anonymous URLhaus downloads. Every
  `https://urlhaus.abuse.ch/downloads/` path now returns HTTP 410, which left a
  fresh deployment with `feed_sync.status=stale` and one permanently failing
  source. The presets use the open `phishing-filter-domains.txt` list instead.
  URLhaus still works through its authenticated export URL, documented in
  `docs/runbooks/feed-staleness.md`, for operators who obtain an Auth-Key.

## [1.10.21] - 2026-10-21

### Security
- The allow list no longer fails silently. A load failure is recorded,
  logged with its consequence, reported in `/v1/status` as
  `whitelist.loaded` / `whitelist.error`, and stops `core-api` and
  `dns-resolver` from starting in production. A configured allow-list file
  that cannot be read is an error, not an empty allow list. Unset or empty
  `SAFE_ZONE_WHITELIST_PATH` now means DB-only; the service no longer invents
  `./data/whitelist.txt` and refuses to start on a stock install.
- A blocked domain can no longer be silently unblocked. An unparsable
  `SAFE_ZONE_BLOCK_PAGE_IP` falls back to the null IP instead of producing
  an empty answer, and the resolver refuses to start in production with a
  malformed value.
- `SAFE_ZONE_AGENT_WHITELIST_ENABLED` now defaults to `false`. Enabling the
  agent engine previously replaced the whole operator-curated allow list
  with a downloaded file on the first run.
- The agent's whitelist import is verifiable and undoable: an optional
  `SAFE_ZONE_AGENT_WHITELIST_SHA256` rejects a download that is not the
  expected file, a rollback snapshot is taken before every import, and
  `GET /v1/whitelist/snapshots` plus `POST /v1/whitelist/rollback` restore a
  previous allow list.
- `core-api` refuses to start in production when no threat feed source is
  configured, and the canonical production stack now includes the
  `feed-syncd` daemon with a real default source. The base Compose file keeps
  the daemon behind the `feed-sync` profile for the developer stack; the
  production override resets that profile so the deploy cannot quietly omit
  it. `SAFE_ZONE_SCRIPT_FEED_SYNC=0` stops the daemon after a deploy that
  goes through the helper script. A direct `docker compose ... up` recreates
  and starts it because it is in the production stack, so the opt-out holds
  only while every deploy goes through the helper. The start-up guard does
  not see the stopped daemon either: it reads `SAFE_ZONE_THREAT_FEED_SOURCE`
  and `SAFE_ZONE_AGENT_ENABLED`, so an opted-out deployment with no other
  writer passes the guard while nothing syncs the feed. Feed state is
  observable only through `/v1/status` -> `feed_sync`; alerting on it is not
  part of this change. A stock production install previously had no feed at
  all and no alert that could have said so.
- The production Compose override pins `SAFE_ZONE_ENV=production` for
  `core-api` and `dns-resolver`. The shared `.env` in `.env.example` ships
  `SAFE_ZONE_ENV=local`, and Compose passed it straight into production,
  disabling the guards that key off the environment.
- DoT now requires a trusted certificate in production. A missing key pair
  stops the resolver instead of serving a self-signed certificate that every
  client rejects.
- The container healthcheck probes `/readyz` instead of `/healthz`, so a
  service that is running but cannot do its job is reported as unhealthy.
- The Go toolchain moves to 1.26.10 across `mise.toml`, `go.mod` and the
  Docker build image. `govulncheck` flagged GO-2026-6809 in `crypto/x509`
  (distrust compromised intermediate certificates), fixed in that patch
  release.

### Changed
- `/readyz` is a real readiness probe: SQLite is mandatory, Redis is
  optional (a Redis outage degrades coverage but the resolver still
  answers), and the allow list state is reported. `ok` and `degraded` answer
  200; `not_ready` answers 503. Per-check values are only `ok` or
  `unavailable`; the raw error stays in the log, and each check increments a
  `readiness_check_<name>_<outcome>_total` counter.
- `feed-syncd` accepts several comma-separated sources, matching the agent
  task and the alert rules. One failing source no longer takes the others
  down.
- Every `SAFE_ZONE_*` setting the code reads is now documented in
  `.env.example`; a new CI gate (`tools/env-docs-check`) keeps it that way.
  21 settings were previously invisible to an operator, including
  `SAFE_ZONE_AGENT_AUDIT_AUTO_ENFORCE`, `SAFE_ZONE_FEED_ADMISSION_MODE` and
  the four rate-limit tiers that had no documented value.

### Added
- `/v1/whitelist/snapshots` and `/v1/whitelist/rollback` for the allow-list
  rollback copies.
- `whitelist` block in `/v1/status` reporting whether the allow list is in
  effect.
- End-to-end coverage for the report-resolution path and for the read-only
  role, neither of which had any test before.

### Fixed
- The report-review dialog no longer says "Resolve report without
  override". Resolving a report creates a global allow override, exactly
  like the allow path; the dialog now says so and warns about the side
  effect for both actions.
- The read-only role now disables the mutation controls it should: the
  allow/block buttons on the analysis result, adding and deleting an
  override, flushing the cache, downloading the logs, adding a policy
  group, adding a client mapping, deleting either, and triggering an agent
  task. A guest used to see enabled controls that answered 403.
- The operator UI no longer loads a webfont it could not load. The Google
  Fonts import was blocked by the production Content-Security-Policy, so
  the declared family never applied; the page falls back to a system font
  stack now, with no third-party request.
- The Content-Security-Policy allows inline styles. The operator UI sets
  element styles through React style attributes, so the policy was blocking
  the layout of the logo, the score bars and the threat-pressure bars in
  production. `script-src` is unchanged and still refuses inline scripts.
- The domain dataset build no longer labels ad and tracker hosts as
  malicious. The label policy now comes from the trust tier the data
  manifest records, so `stevenblack_hosts.txt` (tier `unwanted-ad-tracker`)
  is excluded from the positive class instead of inflating the measured
  recall and hiding the real false-positive risk. The policy tests call the
  shipped `resolve_source_tiers`/`split_sources_by_tier` functions, so a
  name special case cannot re-add the source without turning CI red.
  `label_policy_version` is now 2 in the manifest and both producers. The
  artifact is not re-exported by this change; the new numbers come with the
  next evaluation.
- A whitelist rollback now reaches `dns-resolver` without a restart. The
  durable `whitelist_revision` is bumped in the same transaction as the
  rows, the API publishes `whitelist_updated`, and the resolver also
  reconciles every 30 seconds, so a missed message or a Redis outage still
  converges. The rollback response reports `revision` and `published`, and
  status endpoints expose `whitelist.revision`.
- A whitelist rollback now requires a reason and writes an
  `agent_audit_log` event with the snapshot, entry count, actor, reason,
  revision and correlation id. The snapshots listing exposes
  `last_rollback`.
- Whitelist snapshot restores verify the stored SHA-256 and entry count,
  refuse an empty snapshot, and log prune failures. `GET
  /v1/whitelist/snapshots` lists the retained snapshots instead of only the
  latest.
- The read-only role now also disables the group Edit button; the
  `GroupModal` submit path receives `canMutate` as a second line of defence.
  The guest Playwright test now covers group edit/delete, mapping
  create/delete, Analysis Allow/Block and the `/reports` redirect.

## [1.10.16] - 2026-10-16

### Security
- Production startup now rejects `saferoad`-prefixed admin secrets: the dev
  defaults once shipped in `start.bat` are public in git history and cleared
  the length checks, so the placeholder gate is what stops a dev `.env`
  from being promoted (#171).
- `start.bat` no longer hardcodes or overwrites admin secrets; it generates
  crypto-random dev-only values when missing and prints the effective
  password once (#171).
- `-redis-password` flag default is empty and resolved from the environment
  after parsing, so parse-error usage text no longer prints the real
  password (#171).
- SQLite database file is created owner-only and re-restricted on every
  startup; serving policy from a world-readable database is a startup
  error. The two swallowed `analysis_log` migrations now fail closed (#173).
- CIDR policy mappings sort by (address bits, prefix length) and normalize
  4-in-6 input to IPv4 before persisting, closing a wrong-group assignment
  via v4-mapped typos (#173).
- URL model bundles now validate handcrafted feature names and order, not
  just counts, catching train/serve skew at load (#174).
- `.env.example` no longer pins `SAFE_ZONE_TRUSTED_PROXIES`, so Compose
  bridge-inclusive defaults apply. Existing deployments whose `.env` still
  pins loopback-only are unaffected by this change — see the upgrade notes
  in `docs/runbooks/pre-release-checklist.md` (#174).
- All GitHub Actions steps pinned to commit SHAs (#172).
- UI source maps off by default (they shipped original TypeScript on a
  public immutable route); `SAFE_ZONE_UI_SOURCEMAPS=true` restores hidden
  maps for release debugging (#172).

### Changed
- CI runs the Go, UI end-to-end and ML gates on dedicated runners instead of
  one saturated job, and shards the Playwright suite three ways (16/16/15
  tests, still serial inside each shard). Same gate coverage: the closure of
  the `ci` task graph is unchanged. The longest gate job went 12m44s -> 7m1s
  measured cold-to-cold (#185).
- CI restores the Go build/module and golangci-lint caches on the quality job.
  Same gate coverage; the task graph measured 656s -> 351s and the job
  12m44s -> 8m18s on an identical commit (#184).
- Go toolchain unified on 1.26.9 across `mise.toml`, `go.mod` and the
  Docker build image (#163).
- Research CLIs moved `cmd/ml-*` → `tools/` with dedicated
  `research:build` / `research:test` tasks; the production `./cmd/...`
  gate no longer compiles them (#163).
- `internal/store/sqlite.go` (3000 lines) split into `groups`,
  `telemetry`, `whitelist`, `reports`, `retention` and `overrides`
  (largest file now ~850 lines; same package, no API change) (#165, #167–#170).
- UI data access unified behind `apiFetch`/`apiJSON`; `SettingsPage` and
  `AnalysisPage` keep their operator-facing message prefixes
  (`Analysis failed:`, `Failed to load settings (HTTP …)`) (#166).
- Go coverage gate at 65% (CI measures ~68%) evaluated from the profile
  `go:test` writes; no second suite run (#164, #167).
- `golangci-lint` timeout 5m → 10m after parallel-load timeouts (#165).
- `deploy.ps1` default remote dir generalized from a personal home path to
  `/home/safe-zone/safe-zone` (override with `-RemoteDir`).

### Added
- AI code review process (`docs/security/ai-code-review.md`): high-risk path
  classes, a security review checklist, a no-self-merge rule, and a reviewer
  self-check for evidence quality. Advisory — nothing is blocked
  automatically (#187).
- Release versioning and tagging runbook (`docs/runbooks/release-tagging.md`)
  with the `v1.<MM>.<DD>` policy, a no-environment tagging checklist and the
  four-part waiver rule, plus a GitHub release-notes template. Recorded in
  DECISION.md (#186).
- Threat-feed Redis failures counted (total/consecutive/last) and exposed
  in `/v1/status` `decision_pipeline`, which is now built by
  `Service.DecisionPipelineStatus()` instead of a partial literal (#174).
- Secret rotation runbook (`docs/runbooks/secret-rotation.md`) and
  `rotate-admin-secrets` helpers (`sh` + `ps1`, `mise run ops:rotate-secrets`)
  with backup, verify (new-key-200/old-key-401) and automatic rollback (#175).
- Parser fuzz targets for feed, WHOIS and TLS hostname matching (#164).
- Oxlint (raw-`fetch` ban, `exhaustive-deps`) and Prettier gates inside
  `npm run check` (#166, #178).
- Pre-release checklist upgrade section: SQLite backup, migration notes,
  `.env` trusted-proxy pin check (#179).
