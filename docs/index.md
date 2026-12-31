# Safe Zone

Safe Zone is an open-source, nonprofit project developing a DNS-level anti-phishing system for protecting users and organizations from phishing and impersonation websites in Vietnam.

The project is currently in active development. This repository describes an evolving implementation intended to become a useful community-serving tool; it does not claim complete coverage or production readiness for every deployment scenario. The public project direction is summarized on the [Safe Zone project page](https://www.quorix.io.vn/projects/safe-zone/).

The operator-facing production source of truth is [production-completion-checklist.md](production-completion-checklist.md). The canonical release status and manifest is [deployment/release-manifest-r5.md](deployment/release-manifest-r5.md). Historical design notes and implementation records remain under [specs/](specs/).

## Project direction

- **Scope:** DNS-level anti-phishing and domain-risk analysis for Vietnamese users and organizations.
- **Current status:** Release Candidate (`RELEASE_CANDIDATE_SHADOW_READY`). Core engine and URL ML shadow integration passed local capacity testing (`LOCAL_CAPACITY_PASS_BELOW_200K`); final deployment validation is `PENDING_VPS` ([runbooks/vps-load-test.md](runbooks/vps-load-test.md)). URL ML promotion remains `SHADOW_OBSERVER_ONLY` (pending external traffic evidence).
- **Target outcome:** An open-source, community-serving system for filtering malicious domains through local policy and threat intelligence.
- **Core approach:** Go services, DoH and DoT, lexical analysis, threat feeds, optional local AI refinement, and a self-hosted operator control plane.

## Current build

- `core-api`: HTTP API for health checks, cached domain analysis, `/metrics`, and the self-hosted operator UI
- `dns-resolver`: local policy service with DoH `/dns-query`, optional DoT, a bounded in-process upstream response cache, and `/metrics`
- `feed-syncd`: optional interval-based threat-feed sync daemon for scheduled updates
- `redis`: optional local cache for analysis results and dashboard history
- `internal/analysis`: deterministic lexical scoring foundation
- `internal/cache`: Redis JSON helpers with fail-open behavior
- `internal/feed`: feed parsing and sync helpers shared by the CLI and daemon
- `internal/ai`: optional Gemini 2.5 Flash Lite refinement for ambiguous domains
- `internal/observability`: in-memory request metrics registry used by both HTTP services
- `internal/risk`: shared analysis, cache, policy, and status service used by both binaries
- `internal/serve`: graceful shutdown helper for local and container runs

## Frontend workspaces

- `ui/`: React source workspace for the primary operator UI, embedded and served by `core-api` at `/app/*`
- `internal/api/views`: embedded HTML templates for the legacy compatibility dashboard, login, and block page
- `internal/api/assets`: embedded CSS, JS, and font assets served at `/assets/*` by `core-api`
- `internal/api/handlers`: HTTP handler logic only

## Run locally

```bash
go run ./cmd/core-api
go run ./cmd/dns-resolver
```

Defaults:

- `core-api` listens on `:8080`
- `dns-resolver` listens on `:8081`
- Redis is disabled unless `SAFE_ZONE_REDIS_ADDR` is set
- Primary dashboard: <http://localhost:8080/app/>
- `/` redirects to the primary dashboard
- `/dashboard` redirects to the primary dashboard

`/app/*` is the production UI path. Existing `/dashboard` bookmarks redirect
to `/app/` so every operator reaches the React UI.

Optional local Redis:

```bash
docker run --rm -p 6379:6379 redis:8-alpine
$env:SAFE_ZONE_REDIS_ADDR = "localhost:6379"
```

Useful endpoints:

```bash
# core-api status and metrics are admin-only: send the admin API key.
# Locally it is generated on first start into tmp/local_admin_secrets.txt.
export SAFE_ZONE_ADMIN_API_KEY=$(grep '^SAFE_ZONE_ADMIN_API_KEY=' tmp/local_admin_secrets.txt | cut -d= -f2)
curl -H "Authorization: Bearer $SAFE_ZONE_ADMIN_API_KEY" "http://localhost:8080/v1/status"
curl -H "Authorization: Bearer $SAFE_ZONE_ADMIN_API_KEY" "http://localhost:8080/metrics"
curl "http://localhost:8080/v1/analyze?domain=secure-login-wallet-example.com"
curl -H "Authorization: Bearer $SAFE_ZONE_ADMIN_API_KEY" "http://localhost:8081/"
curl -H "Authorization: Bearer $SAFE_ZONE_ADMIN_API_KEY" "http://localhost:8081/metrics"
curl "http://localhost:8081/v1/policy?domain=secure-login-wallet-example.com"
```

Blocked-domain UX:

- `http://blocked.example.test/` can be sinkholed to the Safe Zone block page in production.
- `https://$SAFE_ZONE_PUBLIC_HOST/block?domain=blocked.example.test` provides the canonical HTTPS explanation page.
- Direct HTTPS to an arbitrary blocked third-party domain still depends on that domain's certificate and may show a browser warning before any block page can render.

## Threat feed

Threat feed entries are normalized domains stored in Redis Set `safe-zone:threat:feed`. Use `feed-sync` manually first:

```bash
go run ./cmd/feed-sync -source ./feeds/local.txt -dry-run
go run ./cmd/feed-sync -source ./feeds/local.txt -redis-addr localhost:6379
```

Threat feed sync also accepts `.gz` feeds over local file paths or HTTP(S) URLs.
The daemon is available as `go run ./cmd/feed-syncd --once`. The developer stack gates it behind the `feed-sync` Compose profile; the production stack runs it by default.

Accepted feed formats are TXT, CSV, gzip-compressed files, and whitespace-separated URL lists such as the OpenPhish community feed. Exact matches and subdomain suffix matches return `MALICIOUS` with reason `matched local threat feed`.

For the first-class free production preset, set:

```env
SAFE_ZONE_AGENT_FEED_PRESET=production-free
```

That preset currently expands to the OpenPhish community feed plus the `malware-filter` phishing domain list. URLhaus was removed on 2026-11-19 because its anonymous `/downloads/` endpoints return HTTP 410; its authenticated export can still be added explicitly. `core-api` exposes feed freshness, stale warnings, parser-drift warnings, and feed revision metadata on `/v1/status` and `/metrics` when Redis is enabled.

For a broader phishing/scam set suited to Vietnamese deployments, use
`SAFE_ZONE_AGENT_FEED_PRESET=production-vn`. It adds PhishDestroy Primary
Active and Phishing.Database Active to the minimal global preset. These are
global feeds selected as a broader baseline for Vietnamese deployments, not
Vietnam-specific feeds. General ad/tracker hosts lists are intentionally
excluded because every threat-feed match is treated as malicious. See
`docs/research/security/threat-intelligence-sources.md` for the source policy, additive-sync
retention limitation, and planned API/DNSBL/STIX/TAXII connectors.

The DoH endpoint accepts standard DNS wire-format GET or POST requests at:

```text
http://localhost:8081/dns-query
```

If you start the Docker dev stack with `SAFE_ZONE_DNS_DOT_ENABLED=true`, DoT is exposed on loopback at:

```text
tls://127.0.0.1:1853
```

`.env.example` ships DoT disabled. Enable it locally only when you are testing the DoT path.

## AI Engine

Safe Zone keeps deterministic analysis available and can optionally refine ambiguous results through `none`, `gemini`, `ollama`, or Ollama-first `hybrid` provider modes. The Custom Domain ML classifier is implemented as a separate local scoring layer with `disabled`, `shadow`, and controlled `enforce` rollout modes; it remains `disabled` by default until human-labelled rollout evidence, canary approval, and product/security gates are complete. Phase 5 provisioning, staging shadow observation, and rollback mechanics have been validated.

`POST /v1/analyze` also supports optional caller-observed URL and redirect context for the native URL specialist. This route is independently configured, accepts only `disabled` or `shadow`, performs no server-side URL fetch, and remains `disabled` by default. Its V10 offline source-disjoint evaluation gained `33` malicious true positives with `0` incremental benign false positives; the Vòng 2 local full-shadow replay completed `679/679` rows with zero valid prediction error, response mismatch or raw-context leak and passed restart rollback. DNS and domain-only behavior are unchanged. See [url-aware-signal-round.md](research/ml/url-aware-signal-round.md) for data provenance, privacy limits, gates, and trade-offs.

AI/ML/provider failures remain fail-open unless an operator explicitly makes a validated model bundle a startup requirement. For the complete architecture, configuration matrix, data/ML lifecycle, Agent workflow, deployment procedure and incident response, see [specs/safe-zone-ai-plan.md](specs/safe-zone-ai-plan.md). Release status and required evidence are tracked only in [production-completion-checklist.md](production-completion-checklist.md).

Custom ML runtime configuration:

```env
SAFE_ZONE_ML_MODE=disabled
SAFE_ZONE_ML_BUNDLE_HOST_DIR=./deploy/model-bundle/current
SAFE_ZONE_ML_BUNDLE_DIR=/app/models/safe-zone/current
SAFE_ZONE_ML_REQUIRED=false
SAFE_ZONE_ML_BLOCK_THRESHOLD=
SAFE_ZONE_ML_CANARY_PERCENT=0
SAFE_ZONE_ML_CANARY_SEED=

SAFE_ZONE_URL_ML_MODE=disabled
SAFE_ZONE_URL_ML_BUNDLE_DIR=/app/models/safe-zone/url-v1
SAFE_ZONE_URL_ML_REQUIRED=false
```

The v1 bundle contains 534 features, LightGBM leaves inference, Platt calibration, policy metadata, and SHA-256 verification. Provisioning is performed with `mise run ops:ml-provision`; the active release is mounted read-only into both services. `shadow` records aggregate prediction evidence without changing verdicts. A configured canary observes the deterministic normalized-domain cohort in `shadow`; `enforce` is rejected at startup unless a percentage and stable seed bound the eligible cohort. Bundle errors fail open unless `SAFE_ZONE_ML_REQUIRED=true`.

## Dynamic Analysis Configuration

WHOIS responses are cached in SQLite for seven days by default. Override the
TTL with `SAFE_ZONE_WHOIS_CACHE_TTL_DAYS`.

Authenticated administrators can inspect and tune lexical scoring without
restarting the service:

- `GET /v1/config/analysis`
- `PUT /v1/config/analysis`
- `POST /v1/config/analysis/reset`

Updates are validated, persisted in SQLite, hot-reloaded into the analyzer, and
invalidate analysis cache entries through a deterministic configuration
revision.

For multi-node deployments, analysis-config propagation is controlled by:

- `SAFE_ZONE_CONFIG_RELOAD_ENABLED=true`
- `SAFE_ZONE_CONFIG_RELOAD_CHANNEL=safe-zone:config:analysis:updated`
- `SAFE_ZONE_CONFIG_RELOAD_POLL_SECONDS=30`

`core-api` and `dns-resolver` now tag reload events with their process role by
default, publish only revision invalidations over Redis Pub/Sub, and fall back
to periodic SQLite reconciliation when a node misses an event.

Operator visibility:

- `GET /v1/status` exposes `analysis_config_reload` with the loaded revision, last reload source, channel, and runtime subscriber/reconciler state.
- `GET /metrics` includes the same `analysis_config_reload` snapshot for lightweight debugging.
- Structured logs now show publish success/failure, duplicate or self-loop ignores, subscriber retries, Pub/Sub applies, and reconciliation self-heals.

## Secrets

Sensitive settings can be supplied either directly as `VAR=value` or indirectly through `VAR_FILE=./ops/secrets/name`.

The shared [ops/secrets/README.md](../ops/secrets/README.md) path works for:

- local `go run` from the repo root
- Docker Compose services, which mount `./ops/secrets` into `/app/ops/secrets`
- host-side DuckDNS updates

Production should set `SAFE_ZONE_ENV=production`. In that mode, `core-api` now fails startup when:

- `SAFE_ZONE_ADMIN_PASSWORD` is missing or weak
- `SAFE_ZONE_ADMIN_API_KEY` is missing or weak

In local mode, missing admin secrets still fall back to generated temporary values for convenience.

## Agent workflow

`core-api` can optionally start the internal Agent Engine for audit, multi-source feed sync, OSINT audit, multi-channel alerts and whitelist refresh. The dashboard exposes authenticated status and admin-only triggers.

Do not enable Agent production schedules from a minimal example alone: due tasks run immediately at startup, and whitelist refresh currently defaults enabled when the Agent Engine is enabled. Follow the per-task configuration, smoke drills and rollback procedure in [specs/safe-zone-ai-plan.md](specs/safe-zone-ai-plan.md).

## Logging and alerts

HTTP responses now carry `X-Request-ID`, the main request pipeline emits structured JSON request logs for `core-api` and `dns-resolver`, and scheduled/background jobs emit a shared `run_id` for log correlation.

The baseline JSON-metrics alert rules live in [ops/alerts/safe-zone-alert-rules.yaml](../ops/alerts/safe-zone-alert-rules.yaml), and the operator checklist is in [runbooks/alert-rules.md](runbooks/alert-rules.md).

## Security review

Before major releases, use the formal pre-release security checklist at [security/pre-release-security-checklist.md](security/pre-release-security-checklist.md) together with the main [runbooks/pre-release-checklist.md](runbooks/pre-release-checklist.md).

Code that an AI wrote needs a different bar than code a human wrote: CI green is not enough for auth, store, crypto, deploy or DNS-path changes. The risk classes, the security checklist, the no-self-merge rule and the reviewer self-check are in [security/ai-code-review.md](security/ai-code-review.md). Read it before merging anything that touches those paths — including work produced by an AI assistant.

Versioning and tagging are covered separately in [runbooks/release-tagging.md](runbooks/release-tagging.md), along with the rule for waiving checklist items that cannot run without a provisioned environment.

## Build

```bash
go build ./...
```

## CI release gate

GitHub Actions runs every gate on each push and pull request. The gates are
split across dedicated runners — `Go gates`, `UI e2e` (sharded three ways) and
`ML gates` — because running them together on one runner saturated its vCPUs and
put the slowest gate on the critical path. Together they cover Go lint/test/build,
the React typecheck and embedded bundle build, isolated Playwright E2E,
`gosec`, `govulncheck`, the coverage gate, and Docker builds for every service.
Locally the same gates run as one graph via `mise run ci`.

Playwright uses private test ports `15173` and `18080`, so it never attaches to
the normal local development pair on `5173` and `8080`. Each shard gets its own
runner, its own ports and its own in-memory database, and runs serially within
itself, so sharding changes scheduling and nothing else.

## Docker

```bash
# Base development stack (100% telemetry write)
cp .env.example .env
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build

# Production stack (5% telemetry write sampling default, loopback internal ports)
scripts/ops/safe-zone.sh deploy
```

The production helper sets build metadata and merges the shared-host/DoT
overlays; do not build release images with a bare `docker compose` on the VPS.

The dev stack binds `core-api` and `dns-resolver` to loopback only for local validation; when DoT is enabled it is also bound to loopback.
The production stack uses `docker-compose.production.yml`, keeps `8080` and `8081` on loopback, publishes `80` and `443`, and defaults telemetry write sampling to **5%** (overridable to 1% via `SAFE_ZONE_TELEMETRY_WRITE_PERCENT`). Direct DoT on `853` is opt-in: set `SAFE_ZONE_DNS_DOT_ENABLED=true` and deploy through `scripts/ops/safe-zone.sh`, which merges `ops/vps-edge/docker-compose.dot.yml`.
The runtime image includes an internal HTTP healthcheck. The developer stack gates `feed-syncd` behind the `feed-sync` profile; the production stack runs it by default.
For isolated capacity load testing, use `docker-compose.loadtest.yml` ([runbooks/vps-load-test.md](runbooks/vps-load-test.md)).

## Operations

Use the PowerShell helper for day-to-day deployment and storage maintenance:

```powershell
pwsh ./scripts/ops/safe-zone.ps1 deploy
pwsh ./scripts/ops/safe-zone.ps1 deploy-dev
pwsh ./scripts/ops/safe-zone.ps1 status
pwsh ./scripts/ops/safe-zone.ps1 backup
pwsh ./scripts/ops/safe-zone.ps1 restore
pwsh ./scripts/ops/safe-zone.ps1 prune
pwsh ./scripts/ops/safe-zone.ps1 feed-sync
```

- `deploy` builds and starts the Compose stack, then waits for the health endpoints.
- `deploy-dev` starts the local dev stack with loopback-only bindings.
- `backup` writes a Redis RDB snapshot to `backups/redis/<timestamp>/dump.rdb`.
- `restore` reloads Redis from the newest snapshot or a path you pass in.
- `prune` keeps the newest backups and removes stale `tmp/*.log` files.
- `feed-sync` resolves `SAFE_ZONE_AGENT_FEED_SOURCES`, then `SAFE_ZONE_AGENT_FEED_PRESET`, then `SAFE_ZONE_THREAT_FEED_SOURCE`, and runs each source once.

For Linux hosts, the equivalent shell helper `scripts/ops/safe-zone.sh` supports `deploy`, `deploy-dev`, and the `SAFE_ZONE_STACK=production|dev` selector for status/log/backup helpers.

The same actions are also available as `mise` tasks defined in [mise.toml](../mise.toml).

For a Linux VPS, [ops/cron/safe-zone.cron.example](../ops/cron/safe-zone.cron.example) provides a ready-made cron template for daily backup and prune jobs.

## Deployment Baseline

- Default production target: single budget VPS
- Preferred node: Hetzner CPX21 or equivalent 2 vCPU / 4 GB RAM
- Budget ceiling for the baseline path: about $10/month
- Higher tiers such as Vultr, DigitalOcean, Linode, or HA multi-node setups require explicit exception and cost justification

## Optional Services

- Redis is optional for local development and stays disabled unless `SAFE_ZONE_REDIS_ADDR` is set.
- `feed-syncd` runs by default in the production stack. The developer stack only runs it when the `feed-sync` Compose profile is enabled.
- Metrics, health checks, and the operator UI remain self-hosted; the runtime does not depend on a hosted SaaS control plane.

## Notes

This project remains in active development. DoT, Gemini, public TLS, DuckDNS, and production Caddy wiring are available as optional capabilities, while real-environment validation and release hardening continue.
Roadmap decisions should follow [Safe_Zone_OPEX_Estimate.md](deployment/Safe_Zone_OPEX_Estimate.md) as the source of truth for cost and deployment targets.
Cost-sensitive changes should follow [specs/opex-cost-optimization/policy.md](specs/opex-cost-optimization/policy.md) and the PR checklist at [.github/pull_request_template.md](../.github/pull_request_template.md).
