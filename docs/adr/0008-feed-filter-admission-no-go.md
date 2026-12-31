# ADR 0008: Feed Filter admission remains NO-GO

Date: 2026-12-31

## Status

Accepted (deferred)

## Decision

Runtime feed sync continues to refuse `corroborated-url-host-filter`. Shadow admission may record corroboration stats. Filter mode stays evaluation-only until shadow evidence shows malicious retention without a material false-positive increase, and an owner explicitly approves enforcement.

## Rationale

Wave 8D defaults to NO-GO. Filter admission changes which feed members become blocking IOCs, so it is a verdict change. Current production evidence is limited to shadow counters and offline corpora. Empty-ingest, parser-drift, and Wave 8B drop-floor shadow data must accumulate for at least two sync cycles before any enforce proposal.

## Consequences

- `feed.Sync` keeps rejecting Filter mode outside dry-run.
- Operators must not set `SAFE_ZONE_FEED_ADMISSION_MODE=corroborated-url-host-filter` in production.
- A later enforce change needs a separate slice, eval gates, and Supervisor approval.
