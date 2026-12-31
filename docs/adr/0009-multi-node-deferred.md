# ADR 0009: Multi-node deployment remains deferred

Date: 2026-12-31

## Status

Accepted (deferred)

## Decision

Safe Zone stays on the single-VPS baseline. Wave 9.3 does not implement HA, shared writable SQLite across hosts, or multi-writer feed ownership.

## Rationale

ADR 0002 already chooses one budget VPS. Multi-node needs a separate design for SQLite writer ownership, Redis failover, feed generation ownership, and session affinity. No production incident currently requires that complexity.

## Consequences

- Runbooks remain single-host first.
- Wave 9.2 read-connection work stays blocked until lock-contention measurements exist.
- Any HA proposal needs its own ADR and Supervisor approval.
