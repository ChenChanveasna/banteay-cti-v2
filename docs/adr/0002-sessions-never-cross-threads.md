# ADR 0002 — A Session belongs to exactly one thread

**Status:** accepted · **Date:** 2026-09-19

## Context

Enrichment queries many sources for one indicator; they are I/O bound, so
they run concurrently. Some adapters need a value that lives in the database
(an API key, a source's configuration).

The tempting shape — pass the `Session` into each worker so it can look up
what it needs — is a silent corruption bug. SQLAlchemy Sessions are not
thread-safe. It does not raise; it produces wrong results under concurrency,
and it will not reproduce in testing.

## Decision

Everything a worker needs is resolved on the calling thread **before**
fan-out, and handed over as plain immutable data (a resolved key string, an
indicator value). Workers return plain data too. All database writes happen
on the calling thread after the futures join.

Adapters therefore never import the session module at all — which makes the
rule structural rather than remembered.

## Consequences

Facts a worker did not know it needed must be resolved up front. That is a
small, explicit cost and it is worth it: the alternative failure mode is
unreproducible.
