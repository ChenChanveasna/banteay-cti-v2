# ADR 0003 — The platform stays fully functional with zero API keys

**Status:** accepted · **Date:** 2026-09-19

## Context

This is assessed as a demo, usually on a machine with no keys configured,
and it must also be usable by anyone who clones it.

## Decision

Every feature has an offline path, designed at the same time as the online
one. A missing key produces `status="no_key"`, which is **excluded from
scoring** — never counted as "clean".

Corollary, learned the hard way: a `no_key` answer is *never cached*. It
describes our configuration, not the indicator, and it can change the
instant an admin adds a key. Caching it meant a real key added through the
UI had no visible effect for up to six hours. Enforced by
`NEVER_PERSISTED` in `repository/observations.py` and audited by the
`no_cached_missing_key` integrity check.

## Consequences

Adapters need a meaningful degraded mode, not an exception. Demo data must
be labelled (`is_synthetic`, reserved address ranges only) so it can never
be mistaken for real intelligence — also an integrity check.
