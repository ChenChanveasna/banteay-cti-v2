# ADR 0001 — All database writes go through `repository`

**Status:** accepted · **Date:** 2026-09-19

## Context

Deduplication in this system rests on one string: `nodes.lookup_key`,
`'<type>:<canonical value>'`. The constraint is enforced by the database,
but the *value* is computed in Python. Any code that computes it differently
— or skips normalisation entirely — creates a node that no normal lookup
will ever find again.

In the previous build the rule "only `repository.py` writes" was documented
but not enforced by any API shape, and several call sites drifted.

## Decision

1. No code outside `src/banteay/repository/` issues an INSERT or UPDATE
   against a graph table.
2. `upsert_observable()` takes an `Indicator` object, not a loose
   `(ioc_type, value)` pair. It is therefore not *possible* to call it with
   a value that never went through layer 0.
3. The integrity check `lookup_key_matches_its_row` audits compliance, and
   `verify_canonical_drift()` catches the case where layer 0 itself changed.

## Consequences

Good: deduplication becomes a property of the system rather than a
convention. The write path is one place to instrument, breakpoint or audit.

Cost: some call sites are more verbose — you must `detect()` first. That is
the point.
