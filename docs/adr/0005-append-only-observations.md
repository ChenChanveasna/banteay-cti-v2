# ADR 0005 — Source answers are appended, never overwritten

**Status:** accepted · **Date:** 2026-09-19

## Context

See `docs/02-schema.md` § Fix 1 for the full reasoning. In short, the
previous schema's `UNIQUE (node_id, source_id)` destroyed a source's
previous answer on every refresh, making detection drift over time —
arguably the most valuable thing a reputation source offers — impossible to
represent.

## Decision

`source_observations` is append-only. `is_current` marks the latest row, and
a **partial** unique index (`WHERE is_current`) keeps the cache lookup as
cheap as the old constraint while permitting unlimited history.

An answer identical to the current row (by `content_hash`, computed over
status/verdict/score/evidence with volatile keys excluded) does not append;
it extends `checked_at`/`expires_at` on the existing row.

## Consequences

Good: score timelines, "what changed since the last run", and evidence
reconstruction during an incident review all become plain queries.

Cost: the table grows with genuine changes, and consumers must filter
`is_current` rather than assuming one row per pair. Retention is a future
migration, not a reason to overwrite.

## Addendum — 2026-09-20: a failed refresh never displaces an answer

`record_observation()` only refused to persist `no_key`, so `error`,
`rate_limited` and `unsupported` superseded the current row. A Refresh that hit a
quota or a timeout replaced a good VirusTotal verdict with an error row and the
page lost its data (measured).

**Decision.** A *non-answer* (anything but `ok` / `not_found`) arriving while an
*answer* is current changes nothing: the existing row stays current, its
`checked_at` does **not** move (a failure is not a pull, so "Last analysis date"
cannot claim one), and the row is returned. The failure belongs in the job log.
With no prior answer a non-answer is still stored, so the attempt is visible.

Read path: `answered_observations()` returns current answers **regardless of
age** ("serve from the database"), never non-answers; `last_analysed_at()` is the
newest `checked_at` among them. `current_observation()` keeps its `fresh_only`
default and is *not* the serve path.

Concurrency: writers of one (node, source) are serialised with
`pg_advisory_xact_lock`, so two simultaneous refreshes no longer crash on
`uq_observation_current` (5 of 6 did).
