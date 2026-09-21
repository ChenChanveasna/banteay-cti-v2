# ADR 0006 — A lookup_key longer than 2000 bytes is shortened and hashed

**Status:** accepted · **Date:** 2026-09-20

## Context

`nodes.lookup_key` is `UNIQUE`, i.e. a btree index, and PostgreSQL refuses any
index row over ~2700 bytes. Measured: a 2600-character URL stored fine; a
3000-character one raised `ProgramLimitExceeded: index row size 3040 exceeds
btree version 4 maximum 2704`. Phishing and data-URI URLs really are that long,
and one such URL in a feed would abort the whole ingest transaction.

## Decision

`make_lookup_key(type, value)` in `indicators/types.py` is the one place a key is
built. Up to 2000 bytes it is `'<type>:<value>'` exactly as before, so every
existing key is unchanged. Beyond that it is the first 1000 bytes (readable)
followed by `~sha256:<hash of the whole value>`.

## Consequences

* Deterministic, and two long URLs that share a prefix still get different keys.
* Still a fixpoint: `detect(detect(x).value)` gives the same key.
* `observables.value` still holds the full canonical value; only the key is short.
* The `lookup_key_matches_its_row` check knows this form and does not flag it.
* Entities use the same helper.

Rejected: hashing *every* key (breaks readability of the most-used column and
changes every existing row); a separate `lookup_key_hash` column with the unique
index moved onto it (a migration and a second identity to keep in step, for a
case that affects well under 1% of values).
