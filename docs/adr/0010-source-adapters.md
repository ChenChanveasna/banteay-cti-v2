# ADR 0010 — A source adapter is fetch + parse, returns data, never raises

**Status:** accepted · **Date:** 2026-09-20

## Context

"Adapter" was used loosely ("adapter = parser?"). It is more than a parser, and the
difference is where the bugs were in the previous build: keys unreachable from
adapters, errors that looked like "never tried", three fields kept out of a 25 KB
response, relations written from a worker thread.

## Decision

An adapter is **fetch + map + parse + return**:

1. **fetch** one HTTP request with the source's key, timed;
2. **map** outcomes to statuses: 404 -> `not_found` (an answer), 429 ->
   `rate_limited`, 401/403 -> `error` (403 is also a premium-only endpoint),
   timeout / 5xx / bad JSON -> `error`;
3. **parse** with *pure functions* (no network, clock or DB) into the platform's
   shape, so they run offline against recorded responses;
4. **return** a validated `Observation` (or `RelationPage`). Never an exception:
   one guarded boundary catches everything, because the input is untrusted.

Rules that follow:

* **No database.** Adapters run on worker threads (ADR 0002); they get a resolved
  key string and return plain data. A test walks each adapter module's imports and
  fails on `banteay.db`, `banteay.repository` or `sqlalchemy`. Only
  `sources/catalogue.py` may touch the repository.
* **Nothing leaves the building** (ADR 0004). `precheck` runs *before* any request:
  unsupported type, then non-sendable value, then missing key - in that order,
  because `no_key` describes our setup and must not be reported for a value that
  would never have been sent.
* **Errors keep the evidence.** An unparseable 200 becomes an `error` observation
  that still carries the raw payload (schema fix 3). `is_live` is True whenever a
  request was made, with a measured `latency_ms` - the old build reported
  `live=False, latency=0` for a real 401.
* **Per-request state is never stored on the adapter** (a `Retry-After` header on
  `self` would race across threads). It is returned with the response.
* **Verdict policy lives in one place** at the top of each adapter as named
  constants, and is this *source's* verdict only. Weighing sources is Step 4.
* **Two tiers.** `fetch` is one request and returns the object plus the edges it
  already asserts. `fetch_relations` returns one `RelationPage` (10 at a time,
  cursor-paged) and is called only when an analyst expands a group.
* **Volatile fields go under `evidence["volatile"]`** (excluded from the content
  hash), so `times_submitted` and vote counts cannot append a history row.

## Consequences

The base class stays tiny (`SourceSpec`, `precheck`, `non_answer`) until a second
adapter shows what is genuinely shared. `Relation`/`RelationPage` are new contracts;
a relation's target must be something layer 0 accepts as an indicator.

## Verified how

Recorded responses (`tests/fixtures/golden/`, offline); a fake transport for every
HTTP failure mode; 27,000 randomly corrupted responses through the whole adapter
with zero exceptions (the fuzz found `OverflowError` on `1e308` and a page-building
crash on a negative `count`, both fixed); an opt-in live suite (`pytest -m network`).

## Addendum — 2026-09-20: the shared base, extracted from two adapters

With AbuseIPDB written, the base was extracted from what BOTH adapters actually
needed (not from what VirusTotal alone suggested):

* `base.fetch_json` - the one timed GET: timeout and connection failure become
  `error` non-answers with `is_live=True` and a measured latency; returns an
  immutable `Reply` (status, body, latency, and only the whitelisted headers
  `retry-after` / `x-ratelimit-*`, so a credential can never ride along).
* `base.map_status` - 404 -> `not_found`, 429 -> `rate_limited`, 401/403 ->
  `error`, else `error`. The single source-specific part is a callback
  `error_of(body) -> (code, message)`: VirusTotal nests `{"error": {...}}`,
  AbuseIPDB lists `{"errors": [{...}]}` (both shapes recorded from the real APIs
  with `record_golden.py --bad-key`).
* `parsing.py` - total helpers for untrusted JSON (`dig`, `as_dict`, `to_datetime`,
  `hostname`, `non_negative_int`), fuzzed for totality.

What stayed per-source, on purpose: the response parsers, the verdict policy, and
the fact mapping. AbuseIPDB shares almost nothing there: it has no engines, so
"silence is not innocence" (0 reports -> `unknown`, never `benign`) is its own
rule. VirusTotal's 104 tests passed unchanged through the refactor and its live
suite passes against the real API afterwards.

Rate-limit headers are surfaced (AbuseIPDB) under `evidence["volatile"]["rate_limit"]`
so the pipeline can keep `source_quota_usage` honest without those numbers ever
counting as a change of answer.
