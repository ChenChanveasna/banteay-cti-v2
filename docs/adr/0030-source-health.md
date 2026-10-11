# ADR 0030 — Source health: is each source answering?

Status: accepted (2026-10-11) · no migration · roadmap Tier 2

## Context

A failing source is invisible in Banteay by design: lookups are served from the database whatever
the age (ADR 0012) and a failed Refresh keeps the previous answer (ADR 0005). So when OTX timed out
on every request at 15 s (fixed in ADR 0023), nothing on screen said so. Every request already
leaves a structured event on its job (`jobs.events`: source, status, live, latency_ms, http_status,
message): lookups, Refresh, batches (each target is a lookup), expansions and feed runs.

## Decision

1. **Read the job log; store nothing new.** `repository/health.py` reads the events that name a
   source; `pipeline/health.py` classifies and summarises them. 44 ms for 30 days of the dev
   database [measured].
2. **What counts as a request** (`classify`): status ok, not_found, error or rate_limited, with a
   request really sent. Switched off, no key, unsupported value and served-from-database are not
   requests. `rate_limited` with no request sent is **our own budget** refusing (`quota_refused`),
   shown apart and never counted as the source's failure. A timeout is an error whose message says
   "did not answer within" / "did not finish within" (the adapters' and the fan-out's own words),
   counted apart. Malformed events are ignored, never fatal.
3. **Status, first matching rule wins** (`assess`, knobs at the top of the file): off (switched off)
   → no_key → idle (no request in the window) → **failing** (the last 3 requests failed) →
   **degraded** (≥ 20 % of ≥ 5 requests failed, or p95 latency ≥ 80 % of the source's own timeout)
   → ok. Each status comes with its reason in words. Latency percentiles are nearest-rank.
4. **Two logging gaps closed**, so the log is complete from now on: an expansion's event now
   carries `status`, `live`, `latency_ms`, `http_status` (older ones are read by their level), and a
   feed run our budget refused carries `status: rate_limited, live: false`.
5. **Interfaces:** `GET /api/v1/sources/health?days=1..90` (`intel:read`, like `/sources`: it is the
   job log summarised, no secrets), CLI `banteay source health [--days N]`, and an Admin →
   **Source health** tab (status with reason, answered, failures and timeouts, typical / slowest-5 %
   speed against the timeout, last answer and last failure, and the last 20 requests as a strip).

## Findings on real data (2026-10-11)

* **ransomware.live: one request took 26.6 s against a 15 s timeout.** httpx's timeout limits each
  network operation (connect, each read), not the whole request, so a server that drips its
  response can run past it. The panel shows it as degraded. Not changed here: a wall-clock limit
  per feed request would be a separate change.
* OTX's old 15.1 s timeout is visible in the 30-day window, as it should be.

## Verification

39 tests: rules (what counts as a request, timeouts, streaks, minimum requests, slow-near-timeout,
precedence, nearest-rank percentiles; property test over random histories), database (a source
failing three lookups in a row is failing while its old answer is still served; a served lookup is
not a request; expansions record status and latency; a quota refusal is "held back"; the window;
switched off), API (viewer reads, window bounds, anonymous refused, no key in the answer), and a
fuzz over any event shape (found and fixed: a non-string status raised `TypeError`; a boolean
latency was taken as a number). Also found by a test: `round(95.5)` is 96 in Python, which made p95
of 1..100 come out as 96; now `ceil`, checked against exact integer nearest-rank for every list
size 1–499. Checked in a browser as a viewer.

## Consequences

* Not built: an alert when a source turns failing (it would fit the Telegram alerts, ADR 0028);
  history of health over time (it is recomputed from the window each time).
