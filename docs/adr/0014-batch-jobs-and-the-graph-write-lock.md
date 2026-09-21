# ADR 0014 — Batch lookups on the job model, and the graph write lock

**Status:** accepted · **Date:** 2026-09-21 (no migration)

A batch is an analyst's pasted list (a firewall export, an incident's IOC list) looked up as one unit.
`jobs.kind = 'batch'` and `job_targets` already existed for it; nothing new in the schema.

## Decisions

1. **One `batch` job, one `job_targets` row per line, and each line goes through the ordinary
   `lookup()`.** A batch therefore obeys every rule of a single lookup (database first, the Refresh
   cooldown, a failed source never displaces a good answer, ADR 0004). Each line's lookup writes its
   own `lookup` job; that keeps the per-indicator cooldown and the case file's "last job" working with
   no batch special case. Rejected: fanning out inside the batch job (a second copy of the lookup
   logic, and the cooldown query would have to learn about batches).
2. **Create and run are separate.** `create_batch` parses, `detect()`s, de-duplicates by `lookup_key`
   and stores every line (`pending`, `duplicate` of line N, `invalid` for free text or a line over
   8192 characters). It sends nothing. `run_batch` works through `pending` lines and **commits after
   every line**, so progress is visible and a crash or Ctrl-C loses at most one line; running it again
   resumes. Input over the caps (4 MB, `BANTEAY_BATCH_MAX_TARGETS` = 1000 lines) is refused whole,
   never silently truncated.
3. **Quota: wait or pause, never half-answer.** Before each line, `planned_requests()` says which
   sources `lookup()` would call, and `quota.peek()` says whether any is exhausted. If one is, the batch
   sleeps until the window resets (`wait_for_quota`, bounded by `max_wait_seconds`, default 90 s) or
   **pauses**: job back to `queued` with `parameters.paused = {reason, retry_after_seconds}`, the line
   stays `pending`. Running the lookup anyway would store VirusTotal's absence as the answer and the
   cooldown would then block the retry. `peek` is advisory; `reserve` stays the atomic authority, and a
   `rate_limited` lookup result (NVD path) also sends the line back to `pending` and pauses.
   `planned_requests()` mirrors `lookup()`'s decision order; a parametrised test holds the two equal.
4. **Two workers can run one batch.** A line is claimed with `SELECT … FOR UPDATE SKIP LOCKED` in the
   transaction that processes it; a dead worker's claim is released by its rollback. The job row is
   locked only briefly at the end of each line, and `cancel_batch` skips claimed lines, so there is no
   lock cycle. Counters are recomputed from the targets when the job finishes.
5. **A lookup that raises marks one line `error`, not the batch.** It runs in a SAVEPOINT, so even a
   statement that aborts the transaction is rolled back to that line (tested with `SELECT 1/0`).
6. **A line that sent nothing is not `fetched`.** `10.0.0.1` makes `lookup()` return `fetched` with
   every source `unsupported`; the batch records it as `unsupported` with the block reason.
7. **Target statuses are a vocabulary** (`validation.checks.JOB_TARGET_STATUSES`, used by the batch
   code), audited by `job_target_statuses_are_known`; `finished_batches_have_no_pending_targets`
   catches a batch reported done while lines were never looked up.

## The graph write lock (a bug in `lookup()` found by the batch tests)

Two workers on one batch deadlocked (`DeadlockDetected`) in 5 of 5 runs. Cause: `facaai3.com`'s answer
creates `ipv4:154.23.182.117` (its A record) while the IP's lookup creates nodes the domain's also
names — the same unique keys inserted in opposite orders. This is not batch-specific: two analysts
looking up related indicators at once hit it too (a plain-`lookup()` test raised it in 2 of 4 runs).

Fix: `repository.graph.lock_graph_writes()` takes one transaction-level advisory lock
before the first graph write in `lookup()` and `expand()`. It is taken **after** the network fan-out,
so what is serialised is milliseconds of inserts, never a slow source. With it: 8 of 8 batch-worker
runs and 3 of 3 related-lookup runs pass. Cost: persists across the whole app are serialised until
each transaction commits; for a batch that is one line's writes.

## Known limits

* A batch runs in the process that calls `run_batch` (the CLI today). There is no background worker
  yet; Step 5's API will need one (it can simply call `run_batch`, several at once if wanted).
* ~~Feed runs (`run_feed`) do not take the graph write lock.~~ **Fixed (addendum below).**
* `paused` does not reschedule itself; something must call `run_batch` again after the wait.
* One value per line: a CSV row or a sentence is an `invalid` line, not parsed for indicators.

## Addendum (2026-09-21) — feeds take the lock too

Reproduced before fixing: a feed report naming `154.23.182.117` and later `facaai3.com`, run against two
lookups of `facaai3.com` (which writes the domain first, then its A record), raised `DeadlockDetected`
in the lookup in **15 of 15** attempts. (A first attempt showed 0 of 15 only because the domain sat past
the 100-indicator extraction cap and was never written.)

`run_feed` now fetches every page first — quota still reserved before each request — and then writes
all of them under `lock_graph_writes`; `sync_cve` takes the lock after its single request. The lock is
transaction-level, so taking it at the first write would have held every analyst's lookup behind the
rest of the feed's network time. After the fix: 0 of 15; the regression test fails with the lock removed.
