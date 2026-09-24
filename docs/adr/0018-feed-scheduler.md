# ADR 0018 — Feed scheduler

Status: accepted (2026-09-24)

## Context

Feed data reaches analysts in three places: the "reported in" list on an indicator's case file, the
report browser (`GET /reports`) and the dashboard. All three show whatever the last feed run stored,
and until now a feed ran only when an admin pressed Run (`POST /feeds/{slug}/run`, `banteay feed run`).
Left alone, the data goes stale. `jobs.kind` has allowed `'scheduled'` since migration 001, but nothing
used it.

## Decision

`pipeline/schedule.py`. No migration.

1. **Interval per feed, in code**: `spec.config["every_seconds"]`. RSS feeds hourly (one request each,
   a few new items an hour at most); CISA KEV every six hours (one 1.7 MB request); **NVD 0 = not
   scheduled**. NVD's collection window is every CVE modified in the last 24 hours, thousands a day,
   and the product only needs a CVE when someone looks it up, which `sync_cve` already does on demand.
2. **A feed is due when its last run of any kind started at least one interval ago.** Measured from the
   last *attempt* (manual or scheduled, successful or failed), the same rule as the Refresh cooldown:
   a failing feed is retried once per interval, not once per tick, and a manual run resets the clock.
   The last run is `jobs WHERE kind='feed' AND source_id=…` via the existing index
   `idx_jobs_source (source_id, started_at DESC)`. Scheduled jobs keep `kind='feed'` and are marked
   `trigger='schedule'`, so every existing query over feed jobs still sees them.
3. **Admins switch a feed off, not retime it**: `sources.is_enabled` (already in the schema, and
   `register_sources` never overwrites it). `PATCH /feeds/{slug} {"enabled": false}`, audited as
   `feed.update`. A disabled feed can still be run by hand. `GET /feeds` shows each feed's interval,
   last run, next due time and whether it is due; `banteay feed schedule` prints the same.
4. **One tick at a time across processes**: a tick takes a session-level advisory lock
   (`SCHEDULER_LOCK`) on its own connection with `pg_try_advisory_lock`, and skips if another process
   holds it. Two servers, or `serve` plus a cron `banteay feed run-due`, never collect a feed twice.
   The lock number must differ from `GRAPH_WRITE_LOCK`: the tick holds its lock while `run_feed` takes
   the graph lock, and the first version shared the number and deadlocked (caught by the first test run;
   a test now asserts they differ).
5. **A crash still leaves a record.** `run_feed` turns network and parse problems into a failed job
   itself. Anything else that raises (a database error) is rolled back and replaced by a `failed` job
   with the exception in its events; otherwise the feed would look never-run and be retried every tick.
   One feed crashing does not stop the others.
6. **Where it runs**: a daemon thread started by `banteay serve` (in that process, not inside the app,
   because `uvicorn --reload` re-imports the app on every save), first tick at start, then every 60 s.
   `--no-scheduler` turns it off. `banteay feed run-due` runs one tick for cron. Feeds run one after
   another on one session (ADR 0002).

## Consequences

* A fresh server collects every scheduled feed within its first minute, then hourly (RSS) and every six
  hours (KEV). A restart does not re-run anything that is not due.
* The API process now makes outbound requests on its own. Only keyless feeds are scheduled today, and
  each spends its own courtesy quota (`source_quota_usage`), never a reputation source's.
* Not built: changing an interval at run time, per-feed retry backoff beyond "once per interval",
  scheduled *searches* (re-running an analyst's saved lookups) and alerting on what is new.
