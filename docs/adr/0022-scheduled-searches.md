# ADR 0022 — Scheduled searches: re-run a saved query and show what is new

Status: accepted (2026-09-25) · migration 009

## Context

v1 had "Schedule Run": save a query, run it every N minutes, diff each run against the one before.
v1's own notes record two lessons: its name watches ("LockBit", the commonest thing to schedule)
never checked anything new, because they only re-read the database; and a run with only diff
counters told the analyst nothing. v2 had the job kind reserved (`jobs.kind = 'scheduled'`, 001)
and nothing else.

## Decision

1. **A schedule** is a row in `scheduled_searches` (name, query, `every_seconds` 1 hour..30 days,
   `refresh`, `is_active`, `next_run_at`). The query cannot be edited: a new query would make the
   next diff meaningless, so it is a new schedule.
2. **A run is an ordinary job** (kind `scheduled`, `parameters.schedule_id`), so it has events,
   status and duration like every job. What it found is `scheduled_run_hits` (kind `node` or
   `report`, ref id, label and details *as at that run*). The run's counts and assessment are in
   `jobs.parameters.summary`.
3. **What a run looks at:**
   * an indicator, CVE or ATT&CK id goes through `lookup()` unchanged: database first, private
     addresses never sent, switched-off sources never asked, quota and the Refresh cooldown enforced.
     With `refresh` on (the default) a stored indicator is asked about again; that is one request
     per source per run, which is why the shortest interval is an hour. Hits: the indicator, every
     node it links to, and the reports that mention it.
   * a name is the name search plus the intel reports whose text matches it. It spends no quota:
     the feeds collect reports on their own schedule (ADR 0018). This is the case v1 got wrong.
4. **The diff** is against the previous **completed** run: a failed run found nothing, and diffing
   against it would make everything "new". A first run is the baseline and marks nothing new. For an
   indicator, a change of its verdict is reported as well as new/removed hits.
5. **The assessment** is rule-based (like ADR 0019): a one-line summary ("3 new since the previous
   run…", "Nothing changed…", "First run: baseline"), findings that name the new malicious or
   suspicious indicators, new reports and removed items, and recommendations that follow from them.
   It says only what the hits show.
6. **When runs happen:** the scheduler thread in `banteay serve` (ADR 0018) runs due feeds and then
   due schedules each tick, the schedules under their own advisory lock (…5903), one after another,
   each committed on its own. A run moves `next_run_at` on by the interval *before* it starts, so a
   failing query is retried once per interval, not every minute. "Run now" runs one inside the
   request and also moves the next run on.
7. **Permissions:** any logged-in user can read schedules and runs. Creating, changing, running and
   deleting needs `schedule:write` (analysts and admins), because a run can spend quota. Every change
   is audited (`schedule.create|update|run|delete`). Deleting a schedule deletes its runs.

## Consequences

* A schedule does not belong to its creator: any analyst can pause or delete any schedule
  (`created_by` is shown). Fine for one team; revisit if the tool is shared more widely.
* Refresh on an indicator is subject to the per-indicator cooldown (300 s), so two schedules on the
  same indicator do not double the requests within five minutes.
* Not built: e-mail/alert notifications (descoped in v1), an LLM narrative, export of a run,
  a CLI for schedules (`banteay feed run-due` covers only feeds).
* Tested: 11 pipeline tests (baseline, new link, name watch with no request, refresh vs stored,
  removed items, a failed run is not the baseline, verdict change, the tick, a crash still moves
  the schedule on, interval limits; a mutation that never marks anything new fails two of them),
  9 API tests (the whole life of a schedule, viewer refused, hostile input, unknown ids).
