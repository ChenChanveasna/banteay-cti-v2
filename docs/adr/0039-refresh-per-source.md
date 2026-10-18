# ADR 0039 — Refresh per source, and re-fetching expanded groups

Status: accepted (2026-10-18) · no migration · build order Step 4 (the last two open items)

## Context

ADR 0012 cooled Refresh down **per indicator**: after any lookup that sent a request, Refresh was refused
for 300 s, whatever was asked. Two limits were written down then (ADR 0012, ADR 0016):

* a source that was **not** asked still had to wait. VirusTotal refused by its 4-per-minute quota, or
  not asked for want of a key, could not be asked until OTX's and RDAP's cooldown ended; a search that
  asked AbuseIPDB only (`?sources=abuseipdb`, ADR 0020) locked VirusTotal out for 5 minutes;
* Refresh re-ran tier 1 only. A group an analyst had expanded ("Communicating files (66)") kept its
  old page after a Refresh, so new co-hosted domains or files were only found by expanding again.

## Decision

1. **Each source cools down on its own**, from the last time it was really sent a request for this
   indicator. A lookup job records those sources in `parameters.asked` (the sources whose request was
   planned and sent; a source refused by quota, without a key, switched off or left out is not in it).
   `repository.reads.last_asked()` reads the newest per source; it replaces `last_live_attempt()`.
   Expansion jobs have no `asked`, so expanding never starts a cooldown (unchanged). `sync_cve` records
   `asked: ["nvd"]`.
2. **A Refresh asks the sources that are not cooling and skips the rest.** Each skipped source gets a
   job event (`status: cooldown`, "not asked - asked recently; it can be asked again in 240s.") and
   `plan[slug] = "cooldown"`; its last answer stays. The Refresh is refused (429, `retry_after` = the
   earliest moment one becomes free) only when **every** source it would ask is cooling. "Would ask" =
   covers the indicator, switched on, inside `?sources=`, and would really send a request
   (`will_request`: has its key, the value is public). A source without a key is therefore never what
   keeps the button enabled.
3. **The case file says which sources are cooling**: `refresh.cooling = {slug: seconds_left}` beside
   `available` and `retry_after_seconds`. `build_casefile` takes the lookup's adapters and `key_for` so it
   decides "would ask" the same way the lookup does (`casefile.refresh_sources()`).
   `planned_requests()` (batches, the viewer check) leaves out cooling sources the same way, and
   `test_planned_requests_agrees_with_what_lookup_then_does` still holds them together.
4. **A Refresh re-fetches the first page of every group an analyst expanded** (a `relation_expansions`
   row with a `last_success_at`), for each source the Refresh asks. Rules:
   * one request per group, reserved **after** the sources' own requests, so a group never takes the
     quota a verdict needed; a group the quota refuses is skipped with a warning event
     (`live: false`, so source health does not count it) and `groups[...] = "rate_limited"`;
   * pages run in the same fan-out and wall-clock limit as tier 1 (ADR 0002: plain data in and out);
     a page that hangs or raises becomes an `error` page, never an exception;
   * written like an expansion: edges through `write_relations`, the attempt in `relation_expansions`
     as a **first page** (counts start over: "10 of 66"; edges from pages loaded earlier stay in the
     graph, since Refresh never deletes edges; "load more" continues from the new cursor); a failed page
     records only the attempt and keeps the last good counts;
   * outcomes in `jobs.parameters.groups` (`{"virustotal/resolutions": "ok"}`) and one event per page;
   * only a Refresh does this. A retry after a lookup that stored nothing asks the sources, not their
     groups.

## Consequences

* After `?sources=abuseipdb`, VirusTotal can be asked at once; after a quota refusal, VirusTotal can be
  asked as soon as its quota allows (the next minute), not after OTX's cooldown.
* A Refresh costs more: VirusTotal object + 1 request per expanded group (a domain with resolutions and
  communicating files expanded = 3 of the 4 per minute). Scheduled searches run with `refresh=true`
  (ADR 0022), so an hourly search on an expanded indicator spends those requests every hour; in return a
  scheduled run now sees new co-hosted domains and files.
* Jobs written before this change have no `asked`, so they cool nothing. For the first 5 minutes after
  upgrading, one Refresh may ask a source again early; nothing else changes.
* The cooldown is still per (indicator, source), not per (indicator, source, group): re-fetching a group
  from the graph page is an expansion and is never cooled down (unchanged).
