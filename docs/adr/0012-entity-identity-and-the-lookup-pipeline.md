# ADR 0012 — Entity identity, and the lookup pipeline

**Status:** accepted · **Date:** 2026-09-20

## Part 1 — Entity identity (migration 003)

Found by probing before designing: `upsert_entity` built its own lowercased `lookup_key`, so 5 of 5
catalogue types (CVE and every ATT&CK type) were unfindable by their own indicator, and `ent_type`
was free text (one actor became four node types). Decision: `EntityType` is the vocabulary
(`indicators/types.py`); `entity_lookup_key()` (`indicators/entities.py`) is the one place a key is
built - catalogue entities via `detect()`, named entities via a normalised name; the database
guarantees the shape (CHECK on `entities.ent_type` and `nodes.node_type`), integrity checks guarantee
membership and `ent_type == node_type`, and `verify_canonical_drift` now covers entities (it only
covered observables, which is how this went unnoticed). Also fixed: `find_node` returned an integer
while annotated `Node | None`.

## Part 2 — The lookup pipeline (`banteay.pipeline`)

`lookup(session, query, refresh=...)` is the whole flow, decided with the user:

1. `detect()`. Free text -> `keyword` (name search is not built). CVE / ATT&CK id -> served from the
   graph if present, else `not_found`.
2. **DB first.** At least one *answered* observation -> served, **whatever its age**, no API call.
3. Else, or on Refresh: fetch. A known indicator is **cooled down server-side**, measured from the last
   job that *sent a request* (`parameters.live`), so a lookup that failed for want of a key does not
   lock out the retry.
4. **Plan on the calling thread**: resolve keys, ask each adapter `will_request()`, reserve quota only
   for requests that will be made. **Fan out** on a thread pool with an indicator and a key string
   only (ADR 0002). **Persist on the calling thread**: observation, facts, edges (creating the nodes
   they name, verdict left `unknown`), named entities, one job event per source.
5. **Aggregate** (`pipeline/aggregate.py`, pure): only answered opinions count; silence, `not_found`
   and every non-answer are listed, never averaged in; reliability-weighted mean; verdict from the
   score (>=70 malicious, >=30 suspicious); a malicious-vs-benign split sets `disagreement` and
   confidence falls to the low 20s; confidence = `W/(W+1.5) * (0.4 + 0.6*agreement)`, always with a
   written rationale.

`build_casefile()` reads only the database and is the same structure served or live. "Last analysis
date" = the newest `checked_at` among current answers (ADR 0005 addendum).

**Quota** (`pipeline/quota.py`): one atomic `INSERT ... ON CONFLICT ... WHERE count < limit` per window;
both windows or neither (a refused day refunds the minute); reservations commit in their **own**
transaction because the requests are really spent whatever happens to the lookup; the provider's
reported remaining count (AbuseIPDB) can raise ours, never lower it. `expand()` (tier 2) reserves one
request and refunds it if the adapter turned out not to send one.

## A bug only real connections found

Quota reservation runs in its own transaction, and its rows reference `sources`. `ensure_sources`
registered missing source rows in the *caller's* transaction, invisible to the quota transaction, so the
**first lookup after a fresh deploy would have failed with a foreign-key violation**. The rolled-back test
fixture shares one connection and hid it; a test with two real threads and real commits found it.
`ensure_sources` now registers in an autonomous transaction too. Lesson kept in the tests: anything that
crosses a transaction boundary needs a real-connection test.

## Known limits (deliberate, recorded)

* The cooldown is per indicator, not per source: after an OTX-only lookup, adding a VirusTotal key
  needs the cooldown to pass before Refresh will query VirusTotal. (Changed by ADR 0039: per source.)
* Refresh re-runs tier 1 only; previously expanded groups are not re-fetched. (Changed by ADR 0039.)
* `merge_facts` reads-then-inserts the fact row; two sessions creating the *same node's* fact row at
  once can collide. Today `record_observation`'s per-(node, source) advisory lock serialises the
  lookup path (locks are taken in sorted-slug order, so it cannot deadlock), but other callers are not
  covered.
* `benign_context_from` knows each adapter's evidence keys; it lives in one tested function.
* Aggregation weights are the sources' static `weight`; no per-type or per-indicator tuning.
* No HTTP API yet (Step 5); the CLI (`banteay lookup`, `banteay quota`) is the interface.
