# ADR 0020 — Switching sources off, and choosing sources for one search

Status: accepted (2026-09-24)

## Context

v1 let an admin switch any source on or off (Admin → Sources). v2 had the column
(`sources.is_enabled`) but only the feed scheduler read it: a lookup, Refresh, expansion or batch
asked a switched-off reputation source anyway, and there was no way to switch one off except feeds.
Separately, VirusTotal's free tier is 4 requests a minute; an analyst who only wants a quick OTX
answer had no way to leave VirusTotal out of one search. v1 never had that (its search-page switch
was "live sweep of feeds" vs "database only").

## Decision

1. **The admin switch is honoured by every request path**: first lookup, Refresh, the viewer's
   "would this send a request?" check (`planned_requests`), expansion, the CVE path (NVD) and batches
   (which run through `lookup`); the scheduler already honoured it. `PATCH /sources/{slug}
   {"enabled": …}` (new permission `source:admin`, admin only, audited as `source.update`) and
   `banteay source list|enable|disable`. `PATCH /feeds/{slug}` flips the same column.
2. **Switching off stops new requests; it does not erase history.** A stored answer was true when it
   was fetched, so it stays in the case file and the aggregate, marked `enabled: false` on its source
   line. Removing it from the verdict would need a decision about what the verdict means, and is not
   what v1 did.
3. **One search can name its sources**: `lookup(only=…)`, `GET /lookup?sources=virustotal&sources=otx`,
   `banteay lookup x --sources virustotal,otx`. It only narrows: a switched-off source cannot be
   chosen. A name that does not exist, is switched off, or covers nothing of the indicator's type is
   refused before anything is sent (`SourceSelectionError` → 422 `bad_sources`). It applies when a
   request is made; an indicator already stored is still served from the database without asking
   anyone. A Refresh with chosen sources updates those and leaves the others' stored answers as they
   were. The cooldown stays per indicator.
4. **Who was not asked is recorded.** Each left-out supporting source gets a job event with status
   `disabled` or `excluded`; the case file keeps each event's status (ADR 0019), and the assessment
   says "VirusTotal was not asked: an admin has switched it off" / "… left out of this search", so a
   narrowed search is never mistaken for a complete one.

## Consequences

* If every source that covers a type is switched off, the lookup is `unsupported` with that reason.
* Not built: per-batch source selection, and excluding a switched-off source's stored answer from
  the verdict.
