# ADR 0013 — Feed adapters: KEV, NVD, RSS

**Status:** accepted · **Date:** 2026-09-20 (migration 004)

Reputation adapters answer "what do you know about *this* indicator?". Feeds answer "what is new?".
They differ in shape, so they get their own protocol instead of bending `SourceAdapter`.

## Decisions

1. **`FeedAdapter.collect()` is a lazy generator of `FeedBatch`, one per HTTP request.** The pipeline
   reserves quota *before each `next()`*, so a limit hit mid-run stops cleanly instead of after the
   requests were already sent. A non-answer batch (`error`, `rate_limited`, ...) cannot carry items
   (enforced by the contract). Adapters keep the same rules as ADR 0010: never raise, never import
   `db`/`repository`, hold no per-request state on `self` (NVD returns an immutable `_Page`).
2. **Two item kinds.** `vulnerability` → `entities` (ent_type `cve`) + `cve_facts`. `report` →
   `intel_reports` + `report_nodes` (indicators found in the text) + `node_sightings`.
3. **CVE facts are typed columns merged across sources** (`cve_facts`, `field_sources` = provenance),
   same mechanism as IP/domain facts. KEV supplies exploitation, due date, ransomware use; NVD supplies
   CVSS, CWE, description. Entity name, description and severity are **derived from the merged row**,
   so the result is identical whichever feed ran first (tested both orders). `in_kev` may only ever be
   `True` (a feed cannot assert "not in KEV").
4. **Severity** = CVSS×10 (v3.1 over v2); a KEV entry floors it at 80, known ransomware use at 90.
5. **CVE on demand.** A CVE lookup that misses the DB asks NVD once (`fetch_cve`); an unknown CVE is
   `200 totalResults 0` from NVD, mapped to `not_found`. Cooldown and DB-first rules are unchanged.
6. **Feeds are untrusted XML.** `defusedxml` with `forbid_dtd=True`; bodies capped at 10 MB; hostile
   documents (billion laughs, XXE, external DTD, parameter entities) give an `error` batch and write
   nothing. Tested, plus 27,000 corrupted responses with zero raises.
7. **Victim data.** Ransomware trackers put victim addresses and phone numbers in descriptions. Those
   feeds default to `store_text: False`: title and link only. A per-feed switch, not a global rule.
8. **Keying.** `intel_reports.url` is unique. RansomLook links every victim to its group page, so it is
   keyed `link#guid` (`unique_by_guid`); v1 silently overwrote. Unchanged items (same content hash)
   are not rewritten or re-extracted.
9. **Report indicators** are extracted from title + summary + body, skipping non-sendable values
   (ADR 0004), capped per type (see the 2026-10-20 addendum). CISA writes CVE ids with U+2011; folded to `-` for feed text.
10. **`fetch_archive`** keeps the newest 3 bodies per source+url and skips an unchanged body.
11. **`merge_facts`** no longer re-stamps provenance when the *same source* repeats the *same value*,
    otherwise every feed re-run rewrote every row to move a timestamp (found by the re-run test).

## Measured findings

* CISA advisories RSS returns **403 to every Python request** (User-Agent, Accept, HTTP version make no
  difference; `curl` gets 200): a TLS-fingerprint bot filter. The adapter parses the recorded feed
  correctly, but it is **not registered**; impersonating a browser fingerprint to defeat a bot filter
  is out of scope. Add `CISA_ADVISORIES` to `RSS_FEEDS` from a network CISA does not block.
  **Addendum 2026-09-24:** the same code got 200 from CISA, so the block is network-dependent; CISA is
  now registered. A 403 shows as an `error` batch for that feed only.
* **Addendum 2026-09-24 — v1's feed list ported.** v1 had 15 RSS feeds (13 of them admin-added through
  its UI). Each was fetched once through `RSSAdapter`; the 13 that answered are registered in code, each
  with a recorded fixture and a parametrised parse test. Grades: CISA A; vendor research (Talos, Unit 42,
  Microsoft, CrowdStrike, abuse.ch) B; news (BleepingComputer, Dark Reading, The Hacker News, The Record,
  Krebs) C. Not registered: SecurityWeek (403, curl too) and hnrss.org (connection timeout, curl too).
  The Record's URL is `/feed` because `/feed/` is a 308 and the fetcher does not follow redirects.
  CrowdStrike and abuse.ch items carry no description, so they add titles and links only. Adding feeds
  from the UI (v1's "admin-added") needs a sources table and admin routes: Step 5.
* **Addendum 2026-09-24 — RSS text handling corrected.** Extraction ran on the first 4000 chars only,
  while research posts put their IOC appendix last (Talos lost 364 of 396 indicators). Now: `body` keeps
  the full text (≤ 100,000 chars) for extraction, `summary` is a ≤ 500-char lead, the repository stores
  8000 as `excerpt`. Table cells are separated (glued cells invented domains). `FeedItem.url` must be
  absolute http(s) (the UI renders it); relative links resolve against the channel link. Repeated links
  in one document get `#guid`. An impossible date is dropped instead of the item (repair, ADR 0007).
* Live (2026-09-20): KEV 1 request → 1716 CVEs; ransomware.live → 200 reports, 40 indicator links;
  `CVE-2024-3400 --refresh` → NVD CVSS 10.0 merged with KEV facts.
* **Addendum 2026-09-24 — what a feed links.** Each feed has `own_hosts` (its homepage's domain plus
  extras such as `cisco.com` for Talos, `dhs.gov` for CISA); `extract_iocs(own_hosts=…)` drops that
  site with its URLs and addresses, unlike the global stoplist, which keeps a URL on a stoplisted host
  (`github.com/evil/kit` is intelligence). Bare hosting platforms and antivirus detection names
  (`W32.<hex>-95.SBX.TG`: .tg is a real TLD) are never domains. Leak-site trackers set `names_victims`:
  what they name is linked with `report_nodes.role = 'victim'` (migration 008), records no sighting and
  is not counted as an indicator. A changed report, or any report with `--reextract`, has its links
  replaced, so an extraction fix also removes what the old code linked. Indicators left with no link
  and nothing else referring to them are removed by `banteay feed prune`; two integrity checks guard
  this (`feed_nodes_are_still_linked`, warning; `victim_links_record_no_sightings`, error).

## Known gaps

* A CVE case file shows verdict `UNKNOWN` and "last analysed never": no reputation source has an opinion
  on a CVE, and the served-from label should say "last updated from feeds". Needs a CVE-specific header.
* `merge_facts` read-then-insert race outside the lookup path (two feeds creating the same fact row
  concurrently) is covered by a real-connection test that passes today; keep it.
* Scheduling (cron/`--every`) and ATT&CK reference seed are not built.

## Addendum (2026-10-20): the cap is per type

One cap of 100 per report cut the wrong things, because extraction returns URLs first. Measured live on
2026-10-20: Talos "China-nexus UAT-11587" has 187 indicators (70 URLs, 63 SHA-256, 29 file names, 22
domains) and kept the URLs while losing most of the hashes; "Microsoft Patch Tuesday for October 2026"
names 193 CVEs and kept about half. Now each type has its own cap (`MAX_INDICATORS_PER_TYPE = 250`),
and an overall one (`MAX_INDICATORS_PER_REPORT = 1000`) still stops one bad item from creating thousands
of nodes. Non-sendable values no longer use up a place. The old test asserted `<= 100` over
`*.example.net` names, which are never extracted, so it could not fail; the new tests use real-shaped
names and failed before the change (99 of 150 URLs, then no hashes). Existing reports keep their old
links until they change or are re-extracted (`banteay feed run <slug> --reextract`).
