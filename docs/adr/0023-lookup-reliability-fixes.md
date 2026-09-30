# ADR 0023 — Lookup reliability fixes: CVE scores, URL hosts, report corroboration

Status: accepted (2026-09-30) · no migration

## Context

Using the product end to end as an analyst (2026-09-30, live dev DB) found seven problems where
the output was wrong or misleading while nothing failed:

1. 1,724 of 1,726 CVEs had no CVSS score. The KEV feed writes `cve_facts` (vendor, due date, no
   score), and the CVE lookup treated "a `cve_facts` row exists" as "served", so NVD was never asked.
   The CLI's CVE profile also printed only name and description, hiding stored CVSS/KEV facts.
2. A new URL on a known-malicious domain (`http://facaai3.com/x`) was a bare UNKNOWN.
3. An indicator named in a Cisco Talos report and flagged by VirusTotal had the same confidence
   (50%) as one flagged by VirusTotal alone.
4. OTX `general` took 24.8 s for `facaai3.com` and > 60 s for a Talos-cited sha256 (measured,
   keyless); the 15 s default HTTP timeout cut it.
5. Searching "LockBit" found only ATT&CK software. Trackers name the group `Lockbit5` in report
   titles; the name search never looked at reports, and full-text search treats `lockbit5` as a
   different word from `lockbit`.
6. The CLI printed "served live from the sources" for `10.0.0.5`, next to "Not sent to any source".
7. The feed writer stored ATT&CK ids from prose as-is, so a post citing revoked `T1656` created a
   nameless stub instead of linking `T1684.001`.

## Decision

1. **A CVE is "served" only once NVD has filled it** (`field_sources` has an `nvd` entry). A
   KEV-only row is fetched from NVD on first lookup, under the same cooldown. The CLI profile shows
   the CVE facts block.
2. **A URL's case file carries `host`**: the host's stored verdict, score and confidence, from the
   database only (no request). It is shown beside the URL's verdict and **never counted in it**: a
   malicious host can serve a clean page and a clean host a phishing path. The assessment adds a
   judgment finding citing `host:<lookup_key>`, which the validator accepts.
3. **Reports corroborate, they do not vote** (aggregate rule 6). A grade A/B publisher naming the
   indicator (`role = mention`, never `victim`) adds half its weight to the confidence's evidence
   weight, at most 2 publishers, and only when sources already flag it without disagreement. The
   score and verdict never move: the extractor links every indicator in a post, including sites the
   post only mentions. Grade C (news, trackers) does not count: re-reporting adds no independent
   evidence. Measured effect: VirusTotal alone 50% → VirusTotal + Talos 57%.
4. **Per-source HTTP timeout** (`SourceSpec.timeout_seconds`, code-only). OTX gets 40 s, under the
   45 s lookup cap so the lookup does not give up first.
5. **A free-text lookup also returns the newest 5 matching reports** and their total; a single
   plain word is matched as a word prefix (`to_tsquery('english', 'lockbit:*')`), several words keep
   the web-search syntax. This also applies to the Reports page search.
6. The CLI says "nothing sent" and "refresh not applicable" for values that never leave the platform.
7. **The feed writer resolves revoked ATT&CK ids** with `resolve_attack_id` before writing, as the
   lookup already did. The one existing stub (T1656) was re-pointed to T1684.001 and removed by hand.
   `T0068` (ICS matrix) stays a warning: it is a real id the Enterprise reference data lacks.

## Consequences

* The first lookup of each KEV CVE spends one NVD request (keyless limit 5 per 30 s).
* A slow OTX answer now makes a lookup take up to 40 s instead of failing at 15 s.
* Not done: ransomware group names in tracker titles are still not entities of their own, so
  "which victims did LockBit post" is answered by report search, not by the graph.
