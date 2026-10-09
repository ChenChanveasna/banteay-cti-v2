# Roadmap — what to build next, and why

Written 2026-09-30 after using the whole product end to end as an analyst would (CLI lookups,
analysis, graph, feeds, quota, the API route list) against the live dev database, and comparing
it with open-source and commercial CTI platforms. Those platforms are **references for ideas
only**: each idea below was judged on whether it is useful for this product and feasible here
(one small VM, 2.9 GB RAM, free API tiers, a capstone timeline).

Effort figures are estimates, not measurements. Each feature gets its own branch, tests, and an
ADR, like everything in `00-BUILD-ORDER.md`.

---

## Where the product stands

**What it does well today:** answers "is this indicator bad, and why?" with a verdict that can be
checked source by source, at zero cost, with nothing internal ever sent out. Comparable to
IntelOwl for lookups, with a better explanation of the score.

**What it does not do yet:** help with "what should I do next, and what changed?" — no human
correction of a wrong verdict, no alerting, no way to take data to another tool.

**Positioning — keep this:** do not try to become a small OpenCTI. The strengths are the
explainable score, zero-key mode, the Cambodia-relevant data (the APT-Q-27 attribution, the Khmer
file names) and the small footprint.

### Problems found by the review — all fixed (ADR 0023)

| # | Problem | Fixed by |
|---|---|---|
| 1 | 1,724 of 1,726 CVEs had no CVSS (KEV row counted as "served", NVD never asked) | CVE served only once NVD has filled it |
| 2 | A URL on a known-malicious domain showed as a bare UNKNOWN | Host verdict shown beside the URL's, never counted in it |
| 3 | A report naming an indicator did not change its confidence | Grade A/B publishers raise confidence (not score) |
| 4 | OTX timed out at 15 s (measured up to 24.8 s) | Per-source timeout, OTX 40 s |
| 5 | "LockBit" search found no reports | Keyword lookup searches reports, one word matches as a prefix |
| 6 | CLI said "served live" for a private IP that was never sent | Says "nothing sent" |
| 7 | Revoked ATT&CK ids from feeds became nameless stubs | Feed writer maps them to the current id |

Still open from the review: ransomware group names in tracker titles (`Lockbit5`) are not
entities of their own, so "which victims did LockBit post" is answered by report search, not the
graph.

---

## Tier 1 — high value, fits the current schema, weeks not months

Suggested order: warninglists → analyst verdict → EPSS → score decay → alerts → STIX export.

| Order | Feature | Effort | Why this order |
|---|---|---|---|
| 1 | Warninglists | small | biggest cut in false positives for the least code; works offline |
| 2 | Analyst verdict + notes | medium | a human can correct a wrong verdict |
| 3 | EPSS | small | one keyless adapter, follows the CVSS fix |
| 4 | Score decay | small | one function, builds on the `stale` flag |
| 5 | Alerts | medium | makes scheduled searches useful without opening the UI |
| 6 | STIX 2.1 export | medium | data can leave for other tools; good demo |

### 1. Warninglists — known-benign infrastructure

**Done 2026-10-03 (ADR 0024).** Lists are typed benign / scanner / context; only the first two weigh
against blocking, and benign lists match exact names only.

* **Problem:** since GreyNoise was dropped, the only "this is normal infrastructure" signals are
  AbuseIPDB's whitelist and VirusTotal popularity. Google DNS, Microsoft 365 and AWS addresses can
  look suspicious.
* **Feature:** check every indicator against public lists of known-good things (top domains,
  cloud-provider IP ranges, public resolvers, CDN ranges) and show "Listed in: Microsoft Office 365
  IP ranges".
* **Reference:** MISP warninglists (free JSON files on GitHub, ~100 lists).
* **Fit:** download once, store locally, match offline — zero-key mode keeps working. Feeds the
  existing `benign_context` counterweight in `pipeline/aggregate.py`; shown as evidence, never a
  silent override.

### 2. Analyst verdict, false-positive flag, notes and tags

**Done 2026-10-03 (ADR 0025, migration 010).** Table named `analyst_verdicts` (not `analyst_opinions`,
to avoid confusion with the sources' `Opinion`); one team verdict per indicator, append-only.

* **Problem:** if VirusTotal wrongly flags our own domain, it shows "malicious" forever. Nobody can
  correct it or leave a note for colleagues.
* **Feature:** a user marks an indicator "false positive" or "confirmed malicious" with a reason,
  and adds notes and tags (`phishing-campaign-sept`).
* **Reference:** OpenCTI opinions and labels, MISP tags.
* **Fit:** new `analyst_opinions` table (who, when, verdict, reason), stored beside the source
  answers and never overwriting them, so history stays honest. Shown first in the case file.
  Analysts write, viewers read (RBAC server-side), every change audited.

### 3. EPSS — how likely a CVE is to be exploited

**Done 2026-10-09 (ADR 0026, migration 011).** Scores only the CVEs already in the graph (daily, and
with each NVD fetch); shown beside CVSS and KEV, never folded into them.

* **Problem:** CVSS says how bad a vulnerability is, not how likely it is to be attacked. Thousands
  of CVEs score 9.8; few are exploited.
* **Feature:** show EPSS, the probability of exploitation in the next 30 days ("Log4j: 94%, top
  0.1%"), and sort the CVE page by it.
* **Reference:** FIRST EPSS API (free, no key, updated daily).
* **Fit:** a keyless feed adapter like KEV; two columns on `cve_facts` (`epss_score`,
  `epss_percentile`).

### 4. Score decay — old evidence counts for less

**Done 2026-10-09 (ADR 0027, no migration).** The confidence ages per source from `checked_at` (IP/URL:
7 days then halves every 30; domain: 30 then 90; file hashes never); score and verdict never move.

* **Problem:** an IP that was a C2 server in March is probably reassigned by September, but its
  score stays at 97. The `stale` flag says so; the confidence does not.
* **Feature:** confidence decays with the time since a source last confirmed it; Refresh restores
  it if the indicator is still bad.
* **Reference:** OpenCTI decay rules, MISP decay model.
* **Fit:** one factor in `aggregate.py` from `checked_at` age. Fast for IPs, slower for domains,
  almost none for file hashes (a malicious file stays malicious). The rationale says "confidence
  reduced: last confirmed 90 days ago".

### 5. Alerts from scheduled searches

* **Problem:** scheduled searches find what is new (ADR 0022), but only someone who opens the UI
  sees it.
* **Feature:** when a run finds new items or a verdict changes, send an email or a webhook
  (Discord / Telegram / Slack).
* **Reference:** OpenCTI notifiers.
* **Fit:** a hook at the end of a scheduled run — the diff already exists. A "notify" setting per
  schedule and a stored webhook URL, admin-only because a webhook sends data out.

### 6. STIX 2.1 export

* **Problem:** results cannot go into other tools (OpenCTI, MISP, a SIEM). Only batch CSV exists.
* **Feature:** "Download as STIX" on a case file: the indicator, its relationships, actors and
  ATT&CK techniques in the standard format.
* **Reference:** OpenCTI and MISP both import it.
* **Fit:** the `stix2` Python library; map our node and `RelType` values to STIX objects (the
  vocabulary was designed with this mapping in mind). Keep the MITRE attribution; never export
  TLP amber/red.

---

## Tier 2 — feasible, more work

* **More free sources** (IntelOwl's analyzers as the model): Shodan InternetDB (no key: open ports
  and CVEs per IP), crt.sh (certificates), RDAP (registration data), urlscan.io (free key),
  abuse.ch ThreatFox / URLhaus / MalwareBazaar (free Auth-Key, not in `.env` yet).
* **Log retro-hunt:** paste or upload a firewall or proxy log, extract indicators with the existing
  extractor, match them against the database, record matches as sightings (MISP "sightings").
  Reuses the batch job code.
* **Source-health panel:** error and timeout rate per source from `jobs.events`, so a failing
  source (like OTX before the timeout fix) is visible to an admin.
* **LLM summary** behind the existing validator (case file + retrieved report passages → model →
  `analysis.validate`, which drops anything the case file cannot back). After the items above; the
  rule engine stays the fallback.
* **Ransomware groups as entities** from tracker titles (the open item from the review): needs a
  naming rule (`Lockbit5` vs `LockBit 3.0`) before it is safe.

---

## Not feasible or not worth it here

| Idea | Seen in | Why not |
|---|---|---|
| Full knowledge-graph platform | OpenCTI | needs ElasticSearch, RabbitMQ, Redis, MinIO and ~16 GB RAM; this box has 2.9 GB |
| TAXII server, MISP sync | OpenCTI, MISP | large protocol surface for little demo value; STIX file export covers sharing |
| Response automation / playbooks | TheHive, Cortex | a different product (SOAR) |
| Multi-organisation tenancy | enterprise platforms | one team, one install |
| Proprietary risk scores | Recorded Future, Mandiant | their value is paid data; our per-source explanation already copies the useful part — evidence behind each score |
| Leak-site / Telegram collection | commercial dark-web tools | out of scope for legal reasons (victim data) unless the supervisor signs off |
