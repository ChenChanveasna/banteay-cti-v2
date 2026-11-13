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

The one item left open by the review (ransomware groups in tracker titles were not entities) was
closed on 2026-10-15 (ADR 0037): each group is an entity linked to its postings.

---

## Tier 1 — high value, fits the current schema, weeks not months

Suggested order: warninglists → analyst verdict → EPSS → score decay → alerts (Telegram) → STIX export.

| Order | Feature | Effort | Why this order |
|---|---|---|---|
| 1 | Warninglists | small | biggest cut in false positives for the least code; works offline |
| 2 | Analyst verdict + notes | medium | a human can correct a wrong verdict |
| 3 | EPSS | small | one keyless adapter, follows the CVSS fix |
| 4 | Score decay | small | one function, builds on the `stale` flag |
| 5 | Alerts (Telegram) | medium | makes scheduled searches useful without opening the UI |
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

### 5. Alerts from scheduled searches — Telegram

**Done 2026-10-11 (ADR 0028, migration 012): backend, UI, verified live with a real bot, fuzzed.** Decisions: admins only switch
`notify`; one team chat, **discovered from the bot's updates** (no chat id in `.env`; the first group
wins, later groups wait for an admin); defanged values; scheduled searches only. The design below was
the proposal; ADR 0028 is what was built. Telegram API facts are still [doc]: no real response is
recorded until a bot token exists.

* **Problem:** scheduled searches find what is new (ADR 0022), but only someone who opens the UI
  sees it.
* **Feature:** when a scheduled run finds something that matters, the team's Telegram chat gets a
  short message: which search, what changed, and a link to the run in Banteay.
* **Reference:** OpenCTI notifiers.

**How Telegram is reached [doc, to verify]:** a bot created with @BotFather gives a token; the bot is
added to a group (or messaged directly) and that chat's id is read from `getUpdates`. One call sends:
`POST https://api.telegram.org/bot<TOKEN>/sendMessage` with `chat_id`, `text` (max 4,096
characters), `parse_mode=HTML`, link previews off. Limits are about 1 message/second per chat and
20/minute per group; an over-limit answer is `429` with `parameters.retry_after`.

**Design (to become ADR 0028):**

1. **Configuration in `.env`, read only through `secret()`:** `TELEGRAM_BOT_TOKEN`,
   `TELEGRAM_CHAT_ID`, plus `BANTEAY_PUBLIC_URL` for the link back. `.env.example` gets the names,
   blank. No token → alerts are off and the UI says "Telegram is not configured" (zero-key mode
   keeps working; nothing fails).
2. **Per schedule, a `notify` switch** (migration 012: `scheduled_searches.notify BOOLEAN NOT NULL
   DEFAULT false`). One team chat for every schedule at first; a per-schedule chat can come later.
3. **When a message is sent** (rules from the run's existing diff and `assess()`), only if one of:
   the subject's verdict got worse; a new malicious or suspicious indicator; new reports. Never on
   a first run (it is the baseline), never for "nothing changed", never for "no longer returned"
   alone. A failed run sends one short "search failed" message at most once per day per schedule.
4. **What a message contains:** schedule name, the run summary, up to 5 findings, a link to the run.
   Indicators are **defanged** (`hxxp://`, `evil[.]com`, `1.2.3[.]4`) so nothing is clickable in
   the chat. HTML-escaped (`<`, `>`, `&`), capped under 4,096 characters with "…and N more".
5. **Data leaving the platform (extends ADR 0004):** Telegram is a third party. Never send a value
   that is not sendable (private address, internal hostname: `outbound_block_reason`), never a
   report marked TLP amber or red, never synthetic demo data without its DEMO label. The token is
   in the URL path, so the URL is **never logged**, and error text is scrubbed of the token.
6. **Sent after the run is committed, never inside it** (ADR 0002 spirit, and the graph write lock
   must not be held across a network call). Result recorded on the run's job
   (`parameters.alert = {status: sent|failed|skipped, reason, sent_at, telegram_message_id}`) and
   as a job event, so the UI shows "alert sent" / "alert failed: …". One retry on `429` if
   `retry_after` ≤ 30 s; otherwise failed and logged, never blocking the scheduler.
7. **Code layout:** `src/banteay/alerts/telegram.py` = pure `format_alert(run) -> str` plus
   `send(client, token, chat_id, text) -> Result` (never raises, like the adapters);
   `pipeline/scheduled.py` decides whether to send and records the result. CLI `banteay alert test`
   and an admin-only API `POST /admin/alerts/test` send a test message.
8. **Who may switch it on:** sending data out is an admin decision (RBAC enforced on the server).
   Proposed: only admins can set `notify` (analysts can create schedules, as today).
9. **Tests, same standard as score decay:** formatting and escaping (hostile labels, 10,000-char
   titles, `<script>`), defanging, never a non-sendable value, TLP filtering, the 4,096 cap, the
   send rules over random diffs (property tests), `429`/timeouts/`401` from a mock transport, the
   token never appearing in logs, events or exceptions, plus one recorded real response (needs the
   bot token).

**Decisions to confirm at the start of the next session:**
* Who can switch `notify` on: admins only (proposed), or analysts too?
* One team chat for all schedules (proposed), or a chat per schedule?
* Send defanged indicator values (proposed), or only counts plus the link?
* Also alert when a feed or a source keeps failing (source-health), or scheduled searches only?

**Setup the user does once:** create the bot with @BotFather, add it to the team group, read the
chat id, put `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` in `.env` (never in `.env.example`).

### 6. STIX 2.1 export

**Done 2026-10-11 (ADR 0029, no migration).** One case file per export; internal values and
TLP:AMBER/RED left out; any logged-in user, audited. 0 errors from the OASIS validator on real exports.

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
  and CVEs per IP) — **done 2026-10-12 (ADR 0032): context only, never a verdict**; crt.sh (certificates) — **done 2026-10-12 (ADR 0035): keyless, on-demand only (graph "Fetch more relationships" → crt.sh subdomains), `subdomain-of` edges from Certificate Transparency; too slow (up to 52 s) for the lookup**, RDAP (registration data) — **done 2026-10-12 (ADR 0034): keyless, context only; a domain's registrar, dates and nameservers (zero-key mode now gets domain age), an address's block, holder and abuse contact**, urlscan.io — **done 2026-10-18 (ADR 0043): keyless search of
  public scans (30/min), context only (verdicts need a paid plan), never submits a scan**,
  abuse.ch ThreatFox / URLhaus / MalwareBazaar — **done 2026-10-18 (ADR 0042): one Auth-Key (`ABUSECH_API_KEY`), in every
  lookup; ThreatFox names a C2's malware family, URLhaus says whether a URL is still online and joins URLs to
  payloads, MalwareBazaar gives a file's family, YARA hits and sandbox verdicts**.
* **Log retro-hunt — done 2026-10-12 (ADR 0033, migration 014); removed 2026-11-13 (ADR 0056).** Paste or open a firewall, proxy or
  DNS log; its indicators are matched against the database only (nothing sent, no quota). Each hunt
  is a `hunt` job; matches are flagged by the analyst verdict first, then the aggregate; the case
  file shows "seen in our logs"; unknown values can be sent to a batch.
* **Source-health panel — done 2026-10-11 (ADR 0030).** Error and timeout rate, speed and status per
  source from `jobs.events`; Admin → Source health, `banteay source health`. First finding:
  ransomware.live ran past its 15 s timeout (26.6 s).
* **LLM summary — done 2026-10-12 (ADR 0036, no migration): DeepSeek (`deepseek-flash`), TLP:CLEAR/GREEN
  only, redacted case file, findings must cite it; verdict and actions stay the rules'. RAG stage A done 2026-10-18 (ADR 0044, migration 016): up to 6 report/reference passages found by keyword search on the case file's names, cited as `passage:<n>`; Stage B done 2026-10-29 (ADR 0046) as spelling variants (gh0st RAT = GhostRAT, Cl0p = Clop), not vectors: BGE-small ranked gh0st RAT 1,161st for "GhostRAT" and returned Saint Bear for "Fancy Bear" [measured].** Was: **LLM summary** behind the existing validator (case file + retrieved report passages → model →
  `analysis.validate`, which drops anything the case file cannot back). After the items above; the
  rule engine stays the fallback.
* **Ransomware groups as entities — done 2026-10-15 (ADR 0037, migration 015).** One
  `ransomware_group` per group however the two trackers spell it (`Thegentlemen` = `the gentlemen`;
  87 groups from 1,331 postings), linked to its postings (role `group`, never an indicator) and to
  victim domains (`targets`); ATT&CK links from a curated map only (`Chaos` the crew is not S0220).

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
