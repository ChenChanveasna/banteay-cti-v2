# Banteay CTI: system guide

One file that explains the whole platform: how the parts talk to each other, what is in the database, what each source is for and
whether it is scheduled, what it cannot do, and how to use every screen. It was written from the code and from a running
deployment (table sizes and source settings below are from 2026-11-15). The decisions behind each part are in `docs/adr/`; settings
are in `docs/04-environment.md`; running it day to day is in `RUN.md`.

**Contents**

1. [What it is, in one page](#1-what-it-is-in-one-page)
2. [Project tree and architecture](#2-project-tree-and-architecture)
3. [Database](#3-database)
4. [Sources: what each is for, and what is scheduled](#4-sources-what-each-is-for-and-what-is-scheduled)
5. [Limitations and gaps](#5-limitations-and-gaps)
6. [The web UI, step by step](#6-the-web-ui-step-by-step)
7. [A worked example: `CADT Databreach`](#7-a-worked-example-cadt-databreach)

---

## 1. What it is, in one page

Banteay CTI answers two kinds of question for a small threat-intelligence team.

| You type | What you get | Where it comes from |
|---|---|---|
| An **indicator** (IP, domain, URL, hash, CVE, ATT&CK id, e-mail, BTC address) | A **case file**: one verdict with its reasons, what each source said, merged facts, relationships, related reports | The database first; the sources are asked only when nothing is stored, or on **Refresh** |
| **Free text** (a company, an actor, an incident: `CADT Databreach`) | A **storyline**: a summary with numbered citations over feed reports, news, open-web posts and dark-web links | Searches that run when you open the page (news, open web, dark web), plus the stored reports |

Three rules explain most of what you will see:

* **Evidence versus leads.** Reputation sources and feeds are *evidence*: they are scored and stored. News headlines, open-web
  posts and dark-web links are *leads*: someone wrote something. They are never scored, never in the verdict, never in the graph
  or the case-file export, and a lead is never presented as a fact.
* **Database first.** An indicator that has any stored answer is served from the database without calling a source. This saves
  quota and makes every answer repeatable. **Refresh** asks again (with a per-source cooldown).
* **A source that cannot answer never blocks the others.** No key, no quota, a timeout or a CAPTCHA is reported as a status for
  that source, not as an error for the whole search.

---

## 2. Project tree and architecture

### 2.1 The containers and who talks to whom

```mermaid
flowchart LR
  user["Analyst's browser"] -->|"HTTPS"| tunnel["tunnel (Cloudflare)"]
  tunnel -->|"http://ui:80"| ui["ui (nginx + React app)"]
  ui -->|"/api/ proxied to api:8000"| api["api (FastAPI)"]
  api -->|"SQL"| db[("db (PostgreSQL + pgvector)")]
  api -->|"SOCKS5 tor:9050"| tor["tor"]
  tor --> onion["Dark-web search engines (.onion)"]
  api -->|"http://searxng:8080/search?format=json"| searx["searxng"]
  searx --> web["Web search engines: Bing, Yahoo, Yandex, ..."]
  api -->|"HTTPS"| srcs["Source APIs: VirusTotal, AbuseIPDB, OTX, abuse.ch, ... and feeds"]
  api -->|"HTTPS"| gh["GitHub search, Hudson Rock"]
  api -->|"HTTPS"| news["Google News RSS"]
  api -->|"HTTPS"| llm["DeepSeek (AI summary, on click)"]
  api -->|"HTTPS"| tg["Telegram Bot API (alerts)"]
```

| Service (compose) | What it is | Reachable from | Published on the host |
|---|---|---|---|
| `db` | PostgreSQL 18 with the pgvector extension installed (search uses full-text and trigram matching, not vectors). The only place data is stored | `api` | `127.0.0.1:5433` (this machine only) |
| `api` | The backend (FastAPI). Applies pending migrations on start, then serves. **Also runs the scheduler thread** (`BANTEAY_SCHEDULER=on`) | `ui` | nothing |
| `ui` | nginx serving the built React app and forwarding `/api/` to `api:8000`, so the browser sees one origin | `tunnel`, or a port you publish | nothing by default |
| `tor` | A Tor client (SOCKS only), used for the dark-web search | `api` | `127.0.0.1:9055` |
| `searxng` | A private metasearch engine that answers the open-web `site:` searches | `api` | nothing |
| `tunnel` | Cloudflare tunnel, profile `tunnel`. Terminates TLS and sends traffic to `ui:80` | the internet | nothing |
| (demo profile) | A second, separate demo instance with synthetic data (ADR 0055) | its own network | `127.0.0.1:8081` |

Everything is on one compose network, `banteay-net`. Only the database and Tor publish a port, and both only on `127.0.0.1`.

### 2.2 The code, layer by layer

```
src/banteay/
├── indicators/    LAYER 0  pure functions: detect what a string is, normalise it, extract indicators from prose.
│                           Imports nothing else in the project.
├── db/            LAYER 1  models.py (mirror of the SQL), the migration runner, sessions (one session = one thread)
├── repository/    LAYER 2  the ONLY code that writes to the database (graph, observations, facts, jobs, darkweb, ...)
├── validation/             contracts at the boundary, integrity checks on data at rest
├── sources/       LAYER 3  one adapter per external source: fetch + parse, never raises, never touches the database
│   ├── evidence adapters   virustotal, abuseipdb, otx, threatfox, urlhaus, malwarebazaar, internetdb, rdap, urlscan, crtsh
│   ├── feeds               kev, nvd, epss, rss (13 security blogs and ransomware trackers), attack (MITRE)
│   └── leads (NOT evidence) darkweb.py, news.py, mentions.py (GitHub, Telegram, X, Facebook, Hudson Rock via SearXNG)
├── pipeline/      LAYER 4  orchestration: lookup, aggregate (verdict), casefile, quota, feeds, schedule, batch,
│                           analysis (rule-based write-up), llm (AI), stix/markdown/search_export, alerts, darkweb, news, mentions
├── api/           LAYER 5  FastAPI app, auth and roles (security.py), and routes/ (one file per area)
├── alerts/                 Telegram message rules and sending
├── cli.py                  the `banteay` command, mirroring most features
└── config.py               settings; `secret()` is the only way to read an API key

frontend/src/      React + Vite + TypeScript. pages/ has one screen per area; openweb.tsx, darkweb.tsx, searchStory.tsx,
                   searchDownload.tsx build the free-text page
db/migrations/     001_core ... 018_darkweb_snippets: the SQL is the specification
docker/            Dockerfiles and config for api, ui, tor and searxng (docker/searxng/settings.yml)
data/              bundled reference data (ATT&CK, RDAP bootstrap, warninglists)
docs/              this guide, schema design, roadmap, environment, and one ADR per decision (adr/)
tests/             unit, contracts, sources, pipeline, api, fuzz, integrity
```

**The layering rule:** a layer imports only layers *below* it. Layer 0 imports nothing from the project, so it can be tested
exhaustively. Two consequences you will notice: a source adapter cannot write to the database (the pipeline does it), and a source
never receives a database session, so worker threads are safe.

### 2.3 How a request flows

**A. An indicator lookup (`GET /api/v1/lookup?q=1.2.3.4`)**

1. `detect()` decides what the string is. Internal values (private addresses, internal host names) are marked as never leaving the building (ADR 0004).
2. **Database first.** If the indicator has at least one answered observation, the case file is built from stored rows and returned. No source is called.
3. Otherwise (or on Refresh) every enabled source that supports this indicator type is asked **in parallel** on a thread pool. Before each request the
   pipeline **reserves quota** in `source_quota_usage` (atomic, in its own transaction), so a batch cannot silently exhaust a free tier. A source with no
   key, or over quota, or still cooling down after a recent refresh, is skipped and reported as such.
4. Each adapter returns plain data (never raises; HTTP outcomes become statuses). The calling thread writes: an **append-only observation** per answer,
   the merged **typed facts**, graph **nodes and relationships**, a **job** row for the run, and an optional raw **fetch archive**.
5. `aggregate` turns the answers into one verdict and says why: only real opinions count; a source that found nothing is listed as silent, never averaged in;
   disagreement is flagged; old evidence counts for less (score decay).
6. `casefile` builds the response from the database only. The rule-based `analysis` writes the summary; the AI summary is separate and on click.

**B. A free-text search (`CADT Databreach`)**

The browser opens the Lookup page and starts several things in parallel. None of them blocks the others.

| Part of the page | Request | What the server does | Stored? |
|---|---|---|---|
| Matching reports | `GET /lookup?q=` | Full-text search over stored feed reports | already stored |
| News headlines | `GET /news?q=`, then `POST /news/search` | Google News RSS; every headline gets a relevance level | **memory, 30 min** |
| Open web | `GET /mentions?q=`, then `POST /mentions/search` | GitHub, Hudson Rock (domains), optional Telegram channels, and the web places through SearXNG | **memory, 30 min** |
| Dark web | `GET /darkweb?q=`, then `POST /darkweb/search` (if your Tor switch is on) | Reads stored searches; asks the Tor engines only if nothing fresh is stored | **database** (`darkweb_searches`, `darkweb_hits`) |
| Parent organisation | `GET /related?q=` | For a sub-domain, finds stored reports and links about its parent | read only |
| Summary card | built **in the browser** | Fixed rules turn the above into numbered sentences | no |
| AI summary (click) | `POST /darkweb/summary` | The **server** gathers the titles and descriptions it already holds (never addresses), calls DeepSeek, and checks the answer | no (cached in memory) |
| Download (click) | `POST /export/search/{markdown|stix}` | Renders what the page sends, sanitises it, audits it | no |

**C. How a query reaches SearXNG, step by step**

```mermaid
sequenceDiagram
  participant B as Browser
  participant A as api (mentions.py)
  participant S as searxng
  participant E as Web engines
  B->>A: POST /mentions/search {q}
  A->>A: gate: source row on? keyword or public domain? (ADR 0004)
  A->>A: read the searxng row: on/off, places switched off
  loop each place still on: Telegram, telegra.ph, X, Facebook
    A->>S: GET /search?q=site:t.me CADT Databreach&format=json
    S->>E: the same query to each enabled engine
    E-->>S: results, or CAPTCHA / access denied / rate limit
    S-->>A: results + unresponsive_engines
    A->>A: keep results on that place's host that mention the search
  end
  A-->>B: items + one status per place (and which engines did not answer)
```

* The place decides the operator: `site:t.me`, `site:telegra.ph`, `(site:x.com OR site:twitter.com)`, `site:facebook.com`. A domain query is quoted.
* If `BRAVE_API_KEY` is set, Brave answers instead of SearXNG, with the same operators.
* SearXNG's engines are chosen in `docker/searxng/settings.yml` (Google, Bing, DuckDuckGo, Brave, Qwant, Yahoo, Yandex, Yep, mwmbl are enabled;
  the Administration tree shows the live list). They see the server's address and some refuse it. SearXNG reports each refusal and the page shows it.
* Every item must mention the search's specific words (whole words; a generic word such as "databreach" is matched by anything in its event family:
  breach, leak, dump, incident...). Items that do not are dropped, so one generic word cannot bring in a whole platform.

**D. The scheduler** runs inside the `api` container (`banteay serve`). It wakes on a tick, takes a Postgres advisory lock (so two processes never
collect the same feed), runs every feed that is due, then every scheduled search that is due, and records each run as a `jobs` row. Telegram alerts
are sent after a scheduled run is committed. `BANTEAY_SCHEDULER=off` serves without it.

**E. Exports.** `GET /export/stix` and `/export/markdown` export an indicator's case file (database only, audited, never TLP:AMBER/RED or internal
values). `POST /export/search/markdown|stix` export a free-text search from what the page shows.

### 2.4 Who may do what

| Role | Permissions | Typical use |
|---|---|---|
| viewer | `intel:read` | Reads stored data; cannot ask any source |
| analyst | + `lookup:fetch`, `graph:expand`, `batch:write`, `schedule:write`, `annotation:write` | Searches, refreshes, runs batches, saves scheduled searches, adds notes and verdicts |
| admin | + `feed:run`, `source:admin`, `user:admin`, `audit:read`, `alert:admin` | Switches sources and feeds, manages users, Telegram alerts, reads the audit log |

Login returns a signed token the browser sends on every call; passwords are hashed, accounts lock after repeated failures, a temporary password must be
changed on first login. Every action that sends data to a third party, exports a file, or changes a switch is written to `audit_log`.

---

## 3. Database

PostgreSQL 18 with 18 migrations applied (`001_core` to `018_darkweb_snippets`). The SQL in `db/migrations/` is the specification; `db/models.py`
mirrors it. **Only the repository layer writes**, and a session never crosses threads.

### 3.1 The model in one picture

```mermaid
erDiagram
  nodes ||--o| observables : "indicator"
  nodes ||--o| entities : "named thing"
  nodes ||--o| ip_facts : "merged facts"
  nodes ||--o| domain_facts : "merged facts"
  nodes ||--o| file_facts : "merged facts"
  nodes ||--o| cve_facts : "merged facts"
  nodes ||--o{ source_observations : "what a source said"
  nodes ||--o{ relationships : "source or target"
  relationships ||--o{ relationship_sources : "who asserted it"
  sources ||--o{ source_observations : "answered by"
  sources ||--o{ jobs : "run for"
  jobs ||--o{ source_observations : "produced by"
  jobs ||--o{ job_targets : "batch lines"
  intel_reports ||--o{ report_nodes : "mentions"
  nodes ||--o{ report_nodes : "named in"
  nodes ||--o{ analyst_notes : "notes"
  nodes ||--o{ analyst_verdicts : "team verdicts"
  darkweb_searches ||--o{ darkweb_hits : "links found"
  users ||--o{ scheduled_searches : "created"
  jobs ||--o{ scheduled_run_hits : "what a run found"
```

**The central idea:** everything an analyst can search for is a **node** (a supertype row with a `lookup_key`). A node is either an
**observable** (an indicator: IP, domain, URL, hash, e-mail...) or an **entity** (an actor, malware family, ATT&CK technique, CVE, victim...).
Facts, observations, relationships, notes and verdicts all hang off the node id.

### 3.2 The tables, grouped

Row counts are exact for the running deployment on 2026-11-15 (they grow every day) and are only there to give a sense of scale.

**The graph (what exists)**

| Table | What it stores | Notable columns | Rows |
|---|---|---|---|
| `nodes` | One row per thing: the supertype | `kind` (observable / entity), `node_type`, `lookup_key` (unique), `stix_id`, `display_name`, `search_vector` | 4,965 |
| `observables` | Indicator-specific data | `obs_type`, `value`, `verdict`, `threat_score`, `confidence`, `tlp`, `provenance`, `is_synthetic` | 373 |
| `entities` | Named things | `ent_type`, `name`, `aliases[]`, `external_id` (e.g. T1059), `country`, `severity`, `attributes` | 4,592 |
| `relationships` | Typed edges between nodes | `source_node_id`, `target_node_id`, `rel_type`, `confidence`, `is_inferred` | 18,115 |
| `relationship_sources` | Which sources asserted an edge, and when | `relationship_id`, `source_id`, `first_seen`, `last_seen` | 18,129 |
| `node_sightings` | How often, and by whom, a node was seen | `count`, `first_seen`, `last_seen`, `reference_url` | 2,955 |
| `relation_expansions` | Progress of "fetch more relationships" paging | `group_name`, `total`, `fetched`, `next_cursor` | 5 |

**What sources said (evidence)**

| Table | What it stores | Notable columns | Rows |
|---|---|---|---|
| `source_observations` | One row per answer, **append-only**: a newer answer is a new row; the old row only loses `is_current` | `status`, `verdict`, `score`, `summary`, `evidence` (json), `raw` (json), `fetched_at`, `expires_at` | 104 |
| `ip_facts`, `domain_facts`, `file_facts`, `cve_facts` | **Typed, merged facts**, one row per node, with `field_sources` saying which source gave each field | ASN, country, registrar, nameservers, hashes, CVSS, KEV flags, EPSS... | 36 / 8 / 10 / 2,585 |
| `fetch_archive` | The raw body of a response, kept for audit | `url`, `content_hash`, `body`, `truncated` | 45 |
| `intel_reports` + `report_nodes` | Feed articles (RSS blogs, advisories, ransomware trackers) with full-text search, and which nodes each mentions | `title`, `publisher`, `published_at`, `summary`, `tlp`, `search_vector`; `role` (e.g. victim) | 982 / 2,051 |

**Work and control**

| Table | What it stores | Rows |
|---|---|---|
| `sources` | The source catalogue and its switches: `is_enabled`, key requirement, `weight`, rate limits, `cache_ttl_seconds`, `config` (json, e.g. `every_seconds`, and SearXNG's `disabled_places`) | 32 |
| `source_quota_usage` | Requests spent per source per window, reserved **before** a request is sent | 563 |
| `jobs` | Every run: lookup, feed, batch, scheduled. Status, counts, timings, an `events` log | 483 |
| `job_targets` | One row per line of a bulk lookup | 51 |
| `scheduled_searches` | Saved searches: `query`, `every_seconds`, `refresh`, `notify`, `next_run_at` | 0 |
| `scheduled_run_hits` | What each scheduled run found, and whether it is new | 0 |
| `search_history` | Each person's recent searches | 105 |
| `schema_migrations` | Which migrations ran, with checksums | 18 |

**People and decisions**

| Table | What it stores |
|---|---|
| `users` | Accounts: `role`, password hash, lock state, `token_version` (revokes tokens) |
| `analyst_verdicts`, `analyst_notes`, `node_tags` | What the team decided about a node: kept **beside** the sources' verdict, never mixed into it |
| `alert_chats` | Telegram chats the alert bot joined, and the one in use |
| `audit_log` | Who did what, from where, with the outcome: logins, lookups, exports, source switches, searches that sent data out |

**Leads that are stored (the rest are not)**

| Table | What it stores |
|---|---|
| `darkweb_searches` | One row per dark-web search Tor answered: the query, how many engines were asked and answered, a per-engine report. Searches no engine answered are not stored. Rows older than 90 days are removed when a new one is stored (25 searches on this deployment) |
| `darkweb_hits` | The links a search found (a link several engines returned is one row), with title, snippet, engines. Written only by `repository/darkweb.py`, so a hit can never become evidence (912 links on this deployment) |

### 3.3 Enumerated values

* Verdict: `unknown`, `benign`, `suspicious`, `malicious`.
* Observation status: `ok`, `not_found`, `no_key`, `unsupported`, `rate_limited`, `error`. Only `ok` with a verdict other than `unknown` counts as an opinion.
* Job status: `queued`, `running`, `completed`, `completed_with_errors`, `failed`, `cancelled`.
* TLP: `clear`, `green`, `amber`, `amber+strict`, `red`. Amber and red data is never exported, sent to Telegram or sent to the AI.
* Provenance: `user-submitted`, `open-feed`, `public-advisory`, `vendor-report`, `derived`, `synthetic-demo`.

### 3.4 How data goes in and comes out

```
source answer ──► adapter (plain data) ──► pipeline (calling thread) ──► repository (the only writer) ──► PostgreSQL
                                                                                                             │
browser ◄── JSON ◄── api routes ◄── pipeline.casefile / browse / graph (read only, from stored rows) ◄─────────┘
```

* **In:** adapters never see a session. The pipeline writes an observation, merges the typed facts (so four sources that each know the country
  become one answer with provenance), adds nodes and edges, and records the job.
* **Out:** the API builds responses from stored rows only. A case file built just after a fetch and one served from the database are the same structure.
* **Kept in memory, not in the database:** news and open-web results (30 minutes), the AI summary cache, the dark-web per-query cooldown.
  This is deliberate: a headline or a post is someone's claim and must not be reusable as evidence.
* **Backups:** none are made by the application. Take a `pg_dump` of the `banteay-cti-v2_banteay-v2-pgdata` volume yourself (see section 5).

---

## 4. Sources: what each is for, and what is scheduled

### 4.1 Three families

| Family | Meaning | Asked when | In the verdict? |
|---|---|---|---|
| **Evidence sources** | Reputation and context for one indicator | When you look something up (or Refresh) | Yes, weighted by reliability |
| **Feeds** | Bulk collections the platform keeps current | By the scheduler, or an admin's **Run** | They add reports, CVEs, relationships; they are not a verdict |
| **Leads** | Search of other people's writing | When you open a free-text page | **Never** |

Each source has a **reliability grade** (Admiralty A to F: A = reliable, F = unverified lead). The grade decides who wins when two sources disagree.
Each has an on/off switch (Administration -> Sources). Switched off: nothing asks it; its stored answers remain.

### 4.2 Evidence sources (asked per indicator, never scheduled by themselves)

| Source | Used for | Key (env) | Limits | Cache |
|---|---|---|---|---|
| VirusTotal (A) | Detections for files, URLs, domains, IPs; relations | `VIRUSTOTAL_API_KEY` | 4/min, 500/day | 6 h |
| AbuseIPDB (B) | Abuse reports and confidence for IPs | `ABUSEIPDB_API_KEY` | 60/min, 1000/day | 6 h |
| AlienVault OTX (C) | Community pulses, geolocation | `OTX_API_KEY` | 60/min | 6 h |
| ThreatFox, URLhaus, MalwareBazaar (B) | abuse.ch: IOCs, malicious URLs, malware samples | one `ABUSECH_API_KEY` | 30/min, 2000/day each | 6 h |
| Shodan InternetDB (B) | Open ports, hostnames, vulnerabilities for IPs | none | 60/min | 7 days |
| RDAP (A) | Registration data for domains and IPs | none | 30/min | 7 days |
| urlscan.io (B) | Scans of a URL or domain | `URLSCAN_API_KEY` | 30/min, 1000/day | 6 h |
| crt.sh (B) | Certificates and sub-domains | none | 10/min | 1 day |

A source with a missing key is shown as `no_key` and skipped; the platform works with none of them set (ADR 0003).

### 4.3 Feeds (kept current by the scheduler)

| Feed | What it brings | Interval | Notes |
|---|---|---|---|
| CISA KEV (A) | Known-exploited vulnerabilities | every 6 h | Updates `cve_facts` |
| FIRST EPSS (A) | Exploit-probability score for CVEs already in the graph | every day | Scores only |
| NIST NVD (A) | CVE details | **not scheduled** (interval 0) | Its daily window is thousands of CVEs; fetched when a lookup needs one. Key optional |
| CISA Advisories (A) | Advisories | every hour | RSS |
| Cisco Talos, Unit 42, Microsoft Security Blog, CrowdStrike Blog, abuse.ch Blog (B) | Vendor research | every hour each | RSS |
| BleepingComputer, Dark Reading, The Hacker News, The Record, Krebs on Security (C) | Security news | every hour each | RSS |
| Ransomware.live, RansomLook (C) | Ransomware victim announcements; names victims | every hour each | RSS; produces "named as victim" links |
| MITRE ATT&CK (A) | Groups, software, techniques, tactics | reference data, bundled | Refreshed by shipping new data, not by the scheduler |

On a deployment like this one all 15 scheduled feeds are on and running (last runs the same morning). A feed can be switched off under
Administration -> Feeds; its interval is fixed in code and cannot be changed in the UI. **Run** starts one immediately (admin).

### 4.4 Leads (free-text searches; not evidence)

| Source | What it searches | Needs | Scheduled? |
|---|---|---|---|
| **News search** (Google News RSS) | Headlines naming a keyword, or a domain's organisation plus incident words | nothing; switch `news` | No |
| **Open-web mentions** | GitHub repositories and issues (code with a token); Hudson Rock infostealer **counts** for a domain; optional Telegram channels | `GITHUB_TOKEN` (code), `HUDSONROCK_API_KEY` (optional), `BANTEAY_TELEGRAM_CHANNELS` (optional); switch `mentions` | No |
| **SearXNG** (own source row) | Public Telegram posts, telegra.ph, X and Facebook, with `site:` searches | nothing (a container in the stack); switch `searxng` plus a switch per place | No |
| **Dark-web search** (Tor) | Twelve `.onion` search engines (two are marked inactive) | the `tor` container; **off by default**, an admin switches it on, then each person has their own switch | **Never**, by design |

Everything in this table is held to the same rules: only keywords and public domains are sent (an IP, hash, e-mail, URL or internal name is refused
before any request), every item must mention the search's specific words, results never touch the graph or the verdict, and every search that sends
text to a third party is audited.

### 4.5 What "schedule" means here

There are exactly two scheduled things, both run by the scheduler thread in the `api` container:

1. **Feed collection** (section 4.3): automatic, per feed, fixed interval, on while `BANTEAY_SCHEDULER=on`.
2. **Scheduled searches** (the Schedules page): an analyst saves a query and a period (every N hours). Each run asks the sources again (optional), shows what is
   **new** since the last run and what is **no longer returned**, writes a rule-based assessment, and can send a **Telegram alert**. You have to create these;
   none exist until someone does.

Not scheduled: the evidence sources on their own, NVD, news, the open-web search, and the dark web. There is no single "schedule everything" switch.

### 4.6 Keys and switches, at a glance

| Setting | Where | Effect |
|---|---|---|
| `BANTEAY_SCHEDULER` | `.env` | `on` (default): feeds and scheduled searches run in the api container. `off`: serve only |
| Source switch | Administration -> Sources | Stops all use of that source |
| Feed switch / Run | Administration -> Feeds | Stops, or starts now |
| Place switch | Administration -> Sources -> SearXNG arrow | Stops one place (Telegram, telegra.ph, X, Facebook) |
| Your Tor switch | Beside the search bar | You send nothing to Tor and read no stored dark-web link |
| `BANTEAY_DB_ON_MISMATCH` | `.env` | `fail` (safe) or `reset` (**drops all data** when the schema does not match) |

All settings are listed in `docs/04-environment.md`; `.env.sample` shows a redacted copy of a working deployment's file.

---

## 5. Limitations and gaps

### 5.1 Evidence and data

* **Coverage depends on keys and quotas.** VirusTotal's free tier is 4 requests a minute and 500 a day; a large bulk lookup is slowed or refused by the local quota.
* **The feeds are a small, fixed set** (13 blogs and trackers, KEV, EPSS, NVD, ATT&CK). Adding one means a new line in `sources/rss.py`, not a setting.
* **Intervals cannot be changed in the UI**, and there is no per-feed retry backoff beyond "once per interval".
* **NVD is on demand only.** A CVE appears when something asks for it, not by itself.
* **No retrieval over report text** (no vector search); matching is keyword and spelling-tolerant name matching.
* **Not built**: VirusTotal file relations such as contacted domains and dropped files, abuse.ch bulk exports, sample submission, a bundle export of a batch or a scheduled run.

### 5.2 The open-web search and SearXNG

* **The web engines refuse this server.** In a 36-search measurement, Bing, Yahoo and Yandex answered every time; DuckDuckGo (CAPTCHA), Google and Qwant
  (access denied), Brave (rate limit) and Yep (HTTP error) never did. Nothing is done to get past a block, so coverage is what three engines return.
  Results come and go; telegra.ph and X give fewer results than Telegram and Facebook.
* **Telegram has no global search.** What you get is what a web search has indexed. Reading specific channels needs `BANTEAY_TELEGRAM_CHANNELS`, and that
  is separate from `TELEGRAM_BOT_TOKEN`, which only sends your alerts.
* **X and Facebook are not searched directly** (no open API; scraping is against their terms). Posts behind a login are invisible.
* **Hudson Rock's server did not answer** a plain request from this deployment, so counts may be missing. The parser is tested only against documented shapes.
* **GitHub code search needs a token**; without one only repositories and issues are searched.
* **Matching is by words, not meaning.** A namesake that shares the specific words still matches (a different "CADT"); the AI summary and the folded "partial"
  list exist for that. The event family list (breach, leak, dump, incident...) is a judgement; a rare spelling will be missed.
* **Doxbin and similar are deliberately not sources** (personal data about private people).

### 5.3 The dark web

* **Slow and one answer at the end**: up to about a minute, shown only when the slowest engine finishes.
* **Engines drift.** Markup changes without notice; two of the twelve engines are inactive and others return few or no links. Administration -> Dark-web engines
  shows how each is doing.
* **A heuristic content filter** withholds illegal and abusive material. It errs toward withholding (so some legitimate results are lost) and it is not a guarantee.
  Links are shown inert and Banteay never opens one.
* **Never scheduled or alerting**, and no result page is fetched or crawled.
* **Needs Tor reachable.** With your switch off, or the Tor container down, nothing is searched and nothing stored is shown.

### 5.4 The AI summary

* **Manual, one click per search.** It was made automatic and then returned to manual, because a search loads its sources at different times and one call per
  source that trickles in would give partial answers.
* **It only reads titles and short descriptions**, never page contents, never addresses; it can only repeat what it was given.
* **Its answer can be refused** by the checks (an address, an indicator or a number that no cited item contains). The page then keeps the rule-based summary
  and now shows the reason. A refusal costs a call and gives nothing.
* **A model call sends text to DeepSeek** (a third party). TLP amber and red data and internal values are never sent.
* **The story and timeline are claims, not facts**: they are labelled that way and built only from items about the subject.

### 5.5 Operations and security

* **No TLS inside the stack** (nginx listens on plain HTTP; the Cloudflare tunnel terminates TLS). Do not publish the `ui` port to the internet directly.
* **No backups** and no backup before `reset`. A migration run by hand has no lock.
* **One scheduler process.** It is guarded by a Postgres advisory lock, but it lives in the api container: if that is down, nothing is collected.
  Feeds run one after another (about a minute for thirteen).
* **Some limits are in memory**: the dark-web query cooldown, the news and open-web results, the AI cache. They reset when the api restarts and are per process.
* **The database password and Tor/SearXNG have development defaults** unless `.env` overrides them (the compose file warns about it). The SearXNG image is
  pinned by digest and must be updated by hand.
* **Alerts are Telegram only**: no e-mail, no alert when a source turns failing.
* **Roles are coarse** (viewer, analyst, admin); there are no per-team spaces.

### 5.6 Documentation and testing

* The UI has no automated test: it is type-checked (`tsc`) and built, and exercised by hand. The backend has unit, contract, source, pipeline, API, fuzz and
  integrity tests; database-backed tests need a separate test database (`BANTEAY_TEST_DSN`).
* One property test (`test_crtsh.py`, corrupted answers) fails when Hypothesis replays a saved surrogate-string example; it passes on a clean checkout.

---

## 6. The web UI, step by step

### 6.1 Sign in and the layout

1. Open the site. The **login** page asks for a username and password. A new account has a temporary password and must change it first
   (**Account -> Change password**).
2. The **left rail** lists the screens (only those your role may see). The **top bar** has the **search box** (type anything and press Enter), the
   **Tor switch**, and your account menu with your role.
3. The **Tor switch** beside the search box turns the dark-web search on for **you only**. It starts off. With it off, the dark-web panel is not asked and no stored link is
   shown to you. It appears only after an admin has switched the dark-web source on. A dot shows whether Tor is reachable.

### 6.2 Dashboard

What is new at a glance: **Latest malicious indicators**, **Latest reports**, **My recent searches**, **Recently added to CISA KEV**. Click an item to open it.

### 6.3 Search: an indicator

Type an IP, domain, URL, hash, CVE, ATT&CK id, e-mail or BTC address.

1. **Result header.** The verdict (benign / suspicious / malicious / unknown), the score, the confidence and *why*. Flags: **SOURCES DISAGREE**,
   **AGED** (the evidence is old and counts for less), **KNOWN BENIGN INFRASTRUCTURE** (a warninglist match).
2. **Summary.** A rule-based write-up (facts, judgments, caveats). **AI summary** asks the model for a written version of the same case file, checked against it.
3. **Sources.** One line per source: what it said, when it was last checked, whether that is stale, and an error or a "no key" reason when it could not answer.
4. **Facts.** Merged facts (country, ASN, registrar, hashes, CVSS...) with which source gave each.
5. **Relationships.** The edges around it; **Graph** opens the explorer on it. **All reports** lists feed reports that mention it.
6. **Refresh** (analysts and admins) asks the sources again. **Refresh only some sources** limits it. A source asked a moment ago is skipped (cooldown); the page says so.
7. **Analyst panel.** Add a **note**, add **tags**, or set the team's **verdict** (malicious, suspicious or benign) with a required reason. A **benign** verdict on something the sources flagged is shown as
   **FALSE POSITIVE**, and a **malicious** one as **CONFIRMED MALICIOUS**. These are shown beside the sources' verdict and never change it.
8. **Download.** **STIX** and **Markdown** buttons export the case file.

### 6.4 Search: free text

Type a name or phrase that is not an indicator, such as `CADT Databreach`. The page says it is free text, so there is no verdict.

1. **Summary card.** Numbered sentences built by fixed rules: what the feeds hold, what the news found, what the open web found, what the dark web found. `[3]` points to source number 3 at the bottom.
2. **AI summary (manual).** Click **AI summary** when the sources have finished loading. You get a one-line summary, **The story so far** (a few paragraphs in the order things happened), a
   **Timeline**, and **Findings** with citations. Items the model judged unrelated are folded away in the sections below ("Show N the AI judged unrelated"). If it is refused, a "Reason:" line says why.
3. **Download this search:** **Markdown** (the summary, what was asked, every numbered reference) or **STIX** (a report of "unverified lead" notes).
4. **Sources, in the order they are numbered:**
   * **Reports that mention it** (from the feeds).
   * **News headlines.** Headlines that do not mention your specific words are folded under "Show N that Google News returned but do not mention the search".
   * **Open web.** A chip per place says which answered (for example `Telegram - 4`) or why not (`not set up`, `did not answer`). Each result shows its platform. Results that
     mention only part of the search are folded under a button.
   * **About the parent organisation** (for a sub-domain): stored reports and links about its organisation, with a button to search it on the dark web.
   * **Dark web (Tor)**, if your switch is on: how many engines answered, the links, with those that mention your words first. **Search again** asks the engines again
     (not within two minutes of the last time).
5. Every list item is a lead. Open-web links go to the site; **dark-web links are shown inert** (`hxxp://...[.]onion`): copy one only into Tor Browser.

### 6.5 Graph explorer

1. Enter an **indicator or name**, choose a **depth** (how many hops), optionally filter by **types** and **asserted by** (which source said it), press **Draw**.
2. Click a node: **Selected** shows its details, with **Open case file**. **Groups** lists relationship groups; large hubs show how many neighbours are hidden.
3. **Fetch more relationships** (analysts) asks the sources for more edges for the selected node; it spends quota, so it is an explicit action.

### 6.6 Indicators, Threats, Intel reports, Vulnerabilities, ATT&CK matrix

Browsing screens over what is stored (they never call a source).

* **Indicators:** filter by value, type, verdict, analyst decision; sort. Demo rows are marked DEMO.
* **Threats:** actors, malware, ATT&CK software and techniques, by name, alias or id.
* **Intel reports:** filter by feed, words in the title or summary, or only those with indicators. A report shows the **indicators mentioned**, the **victims named**, its text,
  and **Read the original**.
* **Vulnerabilities:** CVEs from KEV and NVD; filter by id, vendor, product, **In KEV**, **Used by ransomware**; sort.
* **ATT&CK matrix:** the MITRE matrix; **Only seen in our data** highlights techniques that appear in your stored data; **Sub-techniques** expands them.

### 6.7 Bulk lookup

1. **New batch:** paste a list (one indicator per line, for example a firewall export) and give it an optional label.
2. It runs in the background as one job; each line is looked up exactly like a single lookup (database first, cooldown, quota).
3. **Recent batches** shows progress; **Cancel** stops, **Resume** continues after an interruption, **Download CSV** exports the results.

### 6.8 Scheduled searches

1. **New scheduled search:** a **name**, the **query**, how often it **runs** (hours), whether it **asks the sources each run**, and whether to **send Telegram alerts** (admins).
2. A run records what is **new** and what is **no longer returned**, with a rule-based **assessment**. **Only new** hides what you have already seen.
3. Switch a schedule **Active** or off; **Delete** removes it. **Run now** runs it immediately.

### 6.9 Analyst decisions and Search history

* **Analyst decisions:** the **Activity** feed of notes, tags and verdicts, and **Current verdicts** for the whole team, with a filter for where the analyst and the sources disagree (false positives and missed threats).
* **Search history:** your recent searches with status and verdict; **Newer** and **Older** to page; click one to open it again.

### 6.10 Administration (admins; some tabs also for analysts)

| Tab | What you do there |
|---|---|
| **Users** | Create accounts (a temporary password is shown **once**), change a role, deactivate, reset a password |
| **Sources** | Switch each source on or off, see key status and use this minute and today. The **SearXNG** row has an arrow: it opens the tree of the four places it is asked about (each with its own switch) and the engines it asks |
| **Source health** | Per source over a period: requests, answered, failures, timeouts, typical speed |
| **Dark-web engines** | How each Tor engine did in stored searches: answered, gave links, ads skipped, typical time, last error |
| **Feeds** | Each feed's interval and last run; switch it off, or **Run** it now |
| **Alerts** | Discover the Telegram chat the bot joined, choose it, send a test message |
| **Audit log** | Who did what: logins, lookups, exports, searches that sent data out, switches |

### 6.11 Permissions you will notice

A **viewer** can read stored data but cannot refresh, expand, run a search that asks a third party, download an AI summary, or create schedules. An **analyst** can do all of
that. Only **admins** switch sources, run feeds, manage accounts and alerts, and read the audit log.

---

## 7. A worked example: `CADT Databreach`

1. You type `CADT Databreach` in the top bar. It is not an indicator, so the free-text page opens.
2. The page starts the news search, the open-web search, the dark-web search (your Tor switch is on) and reads stored reports.
3. **News** returns headlines Google matched on one word. Those that do not mention `CADT` are folded away.
4. **Open web** asks GitHub and, through SearXNG, Telegram, telegra.ph, X and Facebook. SearXNG asks Bing, Yahoo and Yandex (the others refuse the server and are reported).
   Two X posts say CADT was "Allegedly Breached via RCE" and describe a 5.8 GB dump. They never say "databreach", but "breached" and "dump" are in its event family, so they
   match as a whole and come **first**. The official CADT Telegram channels and unrelated "CADT" pages mention only the name and sit under "show N that mention only part of it".
5. **Dark web** answers 8 of 10 engines; none of the links mentions the search, so none is listed as a match.
6. The summary card tells this in numbered sentences. You click **AI summary**: it returns a short summary, a story in the order things were claimed, a timeline of the dated
   claims, and findings, each citing the items they came from. Anything it judged unrelated is folded away.
7. You click **Markdown** to download the search: the summary, what was asked (which places answered, which engines did not), and every numbered reference with its
   unclickable address. You attach it to a ticket. Treat it as leads to verify, not findings.

---

*Where to read more:* `docs/02-schema.md` (why the schema looks like this), `docs/03-roadmap.md` (what is planned and what was rejected), `docs/04-environment.md` (every setting),
`RUN.md` (running it), and `docs/adr/` (one file per decision, newest at the end: 0058 is the open-web search and SearXNG, 0059 is the free-text download).
