# Build order

The sequence, and why each step is where it is. Each step is finished when
its tests pass and its decisions are written down — not when the code runs.

The ordering principle: **build in dependency order, bottom up, and never
start a layer until the one below it is provably correct.** Every step below
depends only on steps above it, so nothing is ever built on a foundation
that is still moving.

---

## ✅ Step 0 — Identity (`banteay.indicators`)

**Done. 131 tests.**

> Ingestion feels like the bottom of the stack. It isn't. Identity is.

Every table in the system deduplicates on one string: `'<type>:<canonical
value>'`. If `HTTP://Evil.COM/` and `hxxp://evil[.]com/` do not produce the
same string, they become two nodes, two histories and two verdicts —
permanently, because nothing downstream can tell they were ever the same
thing. No amount of correct pipeline code recovers from that.

So layer 0 is pure functions with no I/O, no database and no config, which
means it can be tested exhaustively and instantly.

What was built:

- `types.py` — `IocType` as a `StrEnum` instead of bare strings. A typo is
  now an `AttributeError` at import time rather than a silent new node type.
- `patterns.py` — every regex and vocabulary list in one file, because a
  pattern is data.
- `normalise.py` — canonicalisation. Lossless as to identity, lossy as to
  presentation; the original always survives on `Indicator.raw`.
- `detect.py` — classification as an ordered rule list. The order *is* the
  algorithm, so it is data and a test asserts it.
- `extract.py` — destructive ordered passes over report prose.

**Four real bugs the tests caught before any of it shipped:**

| Bug | Why it mattered |
|---|---|
| `evil.com` classified as a *file* | `.com` is a DOS executable extension. Every .com domain would have been misfiled. |
| `Invoice_March.docx` extracted as nothing | The domain pattern has no underscore in its charset, so every underscored filename in every report was silently skipped. |
| `www.cisa.gov` not stoplisted by a `cisa.gov` entry | The stoplist would have needed one entry per subdomain and would always be incomplete. |
| `sha512` unreachable | The enum-coverage meta-test found a type nothing could produce. |

The last one is the pattern worth internalising: a test that asserts *every
enum member is reachable* catches the "added a type, forgot to wire it up"
bug that otherwise sits in a codebase for months looking supported.

---

## ✅ Step 1 — Schema (`db/migrations`, `banteay.db`)

**Done. 17 tables, 62 indexes.**

The SQL is canonical; `models.py` mirrors it. `metadata.create_all()` is
never called anywhere — otherwise the tests would validate the ORM against
itself and never notice a wrong migration.

The three structural fixes live here. See `02-schema.md`.

Also settled here:

- **Migrations use `exec_driver_sql`, never `text()`.** `text()` reads `:21600`
  inside a JSON literal as a bind parameter and first boot fails.
- **One transaction per migration file.** A half-applied migration is the
  worst state to debug.
- **An already-applied file that changes is an error,** not a warning — it
  silently desynchronises every other environment.

---

## ✅ Step 2 — The write path (`banteay.repository`)

**Done. 30 tests.**

One rule: **nothing outside this package issues an INSERT or UPDATE against
a graph table.** That rule is what turns `lookup_key UNIQUE` from a
constraint into a guarantee.

`upsert_observable()` takes an `Indicator`, not a loose `(type, value)`
pair — so it is not *possible* to call it with a value that skipped
normalisation. That was the largest source of duplicate nodes in the
previous build, and the API shape now forbids it rather than documenting
against it.

---

## ✅ Step 2.5 — Validation (`banteay.validation`)

**Done. 40 tests.**

Two layers, catching different failures:

- **`contracts.py`** at the boundary. Nothing malformed gets in. The rule
  that earns its keep: *a source that did not answer cannot carry a
  verdict* — otherwise "we could not check this" is aggregated as "this is
  clean", and an unchecked indicator is shown to an analyst as cleared.
- **`checks.py`** at rest. 17 SQL invariants over what is already stored,
  plus a canonical-drift check that re-derives every stored `lookup_key`
  with the current layer-0 code. That one catches the most dangerous change
  in the codebase: a well-meaning tweak to `normalise_url()` that silently
  orphans every URL node written before it.

Each check is tested twice — against clean data (must pass) and against a
deliberately corrupted row (must fire). A check that never fires is worse
than no check: it produces a green dashboard while the data rots.

---

## ▶ Step 3 — Sources (`banteay.sources`) — IN PROGRESS

Build **VirusTotal first and completely**, before any abstraction exists.

Not the framework — one real adapter against the real API, so the
`SourceAdapter` contract *falls out of* what VT actually needs: key
resolution, per-`ioc_type` endpoints, 404/429 handling, rate-limit
accounting, relationship endpoints. Then AbuseIPDB second. Only then extract
the base class, from two working implementations rather than from
imagination.

"Adapter" means fetch + map + parse + return, not just a parser — see ADR 0010.
Step 3 is **not** VirusTotal alone: AbuseIPDB and OTX followed the same way, and all three are done. Feed adapters (CISA KEV, NVD, RSS) are done too (ADR 0013): `banteay feed run <slug>` populates `cve_facts`, `intel_reports`, `report_nodes`, `node_sightings`. CISA's advisory feed is parsed but not registered (403 to Python clients). Quota enforcement lives in Step 4 (done).

| # | Item | State |
|---|---|---|
| 1 | `sources/base.py` — the minimum contract (`SourceSpec`, `precheck`, `non_answer`) | **done** |
| 2 | `sources/virustotal.py` — object for IP/domain/URL/hash, tier-1 edges, tier-2 pages (resolutions, communicating files, ATT&CK techniques; a file's contacted hosts and dropped files, ADR 0041) | **done** (104 offline tests; 27,000-case corruption fuzz; live suite passes) |
| 3 | `scripts/record_golden.py` + fixtures | **done** — 39 recorded files incl. a real 404, the real 401/422/400 error bodies (`--bad-key`) and the real anonymous 429 (`--no-key`) |
| 4 | `sources/abuseipdb.py`, then extract the shared base | **done** — 75 offline tests, 28,000-case corruption fuzz, live suite; base extracted (`fetch_json`, `map_status`, `parsing.py`); VT's tests unchanged |
| 5 | `sources/otx.py` | **done** — 100 offline tests + 3-source DB tests, 32,000-case corruption fuzz, live suite; new `EntityMention` contract (ADR 0011) |
| 6 | Quota enforcement against `source_quota_usage` | with Step 4 (the pipeline reserves on the calling thread; adapters cannot touch the DB) |
| 7 | `sources/threatfox.py`, `urlhaus.py`, `malwarebazaar.py` (+ `abusech.py`): abuse.ch, one Auth-Key, POST lookups | **done** (ADR 0042; 60 offline tests on recorded answers, 12,000-case corruption run, pipeline tests) |
| 8 | `sources/urlscan.py`: urlscan.io public-scan search, keyless, context only, never submits a scan | **done** (ADR 0043) |

Done when (met for VirusTotal, `tests/integrity/test_virustotal_end_to_end.py`): a
real VT lookup writes one `source_observations` row with its raw payload, merges into
`ip_facts`, and re-running it appends nothing.

## ▶ Step 4 — Pipeline (`banteay.pipeline`) — STARTED

One lookup, end to end. See ADR 0012 for the decisions and the limits.

| Item | State |
|---|---|
| Entity identity fix (`EntityType`, key from layer 0, migration 003, integrity checks) | **done** (prerequisite) |
| `quota.py` - atomic reservation, both windows or neither, autonomous, provider-count sync | **done** |
| `aggregate.py` - weighted verdict, disagreement, confidence with a written rationale | **done** |
| `writer.py` - observation, facts, edges, entities, job events, on the calling thread | **done** |
| `casefile.py` - everything known, from the database only; refresh state; last analysis date | **done** |
| `lookup.py` - DB-first, cooldown, plan -> parallel fan-out -> persist -> aggregate | **done** |
| `expand()` - tier-2 pages (resolutions, files, passive DNS, ATT&CK) | **done** |
| CLI: `banteay lookup [--refresh] [--json]`, `banteay quota` | **done** (verified live) |
| Batch jobs on the same job model (`create_batch`/`run_batch`, resumable, quota pause, `banteay batch …`) | **done** (ADR 0014) |
| Graph write lock (deadlock between lookups of related indicators) | **done** (ADR 0014) |
| Feed runs (`banteay feed run`) | **done** (ADR 0013) |
| Scheduled feed collection (`pipeline/schedule.py`, thread in `banteay serve`, `feed schedule` / `feed run-due`, `PATCH /feeds/{slug}`) | **done** (ADR 0018) |
| Scheduled searches (`pipeline/scheduled.py`, migration 009, `/schedules`, UI "Scheduled searches"): re-run a saved query, diff against the previous completed run, rule-based assessment | **done** (ADR 0022) |
| Feed adapters (CISA KEV, NVD, RSS) writing `intel_reports` | **done** (ADR 0013) |
| ATT&CK reference seed (`banteay attack seed`), revoked-id resolution, name search in `lookup` | **done** (ADR 0015) |
| Graph read layer (`graph_for`, bounded neighbourhood) + saved expansion state (migration 005) | **done** (ADR 0016) |
| Refresh re-running expanded groups; per-source cooldown | **done** (ADR 0039) |

Done when: one lookup fans out, persists, aggregates and serves; a second serves with no API call;
Refresh is cooled down; a failed source never destroys a good answer. **Met** - offline (118 pipeline
tests over recorded responses, including two real connections racing) and live (`facaai3.com` and
`154.23.182.117` through the real APIs into the real database).

## ▶ Step 5 — API, then UI — API DONE, UI DONE (first version)

FastAPI over the repository. Nothing new conceptually — if the layers below
are right this is mostly serialisation. ADR 0017.

| Piece | State |
|---|---|
| Accounts + audit log (migration 006, `repository/users.py`); no sign-up, admin-created accounts, first admin via `banteay user create` | **done** |
| Auth: bcrypt, JWT with `token_version` revocation, login lockout, forced first password change, 3 roles in code | **done** |
| Routes: health, auth, lookup, graph, expand, sources, ATT&CK status, batches (background, CSV), admin users/audit, feeds | **done** |
| Browse lists: reports (+ detail), CVEs/KEV, observables, entities (`repository/browse.py`) | **done** (24 paths in total) |
| History (migration 007), dashboard, ATT&CK matrix | **done** |
| AI analysis endpoint: rule-based engine for single lookups (`pipeline/analysis.py`, `GET /analysis`, `banteay analyse`) | **done** (ADR 0019); LLM engine **done** (ADR 0036: DeepSeek, `POST /analysis/llm`, `banteay analyse --llm`); report/reference passages by keyword search **done** (ADR 0044, migration 016: RAG stage A); stage B **done as spelling variants, vectors measured and rejected** (ADR 0046: `name_key`, ATT&CK entries matched by name, `same_name_as`) |
| Export (STIX 2.1 / Markdown) | STIX 2.1 **done** (ADR 0029: `GET /export/stix`, `banteay export stix`); Markdown **done** (ADR 0040: `GET /export/markdown`, `banteay export markdown`) |
| `banteay serve`, `make serve` | **done** |
| Admin source switches honoured by every request; per-search source choice (`?sources=`) | **done** (ADR 0020) |
| Supabase for login | **rejected** (ADR 0017: second DB, needs internet, offline demo) |
| UI (React + TS + Vite + MUI, `frontend/`, `make ui`): login, dashboard, lookup, graph + expand, indicators, threats, reports, CVEs, ATT&CK matrix, bulk lookup, history, admin (users, sources, feeds, audit) | **done** (ADR 0021); per-search source choice ("Refresh only…") and graph filters **done** (ADR 0040) |
| Graph explorer drawn in relationship groups (hubs per group, radial layout, fold/hide, per-group places and counts in the API) | **done** (ADR 0038) |

Done when: every route but health/login refuses an anonymous caller; each role is refused what it
may not do, on the server; a viewer never spends quota; the API tests run the real routes against
the test database and recorded responses. **Met** (58 API tests).

---

## How to work through a step

1. Write the module docstring first. If the *why* cannot be written in a
   paragraph, the design is not ready.
2. Write the tests that describe the decisions, not the functions.
3. Implement until green.
4. Record anything surprising as an ADR in `docs/adr/`.
5. Run `make check` — the integrity suite must stay green as data appears.
