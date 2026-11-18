# Banteay CTI — rebuild

On-demand threat-intelligence aggregation and analysis. A ground-up rebuild
of the capstone platform, taken one layer at a time, with the reasoning for
each decision written down as it is made.

**Why rebuild rather than patch.** The original works and is not being
thrown away. But three structural decisions in its schema cannot be fixed by
patching: source answers were overwritten instead of appended (so history was
destroyed), every structural fact lived inside one JSON blob (so nothing
could be queried or pivoted), and raw responses were discarded (so parser
bugs were unreproducible). Those three are fixed here at the foundation, and
everything else is rebuilt on top in dependency order.

---

## Status

| Layer | What | State |
|---|---|---|
| 0 | `indicators` — identity, normalisation, extraction | **done**, 131 tests |
| 1 | `db` — schema, migrations, sessions | **done**, 18 tables |
| 2 | `repository` — the only write path | **done**, 30 tests |
| — | `validation` — contracts + integrity checks | **done**, 40 tests |
| 3 | `sources` — one adapter per external source | **done** — VirusTotal, AbuseIPDB, OTX |
| 4 | `pipeline` — jobs, fan-out, scoring | **started** — lookup, expand, quota, aggregate, case file, CLI |
| 5 | `api` — HTTP surface, then the web UI (`frontend/`) | API **done**; UI **done** — every API route has a screen |

958 tests passing (incl. property-based fuzz tests, `-m fuzz`); 12 opt-in live tests (`-m network`). See `docs/00-BUILD-ORDER.md` for the plan and what is
next.

---

## Run it

```bash
make setup      # venv + editable install
make db-up      # PostgreSQL 18 + pgvector in Docker (port 5433)
make migrate    # apply db/migrations/*.sql
make test       # fast tier: pure functions, no database
make test-all   # everything, including the database integrity suite
make check      # run the data-integrity checks against the live database
make serve      # the HTTP API on 127.0.0.1:8000
make ui         # the web UI on http://localhost:5173 (Node.js + npm needed)
make tor-up     # optional: Tor proxy for the dark-web search (ADR 0045); see RUN.md
make seed       # optional: synthetic [DEMO] data for "Krybit ransomware" and "Microsoft outage" (ADR 0054)
make demo-up    # optional: a separate demo instance on its own database (http://127.0.0.1:8081); make demo-seed fills it (ADR 0055)
docker compose up -d --build   # or: everything in containers (db, tor, api, ui) (ADR 0048, 0053; no host port, see RUN.md)
```

`make help` lists every target. `scripts/banteay.sh` starts or stops the whole stack in one command
(see RUN.md).

---

## Layout

```
src/banteay/
├── indicators/     LAYER 0  pure functions; imports nothing else in the project
│   ├── types.py             IocType, Indicator, IpContext
│   ├── patterns.py          every regex and vocabulary list, in one place
│   ├── normalise.py         canonicalisation - the deduplication guarantee
│   ├── detect.py            classification; the RULES order IS the algorithm
│   ├── extract.py           pulling indicators out of report prose
│   ├── entities.py          entity identity: how an entity's lookup_key is built
│   ├── domains.py           registrable / parent domain of a sub-domain
│   ├── scope.py             outbound scope: may an indicator be sent to a third party?
│   └── tlds.py              the IANA TLD list extraction accepts (ADR 0008)
├── db/             LAYER 1  schema mirror (models.py), migration runner, sessions
├── repository/     LAYER 2  the ONLY code that writes to the database
│   ├── graph.py             nodes, observables, entities, relationships
│   ├── observations.py      append-only source answers  (FIX 1)
│   ├── facts.py             typed, merged fact tables   (FIX 2)
│   ├── jobs.py, schedules.py, expansions.py   work, scheduled searches, relation expansion
│   ├── annotations.py, users.py, alert_chats.py   analyst notes/verdicts, accounts, Telegram chats
│   ├── darkweb.py           dark-web searches and hits (never evidence, ADR 0045)
│   └── sources.py, health.py, reports.py, search.py, browse.py, reads.py, neighbourhood.py
├── validation/              contracts (at the boundary) + checks (at rest)
├── sources/        LAYER 3  one adapter per external source; fetch + parse, never raises
│   ├── base.py              SourceSpec, precheck, fetch helpers
│   ├── virustotal, abuseipdb, otx, nvd, epss, kev, rdap, crtsh, internetdb, urlscan
│   ├── abusech.py + threatfox, urlhaus, malwarebazaar    (one abuse.ch Auth-Key)
│   ├── attack.py, rss.py, catalogue.py                   ATT&CK, feeds, source catalogue
│   └── darkweb.py, news.py  NOT evidence adapters (ADR 0045, 0052)
├── pipeline/       LAYER 4  lookup fan-out, expansion, quota, aggregate/scoring, casefile,
│                            batch, feeds, scheduling, stix/markdown export, llm, passages
├── api/            LAYER 5  FastAPI app (app.py, deps.py, security.py) + routes/ per area
├── alerts/                  Telegram alerts from scheduled searches (rules, messages, telegram)
├── cli.py                   the `banteay` command; mirrors most features
└── config.py                settings; `secret()` is the only key accessor

frontend/src/       React/Vite/TypeScript UI; pages/ has one screen per API area
db/migrations/      canonical schema (001-018). The SQL is the specification.
docker/             api, ui and tor images; docker-compose.yml starts db, tor, api, ui
scripts/            banteay.sh (whole stack), record_golden.py, build_*.py (bundled data), check_tor.py
data/               bundled reference data: attack, rdap, warninglists
tests/
├── unit/           pure, milliseconds, no I/O            (-m unit)
├── contracts/      source payload shapes, golden files   (-m contract)
├── sources/, pipeline/, api/   adapters, orchestration and routes
├── fuzz/           property-based tests                  (-m fuzz)
├── integrity/      invariants against a real database    (-m db)
└── fixtures/       recorded payloads (golden/) and sample case files
docs/               00-BUILD-ORDER, 02-schema, 03-roadmap, 04-environment, 05-system-guide, and 59 ADRs in adr/
RUN.md              running the stack day to day
```

**The layering rule:** a layer imports only layers *below* it (lower numbers),
never one above. Layer 0 imports nothing from the project at all, which
is why it can be tested exhaustively without a fixture in sight.

---

## The three fixes

Detail in `docs/02-schema.md`; the short version:

**1. `source_observations` is append-only.** A source's answer is a
historical fact, so a newer answer is a new row and the old one keeps its
findings. "VirusTotal went 4/72 → 92/72 over six weeks" is now a query.
Identical answers do not append — they extend the cache instead — so the
history records *changes*, not polling noise.

**2. Typed fact tables.** `ip_facts`, `domain_facts`, `file_facts` hold the
structural fields every source reports, merged across sources, each field
carrying its provenance. This is what makes *"every malicious IP in
AS9009"* and *"domains registered in the last 30 days"* answerable at all.

**3. Raw payloads are kept.** Every observation stores the source's complete
response; every feed fetch is archived. A parser bug found next month is
reproducible against the real bytes instead of guessed at.

---

## Testing

Three tiers, separated by marker so the inner loop stays fast:

```bash
pytest -m unit          # ~0.4s   pure functions
pytest -m contract      # ~0.2s   payload shapes, no network
pytest -m db            # ~4s     real PostgreSQL, rolled back per test
```

The database tier builds its schema from the **migrations**, not from
`metadata.create_all()`. Testing the ORM against itself would never catch a
migration that is wrong.

`make check` runs the same integrity invariants against a live database and
exits non-zero on any error, so it works as a cron canary as well as a
developer command.

---

## Working on this

* Read `docs/00-BUILD-ORDER.md` first — it says what each step is and why it
  comes where it does.
* Read `src/banteay/indicators/detect.py`'s module docstring before touching
  layer 0. The order of the rules is the algorithm, and a test locks it in.
* Never write to a graph table outside `repository/`. That rule is what makes
  `lookup_key` a real guarantee.
* Add an ADR to `docs/adr/` for any decision a future reader would otherwise
  have to reverse-engineer.

---

## Licence and attribution

MIT (`LICENSE`). Third-party data and software are listed in `NOTICE.md`.

This project includes MITRE ATT&CK® data (`data/attack/`, loaded with `banteay attack seed`):
**© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation.**
