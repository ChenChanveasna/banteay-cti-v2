# Schema design

`db/migrations/001_core.sql` is the specification. This file explains the
decisions behind it.

## Research this is based on

Three mature open-source platforms were examined before designing this.

**OpenCTI** stores knowledge in Elasticsearch (with Redis for streaming,
RabbitMQ for queueing, MinIO for files) and models everything as STIX 2.1
SDOs and SCOs joined by explicit relationship objects. Powerful, and the
wrong shape here: it is a document store plus a graph overlay, sized for
millions of objects from dozens of connectors. Four backing services buys
nothing at this scale. What was taken: the entity/observable split and
explicit, typed relationships.

**IntelOwl** is the closest analogue to this project — a Django/PostgreSQL
analyzer-orchestration platform, i.e. a VirusTotal-and-many-others wrapper.
Its core is four models:

| IntelOwl | Role | Here |
|---|---|---|
| `Analyzable` | the thing being looked at | `nodes` + `observables` |
| `Job` | one analysis run, status enum, which analyzers ran | `jobs` + `job_targets` |
| `AnalyzerReport` | one plugin's result, raw output in a JSONField | `source_observations` |
| `*DataModel` | **normalised fields merged across analyzers** | `ip_facts` / `domain_facts` / `file_facts` |

That last row is the design insight worth the whole exercise. IntelOwl keeps
the raw per-analyzer output *and* a normalised typed layer on top —
`evaluation`, `reliability`, `kill_chain_phase`, `tags`, `malware_family`,
`external_references`, plus per-type subclasses carrying ASN/geo (IP),
resolutions/DNS (domain), signatures/stats (file) — with a `merge()` that
folds several analyzers into one record. The previous build had neither half
properly: it discarded most of the raw payload *and* had nowhere structured
to put what it kept.

**MISP** models Event → Attribute → Object, where an Object is a
template-composed group of attributes that belong together (a "file" object
is filename + md5 + sha256 + size as one thing). Not adopted yet, but it is
the right answer to "this hash, this C2 IP and this URL are one artefact",
which is a gap here.

---

## Fix 1 — `source_observations` is append-only

### What was wrong

```sql
CONSTRAINT uq_enrichment UNIQUE (node_id, source_id)   -- the old schema
```

One row per (node, source), overwritten on every refresh. So a source's
previous answer was destroyed each time it was re-queried.

Consequences:

* Detection drift — the single most valuable signal a reputation source
  gives you over time — was unrepresentable. "This hash went 4/72 → 92/72
  over six weeks" could not be asked.
* "What was this verdict based on when the analyst acted on it?" had no
  answer during an incident review.
* A scheduled watch diffed against nothing, so it could only ever report the
  current state.

### What replaces it

An observation is *a statement made by a source at a point in time* — a
historical fact. Facts do not change. A newer answer is a new row; the older
row keeps its findings and loses only its `is_current` flag.

```sql
CREATE UNIQUE INDEX uq_observation_current
    ON source_observations (node_id, source_id) WHERE is_current;
```

A **partial** unique index: the cache lookup is exactly as cheap as the old
`UNIQUE(node_id, source_id)` was, while unlimited history sits behind it.

### The cost, and the mitigation

Naively, refreshing a stable indicator every six hours writes ~1,460
identical rows a year. So `record_observation()` hashes the *meaning* of an
answer — status, verdict, score, evidence, with volatile keys like
`fetched_at` and `latency_ms` excluded — and when it matches the current
row, nothing is appended: `checked_at` and `expires_at` move forward
instead.

The history therefore records **changes**, which is what anyone reads it
for.

---

## Fix 2 — typed fact tables

### What was wrong

Every structural fact a source reported — an IP's ASN and country, a
domain's registrar and nameservers, a file's size and threat label — went
into one `evidence` JSONB blob per source. That made it:

* **unqueryable** — "every malicious IP in AS9009" was not a question the
  database could answer;
* **unindexable** — no way to find recently-registered domains;
* **unmergeable** — four sources each knew the country, and the UI rendered
  four separate collapsed JSON dumps;
* **unlabelled** — the frontend maintained a hand-written map of which JSON
  keys were worth displaying at all.

### What replaces it

One row per node in a typed table, merged across sources, with per-field
provenance:

```json
{"asn":     {"source": "virustotal", "grade": "A", "at": "2026-09-19T10:00:00Z"},
 "country": {"source": "abuseipdb",  "grade": "B", "at": "2026-09-19T10:00:01Z"}}
```

Merge rules, written down rather than clever:

1. NULL never overwrites a value — a source that does not know a field must
   not erase what another source did know.
2. A scalar is replaced by a *more reliable* source (Admiralty grade), or by
   an equally reliable one that is newer — infrastructure facts genuinely
   change.
3. Arrays are unioned — `hostnames`, `nameservers`, `malware_families` are
   legitimately multi-source.
4. Unknown keys are ignored, never fatal. A source adding a field to its API
   must not break ingestion.

`find_by_asn()` exists in `repository/facts.py` as a concrete demonstration:
that query is impossible against a per-source JSON blob, and it is the kind
of pivot that makes this more than a lookup box.

---

## Fix 3 — raw payloads are kept

`source_observations.raw` holds the complete response; `fetch_archive` holds
feed and page bodies.

The failure this prevents: a regex-based parser silently returns zero
results because a site changed its markup, the ingestion run records
`items_fetched: 0`, and there is nothing left to debug against — the source
has already moved on. In the previous build an entire separate diagnostic
script existed to compensate for this gap.

Bounded on purpose (`BANTEAY_MAX_RAW_BYTES`, default 256 kB, `truncated`
flag recorded). The goal is "enough to re-run the parser against", not a web
archive.

---

## Fix 4 (free) — one job model

The previous build had four run-tracking shapes for one concept: `searches`,
`batch_jobs` + `batch_job_items`, `scheduled_runs` + `scheduled_run_hits`,
and `ingestion_runs`. All four modelled "someone asked for an analysis, N
sources ran, here is what came back".

That is why every result-facing feature had to be built three or four times —
the AI assessment panel was implemented separately for single search, batch
and schedules, with three prompts, three heuristic engines and three
migrations.

Here: `jobs` (discriminated by `kind`) + `job_targets`. A batch of 50 has 50
targets; a single lookup has one. Same shape either way, so a feature is
written once.

`jobs.events` is JSONB, not a text blob: the old 8 kB joined log string could
only be grepped by a human, never filtered, counted or aggregated.

---

## What was kept from the previous schema

Not everything needed changing, and churn for its own sake is a cost:

* the `nodes` supertype split with `observables`/`entities` subtype tables —
  one uniform id space for relationships and search, with genuinely
  different columns per half;
* the PostgreSQL-generated `search_vector` column;
* real enum types rather than `CHECK` constraints on `TEXT`;
* GIN full-text and trigram indexes, and the `ON DELETE CASCADE` rules;
* `lookup_key UNIQUE` as the single deduplication point.

Those were right the first time.
