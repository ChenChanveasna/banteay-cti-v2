# ADR 0054 — Demo data: a labelled synthetic corpus so two searches return something

Status: accepted (2026-11-13) · no migration

## Context

A new or reset database (`BANTEAY_DB_ON_MISMATCH=reset` is documented "for demos", ADR 0053) holds nothing until
the feeds have run, and the feeds need the network. The search page then shows an empty screen. Measured on the
dev database on 2026-11-13: `Microsoft outage` found one real report and `Krybit` found the real group with 3
postings, but `Krybit ransomware` found only `Vexy ransomware` (a fuzzy match): the full-text tier needs every
word, and the real group's description is empty, so "ransomware" matches nothing. Demo data has to work without
touching that real data, and ADR 0003 already says it must be labelled so it can never pass for intelligence.

## Decision

1. **`banteay seed demo`** (`make seed` runs it in the api container) calls `pipeline/demo.seed_demo`. It uses
   only repository functions (ADR 0001) and sends nothing. Idempotent: a second run writes nothing.
2. **Content**: `Krybit ransomware` -> a `ransomware_group` entity and 3 leak-site style reports linked with role
   `group`; `Microsoft outage` -> 3 reports. The group's description contains the word "ransomware", which is
   what makes the two-word query match.
3. **Labelling** (ADR 0003): `[DEMO]` in every title, `attributes.synthetic = true`, URLs on `demo.example.org`
   (RFC 2606), publisher "Banteay demo data"; the entity has `is_synthetic` and `provenance = 'synthetic-demo'`
   (so STIX, Markdown and alerts already say `[DEMO]`). `intel_reports` has no `is_synthetic` column and none was
   added: the title prefix, the attribute and the URL are enough to tell, and no migration is needed.
4. **A source row, `demo-data`**: category `demo`, grade F, weight 0, switched off, no adapter. The Reports page
   inner-joins `sources`, so a report with no source would not appear. Weight 0 means it cannot move a verdict.
5. **Victims are invented names in titles, not nodes.** An edge needs a `source_id` (ADR 0009); crediting a real
   tracker with an invented claim would be wrong, and a demo source on an edge would put synthetic data in the graph.
6. **Real data is never touched.** If a non-synthetic `Krybit` group exists the Krybit part is skipped and the
   command says so; the Microsoft part still runs (its URLs are demo-only, so it cannot collide).
7. **Not seeded**: dark-web links (unverified Tor results, ADR 0045) and news (held in memory only, ADR 0052).

## Consequences

* Tested (`tests/pipeline/test_demo_seed.py`) and run through the real CLI on a scratch database: both queries
  return the demo rows, a second run is a no-op, `banteay check` 30/30, `source list` and `source health` show
  `demo-data` as off.
* **Limit**: identity is by name (ADR 0037). If a database is demo-seeded and the real feeds later post `Krybit`,
  the posting attaches to the synthetic node, which stays flagged synthetic with the demo description. Seed
  demo databases; do not seed one that will later collect the real group. There is no `seed remove`.
* **Not fixed here**: on a database with the real `Krybit` (empty description), `Krybit ransomware` still returns
  the fuzzy `Vexy ransomware`. That is a search-ranking gap, separate from demo data.
