# ADR 0015 — ATT&CK reference data, revoked ids, and name search

**Status:** accepted · **Date:** 2026-09-21 (no migration)

## Decisions

1. **Shipped, not fetched.** ATT&CK changes about twice a year, and search, the technique heatmap and
   the LLM technique validator (invariant 12) must work offline (ADR 0003). The extract
   `data/attack/enterprise-attack-19.2.min.json.gz` (473 KB) is committed; `banteay attack seed` loads
   it. `scripts/build_attack.py` rebuilds it from MITRE's official STIX bundle, **deterministically**
   (same bundle → same bytes), and records the bundle's SHA-256 inside the extract.
2. **Our own extractor, checked against the previous build.** The previous build committed only its
   derived file. On the same v19.2 bundle ours gives the same 15 tactics, 697 techniques, 176 groups,
   825 software and 17,139 `uses` — object for object, edge for edge. It differs in the revocation
   map, on purpose: it follows chains, so `T1073`, `T1150`, `T1162` map to current techniques; the old
   file mapped them to ids that are themselves revoked. It also covers revoked groups and software
   (`G0118 → G0016`): 157 entries against 149.
3. **ATT&CK objects are ordinary catalogue entities** (ADR 0012): `attack_tactic|technique|group|software`,
   keyed by `detect()` of the id. `T1059` from the seed, from a VirusTotal sandbox and from a report
   are one node. Tactic membership and platforms live in `attributes`; `T1059.001 --subtechnique-of--> T1059`
   (new `RelType`, confidence 100); `G0016 --uses--> T1059` (confidence 90). A sub-technique's parent
   comes from its id, never from a separate field that could disagree.
4. **Revoked ids resolve.** Every revoked id is an alias of its replacement. `lookup("T1562")` serves
   T1685 and says so; the writer maps a revoked id from any source to the current object at write time,
   so no empty stub is created beside it. `resolve_attack_id` never redirects an id that is itself
   current.
5. **Name search** (`repository/search.py`), in tiers: id → name → alias (case-insensitive, exact) →
   full-text (whole words: `conti` never matches `ElenaConti`) → trigram ≥ 0.4 **only when nothing
   above matched**. Measured: `similarity('APT29','APT28') = 0.5`, so fuzzy results beside an exact hit
   would list the wrong group next to the right one. Free text in `lookup()` now returns `matches`, and
   the case file of the single exact match when there is exactly one. Search never sends a request.
6. **Attribution** is printed with any ATT&CK data (`NOTICE.md`, `README.md`, CLI footer).

## Two bugs found and fixed on the way

* **An entity re-touch erased the node's name and search text.** `upsert_node` overwrote
  `display_name`/`search_text` on every call, so after the seed one sandbox edge to `G0016` renamed the
  node "G0016" and removed "Cozy Bear" from search. `upsert_entity` now re-derives both from the merged
  entity row. A catalogue stub named by its id (`T1059`) takes the real name when reference data
  supplies one; a later id-only touch leaves it. (Both confirmed by disabling each fix: tests fail.)
* **Seeding was too slow for a one-edge-at-a-time writer** (62 s; 106 s to re-seed). `upsert_relationships`
  does the same per-row rules in set-based statements (18 s total, now dominated by the 1,713 entity
  upserts). A property test holds it equal to the single-row function over random edge sequences.

## Known limits

* An object MITRE drops is not deleted (edges and reports may point at it); it keeps its old
  `attack_version`, and the seed result counts such objects.
* Named entities from OTX (`APT-Q-27`, malware families) are not linked to ATT&CK groups or software
  by alias yet; search finds both, separately.
* Aliases are shown as MITRE lists them (including revoked ids such as `G0118` for APT29).
* No ATT&CK Mobile / ICS matrices; Enterprise only.
