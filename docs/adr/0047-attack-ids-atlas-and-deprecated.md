# ADR 0047 — ATT&CK ids: MITRE ATLAS ids are not extracted; deprecated ids are named, not mapped

Status: accepted (2026-10-31) · no migration · amends ADR 0015 (ATT&CK seed) · closes RSS defect R11

## Context

`make check` warned `attack_ids_are_in_the_reference_data` on two nameless ATT&CK technique nodes
in the dev database [measured 2026-10-31]. (The third id in R11, revoked `T1656`, was already mapped
to `T1684.001` on the way in by `resolve_attack_id` in `feeds.write_report`.) The two had different
causes:

* **`T0068`**, linked from a Microsoft post about ASCII smuggling in AI prompt injection. The
  extractor's pattern `\bT\d{4}` matches inside `AML.T0068`: `\b` sits between `.` and `T`. `AML.T####`
  is MITRE ATLAS (attacks on AI systems), a different catalogue whose numbers overlap ATT&CK's.
  The article itself could not be re-read (microsoft.com answers 403 from this network), so "the post
  said `AML.T0068`" is [assumed] from the topic; the extractor bug is [measured]
  (`extract_iocs("AML.T0068")` gave `attack_technique:T0068`).
* **`T1064`** "Scripting", from a VirusTotal sandbox `uses` edge. MITRE **deprecated** it in 2020
  without a `revoked-by` successor, so it is neither current nor in `revoked_map`, and the extract
  dropped it. v19.2 has 12 such techniques, 9 groups (mostly turned into Campaigns) and 1 malware
  (`TRITON`, added to Enterprise by mistake) [measured on the official bundle, sha256 dc1639ca…].

## Decision

1. **Extraction:** an ATT&CK id directly after a `.` is not extracted
   (`patterns.EX_TECHNIQUE = (?<!\.)\bT\d{4}…`). `(T1190)`, `/techniques/T1566/`, `[T1027]` still are.
2. **Deprecated objects are kept by name, with no edges and no replacement.** The extract gains a
   `deprecated` list (techniques, groups, software; a course-of-action that reuses a technique id is
   not one). The seeder writes them as ordinary ATT&CK entities with `attributes.deprecated = true`
   and the current `attack_version`, so a sandbox citing `T1064` lands on "Scripting" with MITRE's own
   text ("deprecated. Please use Command and Scripting Interpreter where appropriate").
3. **We do not map a deprecated id to a successor.** MITRE names none in data; `T1064 → T1059` would
   be our guess, presented as MITRE's.
4. **Nothing treats a deprecated object as current:** left out of the matrix, the Threats list, the
   dashboard actor/malware counts, the exact-name link to ATT&CK (`link_to_attack`) and the spelling
   variants (`attack_names`, ADR 0046). Reachable by lookup of its id only; the lookup page shows
   a "deprecated in MITRE ATT&CK" notice.
5. Current objects are written with `deprecated = false`: entity attributes merge on update, so an
   object MITRE brings back would otherwise keep the flag.

## Consequences

* Dev DB after reseed: 22 deprecated entities (11 new, `T1064` stub named); `make check` 30/30,
  0 warnings [measured]. The orphan `T0068` node and its report link were removed by hand.
* The extract grew 473 KB → 479 KB; every other section is unchanged (compared key by key).
* An ATLAS id is now simply not extracted. Storing ATLAS as its own catalogue is not planned.
* `detect("AML.T0068")` (typed in the search box) is still read as the domain `aml.t0068`: a separate,
  smaller gap (a TLD with digits is accepted by `detect`), left open.
