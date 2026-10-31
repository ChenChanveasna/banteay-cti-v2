# ADR 0046 — Passages: spelling variants by a name key; vector search measured and rejected (RAG stage B)

Status: accepted (2026-10-29) · no migration · follows ADR 0044 (keyword passages, stage A)

## Context

ADR 0044 built the AI summary's passages on keyword search and left one gap for "stage B": spelling
variants. OTX labels a family `Trojan:Win32/GhostRAT`; ATT&CK calls it `gh0st RAT` (S0032); a word index
finds neither from the other, so `facaai3.com` got no passage at all. Stage B was planned as vector search
(pgvector + fastembed `BAAI/bge-small-en-v1.5`, hashing fallback), decided with the user on 2026-10-18.

Before wiring it in, it was measured on the dev corpus (2026-10-29): 4,132 pieces (598 reports with text,
ATT&CK groups and software, CVE descriptions; the same ≤ 1,200-char windows stage A shows), embedded in
269 s at 4 threads, batch 4 (14 pieces/s; batch 16 was slower, 9/s), 312 MB peak memory, 19–45 ms per
query. The queries are what the case file gives: names.

Rank of the entry that should be found, among 4,132 pieces grouped by document [measured]:

| Query → expected | BGE-small | hashing (words + trigrams) | name key |
|---|---|---|---|
| GhostRAT → S0032 gh0st RAT | **1,161** (sim 0.50) | 1 (0.31) | match |
| Cl0p → S0611 Clop | 18 | 2,951 | match |
| LummaC2 → S1213 Lumma Stealer | 1 | 2 | no |
| Log4Shell → CVE-2021-44228 | 6 | 4 | no |
| Fancy Bear → G0007 APT28 | 564 | 1,066 | (alias: already found by stage A) |

BGE reads a name by its shape: GhostRAT ~ MagicRAT = 0.81 but GhostRAT ~ gh0st RAT = 0.50; "Fancy Bear"
returned **Saint Bear and Ember Bear** first, the actor conflation ADR 0044 was written to avoid; an invented
name ("Zorbex") scored 0.67 against BendyBear. Above ~0.75 its only hits were exact names (Clop 0.79,
Volt Typhoon 0.80, Mimikatz 0.79), which keyword search already finds. Prefixing "malware" or skipping the
query instruction did not change the ranks. The hashing vectors found GhostRAT but missed Cl0p/Clop.

## Decision

**No vectors.** Spelling variants are a name-matching problem, solved by a key, in `pipeline/passages.py`
(`name_key`, `spelling_matches`) and one read (`repository.reads.attack_names`). Decided with the user.

1. **The key** (`name_key`): NFKC, case-folded, letters and digits only, and a digit between two letters
   read as the letter (`0→o 1→i 3→e 4→a 5→s 7→t 8→b`): `gh0st RAT` = `GhostRAT`, `Cl0p` = `Clop`,
   full-width `ＧｈｏｓｔＲＡＴ` too. Other digits stay: `APT28` ≠ `APT29`, `LockBit 3.0` ≠ `LockBit`. Keys
   under 4 characters are not matched. Pure, stable (`name_key(name_key(x)) == name_key(x)`, fuzzed).
2. **What is matched to what.** The case file's names (for an indicator: its actors, malware families and
   label words; for an entity: its own names only, as in ADR 0044 §1) against ATT&CK only, by kind: an
   actor's name to `attack_group`, a malware name to `attack_software`. Collisions measured over 1,117
   entities and 1,775 keys: 30 keys name more than one entity, and only one of them is a spelling
   variant (Clop/Cl0p); the rest are real ambiguities the rules below handle:
   * a primary **name beats an alias** (`Thrip` is G0076, not Lotus Blossom's alias);
   * a key **two entries share matches neither** (`UAC-0056` is an alias of Ember Bear *and* Saint Bear;
     `Sofacy` of APT28 *and* CORESHELL, kept apart by kind);
   * an ATT&CK name is also keyed without a trailing class word (`gh0st RAT` → gh0st), alias priority,
     because VirusTotal's label `trojan.silverfox/gh0st` gives the bare word;
   * **ransomware tracker names are never matched** (ADR 0037: `Chaos` the crew is not S0220), entries
     already in the case file are not matches (they are linked), synthetic entries are never matched.
3. **What a match adds.** The entry's reference text as an entity passage carrying `same_name_as` (the
   case file's spelling), after the case file's own entities, within the existing 2 reference passages;
   and its name and five aliases as report search terms (after the case file's own, still ≤ 12), so a
   report that says "gh0st RAT" is found for "GhostRAT". Nothing is written to the graph: a spelling match
   is never an edge.
4. **The model is told** (prompt version 4) that such a passage is the ATT&CK entry for that name, not a
   graph link, and must never be presented as linking the indicator to it. CLI and UI show
   "matched by name to GhostRAT, not linked".

## Consequences

* **Measured on the dev database (read only):** of 34 indicators with actor or malware names or a file
  label, 3 gain a match, all right: GhostRAT → S0032 (`facaai3.com`, `154.23.182.117`), Cl0p → S0611 and
  Emotet → S0367 (`chipmongbank.com`; the same spelling, but not linked in the graph). Of 29 OTX/VT-made
  actor and malware entity pages, the same 3. No wrong match. `facaai3.com` went from no passage to
  gh0st RAT's ATT&CK text. ~32 ms per call (one read of ~1,000 names), beside a ~6 s model call.
* **A curated nickname list was considered and left out:** the 17 famous nicknames checked (Log4Shell,
  ProxyLogon, Citrix Bleed, …) all map correctly to their stored KEV/NVD entries, but 0 of 598 stored
  reports use any of them. Add it when reports do.
* Still not caught: names unrelated in spelling (LummaC2 vs Lumma Stealer, unless ATT&CK lists the alias);
  a name that is an ordinary word (`PowerShell`, `Play`) still matches ordinary prose (ADR 0044).
* No new dependency, no model download, no migration; zero-key and offline mode unchanged (invariant 8).
  fastembed, onnxruntime and the downloaded model were removed after the measurement.
* If vectors are revisited, measure first with prose queries (a question, a report), not names; the
  harness that produced the table above is described here and takes ~5 minutes to re-run.
