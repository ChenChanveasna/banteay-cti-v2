# ADR 0037 — Ransomware groups: one entity per group, named by a strict key

Status: accepted (2026-10-15) — naming rule built; writing the entities and edges is the next step

## Context

The two leak-site trackers (ransomware.live, RansomLook) name the group behind every victim post,
but the graph has no group entity, so "which victims did LockBit post" is answered by report search,
not the graph (the open item from the 2026-09-30 review). Before any entity is written, the name
has to give one identity per group. Measured on all 1,331 stored tracker titles (985 ransomware.live,
346 RansomLook, 2026-09-14 to 2026-10-15):

* **The trackers spell the same group differently.** ransomware.live writes a capitalised slug
  (`Thegentlemen`, `Incransom`, `Arcusmedia`), RansomLook lowercase words (`the gentlemen`,
  `inc ransom`, `arcus media`). The existing named-entity key (case-folded, spaces collapsed)
  makes these two nodes: 96 groups from 135 spellings.
* **Names collide with ATT&CK.** Tracker `Chaos` is a ransomware crew; ATT&CK S0220 `Chaos` is
  unrelated malware. `Medusalocker` is not ATT&CK G1051 `Medusa Group`. `Lockbit5` is neither
  ATT&CK S1199 `LockBit 2.0` nor S1202 `LockBit 3.0`.
* **Digits are part of names:** `N0n`, `M3rx`, `Cry0`, `Secp0`, `Iah6477`.
* **Title shapes:** ransomware.live `🏴‍☠️ <group> has just published a new victim : <victim>`;
  RansomLook `<victim> By <group>`, where the victim may itself contain " By "
  (`Step By Step By storm`).

## Decision

1. **A new entity type `ransomware_group`**, separate from `attack_group`, `attack_software`,
   `malware_family` and `threat_actor`. The ATT&CK name matcher (`link_to_attack`) does not cover
   it, so `Chaos` can never be linked to S0220 by name.
2. **Key = `ransomware_group_key(name)`**: NFKC, case-folded, letters and digits only, a trailing
   whole word "ransomware" dropped (`Vexy ransomware` = `vexy`; `Incransom` keeps its "ransom").
   No spelling tolerance and no minimum length (`n0n` is a real group). Result on the 1,331 titles:
   **87 groups, 46 found in both trackers, no false merge found.**
3. **Versions stay separate.** `lockbit5` is its own group; a curated `variant-of` edge links it to
   ATT&CK `LockBit 3.0`. Digits are never stripped automatically.
4. **ATT&CK links come only from a curated map**, never from name matching: `alias-of` to Akira
   (G1024), INC Ransom (G1032), Play (G1040), ShinyHunters (G1057), Qilin (S1242), Clop (S0611);
   `variant-of` from `lockbit5` to LockBit 3.0 (S1202). Deliberately absent: `chaos`,
   `medusalocker`.
5. **Unproven near-duplicates stay apart**: `booba team` / `Booba project`, `iah647` / `Iah6477`.
   A false merge pins one crew's victims on another; a missed one only splits a list.
6. **Titles are parsed by the RSS adapter** (`rss.tracker_title(slug, title)` → `(group, victim)`),
   RansomLook at the **last** " By ". Any other feed or shape gives None, never a guess.
7. **Display name** (for the writing step): every spelling seen is kept as an alias; the shown name
   is the spaced spelling, title-cased when the tracker wrote it all lowercase (`The Gentlemen`).

## Consequences

* Layer 0 (`indicators`) gained the type and the key; `sources/rss.py` gained the title parser.
  Nothing is written to the database yet.
* Next: the feed writer creates the group entity per posting, links report and victim to it, applies
  the curated map, and a one-off pass backfills the stored reports.
* A new spelling that the key does not catch (a renamed group, a third tracker's style) shows up as a
  second group; the fix is an alias entry, not a looser key.
