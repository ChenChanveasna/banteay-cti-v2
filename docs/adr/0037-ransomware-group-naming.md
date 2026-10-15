# ADR 0037 — Ransomware groups: one entity per group, named by a strict key

Status: accepted (2026-10-15) — built: naming rule, feed writer, backfill (migration 015)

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

8. **What a posting writes** (`pipeline/ransomware.py`, called by the feed writer for feeds that
   name victims): the group entity (first/last seen = the posting dates); a report link with a new
   role **`group`** (migration 015), so the group is never counted as an indicator, never makes a
   tracker report pass "with indicators" and never corroborates anything; `group --targets-->
   victim` for each victim the title gave as a node (source = the tracker, confidence 50); the
   curated ATT&CK edge (inferred, confidence 90) once the ATT&CK seed has run. Re-extracting a
   posting keeps its group link. `banteay feed groups` links every stored posting (idempotent).
9. **Integrity check** `group_links_name_ransomware_groups` (error): a `group` link must point at a
   `ransomware_group` node.

## Consequences

* Dev database, 2026-10-15: migration 015 applied; `banteay feed groups` linked all 1,331 stored
  postings in 9 s → 87 groups (largest: N0n 142 postings, The Gentlemen 124, Qilin 118), 180
  `targets` edges, the 7 curated ATT&CK edges, still 0 indicator links on tracker reports;
  `make check` 28/29 with the one known ATT&CK warning.
* UI: a report shows "Posted by <group>"; the group's case file lists its postings; the Threats
  page filters `Ransomware group`; the dashboard counts groups; the graph draws groups as actors.
* Victims that are plain company names (most of them) are not nodes, so "which victims did a group
  post" is the group's report list, and the graph holds only victims with a domain.
* A new spelling that the key does not catch (a renamed group, a third tracker's style) shows up as a
  second group; the fix is an alias entry, not a looser key.
