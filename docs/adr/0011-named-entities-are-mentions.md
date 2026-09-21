# ADR 0011 — Actors and malware families are `EntityMention`s, not `Relation`s

**Status:** accepted · **Date:** 2026-09-20

## Context

OTX's most valuable output is a label on an indicator: adversary `APT-Q-27`, malware
family `Trojan:Win32/GhostRAT`, TLP, targeted countries. A `Relation` needs a target
that layer 0 accepts as an indicator (ADR 0010); `detect("APT-Q-27")` is a *keyword*,
and a keyword is a search term, never a node. So these could not be edges as designed.

## Decision

A separate contract, `EntityMention(kind, name, rel_type, confidence, attributes)`,
carried on `Observation.entities`:

* `kind` is `EntityKind`: `threat_actor` or `malware_family` (snake_case, equal to the matching
  `EntityType` values, i.e. the node types).
* `rel_type` is restricted to how an indicator relates to a named thing:
  `attributed-to` (actor), `indicates` (family), or `related-to`.
* The adapter passes the **source's own words**. Naming is messy (`Trojan:Win32/GhostRAT`,
  `Gh0stRAT`, `gh0st`), so resolving a mention to an entity node - and merging aliases -
  is the pipeline's job (`upsert_entity`), not the adapter's.
* Placeholder names real feeds emit (OTX lists a family with `display_name: ""`, or
  `N/A`, `unknown`, `-`) are rejected by the contract and never become nodes.
* One mention per distinct name however many pulses repeat it; the pulses are an
  attribute and each repeat raises confidence (60 -> 90).
* A non-answer cannot carry entities, same rule as relations.

## Consequences

The graph can show "this domain is attributed to APT-Q-27 and indicates GhostRAT" from a source
that only provides names.

**The gap this ADR first flagged is closed** (2026-09-20, ADR 0012): `entities.ent_type` is now a
fixed vocabulary, `EntityType` (`cve`, `attack_technique`, `attack_tactic`, `attack_group`,
`attack_software`, `threat_actor`, `malware_family`), with a shape CHECK (migration 003) and two
integrity checks. Fixing it also exposed that **no catalogue entity was findable by its own
indicator** (`upsert_entity` stored `cve:cve-2021-44228`; `detect()` looks for
`cve:CVE-2021-44228`), which would have silently broken serving CVEs from the database. Catalogue
entities now take their key from layer 0, so it is identical to `Indicator.lookup_key` by
construction; named entities get a normalised-name key.
