# ADR 0009 — Edges have a fixed vocabulary and remember every source

**Status:** accepted · **Date:** 2026-09-20

## Context

`relationships.rel_type` was free text, so `resolves-to`, `Resolves-To` and
`resolved_to` were three edges; a later weak sighting lowered an edge's confidence
(95 -> 20); an edge asserted by VirusTotal *and* OTX recorded only whichever
arrived first (`uq_relationship` has no `source_id`).

## Decision

* `RelType` (17 values, `indicators/types.py`) is the vocabulary. `upsert_relationship`
  normalises spelling (`Resolves_To` -> `resolves-to`) and **raises** on an unknown
  type. The database enforces only the shape (`rel_type_shape` CHECK); an
  integrity check (`relationship_types_are_known`) catches a well-shaped typo.
* Confidence only rises (`GREATEST`). `is_inferred` stays true only while *every*
  assertion was an inference. Attributes merge.
* `relationship_sources(relationship_id, source_id, first_seen, last_seen)` holds
  every source that has asserted an edge. `relationships.source_id` stays "first
  to assert it".
* Direction is source --rel--> target read as a sentence. Symmetric facts (two
  domains on one IP) are *derived* by a 2-hop query, not stored (`is_inferred`
  covers any that are cached).

## Consequences

Adding a relationship kind is a one-line enum change plus a decision about its
direction. Migration 002 also widened `ip_facts.asn` to BIGINT (valid 32-bit ASNs
exceeded INTEGER).
