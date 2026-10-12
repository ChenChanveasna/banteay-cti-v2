# ADR 0031 — An indicator's TLP comes from its sources and only ever rises

Status: accepted (2026-10-11) · migration 013 (backfill only, no schema change)

## Context

STIX export (ADR 0029) and Telegram alerts (ADR 0028) are the two ways data leaves Banteay, and
both refuse anything whose `observables.tlp` is AMBER, AMBER+STRICT or RED. But nothing ever set
that column: `upsert_observable` took a `tlp` argument only when the row was created, no caller
passed one, and an update never touched it. Every observable was `clear` [measured: 790 of 790 on
the dev database], while OTX pulses carry their own TLP (5 indicators had GREEN pulses). So:

* GREEN data was exported marked TLP:WHITE (wrong marking);
* an indicator known only from an AMBER pulse would have been exported and alerted on.

## Decision

1. **A source's answer carries a TLP.** `Observation.tlp` (contract, default `clear`). OTX sets it
   to the most restricted TLP among **all** the pulses in its answer, not only the 50 it keeps
   (`otx.pulse_tlp`). `white` (TLP 1.0) reads as `clear`; a label we do not know reads as `amber`,
   so a typo can never make partner data public. VirusTotal and AbuseIPDB publish no TLP and stay
   `clear`; feeds carry none either (`FeedItem` has no TLP, every report is `clear`).
2. **The answer's TLP marks the indicator.** The writer raises the observable when an `ok` answer
   is above `clear`. A failed refresh raises nothing (it carries no data).
3. **TLP only ever rises.** `upsert_observable` updates `tlp` to `GREATEST(existing, incoming)`,
   in the order of the `tlp_t` enum (clear < green < amber < amber+strict < red), the same way
   `first_seen` only moves earlier. An indicator seen once in an AMBER pulse stays AMBER even when a
   later answer only has public pulses: the indicator was shared under that restriction, and we
   cannot tell which later public mention is independent of it. Most restricted wins.
4. **Backfill.** Migration 013 applies the same rule to the OTX answers already stored (it can only
   see the 50 pulses kept in `evidence`). On the dev database it raised 5 observables to GREEN.

## Consequences

* Nothing lowers a TLP. If an analyst needs to share an indicator a source restricted, that is a
  manual decision that does not exist yet (an admin "set TLP" action would be the place for it).
* `facaai3.com` now exports with a TLP:GREEN marking, as its OTX pulses say.
* The content hash of an observation is unchanged (TLP is not part of `source_observations`), so
  this adds no history rows.
* Tests: `test_tlp_only_rises` (repository), `test_the_answer_carries_the_most_restricted_pulse_tlp`
  and `test_real_recordings_carry_their_pulse_tlp` (OTX), and in `test_stix_export.py` the
  end-to-end refusal after an AMBER lookup, the GREEN marking, and the backfill migration.
