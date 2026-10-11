# ADR 0029 — STIX 2.1 export of a case file

Status: accepted (2026-10-11) · no migration · roadmap Tier 1 #6

## Context

Results could not leave Banteay for other tools (OpenCTI, MISP, a SIEM); only a batch's CSV existed.
STIX 2.1 is the format those tools import. Decisions confirmed by the user on 2026-10-11: export
**one case file** (batch / schedule-run export later); **leave internal values out**; **anyone
logged in** may export.

## Decision

1. **What one export holds** (`pipeline/stix.py`, `export_stix(session, indicator)`, database only):
   * the indicator as an observable (`domain-name`, `ipv4-addr`/`ipv6-addr` incl. CIDR, `url`,
     `email-addr`, `file` by hash or name, `autonomous-system`, `mutex`, `windows-registry-key`)
     plus an **Indicator** with a STIX pattern, `indicator_types` from our verdict
     (malicious → malicious-activity, suspicious → anomalous-activity, benign, unknown), our
     confidence, the per-source rationale and score in `description`, the sources' evidence pages
     as external references, and the team's tags as labels; `based-on` joins the two;
   * the direct neighbours (the case file's edges): observables, and named things as
     `threat-actor`, `intrusion-set` (ATT&CK groups), `malware` / `tool` (ATT&CK software by its
     kind), `attack-pattern`, `vulnerability` (CVE), with ATT&CK / CVE ids as external references;
   * relationships, mapped by `STIX_REL` (resolves-to, communicates-with, uses, indicates, targets,
     drops, downloads, variant-of, subtechnique-of; anything else is `related-to` with our name in
     the description). An observable relates to a named thing **through its Indicator**
     (`indicator --indicates--> threat-actor`), which is what STIX means by it;
   * reports that mention it (not victim mentions from leak-site trackers) as `report` objects;
   * the analyst's current verdict as an `opinion` on the Indicator (agree / disagree scale against
     our verdict). Analyst **notes are not exported** (free text for colleagues, may name internal
     things), nor usernames;
   * an `identity` "Banteay CTI" as `created_by_ref`; TLP:CLEAR/GREEN markings; a `note` with the
     MITRE ATT&CK attribution whenever ATT&CK objects are present.
2. **What never goes into a file** (same rule as Telegram alerts, ADR 0028): a value whose
   `outbound_block_reason` is set, and anything TLP:AMBER, AMBER+STRICT or RED. As the subject, the
   export is refused (`internal_value`, `restricted_tlp`); as a neighbour or report it is left out
   and counted in a `note` ("N related item(s) were left out"). Synthetic data carries the
   `synthetic-demo` label and `[DEMO]` in its description.
3. **Built with the OASIS `stix2` library** (BSD-3-Clause), which refuses objects the spec forbids;
   it caught a real one while building this (an external reference with only a name).
4. **Ids are deterministic**: UUIDv5 from our lookup keys (observables use the spec's own
   deterministic ids). Exporting twice and importing both gives one object each. The spec says
   non-observable ids SHOULD be UUIDv4; that is a recommendation, and the validator only warns.
   `nodes.stix_id` exists but is empty; storing a v4 id per node on first export would satisfy both,
   at the cost of making an export a write. Not done.
5. **No custom properties**: an earlier draft had `x_banteay_score`; the validator asks for a STIX
   extension for that, so the score lives in the description instead.
6. **Interfaces:** `GET /api/v1/export/stix?q=` (permission `intel:read`, media type
   `application/stix+json;version=2.1`, attachment `banteay-<value>.stix.json`, header
   `X-Banteay-Withheld`), audited as `export.stix` (refusals too, written outside the request's
   transaction so they are kept); CLI `banteay export stix <value> [-o file]`; a **STIX** button on
   the lookup page. Free text is refused (`not_an_indicator`): export an indicator, CVE or ATT&CK id.

## Verification

* The OASIS validator (`stix2-validator` 3.3.1 with the official `cti-stix2-json-schemas`; the
  PyPI wheel ships without its schema folder, so the schemas were cloned) on real exports of
  `facaai3.com`, `154.23.182.117`, `CVE-2021-44228`, `T1059`: **0 errors**. Warnings left: UUIDv4
  (point 4), "URL without hash" on external references, `based-on` to an observable (permitted,
  and what OpenCTI itself exports).
* Tests (44): every bundle re-parsed with `stix2.parse(allow_custom=False)`; patterns checked with
  the OASIS pattern grammar, incl. quotes and backslashes; stable ids; internal and AMBER/RED left
  out; refusals; opinion and labels; demo label; ATT&CK mapping and attribution; API permissions,
  headers, audit, hostile queries. Fuzz: any string `detect()` makes canonical (12 types reached)
  exports to a valid observable + pattern or has no STIX form; any named-thing row gives a valid
  object; any random neighbourhood in the real database (internal values, every TLP, demo data,
  every relationship type and direction) gives a valid bundle with nothing internal or restricted.

## Consequences

* Not built: export of a batch or a scheduled run as one bundle; `x-mitre-tactic` (tactics are
  left out, counted as unsupported); keyword / file path / BTC address have no STIX object.
* Found while fuzzing, outside this feature: an observable's TLP is set when the row is created
  and a later write never changes it, so data cannot be re-marked AMBER after the fact.
