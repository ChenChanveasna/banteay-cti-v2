# ADR 0027 — Evidence ageing: old answers count for less

Status: accepted (2026-10-09) · no migration · aggregate rule 8

## Context

The database is served first, whatever the age (ADR 0012, the lookup pipeline): nothing is re-fetched
until someone presses Refresh. So an IP that VirusTotal flagged as a C2 server in March still
reads "malicious 97, confidence 61" in September, when the address has very likely been
reassigned. The `stale` flag says the data is old; the confidence did not.

Real data shows it already: `154.23.182.117` was last confirmed 2026-09-20. On 2026-10-09 (19 days
later) its confidence should no longer be what it was on the day it was checked.

## Decision

1. **The confidence ages; the score and the verdict never do.** The score is what the sources
   said, and the platform's job is to show that faithfully (ADR 0005, append-only). How much to
   trust it *now* is the confidence, and that is what changes. A verdict that flipped with time
   alone would also make scheduled searches (ADR 0022) report "changed" for indicators nobody touched.
2. **Per opinion, from `checked_at`.** Each opinion's weight in the confidence's evidence term is
   multiplied by `decay_factor(kind, age)`, where age is the time since we last confirmed that
   source's answer (`source_observations.checked_at`: an identical re-fetch advances it, a failed
   one does not). So a partial Refresh (VirusTotal answers today, OTX times out) restores
   VirusTotal's share only. The agreement term and the mean score use the raw weights.
3. **Grace period, then a half-life, then a floor** (`DECAY_RULES`, `DECAY_FLOOR = 0.1`):

   | Kind | Types | Full weight for | Then halves every |
   |---|---|---|---|
   | ip | ipv4, ipv6, cidr | 7 days | 30 days |
   | url | url | 7 days | 30 days |
   | domain | domain | 30 days | 90 days |
   | — | file hashes, everything else | forever | never |

   File hashes never age: a malicious file stays malicious. The floor keeps a ten-year-old answer
   as weak evidence rather than none. Values are judgement, informed by OpenCTI's and MISP's decay
   models, and are constants in one place so they are one edit to change.
4. **Report corroboration (rule 6) is scaled by the freshest source's factor**: a report backs
   the sources' answer, so it is worth no more than the freshest of them.
5. **`aggregate()` stays pure**: `now` and `ioc_type` are arguments. Without `now`, or for an
   opinion with no `checked_at`, nothing ages, so every other caller is unchanged.
6. **Explained, not silent.** The aggregate carries `decay` (`applied`, `kind`, `grace_days`,
   `half_life_days`, `floor`, `confidence_before`, `newest_age_days`, `oldest_age_days`), each
   opinion line `age_days` and `decay_factor`, and a rationale line ("confidence lowered from 61%
   to 54% because the most recent confirmation is 19 days old…"). The assessment (rules v3) adds
   a caveat citing the aged sources (it replaces the generic "answers are N days old" one) and
   says "lowered from X%" in its confidence finding; with a lower confidence, its recommendations
   stop advising a block and ask for a Refresh first.
7. **Computed when read, never written.** `observables.confidence` keeps the value it was assessed
   with, and `assessed_at` says when; a case file computes the aged value. Lists (indicators,
   graph, batch report) therefore show the confidence as assessed.

## Consequences

* Pressing Refresh on an old indicator now visibly matters: the same answer restores the
  confidence, a changed one replaces it.
* The indicator list's confidence and the case file's can differ for old data; the case file is
  the current one. Computing the aged value in SQL for lists was judged not worth it yet.
* A URL's host context (ADR 0023) ages with the host's answers.

## Tests

`tests/pipeline/test_score_decay.py` (pure: exact factors, clock edges, and 6 properties × 3,000
random cases: score/verdict never move, confidence never rises with age, order-independent, a
fresh answer restores it, non-ageing types untouched, reported ages match);
`test_score_decay_runs.py` (database: a domain 210 days on, the assessment and its
recommendations, Refresh and partial Refresh, IP vs domain vs hash, the floor, a URL's host,
clock skew, nothing written on read); `test_score_decay_fuzz.py` (200 random sequences of lookups,
refreshes with failing sources and time jumps through the real pipeline, invariants after every
step); `tests/api/test_api_intel.py` (the JSON the UI reads, and `/analysis` passing its own
validator on aged data).
