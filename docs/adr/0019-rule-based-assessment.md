# ADR 0019 — Rule-based threat assessment

Status: accepted (2026-09-24)

## Context

The product is "an AI-powered analyzer", and goal 5 asks for analysis that is explainable, with a
deterministic engine as the fallback and the yardstick for any LLM (invariant 12: LLM output is
validated, not trusted). The case file (ADR 0012) already holds every fact and the aggregate already
holds the verdict, the confidence and its reasons; what was missing is the step an analyst performs
next: a judgment in words, what to do about it, and why. v1 had this as `heuristic_analysis`; no LLM
key is configured, and zero-key mode must stay complete (ADR 0003).

## Decision

`pipeline/analysis.py`, for single lookups. No model, no network, no migration.

1. **Input is `CaseFile.as_dict()`, and nothing else.** `assess()` is pure, so the same case file
   always gives the same assessment and it is tested on case files built from recorded responses.
   `assessment_for(session, query)` builds the stored case file and assesses it; it never queries a
   source, so every role may call it (`GET /analysis?q=`, `banteay analyse`).
2. **Output**: `summary`; `findings`, each with a `kind` (`fact` = a named source reported it,
   `judgment` = our conclusion, `caveat` = a limit on what can be concluded) and `evidence` ids
   (`source:<slug>`, `fact:<field>`, `entity:<node id>`, `edge:<relationship id>`,
   `report:<id>`); `recommendations` with a reason each; `attack_techniques`; `engine`, `version`.
3. **The rules** (from v1's ICD-203-style method, plus what v2's data allows):
   * every source's answer is a fact; every silent source is listed with why (no reports, not
     found, no key, rate-limited, error) - silence is never counted as clean;
   * the confidence is always explained (count, grades, agreement); disagreement is named, never
     averaged away; known infrastructure and a single flagging source are stated as the
     non-malicious explanation;
   * a Tor exit is relay infrastructure: blocking is a policy decision, not containment of an
     attacker; a domain registered within 90 days of analysis is called newly registered; related
     infrastructure comes from graph edges; an attribution resting on one community source is a lead;
   * a ransomware leak-site listing names a victim, never an attacker (migration 008 roles);
   * **containment is recommended only when two or more sources flag it, none disagrees, it is not
     known infrastructure or a Tor exit, and confidence is at least 45.** Otherwise: corroborate
     first. Unknown is never presented as safe.
   * CVEs have no malicious/benign verdict: the assessment is severity, CISA KEV, known ransomware
     use and the patch deadline. Other entities (ATT&CK objects, actors) are reference entries.
4. **Validation from day one** (`validate()`): every cited id must exist in the case file, every
   ATT&CK id must be in its graph, the verdict must be the aggregate's. The rule engine must always
   pass (tested on every scenario and on 12,000 generated case files); the API refuses to show an
   assessment that fails (500 `assessment_invalid`). An LLM engine will have to pass the same check.
5. **Sources that were not asked.** A `no_key` answer is never stored, so the case file's last-job
   events now keep each answer's `status`; the assessment reads them to say "VirusTotal was not asked:
   no API key is configured" instead of claiming nothing covers the indicator (found by testing an
   MD5 in zero-key mode).

## Consequences

* Every looked-up indicator gets a written assessment with zero keys, readable by a viewer.
* Confidence comes from the aggregate (ADR 0012): one grade-A source is "moderate", but the
  assessment still refuses containment on one source.
* Not built: an LLM engine (needs a provider and a disclosure decision: never TLP amber/red or
  non-sendable values to an external model), batch assessments, storing assessments.
