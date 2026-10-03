# ADR 0025 — The team's own word: analyst verdicts, notes and tags

Status: accepted (2026-10-03) · migration 010

## Context

When VirusTotal wrongly flags an indicator (our own domain, a partner's mail server), the product
showed "malicious" forever: nobody could correct it, record why, or leave a note for the next
analyst. Sources' answers must not be edited to fix this: they are append-only history (ADR 0005),
and an edited answer would make every later score untraceable.

## Decision

1. **Beside, never over.** Three new tables (migration 010), written only by
   `repository.annotations`:
   * `analyst_verdicts` — `malicious | suspicious | benign`, a required reason (1–2000 chars), who,
     when. **Append-only**: changing your mind adds a row; the newest row is current; a row with a
     NULL verdict withdraws it. History is never lost.
   * `analyst_notes` — free text for colleagues (1–5000 chars).
   * `node_tags` — short lowercase labels (`phishing-campaign-sept`), typed text normalised
     (`Phishing Campaign Sept` → `phishing-campaign-sept`), unique per node.
   The sources' aggregate (score, verdict, confidence) is computed exactly as before. No source
   row, fact or edge is touched.
2. **One verdict per indicator for the team**, not one per analyst: the question is "has someone here
   already decided this?". Disagreement shows as history (who changed it from what).
3. **Only an indicator gets a verdict.** A CVE or an ATT&CK technique is not malicious or benign;
   the repository refuses it and the integrity check `analyst_verdicts_are_on_indicators` catches a
   row written another way. Notes and tags work on any node.
4. **Shown first, and the actions follow it.** The case file carries `analyst` (`verdict`,
   `history`, `notes`, `tags`). The assessment's summary leads with the analyst's decision and its
   recommendations follow it (benign → "No action needed; do not block it" plus "Report the false
   positive to <the flagging sources>"; malicious → the containment actions). The assessment's
   `verdict` stays the sources' aggregate, so the two are never confused. The finding cites
   `analyst:<id>`, which the validator accepts.
5. **A verdict can go stale.** When the sources are checked again after the verdict and now say
   something else, the assessment adds a caveat: "review whether the verdict still holds".
6. **Permissions and audit.** New permission `annotation:write` (analyst, admin); anyone may read.
   A note is deleted by its author or an admin (a refusal is audited as `access.denied`). Every write
   is in the audit log (`analyst.verdict`, `analyst.verdict_withdraw`, `analyst.note_add`,
   `analyst.note_delete` with the deleted text, `analyst.tag_add`, `analyst.tag_remove`), with the
   node's lookup key as target.
7. **API:** `POST /nodes/{id}/verdict`, `POST /nodes/{id}/notes`, `DELETE /notes/{id}`,
   `PUT|DELETE /nodes/{id}/tags/{tag}`, `GET /tags`. Nodes are addressed by id (`casefile.node_id`),
   never by a free-text query. `GET /observables` gains `analyst_verdict` (`none` = not decided) and
   `tag` filters and returns both per row.
   `GET /analyst/decisions` (current verdicts beside the sources' verdict; `verdict`, `disagreeing`
   filters) and `GET /analyst/activity` (every verdict change and note, newest first) feed the
   **Analyst decisions** page.
8. **Feed prune keeps annotated nodes.** A verdict, note or tag is a person's work; a feed indicator
   that loses its last report link is no longer deleted when it carries one.

9. **UI.** On an indicator's page: an "Analyst" panel under the header (verdict, history, tags,
   notes; forms only for `annotation:write`) and an `ANALYST: …` chip in the header beside the
   sources' verdict. A separate **Analyst decisions** page (`/analyst`) lists current verdicts (with
   a "disagree with the sources" switch that finds false positives) and an activity feed. Decisions
   are made on the indicator's page, never on the list, so each one is made with the evidence in view.
   Checked in a real browser (headless Chromium, 2026-10-03): set, withdraw, history, tag, note,
   delete note, viewer read-only, both list filters, both tabs; no console errors.

## Consequences

* Notes are untrusted text written by people. They are not given to the rule engine, and when an
  LLM summary is built they must be treated as data (never instructions) and never sent to an
  external model without the same disclosure rules as report text.
* Batch results and scheduled-search diffs still use the sources' aggregate; they do not show the
  analyst verdict yet.
* The CLI shows the analyst verdict and tags on `banteay lookup` but cannot write them (writes go
  through the API so they are attributed to an account and audited).
* Found while building it: the browse layer's empty-page count took the LAST `FROM` in the query,
  which a LATERAL subquery broke (500 on every empty page). It now takes the last line-start `FROM`.
