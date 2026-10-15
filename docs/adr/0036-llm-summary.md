# ADR 0036 — LLM summary (DeepSeek), checked against the case file

Status: accepted (2026-10-12)

## Context

Goal 5 is "AI-assisted analysis with a deterministic offline engine as fallback and validator".
The rule engine (ADR 0019) writes an assessment from the case file and `validate()` was built to
check an LLM's output the same way (invariant 12). What was missing was the model itself, and a
decision on what may be sent to it: an external model is a third party (ADR 0004).

Decided with the user: TLP:CLEAR and TLP:GREEN only; no retrieval over reports yet (RAG later);
provider DeepSeek.

## Decision

`pipeline/llm.py`, `POST /analysis/llm`, `banteay analyse <value> --llm`, an "AI summary" button
on the lookup page. No migration.

1. **The model writes words, the rules decide.** The model returns a `summary` and `findings`
   (`fact | judgment | caveat`, each citing evidence ids). The verdict, score, confidence,
   recommendations and ATT&CK ids are the rule engine's (`assess()`), copied in by us. A model
   cannot turn "corroborate first" into "block it".
2. **What is sent** (`redact()`): the subject, the aggregate, each source's answer line, merged
   facts, edges to sendable neighbours, entities, warninglists, TLP:CLEAR/GREEN reports, the
   analyst verdict label. **Never sent:** a subject that is TLP:AMBER/AMBER+STRICT/RED or internal
   (refused before any request), AMBER/RED reports, edges to internal values, the analyst's
   reason, notes and tags, retro-hunt results (they describe our own logs).
3. **What is kept** (`check()`): a finding must cite at least one id that exists in the redacted
   case file, and may not name an IP, domain, URL, hash, email or CVE that the case file does not
   contain; otherwise it is dropped and the reason listed in `dropped`. A summary that names
   something unknown rejects the whole answer. No surviving finding = rejected. `validate()` then
   runs on the result as a last check.
4. **Numbers are checked** (added 2026-10-15 after the first live call). The model is given the
   counts ready-made (`counts`: edges per relationship type, entities, reports) and told not to
   count lists itself. Every free-standing number it writes, in digits or as a word up to
   "twenty", must appear in what that finding cites, the aggregate or `counts`, or the finding is
   dropped; a number in the summary must appear in the aggregate, sources, facts or `counts`, or the
   whole answer is rejected. Numbers that are part of a name, date, address or hash (`APT-Q-27`,
   `SHA-256`, `2026-05-22`) are not counted as numbers.
5. **Report text is attacker-controlled.** The case file goes in as JSON inside `<case_file>`
   tags (JSON escaping means a `</case_file>` in a title cannot close the block), the system
   prompt says it is data, and the model has no tools. An injection can at most produce text,
   and the checks above decide what of it is shown.
6. **Never raises.** `summarise()` returns `ok | no_key | refused | invalid | error`, like a source
   adapter. The API always answers with an assessment: the model's when `ok`, the rules'
   otherwise, and `status`/`message` say which and why. The model is called after the database
   session is closed.
7. **Who may ask:** `lookup:fetch` (analyst, admin): it costs money and sends data out. Viewers
   keep the free rule-based assessment. Every request is audited (`analysis.llm`).
8. **Cost:** answers are cached in memory by (model, prompt version, redacted case file), so a
   second click on an unchanged case file sends nothing. A Refresh changes the case file and
   therefore asks again.

### Provider: DeepSeek [doc, checked 2026-10-12 on api-docs.deepseek.com]

* `POST https://api.deepseek.com/chat/completions` (OpenAI format), `Authorization: Bearer`,
  key `DEEPSEEK_API_KEY` read only through `secret()`. Plain `httpx` like every source adapter;
  no SDK.
* Model `deepseek-flash` (DeepSeek-V4.1-Flash), **thinking disabled** (`"thinking": {"type":
  "disabled"}`; it is on by default): summarising one case file needs no long reasoning, and it
  keeps the answer fast. Price ~$0.15 input / $0.60 output per million tokens off-peak, double at
  peak (01:00–04:00 and 06:00–10:00 UTC, weekdays). A case file is ~9 KB of JSON.
* JSON mode (`response_format: json_object`) guarantees JSON but **not a schema**, so the prompt
  carries the shape and `check()` treats every field as untrusted. DeepSeek documents that JSON
  mode can return empty content: that is an `invalid` answer and the rules are shown.
* `finish_reason` other than `stop` (`length`, `content_filter`, `insufficient_system_resource`)
  is an `error`. HTTP 402 means the prepaid balance is used up.
* **Disclosure:** DeepSeek is a third party operating from China; its docs state nothing about
  data residency. That is why the TLP gate (CLEAR/GREEN only) and the redaction above are hard
  rules, not settings.

## Consequences

* Zero-key mode is unchanged: without `DEEPSEEK_API_KEY` the button returns the rule-based
  assessment with a note, and nothing leaves the machine.
* The model's text is not fact-checked sentence by sentence: an answer can still misread the
  case file in words that cite real evidence. The number check proves a number is *in* the cited
  evidence, not that the sentence uses it correctly ("twelve samples" passes if one of ten samples
  has 12 detections), and no check can catch an invented description ("state-linked") or a reversed
  edge direction. The UI labels it "AI (citations checked)", keeps the rule engine one click away
  (reload), and the verdict and actions never come from the model.
* Not built: retrieval over report text (RAG, the vector-store design in the project notes),
  storing assessments, LLM assessments for batches.
* **Live calls, 2026-10-15** (`banteay analyse facaai3.com --llm`, ~6 s each). Prompt version 1:
  every citation real and nothing dropped, but the summary said "twelve SHA-256 samples, eleven of
  which carry more than a dozen detections" (there were 10 edges, 9 above 12) and called the OTX
  attribution "state-linked" (not in the case file). Both passed the checks of the time, which led
  to item 4; replayed through the new check, that answer is rejected (`summary: number 11, 12`).
  Prompt version 2: the counts were right (10 files, detections 12-38, 2 entities, 0 reports),
  nothing dropped; one wording slip remained (the file edges described as going *from* the domain;
  they point file -> domain).
