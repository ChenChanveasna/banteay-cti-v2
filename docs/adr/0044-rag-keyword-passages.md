# ADR 0044 — Passages for the AI summary: keyword retrieval first (RAG stage A)

Status: accepted (2026-10-18) · migration 016 · follows ADR 0036 (LLM summary)

## Context

The LLM summary (ADR 0036) is given one case file: every exact fact the platform holds about an
indicator. What the case file cannot carry is the prose around those facts: what a Talos post says about
the malware family VirusTotal named, what a CISA advisory says about a CVE. The project notes planned
retrieval (RAG) over stored text; it was deferred until there was text to retrieve. On 2026-10-18 the dev
database held 1,969 reports (638 with text: a lead, and up to 8,000 characters of body for Talos, CISA,
Microsoft, Krebs; the rest are leak-site tracker titles) and 3,460 entity descriptions (ATT&CK, NVD).

Decided with the user (2026-10-18): **keyword search first, vectors second**; embedder for stage B
`fastembed` BGE-small with a hashing fallback; corpus = entity descriptions and reports; TLP:CLEAR/GREEN
only to the external model (unchanged from ADR 0036).

Most of an indicator's context is not a similarity problem: names (APT28, CLOSEDQUORUM, CVE ids) are
exact tokens, which a word index finds and an embedding model handles poorly. Keyword search needs no
new package, no model download and no memory on a 2.9 GB machine, so it ships first and stage B adds
vectors for what it misses (spelling variants, descriptions without the name).

## Decision

`pipeline/passages.py` (`passages_for(session, case)`), two reads in `repository/reads.py`, migration
016, and the LLM summary takes the passages as part of its prompt.

1. **What is searched for: names from the case file, never the raw indicator.** For an indicator: the
   actors, malware families, ransomware groups and ATT&CK software attached to it (with aliases), and the
   family words of a file's threat label (`trojan.closedquorum/quorum` → closedquorum, quorum; OTX's
   `Trojan:Win32/GhostRAT` → GhostRAT). For an entity (APT28, a CVE): its own id, name and aliases
   (`Fancy Bear`), **never the names of what it is linked to**. The first version searched APT28's tools
   too and returned a Microsoft post about Storm-2570 because it mentions Mimikatz [measured]: second-degree
   context that invites the model to conflate actors. Generic words (`trojan`, `win32`) and names under
   four characters are dropped; at most 12 terms.
2. **Reports.** Every report linked to the indicator (`report_nodes`: it names it) first, then reports
   whose title, lead or body contain a term as a phrase, by `ts_rank_cd`, newest first on ties. Only
   reports with text (a tracker title is not a passage) and only TLP:CLEAR/GREEN (filtered in SQL, again in
   `llm.redact`). From each report one window of ≤ 1,200 characters: the one naming the most terms (or the
   indicator itself, defanged spellings included), else the lead.
3. **Reference text.** The description of up to two entities the case file names (groups and actors
   first, then ransomware groups, malware, software, CVEs; never techniques or tactics, whose text is
   generic), ATT&CK markup removed. An entity subject's own description is already in the case file.
4. **At most 6 passages**, numbered 1–6, each saying why it was picked: `linked` (the report names this
   indicator) or `matched` (the names it mentions). About 7 KB added to a ~9 KB prompt.
5. **The index (migration 016):** `intel_reports.search_vector`, a generated column over title (weight A),
   summary (B) and excerpt (C), GIN-indexed; PostgreSQL keeps it current, so no code has to. Search over
   the body without it took ~230 ms on 638 reports and grows with each feed run; with it < 1 ms [measured].
   The **`simple`** text configuration, not `english`: over 1,087 ATT&CK, actor and ransomware names, both
   found 253 of the 254 reports a word-boundary match finds, but `english` also returned 232 reports the
   name does not appear in (stemming: `Responder` → respond, `Domains` → domain; stopwords: `down_new`
   lost "down" and matched every "new") [measured]. `simple` returned 0 such reports. The old index on
   title + summary (`idx_report_fts`, used by the reports page) is unchanged.
6. **The model and the checks** (`llm.py`, prompt version 3). Passages go inside `<case_file>` as JSON
   (attacker-controlled text stays data, ADR 0036 §5), cited as `passage:<n>`. The prompt says a passage
   that is not `linked` only mentions a name and may be about a namesake; it may never be presented as
   naming the indicator. Checks added to ADR 0036 §3–4:
   * an indicator named in a **finding** must be in the case file, or among the indicators extracted
     from a passage that finding cites (extracted, because report text is defanged: `kvsvc[.]top`);
   * the **summary** cites nothing, so it may not name anything found only in a passage (rejected);
   * a number in a finding may come from a passage it cites; a cited passage id that was not sent drops
     the finding; `validate()` accepts `passage:` ids only for passages that were sent.
7. **Offline path (invariant 8).** Retrieval is database only. `POST /analysis/llm` returns `passages`
   whatever the status, so with no `DEEPSEEK_API_KEY` the analyst still gets the rule-based assessment
   plus the related passages; the UI lists them under the assessment ("Passages given to the model" or
   "Related passages"). `banteay analyse <value> --passages` prints them; `--llm` uses them.

## Consequences

* **Live, 2026-10-18** (dev database, CLOSEDQUORUM sample `250d4fa3…`): 4 passages (the Talos report that
  names the hash, then The Hacker News and two more Talos posts that mention CLOSEDQUORUM); DeepSeek cited
  the linked Talos passage in 2 of 6 findings, attributed to Talos, with Talos's own caveat (no in-the-wild
  deployment confirmed); ~6 s. `facaai3.com`: no passage (no stored report mentions APT-Q-27 or GhostRAT;
  confirmed by substring search). APT28 (`G0007`) and Log4Shell: no report mentions them; APT28 gets two
  ATT&CK software descriptions as reference text.
* Known limits of keyword search: spelling variants are missed (`GhostRAT` vs ATT&CK's `gh0st RAT`); a
  name that is an ordinary word (ransomware `Play`) still matches ordinary prose; a passage that only
  mentions a name can be about someone else (the prompt says so; no check can prove the model listened).
  These are what stage B is for.
* Found while testing: the ADR 0036 number check read `16,417,616 bytes` as three numbers (16, 417,
  616), so a finding quoting a file size with thousands separators was dropped. Fixed 2026-10-20:
  comma groups of three digits join one number; `1,2,3` stays three.
* Not built (stage B): `text_chunks` + `chunk_embeddings` (pgvector, `fastembed` BGE-small, hashing
  fallback), reciprocal-rank fusion of vector and keyword rank, MMR de-duplication, recall@5 evaluation
  on golden questions.
