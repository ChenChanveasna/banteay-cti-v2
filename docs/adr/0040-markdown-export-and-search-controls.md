# ADR 0040 — Markdown export; per-search sources and graph filters in the UI

Status: accepted (2026-10-18) · no migration · build order Step 5 (the last open items)

## Context

Step 5 had three gaps left: export as Markdown (STIX existed, ADR 0029); choosing which sources one
search asks (`?sources=`, ADR 0020) existed in the API and CLI only; the graph's filters (`type`,
`source`, `min_confidence`, ADR 0016) existed in the API only (ADR 0021, ADR 0038).

## Decision

### Markdown export

1. `pipeline/markdown.py`, `GET /export/markdown?q=`, `banteay export markdown <value> [-o file]`, a
   "Markdown" button beside "STIX" on the lookup page. STIX is for tools; this is the same case file for
   a ticket, an e-mail or a wiki page: the verdict and its reasons, the rule-based assessment (never the
   LLM's), one row per source, facts, relationships (first 100), reports, the team's verdict and tags.
2. **Same rules as STIX** (a file can leave the building): the subject is refused when it is not in the
   database (404), internal (422) or TLP:AMBER/AMBER+STRICT/RED (403); an internal or restricted
   neighbour or report is left out and counted at the bottom; analyst notes and retro-hunt matches are
   never in it; demo data says [DEMO]; ATT&CK data carries MITRE's attribution; every export, refused or
   not, is audited (`export.markdown`). One shared route function serves both formats.
3. **Every data value goes through `cell()`**: one line (no newline can start a heading or a list),
   control and format characters removed (no right-to-left override), cut, HTML-escaped (`<script>` stays
   text), Markdown's link/emphasis/code/table characters backslash-escaped (`[x](javascript:…)` and `|`
   cannot make a link or a column), and **made unclickable**: `http`→`hxxp`, other schemes `[://]`,
   `@`→`[at]`, and the dots of host names, file names and IPv4 addresses → `[.]`. Only indicator-shaped
   tokens are defanged, so prose keeps its full stops ("NameSilo, LLC." stays as written; `refang()`,
   used by the Telegram alerts, replaces every dot). Report links stay clickable (publishers' pages),
   with `(`, `)` and spaces percent-encoded so a URL cannot end the link early.
4. **Leave out first, then write.** The neighbours, reports and fact values that may not leave are
   removed before any section is written, and the rule-based assessment is computed from that redacted
   case file. Found by a test: computed from the full case file, the assessment's finding "Resolves to
   154.23.182.117, 203.0.113.9, 10.20.30.40" and the recommendation "Check the related infrastructure
   too: …" named the internal and the TLP:AMBER address that the relationships table had left out.
   A fact value that is internal (`resolved_ips: 10.9.9.9`) is left out and counted the same way. The
   assessment is shown only if it passes its own evidence check (`validate`, invariant 12).

### Per-search sources (lookup page)

5. The Refresh button gets a menu, "Refresh only…", listing the sources a Refresh would ask
   (`refresh.sources`, ADR 0039) with a tick box each; a source still cooling down is shown with its
   countdown and cannot be ticked. "Refresh N selected" sends `?refresh=true&sources=…`. Plain Refresh
   still asks every source that is free; its tooltip names the ones still cooling. The server decides
   either way (cooldown, switches, quota); the menu only spares a request that would be refused.

### Graph filters (graph page)

6. Three controls beside Depth: **Types** (families an analyst thinks in: IP addresses, domains, URLs,
   files, actors and groups, malware and tools, techniques, CVEs, each sent as its node types),
   **Asserted by** (the sources in the database, from `GET /sources`) and **Min. confidence** (any, 50+,
   70+, 90+). They live in the URL (`type`, `source`, `minconf`), like every list filter (ADR 0021), so a
   filtered graph can be linked, and the server applies them during the walk (ADR 0016), so the result is
   still connected. "Clear filters" removes them. The Groups panel (ADR 0038) still hides a group on
   the client.

## Consequences

* Step 5's table has no open item left.
* The Markdown file is readable raw but meant to be rendered: escaped characters show as `\[.\]` in a
  plain text editor.
* The first lookup of a new indicator still asks every source; choosing sources applies to a Refresh
  (and to the API/CLI, unchanged).
