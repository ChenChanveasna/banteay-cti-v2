# ADR 0059 — Downloading a free-text search: Markdown and STIX from what the page showed

Status: accepted (2026-11-14) · extends ADR 0029, 0040, 0051, 0052, 0058 · no migration

## Context

A search that is an indicator (a domain, an IP, a hash) has a case file, and "Download as STIX" (ADR 0029) and "Markdown" (ADR 0040)
export it. A free-text search (`CADT Databreach`) has no case file: the export routes refuse it ("Free text cannot be exported"), so the
page had no download at all. Yet a free-text search is where the most work lands: a summary with citations, news, open-web posts, dark-web
links and feed reports, which an analyst wants in a ticket, an e-mail or a wiki page.

## Decision

1. **A download on the free-text page**, "Markdown" and "STIX" beside the summary, for anyone who can read the search (`intel:read`).
2. **The page sends what it shows; the server renders and sanitises it** (`POST /export/search/{markdown|stix}`,
   `pipeline/search_export.py`). The summary is composed in the browser from fixed rules (and the AI reading is held there), so the
   browser sends the summary paragraphs with their citations, the AI reading if one was asked for, the coverage lines and every numbered
   reference. `storyParagraphs()` is the one function that builds the paragraphs, for the card and for the file, so they cannot drift. The
   server adds nothing and checks nothing against the world, and the file says so ("compiled ... from what the Banteay search page
   showed. Banteay did not re-check it"). The body is size-limited (at most 400 references, bounded strings).
3. **Markdown holds everything the page shows**: the summary (the AI reading with its findings and the items it judged relevant, when
   present, then the rule-based paragraphs), a "What was asked" section (feeds, the news search text, each open-web place and whether it
   answered, how many dark-web engines answered, how many links the content filter withheld), and every reference, numbered exactly as on
   the page, with kind, source, date, match, the engines that listed it, what it says, and its address. Every value goes through
   `markdown.cell()` (ADR 0040): one line, control and format characters removed, cut, HTML-escaped, Markdown characters escaped, and every
   web address and host name made unclickable (`hxxp`, `[.]`). A non-web address (`javascript:`, `data:`) is not listed. A dark-web address
   is marked "open it only in Tor Browser".
4. **STIX is a report of leads, never intelligence**: one `report` (the summary as its description) whose members are `note` objects labelled
   `unverified-lead`, one per reference, TLP:WHITE, created by the Banteay identity. No indicator, observable or relationship: a post or
   a headline says someone wrote something (ADR 0052, 0058). A dark-web address is never an `external_reference` URL (a consumer could
   fetch it); a clearnet web address is, and web addresses inside text are defanged. Ids are deterministic for the same search and minute.
   A search with no references has nothing to put in a STIX report and is refused (422) rather than made invalid; Markdown is still produced.
5. **Refused and audited like the other exports**: an internal or non-public value is refused (ADR 0004); each download, and each refusal,
   is audited (`export.search_markdown`, `export.search_stix`) with who, the search text, and the number of references.

## Consequences

* The file is as true as the page the analyst was looking at: a browser that sent other content would get a file with that content. This is
  an analyst's own export of their own screen, sanitised and audited, not a record Banteay vouches for, and the file says so.
* The AI reading is in the file only if it was run before the download; nothing asks the model for a download.
* Not built: a download of a case-file search page's "news and elsewhere" card (the case file keeps its own exports), PDF, a re-check of the
  references on the server, and any STIX object that would make a lead look like a verified indicator.
