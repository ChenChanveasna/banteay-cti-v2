# ADR 0008 — Extraction only accepts real top-level domains

**Status:** accepted · **Date:** 2026-09-20

## Context

In prose, any `word.word` looks like a domain. Technical writing is full of them:
`os.path.join`, `requests.get`, `self.assertTrue`, `System.Net.WebClient` all
became domain nodes and, being enrichable, would have been sent to VirusTotal.

## Decision

`extract_iocs()` keeps a bare domain only if its last label is in
`indicators/tlds.py`: the IANA list (1,439 entries, dated in the file header,
byte-identical to `tlds-alpha-by-domain.txt`) plus a few non-delegated suffixes
worth extracting from incident reports (`local`, `lan`, `internal`, `corp`, ...),
which `scope.py` blocks from being *sent*. The domain pattern also accepts
punycode TLDs (`.xn--p1ai` is `.рф`).

`detect()` deliberately does **not** use it: an analyst typing `foo.zzzz` did so on
purpose, and refusing to classify it helps nobody.

## Consequences

* It removes most code identifiers, not all: `.py`, `.sh`, `.zip`, `.name`, `.bar`
  are real TLDs and stay ambiguous (`extension_preference` still turns the file
  extensions into filenames first).
* The list ages. Refresh it with:
  `curl -s https://data.iana.org/TLD/tlds-alpha-by-domain.txt` and regenerate
  `IANA_TLDS` (sorted, lowercase, one frozenset; keep the version line).
* A future TLD is missed until the list is refreshed - the safe direction.

## Addendum (2026-10-20): reaching a stored domain whose TLD is also an extension

`paste.sh` on its own is a file name, but extraction stores the host of `https://paste.sh/x` as
`domain:paste.sh`. Typed bare, or sent by a UI link (the API drops the `domain:` prefix), it read as a
file name, so the lookup, graph, assessment and export could not reach the domain node (1 of 497 domain
nodes in the dev database). `domain_reading()` (layer 0) gives the hostname reading of such a file name,
and `pipeline.lookup.resolve_query()` uses it when only the domain is stored. One direction only: a file
name is never sent to a source, so swapping it for a stored domain cannot send anything new. A domain is
never swapped for a stored file name (`command.com` typed by an analyst stays a domain lookup). The
viewer's "would this spend quota?" check uses the same reading; before this change, a viewer asking for
`paste.sh` passed that check as a file name and the lookup then fetched the domain.
