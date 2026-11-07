# ADR 0045 — Dark-web search through Tor: links in their own tables, a switch per person

Status: accepted (2026-10-22) · migration 017 · source: OpenTor (MIT) · the LLM clause of point 1 is relaxed by ADR 0051

## Context

Analysts want to know whether a keyword (an actor, a victim, a brand), a domain, an e-mail address or a
BTC address is being talked about on the dark web. [OpenTor](https://github.com/vichhka-git/OpenTor)
(MIT) already does that: it queries twelve .onion search engines through Tor and parses their result
pages. It is built as a skill for an LLM agent (flat `scripts/` imports, its own SQLite cache, a crawler,
a page fetcher), so it is used as a reference and a source of the engine list, the parsers and the content
blacklist, not as a dependency.

A hit is not like what the platform stores elsewhere. An observation says what a source *knows* about an
indicator; a hit says an engine *lists a page* that contains some text. It is unverified, it may be
about someone else, and the page may be anything.

## Decision

1. **Its own tables, not observations** (migration 017): `darkweb_searches` (one row per query Tor answered)
   and `darkweb_hits` (the links it found; a link several engines returned is one row). Putting hits in
   `source_observations` would have fed them to the facts, the graph, the verdict, STIX export and the AI
   summary (ADR 0036). Written only by `repository/darkweb.py` (ADR 0001). A search is linked to the
   observable's node when the graph already knows it (`node_id`); a keyword has no node. Searches older than
   90 days are deleted when a new one is stored.
2. **Never stored: a search no engine answered.** Tor down or unreachable describes our setup, not the
   query (ADR 0003, the same rule as `no_key`). "Nothing found" (engines answered, zero links) is an answer
   and is stored.
3. **Database first** (the lookup rule, ADR 0012): a search stored within 24 h (`BANTEAY_DARKWEB_CACHE_SECONDS`)
   is served and Tor is not asked. A stale or missing one is searched; "Search again" forces it. The same
   query is cooled down for 120 s (`BANTEAY_DARKWEB_COOLDOWN_SECONDS`), failed attempts included, from an
   in-process record, so an unreachable proxy is not hammered.
4. **Two switches.** The admin's master switch is the `darkweb` row in `sources` (Administration → Sources,
   `PATCH /sources/darkweb`, audited as `source.update`), **off until switched on**: `SourceSpec` gained
   `enabled_by_default`, honoured only when a row is created, so a re-seed never undoes an admin's choice.
   Each person's own switch beside the search bar is kept in their browser (`localStorage`, per username):
   with it off the UI never calls the dark-web routes, so that person sends nothing to Tor and reads no
   stored link; turning it on or off changes nothing for anyone else.
5. **Not a source adapter.** `sources/darkweb.py` shares the adapter rules (never raises, pure parsers, no
   database: ADR 0002; refuses before any request: ADR 0004) but is not in `default_adapters()`, so no
   lookup, Refresh, batch or scheduled search ever asks Tor. It runs only from `POST /darkweb/search`
   (`lookup:fetch`; a viewer reads stored links with `intel:read`), is audited as `darkweb.search`, and
   shows in the case-file page as a separate "Dark web (unverified)" panel.
6. **What may be searched**: keywords (3+ characters), domains, e-mail and BTC addresses; **not** an IP
   address, a hash, a CVE or ATT&CK id, an internal name or a private address (ADR 0004). An IP or hash is
   an exact technical value these engines index poorly and the reputation sources already answer; sending
   it to twelve more third parties would disclose it for nothing.
7. **Content filter, stricter than OpenTor's.** Measured live (2026-10-22, a plain "ransomware" search, 118
   links): OpenTor's blacklist let through listings of child-abuse material ("... Only Kids | Best Video
   Streaming", "BABYTUBE ... BEST CP PLATFORM") and adult sites, because its list has no `cp`, no
   minor-plus-"video" rule, no compound words and nothing for adult content. The operator's rule is that
   nothing illegal is shown except what an analyst studies, so the filter now has seven layers, applied to
   every link's title and path (an .onion host is a random string and is not read): (1) OpenTor's phrases,
   (2) its word pairs, (3) its context-sensitive "rape"; (4) whole words never wanted in any context
   (abuse-material jargon and short names: `cp`, `c.p`, `pthc`, `cheese pizza`; adult content; gore; masked
   spellings such as `p*rn`, `pr0n`, full-width letters); (4b) drugs, weapons, killers for hire, counterfeit
   and fake documents, people and organ trade - **not** ransomware, malware, hacking services, stolen
   credentials or card data, which are what the platform is for; (5) a minor-related word next to a "watch
   or get" word (`kids` + `video`); (6) words run together (`babytube`); (7) emoji used for the same purpose.
   It errs toward withholding: a bare `cp` (also the shell's copy command) and `guns`, `weed`, `meth`,
   `firearms` anywhere in a title are withheld, so a news item about a firearms maker's breach would be too.
   What it drops is counted (`hits_withheld`) and the panel says so; a search text the filter would
   withhold is never sent. It is a heuristic, not a guarantee, so links are also shown inert (9) and Banteay
   never opens one. Stored hits are filtered again when read, and `banteay darkweb purge` deletes the ones a
   tightened filter now withholds (12 of 63 in the dev database on 2026-10-22).
8. **Only links the engine gave as results, or that mention the query.** OpenTor's parser takes every link on a
   page when it does not recognise the layout. Measured live (2026-10-22, 12 engines, "ShinyHunters" and the
   nonsense word "Shinyhunterzz"): only Ahmia returns results in a layout the parser recognises (`.result a`, 40
   links); for the others the page held only the engine's own menus, sponsored ads and "featured" listings, and
   Amnesia and Excavator returned the same links for the nonsense word as for the real one. (Excavator's featured
   listings were child-abuse sites; the content filter withholds them.) So outside a recognised layout a link
   counts only if its title or address mentions a word of the query (`shinyhunter` matches `ShinyHunters`); a
   query nothing mentions returns "no page found", which is true. Results are ranked by that match, then by
   how many engines agree. Limits: a result whose title does not mention the query is lost on those engines
   (their page text is not read), so a domain or e-mail query is mostly answered by Ahmia; OnionLand answered
   `301`, OSS did not answer, and Torgol, Torland, DuckDuckGo-Tor and others returned no result links at all in
   that run. `banteay darkweb purge` also removes stored links of this kind (51 in the dev database).
9. **Links are shown inert**: defanged (`hxxp://…[.]onion`), with a "Copy" button, and a note to open them
   only in Tor Browser.
10. **The proxy is configuration, not UI**: `TOR_SOCKS_URL` in `.env`, validated at start (`socks5` /
   `socks5h` only; `socks5` is upgraded to `socks5h` so Tor resolves the names). It may name another
   machine (a Tor at home reached over Tailscale); Tor's SOCKS port has no authentication, so it must
   never be exposed to the internet. The URL is never sent to the browser.
11. **Tor runs in Docker** (`docker-compose.yml`, service `tor`, `make tor-up`): the `dperson/torproxy`
    image, chosen by the operator. Only its SOCKS port is published, on `127.0.0.1:9055` (9055, not 9050:
    a developer machine often has a system Tor on 9050; this one did); its Privoxy (8118) and control
    (9051) ports are not. Its own healthcheck (fetch check.torproject.org through Tor) is kept. The image is
    a third-party one and is not pinned by digest; pin it before anything beyond development uses it.
    **Superseded 2026-10-31 by ADR 0050**: that image stopped at Tor 0.4.3.5, which the network now refuses; the
    image is built from Alpine's tor package instead (`docker/tor`), SOCKS only.

## Consequences

* Measured 2026-10-22: the container reached `check.torproject.org` through `socks5h://127.0.0.1:9055`
  (`IsTor: true`) about 30 s after start; `make tor-check` repeats that. The twelve engine pages were not
  fetched live in the tests (they are offline and synthetic); engine addresses and markup change often, so
  expect some to answer `error`/`timeout`: the panel says how many of the twelve answered, and a search
  where some failed is stored as `partial`.
* An analyst's query text is sent to third-party engines. That is stated on the switch's tooltip, and every
  search that asks Tor is in the audit log with who asked.
* The stored links are readable by every user who has the switch on, whoever ran the search.
* Not built: fetching or crawling a result page (untrusted, possibly illegal content: it would need its own
  ADR and an explicit analyst action), scheduled searches or alerts on Tor (would send queries repeatedly),
  a case-file panel showing mentions for related indicators, per-engine switches, and a cooldown shared
  between several server processes (it is in memory; the server is one process).

## Addendum (2026-10-24): fixes from review

Each is pinned by a test that failed before the fix.

* **A redirect link no longer breaks an engine's page.** `parse_results` reused the name `query` for the
  redirect's parameters, so on a page without a recognised layout the next relevance check raised and the
  engine was reported `error` with every result lost. An out-of-range port (`.onion:99999`) is now an
  unusable link, skipped, instead of an exception for the whole page.
* **A query longer than 200 characters is refused** (`eligibility`), instead of being cut, sent to the
  engines, and then failing the table's length CHECK (a 500 with nothing stored and no audit row).
* **The proxy address never reaches the browser**: `tor_status().detail` no longer names host and port
  (it is shown to every viewer in `GET /darkweb/status` and the switch's tooltip). `deep=true` (a real
  request through Tor) is honoured for admins only; anyone else gets the one-connection check.
* **The cooldown is checked and claimed under one lock**, so two requests for the same query at once ask
  Tor once (the second is `cooldown`).
* **`pedo` / `paedo` are matched at the start of a word only**: "torpedo" is no longer withheld;
  `pedobear`, `paedophile`, `pedo-videos` still are. The minor-plus-"watch" rule (layer 5) is unchanged and
  still withholds titles such as "Young hackers chat": erring toward withholding there is deliberate.
