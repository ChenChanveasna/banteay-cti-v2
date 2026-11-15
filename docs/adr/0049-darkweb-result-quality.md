# ADR 0049 — Dark-web results: read each engine's layout, say whether a result mentions the query

Status: accepted (2026-10-25) · migration 018 · extends ADR 0045

## Context

After ADR 0045 the dark-web search returned links, but four searches through Tor on 2026-10-25 (`lockbit`,
`ransomware`, `facaai3.com`, `evil@example.com`) showed it was weak where it mattered:

* **One engine did nearly all the work.** Ahmia gave 160 of about 225 distinct links. Ahmia over its .onion
  and over the clearnet returned the same 160 links, yet counted as two engines "agreeing".
* **"11 of 12 engines answered" overstated it.** OnionLand, Torgol and DuckDuckGo answered every search with 0
  links; OSS never answered (it redirects to `/UnderMaintenance`).
* **Exact strings got unrelated pages.** For `facaai3.com` Ahmia listed 40 pages and none mentions it ("Njalla —
  .com", "News24.com | SecureDrop"); for `evil@example.com`, "not Evil". The parser trusted Ahmia's list whatever
  it said.
* **No description**, so nobody could tell whether a page mentioned the query.

Each engine's live result page was then saved and read. Only Ahmia used the generic `.result a` layout that
OpenTor's parser recognises. The others have their own (below), OnionLand's result links are encrypted
redirects (`/r?s=…`, the real address is only in the text of `div.link`), DuckDuckGo's .onion front page is
JavaScript only (the query appears only inside `<script>`), Tor66 lists results flat with no element around
each, and OnionLand and TheDeepSearches put ads among their results (`/ads/click`, an "Ad" label, a
`sponsored-text` tracking category).

## Decision

1. **One layout per engine** (`sources/darkweb.py`, `LAYOUTS`, CSS selectors measured on the live pages):
   Ahmia (both) `li.result` / `h4 a` / `p`; OnionLand `div.result-block` / `div.title a` / `div.desc`, address
   from `div.link`; Amnesia `div.results` / `h2 a` / `p.site_desc`; Torland `div.rezultat` / `h3 a`, description
   = its own text, address from `cite`; Excavator `div.mx-auto` that holds an `h6.text-truncate`; Onionway
   `article.organic-result` (its sponsored cards are not organic) / `p.desc` / `div.result-url`; TheDeepSearches
   `div.doc` / `a.title` / `p.desc` / `a.link`; DuckDuckGo `div.result` / `a.result__a` / `.result__snippet`, asked
   through its plain-HTML endpoint `/html/?q=` and unwrapping its `uddg=` redirects. Tor66: `<b><a>` title, the
   loose text up to the next `<hr>` (`FLAT_ENGINES`). An engine with no layout falls back to ADR 0045's reading
   (every link, kept only when it mentions the query).
2. **Ads are skipped and counted** (`EngineReport.ads`), never results.
3. **The engine's description is kept** (`Hit.snippet`, migration 018: `darkweb_hits.snippet`, at most 600
   characters, '' for hits stored before). It is untrusted text: the content filter reads it like the title (a
   description it would withhold withholds the result), and the UI shows it as plain text.
4. **Every result says whether it mentions the query** (`match_kind`, decided when read, so a better rule applies
   to stored hits too): a domain, e-mail or BTC address must appear as a whole value in the title, address or
   description, defanged spellings included (`facaai3[.]com`, `user(at)host`), a BTC address case-sensitively
   (`exact` or `none`); a keyword is `exact` when all its words appear, `partial` when some do. Results that
   mention the query come first; the rest are folded under "N other links the engines listed (they do not mention
   …)". Nothing is dropped for not mentioning the query: the engine listed it, and the analyst can look.
5. **Agreement counts indexes, not engines** (`INDEX_OF`, `agreement`): Ahmia over .onion and over the clearnet
   is one index. Within a match tier, links more independent indexes listed come first.
6. **Dead engines are not asked** (`INACTIVE`, with the reason): OSS (under maintenance) and Torgol (an empty page
   for every query). They stay in the catalogue; a search that names one still asks it.
7. **"Answered" is split**: an engine that answered with a page that has no layout is `layout: false` ("page not
   understood"), not "nothing listed".
8. **Engine health** (`pipeline.darkweb.engine_health`, `GET /darkweb/engines?days=`, Administration → Dark-web
   engines): per engine over the stored searches - answered, gave links, links, ads, typical time, last error,
   inactive and why. Read from the searches' own `engine_report`; nothing is sent. The search panel has the same
   breakdown for the one search ("Show engines").

## Consequences

* Measured 2026-10-25 against saved live pages: every layout reads its results with a description (Ahmia 40,
  Onionway 20, Tor66 20, DuckDuckGo 10, Amnesia 10, Excavator 9, OnionLand 7 after 4 ads, Torland 7,
  TheDeepSearches 6 after 4 ads). Live through Tor: `facaai3.com` gave 67 links of which 3 mention it exactly
  (an IPFire malware-domain list and two malware-analysis reports, all from DuckDuckGo, which gave nothing
  before) shown first, the other 64 folded; `ShinyHunters` 24 exact of 60, 6 ads skipped.
* Engines change their markup without notice. A changed layout shows as "answered; nothing listed" across
  searches for one engine in Administration → Dark-web engines. The tests hold one structure-faithful page per
  engine (content replaced by safe text), so a deliberate layout change is a test change.
* A search no engine answered is still never stored (ADR 0045), so engine health only sees engines that failed
  while others answered.
* Not built: showing results as they arrive (still one answer after the slowest engine), cross-linking with the
  ransomware.live / RansomLook victim data, per-engine on/off switches for admins.

## Addendum (2026-11-14): generic words and half an entity are not a match

Stored searches showed `cadt databreach` and `philippines sec databreach` ranking Telegram promos, doxx pages and
leak-forum posts as matches: the engines list a page for any one word, and a keyword was `partial` when any query
word appeared as a substring, so "databreach" (on nearly every such page) matched, and `sec` matched "op-sec" and
"security". Of 11 and 74 stored hits, 8 and 29 counted as matches; none was about CADT or the Philippine SEC.
`match_kind` for a keyword now reads:

* **Whole words** (a plural either way is the same word: `shinyhunter` / `ShinyHunters`), not substrings.
* **Generic words** (`GENERIC_TERMS`: breach, databreach, leak, hack, dump, database, ransomware, malware, ...)
  never make a match alone: a page with only those is `none`, folded away, and not sent to the AI reading (ADR 0051).
  A query made only of generic words is read as before.
* **Several specific words** (`philippines`, `sec`): `partial` needs at least two of the query's words, so a travel
  page that says "Philippines" is not a result for the Philippine SEC. `exact` is still every word.

Hits are scored when read, so stored searches improve without being searched again. Nothing is dropped: the
engines' other links stay under "N other links the engines listed". Limit: the engines still return those links;
this decides what is shown first and what the AI reads, not what is fetched.
