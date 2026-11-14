# ADR 0058 — Open-web mentions: GitHub, Telegram, telegra.ph, X, Facebook and Hudson Rock, one place at a time

Status: accepted (2026-11-14) · extends ADR 0045, 0049, 0051, 0052 · no migration

## Context

The dark-web search sees what Tor engines index. Leaks are announced and discussed in plain sight as well: code on GitHub,
posts in Telegram channels, notes on telegra.ph, tweets, Facebook posts, and the infostealer data Hudson Rock publishes. An
analyst asked for these to be searched too, for more visibility, and had just found the dark-web results too noisy (a search
for `cadt databreach` listed Telegram and doxx promos that matched only "databreach"). So the new places had to come with
the noise control, not after it.

Measured 2026-11-14 from the server: GitHub search answers repositories and issues without a key and refuses code search
(401); `t.me/s/<channel>?q=` filters on Telegram's side; Hudson Rock's Cavalier host accepted a connection and sent nothing for
a plain request (not worked around: see Consequences).

## Decision

1. **Its own search, like the news search (ADR 0052).** `sources/mentions.py`, `pipeline/mentions.py`, `POST /mentions/search`,
   `GET /mentions`. Not a source adapter: never scored, never in the graph, `source_observations`, STIX or the case-file summary;
   held in memory for 30 minutes, never in the database. A row `mentions` in `sources`, on by default, switchable in
   Administration -> Sources. Analysts and admins ask (it sends the text to third parties); a viewer reads what is held. Audited as
   `mentions.search` with what each place answered. A failure is a 200 `status`, audited as failed and never remembered (ADR 0003).
2. **What may be asked** is ADR 0004's rule, as for news: keywords and public domains. An IP, hash, URL, e-mail, CVE or internal name
   is refused before any request. Hudson Rock is asked about domains only.
3. **Each place is a provider that reports for itself** (`providers`: `ok`, `no_key`, `not_configured`, `rate_limited`, `skipped`,
   `error`), so the page says which places were asked and why one was not, and one that cannot answer never blocks the others:
   * **GitHub**: repositories and issues; code search too when `GITHUB_TOKEN` is set (a code hit's text does not show the match, so it
     is marked `listed`). Title and description only, never file contents.
   * **Telegram, telegra.ph, X, Facebook**: Telegram has no global search and the other three have no open one, so all four are found
     with a `site:` search (`t.me`, `telegra.ph`, `x.com`/`twitter.com`, `facebook.com`), one request each, results kept only if they are
     on the asked-for host. Two ways, in this order: the **Brave Search API** when `BRAVE_API_KEY` is set (metered, dependable), else the
     stack's own **SearXNG** (`docker-compose.yml`, service `searxng`, pinned by digest, not published; general web engines only,
     switched on explicitly in `docker/searxng/settings.yml`: google, bing, duckduckgo, brave, qwant, yahoo, yandex, yep, mwmbl; SearXNG ships google, bing,
     qwant and yahoo off, and the admin tree reads the running service's own list so it shows what is really on). Neither: each shows
     "not set up". No page is opened and no account used;
     scraping X or Facebook is not done. Coverage is what the engines have indexed.
   * **SearXNG's limits, measured 2026-11-14**: a `site:t.me databreach` query returned 10 real channel and post results (from
     DuckDuckGo); the next query got a DuckDuckGo CAPTCHA and Brave "too many requests". SearXNG asks the engines from this machine's
     address and they throttle it, so results come and go. It reports `unresponsive_engines`, which the panel shows; a search that found
     nothing while engines failed is an error report, not a quiet "none". Nothing is done to get past a block (no proxies, cookies, or
     changed headers). A plain request straight to DuckDuckGo, Bing or Mojeek was tried first and refused or answered with junk.
   * **Measured 2026-11-14, nine engines, three rounds a minute apart, four places each (36 queries for `databreach`)**: Bing, Yahoo and Yandex
     answered every time and carry the results (17-23 per place, up from 5-10 with two working engines); DuckDuckGo showed a CAPTCHA, Google
     and Qwant "access denied", Brave "too many requests" and Yep an HTTP error in all three rounds, so those blocks persist and are not a
     matter of waiting a minute; mwmbl answered with nothing. Mojeek, Startpage, Dogpile and Swisscows are marked `inactive` by SearXNG
     itself in this release and cannot be enabled. Baidu and Naver were left out on purpose (they would receive investigation targets for
     little gain on `site:` searches). Engines that stay blocked add latency and disclose the query for nothing: delete their block in
     `settings.yml` and recreate the container.
   * **Telegram channels (optional extra)**: public channels listed in `BANTEAY_TELEGRAM_CHANNELS` are also read directly from their public
     preview (`t.me/s/<channel>?q=`), no login. Unrelated to the operator's own `TELEGRAM_BOT_TOKEN`, which only sends notifications.
     Not listed: not reported at all, it is an extra and not a place that failed.
   * **Hudson Rock**: counts of infostealer infections tied to a domain (employees, users, third parties). The answer's credentials,
     addresses and URLs are never read or kept; an unrecognised answer is an error report, not a false "none".
4. **Noise control** (ADR 0049 addendum): every item must mention the search by its specific words (`match_kind`: whole words, a generic
   word like "databreach" never counts alone, half of a multi-word name is not enough), otherwise it is dropped. The dark-web content
   filter (ADR 0045) reads each title and snippet. Only `listed` code hits and Hudson Rock counts are kept without showing the text.
5. **The AI reading takes them** (ADR 0051): items go under `mention:<key>` with their text and place, never an address; the prompt tells the
   model to be strict about posts that only contain a search word, and that a Hudson Rock count is infected computers, not a breach of the
   organisation. The page marks what the AI judged to be about the search and dims the rest.
6. **SearXNG is a source row of its own** (Administration -> Sources, slug `searxng`, on by default) with a sub-tree: the places it is
   asked about (Telegram, telegra.ph, X, Facebook, each with the sites kept) and the engines it asks. An admin can switch the row off
   (SearXNG is then not asked; Brave still answers if it has a key) and switch each place off (`PATCH /mentions/searxng/places/<place>`,
   admin only, audited as `source.update`, stored in the row's `config.disabled_places` so a re-seed keeps it, held results dropped). A
   place switched off is reported as skipped. Engines are not switched from the page: that is `docker/searxng/settings.yml` and a
   container recreate, and the tree says so.
7. **Doxbin is not a source.** It publishes personal data about private people; even a link-only listing points at it. Decided with the operator.

## Consequences

* More third parties receive the query text when the switch is on (GitHub, Hudson Rock, and through SearXNG or Brave the search engines). Each is skipped when not set up;
  the `mentions` switch is the control for a deployment that must not.
* Telegram coverage is only as good as the channel list; X and Facebook coverage is whatever Brave indexes (little, and posts behind a login
  are invisible). This gives leads, not a monitor.
* Hudson Rock's host did not answer a plain request from this server (HTTP 000 after 25 s). Its parser follows the documented counts
  (`total`, `employees`, `users`, `third_parties`) and is tested offline only; if the real answer differs the report says "unrecognised
  format". The server was not probed with a changed User-Agent or other means to get past whatever blocked it.
* Not built: scheduled or alerting searches on these places, per-place switches for admins, storing results, fetching a post's page,
  Doxbin, any scraping of X or Facebook, a Telegram user-account (MTProto) global search.
