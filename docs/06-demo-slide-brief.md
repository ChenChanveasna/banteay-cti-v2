# Banteay CTI: brief for making the demo slides

Paste this whole file into Claude and ask for a 12-slide deck. Everything a slide needs is here: what the project is, who presents what, what goes on each slide, and what to leave off. For more depth, `docs/05-system-guide.md` holds the full system guide.

## Ask Claude for this

> Make a 12-slide deck for a 15-minute demo of the project described below. Three presenters, one per role (Admin, Viewer, Analyst). Use the slide outline in section 4: one idea per slide, a title that states the point, at most 4 short bullets or one diagram or table. Put the spoken detail in speaker notes, not on the slide. Plain, high-contrast design that reads from the back of a room. Leave a clear box on slides 4 to 11 where a screenshot will go.

---

## 1. The project in one paragraph

Banteay CTI is an on-demand threat-intelligence platform for a small team. An analyst types an **indicator** (IP, domain, URL, hash, CVE, ATT&CK id, e-mail, BTC address) and gets a **case file**: one verdict with its reasons, what each source said, merged facts, relationships and related reports. Or the analyst types **free text** (a company, an actor, an incident such as `CADT Databreach`) and gets a **storyline**: a summary with numbered citations over feed reports, news, open-web posts and dark-web links. It runs as Docker Compose services on one host.

## 2. Three rules (the spine of the talk)

1. **Database first.** An indicator with a stored answer is served from the database with no source called. This saves quota and makes every answer repeatable. Refresh asks again.
2. **Evidence versus leads.** Reputation sources and feeds are *evidence*: scored and stored. News, open-web posts and dark-web links are *leads*: never scored, never in the verdict, never exported as facts.
3. **A source that cannot answer never blocks the others.** No key, no quota, a timeout or a CAPTCHA is shown as that source's status, not as an error for the whole search.

## 3. Architecture (use as the diagram on slide 2)

```mermaid
flowchart LR
  user["Browser"] -->|HTTPS| tunnel["Cloudflare tunnel"]
  tunnel --> ui["ui: nginx + React"]
  ui -->|"/api/"| api["api: FastAPI + scheduler"]
  api --> db[("db: PostgreSQL")]
  api -->|SOCKS5| tor["tor"] --> onion["Dark-web search engines"]
  api --> searx["searxng"] --> web["Bing, Yahoo, Yandex"]
  api --> srcs["Source APIs and feeds"]
  api --> news["Google News, GitHub"]
  api --> llm["DeepSeek: AI summary, on click"]
  api --> tg["Telegram: alerts"]
```

Facts for the notes: PostgreSQL 18 is the only place data is stored (pgvector is installed, but search uses full-text and trigram matching, not vectors). Only the database and Tor publish a port, both on `127.0.0.1`. The scheduler runs inside the api container. Images are Alpine-based. The database held 4,965 nodes on 2026-11-15.

## 4. Slide outline (15 minutes, 12 slides)

| # | Time | Presenter | Slide title (the point) | On the slide |
|---|---|---|---|---|
| 1 | 0:00 | Admin | Banteay CTI: one place to ask, with reasons | Name, one-line description, the three roles |
| 2 | 0:20 | Admin | Analysts check many sources by hand and get a number without reasons | Problem sentence, the three rules (section 2) |
| 3 | 0:40 | Admin | How it fits together | The architecture diagram (section 3) |
| 4 | 1:00 | Viewer | A viewer reads what the team already gathered, and nothing more | Role table row for viewer; screenshot of the left rail (no Administration) |
| 5 | 1:40 | Viewer | A case file explains its verdict | Screenshot of `facaai3.com`: malicious, score 97, three sources, 16 relationships; callout "served from the database" |
| 6 | 3:00 | Viewer | The server enforces the roles, not just the buttons | Callout: a viewer's request to run a search is refused with HTTP 403; Markdown download is allowed |
| 7 | 4:00 | Analyst | An analyst asks the outside world: five searches at once | Free-text page for `CADT Databreach`: feeds, news, open web, dark web, stored reports; label them "leads" |
| 8 | 4:45 | Analyst | Noise is folded away, not shown | Folded namesakes and one-word headlines; whole words, the specific words of the search; open-web chips |
| 9 | 6:10 | Analyst | The AI writes the story; checks keep it honest | Screenshot of AI summary: story, timeline, findings with numbered citations; "text goes to DeepSeek only on this click" |
| 10 | 7:10 | Analyst | The analyst's work is kept and repeated | Download, note, tag and verdict, graph of `75.2.70.75`, scheduled search every 6 hours |
| 11 | 10:00 | Admin | The admin controls what everyone just used | Sources tab with the SearXNG tree, Feeds tab, Users, Alerts; end on the audit log screenshot |
| 12 | 14:00 | Admin | What it cannot do yet, and what comes next | Limits (section 6), next steps, the three rules again |

## 5. Roles (for slides 4, 6 and 11)

| Role | Can | Cannot |
|---|---|---|
| Viewer (`intel:read`) | Read stored data (dashboard, case files, graph, reports, CVEs, ATT&CK, history); download Markdown or STIX | Ask any source, Refresh, run news, open-web or dark-web searches, use AI summary, add notes, create schedules |
| Analyst (adds `lookup:fetch`, `graph:expand`, `batch:write`, `schedule:write`, `annotation:write`) | Fresh lookups and Refresh, free-text searches, AI summary, graph expansion, bulk lookup, notes, tags, verdicts, scheduled searches | Switch sources or feeds, manage users, set Telegram alerts, read the audit log |
| Admin (adds `feed:run`, `source:admin`, `user:admin`, `audit:read`, `alert:admin`) | Everything an analyst can, plus source and feed switches, running a feed, users, Telegram alerts, the audit log | Nothing is hidden from an admin |

## 6. Limits to state honestly (slide 12)

- Only three web engines (Bing, Yahoo, Yandex) answer this server; Google, DuckDuckGo, Qwant, Brave and Yep refuse it. The page says so, and nothing is done to get past a block.
- Matching is by words, not meaning; a namesake that shares the specific words can still match.
- The AI summary is manual and can be refused by its own checks; the page then shows the reason.
- No backups and no TLS inside the stack (the tunnel terminates TLS); one scheduler process.
- Dark-web results are stored and never scheduled; some Tor engines return little.
- Hudson Rock does not answer from this server.

**Next steps:** a scheduled open-web watch with a Telegram alert, a backup job, adjustable feed intervals.

## 7. Numbers and facts that are safe to put on slides

- 15 feeds run on a schedule: CISA KEV every 6 hours, EPSS daily, 13 security blogs hourly.
- `facaai3.com`: malicious, score 97, three sources, 16 relationships.
- `CADT Databreach`: two X posts say CADT was allegedly breached via RCE; through Tor, 8 of 10 engines answered and none of 6 links mentions CADT.
- On the old matching, 8 of 11 stored `cadt databreach` hits counted as matches; after the fix, 0, because none were about CADT.
- `75.2.70.75` at depth 2 shows 51 relationships.
- VirusTotal's free tier is 4 requests a minute: never Refresh it on stage.

## 8. What to leave off the slides

- API keys, the Telegram bot token, the tunnel token, passwords, and the `.env` file.
- The server's address or the public URL.
- Any dark-web link or onion address; links are shown inert in the product and should stay that way.
- Anything about Doxbin: it is deliberately not a source.

## 9. Speaker split

| Presenter | Role shown | Speaks | Total |
|---|---|---|---|
| 1 | Viewer | 1:00 to 4:00 | 3 min |
| 2 | Analyst | 4:00 to 10:00 | 6 min |
| 3 | Admin | 0:00 to 1:00, then 10:00 to 15:00 | 6 min |
