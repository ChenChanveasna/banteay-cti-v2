# ADR 0052 — News headlines and the parent organisation: what a host's reputation cannot say

Status: accepted (2026-11-07) · extends ADR 0045, 0051 · no migration

## Context

An analyst searched `caraga.dotr.gov.ph` (the Philippine Department of Transportation's Caraga office). The page said it
was clean: VirusTotal 0 of 92, OTX and urlscan silent, RDAP has no `.ph` data. That is correct for that one hostname, and
it missed the point. The same department's HR system had been reported breached (a hacker claiming payroll and biometric
data on 4,534 employees; leak-index pages for `dotr.gov.ph` and `hris.dotr.gov.ph`), and the stored database already
held 18 links about it from earlier searches. Three gaps, measured 2026-11-07:

* A domain search matches only pages naming that exact host; breaches are reported against the organisation's registered
  domain, or by its name ("DOTr").
* The 1,021 collected feed reports are English security press; one mentions the Philippines, none DOTr. There is no news
  search at all, so a national-news story is invisible.
* The AI reading (ADR 0051) saw only the dark-web links of the exact query.

## Decision

1. **The parent organisation** (`indicators/domains.py`, pure): `caraga.dotr.gov.ph` -> `dotr.gov.ph`. It knows only the
   shape that matters (a two-letter country TLD under a generic second-level label), not the public-suffix list; where it is
   wrong it returns a provider's own domain, which no story names, so the cost is an empty search, not a wrong claim.
2. **Related, stored data only** (`GET /related`, `pipeline/related.py`): for a sub-domain, feed reports and dark-web links
   already in the database that contain the parent domain, or name the organisation as a whole word next to incident
   wording (breach, leak, hack, ransomware, cyber, stolen, exposed, compromised, extort). Names under 4 letters are not
   used alone. Pages hosted on the organisation's own domain are dropped unless they carry incident wording. Labelled on
   the page as being about the parent, not the host. Sends nothing. Stored links honour ADR 0045: shown only while the admin
   switch is on, and `links=false` (the person's Tor switch off) reads none.
3. **A companion Tor search**: a button in that section asks the dark-web engines about the parent domain (the existing
   `POST /darkweb/search`, same permissions, audit and cooldown). Explicit, never automatic.
4. **News search** (`sources/news.py`, `pipeline/news.py`, `POST /news/search`): Google News' public RSS, no key. A domain is
   searched as its organisation plus incident wording, `("dotr.gov.ph" OR dotr) (breach OR hack OR leak ...)`, because stories
   name the department, not a host; a keyword is sent as typed; the exact text sent is shown to the analyst. Like the
   dark-web search it is **not a source adapter** and never in the verdict, graph, `source_observations`, export or the
   case-file summary: a headline is a publisher's claim. Held in memory 30 minutes (a refresh at most once a minute), never
   in the database; a failure is never remembered (ADR 0003). Gated by the `news` row in `sources` (starts **on**, an admin
   can switch it off in Administration -> Sources; free, no key, so ADR 0003 holds), analysts and admins only
   (`lookup:fetch`), audited as `news.search` when something was sent, and ADR 0004 applies before any request: only keywords
   and public domains; an IP, hash, URL, e-mail, CVE, internal name or private address is refused.
   The text of a domain lookup now reaches Google, like the other sources that receive it; the switch is the control for a
   deployment that must not.
5. **The AI reading takes all of it** (`POST /darkweb/summary`, ADR 0051 widened): dark-web links, the parent's stored links
   and reports, the news held for the query, and the feed reports that mention it, each under a stable id (`hit:<n>`,
   `link:<key>`, `news:<key>`, `report:<id>`). The server gathers them; the browser sends only the query. News is never
   fetched for this click, only what is already held. Dates are written out ("4 November 2025") so a date the model repeats is
   one it was given; the checks (no address, cited ids exist, indicators and numbers are in what was sent) are unchanged. The
   prompt tells the model that an incident at the parent organisation is relevant to a sub-domain but must be said to
   concern the parent.
6. **Page**: a free-text search gets one storyline over feed reports, news, the parent's findings and dark-web links, with
   the Sources lists numbered continuously. A page with a case file keeps the case file's own summary and gets a second card,
   "In the news and elsewhere", whose citations carry a `W` (`[W2]`) so two lists never both say `[1]`. Items the AI judged
   about the search are marked; the others stay listed, dimmed.

## Consequences

* Measured: against the dev database `related_for("caraga.dotr.gov.ph")` returns 10 links (astig.ph, SunStar, NiamonX and
  LeakSet breach indexes, the Chronicle) and none from the department's own site. Against the live service the news
  parser read 15 items for a neutral query (`ransomware attack hospital`). Google answers a non-canonical `hl=en` with a
  302 to `hl=en-PH`; the shared HTTP client does not follow redirects (on purpose), so the canonical form is sent.
* The news feed gives a headline, a publisher and a date, no body, so the model works from headlines. A headline that
  repeats a hacker's claim is still a claim; the summary says "reported", and the card keeps "leads, not findings".
* Google News is a third-party service that can change or block the endpoint; a failure shows as a note on the page
  and does not touch anything else.
* Not built: a news result stored in the database (it would invite use as evidence); sending news to the case-file AI
  summary (ADR 0036); registrable domains from the public-suffix list (see 1); automatic companion Tor searches.
