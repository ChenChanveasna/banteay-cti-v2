# ADR 0043 — urlscan.io: search the public scans, context only

Status: accepted (2026-10-18) · no migration · roadmap Tier 2 ("more free sources")

## Context

urlscan.io opens URLs in a sandboxed browser and keeps a searchable archive of the scans: the final
page, its server (IP, ASN), certificate, the files the page made the browser download, and a
screenshot. For phishing and malware-delivery URLs that is the evidence an analyst wants without
opening the link. The roadmap listed it as "free key"; no key is configured.

Measured 2026-10-18 with **no key** (recorded under `tests/fixtures/golden/urlscan_*`):

| Finding [measured] | Consequence |
|---|---|
| `GET /api/v1/search/` works anonymously: `x-rate-limit-limit: 30` per minute, scope `ip-address`; answers carry `search_date_limit_days: 30` | keyless, 30/min; "no scans" means "none in the last 30 days" and says so |
| searching `verdicts.malicious` → 403 "Your current plan does not allow you to search field"; `/api/v1/result/{uuid}/` → 403 | no verdict is available: **context only**, like Shodan InternetDB and RDAP (ADR 0032, 0034) |
| `page.domain:"gitlab.com"` → 8,365 scans; `page.url:"<the gitlab .exe URL>"` → 2 scans, both submitted by URLhaus, one file (`e1deea1e…`); `page.ip:"<a Cloudflare IPv6>"` → 3,966; `facaai3.com` and the Mirai address `45.153.34.235` → 0 | domain, URL and address (v4 and v6) searches, the value quoted |

## Decision

`sources/urlscan.py`: one GET search per lookup (`page.domain`, `page.url` or `page.ip` = the scans
whose PAGE is the indicator, not every scan that loaded something from it), the 10 newest scans.
**It never submits a scan**: a public scan publishes the URL to everyone, and even an unlisted one
sends it out (ADR 0004); submitting would be an admin decision and a separate ADR.

* Verdict `unknown`, score None, always (`CONTEXT_ONLY`, weight 0): it is never an opinion and never
  in the aggregate; a lookup where only it answered is fetched again (ADR 0034's `_served` rule).
* Summary: how many public scans in the window, the newest (date, who submitted it), its server and
  ASN, and how many files the page downloaded.
* Edges, bounded to 10: a domain `--resolves-to-->` and a URL `--hosted-on-->` the page's server
  addresses (confidence 60, `seen_by: urlscan.io scan`); for a URL, `file --downloads-from--> url` for
  each downloaded file (the same reading as URLhaus, ADR 0042).
* Evidence: each scan's time, URL, page URL, server, ASN, TLS issuer, domain age, who submitted it, the
  links to its result page and screenshot, and its files.
* The value is quoted and `"`/`\` escaped, so no indicator can change the query.
* `URLSCAN_API_KEY` is optional: sent in `API-Key` when present (raises the limits), nothing else changes.

## Consequences

* URL and domain lookups get "what it looked like and where it was served from" for free, with a
  screenshot link; the source-health panel and the aggregate are unchanged (context only).
* Every lookup of a domain, URL or address sends one more (keyless) request.
* Not built: submitting scans; reading a scan's full result (needs a key); verdicts.
