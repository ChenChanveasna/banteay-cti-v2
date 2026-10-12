# ADR 0035 — crt.sh: subdomains from Certificate Transparency, on demand only

Status: accepted (2026-10-12) · no migration · roadmap Tier 2

## Context

Every publicly trusted TLS certificate is logged in Certificate Transparency (CT) logs, and crt.sh
(run by Sectigo) searches them with no key. For a domain it returns every certificate for that domain
and the names under it. A certificate for `dev-claims-audit.astranahealth.com` means a certificate
authority checked, on that date, that the name was under the domain owner's control: a record of
infrastructure that may be announced nowhere else (staging hosts, mail, phishing paths on an attacker's
domain).

Measured 2026-10-12 (`https://crt.sh/?q=<domain>&output=json`):

| Finding [measured] | Consequence |
|---|---|
| 16 requests over 8 domains: 12 answered, in **0.8–52 s**; 2 were an instant `502`, 1 a `404` HTML page for a domain that answered `200` a minute earlier, 1 a connection dropped at 30 s. A later live expansion again got a 404, then 200 on retry | far too slow and unreliable for the lookup (45 s budget, every domain); a 404 is a failure, never "no certificates" |
| the answer covers the domain **and** its subdomains; each certificate appears twice (precertificate + certificate) unless `deduplicate=Y` (231 → 148 rows for `daralteb.com`) | one request per expansion, with `deduplicate=Y` |
| no certificates = `200 []` (`facaai3.com`; VirusTotal has no HTTPS certificate for it either) | an answer with no edges |
| names include `*.example.com`, `user@example.com`, `as207960 test intermediate - example.com`, and names of OTHER domains on the same certificate (`cons.daralteb.com.kalemaegypt.com`) | only real names strictly under the domain become edges |
| the answer is a JSON **list**; up to 254 KB per domain | the recorder wraps a list as `{"_list": [...]}`; fixtures keep the 120 newest certificates |

## Decision

1. **Expansion only.** `CrtShAdapter.supports()` is False, so `lookup()` never selects it; it serves
   one tier-2 group, `subdomains` (ADR 0016), for public domain names only. The analyst asks for it from
   the graph page ("Fetch more relationships") or `banteay expand <domain> crt-sh subdomains`. A slow or
   failed crt.sh then costs one click, not every lookup.
2. **Edges `subdomain --subdomain-of--> domain`** (new `RelType.SUBDOMAIN_OF`), confidence 90 (a CA
   validated the name), one per distinct name, newest certificate first, with `first_certificate`,
   `newest_certificate`, `certificates` and the newest `issuer` as attributes. The subdomain nodes get
   no verdict (`unknown`, like every listed node). STIX exports the edge as `related-to` with our name.
3. **Wildcards make no edge** (`*.x.com` is a name for `x.com` itself). **Names of other domains on the
   same certificate are counted in the summary, not linked**: a shared certificate can tie a phishing
   cluster together, but a CDN certificate names hundreds of unrelated customers, so it needs its own
   rule first.
4. **Paging by offset.** crt.sh returns everything at once, so "load more" asks again and the cursor
   is an offset into the sorted names. A page is at least 50 names: one slow request should not show 10.
5. **Failures in words.** `404` → "answered 404, which it does intermittently; try again", `502–504` →
   "overloaded; try again", 429 → `rate_limited`, a timeout (60 s) or dropped connection → `error`.
   A failed page writes nothing and keeps the expansion retryable (ADR 0016).
6. Keyless, grade B (CT logs are signed, but crt.sh is one mirror and is sometimes behind or down),
   `rate_limit_per_min=10` [assumed: no published limit].

## Consequences

* An analyst can map a domain's certificate history and hidden hosts with zero keys.
* Lookups, batches and request counts are unchanged: crt.sh is never in the fan-out.
* The "load more" of a domain with hundreds of names repeats a slow request per page; acceptable for
  an on-demand action, and the page size keeps it to a few.
* Not done: shared-certificate links between domains; a first-certificate date as a domain fact (it
  would be a second "age" signal beside the registration date from RDAP, ADR 0034).
