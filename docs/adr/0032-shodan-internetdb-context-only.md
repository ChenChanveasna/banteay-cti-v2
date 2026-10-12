# ADR 0032 — Shodan InternetDB: a context-only source

Status: accepted (2026-10-12) · no migration · roadmap Tier 2

## Context

Every source so far answers "is this bad?". None says what an IP address **exposes**: open ports,
the software behind them, known CVEs, whether it is cloud/CDN infrastructure or an internet-wide
scanner. That last label is what GreyNoise used to give before it was dropped (2026-09-20).

Shodan's main API needs a paid key. **InternetDB** (`https://internetdb.shodan.io/{ip}`) is a
separate, free, keyless endpoint: one GET returns six lists (`ports`, `cpes`, `hostnames`, `tags`,
`vulns`, `ip`). It fits zero-key mode (ADR 0003). Its terms and rate limits are not published
anywhere we could reach; no rate-limit header is returned and answers are cached by Cloudflare for
5 days [measured]. Shodan describes it as free for non-commercial use [doc, not re-verified].

10 real answers were recorded on 2026-10-11 (`tests/fixtures/golden/shodan-internetdb_*`):

| Address | What came back |
|---|---|
| `154.23.182.117` (our malicious test IP) | 404 `No information available` |
| `103.160.59.97` | 2 CVEs, `eol-product`: a likely **victim**, not an attacker |
| `3.209.137.175` | **232 CVEs** on one host |
| `66.240.205.34` | tag `scanner` |
| `8.8.8.8` | 2 ports; hostnames include `www.limberupphysio.pthealth.ca` |
| `not-an-ip` | 404, the same body as an unknown address |

## Decision

1. **Context only: never a verdict.** Exposure is not malice. Every answer is `verdict=unknown`,
   `score=None`. The slug is in `aggregate.CONTEXT_ONLY`: the aggregate drops it before counting,
   so it is neither a vote nor "silent" (otherwise "2 of 4 sources flag it" would read weaker than
   "2 of 3"). The rule-based analysis does not name it either, including when it fails
   (`analysis._unasked`). The case file still lists it, with `context_only: true`, and the lookup
   page shows a "context" chip instead of a verdict.
2. **IP only** (v4 and v6). Private/internal addresses are never sent (ADR 0004, `precheck`).
3. **What it writes:**
   * a one-line summary in words (ports, tags explained, CVE count with "not tested");
   * one fact, `is_hosting = True` for the `cloud`/`cdn` tags only; the better-graded sources own
     the rest of `ip_facts`;
   * edges `ip --has-vulnerability--> cve` (new `RelType.HAS_VULNERABILITY`), at most 25 per answer,
     newest first, confidence 30: Shodan infers a CVE from a version banner, it does not test it.
     The full list (capped at 500) stays in `evidence`;
   * hostnames as evidence only. They mix reverse DNS, certificate names and forward DNS with no
     dates, so an edge built from them would be wrong as often as right.
4. **404 = `not_found`**, an answer that means "Shodan has no scan data", never "clean".
5. **Grade B, weight 0.5** (weight unused while it gives no opinion). `rate_limit_per_min=60`
   [assumed], cache TTL 7 days.
6. **STIX export:** `has-vulnerability` is not in `STIX_REL`, so it is exported as `related-to` with
   our name in the description, like every other unmapped type.

## Consequences

* An IP lookup in zero-key mode now gets two answers (OTX + InternetDB) instead of one.
* Existing tests that count sources or requests for an IP changed by one (5 tests); each was
  checked to be the expected effect of a fourth keyless IP source, not a bug.
* The `scanner` tag is shown on the source's line but does not feed the warninglist counterweight
  (aggregate rule 7). Wiring it in is possible later; it would need its own evidence first.
