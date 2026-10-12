# ADR 0034 — RDAP: registration data, context only

Status: accepted (2026-10-12) · no migration · roadmap Tier 2

## Context

The rule-based assessment already has a domain-age rule (`analysis._domain_age`: "a domain N days old
is newly registered"), but only VirusTotal supplied `registered_at`. With no keys (ADR 0003) the rule
could never fire. Nothing told an analyst who holds an IP block or where to send an abuse report.

RDAP (RFC 9083) is WHOIS as JSON, answered by the registry that holds the record, with no key. Which
server to ask is published by IANA as bootstrap files (RFC 9224). Recorded 2026-10-12
(`tests/fixtures/golden/rdap_*`, 11 answers at 7 registries), and probed by hand:

| Finding [measured] | Consequence |
|---|---|
| A registry 404s a subdomain (`www.google.com`, Verisign; `www.bbc.co.uk`, Nominet) and PIR 400s one | cut a name to its registrable domain first: needs the Public Suffix List |
| AFRINIC answers `154.23.182.117` with 301 → ARIN (IANA's /8 is AFRINIC's; the block was transferred) | follow redirects |
| LACNIC answers `200.160.2.3` with 307 → `rdap.registro.br`, a national registry **not** in the bootstrap | a redirect allowlist built from the bootstrap would refuse a legitimate answer |
| LACNIC answers 406 unless `Accept: application/rdap+json` | always send the RDAP media type |
| registro.br sends a prefix length as a string (`"length": "20"`) | derive the CIDR from start/end, never from `cidr0_cidrs` |
| Verisign's 404 for an unregistered `.com` has an empty body; from this network its TLS handshake stalled on 3 of ~12 attempts (otherwise 1.4–3.9 s over IPv4) | 404 is an answer whatever the body; 15 s timeout, a stall is an `error` and the old answer is kept (ADR 0005) |
| `.kh`, `.cn`, `.de`, `.io`, `.ru` have no RDAP server in the bootstrap | `unsupported`, nothing sent |
| every answer carries "last update of RDAP database" = now | kept out of the evidence, or each refresh would append history (ADR 0005) |
| VirusTotal says `154.23.182.117` is APNIC; the registry of record is ARIN | a real disagreement the fact merge has to settle |

## Decision

1. **Context only, never a verdict** — like Shodan InternetDB (ADR 0032). Registration data says who
   and when, not whether something is malicious. `rdap` is in `aggregate.CONTEXT_ONLY`; the case file
   lists it with `context_only: true`; the domain-age *rule* draws the judgment from the fact.
2. **Bundled bootstrap, no bootstrap request.** `scripts/build_rdap.py` writes `data/rdap/rdap.json.gz`
   (22 KB): IANA's dns/ipv4/ipv6 bootstrap and the ICANN-section Public Suffix List rules for TLDs that
   have a server (3,036 rules; `*` and `!` honoured). The private PSL section is deliberately not used:
   it would turn `evil.workers.dev` into its own registrable domain, which no registry knows.
3. **Facts (grade A, the registry of record):** a domain's `registrar`, `registered_at`, `expires_at`,
   `nameservers`. **None for an address.** RDAP's block is the allocation (`/17`), not the routed prefix
   other sources store as `network`; its country is the holder's postal address. Its registry was a
   fact in the first draft and was taken out after a live run: VirusTotal (also grade A) says APNIC for
   `154.23.182.117`, the registry says ARIN, and at equal grade the newer write wins, so the stored `rir`
   depended on which answer was written last (VirusTotal's won). Order-independent merges are a property
   this project tests. The registry, block, holder, abuse contact, handle, status and events stay in
   the evidence and the summary ("... at ARIN"), next to VirusTotal's fact, where the disagreement shows.
4. **A subdomain gets its parent's registration as evidence only** — no facts, no edges. Otherwise
   `evil.workers.dev` would inherit `workers.dev`'s 2017 date and the age rule would call it established.
5. **Edges:** domain `uses-nameserver` → NS, confidence 90 (the registry's own delegation; VirusTotal's
   DNS view is 80). They merge with VirusTotal's edges (ADR 0009), so the graph gains attribution, not
   duplicates.
6. **Redirects: at most 2, https only, to a public host *name*** (`detect()` says domain and
   `is_sendable`). A registry answer is untrusted input; this keeps a redirect from steering a request
   at `169.254.169.254`, `localhost` or an internal name (ADR 0004), without an allowlist that would
   refuse registro.br. A redirect costs one more request inside one quota reservation.
7. **Status in words**: `client hold` / `server hold` ("removed from DNS, often a takedown for abuse"),
   `pending delete`, `redemption period`, `inactive`. Shown, never scored.
8. `rate_limit_per_min=30` [assumed]: each registry has its own, mostly unpublished, limits.
   Cache TTL 7 days.

## Consequences

* Zero-key mode now gets a domain's age, registrar and nameservers, and the domain-age finding fires
  with no keys at all (`tests/pipeline/test_rdap_lookup.py`).
* Equal grade with VirusTotal means the newer answer wins a domain field both know
  (`repository/facts.py`). Both copy the registry's own registrar and dates, so the values agree; a
  disagreement there would follow write order, the reason no address fact is asserted (decision 3).
* An IP or domain lookup sends one more request. Existing tests that count requests or edge sources
  changed accordingly; each was checked to be that effect.
* The bootstrap and suffix list age. Rebuild with `scripts/build_rdap.py` (the IANA publication date
  is inside the file); a stale file can only send a name to an old server, which then redirects or 404s.
* Countries without RDAP (Cambodia's `.kh` among them) get no registration data from this source.
