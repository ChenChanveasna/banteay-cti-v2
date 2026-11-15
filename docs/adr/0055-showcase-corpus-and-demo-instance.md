# ADR 0055 — A large invented corpus on a separate demo instance, quiet on screen and flagged underneath

Status: accepted (2026-11-13) · no migration · extends ADR 0003, 0054

## Context

ADR 0054's `seed demo` is small and says `[DEMO]` in every title. A demo of the whole product needs the opposite:
enough data that every page looks lived-in, with nothing on screen saying "demo". Two things pull against that.
ADR 0003 says invented data must stay distinguishable from intelligence, and a reader cannot tell invented rows
from real ones once they share a database (this instance is also reachable through a public tunnel and already
holds collected intelligence).

## Decision

1. **A separate database, a separate stack.** Compose profile `demo` (`make demo-up`): `demo-db-init` creates
   `banteay_demo`, `api-demo` serves it, `ui-demo` is on `127.0.0.1:8081`. `api-demo` has no `.env` (no keys, so
   nothing is ever sent to a source; no Tor), the scheduler off (no feed writes real data into it) and
   `BANTEAY_SHOW_SYNTHETIC_MARKERS=off`. It sits on its own network `banteay-demo-net`, where `api-demo` answers as `api`,
   the name the ui's nginx forwards to; `ui-demo` is not on `banteay-net`, so it cannot reach the real api. A plain
   `docker compose up` does not start any of it.
2. **`banteay seed showcase`** (`pipeline/showcase.py`, `make demo-seed`): 10 ransomware groups with 7-13 leak-site
   postings each and two write-ups each, 6 malware families, 3 actors, 48 IPs (with country, ASN, owner), 36 domains,
   12 URLs, 44 file hashes, 5 reports on an invented cloud outage, 361 edges, and the real ATT&CK reference data
   (so the matrix, tactics and technique edges are filled). Deterministic (fixed seed, dates relative to now),
   idempotent, sends nothing.
3. **Invented names only.** No real company, group, publisher or incident. Infrastructure is documentation-only:
   192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737) and subdomains of example.com/.net/.org (RFC 2606), which can
   belong to no one. The cost: `example.*` is visible in a domain name. Names that look real would risk
   pinning an invented breach on a real owner; that is the worse trade.
4. **Verdicts are derived.** Eight invented sources (three reputation, five publishers and trackers, grades A-C) answer; the stored verdict
   is `aggregate()` of their observations, as in `lookup.py`, so the case file explains it, shows disagreement on some, and
   the integrity checks hold (30/30).
5. **Flagged underneath.** Observables and entities: `is_synthetic`, `provenance = 'synthetic-demo'`; reports:
   `attributes.synthetic`. `BANTEAY_SHOW_SYNTHETIC_MARKERS=off` makes `GET /observables` and `GET /graph` send
   `is_synthetic: false`, so the DEMO chip and the dashed graph border are not drawn. It changes what is drawn,
   not what is stored: the `include_synthetic` filter still reads the data, and the STIX label `synthetic-demo` and the
   Markdown banner stay in the exports (a file leaves the system; a screen does not).
6. **It refuses to mix.** `seed_showcase` raises `ShowcaseRefused` (CLI exit 2, nothing written) if the database holds a
   non-synthetic report, indicator, named entity (ATT&CK reference data excepted) or a source answer from a source
   that is not one of the invented eight.

## Consequences

* Tested: `tests/pipeline/test_showcase.py` (size, no "demo"/"synthetic" in any visible text, flags underneath,
  documentation-only infrastructure, derived verdicts, a country for every flag, idempotent, deterministic, both
  refusals) and `tests/api/test_api_markers.py`. Run through the real CLI on a scratch database: second run adds
  nothing, 30/30 checks, case file shows a three-source verdict with a disagreement, ATT&CK 15 tactics / 709 techniques.
* The screens of the demo instance carry no marker, so whoever shows it is responsible for saying it is sample data.
  The flag is what a database query, the API's case-file JSON and every export still say.
* Not built: removing the demo (drop the database: `docker compose exec db dropdb -U banteay banteay_demo`); a public
  hostname for it (needs the tunnel on `banteay-demo-net`, RUN.md); invented dark-web links and news (ADR 0045, 0052).
