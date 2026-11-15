# ADR 0057 — A domain search geolocates the addresses it resolves to

Status: accepted (2026-11-13) · no migration · extends ADR 0020, 0039

## Context

The graph draws an IP as its country's flag (ADR 0021), and a black box when the country is unknown. A country is a fact
about the *address*: it is learned only by looking that address up (OTX, AbuseIPDB or VirusTotal; RDAP's country is a postal
address, not a location, ADR 0034). So after searching a domain, the addresses it resolves to showed black boxes until
the analyst searched each one by hand. Measured 2026-11-13 on the live database: 31 IP nodes, `ip_facts` empty.

## Decision

1. **After an interactive domain lookup, geolocate its addresses** (`pipeline/geolocate.py`, called from `GET /lookup`):
   the domain's `resolves-to` addresses that have no country, newest first, at most `BANTEAY_GEOLOCATE_RESOLVED` (default 5;
   0 turns it off). The response carries `geolocation: [{value, country, requested}]`, and the graph, which reads the
   database, shows the flags at once.
2. **It is `lookup()`, not new policy.** Each address goes through the ordinary `lookup(only={source})` with OTX first, then
   AbuseIPDB if OTX gave no country, so quota, cooldown, the admin switches, "no key means no request" (ADR 0003) and
   the private-address rule (ADR 0004) apply unchanged. `planned_requests` is asked first: an address that is served, cooling,
   keyless or switched off sends nothing. Nothing is spent on VirusTotal (4 a minute on the free tier).
3. **Not run for viewers** (they never spend quota), **a batch or a scheduled search** (a thousand domains would be a thousand
   times the quota). It only runs in the route that a person triggered.
4. **It cannot break the search it follows**: a savepoint per address, a 20 s budget for the step (10 s per request), failures
   are logged and skipped. Spending quota is audited as `lookup.geolocate` with the addresses and sources.
5. **Its answers are not "this address was looked up".** A found flaw: `_served` was true once any judging source had
   answered, so after an OTX-only geolocation the person's own search of the address was "served from the database" with a
   one-source verdict, and VirusTotal and AbuseIPDB were never asked until Refresh. The lookup now takes a `purpose`
   (written on the job's parameters); `_served` ignores answers from jobs that have one. The per-source cooldown still
   counts them (the request really was sent). The dashboard's "lookups in 24h" counts only people's searches.

## Consequences

* Tests: `tests/api/test_api_geolocate.py` (country and graph flag from one search, only OTX/AbuseIPDB asked, a second search
  sends nothing, viewers spend nothing, the setting turns it off, audited, a failing source leaves the search intact, the
  person's later search of the address still asks VirusTotal, background lookups are not counted as searches). Two existing
  scenario tests were affected and one assertion was updated: the dashboard's "latest malicious" now also lists a resolved
  address that OTX flags.
* A domain search now costs up to 5 extra OTX requests the first time (AbuseIPDB where OTX has no country), and adds about a
  second per address. Searching a domain already stored also geolocates its addresses, once.
* Addresses that reached the database another way (extracted from a feed article) are not covered: they are not tied to a
  domain search. Searching the address, or a domain that resolves to it, fills them in.
* The address's verdict after this step comes from OTX alone, and says so in the case file; a person's search adds the rest.
