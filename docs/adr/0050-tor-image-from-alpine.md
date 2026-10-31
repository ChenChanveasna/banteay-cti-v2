# ADR 0050 — The Tor proxy is built here from Alpine's tor package

Status: accepted (2026-10-31) · no migration · amends ADR 0045 #11

## Context

The `tor` service ran `dperson/torproxy:latest` (ADR 0045 #11). That image stopped being updated at
Tor 0.4.3.5 (2020). On 2026-10-31 the container was restarting in a loop, and its log said why
[measured]:

> At least one protocol listed as required in the consensus is not supported by this version of Tor.
> You should upgrade. ... The missing protocols are: Desc=3 Microdesc=3

So the Tor network itself refused the old client, and every dark-web search failed with "unreachable".
`latest` did not help, because there was no newer image. ADR 0045 had already noted that a third-party
image which is not pinned is a risk; this is that risk.

## Decision

* `docker/tor/Dockerfile` builds the image from `alpine:3.22` + Alpine's own `tor` package (Tor 0.4.9.15
  on 2026-10-31) + `curl` for the healthcheck. No third-party image is involved: Alpine's package is
  maintained with the distribution, and rebuilding (`docker compose build tor`) picks up its current Tor.
  When Alpine 3.22 goes out of support, bump the tag.
* `docker/tor/torrc`: client only. A SOCKS port and nothing else: no control port, no Privoxy, no relay.
  `SocksPort 0.0.0.0:9050` inside the container so Docker can forward to it; `SocksPolicy` accepts only
  loopback and private ranges (the host via the Docker bridge, the compose network) and rejects the rest.
  Compose still publishes it on `127.0.0.1:9055` only. Tor logs a warning about the 0.0.0.0 address at
  start-up; that is expected (it cannot see Docker's port mapping).
* Runs as the package's unprivileged `tor` user (uid 100). The data directory is a **new volume**,
  `banteay-v2-tor-data`: the old `banteay-v2-tor` was owned by dperson's tor user (uid 101), which Tor
  refuses, and only held that old Tor's cached network data. The old volume can be removed with
  `docker volume rm banteay-cti-v2_banteay-v2-tor`.
* Healthcheck: healthy only when `check.torproject.org/api/ip` answers `"IsTor":true` through the proxy,
  not merely when the port is open.

## Consequences

* Verified 2026-10-31 [measured]: container healthy with 0 restarts, bootstrapped 100 % in ~45 s;
  `make tor-check` passes; a live search for `lockbit` answered from 9 of 10 active engines (OnionLand timed
  out), 90 links.
* The image is built locally, so the first `make tor-up` builds it (a few seconds, one Alpine package
  download). Nothing changes for `TOR_SOCKS_URL` (`socks5h://127.0.0.1:9055`), the api container
  (`socks5h://tor:9050`), `make tor-check` or `scripts/banteay.sh --tor`.
