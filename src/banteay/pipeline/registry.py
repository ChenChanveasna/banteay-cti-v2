"""Which adapters the pipeline uses by default."""

from __future__ import annotations

import httpx

from ..sources import (
    RSS_FEEDS,
    AbuseIPDBAdapter,
    CisaKevAdapter,
    CrtShAdapter,
    EpssAdapter,
    FeedAdapter,
    InternetDBAdapter,
    MalwareBazaarAdapter,
    NVDAdapter,
    OTXAdapter,
    RDAPAdapter,
    RSSAdapter,
    SourceAdapter,
    ThreatFoxAdapter,
    URLhausAdapter,
    URLScanAdapter,
    VirusTotalAdapter,
)


def default_adapters(client: httpx.Client | None = None) -> list[SourceAdapter]:
    """VirusTotal, AbuseIPDB, OTX, the abuse.ch three (ThreatFox, URLhaus, MalwareBazaar: ADR 0042), Shodan
    InternetDB, RDAP, urlscan.io (search, context only: ADR 0043) and crt.sh (expansion only: never asked by a lookup). Pass an `httpx.Client` to route them
    all through one transport (tests use a fake one); otherwise each opens a short-lived client per request."""
    return [VirusTotalAdapter(client), AbuseIPDBAdapter(client), OTXAdapter(client), ThreatFoxAdapter(client),
            URLhausAdapter(client), MalwareBazaarAdapter(client), InternetDBAdapter(client), RDAPAdapter(client),
            URLScanAdapter(client), CrtShAdapter(client)]


def default_feed_adapters(client: httpx.Client | None = None) -> dict[str, FeedAdapter]:
    """Every feed the pipeline can run, by slug: CISA KEV, NVD, EPSS, and each registered RSS feed."""
    adapters: dict[str, FeedAdapter] = {"cisa-kev": CisaKevAdapter(client), "nvd": NVDAdapter(client),
                                        "epss": EpssAdapter(client)}
    adapters.update({slug: RSSAdapter(spec, client) for slug, spec in RSS_FEEDS.items()})
    return adapters
