"""Geolocate the IPs a domain resolves to, right after the domain is looked up (ADR 0057).

A domain's case file names the addresses it resolves to, but a country is a fact about an *IP*, and it is only
learned by looking that IP up (OTX, AbuseIPDB, VirusTotal answer for it; RDAP's country is a postal address, not a
location). Until then the graph draws the address as a black box instead of its country's flag. This step is the
automatic look-up of those addresses: it is `lookup()` for each one, restricted to the two cheapest sources, so every
rule of a lookup still holds and nothing here is new policy:

  * database first: an address that already has a country, or already has an answer from the source, sends nothing;
  * quota, cooldown, the per-source switches and the "no key means no request" rule (ADR 0003) are `lookup()`'s own;
  * a private or internal address is never sent (ADR 0004): it is skipped before anything is planned;
  * bounded: at most `limit` addresses, in a fixed time budget; what is left is picked up on the next search;
  * it can never break the search it follows: each address runs in its own savepoint and a failure is only logged.

Not run for a batch or a scheduled search (a thousand domains would spend a thousand times the quota), and not for a
viewer (who never spends quota). The route that asks for it decides that.
"""

from __future__ import annotations

import datetime as dt
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import secret
from ..indicators import detect
from ..sources.base import SourceAdapter
from .lookup import KeyFor, SourceSelectionError, lookup, planned_requests

log = logging.getLogger(__name__)
UTC = dt.UTC

#: Tried in this order; the first to give a country ends it. OTX has no tight daily limit; AbuseIPDB is the fallback.
GEO_SOURCES = ("otx", "abuseipdb")

_UNLOCATED = text(
    """
    SELECT o.value FROM relationships r
    JOIN observables o ON o.node_id = r.target_node_id
    LEFT JOIN ip_facts f ON f.node_id = o.node_id
    WHERE r.source_node_id = :node AND r.rel_type = 'resolves-to' AND o.obs_type IN ('ipv4', 'ipv6') AND f.country IS NULL
    ORDER BY r.last_seen DESC, r.confidence DESC, o.node_id
    LIMIT :limit
    """
)
_COUNTRY = text("SELECT f.country FROM ip_facts f JOIN nodes n ON n.id = f.node_id WHERE n.lookup_key = :key")


@dataclass(frozen=True, slots=True)
class Geolocated:
    """What happened to one resolved address. `requested`: a request really went to a source (quota was spent)."""

    value: str
    country: str | None
    requested: bool
    sources: tuple[str, ...] = ()


def geolocate_resolved(
    session: Session, domain_node_id: int, *, adapters: Sequence[SourceAdapter] | None = None, key_for: KeyFor = secret,
    now: dt.datetime | None = None, limit: int = 5, budget_seconds: float = 20.0,
) -> list[Geolocated]:
    """Look up the addresses `domain_node_id` resolves to that have no country yet. Never raises."""
    if limit <= 0:
        return []
    now = now or dt.datetime.now(UTC)
    deadline = time.monotonic() + budget_seconds
    out: list[Geolocated] = []
    for value in session.execute(_UNLOCATED, {"node": domain_node_id, "limit": limit}).scalars().all():
        indicator = detect(value)
        if indicator.outbound_block_reason is not None:        # ADR 0004: never send an internal address
            continue
        asked: list[str] = []
        country: str | None = None
        for slug in GEO_SOURCES:
            remaining = deadline - time.monotonic()
            if remaining <= 1:
                break
            try:
                with session.begin_nested():                    # a failure rolls back this address only
                    if not planned_requests(session, indicator, adapters=adapters, key_for=key_for, now=now, only={slug}):
                        continue                                # served, cooling, no key, off: nothing would be sent
                    result = lookup(session, value, adapters=adapters, key_for=key_for, now=now, only={slug},
                                    timeout_seconds=min(10.0, remaining), purpose="geolocation")
                    if "requested" in result.plan.values():
                        asked.append(slug)
            except SourceSelectionError:
                continue
            except Exception:                                   # it must never break the search it follows
                log.warning("geolocating %s through %s failed", value, slug, exc_info=True)
                continue
            country = session.execute(_COUNTRY, {"key": indicator.lookup_key}).scalar()
            if country:
                break
        out.append(Geolocated(value, country, bool(asked), tuple(asked)))
        if deadline - time.monotonic() <= 1:
            break
    return out
