"""CISA Known Exploited Vulnerabilities (KEV) catalogue.

One request returns the whole catalogue (~1,700 entries, 1.7 MB). Every entry says the same
thing: this CVE is being exploited in the wild, here is when CISA added it, when US federal
agencies must have fixed it by, and whether ransomware campaigns are known to use it. That
is the single most actionable fact about a CVE, so it is stored as typed columns
(`cve_facts.in_kev`, `kev_due_date`, ...) and not as prose.

What KEV deliberately does NOT supply: `description`. Its `shortDescription` is a one-line
summary; NVD's is the full text, and both sources are grade A, so whichever ran last would
overwrite the other. KEV therefore supplies only the fields it is the authority for (the `kev_*`
columns, vendor and product), and the summary rides along on the feed item for entities that no
other source has described.

Reachable from Python without a key or a special user-agent (measured): it is a static file, not
the advisory pages CISA's bot filter blocks.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterator
from typing import Any

import httpx

from ..validation.contracts import FeedBatch, FeedItem
from .base import SourceSpec, archive_fields, feed_non_answer, fetch_feed_bytes
from .parsing import as_dict, as_list

UTC = dt.UTC
URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

SPEC = SourceSpec(
    slug="cisa-kev",
    name="CISA KEV",
    category="feed",
    homepage="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    description=("CISA's catalogue of vulnerabilities known to be exploited in the wild, with the date "
                 "added, the federal remediation due date and whether ransomware campaigns use it."),
    requires_api_key=False,
    api_key_env=None,
    # Grade A: the authoritative statement of "exploited in the wild" for the fields it covers.
    reliability_grade="A",
    weight=1.0,
    rate_limit_per_min=6,     # [assumed] a courtesy limit; the catalogue changes a few times a week
    rate_limit_per_day=24,
    cache_ttl_seconds=86_400,
    config={"url": URL, "every_seconds": 6 * 3600},   # scheduler interval (pipeline/schedule.py)
)

MAX_ITEMS = 5000


def _date(value: Any) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(value).strip()[:10]) if value else None
    except ValueError:
        return None


def parse_catalog(payload: Any, *, limit: int | None = None) -> tuple[list[FeedItem], int, dict[str, Any]]:
    """`(items, skipped, header)`. Most recently added first, so `limit` means "the newest N".

    An entry that fails its contract is skipped and counted, not fatal: one malformed row in a
    1,700-row catalogue must not lose the other 1,699."""
    catalog = as_dict(payload)
    entries = [e for e in as_list(catalog.get("vulnerabilities")) if isinstance(e, dict)]
    entries.sort(key=lambda e: (str(e.get("dateAdded") or ""), str(e.get("cveID") or "")), reverse=True)
    items: list[FeedItem] = []
    skipped = 0
    for entry in entries:
        if len(items) >= (limit if limit is not None else MAX_ITEMS):
            break
        cve = str(entry.get("cveID") or "").strip()
        added, due = _date(entry.get("dateAdded")), _date(entry.get("dueDate"))
        ransomware = entry.get("knownRansomwareCampaignUse")
        facts: dict[str, Any] = {
            "in_kev": True,
            "kev_date_added": added,
            "kev_due_date": due if due and added and due >= added else None,
            "kev_ransomware_use": ransomware if ransomware in ("Known", "Unknown") else None,
            "kev_required_action": entry.get("requiredAction"),
            "vendor": entry.get("vendorProject"),
            "product": entry.get("product"),
            "cwe_ids": [str(c) for c in as_list(entry.get("cwes"))],
        }
        try:
            items.append(FeedItem(
                source=SPEC.slug, kind="vulnerability", title=str(entry.get("vulnerabilityName") or cve)[:500],
                url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                published_at=dt.datetime.combine(added, dt.time(), UTC) if added else None,
                summary=str(entry.get("shortDescription") or "")[:4000],
                payload={"cve_id": cve, "facts": {k: v for k, v in facts.items() if v not in (None, "", [])}},
            ))
        except ValueError:
            skipped += 1
    header = {"catalog_version": catalog.get("catalogVersion"), "released": catalog.get("dateReleased"),
              "count": catalog.get("count") if isinstance(catalog.get("count"), int) else len(entries),
              "title": catalog.get("title")}
    return items, skipped, header


class CisaKevAdapter:
    """Fetch + parse for the KEV catalogue. Never raises; never touches the database."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, url: str = URL) -> None:
        self._client = client
        self._url = url

    def will_request(self, *, api_key: str | None = None) -> bool:
        return True

    def collect(self, *, limit: int | None = None, api_key: str | None = None) -> Iterator[FeedBatch]:
        reply, failure = fetch_feed_bytes(SPEC, self._client, self._url, what="the KEV catalogue",
                                          headers={"Accept": "application/json"})
        if reply is None:
            assert failure is not None   # fetch_feed_bytes returns exactly one of the two
            yield failure
            return
        try:
            items, skipped, header = parse_catalog(json.loads(reply.body), limit=limit)
            note = f" ({skipped} malformed entries skipped)" if skipped else ""
            yield FeedBatch(
                source=SPEC.slug, status="ok", items=items, total=header["count"], url=self._url, is_live=True,
                latency_ms=reply.latency_ms, http_status=200,
                summary=(f"{header['count']:,} entries in KEV catalogue {header['catalog_version']}; "
                         f"returning the {len(items)} most recently added{note}."),
                **archive_fields(reply.body, reply.headers.get("content-type", "")))
        except Exception as exc:
            yield feed_non_answer(SPEC, "error", f"KEV answered but the catalogue could not be understood: "
                                  f"{type(exc).__name__}: {str(exc)[:300]}", url=self._url, http_status=200,
                                  latency_ms=reply.latency_ms, is_live=True)
