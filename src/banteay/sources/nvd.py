"""NIST National Vulnerability Database (NVD), CVE API 2.0.

Two uses, one parser:

* `fetch_cve("CVE-2021-44228")` - one CVE, on demand. This is what serves a CVE the graph has
  not seen: the DB-first flow asks the database, and on a miss asks NVD once.
* `collect(since=...)` - CVEs modified since a date, paged lazily (the pipeline reserves quota
  before each page).

What NVD supplies that no reputation source does: CVSS (v3.1 and v2), CWE weaknesses, the full
description, publication and modification dates, the analysis status, and a reference count. It
also repeats CISA's KEV fields (`cisaExploitAdd`, `cisaActionDue`, ...) on entries in KEV, which
is why KEV and NVD are both grade A and both merge into the same `cve_facts` row.

Measured on the real API (2026-09-20, no key):
  * an unknown CVE is `200` with `totalResults: 0` - never a 404, so it maps to `not_found`;
  * the rate limit is [documented, not measured] 5 requests / 30 s without a key, 50 with one, so
    `SPEC.rate_limit_per_min` is a conservative 10 and a key (`NVD_API_KEY`) is optional.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..indicators import IocType, detect
from ..validation.contracts import FeedBatch, FeedItem
from .base import SourceSpec, archive_fields, feed_non_answer, fetch_feed_bytes
from .parsing import as_dict, as_list, dig, non_negative_int, to_datetime

UTC = dt.UTC
BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

SPEC = SourceSpec(
    slug="nvd",
    name="NIST NVD",
    category="feed",
    homepage="https://nvd.nist.gov",
    description=("The US National Vulnerability Database: CVSS scores, CWE weaknesses, descriptions, "
                 "dates and references for every CVE."),
    requires_api_key=False,
    api_key_env="NVD_API_KEY",
    reliability_grade="A",
    weight=1.0,
    rate_limit_per_min=10,   # [documented] 5 requests / 30 s keyless; a key raises it 10x
    rate_limit_per_day=None,
    cache_ttl_seconds=7 * 86_400,
    # every_seconds 0: not scheduled. Its default window is every CVE modified in 24 h (thousands); a CVE is
    # fetched on demand when someone looks it up (sync_cve), which is what the product needs.
    config={"url": BASE_URL, "every_seconds": 0},
)

_CWE = re.compile(r"^CWE-\d{1,5}$")
MAX_PAGE_SIZE = 500


def _cvss_v3(metrics: dict[str, Any]) -> dict[str, Any] | None:
    """The CVSS 3.x record to trust: NVD's own Primary, else any Primary, else the first."""
    rows = [m for key in ("cvssMetricV31", "cvssMetricV30") for m in as_list(metrics.get(key)) if isinstance(m, dict)]
    if not rows:
        return None
    ranked = sorted(rows, key=lambda m: (m.get("source") != "nvd@nist.gov", m.get("type") != "Primary"))
    return as_dict(ranked[0].get("cvssData")) or None


def _cwes(weaknesses: Any) -> list[str]:
    """`CWE-79` style ids only; NVD also emits `NVD-CWE-Other` / `NVD-CWE-noinfo`, which say nothing."""
    found = {str(d.get("value", "")).strip() for w in as_list(weaknesses) if isinstance(w, dict)
             for d in as_list(w.get("description")) if isinstance(d, dict)}
    return sorted(c for c in found if _CWE.match(c))


def _date(value: Any) -> dt.date | None:
    parsed = to_datetime(value)
    return parsed.date() if parsed else None


def parse_cve(entry: Any) -> FeedItem:
    """One NVD `vulnerabilities[]` element -> a validated `FeedItem`. Raises on a malformed entry."""
    cve = as_dict(as_dict(entry).get("cve"))
    cve_id = str(cve.get("id") or "").strip()
    english = next((str(d.get("value")) for d in as_list(cve.get("descriptions"))
                    if isinstance(d, dict) and d.get("lang") == "en" and d.get("value")), "")
    v3 = _cvss_v3(as_dict(cve.get("metrics")))
    v2 = next((as_dict(m.get("cvssData")) for m in as_list(dig(cve, "metrics", "cvssMetricV2")) if isinstance(m, dict)), {})
    published, modified = to_datetime(cve.get("published")), to_datetime(cve.get("lastModified"))
    exploit_added = _date(cve.get("cisaExploitAdd"))
    facts: dict[str, Any] = {
        "description": english[:8000] or None,
        "published_at": published,
        "modified_at": modified if published is None or (modified and modified >= published) else None,
        "vuln_status": cve.get("vulnStatus"),
        "cvss_v31_score": as_dict(v3).get("baseScore") if isinstance(as_dict(v3).get("baseScore"), int | float) else None,
        "cvss_v31_vector": as_dict(v3).get("vectorString"),
        "cvss_v31_severity": (as_dict(v3).get("baseSeverity") or "").upper() or None,
        "cvss_v2_score": v2.get("baseScore") if isinstance(v2.get("baseScore"), int | float) else None,
        "cwe_ids": _cwes(cve.get("weaknesses")),
        "reference_count": non_negative_int(len(as_list(cve.get("references"))), maximum=100_000),
        # NVD repeats CISA's KEV data on entries that are in KEV. Only ever assert True.
        "in_kev": True if exploit_added else None,
        "kev_date_added": exploit_added,
        "kev_due_date": _date(cve.get("cisaActionDue")) if exploit_added else None,
        "kev_required_action": cve.get("cisaRequiredAction") if exploit_added else None,
    }
    if facts["kev_due_date"] and exploit_added and facts["kev_due_date"] < exploit_added:
        facts["kev_due_date"] = None
    return FeedItem(
        source=SPEC.slug, kind="vulnerability",
        title=str(cve.get("cisaVulnerabilityName") or cve_id)[:500],
        url=f"https://nvd.nist.gov/vuln/detail/{cve_id}", published_at=published,
        summary=english[:4000],
        payload={"cve_id": cve_id, "facts": {k: v for k, v in facts.items() if v not in (None, "", [])}},
    )


def parse_page(payload: Any) -> tuple[list[FeedItem], int, dict[str, int | None]]:
    """`(items, skipped, paging)` for one response. A malformed entry is skipped and counted."""
    body = as_dict(payload)
    items: list[FeedItem] = []
    skipped = 0
    for entry in as_list(body.get("vulnerabilities")):
        try:
            items.append(parse_cve(entry))
        except ValueError:
            skipped += 1
    paging = {"total": non_negative_int(body.get("totalResults"), maximum=10_000_000),
              "start": non_negative_int(body.get("startIndex"), maximum=10_000_000),
              "size": non_negative_int(body.get("resultsPerPage"), maximum=100_000)}
    return items, skipped, paging


@dataclass(frozen=True, slots=True)
class _Page:
    """One parsed response, returned rather than stashed on the adapter: one adapter is shared
    across threads (ADR 0002), so per-request state on `self` would race."""

    failure: FeedBatch | None = None
    items: list[FeedItem] = field(default_factory=list)
    skipped: int = 0
    paging: dict[str, int | None] = field(default_factory=dict)
    latency_ms: int | None = None
    archive: dict[str, Any] = field(default_factory=dict)


def _error_of(body: Any) -> tuple[str, str]:
    b = as_dict(body)
    return "", str(b.get("message") or b.get("detail") or b.get("error") or "")


class NVDAdapter:
    """Fetch + parse for NVD. Safe to share across threads; holds no key and no database."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._base = base_url

    def will_request(self, *, api_key: str | None = None) -> bool:
        return True

    @staticmethod
    def _headers(api_key: str | None) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if (api_key or "").strip():
            headers["apiKey"] = api_key.strip()  # type: ignore[union-attr]
        return headers

    def _page(self, params: dict[str, Any], api_key: str | None, what: str) -> _Page:
        reply, failure = fetch_feed_bytes(SPEC, self._client, self._base, what=what, params=params,
                                          headers=self._headers(api_key), error_of=_error_of)
        if reply is None:
            return _Page(failure=failure)
        try:
            items, skipped, paging = parse_page(json.loads(reply.body))
        except Exception as exc:
            return _Page(failure=feed_non_answer(
                SPEC, "error", f"NVD answered but the response could not be understood: "
                f"{type(exc).__name__}: {str(exc)[:300]}", url=self._base, http_status=200,
                latency_ms=reply.latency_ms, is_live=True))
        return _Page(None, items, skipped, paging, reply.latency_ms,
                     archive_fields(reply.body, reply.headers.get("content-type", "")))

    def fetch_cve(self, cve_id: str, *, api_key: str | None = None) -> FeedBatch:
        """One CVE. `not_found` when NVD has no record (it answers 200 with `totalResults: 0`)."""
        indicator = detect(cve_id)
        if indicator.type is not IocType.CVE:
            return feed_non_answer(SPEC, "unsupported", f"{cve_id!r} is not a CVE identifier.")
        page = self._page({"cveId": indicator.value}, api_key, indicator.value)
        if page.failure is not None:
            return page.failure
        if not page.items:
            return FeedBatch(source=SPEC.slug, status="not_found", url=self._base, is_live=True, latency_ms=page.latency_ms,
                             http_status=200, total=page.paging.get("total") or 0,
                             summary=f"NVD has no record of {indicator.value}."
                             + (" (The entry it returned could not be understood.)" if page.skipped else ""), **page.archive)
        return FeedBatch(source=SPEC.slug, status="ok", items=page.items[:1], total=1, url=self._base, is_live=True,
                         latency_ms=page.latency_ms, http_status=200, summary=f"NVD record for {indicator.value}.",
                         **page.archive)

    def collect(self, *, limit: int | None = None, api_key: str | None = None,
                since: dt.datetime | None = None, until: dt.datetime | None = None,
                page_size: int = 200) -> Iterator[FeedBatch]:
        """CVEs modified in `[since, until]` (default: the last 24 hours; NVD allows 120 days at most),
        one page per request, lazily. Stops after `limit` items."""
        until = until or dt.datetime.now(UTC)
        since = since or (until - dt.timedelta(days=1))
        if until - since > dt.timedelta(days=120):
            yield feed_non_answer(SPEC, "unsupported", "NVD allows a modified-date window of at most 120 days.")
            return
        size = max(1, min(int(page_size), MAX_PAGE_SIZE))
        start, taken = 0, 0
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        while True:
            params = {"lastModStartDate": since.astimezone(UTC).strftime(fmt), "lastModEndDate": until.astimezone(UTC).strftime(fmt),
                      "resultsPerPage": size, "startIndex": start}
            page = self._page(params, api_key, "the NVD modified-CVE window")
            if page.failure is not None:
                yield page.failure
                return
            items = page.items[: max(0, limit - taken)] if limit is not None else page.items
            taken += len(items)
            total = page.paging.get("total") or 0
            step = (page.paging.get("size") or size) or size
            more = start + step < total and (limit is None or taken < limit)
            yield FeedBatch(
                source=SPEC.slug, status="ok", items=items, total=total, url=self._base, is_live=True,
                latency_ms=page.latency_ms, http_status=200, next_cursor=str(start + step) if more else None,
                summary=f"{len(items)} of {total} CVEs modified since {since:%Y-%m-%d}"
                        + (f" ({page.skipped} malformed skipped)" if page.skipped else "") + ".", **page.archive)
            if not more:
                return
            start += step
