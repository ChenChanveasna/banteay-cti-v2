"""FIRST EPSS - how likely a CVE is to be exploited in the next 30 days.

CVSS says how bad a vulnerability is if someone exploits it; KEV says somebody already has. EPSS
answers the question in between: the probability (0-1) that it will be exploited in the wild in
the next 30 days, from FIRST's model, re-scored every day for every published CVE. The percentile
says how that compares with all other CVEs. All three are shown side by side, never combined:
a KEV entry can have a low EPSS (CVE-2025-39964: in KEV, 1.3 %), and that disagreement is
information.

The adapter only SCORES CVEs the pipeline already knows. EPSS covers every CVE (~300,000); pulling
them all would create a node for each. So `collect(cve_ids=...)` takes the list from the pipeline
(KEV entries, CVEs someone looked up, CVEs named in reports), and the writer only updates facts on
nodes that already exist.

Measured on the real API (2026-10-09, no key, no rate-limit headers returned):
  * unknown and malformed ids are silently left out of `data` (200, `total` counts the rest);
  * the default `limit` is 100: 101 ids returned 100 rows, so `limit` is always sent;
  * a `cve` parameter longer than ~2,000 characters returns `total: 0` with status 200 - the same
    answer as "none of these exist". 142 ids (1,989 chars) answered, 144 (2,017) did not. Batches
    are therefore capped by length as well as by count (`MAX_PARAM_CHARS`), well below the cliff.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterator
from typing import Any

import httpx

from ..indicators import IocType, detect
from ..validation.contracts import FeedBatch, FeedItem
from .base import SourceSpec, archive_fields, feed_non_answer, fetch_feed_bytes
from .parsing import as_dict, as_list

URL = "https://api.first.org/data/v1/epss"

SPEC = SourceSpec(
    slug="epss",
    name="FIRST EPSS",
    category="feed",
    homepage="https://www.first.org/epss/",
    description=("FIRST's Exploit Prediction Scoring System: the probability that a CVE is exploited in the "
                 "next 30 days, and its percentile among all CVEs. Re-scored daily."),
    requires_api_key=False,
    api_key_env=None,
    # Grade A: FIRST is the authority for its own score (as CISA is for KEV). The number itself is a
    # model's prediction, and is presented as a probability, never as an observation.
    reliability_grade="A",
    weight=1.0,
    rate_limit_per_min=30,    # [assumed] a courtesy limit; none is documented or returned in headers
    rate_limit_per_day=None,
    cache_ttl_seconds=86_400,
    # Daily, like the model. `scores_known_cves`: the pipeline passes the CVEs it already holds and
    # writes facts onto existing nodes only (pipeline/feeds.py).
    config={"url": URL, "every_seconds": 86_400, "scores_known_cves": True},
)

MAX_IDS_PER_REQUEST = 100
#: Well below the measured ~2,000-character cliff where the API silently answers "nothing".
MAX_PARAM_CHARS = 1_800


def batches(cve_ids: list[str]) -> list[list[str]]:
    """Canonical, de-duplicated CVE ids in request-sized groups (by count AND by length).
    Anything that is not a CVE is dropped here, so it never shortens a real batch."""
    seen: dict[str, None] = {}
    for raw in cve_ids:
        ind = detect(str(raw))
        if ind.type is IocType.CVE:
            seen.setdefault(ind.value, None)
    groups: list[list[str]] = []
    current: list[str] = []
    length = 0
    for cve in seen:
        if current and (len(current) >= MAX_IDS_PER_REQUEST or length + 1 + len(cve) > MAX_PARAM_CHARS):
            groups.append(current)
            current, length = [], 0
        current.append(cve)
        length += len(cve) + (1 if length else 0)
    if current:
        groups.append(current)
    return groups


def _unit(value: Any) -> float | None:
    """A 0-1 probability from EPSS's string form ("0.859740000"); None for anything else."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if 0.0 <= number <= 1.0 else None


def parse_scores(payload: Any) -> tuple[list[FeedItem], int]:
    """`(items, skipped)`: one `vulnerability` item per scored CVE, carrying only EPSS facts.
    A malformed row is skipped and counted; the rest of the batch survives it."""
    body = as_dict(payload)
    if str(body.get("status", "")).upper() != "OK" or not isinstance(body.get("data"), list):
        raise ValueError(f"not an EPSS answer (status {str(body.get('status'))[:40]!r})")
    items: list[FeedItem] = []
    skipped = 0
    for row in as_list(body.get("data")):
        r = as_dict(row)
        score, percentile = _unit(r.get("epss")), _unit(r.get("percentile"))
        try:
            scored_on = dt.date.fromisoformat(str(r.get("date") or "")[:10])
        except ValueError:
            scored_on = None
        cve = str(r.get("cve") or "").strip()
        if score is None or percentile is None or scored_on is None:
            skipped += 1
            continue
        try:
            items.append(FeedItem(
                source=SPEC.slug, kind="vulnerability", title=cve[:500], url=f"{URL}?cve={cve}",
                summary=f"EPSS {score:.1%} (percentile {percentile:.3f}) on {scored_on}.",
                payload={"cve_id": cve, "facts": {"epss_score": score, "epss_percentile": percentile,
                                                  "epss_date": scored_on}}))
        except ValueError:
            skipped += 1
    return items, skipped


class EpssAdapter:
    """Fetch + parse for EPSS. Never raises; never touches the database; holds no per-request state."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, url: str = URL) -> None:
        self._client = client
        self._url = url

    def will_request(self, *, api_key: str | None = None) -> bool:
        return True

    def fetch_scores(self, cve_ids: list[str]) -> FeedBatch:
        """ONE request for up to one batch of CVEs (`batches()` decides the size). A CVE EPSS does
        not score is simply absent from the items: silence, not a score of zero."""
        group = batches(cve_ids)
        if not group:
            return feed_non_answer(SPEC, "unsupported", "No CVE identifiers to score.")
        ids = group[0]
        reply, failure = fetch_feed_bytes(SPEC, self._client, self._url, what="EPSS scores",
                                          params={"cve": ",".join(ids), "limit": len(ids)},
                                          headers={"Accept": "application/json"})
        if reply is None:
            assert failure is not None   # fetch_feed_bytes returns exactly one of the two
            return failure
        try:
            items, skipped = parse_scores(json.loads(reply.body))
        except Exception as exc:
            return feed_non_answer(SPEC, "error", f"EPSS answered but the response could not be understood: "
                                   f"{type(exc).__name__}: {str(exc)[:300]}", url=self._url, http_status=200,
                                   latency_ms=reply.latency_ms, is_live=True)
        asked = set(ids)
        items = [i for i in items if i.payload["cve_id"] in asked]     # never write a CVE we did not ask about
        note = f" ({skipped} malformed rows skipped)" if skipped else ""
        return FeedBatch(source=SPEC.slug, status="ok", items=items, total=len(items), url=self._url, is_live=True,
                         latency_ms=reply.latency_ms, http_status=200,
                         summary=f"EPSS scored {len(items)} of {len(ids)} CVEs{note}.",
                         **archive_fields(reply.body, reply.headers.get("content-type", "")))

    def collect(self, *, limit: int | None = None, api_key: str | None = None,
                cve_ids: list[str] | None = None) -> Iterator[FeedBatch]:
        """One batch per request, lazily, for `cve_ids` (the pipeline's known CVEs). `limit` caps the
        number of CVEs asked about. With no ids there is nothing to ask, and no request is made.

        Every batch but the last carries `next_cursor` (how many CVEs have been asked so far):
        `run_feed` stops at the first batch without one, so leaving it out scored only 100."""
        ids = [c for group in batches(list(cve_ids or [])) for c in group]
        if limit is not None:
            ids = ids[: max(0, limit)]
        groups = batches(ids)
        asked = 0
        for n, group in enumerate(groups, start=1):
            batch = self.fetch_scores(group)
            asked += len(group)
            yield batch.model_copy(update={"next_cursor": str(asked)}) if n < len(groups) and batch.status == "ok" else batch
