"""Dark-web search, end to end: the stored answer first, Tor only when it is needed (ADR 0045).

The flow, decided with the user:

  1. The query is read as an indicator (`detect`) and refused unless it is a keyword, domain, e-mail or
     BTC address that may leave the building (`sources.darkweb.eligibility`, ADR 0004).
  2. The admin's master switch (`sources.is_enabled` for `darkweb`, Admin -> Sources) must be on.
  3. **Database first.** A search stored within `darkweb_cache_seconds` is served and Tor is not asked.
     A stale or missing one is searched again; "Search again" (`refresh`) forces it.
  4. A search is cooled down per query (`darkweb_cooldown_seconds`) - from the last time Tor was asked,
     failed attempts included, so an unreachable proxy cannot be hammered either.
  5. A search that no engine answered is never stored: it describes our setup, not the query (ADR 0003).
  6. Hits are stored in their own tables (migration 017), linked to the observable's node when the query is
     one the graph already knows. They never become observations, facts, edges or part of a verdict.

`stored_view` reads only; `search_darkweb` is the one function that may send anything to Tor. The Tor
fan-out runs on worker threads with plain data (ADR 0002); every database write happens on this thread.
"""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import settings
from ..db.models import DarkwebSearch
from ..indicators import Indicator, Kind, detect
from ..repository.darkweb import (
    all_hits,
    delete_hits,
    hits_of,
    latest_search,
    recent_engine_reports,
    record_search,
)
from ..repository.graph import node_id_for
from ..sources.darkweb import (
    ENGINES,
    INACTIVE,
    INDEX_OF,
    DarkwebResult,
    agreement,
    eligibility,
    is_content_safe,
    is_unrelated,
    link_text,
    match_kind,
    search,
)
from .lookup import ensure_sources

UTC = dt.UTC
SLUG = "darkweb"

Searcher = Callable[[Indicator], DarkwebResult]

# When Tor was last asked about each query, in this process. A search that failed leaves no row (it is
# never stored), so the database cannot cool it down; this does, for the one process that serves the API.
_asked: dict[str, dt.datetime] = {}
_asked_lock = threading.Lock()


@dataclass(slots=True)
class DarkwebOutcome:
    """`status`: served | fetched | off | unsupported | cooldown | unreachable | none (stored view only)."""

    status: str
    message: str = ""
    search: dict[str, Any] | None = None
    hits: list[dict[str, Any]] = field(default_factory=list)
    retry_after_seconds: int = 0
    fresh: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "message": self.message, "search": self.search, "hits": self.hits,
                "retry_after_seconds": self.retry_after_seconds, "fresh": self.fresh}


def is_enabled(session: Session) -> bool:
    """The admin's master switch. Off (the default): no query is ever sent and no stored hit is shown."""
    row = ensure_sources(session).get(SLUG)
    return bool(row and row.is_enabled)


_MATCH_ORDER = {"exact": 0, "partial": 1, "none": 2}


def _present(search_row: DarkwebSearch, hits: list[Any], now: dt.datetime) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    """The search's summary and its hits, each with `match` (does it mention what was searched: exact / partial /
    none, ADR 0049), ordered: matches first, then closer ones, then more independent indexes agreeing."""
    age = max(0, int((now - search_row.started_at).total_seconds()))
    rows = []
    for h in hits:
        if not (is_content_safe(h.title) and is_content_safe(link_text(h.url)) and is_content_safe(h.snippet or "")):
            continue
        if is_unrelated(search_row.query_text, h.title, h.url, h.engines, h.snippet or ""):
            continue
        rows.append({"url": h.url, "title": h.title, "host": h.host, "is_onion": h.is_onion, "engines": list(h.engines),
                     "snippet": h.snippet or "", "agreement": agreement(h.engines),
                     "match": match_kind(search_row.query_text, search_row.query_type, h.title, h.url, h.snippet or "")})
    rows.sort(key=lambda r: (_MATCH_ORDER[r["match"]], -r["agreement"]))   # stable: stored order within a tier
    meta = {"id": search_row.id, "query": search_row.query_text, "type": search_row.query_type,
            "searched_at": search_row.started_at, "age_seconds": age, "status": search_row.status,
            "engines_asked": search_row.engines_asked, "engines_ok": search_row.engines_ok,
            "hit_count": search_row.hit_count, "hits_withheld": search_row.hits_withheld,
            "mentions": sum(1 for r in rows if r["match"] != "none"),
            "linked_to_node": search_row.node_id is not None, "engines": search_row.engine_report}
    return meta, rows, age < settings.darkweb_cache_seconds


def _gate(session: Session, q: str) -> tuple[Indicator | None, DarkwebOutcome | None]:
    """The indicator, or the outcome that explains why there is none (off / not allowed)."""
    if not is_enabled(session):
        return None, DarkwebOutcome("off", "The dark-web search is switched off by an admin (Administration -> Sources).")
    indicator = detect(q)
    reason = eligibility(indicator)
    if reason is not None:
        return None, DarkwebOutcome("unsupported", reason)
    return indicator, None


def stored_view(session: Session, q: str, *, now: dt.datetime | None = None) -> DarkwebOutcome:
    """What is stored for this query. Reads the database only: nothing is sent to Tor."""
    now = now or dt.datetime.now(UTC)
    indicator, refusal = _gate(session, q)
    if refusal is not None:
        return refusal
    assert indicator is not None
    found = latest_search(session, indicator.lookup_key)
    if found is None:
        return DarkwebOutcome("none", "No dark-web search has been stored for this yet.")
    meta, rows, fresh = _present(found, hits_of(session, found.id), now)
    return DarkwebOutcome("served", search=meta, hits=rows, fresh=fresh)


def _cooldown_left(key: str, latest: DarkwebSearch | None, now: dt.datetime) -> int:
    last = [t for t in (latest.started_at if latest else None, _asked.get(key)) if t is not None]
    if not last:
        return 0
    elapsed = (now - max(last)).total_seconds()
    return max(0, int(settings.darkweb_cooldown_seconds - elapsed + 0.999))


def search_darkweb(session: Session, q: str, *, user_id: int | None, refresh: bool = False,
                   now: dt.datetime | None = None, searcher: Searcher | None = None) -> DarkwebOutcome:
    """Serve the stored search if it is fresh, otherwise ask Tor, store the answer and serve that.

    `refresh` skips the freshness check (not the cooldown). `searcher` is injected by tests."""
    now = now or dt.datetime.now(UTC)
    indicator, refusal = _gate(session, q)
    if refusal is not None:
        return refusal
    assert indicator is not None
    key = indicator.lookup_key
    latest = latest_search(session, key)
    if latest is not None and not refresh:
        meta, rows, fresh = _present(latest, hits_of(session, latest.id), now)
        if fresh:
            return DarkwebOutcome("served", search=meta, hits=rows, fresh=True)
    # Checked and claimed under one lock: two requests for the same query at once must not both ask Tor.
    with _asked_lock:
        left = _cooldown_left(key, latest, now)
        if left == 0:
            _asked[key] = now
            if len(_asked) > 2000:   # forget the oldest: this is a rate limit, not a record
                for stale in sorted(_asked, key=_asked.__getitem__)[:1000]:
                    del _asked[stale]
    if left > 0:
        out = stored_view(session, q, now=now)
        out.status, out.retry_after_seconds = "cooldown", left
        out.message = f"Tor was asked about this {settings.darkweb_cooldown_seconds}s ago or less; try again in {left}s."
        return out
    result = (searcher or search)(indicator)
    # The cooldown runs from when Tor finished, not from when it was asked: a search can take a minute and a half,
    # which left almost none of a two-minute cooldown (found end-to-end, 2026-10-25).
    with _asked_lock:
        _asked[key] = max(_asked.get(key, now), now + dt.timedelta(milliseconds=max(0, result.duration_ms)))
    if not result.answered:
        why = result.refused or _failure_summary(result)
        out = stored_view(session, q, now=now) if latest is not None else DarkwebOutcome("unreachable")
        out.status, out.message = "unreachable", why
        return out
    row = record_search(
        session, query_text=indicator.value, query_key=key, query_type=indicator.type.value,
        node_id=node_id_for(session, indicator) if indicator.kind is Kind.OBSERVABLE else None, user_id=user_id,
        started_at=now, duration_ms=result.duration_ms, engines_asked=result.asked or len(result.engines),
        engine_report=[e.as_dict() for e in result.engines],
        hits=[{"url": h.url, "url_key": h.url_key, "host": h.host, "is_onion": h.is_onion, "title": h.title,
               "engines": h.engines, "snippet": h.snippet} for h in result.hits],
        withheld=result.withheld)
    meta, rows, _ = _present(row, hits_of(session, row.id), now)
    return DarkwebOutcome("fetched", search=meta, hits=rows, fresh=True,
                          message=f"{meta['mentions']} of {len(rows)} link{'s' if len(rows) != 1 else ''} mention it; "
                                  f"{row.engines_ok} of {row.engines_asked} engines answered.")


def refilter_stored(session: Session) -> int:
    """Delete every stored hit the CURRENT filter would drop: one the content filter withholds, or one that came
    only from an engine without a recognised result layout and does not mention the query (a menu or an ad stored
    by an earlier parser). Returns how many. Run after the filter or parser is tightened
    (`python -m banteay.cli darkweb purge`): stored hits were judged by the rules of their day."""
    queries = {s.id: s.query_text for s in session.scalars(select(DarkwebSearch)).all()}
    unsafe, unrelated = [], []
    for h in all_hits(session):
        if not (is_content_safe(h.title) and is_content_safe(link_text(h.url)) and is_content_safe(h.snippet or "")):
            unsafe.append(h.id)
        elif is_unrelated(queries.get(h.search_id, ""), h.title, h.url, h.engines, h.snippet or ""):
            unrelated.append(h.id)
    return delete_hits(session, unsafe) + delete_hits(session, unrelated, withheld=False)


def engine_health(session: Session, *, days: int = 7, now: dt.datetime | None = None) -> list[dict[str, Any]]:
    """Each engine over the stored searches of the last `days`: how often it answered, failed or timed out, how many
    links and ads it gave, how fast, and its last error. From the searches' own `engine_report`s; nothing is sent.

    A search no engine answered is never stored (ADR 0045 #2), so an engine down while every other was down too
    leaves no trace here; one down while others answered does. Inactive engines are listed with the reason."""
    now = now or dt.datetime.now(UTC)
    stats: dict[str, dict[str, Any]] = {
        name: {"name": name, "active": name not in INACTIVE, "inactive_reason": INACTIVE.get(name),
               "same_index_as": INDEX_OF.get(name), "searches": 0, "answered": 0, "with_links": 0, "errors": 0,
               "timeouts": 0, "unreadable": 0, "links": 0, "ads": 0, "latencies": [], "last_error": None,
               "last_answered_at": None}
        for name, _ in ENGINES}
    for at, report in recent_engine_reports(session, now - dt.timedelta(days=days)):
        for e in report:
            st = stats.get(str(e.get("name")))
            if st is None:
                continue
            st["searches"] += 1
            status = e.get("status")
            if status == "ok":
                st["answered"] += 1
                st["links"] += int(e.get("hits") or 0)
                st["ads"] += int(e.get("ads") or 0)
                st["with_links"] += 1 if e.get("hits") else 0
                st["unreadable"] += 0 if e.get("layout", True) else 1
                st["last_answered_at"] = st["last_answered_at"] or at
                if e.get("latency_ms") is not None:
                    st["latencies"].append(int(e["latency_ms"]))
            else:
                st["timeouts" if status == "timeout" else "errors"] += 1
                if st["last_error"] is None and e.get("error"):
                    st["last_error"] = str(e["error"])[:200]
    out = []
    for st in stats.values():
        lat = sorted(st.pop("latencies"))
        st["median_ms"] = lat[len(lat) // 2] if lat else None
        out.append(st)
    return out


def _failure_summary(result: DarkwebResult) -> str:
    errors = sorted({e.error for e in result.engines if e.error})
    detail = f" ({', '.join(errors[:3])})" if errors else ""
    return ("No dark-web engine answered" + detail + ". Is Tor running and TOR_SOCKS_URL right? "
            "Nothing was stored: this says nothing about the query.")
