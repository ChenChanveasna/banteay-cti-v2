"""Dark-web searches and the links they found (migration 017, ADR 0045). The only code that writes them.

A hit is an unverified mention, not an observation, so it lives here and not in `source_observations`.
Plain data in and out: this module never imports the Tor code (`sources/darkweb.py`), only stores what it
returned."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.orm import Session

from ..db.models import DarkwebHit, DarkwebSearch

UTC = dt.UTC
#: Searches older than this are deleted whenever a new one is stored. They are mentions, not history.
RETENTION_DAYS = 90


def record_search(session: Session, *, query_text: str, query_key: str, query_type: str, node_id: int | None,
                  user_id: int | None, started_at: dt.datetime, duration_ms: int, engines_asked: int,
                  engine_report: Sequence[Mapping[str, Any]], hits: Sequence[Mapping[str, Any]],
                  withheld: int) -> DarkwebSearch:
    """Store one search Tor answered, with its hits. `hits` items: url, url_key, host, is_onion, title,
    engines, and optionally snippet (the engine's description). Raises ValueError for a search no engine answered: that describes our setup, not the query,
    and is never stored (ADR 0003)."""
    engines_ok = sum(1 for e in engine_report if e.get("status") == "ok")
    if engines_ok == 0:
        raise ValueError("a search no engine answered is not stored")
    search = DarkwebSearch(
        query_text=query_text, query_key=query_key, query_type=query_type, node_id=node_id, searched_by=user_id,
        started_at=started_at, duration_ms=max(0, duration_ms), status="ok" if engines_ok == engines_asked else "partial",
        engines_asked=engines_asked, engines_ok=engines_ok, hit_count=len(hits), hits_withheld=max(0, withheld),
        engine_report=[dict(e) for e in engine_report])
    session.add(search)
    session.flush()
    for position, hit in enumerate(hits):
        session.add(DarkwebHit(search_id=search.id, url=hit["url"], url_key=hit["url_key"], host=hit["host"],
                               is_onion=bool(hit["is_onion"]), title=hit["title"], engines=list(hit["engines"]),
                               snippet=str(hit.get("snippet") or "")[:600],
                               position=min(position, 32_000)))
    session.flush()
    session.execute(delete(DarkwebSearch).where(DarkwebSearch.started_at < started_at - dt.timedelta(days=RETENTION_DAYS)))
    return search


def latest_search(session: Session, query_key: str) -> DarkwebSearch | None:
    """The newest stored search for this query, whoever made it."""
    return session.scalar(select(DarkwebSearch).where(DarkwebSearch.query_key == query_key)
                          .order_by(DarkwebSearch.started_at.desc(), DarkwebSearch.id.desc()).limit(1))


def hits_mentioning(session: Session, needle: str, *, org_word: str | None = None, incident: str | None = None,
                    limit: int = 300) -> list[DarkwebHit]:
    """Stored links, from ANY search, whose title, description or address contains `needle` (case-insensitively),
    or - with `org_word` and `incident` (a regex) - that name the organisation as a whole word AND use incident
    wording (stories say "DOTr", not `dotr.gov.ph`). Newest search first; a link several searches returned appears
    once. Read-only: what the page shows about a parent domain is what was already stored, nothing is sent (ADR 0052)."""
    pattern = "%" + needle.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    conditions = [DarkwebHit.title.ilike(pattern, escape="\\"), DarkwebHit.snippet.ilike(pattern, escape="\\"),
                  DarkwebHit.url.ilike(pattern, escape="\\")]
    if org_word and incident:
        text_of = DarkwebHit.title + " " + DarkwebHit.snippet
        conditions.append(and_(text_of.op("~*")(r"\m" + re.escape(org_word) + r"\M"), text_of.op("~*")(incident)))
    rows = session.scalars(
        select(DarkwebHit).join(DarkwebSearch, DarkwebSearch.id == DarkwebHit.search_id).where(or_(*conditions))
        .order_by(DarkwebSearch.started_at.desc(), DarkwebHit.position).limit(limit * 3)).all()
    seen: dict[str, DarkwebHit] = {}
    for h in rows:
        seen.setdefault(h.url_key, h)
    return list(seen.values())[:limit]


def hits_of(session: Session, search_id: int) -> list[DarkwebHit]:
    return list(session.scalars(select(DarkwebHit).where(DarkwebHit.search_id == search_id)
                                .order_by(DarkwebHit.position)).all())


def delete_hits(session: Session, hit_ids: Sequence[int], *, withheld: bool = True) -> int:
    """Remove stored hits (the content filter was tightened after they were stored). Each affected search's
    `hit_count` follows its rows and, when `withheld`, its `hits_withheld` grows by what was removed (the content
    filter dropped them; a menu link that was never a result is not "withheld"), so the panel's numbers stay true and
    the integrity check (counts match rows) keeps passing. Returns how many were removed."""
    if not hit_ids:
        return 0
    per_search = dict(session.execute(select(DarkwebHit.search_id, func.count()).where(DarkwebHit.id.in_(list(hit_ids)))
                                      .group_by(DarkwebHit.search_id)).all())
    removed = session.execute(delete(DarkwebHit).where(DarkwebHit.id.in_(list(hit_ids)))).rowcount
    for search_id, n in per_search.items():
        session.execute(update(DarkwebSearch).where(DarkwebSearch.id == search_id)
                        .values(hit_count=DarkwebSearch.hit_count - n,
                                hits_withheld=DarkwebSearch.hits_withheld + (n if withheld else 0)))
    session.flush()
    return int(removed)


def all_hits(session: Session) -> list[DarkwebHit]:
    return list(session.scalars(select(DarkwebHit)).all())


def recent_engine_reports(session: Session, since: dt.datetime) -> list[tuple[dt.datetime, list[dict[str, Any]]]]:
    """`(started_at, engine_report)` of every stored search since `since`, newest first (engine health)."""
    rows = session.execute(select(DarkwebSearch.started_at, DarkwebSearch.engine_report)
                           .where(DarkwebSearch.started_at >= since).order_by(DarkwebSearch.started_at.desc())).all()
    return [(at, list(report or [])) for at, report in rows]
