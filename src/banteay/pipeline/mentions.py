"""Open-web mentions, end to end: the admin switch, the eligibility rule, a short memory cache (ADR 0058).

The same shape as the news search (ADR 0052), for the same reasons:

  1. The query is read as an indicator and refused unless it is a keyword or a public domain (ADR 0004).
  2. The admin's switch (the `mentions` row in `sources`, Admin -> Sources) must be on.
  3. **Memory first.** Results are held for `CACHE_SECONDS` per query. Nothing is stored in the database: a post is
     someone's claim, not evidence about the indicator, and it must never reach the graph, verdict or export.
  4. `refresh` asks again, but not within `REFRESH_COOLDOWN` seconds of the last ask.

Unlike news, a search can partly answer: each place reports for itself (`providers`), and a result is held when at least one
answered. `gate()` reads the database; `ask()` sends the requests; the route calls them with the session closed in between.
"""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from ..indicators import Indicator, detect
from ..sources import mentions as source
from .lookup import ensure_sources

UTC = dt.UTC
CACHE_SECONDS = 1800
REFRESH_COOLDOWN = 60
_CACHE_MAX = 256
_cache: dict[str, tuple[dt.datetime, source.MentionsResult]] = {}
_lock = threading.Lock()

Searcher = Callable[[Indicator], source.MentionsResult]


@dataclass(slots=True)
class MentionsOutcome:
    """`status`: served | fetched | off | unsupported | error | none (cache only)."""

    status: str
    message: str = ""
    searched: str = ""
    providers: list[dict[str, Any]] = field(default_factory=list)
    items: list[dict[str, Any]] = field(default_factory=list)
    fetched_at: dt.datetime | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "message": self.message, "searched": self.searched, "providers": self.providers,
                "items": self.items, "fetched_at": self.fetched_at.isoformat() if self.fetched_at else None}


def is_enabled(session: Session) -> bool:
    row = ensure_sources(session).get(source.SLUG)
    return bool(row and row.is_enabled)


def searxng_state(session: Session) -> tuple[bool, frozenset[str]]:
    """`(on, switched_off_places)` from the `searxng` source row: its switch, and the places an admin turned off under it."""
    row = ensure_sources(session).get(source.SLUG_SEARXNG)
    if row is None:
        return True, frozenset()
    off = (row.config or {}).get("disabled_places") or []
    return bool(row.is_enabled), frozenset(str(x) for x in off)


def gate(session: Session, q: str) -> tuple[Indicator | None, MentionsOutcome | None]:
    """The indicator, or the outcome that says why there is none (off / not allowed)."""
    if not is_enabled(session):
        return None, MentionsOutcome("off", "The open-web search is switched off by an admin (Administration -> Sources).")
    indicator = detect(q)
    if (why := source.eligibility(indicator)) is not None:
        return None, MentionsOutcome("unsupported", why)
    return indicator, None


def _view(result: source.MentionsResult, status: str, at: dt.datetime) -> MentionsOutcome:
    items = [{"key": i.key, "source": i.source, "place": i.place, "title": i.title, "url": i.url, "snippet": i.snippet,
              "match": i.match, "published_at": i.published_at.isoformat() if i.published_at else None}
             for i in result.items]
    return MentionsOutcome(status, result.message, result.searched, [p.as_dict() for p in result.providers], items, at)


def cached(indicator: Indicator, *, now: dt.datetime | None = None) -> MentionsOutcome | None:
    """What is held for this query, if still fresh. Never sends anything."""
    now = now or dt.datetime.now(UTC)
    with _lock:
        hit = _cache.get(indicator.lookup_key)
    if hit is None or (now - hit[0]).total_seconds() >= CACHE_SECONDS:
        return None
    return _view(hit[1], "served", hit[0])


def ask(indicator: Indicator, *, refresh: bool = False, now: dt.datetime | None = None,
        searcher: Searcher | None = None, searxng: bool = True,
        disabled_places: frozenset[str] = frozenset()) -> MentionsOutcome:
    """The cached answer, or one round of requests. Never raises."""
    now = now or dt.datetime.now(UTC)
    with _lock:
        held = _cache.get(indicator.lookup_key)
    age = (now - held[0]).total_seconds() if held else None
    if held is not None and age is not None and age < (REFRESH_COOLDOWN if refresh else CACHE_SECONDS):
        return _view(held[1], "served", held[0])
    result = (searcher or (lambda ind: source.search(ind, searxng=searxng, disabled_places=disabled_places)))(indicator)
    if result.status == "ok":   # a failure describes our connection, not the query: never remembered (ADR 0003)
        with _lock:
            if len(_cache) >= _CACHE_MAX:
                _cache.pop(next(iter(_cache)))
            _cache[indicator.lookup_key] = (now, result)
        return _view(result, "fetched", now)
    out = _view(result, "error" if result.status == "error" else result.status, now)
    out.fetched_at = None
    return out


def clear_cache() -> None:
    with _lock:
        _cache.clear()
