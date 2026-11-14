"""News search, end to end: the admin switch, the eligibility rule, a short memory cache (ADR 0052).

  1. The query is read as an indicator (`detect`) and refused unless it is a keyword or a public domain
     (`sources.news.eligibility`, ADR 0004).
  2. The admin's switch (the `news` row in `sources`, Admin -> Sources) must be on.
  3. **Memory first.** Headlines are held for `CACHE_SECONDS` per query, so a page reload, or a second analyst
     looking at the same thing, does not ask Google again. Nothing is stored in the database: a headline is a
     publisher's claim, not evidence about the indicator, and it must never reach the graph, verdict or export.
  4. `refresh` asks again, but not within `REFRESH_COOLDOWN` seconds of the last ask.

`gate()` reads the database (the switch); `ask()` sends the request. The route calls them one after the other
with the session closed in between (ADR 0002 spirit).
"""

from __future__ import annotations

import datetime as dt
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from ..indicators import Indicator, IocType, detect
from ..sources import news as source
from ..sources.darkweb import match_kind
from .lookup import ensure_sources

UTC = dt.UTC
CACHE_SECONDS = 1800
REFRESH_COOLDOWN = 60
_CACHE_MAX = 256
_cache: dict[str, tuple[dt.datetime, source.NewsResult]] = {}
_lock = threading.Lock()

Searcher = Callable[[Indicator], source.NewsResult]


@dataclass(slots=True)
class NewsOutcome:
    """`status`: served | fetched | off | unsupported | error | none (cache only)."""

    status: str
    message: str = ""
    searched: str = ""
    items: list[dict[str, Any]] = field(default_factory=list)
    fetched_at: dt.datetime | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "message": self.message, "searched": self.searched, "items": self.items,
                "fetched_at": self.fetched_at.isoformat() if self.fetched_at else None}


def is_enabled(session: Session) -> bool:
    row = ensure_sources(session).get(source.SLUG)
    return bool(row and row.is_enabled)


def gate(session: Session, q: str) -> tuple[Indicator | None, NewsOutcome | None]:
    """The indicator, or the outcome that says why there is none (off / not allowed)."""
    if not is_enabled(session):
        return None, NewsOutcome("off", "The news search is switched off by an admin (Administration -> Sources).")
    indicator = detect(q)
    if (why := source.eligibility(indicator)) is not None:
        return None, NewsOutcome("unsupported", why)
    return indicator, None


def _match(indicator: Indicator, title: str) -> str:
    """Does the headline mention what was searched? `exact` / `partial` / `none` for a keyword (the same whole-word, specific-words
    rule as the dark web, ADR 0049): Google News matches on any word, so "SEC Transfers Green Equity Label Accreditation to PSE" is
    returned for "Philippine SEC Databreach". A domain is searched as its organisation plus incident words, which a headline need not
    quote, so it is `listed`: not judged here."""
    if indicator.type is IocType.KEYWORD:
        return match_kind(indicator.value, "keyword", title, "")
    return "listed"


def _view(result: source.NewsResult, status: str, at: dt.datetime, indicator: Indicator) -> NewsOutcome:
    items = [{"key": i.key, "title": i.title, "publisher": i.publisher, "url": i.url, "match": _match(indicator, i.title),
              "published_at": i.published_at.isoformat() if i.published_at else None} for i in result.items]
    return NewsOutcome(status, result.message, result.searched, items, at)


def cached(indicator: Indicator, *, now: dt.datetime | None = None) -> NewsOutcome | None:
    """What is held for this query, if still fresh. Never sends anything."""
    now = now or dt.datetime.now(UTC)
    with _lock:
        hit = _cache.get(indicator.lookup_key)
    if hit is None or (now - hit[0]).total_seconds() >= CACHE_SECONDS:
        return None
    return _view(hit[1], "served", hit[0], indicator)


def ask(indicator: Indicator, *, refresh: bool = False, now: dt.datetime | None = None,
        searcher: Searcher | None = None) -> NewsOutcome:
    """The cached answer, or one request to the news search. Never raises."""
    now = now or dt.datetime.now(UTC)
    with _lock:
        held = _cache.get(indicator.lookup_key)
    age = (now - held[0]).total_seconds() if held else None
    if held is not None and age is not None and age < (REFRESH_COOLDOWN if refresh else CACHE_SECONDS):
        return _view(held[1], "served", held[0], indicator)
    result = (searcher or source.search)(indicator)
    if result.status == "ok":   # a failure describes our connection, not the query: never remembered (ADR 0003)
        with _lock:
            if len(_cache) >= _CACHE_MAX:
                _cache.pop(next(iter(_cache)))
            _cache[indicator.lookup_key] = (now, result)
        return _view(result, "fetched", now, indicator)
    return NewsOutcome("error" if result.status == "error" else result.status, result.message, result.searched)


def clear_cache() -> None:
    with _lock:
        _cache.clear()
