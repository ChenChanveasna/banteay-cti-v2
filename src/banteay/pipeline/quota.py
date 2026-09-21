"""Quota reservation: spend a request from the local budget BEFORE making it.

VirusTotal's free tier is 4 requests/minute and 500/day; a 50-row batch silently
exhausts it. The provider rate-limits us with a 429 after the fact - by which time the
request is spent and the analyst has a half-empty answer. This reserves against
`source_quota_usage` first, so the pipeline can say "quota reached, retry in 41 s"
without sending anything.

Three properties matter:

* **Atomic.** One `INSERT ... ON CONFLICT DO UPDATE ... WHERE count < limit` per window,
  so two lookups racing for the last slot cannot both get it.
* **Autonomous.** Reservations commit in their OWN transaction. The requests are really
  spent whatever happens to the lookup afterwards; a rollback of the lookup must not hand
  the quota back. (In tests the session is bound to a connection, so "own transaction"
  degrades to "same one" and the fixture's rollback still isolates each test.)
* **Both windows or neither.** If the minute slot is granted and the day is exhausted, the
  minute slot is refunded.

A limit of 0 (or None) means "no limit configured for that window".
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db.models import Source

UTC = dt.UTC

_RESERVE = text(
    """
    INSERT INTO source_quota_usage (source_id, window_kind, window_start, request_count)
    VALUES (:source_id, :kind, :start, 1)
    ON CONFLICT (source_id, window_kind, window_start)
    DO UPDATE SET request_count = source_quota_usage.request_count + 1
        WHERE source_quota_usage.request_count < :limit
    RETURNING request_count
    """
)
_REFUND = text(
    """
    UPDATE source_quota_usage SET request_count = GREATEST(request_count - 1, 0)
    WHERE source_id = :source_id AND window_kind = :kind AND window_start = :start
    """
)
_RAISE_TO = text(
    """
    INSERT INTO source_quota_usage (source_id, window_kind, window_start, request_count)
    VALUES (:source_id, 'day', :start, :used)
    ON CONFLICT (source_id, window_kind, window_start)
    DO UPDATE SET request_count = GREATEST(source_quota_usage.request_count, :used)
    """
)


@dataclass(frozen=True, slots=True)
class QuotaDecision:
    allowed: bool
    reason: str = ""
    #: Seconds until the exhausted window resets (0 when allowed).
    retry_after_seconds: int = 0


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _windows(source: Source, now: dt.datetime) -> list[tuple[str, dt.datetime, int, dt.datetime]]:
    """`(kind, window_start, limit, window_end)` for each window that has a limit."""
    out: list[tuple[str, dt.datetime, int, dt.datetime]] = []
    if source.rate_limit_per_min and source.rate_limit_per_min > 0:
        start = now.replace(second=0, microsecond=0)
        out.append(("minute", start, int(source.rate_limit_per_min), start + dt.timedelta(minutes=1)))
    if source.rate_limit_per_day and source.rate_limit_per_day > 0:
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        out.append(("day", start, int(source.rate_limit_per_day), start + dt.timedelta(days=1)))
    return out


@contextmanager
def _autonomous(session: Session) -> Iterator[Session]:
    """A second session on the same bind that commits on its own (see module docstring)."""
    with Session(bind=session.get_bind(), expire_on_commit=False) as own:
        yield own
        own.commit()


def reserve(session: Session, source: Source, *, now: dt.datetime | None = None) -> QuotaDecision:
    """Take one request from `source`'s budget, or say when to try again."""
    now = now or _now()
    windows = _windows(source, now)
    if not windows:
        return QuotaDecision(True)
    taken: list[tuple[str, dt.datetime]] = []
    with _autonomous(session) as own:
        for kind, start, limit, end in windows:
            granted = own.execute(_RESERVE, {"source_id": source.id, "kind": kind, "start": start,
                                             "limit": limit}).first()
            if granted is None:
                for done_kind, done_start in taken:  # both windows or neither
                    own.execute(_REFUND, {"source_id": source.id, "kind": done_kind, "start": done_start})
                wait = max(1, int((end - now).total_seconds()))
                return QuotaDecision(
                    False, f"{source.name} {kind} quota used up ({limit} per {kind}); resets in {wait}s.", wait)
            taken.append((kind, start))
    return QuotaDecision(True)


def peek(session: Session, source: Source, *, now: dt.datetime | None = None) -> QuotaDecision:
    """Would `reserve` refuse right now? Reads only; takes nothing.

    A batch asks this before it starts a target, so it can wait for (or pause at) an exhausted
    window instead of running a lookup that would come back with half its sources missing. It
    is advisory: `reserve` stays the atomic authority, and a race between the two only means one
    lookup gets the ordinary `rate_limited` answer from that source."""
    now = now or _now()
    for kind, start, limit, end in _windows(source, now):
        used = session.execute(
            text("SELECT request_count FROM source_quota_usage "
                 "WHERE source_id = :s AND window_kind = :k AND window_start = :w"),
            {"s": source.id, "k": kind, "w": start},
        ).scalar()
        if int(used or 0) >= limit:
            wait = max(1, int((end - now).total_seconds()))
            return QuotaDecision(False, f"{source.name} {kind} quota used up ({limit} per {kind}); resets in {wait}s.", wait)
    return QuotaDecision(True)


def usage(session: Session, source: Source, *, now: dt.datetime | None = None) -> dict[str, dict[str, int]]:
    """`{"minute": {"used": 2, "limit": 4}, "day": {...}}` for the windows that have a limit."""
    now = now or _now()
    out: dict[str, dict[str, int]] = {}
    for kind, start, limit, _ in _windows(source, now):
        used = session.execute(
            text("SELECT request_count FROM source_quota_usage "
                 "WHERE source_id = :s AND window_kind = :k AND window_start = :w"),
            {"s": source.id, "k": kind, "w": start},
        ).scalar()
        out[kind] = {"used": int(used or 0), "limit": limit}
    return out


def note_reported_remaining(session: Session, source: Source, *, limit: int, remaining: int,
                            now: dt.datetime | None = None) -> None:
    """Trust the provider's own count when it is higher than ours.

    AbuseIPDB reports `x-ratelimit-remaining` on every answer. Other clients (a browser tab,
    another script) spend the same daily budget, so our local count can only be a lower
    bound; the provider's number raises it, never lowers it."""
    if limit <= 0 or not 0 <= remaining <= limit:
        return
    now = now or _now()
    with _autonomous(session) as own:
        own.execute(_RAISE_TO, {"source_id": source.id, "used": limit - remaining,
                                "start": now.replace(hour=0, minute=0, second=0, microsecond=0)})


def refund(session: Session, source: Source, *, now: dt.datetime | None = None) -> None:
    """Give back one reserved request that turned out not to be sent (`now` must be the value
    passed to `reserve`, so the same windows are refunded)."""
    now = now or _now()
    with _autonomous(session) as own:
        for kind, start, _limit, _end in _windows(source, now):
            own.execute(_REFUND, {"source_id": source.id, "kind": kind, "start": start})
