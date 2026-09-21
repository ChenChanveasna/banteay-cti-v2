"""Where each on-demand relationship group stands (`relation_expansions`, migration 005).

`record_expansion` is called by `pipeline.expand()` after every attempt:

* an ANSWERED page (`ok`, or `not_found` = the source has nothing) updates the counts:
    - `cursor_used` is None (a first page, or starting over): fetched = this page, pages = 1;
    - `cursor_used` equals the stored `next_cursor` ("load more"): fetched += this page, pages += 1;
    - any other cursor is a page someone else already counted (two analysts pressed "load more" on
      the same cursor at once): the counts are left alone. The edges were written idempotently either
      way, so nothing is lost - only the double count is avoided.
* a NON-answer (`error`, `rate_limited`, `unsupported`) records only the attempt: a failed "load more"
  keeps the cursor, so retrying continues from the right place.
* `no_key` is never stored (it describes our configuration, not the data - ADR 0003).
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db.jsonsafe import clean_text

UTC = dt.UTC
ANSWERED = frozenset({"ok", "not_found"})

_FIRST_PAGE = text(
    """
    INSERT INTO relation_expansions AS x (node_id, source_id, group_name, total, fetched, pages, next_cursor,
                                          last_status, last_summary, last_attempt_at, last_success_at)
    VALUES (:node, :source, :group, :total, :n, 1, :next, CAST(:status AS observation_status_t), :summary, :now, :now)
    ON CONFLICT (node_id, source_id, group_name) DO UPDATE SET
        total = EXCLUDED.total, fetched = EXCLUDED.fetched, pages = 1, next_cursor = EXCLUDED.next_cursor,
        last_status = EXCLUDED.last_status, last_summary = EXCLUDED.last_summary,
        last_attempt_at = EXCLUDED.last_attempt_at, last_success_at = EXCLUDED.last_success_at
    """
)
_NEXT_PAGE = text(
    """
    UPDATE relation_expansions SET
        total = COALESCE(:total, total), fetched = fetched + :n, pages = pages + 1, next_cursor = :next,
        last_status = CAST(:status AS observation_status_t), last_summary = :summary,
        last_attempt_at = :now, last_success_at = :now
    WHERE node_id = :node AND source_id = :source AND group_name = :group AND next_cursor = :used
    """
)
_ATTEMPT_ONLY = text(
    """
    INSERT INTO relation_expansions AS x (node_id, source_id, group_name, last_status, last_summary, last_attempt_at)
    VALUES (:node, :source, :group, CAST(:status AS observation_status_t), :summary, :now)
    ON CONFLICT (node_id, source_id, group_name) DO UPDATE SET
        last_status = EXCLUDED.last_status, last_summary = EXCLUDED.last_summary, last_attempt_at = EXCLUDED.last_attempt_at
    """
)


def record_expansion(session: Session, *, node_id: int, source_id: int, group: str, status: str,
                     total: int | None, fetched: int, next_cursor: str | None, summary: str,
                     cursor_used: str | None, now: dt.datetime | None = None) -> bool:
    """Record one attempt (see the module docstring). Returns True when the counts moved."""
    if status == "no_key":
        return False
    params: dict[str, Any] = {"node": node_id, "source": source_id, "group": group, "status": status,
                              "summary": clean_text(summary)[:500], "now": now or dt.datetime.now(UTC),
                              "total": total, "n": max(0, int(fetched)), "next": next_cursor or None,
                              "used": cursor_used}
    if status not in ANSWERED:
        session.execute(_ATTEMPT_ONLY, params)
        return False
    if status == "not_found":
        params.update(total=0, n=0, next=None)
    if cursor_used is None:
        session.execute(_FIRST_PAGE, params)
        return True
    moved = session.execute(_NEXT_PAGE, params).rowcount  # type: ignore[attr-defined]
    if not moved:   # already counted by someone else: note the attempt, leave the counts
        session.execute(_ATTEMPT_ONLY, params)
    return bool(moved)


def expansion_rows(session: Session, node_id: int) -> list[dict[str, Any]]:
    """Every group ever expanded for this node, by source slug and group."""
    return [dict(r) for r in session.execute(text(
        """
        SELECT s.slug AS source, x.group_name AS "group", x.total, x.fetched, x.pages, x.next_cursor,
               x.last_status, x.last_summary, x.last_attempt_at, x.last_success_at
        FROM relation_expansions x JOIN sources s ON s.id = x.source_id
        WHERE x.node_id = :n ORDER BY s.slug, x.group_name
        """), {"n": node_id}).mappings()]


def stored_cursor(session: Session, *, node_id: int, source_id: int, group: str) -> tuple[bool, str | None]:
    """`(ever_fetched, next_cursor)` for "load more"."""
    row = session.execute(text(
        "SELECT next_cursor, last_success_at FROM relation_expansions "
        "WHERE node_id = :n AND source_id = :s AND group_name = :g"), {"n": node_id, "s": source_id, "g": group}).first()
    return (row is not None and row[1] is not None), (row[0] if row else None)
