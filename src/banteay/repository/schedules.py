"""Scheduled searches and what their runs found (migration 009, ADR 0022).

The schedule rows and the run hits are written here and nowhere else. A run itself is a `jobs` row
(kind 'scheduled', parameters.schedule_id), written through `repository.jobs` like every job.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from ..db.models import ScheduledRunHit, ScheduledSearch

MIN_EVERY_SECONDS = 3600          # the CHECK in 009: at most 24 runs a day per schedule
MAX_EVERY_SECONDS = 30 * 86400


class ScheduleError(ValueError):
    """A schedule that cannot be stored as asked; the message is for the person asking."""


def _check(name: str | None, query: str | None, every_seconds: int | None) -> None:
    if name is not None and not 1 <= len(name.strip()) <= 200:
        raise ScheduleError("The name must be 1 to 200 characters.")
    if query is not None and not 1 <= len(query.strip()) <= 4096:
        raise ScheduleError("The query must be 1 to 4096 characters.")
    if every_seconds is not None and not MIN_EVERY_SECONDS <= every_seconds <= MAX_EVERY_SECONDS:
        raise ScheduleError("A schedule runs at most every hour and at least every 30 days.")


def create_schedule(session: Session, *, name: str, query: str, every_seconds: int, refresh: bool = True,
                    created_by: int | None = None, now: dt.datetime | None = None,
                    notify: bool = False) -> ScheduledSearch:
    """A new schedule, due at once (`now`), so its first run records the baseline."""
    _check(name, query, every_seconds)
    row = ScheduledSearch(name=name.strip(), query=query.strip(), every_seconds=every_seconds, refresh=refresh,
                          is_active=True, created_by=created_by, notify=notify)
    if now is not None:
        row.next_run_at = now
    session.add(row)
    session.flush()
    return row


def update_schedule(session: Session, row: ScheduledSearch, *, name: str | None = None,
                    every_seconds: int | None = None, refresh: bool | None = None,
                    is_active: bool | None = None, notify: bool | None = None,
                    now: dt.datetime | None = None) -> list[str]:
    """Change what was given; returns the names of the fields that changed. The query cannot change:
    a different query would make the next diff meaningless (make a new schedule instead)."""
    _check(name, None, every_seconds)
    changed = []
    for field, value in (("name", name.strip() if name is not None else None), ("every_seconds", every_seconds),
                         ("refresh", refresh), ("is_active", is_active), ("notify", notify)):
        if value is not None and getattr(row, field) != value:
            setattr(row, field, value)
            changed.append(field)
    if changed:
        row.updated_at = now or dt.datetime.now(dt.UTC)
    session.flush()
    return changed


def delete_schedule(session: Session, row: ScheduledSearch) -> None:
    """The schedule and its runs (their hits go with them, ON DELETE CASCADE)."""
    session.execute(text("DELETE FROM jobs WHERE kind = 'scheduled' AND (parameters ->> 'schedule_id')::bigint = :s"),
                    {"s": row.id})
    session.delete(row)
    session.flush()


def get_schedule(session: Session, schedule_id: int) -> ScheduledSearch | None:
    return session.get(ScheduledSearch, schedule_id)


def list_schedules(session: Session) -> list[dict[str, Any]]:
    """Every schedule with its last run's outcome, newest first."""
    rows = session.execute(text(
        """
        SELECT s.id, s.name, s.query, s.every_seconds, s.refresh, s.is_active, s.notify, s.created_at, s.next_run_at,
               u.username AS created_by,
               (SELECT count(*) FROM jobs j WHERE j.kind = 'scheduled'
                  AND (j.parameters ->> 'schedule_id')::bigint = s.id) AS run_count,
               last.id AS last_job_id, last.status::text AS last_status, last.started_at AS last_run_at,
               last.parameters -> 'summary' AS last_summary
        FROM scheduled_searches s
        LEFT JOIN users u ON u.id = s.created_by
        LEFT JOIN LATERAL (
            SELECT j.id, j.status, j.started_at, j.parameters FROM jobs j
            WHERE j.kind = 'scheduled' AND (j.parameters ->> 'schedule_id')::bigint = s.id
            ORDER BY j.started_at DESC, j.id DESC LIMIT 1) last ON true
        ORDER BY s.created_at DESC, s.id DESC
        """)).mappings().all()
    return [dict(r) for r in rows]


def schedule_runs(session: Session, schedule_id: int, *, limit: int = 50) -> list[dict[str, Any]]:
    rows = session.execute(text(
        """
        SELECT id, status::text AS status, trigger, started_at, finished_at, duration_ms,
               parameters -> 'summary' AS summary, parameters -> 'alert' AS alert
        FROM jobs WHERE kind = 'scheduled' AND (parameters ->> 'schedule_id')::bigint = :s
        ORDER BY started_at DESC, id DESC LIMIT :n
        """), {"s": schedule_id, "n": limit}).mappings().all()
    return [dict(r) for r in rows]


def previous_run(session: Session, schedule_id: int, *, before_job_id: int) -> int | None:
    """The last COMPLETED run before this one: what a new run is diffed against. A failed run found
    nothing, so it is skipped (otherwise everything would look new after a failure)."""
    return session.execute(text(
        """
        SELECT id FROM jobs WHERE kind = 'scheduled' AND (parameters ->> 'schedule_id')::bigint = :s
          AND id <> :j AND status IN ('completed', 'completed_with_errors')
        ORDER BY started_at DESC, id DESC LIMIT 1
        """), {"s": schedule_id, "j": before_job_id}).scalar()


def run_hits(session: Session, job_id: int) -> list[ScheduledRunHit]:
    return list(session.scalars(select(ScheduledRunHit).where(ScheduledRunHit.job_id == job_id)
                                .order_by(ScheduledRunHit.is_new.desc(), ScheduledRunHit.kind, ScheduledRunHit.label)))


def save_hits(session: Session, job_id: int, hits: list[dict[str, Any]]) -> None:
    """Replace a run's hits (each: kind, ref_id, label, detail, is_new)."""
    session.execute(delete(ScheduledRunHit).where(ScheduledRunHit.job_id == job_id))
    session.add_all(ScheduledRunHit(job_id=job_id, kind=h["kind"], ref_id=h["ref_id"], label=h["label"][:1000],
                                    detail=h.get("detail", {}), is_new=h.get("is_new", False)) for h in hits)
    session.flush()


def due_schedules(session: Session, *, now: dt.datetime, limit: int = 20) -> list[ScheduledSearch]:
    return list(session.scalars(select(ScheduledSearch)
                                .where(ScheduledSearch.is_active.is_(True), ScheduledSearch.next_run_at <= now)
                                .order_by(ScheduledSearch.next_run_at).limit(limit)))
