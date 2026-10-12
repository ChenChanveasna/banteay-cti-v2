"""Job lifecycle - one model for lookups, batches, feeds and schedules.

The previous build had four different run-tracking shapes for what is one
concept, which is why every result-facing feature had to be built three or
four times. `jobs.kind` discriminates; everything else is shared.
"""

from __future__ import annotations

import datetime as dt
import time
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db.jsonsafe import clean_text, json_safe
from ..db.models import Job, JobTarget

UTC = dt.UTC

VALID_KINDS = frozenset({"lookup", "batch", "feed", "scheduled", "hunt"})

#: `jobs.events` is one JSONB value that is rewritten whole. Unbounded, a feed
#: with thousands of items grew it without limit.
MAX_JOB_EVENTS = 1000


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def start_job(session: Session, *, kind: str, trigger: str = "manual",
              query: str | None = None, source_id: int | None = None,
              parameters: dict[str, Any] | None = None,
              started_at: dt.datetime | None = None) -> Job:
    """`started_at` lets the pipeline stamp the job with ITS clock. The Refresh cooldown compares
    `now` with `jobs.started_at`; if only one of them were injectable, a simulated time could
    never be tested (or replayed) consistently."""
    if kind not in VALID_KINDS:
        raise ValueError(f"unknown job kind {kind!r}; expected one of {sorted(VALID_KINDS)}")
    job = Job(kind=kind, trigger=trigger,
              query=clean_text(query) if query is not None else None, source_id=source_id,
              parameters=json_safe(parameters or {}), status="running", events=[],
              started_at=started_at or _now())
    session.add(job)
    session.flush()
    # Stash a monotonic start so duration is measured, not inferred from
    # wall-clock timestamps that can move under NTP.
    job.__dict__["_perf_start"] = time.perf_counter()
    return job


def add_job_target(session: Session, job: Job, *, raw_input: str, position: int | None = None,
                   node_id: int | None = None, ioc_type: str | None = None,
                   status: str = "pending", note: str = "") -> JobTarget:
    if position is None:
        # Ask the database, not `len(job.targets)`: that list is loaded once and
        # never refreshed by this function, so a second call with the default
        # argument got position 0 again and violated uq_job_target.
        position = session.scalar(
            select(func.coalesce(func.max(JobTarget.position) + 1, 0)).where(
                JobTarget.job_id == job.id
            )
        )
    target = JobTarget(
        job_id=job.id, position=position,
        raw_input=clean_text(raw_input), node_id=node_id, ioc_type=ioc_type,
        status=status, note=clean_text(note),
    )
    session.add(target)
    session.flush()
    return target


def add_job_targets(session: Session, job: Job, rows: list[dict[str, Any]]) -> list[JobTarget]:
    """Many targets in one flush, positions 0..n-1 in the order given (a batch of 1000 would
    otherwise be 1000 round trips). Each row: `raw_input`, and optionally `ioc_type`,
    `status`, `note`, `node_id`. Only for a job that has no targets yet."""
    targets = [
        JobTarget(job_id=job.id, position=i, raw_input=clean_text(row["raw_input"]),
                  node_id=row.get("node_id"), ioc_type=row.get("ioc_type"),
                  status=row.get("status", "pending"), note=clean_text(row.get("note", "")))
        for i, row in enumerate(rows)
    ]
    session.add_all(targets)
    session.flush()
    return targets


def log_event(session: Session, job: Job, *, level: str, message: str,
              source: str | None = None, detail: dict[str, Any] | None = None) -> None:
    """Append one structured event.

    Structured, not a joined string: the previous build's 8 kB text blob
    could only be grepped by a human, never filtered or counted. Reassigning
    the whole list is required for SQLAlchemy to notice a JSONB change -
    mutating it in place is a silent no-op.
    """
    if level == "error":
        job.errors_count += 1
    events = job.events or []
    if len(events) >= MAX_JOB_EVENTS:
        if len(events) == MAX_JOB_EVENTS:
            job.events = [*events, {"at": _now().isoformat(), "level": "warning",
                                    "message": f"event log capped at {MAX_JOB_EVENTS}; later events dropped "
                                               "(errors are still counted in errors_count)"}]
        return
    event = {"at": _now().isoformat(), "level": level, "message": clean_text(message)[:1000]}
    if source:
        event["source"] = source
    if detail:
        event["detail"] = json_safe(detail)
    # Reassign, don't append: SQLAlchemy does not see an in-place JSONB change.
    # No flush here - flushing after every event rewrote the whole growing
    # column each time (1500 events = 3 s, measured). The job is flushed by
    # `finish_job`/`fail_job` or by the caller's own commit.
    job.events = [*events, event]


def finish_job(session: Session, job: Job, *, status: str | None = None) -> Job:
    """Close a job out, deriving its final status from its own counters."""
    if status is None:
        status = "completed_with_errors" if job.errors_count else "completed"
    job.status = status
    job.finished_at = _now()
    started = job.__dict__.get("_perf_start")
    job.duration_ms = (
        int((time.perf_counter() - started) * 1000)
        if started is not None
        else int((job.finished_at - job.started_at).total_seconds() * 1000)
    )
    session.flush()
    return job


def fail_job(session: Session, job: Job, exc: BaseException) -> Job:
    log_event(session, job, level="error", message=f"{type(exc).__name__}: {exc}")
    return finish_job(session, job, status="failed")
