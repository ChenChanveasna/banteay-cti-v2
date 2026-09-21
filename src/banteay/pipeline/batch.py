"""Batch lookups: many indicators, one job, run in the background and resumable.

The analyst pastes a list (a firewall export, an incident's IOC list). It becomes ONE `jobs` row
with `kind='batch'` and one `job_targets` row per line - the job model was built for this, so there
is no second run-tracking shape (docs/02-schema.md). Each target is then looked up with the
ordinary `lookup()`, so a batch obeys every rule a single lookup does: database first, the Refresh
cooldown, a failed source never displaces a good answer, nothing internal leaves the building.
Every target's lookup also writes its own `lookup` job; that is what keeps the per-indicator
cooldown and the case file's "last job" working with no special case for batches.

Two phases, deliberately separate:

  create_batch()   parse, detect, de-duplicate and store every target as `pending`. Cheap and
                   immediate; nothing is sent. Free text is stored as `invalid`, a repeated
                   indicator as `duplicate` (the first occurrence is looked up once).
  run_batch()      work through the `pending` targets in order. Commits after EVERY target, so
                   progress is visible while it runs and a crash or Ctrl-C loses one target at
                   most; running it again resumes where it stopped.

Quota. VirusTotal's free tier is 4 requests a minute, so a 100-domain batch is ~25 minutes of
waiting. Before each target the batch asks which sources the lookup would call
(`planned_requests`) and whether any of them is out of quota (`peek`). If one is, it either sleeps
until the window resets (`wait_for_quota`, bounded by `max_wait_seconds`) or PAUSES: the job goes
back to `queued` with the reason and the wait, and the target stays `pending`. It never runs a
lookup that would come back with half its sources refused - that answer would be stored, and the
cooldown would then block the retry.

Concurrency. A target is claimed with `SELECT ... FOR UPDATE SKIP LOCKED` inside the transaction
that processes it, so two workers running the same batch never look up the same target, and a
worker that dies releases its claim by rolling back. The job row is locked only for the short
update at the end of each target, after the target is claimed, so no lock cycle is possible
(`cancel_batch` skips claimed targets for the same reason).
"""

from __future__ import annotations

import datetime as dt
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from ..config import secret, settings
from ..db.jsonsafe import clean_text
from ..db.models import Job, JobTarget
from ..indicators import IocType, detect
from ..repository import add_job_targets, finish_job, log_event, start_job
from ..sources import SourceAdapter
from ..validation.checks import JOB_TARGET_STATUSES
from .lookup import KeyFor, LookupResult, ensure_sources, lookup, planned_requests
from .quota import peek
from .registry import default_adapters

UTC = dt.UTC

#: Every status a batch target can have (the integrity checks own the list, so the database audit
#: and the code cannot drift apart):
#:   pending                 not looked up yet
#:   served / fetched        answered: from the database / from the sources
#:   cooldown                refresh refused, queried moments ago; the stored answer stands
#:   unsupported / not_found no source covers it / a CVE or ATT&CK id not in the graph
#:   invalid / duplicate     never looked up: free text / a repeat of an earlier line
#:   error                   the lookup failed; see the note
#:   cancelled               the batch was cancelled before this target ran
#:   done                    what a single lookup's own target uses
TARGET_STATUSES = JOB_TARGET_STATUSES
#: A job in one of these states is over; running it again does nothing.
FINISHED = frozenset({"completed", "completed_with_errors", "failed", "cancelled"})

#: lookup() status -> target status. `rate_limited` is absent on purpose: it sends the target
#: back to `pending` and pauses the batch. `error` is absent: the lookup did not store an answer.
_FROM_LOOKUP = {"served": "served", "fetched": "fetched", "cooldown": "cooldown", "unsupported": "unsupported",
                "not_found": "not_found", "keyword": "invalid"}

#: Input caps. The whole paste, and any one line (a phishing URL can be long, a line of 8 KB is
#: not an indicator). Past them the batch is refused whole, with the reason.
MAX_INPUT_BYTES = 4 * 1024 * 1024
MAX_LINE_CHARS = 8192


class BatchInputError(ValueError):
    """The input cannot become a batch (too big, too many lines, nothing in it)."""


@dataclass(frozen=True, slots=True)
class BatchCreated:
    job_id: int
    total: int
    pending: int
    duplicates: int
    invalid: int


@dataclass(frozen=True, slots=True)
class TargetOutcome:
    """One target just processed - what `on_progress` receives."""

    position: int
    raw_input: str
    status: str
    note: str
    verdict: str | None = None
    score: int | None = None


@dataclass(frozen=True, slots=True)
class BatchRunResult:
    """status: `completed` / `completed_with_errors` - no target left
               `cancelled`  - the batch was cancelled (before or during this run)
               `paused`     - a source is out of quota; run again after `retry_after_seconds`
               `stopped`    - `max_targets` reached; run again to continue
               `yielded`    - the remaining targets are claimed by another worker
    """

    job_id: int
    status: str
    processed: int
    remaining: int
    message: str = ""
    retry_after_seconds: int = 0
    outcomes: list[TargetOutcome] = field(default_factory=list)


# ----------------------------------------------------------------------- create
def parse_batch_input(text_in: str) -> list[str]:
    """One value per line. Blank lines and `#` comments are dropped; surrounding whitespace is
    stripped. Nothing else is interpreted: a line that is not an indicator is kept, and becomes an
    `invalid` target the analyst can see, rather than vanishing."""
    if len(text_in.encode("utf-8", "surrogatepass")) > MAX_INPUT_BYTES:
        raise BatchInputError(f"input is larger than {MAX_INPUT_BYTES // (1024 * 1024)} MB")
    return [line.strip() for line in text_in.splitlines() if line.strip() and not line.strip().startswith("#")]


def create_batch(
    session: Session,
    values: Iterable[str],
    *,
    refresh: bool = False,
    label: str | None = None,
    trigger: str = "manual",
    now: dt.datetime | None = None,
    max_targets: int | None = None,
) -> BatchCreated:
    """Store a batch as `queued` with one `pending` target per distinct indicator. Sends nothing.
    The caller owns the transaction (commit before `run_batch`, so other workers can see it)."""
    values = [v.strip() if isinstance(v, str) else "" for v in values]
    values = [v for v in values if v]
    cap = settings.batch_max_targets if max_targets is None else max_targets
    if not values:
        raise BatchInputError("the batch is empty: give one indicator per line")
    if len(values) > cap:
        raise BatchInputError(f"the batch has {len(values)} lines; the limit is {cap}. Split it into smaller batches.")

    rows: list[dict[str, Any]] = []
    first_line: dict[str, int] = {}
    for position, value in enumerate(values):
        if len(value) > MAX_LINE_CHARS:
            rows.append({"raw_input": value[:MAX_LINE_CHARS], "status": "invalid",
                         "note": f"line is {len(value)} characters; the limit is {MAX_LINE_CHARS}"})
            continue
        indicator = detect(value)
        if indicator.type is IocType.KEYWORD:
            rows.append({"raw_input": value, "ioc_type": indicator.type.value, "status": "invalid",
                         "note": "not an indicator (one IP, domain, URL, hash or CVE per line)"})
            continue
        if indicator.lookup_key in first_line:
            rows.append({"raw_input": value, "ioc_type": indicator.type.value, "status": "duplicate",
                         "note": f"same indicator as line {first_line[indicator.lookup_key] + 1}"})
            continue
        first_line[indicator.lookup_key] = position
        rows.append({"raw_input": value, "ioc_type": indicator.type.value, "status": "pending"})

    job = start_job(session, kind="batch", trigger=trigger, query=clean_text(label)[:200] if label else None,
                    parameters={"refresh": refresh, "targets": len(rows)}, started_at=now)
    job.status = "queued"
    add_job_targets(session, job, rows)
    counts = Counter(r["status"] for r in rows)
    log_event(session, job, level="info", message=(
        f"batch created: {len(rows)} lines, {counts['pending']} to look up, "
        f"{counts['duplicate']} duplicate, {counts['invalid']} not an indicator"))
    session.flush()
    return BatchCreated(job.id, len(rows), counts["pending"], counts["duplicate"], counts["invalid"])


# -------------------------------------------------------------------------- run
def _batch_job(session: Session, job_id: int, *, lock: bool = False) -> Job:
    job = session.get(Job, job_id, with_for_update=lock, populate_existing=True)
    if job is None or job.kind != "batch":
        raise ValueError(f"job {job_id} is not a batch")
    return job


def _claim_next(session: Session, job_id: int) -> JobTarget | None:
    return session.execute(
        select(JobTarget).where(JobTarget.job_id == job_id, JobTarget.status == "pending")
        .order_by(JobTarget.position).limit(1)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def _pending_count(session: Session, job_id: int) -> int:
    return int(session.scalar(select(func.count()).select_from(JobTarget).where(
        JobTarget.job_id == job_id, JobTarget.status == "pending")) or 0)


def _pause(session: Session, job_id: int, reason: str, wait: int, now: dt.datetime) -> None:
    job = _batch_job(session, job_id, lock=True)
    if job.status in FINISHED:   # cancelled while we waited: cancelled wins
        return
    job.status = "queued"
    job.parameters = {**job.parameters, "paused": {"reason": reason, "retry_after_seconds": wait,
                                                   "at": now.isoformat()}}
    log_event(session, job, level="warning", message=f"batch paused: {reason}")
    session.commit()


def _finish(session: Session, job_id: int) -> str:
    """Close the job if nothing is pending. Counters are recomputed from the targets, so they
    are right however many workers ran it and however often it was resumed."""
    job = _batch_job(session, job_id, lock=True)
    if job.status in FINISHED:
        session.commit()
        return job.status
    counts: dict[str, int] = {status: int(n) for status, n in session.execute(
        select(JobTarget.status, func.count()).where(JobTarget.job_id == job_id).group_by(JobTarget.status)).all()}
    if counts.get("pending"):
        session.commit()
        return job.status
    job.items_fetched = sum(n for s, n in counts.items() if s in ("served", "fetched"))
    job.errors_count = max(job.errors_count, counts.get("error", 0))
    job.parameters = {k: v for k, v in job.parameters.items() if k != "paused"} | {"counts": counts}
    finish_job(session, job)
    session.commit()
    return job.status


def run_batch(
    session: Session,
    job_id: int,
    *,
    adapters: Sequence[SourceAdapter] | None = None,
    key_for: KeyFor = secret,
    clock: Callable[[], dt.datetime] = lambda: dt.datetime.now(UTC),
    sleep: Callable[[float], None] = time.sleep,
    wait_for_quota: bool = False,
    max_wait_seconds: int = 90,
    max_targets: int | None = None,
    cooldown_seconds: int | None = None,
    timeout_seconds: float | None = None,
    nvd_adapter: Any = None,
    on_progress: Callable[[TargetOutcome], None] | None = None,
) -> BatchRunResult:
    """Look up the batch's pending targets, committing after each. Safe to call again at any
    time: it resumes, and a finished or cancelled batch is left alone.

    COMMITS the session (after every target): hand it a session with nothing else pending."""
    adapters = list(adapters if adapters is not None else default_adapters())
    job = _batch_job(session, job_id)
    if job.status in FINISHED:
        return BatchRunResult(job_id, job.status, 0, _pending_count(session, job_id), "The batch is already over.")
    refresh = bool(job.parameters.get("refresh"))
    sources = ensure_sources(session)
    job = _batch_job(session, job_id, lock=True)
    job.status = "running"
    job.parameters = {k: v for k, v in job.parameters.items() if k != "paused"}
    session.commit()

    processed, outcomes = 0, list[TargetOutcome]()

    def result(status: str, message: str = "", wait: int = 0) -> BatchRunResult:
        return BatchRunResult(job_id, status, processed, _pending_count(session, job_id), message, wait, outcomes)

    while True:
        if _batch_job(session, job_id).status == "cancelled":
            session.commit()
            return result("cancelled", "The batch was cancelled.")
        if max_targets is not None and processed >= max_targets:
            job = _batch_job(session, job_id, lock=True)
            if job.status == "running":
                job.status = "queued"
            session.commit()
            return result("stopped", f"Stopped after {processed} targets; run the batch again to continue.")

        target = _claim_next(session, job_id)
        if target is None:
            session.commit()
            if _pending_count(session, job_id):
                return result("yielded", "The remaining targets are being looked up by another worker.")
            status = _finish(session, job_id)
            return result(status, f"Looked up {processed} targets in this run.")

        now = clock()
        indicator = detect(target.raw_input)
        needed = planned_requests(session, indicator, refresh=refresh, adapters=adapters, key_for=key_for,
                                  now=now, cooldown_seconds=cooldown_seconds)
        refused = [d for d in (peek(session, sources[s], now=now) for s in needed if s in sources) if not d.allowed]
        if refused:
            wait = max(d.retry_after_seconds for d in refused)
            reason = "; ".join(d.reason for d in refused)
            session.commit()                        # release the claim; nothing was written
            if wait_for_quota and wait <= max_wait_seconds:
                sleep(wait)
                continue
            _pause(session, job_id, reason, wait, now)
            return result("paused", f"Paused: {reason}", wait)

        lookup_result: LookupResult | None = None
        failure = ""
        try:
            with session.begin_nested():            # a lookup that raises must not take the batch down
                lookup_result = lookup(session, target.raw_input, refresh=refresh, adapters=adapters, key_for=key_for,
                                       now=now, cooldown_seconds=cooldown_seconds, timeout_seconds=timeout_seconds,
                                       nvd_adapter=nvd_adapter)
        except Exception as exc:  # recorded on the target, never swallowed silently
            failure = f"{type(exc).__name__}: {str(exc).splitlines()[0][:300] if str(exc) else ''}"

        if lookup_result is not None and lookup_result.status == "rate_limited":
            wait = max(1, lookup_result.retry_after_seconds)
            session.commit()                        # the target stays pending
            if wait_for_quota and wait <= max_wait_seconds:
                sleep(wait)
                continue
            _pause(session, job_id, lookup_result.message, wait, now)
            return result("paused", f"Paused: {lookup_result.message}", wait)

        verdict = score = None
        if lookup_result is None or lookup_result.status not in _FROM_LOOKUP:
            target.status = "error"
            target.note = clean_text(failure or (lookup_result.message if lookup_result else "lookup failed"))[:1000]
        else:
            target.status = _FROM_LOOKUP[lookup_result.status]
            plan = lookup_result.plan
            partial = sorted(s for s, what in plan.items() if what == "quota")
            target.note = clean_text(lookup_result.message + (f" Not queried (quota): {', '.join(partial)}." if partial else ""))[:1000]
            if target.status == "fetched" and plan and all(what == "unsupported" for what in plan.values()):
                # e.g. 10.0.0.1: recorded, but every source declined before sending anything.
                # "fetched" would tell the analyst it was checked when nothing was asked.
                target.status = "unsupported"
                target.note = clean_text(f"not sent to any source: {indicator.outbound_block_reason or 'no source covers it'}")
            case = lookup_result.casefile
            if case is not None:
                target.node_id = case.node_id
                verdict, score = case.aggregate.verdict, case.aggregate.score
        target.ioc_type = indicator.type.value

        job = _batch_job(session, job_id, lock=True)
        job.items_fetched += int(target.status in ("served", "fetched"))   # same meaning as _finish's recount
        if target.status == "error":
            log_event(session, job, level="error", message=f"line {target.position + 1} ({target.raw_input[:80]}): {target.note[:300]}")
        session.commit()
        processed += 1
        outcome = TargetOutcome(target.position, target.raw_input, target.status, target.note, verdict, score)
        outcomes.append(outcome)
        if on_progress is not None:
            on_progress(outcome)


def cancel_batch(session: Session, job_id: int) -> int:
    """Cancel a batch: every pending target becomes `cancelled` and the job is closed. A target a
    worker is looking up at this moment finishes normally (it is skipped, not waited for), and that
    worker stops at its next step. Returns how many targets were cancelled. Caller commits."""
    job = _batch_job(session, job_id)
    if job.status in FINISHED:
        return 0
    cancelled = session.execute(  # type: ignore[attr-defined]  # an UPDATE's result has rowcount
        update(JobTarget).where(JobTarget.id.in_(
            select(JobTarget.id).where(JobTarget.job_id == job_id, JobTarget.status == "pending")
            .with_for_update(skip_locked=True).scalar_subquery()))
        .values(status="cancelled", note="the batch was cancelled")
        .execution_options(synchronize_session=False)
    ).rowcount or 0
    job = _batch_job(session, job_id, lock=True)
    log_event(session, job, level="warning", message=f"batch cancelled; {cancelled} targets not looked up")
    finish_job(session, job, status="cancelled")
    return int(cancelled)


# ----------------------------------------------------------------------- report
@dataclass(slots=True)
class BatchReport:
    job: dict[str, Any]
    counts: dict[str, int]
    verdicts: dict[str, int]
    rows: list[dict[str, Any]]

    @property
    def done(self) -> bool:
        return self.job["status"] in FINISHED

    def as_dict(self) -> dict[str, Any]:
        from ..db.jsonsafe import json_safe

        return json_safe({"job": self.job, "counts": self.counts, "verdicts": self.verdicts, "rows": self.rows})


_ROWS = text(
    """
    SELECT t.position, t.raw_input, t.status, t.note, t.ioc_type, t.node_id, n.lookup_key,
           o.verdict, o.threat_score, o.confidence, o.assessed_at
    FROM job_targets t
    LEFT JOIN nodes n ON n.id = t.node_id
    LEFT JOIN observables o ON o.node_id = t.node_id
    WHERE t.job_id = :job ORDER BY t.position
    """
)


def batch_report(session: Session, job_id: int) -> BatchReport:
    """Every line of the batch with where it stands and the verdict now on record, from the
    database only. A duplicate line shows the verdict of the line it repeats. The verdict is the
    one stored on the indicator (the latest aggregate), so it is also right for targets served
    from the database; an indicator never scored shows `unknown` with no score, never "clean"."""
    job = _batch_job(session, job_id)
    rows = [dict(r) for r in session.execute(_ROWS, {"job": job_id}).mappings()]
    by_key = {r["lookup_key"]: r for r in rows if r["lookup_key"]}
    for r in rows:
        if r["status"] == "duplicate":
            original = by_key.get(detect(r["raw_input"]).lookup_key)
            if original is not None:
                for k in ("node_id", "lookup_key", "verdict", "threat_score", "confidence", "assessed_at"):
                    r[k] = original[k]
    for r in rows:   # a second pass: the first reads originals that must not be reshaped yet
        scored = r["verdict"] not in (None, "unknown") and r["assessed_at"] is not None
        r["line"] = r.pop("position") + 1
        r["verdict"] = r["verdict"] if r["node_id"] else None
        r["score"] = r.pop("threat_score") if scored else None
        r["confidence"] = r["confidence"] if scored else None
    counts = dict(Counter(r["status"] for r in rows))
    verdicts = dict(Counter(r["verdict"] for r in rows if r["verdict"] and r["status"] != "duplicate"))
    return BatchReport(
        job={"id": job.id, "status": job.status, "label": job.query, "trigger": job.trigger,
             "refresh": bool(job.parameters.get("refresh")), "paused": job.parameters.get("paused"),
             "started_at": job.started_at, "finished_at": job.finished_at, "duration_ms": job.duration_ms,
             "errors": job.errors_count, "events": list(job.events or [])[-30:]},
        counts=counts, verdicts=verdicts, rows=rows)


def list_batches(session: Session, *, limit: int = 20) -> list[dict[str, Any]]:
    """The most recent batches with their progress, newest first."""
    return [dict(r) for r in session.execute(text(
        """
        SELECT j.id, j.status, j.query AS label, j.started_at, j.finished_at,
               count(t.id) AS total,
               count(t.id) FILTER (WHERE t.status = 'pending') AS pending,
               count(t.id) FILTER (WHERE t.status = 'error') AS errors
        FROM jobs j LEFT JOIN job_targets t ON t.job_id = j.id
        WHERE j.kind = 'batch' GROUP BY j.id ORDER BY j.started_at DESC, j.id DESC LIMIT :limit
        """), {"limit": limit}).mappings()]
