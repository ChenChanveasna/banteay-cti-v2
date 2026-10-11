"""Scheduled feed collection: run each feed again once its interval has passed.

Feeds are useful only while they are current: the case file's "reported in" list and the report
browser show whatever the last run stored. Before this, a feed ran only when an admin clicked Run.

How it decides (ADR 0018):

* **Interval per feed, in code.** `spec.config["every_seconds"]`: RSS hourly, KEV every six hours,
  NVD 0 = not scheduled (its window is thousands of CVEs a day; CVEs are fetched on demand). One
  number per feed; an admin can switch a feed off (`sources.is_enabled`), not retime it.
* **Due = the last run of any kind started at least one interval ago.** Measured from the last
  *attempt*, manual or scheduled, successful or not - the Refresh-cooldown rule - so a failing feed is
  retried once per interval, never once per tick. No new column: `jobs` already records every run and
  `idx_jobs_source (source_id, started_at DESC)` makes "last run of this feed" one index probe.
* **One scheduler at a time.** A tick takes a Postgres advisory lock on its own connection and skips
  if another process holds it, so two servers (or `serve` plus a cron `feed run-due`) never collect the
  same feed twice. The lock is session-level and explicitly released; a dead process's connection
  closes and releases it.
* **A crash still leaves a record.** `run_feed` does not raise for network or parse problems (the
  adapter turns those into a failed job). If something else raises - a database error - the work is
  rolled back and a `failed` job is written in its place; without it the feed would look never-run
  and be retried every tick.

Feeds run one after another on the scheduler's thread with one session (ADR 0002: sessions never
cross threads). Thirteen feeds take about a minute; the next tick waits for the previous one.
"""

from __future__ import annotations

import datetime as dt
import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import secret
from ..db.session import get_session
from ..repository import finish_job, log_event, start_job
from ..repository.sources import source_map
from ..sources import FeedAdapter
from .feeds import FeedRunResult, FeedStats, KeyFor, ensure_source, run_feed

log = logging.getLogger(__name__)
UTC = dt.UTC

DEFAULT_EVERY_SECONDS = 3600
#: Advisory-lock key for "a scheduler tick is running".
#: Must differ from repository.graph.GRAPH_WRITE_LOCK (…5901): the tick holds this lock while run_feed
#: takes that one, and sharing the number deadlocked the first test run.
SCHEDULER_LOCK = 0x42414E5445415902
Clock = Callable[[], dt.datetime]


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class FeedSchedule:
    slug: str
    name: str
    every_seconds: int                   # 0: manual only, never due
    enabled: bool
    last_started_at: dt.datetime | None
    last_status: str | None
    last_trigger: str | None
    next_due_at: dt.datetime | None      # None: never run, due now
    due: bool


def every_seconds(adapter: FeedAdapter) -> int:
    value = adapter.spec.config.get("every_seconds", DEFAULT_EVERY_SECONDS)
    if not isinstance(value, int | float) or isinstance(value, bool):
        return DEFAULT_EVERY_SECONDS
    return 0 if value <= 0 else max(60, int(value))


def feed_schedule(session: Session, adapters: Mapping[str, FeedAdapter], *, now: dt.datetime | None = None) -> list[FeedSchedule]:
    """Every feed, when it last ran, and whether it is due - most overdue first."""
    now = now or _now()
    rows = source_map(session)
    out = []
    for slug, adapter in adapters.items():
        source = rows.get(slug)
        last = None
        if source is not None:
            last = session.execute(text(
                "SELECT started_at, status::text AS status, trigger FROM jobs "
                "WHERE kind = 'feed' AND source_id = :s ORDER BY started_at DESC LIMIT 1"), {"s": source.id}).mappings().first()
        every = every_seconds(adapter)
        enabled = source.is_enabled if source is not None else True
        next_due = last["started_at"] + dt.timedelta(seconds=every) if last and every else None
        out.append(FeedSchedule(
            slug=slug, name=adapter.spec.name, every_seconds=every, enabled=enabled,
            last_started_at=last["started_at"] if last else None, last_status=last["status"] if last else None,
            last_trigger=last["trigger"] if last else None, next_due_at=next_due,
            due=enabled and every > 0 and (next_due is None or next_due <= now)))
    epoch = dt.datetime.min.replace(tzinfo=UTC)
    return sorted(out, key=lambda f: (not f.due, f.next_due_at or epoch, f.slug))


def run_due_feeds(session: Session, adapters: Mapping[str, FeedAdapter], *, key_for: KeyFor = secret,
                  clock: Clock = _now) -> list[FeedRunResult] | None:
    """One scheduler tick: run every due feed, committing after each. Returns what ran, or None when
    another scheduler holds the lock (nothing was done)."""
    engine = session.get_bind().engine
    with engine.connect() as lock_conn:
        if not lock_conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": SCHEDULER_LOCK}):
            return None
        try:
            lock_conn.commit()       # end the implicit transaction; the session-level lock stays
            results = []
            for entry in feed_schedule(session, adapters, now=clock()):
                if entry.due:
                    results.append(_run_one(session, adapters[entry.slug], key_for=key_for, now=clock()))
            return results
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": SCHEDULER_LOCK})
            lock_conn.commit()


def _run_one(session: Session, adapter: FeedAdapter, *, key_for: KeyFor, now: dt.datetime) -> FeedRunResult:
    try:
        result = run_feed(session, adapter, key_for=key_for, now=now, trigger="schedule")
        session.commit()
        return result
    except Exception as exc:
        session.rollback()
        log.exception("scheduled run of %s failed", adapter.spec.slug)
        source = ensure_source(session, adapter.spec)
        job = start_job(session, kind="feed", trigger="schedule", source_id=source.id,
                        parameters={"source": adapter.spec.slug}, started_at=now)
        log_event(session, job, level="error", source=adapter.spec.slug,
                  message=f"{adapter.spec.name}: the scheduled run crashed ({type(exc).__name__}); nothing was stored.")
        finish_job(session, job, status="failed")
        session.commit()
        return FeedRunResult("failed", job.id, adapter.spec.slug,
                             FeedStats(errors=1, messages=[f"{type(exc).__name__}: {str(exc)[:200]}"]))


class FeedScheduler:
    """A daemon thread that runs a tick every `tick_seconds`, the first one at start: due feeds, then
    due scheduled searches (ADR 0022). Used by `banteay serve`; `banteay feed run-due` runs a single
    feed tick instead (for cron)."""

    def __init__(self, adapters: Callable[[], Mapping[str, FeedAdapter]], *, tick_seconds: float = 60,
                 session_factory: Callable[[], Session] = get_session, key_for: KeyFor = secret,
                 clock: Clock = _now) -> None:
        self._adapters, self._tick, self._factory = adapters, tick_seconds, session_factory
        self._key_for, self._clock = key_for, clock
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_alert_error = ""

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="feed-scheduler", daemon=True)
        self._thread.start()

    def stop(self, timeout: float | None = None) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def _discover_chats(self, session: Session) -> None:
        from .alerts import TOKEN_KEY, discover_chats

        if not self._key_for(TOKEN_KEY):
            return                       # alerts not configured: no request, no log line
        try:
            found = discover_chats(session, key_for=self._key_for, now=self._clock())
            session.commit()
        except Exception:
            session.rollback()
            log.exception("telegram chat discovery failed")
            return
        for change in found.changes:
            log.info("telegram: %s", change)
        if found.error and found.error != self._last_alert_error:
            log.warning("telegram chat discovery: %s", found.error)     # once per distinct problem
        self._last_alert_error = found.error

    def _loop(self) -> None:
        while not self._stop.is_set():
            session = self._factory()
            try:
                ran = run_due_feeds(session, self._adapters(), key_for=self._key_for, clock=self._clock)
                for r in ran or ():
                    log.info("scheduled feed %s: %s", r.source, r.status)
                # the Telegram groups the alert bot is in (ADR 0028): every tick, because Telegram keeps
                # a "bot was added" update for 24 hours only
                self._discover_chats(session)
                # then the analysts' scheduled searches (ADR 0022), under their own lock
                from .scheduled import run_due_schedules

                for job in run_due_schedules(session, key_for=self._key_for, clock=self._clock) or ():
                    log.info("scheduled search job %s: %s", job.id, job.status)
            except Exception:
                log.exception("scheduler tick failed; retrying next tick")
                session.rollback()
            finally:
                session.close()
            self._stop.wait(self._tick)
