"""The feed scheduler (ADR 0018): what runs, when, and what it leaves behind."""

from __future__ import annotations

import datetime as dt
import threading

import pytest
from pipeline_helpers import FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from banteay.pipeline import (
    FeedScheduler,
    default_feed_adapters,
    feed_schedule,
    run_due_feeds,
    run_feed,
)
from banteay.pipeline.schedule import SCHEDULER_LOCK
from banteay.repository.sources import source_map

pytestmark = [pytest.mark.db, pytest.mark.integrity]
HOUR = 3600


class Clock:
    def __init__(self) -> None:
        self.t = dt.datetime.now(dt.UTC)

    def __call__(self) -> dt.datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += dt.timedelta(seconds=seconds)


def two_feeds(net: FakeNetwork):
    every = default_feed_adapters(net.client)
    return {slug: every[slug] for slug in ("ransomware-live", "ransomlook")}


def jobs(db: Session) -> list[tuple[str, str, str]]:
    return [tuple(r) for r in db.execute(text(
        "SELECT s.slug, j.trigger, j.status::text FROM jobs j JOIN sources s ON s.id = j.source_id "
        "WHERE j.kind = 'feed' ORDER BY j.id"))]


def test_every_feed_runs_on_the_first_tick_then_not_again_until_its_interval_passes(db: Session):
    net, clock = FakeNetwork(), Clock()
    adapters = two_feeds(net)
    ran = run_due_feeds(db, adapters, clock=clock)
    assert sorted(r.source for r in ran) == ["ransomlook", "ransomware-live"] and all(r.ok for r in ran)
    assert {(slug, trig) for slug, trig, _ in jobs(db)} == {("ransomware-live", "schedule"), ("ransomlook", "schedule")}

    clock.advance(10 * 60)
    assert run_due_feeds(db, adapters, clock=clock) == [], "10 minutes later: nothing is due"
    clock.advance(HOUR)
    assert len(run_due_feeds(db, adapters, clock=clock)) == 2, "an hour later both are due again"
    assert len(net.requests) == 4


def test_a_manual_run_resets_that_feeds_clock(db: Session):
    net, clock = FakeNetwork(), Clock()
    adapters = two_feeds(net)
    run_feed(db, adapters["ransomlook"], now=clock())            # an admin pressed Run
    db.commit()
    clock.advance(60)
    assert [r.source for r in run_due_feeds(db, adapters, clock=clock)] == ["ransomware-live"]


def test_a_disabled_feed_is_not_run(db: Session):
    net, clock = FakeNetwork(), Clock()
    adapters = two_feeds(net)
    run_due_feeds(db, adapters, clock=clock)
    source_map(db)["ransomlook"].is_enabled = False
    db.flush()
    clock.advance(2 * HOUR)
    assert [r.source for r in run_due_feeds(db, adapters, clock=clock)] == ["ransomware-live"]
    listed = {f.slug: f for f in feed_schedule(db, adapters, now=clock())}
    assert listed["ransomlook"].enabled is False and listed["ransomlook"].due is False


def test_a_failing_feed_is_retried_once_per_interval_not_every_tick(db: Session):
    net, clock = FakeNetwork(fail={"ransomlook.io": 503}), Clock()
    adapters = two_feeds(net)
    run_due_feeds(db, adapters, clock=clock)
    assert ("ransomlook", "schedule", "failed") in jobs(db)
    for _ in range(5):                                        # five ticks, a minute apart
        clock.advance(60)
        assert run_due_feeds(db, adapters, clock=clock) == []
    assert net.counts["www.ransomlook.io"] == 1


def _clean(engine) -> None:
    with sessionmaker(bind=engine)() as s:
        for table in ("jobs", "report_nodes", "intel_reports", "nodes", "source_quota_usage", "sources"):
            s.execute(text(f"DELETE FROM {table}"))
        s.commit()


class Exploding:
    """An adapter whose collection raises - a database or programming error, not a network one."""

    def __init__(self, real) -> None:
        self.spec = real.spec

    def will_request(self, **kw) -> bool:
        return True

    def collect(self, **kw):
        raise RuntimeError("boom")


def test_a_crashed_run_still_leaves_a_failed_job_so_it_is_not_retried_every_tick(engine):
    # Real sessions: the scheduler rolls back after a crash, which would end the `db` fixture's
    # savepoint and leak the failed job into later tests.
    net, clock = FakeNetwork(), Clock()
    adapters = two_feeds(net)
    adapters["ransomlook"] = Exploding(adapters["ransomlook"])
    _clean(engine)
    try:
        with sessionmaker(bind=engine, expire_on_commit=False)() as s:
            ran = {r.source: r for r in run_due_feeds(s, adapters, clock=clock)}
            assert ran["ransomlook"].status == "failed" and "RuntimeError: boom" in ran["ransomlook"].stats.messages[0]
            assert ran["ransomware-live"].ok, "one feed crashing does not stop the others"
            assert ("ransomlook", "schedule", "failed") in jobs(s)
            clock.advance(60)
            assert run_due_feeds(s, adapters, clock=clock) == []
    finally:
        _clean(engine)


def test_a_tick_is_skipped_while_another_scheduler_holds_the_lock(db: Session, engine):
    net, clock = FakeNetwork(), Clock()
    with engine.connect() as other:
        assert other.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": SCHEDULER_LOCK})
        try:
            assert run_due_feeds(db, two_feeds(net), clock=clock) is None
            assert net.requests == []
        finally:
            other.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": SCHEDULER_LOCK})
    assert len(run_due_feeds(db, two_feeds(net), clock=clock)) == 2, "and runs normally once it is free"


def test_two_schedulers_ticking_at_once_collect_each_feed_once(engine):
    """Real connections: two server processes (or `serve` plus a cron `feed run-due`)."""
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    net, clock = FakeNetwork(delay={"ransomware.live": 0.3, "ransomlook.io": 0.3}), Clock()
    barrier, errors = threading.Barrier(2), []

    def tick() -> None:
        with maker() as s:
            barrier.wait()
            try:
                run_due_feeds(s, two_feeds(net), clock=clock)
            except Exception as exc:
                errors.append(repr(exc))

    _clean(engine)
    try:
        threads = [threading.Thread(target=tick) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        assert errors == []
        assert net.counts["www.ransomware.live"] == 1 and net.counts["www.ransomlook.io"] == 1
    finally:
        _clean(engine)


def test_the_scheduler_thread_ticks_at_start_and_stops_cleanly(engine):
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    net = FakeNetwork()
    _clean(engine)
    try:
        scheduler = FeedScheduler(lambda: two_feeds(net), tick_seconds=0.2, session_factory=maker)
        scheduler.start()
        deadline = dt.datetime.now() + dt.timedelta(seconds=10)
        while len(net.requests) < 2 and dt.datetime.now() < deadline:
            threading.Event().wait(0.05)
        threading.Event().wait(0.5)                # several more ticks: nothing is due again
        scheduler.stop(timeout=5)
        assert len(net.requests) == 2
        assert scheduler._thread is not None and not scheduler._thread.is_alive()
    finally:
        _clean(engine)


def test_the_scheduler_lock_is_not_the_graph_write_lock():
    from banteay.repository.graph import GRAPH_WRITE_LOCK

    assert SCHEDULER_LOCK != GRAPH_WRITE_LOCK, "the tick holds its lock while run_feed takes the graph lock"


def test_intervals_rss_hourly_kev_six_hours_nvd_never(db: Session):
    listed = {f.slug: f for f in feed_schedule(db, default_feed_adapters(FakeNetwork().client))}
    assert listed["cisco-talos"].every_seconds == HOUR and listed["cisa-kev"].every_seconds == 6 * HOUR
    assert listed["nvd"].every_seconds == 0 and listed["nvd"].due is False, "thousands of CVEs a day; on demand instead"
    assert all(f.due for slug, f in listed.items() if slug != "nvd"), "never run: due now"
