"""Scheduled searches (ADR 0022), end to end against recorded responses.

The decisions under test: a first run is the baseline (nothing is "new"); a later run marks exactly
what the previous COMPLETED run did not have, and what disappeared; an indicator watch goes through
lookup() (refresh on = the sources are asked again, off = served from the database); a name watch
finds new intel reports and spends no quota; a verdict change is reported; the tick runs only due,
active schedules and moves each on by its interval, even when the run fails.
"""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import Source
from banteay.indicators import RelType, detect
from banteay.pipeline import default_adapters, run_due_schedules, run_schedule
from banteay.repository import upsert_relationship
from banteay.repository.graph import upsert_indicator
from banteay.repository.schedules import ScheduleError, create_schedule, run_hits

pytestmark = [pytest.mark.db, pytest.mark.integrity]
T0 = dt.datetime.now(dt.UTC).replace(second=5, microsecond=0) - dt.timedelta(days=1)
HOUR = 3600


def run(db: Session, schedule, net: FakeNetwork, at: dt.datetime, trigger: str = "schedule"):
    job = run_schedule(db, schedule, trigger=trigger, adapters=default_adapters(net.client), key_for=ALL_KEYS, now=at)
    db.flush()
    return job, job.parameters.get("summary", {})


def report(db: Session, source: Source, title: str, node_id: int | None = None) -> int:
    rid = db.execute(text("INSERT INTO intel_reports (source_id, url, title, summary) VALUES (:s, :u, :t, :t) RETURNING id"),
                     {"s": source.id, "u": f"https://example.org/{abs(hash(title))}", "t": title}).scalar()
    if node_id is not None:
        db.execute(text("INSERT INTO report_nodes (report_id, node_id) VALUES (:r, :n)"), {"r": rid, "n": node_id})
    return rid


def test_the_first_run_is_the_baseline_and_the_next_shows_only_what_is_new(db: Session):
    net = FakeNetwork()
    s = create_schedule(db, name="facaai3", query="facaai3.com", every_seconds=HOUR, now=T0)
    job1, sum1 = run(db, s, net, T0)
    assert job1.status == "completed" and sum1["first_run"] and sum1["new"] == 0
    hits1 = run_hits(db, job1.id)
    subject = [h for h in hits1 if h.detail.get("role") == "subject"]
    assert subject[0].label == "facaai3.com" and subject[0].detail["verdict"] == "malicious"
    assert any(h.label == "154.23.182.117" for h in hits1), "what it links to is watched too"
    assert "First run" in sum1["assessment"]["summary"]

    # something new appears: a file that talks to the domain
    dom = subject[0].ref_id
    file_id = upsert_indicator(db, detect("a" * 64), provenance="vendor-report")[0]
    upsert_relationship(db, source_node_id=file_id, target_node_id=dom, rel_type=RelType.COMMUNICATES_WITH, confidence=80)
    job2, sum2 = run(db, s, net, T0 + dt.timedelta(hours=1))
    new = [h for h in run_hits(db, job2.id) if h.is_new]
    assert [h.ref_id for h in new] == [file_id] and sum2["new"] == 1 and not sum2["first_run"]
    assert sum2["previous_job_id"] == job1.id
    assert "1 new since the previous run" in sum2["assessment"]["summary"]

    _, sum3 = run(db, s, net, T0 + dt.timedelta(hours=2))
    assert sum3["new"] == 0 and sum3["assessment"]["summary"].startswith("Nothing changed")


def test_refresh_asks_the_sources_again_and_no_refresh_does_not(db: Session):
    net = FakeNetwork()
    watch = create_schedule(db, name="w", query="facaai3.com", every_seconds=HOUR, now=T0)
    run(db, watch, net, T0)                                  # first ever lookup: fetched
    asked = len(net.requests)
    run(db, watch, net, T0 + dt.timedelta(hours=1))          # refresh on, past the cooldown
    assert len(net.requests) > asked, "a watched indicator is looked up again"
    quiet = create_schedule(db, name="q", query="facaai3.com", every_seconds=HOUR, refresh=False, now=T0)
    before = len(net.requests)
    run(db, quiet, net, T0 + dt.timedelta(hours=2))
    assert len(net.requests) == before, "refresh off: served from the database"


def test_a_name_watch_finds_new_reports_and_spends_nothing(db: Session, source: Source):
    net = FakeNetwork()
    report(db, source, "LockBit affiliate hits a hospital")
    s = create_schedule(db, name="lockbit", query="lockbit", every_seconds=HOUR, now=T0)
    job1, _ = run(db, s, net, T0)
    assert any(h.kind == "report" for h in run_hits(db, job1.id))
    rid = report(db, source, "New LockBit variant seen in the wild")
    job2, sum2 = run(db, s, net, T0 + dt.timedelta(hours=1))
    new = [h for h in run_hits(db, job2.id) if h.is_new]
    assert [(h.kind, h.ref_id) for h in new] == [("report", rid)]
    assert any("Read the new reports" in r["action"] for r in sum2["assessment"]["recommendations"])
    assert net.requests == [], "a name watch never calls a source"


def test_what_disappears_is_listed_and_a_failed_run_is_not_the_baseline(db: Session, source: Source):
    net = FakeNetwork()
    rid = report(db, source, "Qilin claims a new victim")
    s = create_schedule(db, name="qilin", query="qilin", every_seconds=HOUR, now=T0)
    job1, _ = run(db, s, net, T0)
    # a failed run in between must not become what the next run is compared with
    db.execute(text("UPDATE jobs SET status = 'failed' WHERE id = :j"), {"j": job1.id})
    _, sum2 = run(db, s, net, T0 + dt.timedelta(hours=1))
    assert sum2["first_run"], "the only earlier run failed: this one is the baseline"
    db.execute(text("DELETE FROM intel_reports WHERE id = :r"), {"r": rid})
    _, sum3 = run(db, s, net, T0 + dt.timedelta(hours=2))
    assert sum3["removed"] == 1 and sum3["removed_items"][0]["label"] == "Qilin claims a new victim"


def test_a_verdict_change_is_reported(db: Session):
    net = FakeNetwork()
    s = create_schedule(db, name="v", query="facaai3.com", every_seconds=HOUR, refresh=False, now=T0)
    job1, _ = run(db, s, net, T0)                       # not stored yet: fetched once, malicious
    db.execute(text("UPDATE scheduled_run_hits SET detail = jsonb_set(detail, '{verdict}', '\"suspicious\"') "
                    "WHERE job_id = :j AND detail ->> 'role' = 'subject'"), {"j": job1.id})
    _, sum2 = run(db, s, net, T0 + dt.timedelta(hours=1))
    assert "The verdict changed from suspicious to malicious." in sum2["assessment"]["findings"]
    assert sum2["assessment"]["recommendations"][0]["action"] == "Re-assess the indicator."


def test_the_tick_runs_only_due_active_schedules_and_moves_them_on(db: Session, monkeypatch):
    due = create_schedule(db, name="due", query="lockbit", every_seconds=HOUR, now=T0)
    later = create_schedule(db, name="later", query="qilin", every_seconds=HOUR, now=T0 + dt.timedelta(hours=5))
    off = create_schedule(db, name="off", query="conti", every_seconds=HOUR, now=T0)
    off.is_active = False
    db.flush()
    monkeypatch.setattr(db, "commit", db.flush)          # keep the test's transaction (it is rolled back)
    ran = run_due_schedules(db, clock=lambda: T0 + dt.timedelta(minutes=1), adapters=[])
    assert [j.parameters["schedule_id"] for j in ran] == [due.id]
    assert due.next_run_at == T0 + dt.timedelta(minutes=1, hours=1)
    assert later.next_run_at == T0 + dt.timedelta(hours=5) and off.next_run_at == T0


def test_a_run_that_fails_is_recorded_and_the_schedule_still_moves_on(db: Session, monkeypatch):
    from banteay.pipeline import scheduled

    def boom(*a, **k):
        raise RuntimeError("source exploded")

    monkeypatch.setattr(scheduled, "lookup", boom)
    s = create_schedule(db, name="x", query="facaai3.com", every_seconds=HOUR, now=T0)
    job, _ = run(db, s, FakeNetwork(), T0)
    assert job.status == "failed" and "source exploded" in job.events[-1]["message"]
    assert s.next_run_at == T0 + dt.timedelta(hours=1)


@pytest.mark.parametrize("every", [0, 59, 3599, 31 * 86400])
def test_an_interval_outside_an_hour_to_thirty_days_is_refused(db: Session, every: int):
    with pytest.raises(ScheduleError):
        create_schedule(db, name="n", query="x", every_seconds=every)
