"""Batch lookups on the job model, end to end, against recorded responses.

The decisions under test: one `batch` job with one target per line; free text and repeats are
never looked up; each target goes through the ordinary `lookup()` (so database-first, the cooldown
and the private-address guard all apply); a source out of quota pauses the batch instead of
producing half an answer; progress is committed per target, so a batch resumes where it stopped;
two workers never look up the same target; a lookup that blows up marks one target, not the batch.
"""

from __future__ import annotations

import datetime as dt
import threading

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from banteay.db.models import Job, JobTarget
from banteay.indicators import detect
from banteay.pipeline import (
    BatchInputError,
    batch_report,
    cancel_batch,
    create_batch,
    default_adapters,
    ensure_sources,
    lookup,
    parse_batch_input,
    planned_requests,
    run_batch,
)
from banteay.pipeline import batch as batch_mod
from banteay.sources import NVDAdapter
from banteay.validation import run_checks
from banteay.validation.checks import JOB_TARGET_STATUSES

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300
T0 = dt.datetime.now(dt.UTC).replace(second=5, microsecond=0)   # early in a minute: quota windows are predictable


class Clock:
    """A clock the test moves; `sleep` advances it instead of sleeping."""

    def __init__(self, start: dt.datetime = T0) -> None:
        self.now = start
        self.slept: list[float] = []

    def __call__(self) -> dt.datetime:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += dt.timedelta(seconds=seconds)


def go(db: Session, job_id: int, net: FakeNetwork, *, clock: Clock | None = None, key_for=ALL_KEYS, **kw):
    clock = clock or Clock()
    return run_batch(db, job_id, adapters=default_adapters(net.client), key_for=key_for, clock=clock,
                     sleep=clock.sleep, cooldown_seconds=COOLDOWN, nvd_adapter=NVDAdapter(net.client), **kw)


def targets(db: Session, job_id: int) -> list[tuple[str, str]]:
    return [(t.raw_input, t.status) for t in
            db.query(JobTarget).filter_by(job_id=job_id).order_by(JobTarget.position).populate_existing()]


def lookup_jobs(db: Session, key: str) -> int:
    return db.execute(text("select count(*) from jobs where kind = 'lookup' and query = :k"), {"k": key}).scalar()


def errors_in_checks(db: Session) -> list[str]:
    return [r.check.name for r in run_checks(db) if not r.passed and r.check.severity == "error"]


# ================================================================ parsing the input
def test_input_is_one_value_per_line_and_blank_lines_and_comments_are_dropped():
    assert parse_batch_input("# exported 2026-09-21\r\n\r\n  facaai3.com  \n8.8.8.8\n\n# end\nnot an ioc\n") == [
        "facaai3.com", "8.8.8.8", "not an ioc"]


def test_an_oversized_paste_is_refused_whole():
    with pytest.raises(BatchInputError, match="larger than"):
        parse_batch_input("a" * (batch_mod.MAX_INPUT_BYTES + 1))


# ================================================================ creating a batch
def test_creating_a_batch_stores_every_line_and_sends_nothing(db: Session):
    net = FakeNetwork()
    lines = ["facaai3.com", "FACAAI3.COM", "facaai3[.]com", "hello world", "154.23.182.117", "8.8.8.8"]
    created = create_batch(db, lines, label="incident 42")
    assert (created.total, created.pending, created.duplicates, created.invalid) == (6, 3, 2, 1)
    assert targets(db, created.job_id) == [
        ("facaai3.com", "pending"), ("FACAAI3.COM", "duplicate"), ("facaai3[.]com", "duplicate"),
        ("hello world", "invalid"), ("154.23.182.117", "pending"), ("8.8.8.8", "pending")]
    job = db.get(Job, created.job_id)
    assert (job.kind, job.status, job.query) == ("batch", "queued", "incident 42")
    assert net.requests == [], "creating a batch must never call a source"
    notes = [t.note for t in db.query(JobTarget).filter_by(job_id=created.job_id).order_by(JobTarget.position)]
    assert notes[1] == notes[2] == "same indicator as line 1" and "not an indicator" in notes[3]


@pytest.mark.parametrize("values, needle", [
    ([], "empty"), (["", "   "], "empty"), (["8.8.8.8"] * 4, "limit is 3"),
])
def test_an_empty_or_oversized_batch_is_refused_with_the_reason(db: Session, values, needle):
    with pytest.raises(BatchInputError, match=needle):
        create_batch(db, values, max_targets=3)
    assert db.query(Job).filter_by(kind="batch").count() == 0


def test_a_line_too_long_to_be_an_indicator_is_invalid_not_fatal(db: Session):
    created = create_batch(db, ["http://a.example/" + "x" * batch_mod.MAX_LINE_CHARS, "8.8.8.8"])
    rows = targets(db, created.job_id)
    assert rows[0][1] == "invalid" and rows[1] == ("8.8.8.8", "pending")
    assert len(rows[0][0]) == batch_mod.MAX_LINE_CHARS


# ================================================================ running a batch
def test_a_batch_looks_up_each_distinct_indicator_once_and_reports_every_line(db: Session):
    net = FakeNetwork()
    created = create_batch(db, ["facaai3.com", "154.23.182.117", "hello world", "FACAAI3.COM", "10.0.0.1"])
    r = go(db, created.job_id, net)
    assert (r.status, r.processed, r.remaining) == ("completed", 3, 0)
    assert targets(db, created.job_id) == [
        ("facaai3.com", "fetched"), ("154.23.182.117", "fetched"), ("hello world", "invalid"),
        ("FACAAI3.COM", "duplicate"), ("10.0.0.1", "unsupported")]
    assert lookup_jobs(db, "domain:facaai3.com") == 1, "a repeated line must not be looked up twice"
    assert not any("10.0.0.1" in str(req.url) for req in net.requests), "a private address left the building"
    private_note = db.query(JobTarget).filter_by(job_id=created.job_id, position=4).one().note
    assert private_note.lower().startswith("not sent to any source:") and "private" in private_note.lower(), private_note

    report = batch_report(db, created.job_id)
    rows = {r["line"]: r for r in report.rows}
    assert (rows[1]["verdict"], rows[1]["score"]) == ("malicious", 97)
    assert (rows[4]["verdict"], rows[4]["score"]) == ("malicious", 97), "a duplicate shows the verdict of its original"
    assert rows[3]["verdict"] is None and rows[3]["score"] is None
    assert report.verdicts["malicious"] >= 1 and report.done
    job = db.get(Job, created.job_id)
    assert job.finished_at and job.duration_ms is not None and job.parameters["counts"]["fetched"] == 2
    assert errors_in_checks(db) == []


def test_a_second_batch_of_known_indicators_is_served_with_no_api_call(db: Session):
    net = FakeNetwork()
    go(db, create_batch(db, ["facaai3.com", "154.23.182.117"]).job_id, net)
    before = len(net.requests)
    second = create_batch(db, ["154.23.182.117", "facaai3.com"])
    r = go(db, second.job_id, net)
    assert r.status == "completed" and len(net.requests) == before
    assert [s for _, s in targets(db, second.job_id)] == ["served", "served"]


def test_a_refresh_batch_respects_the_cooldown_of_each_indicator(db: Session):
    net = FakeNetwork()
    go(db, create_batch(db, ["facaai3.com"]).job_id, net)
    before = len(net.requests)
    r = go(db, create_batch(db, ["facaai3.com"], refresh=True).job_id, net)
    assert r.status == "completed" and r.outcomes[0].status == "cooldown" and len(net.requests) == before
    later = Clock(T0 + dt.timedelta(seconds=COOLDOWN + 5))
    r = go(db, create_batch(db, ["facaai3.com"], refresh=True).job_id, net, clock=later)
    assert r.outcomes[0].status == "fetched" and len(net.requests) > before


def test_zero_key_mode_still_completes_the_batch(db: Session):
    """No keys: OTX, Shodan InternetDB (IPs) and RDAP answer anonymously, the others say no_key; the batch still finishes.
    RDAP asks AFRINIC for the address first, which redirects to ARIN."""
    net = FakeNetwork()
    r = go(db, create_batch(db, ["facaai3.com", "154.23.182.117"]).job_id, net, key_for=keys())
    assert r.status == "completed" and net.hosts() == {"otx.alienvault.com", "internetdb.shodan.io",
                                                    "rdap.verisign.com", "rdap.afrinic.net", "rdap.arin.net", "urlscan.io"}


# ================================================================ quota: pause, wait, resume
VT_DOMAINS = ["facaai3.com", "google.com", "154.23.182.117", "8.8.8.8", f"{'0' * 64}"]


def test_a_source_out_of_quota_pauses_the_batch_instead_of_half_answering(db: Session):
    """VirusTotal allows 4 a minute. The 5th target waits in `pending`; it is NOT looked up with
    VirusTotal refused (that half answer would be stored, and the cooldown would block the retry)."""
    net = FakeNetwork()
    created = create_batch(db, VT_DOMAINS)
    r = go(db, created.job_id, net)
    assert (r.status, r.processed, r.remaining) == ("paused", 4, 1)
    assert 1 <= r.retry_after_seconds <= 60 and "VirusTotal minute quota" in r.message
    assert net.counts["www.virustotal.com"] == 4
    assert targets(db, created.job_id)[4][1] == "pending"
    job = db.get(Job, created.job_id)
    assert job.status == "queued" and job.parameters["paused"]["retry_after_seconds"] == r.retry_after_seconds
    assert errors_in_checks(db) == []

    resumed = go(db, created.job_id, net, clock=Clock(T0 + dt.timedelta(seconds=61)))
    assert (resumed.status, resumed.processed) == ("completed", 1)
    assert "paused" not in db.get(Job, created.job_id).parameters
    last = resumed.outcomes[0]
    assert last.status == "fetched" and "quota" not in last.note, "the resumed target got every source"


def test_waiting_for_quota_finishes_in_one_run(db: Session):
    clock, net = Clock(), FakeNetwork()
    r = go(db, create_batch(db, VT_DOMAINS).job_id, net, clock=clock, wait_for_quota=True)
    assert (r.status, r.processed) == ("completed", 5)
    assert len(clock.slept) == 1 and 1 <= clock.slept[0] <= 60


def test_a_wait_longer_than_the_limit_pauses_even_when_waiting_is_allowed(db: Session):
    sources = ensure_sources(db)
    sources["virustotal"].rate_limit_per_day, sources["virustotal"].rate_limit_per_min = 1, 0   # 0 = no limit
    db.flush()
    clock = Clock()
    r = go(db, create_batch(db, ["facaai3.com", "google.com"]).job_id, FakeNetwork(), clock=clock,
           wait_for_quota=True, max_wait_seconds=90)
    assert r.status == "paused" and r.retry_after_seconds > 90 and clock.slept == [] and "day quota" in r.message


def test_a_rate_limit_that_slips_past_the_check_still_pauses_and_keeps_the_target(db: Session, monkeypatch):
    """`peek` is advisory. If the lookup itself comes back rate_limited (NVD, raced), the target
    stays pending and the batch pauses."""
    from banteay.pipeline.quota import QuotaDecision

    monkeypatch.setattr(batch_mod, "peek", lambda *a, **k: QuotaDecision(True))
    sources = ensure_sources(db)
    sources["nvd"].rate_limit_per_min = 1
    db.flush()
    created = create_batch(db, ["CVE-2021-44228", "CVE-2099-99999"])
    r = go(db, created.job_id, FakeNetwork())
    assert (r.status, r.processed) == ("paused", 1)
    assert targets(db, created.job_id)[1][1] == "pending"


# ================================================================ resume, stop, cancel
def test_a_batch_stopped_part_way_resumes_without_repeating_a_target(db: Session):
    net = FakeNetwork()
    created = create_batch(db, ["facaai3.com", "154.23.182.117", "8.8.8.8"])
    first = go(db, created.job_id, net, max_targets=1)
    assert (first.status, first.processed, first.remaining) == ("stopped", 1, 2)
    assert db.get(Job, created.job_id).status == "queued"
    rest = go(db, created.job_id, net)
    assert (rest.status, rest.processed) == ("completed", 2)
    for value in ("facaai3.com", "154.23.182.117", "8.8.8.8"):
        assert lookup_jobs(db, detect(value).lookup_key) == 1


def test_running_a_finished_batch_again_does_nothing(db: Session):
    net = FakeNetwork()
    created = create_batch(db, ["facaai3.com"])
    go(db, created.job_id, net)
    before = len(net.requests)
    again = go(db, created.job_id, net)
    assert (again.status, again.processed, len(net.requests)) == ("completed", 0, before)


def test_cancelling_a_batch_stops_it_and_keeps_what_was_done(db: Session):
    net = FakeNetwork()
    created = create_batch(db, ["facaai3.com", "154.23.182.117", "8.8.8.8"])
    go(db, created.job_id, net, max_targets=1)
    assert cancel_batch(db, created.job_id) == 2
    assert [s for _, s in targets(db, created.job_id)] == ["fetched", "cancelled", "cancelled"]
    before = len(net.requests)
    r = go(db, created.job_id, net)
    assert r.status == "cancelled" and len(net.requests) == before
    assert cancel_batch(db, created.job_id) == 0
    assert errors_in_checks(db) == []


def test_a_job_that_is_not_a_batch_is_refused(db: Session):
    net = FakeNetwork()
    lookup(db, "facaai3.com", adapters=default_adapters(net.client), key_for=ALL_KEYS, cooldown_seconds=COOLDOWN)
    job_id = db.query(Job).filter_by(kind="lookup").first().id
    with pytest.raises(ValueError, match="not a batch"):
        go(db, job_id, net)
    with pytest.raises(ValueError, match="not a batch"):
        go(db, 10**12, net)


# ================================================================ failures
def test_a_lookup_that_raises_marks_one_target_and_the_batch_carries_on(db: Session, monkeypatch):
    real = batch_mod.lookup

    def flaky(session, query, **kw):
        if query == "154.23.182.117":
            raise RuntimeError("adapter exploded\nsecond line of detail")
        return real(session, query, **kw)

    monkeypatch.setattr(batch_mod, "lookup", flaky)
    created = create_batch(db, ["facaai3.com", "154.23.182.117", "8.8.8.8"])
    r = go(db, created.job_id, FakeNetwork())
    assert r.status == "completed_with_errors"
    assert [s for _, s in targets(db, created.job_id)] == ["fetched", "error", "fetched"]
    job = db.get(Job, created.job_id)
    assert job.errors_count == 1 and any("adapter exploded" in e["message"] for e in job.events)
    note = db.query(JobTarget).filter_by(job_id=created.job_id, position=1).one().note
    assert note == "RuntimeError: adapter exploded"


def test_a_database_error_inside_one_lookup_is_rolled_back_to_that_target(db: Session, monkeypatch):
    """The lookup runs in a SAVEPOINT: a statement that aborts the transaction must not poison
    the targets after it (without the savepoint every later statement fails)."""
    real = batch_mod.lookup

    def breaks_sql(session, query, **kw):
        if query == "154.23.182.117":
            session.execute(text("select 1/0"))
        return real(session, query, **kw)

    monkeypatch.setattr(batch_mod, "lookup", breaks_sql)
    created = create_batch(db, ["154.23.182.117", "facaai3.com"])
    r = go(db, created.job_id, FakeNetwork())
    assert r.status == "completed_with_errors"
    assert [s for _, s in targets(db, created.job_id)] == ["error", "fetched"]


def test_a_source_failing_is_an_answered_lookup_not_a_batch_error(db: Session):
    net = FakeNetwork(fail={"virustotal.com": 500})
    r = go(db, create_batch(db, ["facaai3.com"]).job_id, net)
    assert r.status == "completed" and r.outcomes[0].status == "fetched"


# ================================================================ planned_requests == lookup
@pytest.mark.parametrize("value, state, key_for", [
    ("facaai3.com", "new", ALL_KEYS),
    ("154.23.182.117", "new", ALL_KEYS),
    ("154.23.182.117", "new", keys()),
    ("10.0.0.1", "new", ALL_KEYS),
    ("dc01.corp.local", "new", ALL_KEYS),
    ("facaai3.com", "served", ALL_KEYS),
    ("facaai3.com", "refresh-cooled", ALL_KEYS),
    ("facaai3.com", "refresh-after", ALL_KEYS),
    ("CVE-2021-44228", "new", ALL_KEYS),
    ("CVE-2021-44228", "served", ALL_KEYS),
    ("T1059", "new", ALL_KEYS),
    ("hello world", "new", ALL_KEYS),
])
def test_planned_requests_agrees_with_what_lookup_then_does(db: Session, value, state, key_for):
    net = FakeNetwork()
    adapters = default_adapters(net.client)
    run = lambda now, refresh: lookup(db, value, refresh=refresh, adapters=adapters, key_for=key_for, now=now,  # noqa: E731
                                      cooldown_seconds=COOLDOWN, nvd_adapter=NVDAdapter(net.client))
    if state != "new":
        run(T0, False)
    now = T0 + dt.timedelta(seconds=COOLDOWN + 5 if state == "refresh-after" else 10)
    refresh = state.startswith("refresh")
    planned = planned_requests(db, detect(value), refresh=refresh, adapters=adapters, key_for=key_for, now=now,
                               cooldown_seconds=COOLDOWN)
    before = len(net.requests)
    result = run(now, refresh)
    requested = sorted(s for s, what in result.plan.items() if what == "requested")
    assert sorted(planned) == requested
    assert bool(planned) == (len(net.requests) > before)


# ================================================================ vocabulary
def test_every_status_a_batch_writes_is_in_the_audited_vocabulary():
    assert batch_mod.TARGET_STATUSES is JOB_TARGET_STATUSES
    assert set(batch_mod._FROM_LOOKUP.values()) <= JOB_TARGET_STATUSES


# ================================================================ two workers, real commits
def test_two_workers_on_one_batch_never_look_up_the_same_target(engine):
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    net = FakeNetwork(delay={"virustotal.com": 0.05, "alienvault.com": 0.05, "abuseipdb.com": 0.05})
    values = ["facaai3.com", "154.23.182.117", "8.8.8.8", "google.com"]
    with maker() as s:
        job_id = create_batch(s, values).job_id
        s.commit()
    results, errors, barrier = [], [], threading.Barrier(2)

    def worker():
        with maker() as s:
            barrier.wait()
            try:
                results.append(run_batch(s, job_id, adapters=default_adapters(net.client), key_for=ALL_KEYS,
                                         clock=Clock(), cooldown_seconds=COOLDOWN))
            except Exception as exc:
                s.rollback()
                errors.append(f"{type(exc).__name__}: {str(exc).splitlines()[0][:160]}")

    threads = [threading.Thread(target=worker) for _ in range(2)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    try:
        with maker() as s:
            per_key = {v: s.execute(text("select count(*) from jobs where kind = 'lookup' and query = :k"),
                                    {"k": detect(v).lookup_key}).scalar() for v in values}
            job = s.get(Job, job_id)
            status, pending = job.status, s.query(JobTarget).filter_by(job_id=job_id, status="pending").count()
            check_errors = errors_in_checks(s)
    finally:
        with maker() as s:
            s.execute(text("delete from jobs"))
            s.execute(text("delete from nodes"))
            s.execute(text("delete from sources"))
            s.commit()
    assert not errors, errors
    assert per_key == dict.fromkeys(values, 1), per_key
    assert sum(r.processed for r in results) == 4 and status == "completed" and pending == 0
    assert check_errors == []
