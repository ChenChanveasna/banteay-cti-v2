"""Quota reservation against `source_quota_usage`."""

from __future__ import annotations

import datetime as dt
import threading

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from banteay.db.models import Source
from banteay.pipeline import quota
from banteay.repository import upsert_source

pytestmark = [pytest.mark.db, pytest.mark.integrity]
T0 = dt.datetime(2026, 9, 20, 10, 30, 15, tzinfo=dt.UTC)


def make_source(db: Session, slug="vt", per_min=4, per_day=500) -> Source:
    return upsert_source(db, slug=slug, name=slug.upper(), category="reputation", rate_limit_per_min=per_min,
                         rate_limit_per_day=per_day, reliability_grade="A")


def test_requests_within_both_limits_are_granted(db: Session):
    s = make_source(db)
    assert all(quota.reserve(db, s, now=T0).allowed for _ in range(4))
    assert quota.usage(db, s, now=T0) == {"minute": {"used": 4, "limit": 4}, "day": {"used": 4, "limit": 500}}


def test_the_request_over_the_minute_limit_is_refused_with_the_wait(db: Session):
    s = make_source(db)
    for _ in range(4):
        quota.reserve(db, s, now=T0)
    d = quota.reserve(db, s, now=T0)
    assert not d.allowed and d.retry_after_seconds == 45 and "minute quota used up (4 per minute)" in d.reason
    assert "resets in 45s" in d.reason


def test_the_minute_window_rolls_over(db: Session):
    s = make_source(db)
    for _ in range(4):
        quota.reserve(db, s, now=T0)
    assert not quota.reserve(db, s, now=T0).allowed
    assert quota.reserve(db, s, now=T0 + dt.timedelta(seconds=46)).allowed


def test_the_day_limit_holds_across_minutes(db: Session):
    s = make_source(db, per_min=100, per_day=3)
    for minute in range(3):
        assert quota.reserve(db, s, now=T0 + dt.timedelta(minutes=minute)).allowed
    d = quota.reserve(db, s, now=T0 + dt.timedelta(minutes=10))
    assert not d.allowed and "day quota used up (3 per day)" in d.reason
    assert d.retry_after_seconds == int((dt.datetime(2026, 9, 21, tzinfo=dt.UTC) - (T0 + dt.timedelta(minutes=10))).total_seconds())


def test_the_day_window_resets_at_utc_midnight(db: Session):
    s = make_source(db, per_min=100, per_day=1)
    assert quota.reserve(db, s, now=T0).allowed and not quota.reserve(db, s, now=T0).allowed
    assert quota.reserve(db, s, now=dt.datetime(2026, 9, 21, 0, 0, 1, tzinfo=dt.UTC)).allowed


def test_both_windows_or_neither_a_refused_day_refunds_the_minute(db: Session):
    s = make_source(db, per_min=4, per_day=1)
    assert quota.reserve(db, s, now=T0).allowed
    assert not quota.reserve(db, s, now=T0).allowed
    assert quota.usage(db, s, now=T0)["minute"]["used"] == 1, "the refused attempt must not leave a minute slot taken"


def test_no_limit_means_no_limit(db: Session):
    """The schema allows exactly one 'unlimited' shape: per-minute 0 (NOT NULL) and per-day NULL."""
    s = make_source(db, per_min=0, per_day=None)
    assert all(quota.reserve(db, s, now=T0).allowed for _ in range(50))
    assert quota.usage(db, s, now=T0) == {}


def test_sources_have_separate_budgets(db: Session):
    a, b = make_source(db, "a", per_min=1), make_source(db, "b", per_min=1)
    assert quota.reserve(db, a, now=T0).allowed and not quota.reserve(db, a, now=T0).allowed
    assert quota.reserve(db, b, now=T0).allowed


def test_refund_gives_a_request_back_and_never_goes_negative(db: Session):
    s = make_source(db, per_min=2)
    quota.reserve(db, s, now=T0)
    quota.refund(db, s, now=T0)
    quota.refund(db, s, now=T0)
    assert quota.usage(db, s, now=T0)["minute"]["used"] == 0


def test_the_providers_own_remaining_count_raises_ours_but_never_lowers_it(db: Session):
    """AbuseIPDB says 997 of 1000 left; another client may have spent some."""
    s = make_source(db, per_min=0, per_day=1000)
    quota.note_reported_remaining(db, s, limit=1000, remaining=997, now=T0)
    assert quota.usage(db, s, now=T0)["day"]["used"] == 3
    for _ in range(5):
        quota.reserve(db, s, now=T0)
    quota.note_reported_remaining(db, s, limit=1000, remaining=999, now=T0)      # a stale, higher 'remaining'
    assert quota.usage(db, s, now=T0)["day"]["used"] == 8, "never lowered"
    quota.note_reported_remaining(db, s, limit=1000, remaining=980, now=T0)
    assert quota.usage(db, s, now=T0)["day"]["used"] == 20


@pytest.mark.parametrize("limit, remaining", [(0, 0), (-5, 3), (1000, -1), (1000, 1001)])
def test_nonsense_reported_counts_are_ignored(db: Session, limit, remaining):
    s = make_source(db, per_min=0, per_day=1000)
    quota.note_reported_remaining(db, s, limit=limit, remaining=remaining, now=T0)
    assert quota.usage(db, s, now=T0)["day"]["used"] == 0


# ------------------------------------- real commits, real threads (cleans up after itself)
def test_racing_reservations_never_over_grant(engine):
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    with maker() as s:
        src = upsert_source(s, slug="race-q", name="RaceQ", category="reputation", rate_limit_per_min=5,
                            rate_limit_per_day=None, reliability_grade="A")
        s.commit()
        sid = src.id
    granted, barrier = [], threading.Barrier(12)

    def worker():
        with maker() as s:
            source = s.get(Source, sid)
            barrier.wait()
            granted.append(quota.reserve(s, source, now=T0).allowed)

    threads = [threading.Thread(target=worker) for _ in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    with maker() as s:
        used = s.execute(text("select request_count from source_quota_usage where source_id = :i"), {"i": sid}).scalar()
        s.execute(text("delete from sources where slug = 'race-q'"))
        s.commit()
    assert sum(granted) == 5 and used == 5, f"{sum(granted)} of 12 granted a limit of 5"


def test_a_rolled_back_lookup_does_not_hand_the_quota_back(engine):
    """The requests were really spent; the reservation commits in its own transaction."""
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    with maker() as s:
        src = upsert_source(s, slug="auto-q", name="AutoQ", category="reputation", rate_limit_per_min=5,
                            rate_limit_per_day=None, reliability_grade="A")
        s.commit()
        sid = src.id
    outer = maker()
    source = outer.get(Source, sid)
    assert quota.reserve(outer, source, now=T0).allowed
    outer.rollback()
    outer.close()
    with maker() as s:
        used = s.execute(text("select request_count from source_quota_usage where source_id = :i"), {"i": sid}).scalar()
        s.execute(text("delete from sources where slug = 'auto-q'"))
        s.commit()
    assert used == 1
