"""Source health end to end: real lookups, expansions and feed runs write the job log, health reads it.

The decisions under test: a source that errors on every lookup becomes failing while the others
stay ok - and its old answers still being served does not hide it; a lookup served from the
database is not a request; our own quota refusing a feed run is "held back", not a failure; an
expansion now records its status and latency like a lookup; the window is honoured.
"""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.pipeline import default_adapters, expand, lookup
from banteay.pipeline.health import FAILING_STREAK, source_health
from banteay.repository import finish_job, log_event, start_job

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def by_slug(db: Session, **kw) -> dict:
    return {h.slug: h for h in source_health(db, key_for=ALL_KEYS, **kw)}


def test_a_source_that_keeps_failing_shows_as_failing(db: Session):
    ok = FakeNetwork()
    lookup(db, "facaai3.com", adapters=default_adapters(ok.client), key_for=ALL_KEYS)
    broken = FakeNetwork(fail={"otx": 500})
    now = dt.datetime.now(dt.UTC)
    for i in range(FAILING_STREAK):
        lookup(db, "facaai3.com", refresh=True, adapters=default_adapters(broken.client), key_for=ALL_KEYS,
               now=now + dt.timedelta(minutes=10 * (i + 1)))
    db.flush()
    h = by_slug(db, now=now + dt.timedelta(hours=1))
    assert h["otx"].status == "failing" and h["otx"].streak == FAILING_STREAK, h["otx"].reason
    assert h["virustotal"].status == "ok" and h["virustotal"].requests == FAILING_STREAK + 1
    assert h["otx"].last_ok_at is not None, "its earlier answer is remembered - and does not hide the failures"


def test_a_lookup_served_from_the_database_is_not_a_request(db: Session):
    net = FakeNetwork()
    lookup(db, "facaai3.com", adapters=default_adapters(net.client), key_for=ALL_KEYS)
    before = by_slug(db)["virustotal"].requests
    lookup(db, "facaai3.com", adapters=default_adapters(net.client), key_for=ALL_KEYS)   # served, no request
    assert by_slug(db)["virustotal"].requests == before == 1


def test_an_expansion_records_status_and_latency(db: Session):
    net = FakeNetwork()
    lookup(db, "facaai3.com", adapters=default_adapters(net.client), key_for=ALL_KEYS)
    expand(db, "facaai3.com", source="virustotal", group="resolutions", adapters=default_adapters(net.client),
           key_for=ALL_KEYS)
    detail = db.execute(text("SELECT e -> 'detail' FROM jobs j, jsonb_array_elements(j.events) e "
                             "WHERE e -> 'detail' ? 'group' ORDER BY j.id DESC LIMIT 1")).scalar()
    assert detail["status"] == "ok" and detail["live"] is True and isinstance(detail["latency_ms"], int)
    assert by_slug(db)["virustotal"].requests == 2


def test_our_quota_holding_a_feed_back_is_not_the_feeds_fault(db: Session):
    from banteay.pipeline import ensure_source
    from banteay.pipeline.registry import default_feed_adapters

    spec = default_feed_adapters(FakeNetwork().client)["cisa-kev"].spec
    src = ensure_source(db, spec)
    job = start_job(db, kind="feed", trigger="schedule", source_id=src.id, parameters={"source": spec.slug})
    log_event(db, job, level="warning", source=spec.slug, message="CISA KEV: daily budget used",
              detail={"status": "rate_limited", "live": False})
    finish_job(db, job)
    h = by_slug(db)["cisa-kev"]
    assert h.status == "idle" and h.quota_refused == 1 and h.failures == 0
    assert "stopped by our own request budget" in h.reason


def test_the_window_is_honoured(db: Session):
    old = dt.datetime.now(dt.UTC) - dt.timedelta(days=10)
    lookup(db, "facaai3.com", adapters=default_adapters(FakeNetwork().client), key_for=ALL_KEYS, now=old)
    db.flush()
    assert by_slug(db, days=30)["virustotal"].requests == 1
    assert by_slug(db, days=7)["virustotal"].requests == 0 and by_slug(db, days=7)["virustotal"].status == "idle"


def test_a_switched_off_source_is_off(db: Session):
    lookup(db, "facaai3.com", adapters=default_adapters(FakeNetwork().client), key_for=ALL_KEYS)
    switched = db.execute(text("UPDATE sources SET is_enabled = false WHERE slug = 'otx'")).rowcount
    assert switched == 1, "the row exists once a lookup has created it"
    assert by_slug(db)["otx"].status == "off" and by_slug(db)["otx"].requests == 1, "off wins over its history"
