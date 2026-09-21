"""The append-only observation model - FIX 1, tested against a real database.

These tests are the specification for the behaviour that the previous
schema could not express at all.
"""

from __future__ import annotations

import datetime as dt

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from banteay.db.models import Source, SourceObservation
from banteay.indicators import detect
from banteay.repository import (
    current_observation,
    observation_history,
    record_observation,
    upsert_observable,
)
from banteay.repository.observations import content_hash, score_timeline

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def _node(db: Session, value: str = "203.0.113.44") -> int:
    node_id, _ = upsert_observable(db, detect(value))
    return node_id


# --------------------------------------------------------------- the basics
def test_a_changed_answer_appends_rather_than_overwrites(db: Session, source: Source) -> None:
    """The headline behaviour: VirusTotal 3/72 in March, 48/72 in May, and
    both are still readable."""
    node_id = _node(db)

    record_observation(db, node_id=node_id, source=source, status="ok",
                       verdict="benign", score=4, summary="3/72 engines flag this")
    record_observation(db, node_id=node_id, source=source, status="ok",
                       verdict="malicious", score=92, summary="48/72 engines flag this")

    history = observation_history(db, node_id=node_id, source_id=source.id)
    assert len(history) == 2, "the earlier answer must survive"
    assert [h.score for h in history] == [92, 4], "newest first"
    assert [h.is_current for h in history] == [True, False]


def test_only_the_newest_answer_is_current(db: Session, source: Source) -> None:
    node_id = _node(db)
    for score in (10, 40, 92):
        record_observation(db, node_id=node_id, source=source, status="ok",
                           verdict="suspicious", score=score, summary=f"{score}")

    current = current_observation(db, node_id=node_id, source_id=source.id)
    assert current is not None
    assert current.score == 92

    current_rows = db.scalars(
        select(SourceObservation).where(
            SourceObservation.node_id == node_id, SourceObservation.is_current.is_(True)
        )
    ).all()
    assert len(current_rows) == 1


def test_an_identical_answer_does_not_append(db: Session, source: Source) -> None:
    """Otherwise a 6-hourly refresh of a stable indicator writes ~1,460
    identical rows a year and the history becomes unreadable."""
    node_id = _node(db)
    first = record_observation(db, node_id=node_id, source=source, status="ok",
                               verdict="malicious", score=92, summary="48/72")
    second = record_observation(db, node_id=node_id, source=source, status="ok",
                                verdict="malicious", score=92, summary="48/72")

    assert first is not None and second is not None
    assert first.id == second.id, "the same answer must reuse its row"
    assert len(observation_history(db, node_id=node_id)) == 1


def test_an_unchanged_answer_still_extends_the_cache(db: Session, source: Source) -> None:
    """Deduplicating must not mean the cache never refreshes - `checked_at`
    and `expires_at` still move forward."""
    node_id = _node(db)
    first = record_observation(db, node_id=node_id, source=source, status="ok",
                               verdict="benign", score=0, summary="clean",
                               ttl_seconds=10)
    assert first is not None
    original_expiry = first.expires_at

    second = record_observation(db, node_id=node_id, source=source, status="ok",
                                verdict="benign", score=0, summary="clean",
                                ttl_seconds=3600)
    assert second is not None
    assert second.expires_at > original_expiry


def test_the_database_itself_forbids_two_current_rows(db: Session, source: Source) -> None:
    """Belt and braces: the partial unique index must enforce this even if
    application code is bypassed."""
    node_id = _node(db)
    record_observation(db, node_id=node_id, source=source, status="ok",
                       verdict="benign", score=0, summary="clean")

    db.add(
        SourceObservation(
            node_id=node_id, source_id=source.id, status="ok", verdict="malicious",
            score=90, summary="smuggled in behind the repository",
            expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(hours=1),
            is_current=True,
        )
    )
    with pytest.raises(IntegrityError):
        db.flush()


# ------------------------------------------------------------- what is kept
def test_a_missing_api_key_is_never_stored(db: Session, source: Source) -> None:
    """A 'no_key' answer is a fact about our configuration, not the target.

    Caching it is what made adding a real key through the admin UI have no
    visible effect for six hours in the previous build.
    """
    node_id = _node(db)
    result = record_observation(db, node_id=node_id, source=source, status="no_key")
    assert result is None
    assert observation_history(db, node_id=node_id) == []


def test_the_raw_payload_is_kept_verbatim(db: Session, source: Source) -> None:
    """FIX 3: a parser bug found next month must be reproducible against the
    real response, not guessed at."""
    raw = {"data": {"attributes": {"last_analysis_stats": {"malicious": 48, "harmless": 24}}}}
    observation = record_observation(db, node_id=_node(db), source=source, status="ok",
                                     verdict="malicious", score=92, summary="48/72",
                                     evidence={"malicious": 48}, raw=raw)
    assert observation is not None
    assert observation.raw == raw


def test_history_survives_across_sources(db: Session, source: Source,
                                         second_source: Source) -> None:
    node_id = _node(db)
    record_observation(db, node_id=node_id, source=source, status="ok",
                       verdict="malicious", score=92, summary="vt")
    record_observation(db, node_id=node_id, source=second_source, status="ok",
                       verdict="benign", score=5, summary="abuseipdb")

    assert len(observation_history(db, node_id=node_id)) == 2
    assert len(observation_history(db, node_id=node_id, source_id=source.id)) == 1


def test_score_timeline_is_chronological(db: Session, source: Source) -> None:
    """What a 'detection over time' chart is drawn from."""
    node_id = _node(db)
    for score in (4, 30, 92):
        record_observation(db, node_id=node_id, source=source, status="ok",
                           verdict="suspicious", score=score, summary=str(score))

    timeline = score_timeline(db, node_id=node_id, source_id=source.id)
    assert [point[1] for point in timeline] == [4, 30, 92]
    assert timeline == sorted(timeline, key=lambda point: point[0])


# ------------------------------------------------------------ content hash
def test_content_hash_ignores_volatile_fields() -> None:
    """If a scan timestamp were part of the hash, every refresh would look
    like a change and deduplication would never fire."""
    base = {"malicious": 48, "harmless": 24}
    assert content_hash("ok", "malicious", 92, {**base, "fetched_at": "2026-09-19T10:00:00"}) == \
           content_hash("ok", "malicious", 92, {**base, "fetched_at": "2026-09-19T16:00:00"})


def test_content_hash_notices_a_real_change() -> None:
    assert content_hash("ok", "malicious", 92, {"malicious": 48}) != \
           content_hash("ok", "malicious", 92, {"malicious": 49})


def test_content_hash_is_order_independent() -> None:
    """Dict ordering is an implementation detail of whichever JSON parser
    the source's client library happens to use."""
    assert content_hash("ok", "benign", 0, {"a": 1, "b": 2}) == \
           content_hash("ok", "benign", 0, {"b": 2, "a": 1})
