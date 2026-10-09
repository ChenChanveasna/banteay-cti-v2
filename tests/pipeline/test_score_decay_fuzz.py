"""Random sequences of lookups, refreshes (some sources failing) and the passing of time, through the
real pipeline and database. After every step, every case file must keep the ageing invariants:

* the score and the verdict are exactly what the sources' answers give with no ageing at all;
* the confidence is an integer in [0, 100], never above the unaged confidence;
* each opinion's reported age is the age of its stored `checked_at`, its factor in [floor, 1];
* the case file is JSON-safe and its rule-based assessment passes the validator.

Quota reservations commit on their own connection, so VirusTotal's 4/min fills up during a run and
later steps also exercise rate-limited refreshes - on purpose."""

from __future__ import annotations

import datetime as dt
import json

import pytest
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st
from pipeline_helpers import ALL_KEYS, SHA, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import detect
from banteay.pipeline import build_casefile, default_adapters, lookup
from banteay.pipeline.aggregate import DECAY_FLOOR, aggregate
from banteay.pipeline.analysis import assess, validate
from banteay.pipeline.casefile import _opinions
from banteay.repository import source_map
from banteay.repository.graph import node_id_for

pytestmark = [pytest.mark.fuzz, pytest.mark.db, pytest.mark.integrity]
VALUES = ["facaai3.com", "154.23.182.117", SHA, "http://facaai3.com/", "8.8.8.8", "google.com"]
HOSTS = ["virustotal.com", "alienvault.com", "abuseipdb.com"]

AGE = st.tuples(st.just("age"), st.one_of(st.none(), st.none(), st.sampled_from(VALUES)),
                st.one_of(st.floats(0, 4000, allow_nan=False),
                          st.sampled_from([0.0, 6.99, 7.0, 7.01, 30.0, 37.0, 120.0, 400.0, 3650.0])))
# Time jumps are drawn twice as often as either kind of request, or ageing would rarely be seen.
STEP = st.one_of(
    st.tuples(st.just("lookup"), st.sampled_from(VALUES), st.just(())),
    st.tuples(st.just("refresh"), st.sampled_from(VALUES), st.lists(st.sampled_from(HOSTS), unique=True, max_size=3)),
    AGE, AGE,
)
FUZZ = settings(max_examples=200, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def age(db: Session, days: float, value: str | None) -> None:
    delta = dt.timedelta(days=days)
    if value is None:
        db.execute(text("UPDATE source_observations SET checked_at = checked_at - :d, fetched_at = fetched_at - :d, "
                        "expires_at = expires_at - :d"), {"d": delta})
        db.execute(text("UPDATE jobs SET started_at = started_at - :d, finished_at = finished_at - :d"), {"d": delta})
    else:
        node = node_id_for(db, detect(value))
        if node is None:
            return
        db.execute(text("UPDATE source_observations SET checked_at = checked_at - :d, fetched_at = fetched_at - :d, "
                        "expires_at = expires_at - :d WHERE node_id = :n"), {"d": delta, "n": node})
    db.expire_all()


def check_invariants(db: Session, value: str) -> None:
    indicator = detect(value)
    node = node_id_for(db, indicator)
    if node is None:
        return
    at = now()
    built = build_casefile(db, indicator, now=at, cooldown_seconds=300)
    assert built is not None
    c = built.as_dict()
    json.dumps(c, allow_nan=False)
    agg = c["aggregate"]

    by_id = {s.id: s for s in source_map(db).values()}
    opinions, _ = _opinions(db, node, by_id, at)
    unaged = aggregate([o for o in opinions], None)           # no ageing, no reports: the score and verdict
    assert (agg["verdict"], agg["score"]) == (unaged.verdict, unaged.score)
    assert isinstance(agg["confidence"], int) and 0 <= agg["confidence"] <= 100
    if agg["decay"] is not None:
        event(f"decay applied={agg['decay']['applied']} kind={agg['decay']['kind']}")
        if any(o["decay_factor"] == DECAY_FLOOR for o in agg["opinions"]):
            event("an opinion at the floor")
        assert agg["confidence"] <= agg["decay"]["confidence_before"]
        assert agg["decay"]["applied"] == (agg["confidence"] < agg["decay"]["confidence_before"])

    stored = {r.slug: r.checked_at for r in db.execute(text(
        "SELECT s.slug, o.checked_at FROM source_observations o JOIN sources s ON s.id = o.source_id "
        "WHERE o.node_id = :n AND o.is_current"), {"n": node})}
    for line in agg["opinions"]:
        expected = max(0, int((at - stored[line["source"]]).total_seconds() // 86_400))
        assert abs(line["age_days"] - expected) <= 1, (line, expected)   # the clock moved between the two reads
        assert DECAY_FLOOR <= line["decay_factor"] <= 1.0

    a = assess(c)
    assert validate(a, c) == []
    assert a.confidence == agg["confidence"]


@FUZZ
@given(st.lists(STEP, min_size=1, max_size=8))
def test_any_sequence_of_lookups_refreshes_and_time_keeps_the_invariants(db: Session, steps):
    savepoint = db.begin_nested()
    try:
        for kind, value, arg in steps:
            if kind == "age":
                age(db, arg, value)
            else:
                net = FakeNetwork(fail={h: 500 for h in arg})
                r = lookup(db, value, refresh=kind == "refresh", adapters=default_adapters(net.client), key_for=ALL_KEYS,
                           now=now(), cooldown_seconds=300)
                event(f"{kind} -> {r.status}")
            for v in VALUES:
                check_invariants(db, v)
    finally:
        savepoint.rollback()
        db.expire_all()
