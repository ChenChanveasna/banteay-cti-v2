"""Evidence ageing end to end (ADR 0027), against the real (test) database and recorded responses.

Time is simulated the way it really passes: the stored rows are moved into the past (`age`), and
everything else runs at the real clock - `checked_at` is stamped by the wall clock when an answer is
written, so a fake future `now` would not reproduce what a Refresh months later does."""

from __future__ import annotations

import datetime as dt
import json

import pytest
from pipeline_helpers import ALL_KEYS, SHA, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import detect
from banteay.pipeline import build_casefile, default_adapters, lookup
from banteay.pipeline.aggregate import DECAY_FLOOR
from banteay.pipeline.analysis import assess, validate
from banteay.repository.graph import node_id_for

pytestmark = [pytest.mark.db, pytest.mark.integrity]
COOLDOWN = 300
DOMAIN, IP, URL = "facaai3.com", "154.23.182.117", "http://facaai3.com/"


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def run(db: Session, value: str, net: FakeNetwork | None = None, *, refresh: bool = False):
    net = net or FakeNetwork()
    return lookup(db, value, refresh=refresh, adapters=default_adapters(net.client), key_for=ALL_KEYS, now=now(),
                  cooldown_seconds=COOLDOWN)


def age(db: Session, days: float, value: str | None = None) -> None:
    """Move stored answers (and the jobs that wrote them) `days` into the past: as if that much time passed."""
    delta = dt.timedelta(days=days)
    where, params = "", {"d": delta}
    if value is not None:
        where, params = " WHERE node_id = :n", {"d": delta, "n": node_id_for(db, detect(value))}
    db.execute(text("UPDATE source_observations SET checked_at = checked_at - :d, fetched_at = fetched_at - :d, "
                    "expires_at = expires_at - :d" + where), params)
    if value is None:
        db.execute(text("UPDATE jobs SET started_at = started_at - :d, finished_at = finished_at - :d"), {"d": delta})
    db.expire_all()


def case(db: Session, value: str) -> dict:
    c = build_casefile(db, detect(value), now=now(), cooldown_seconds=COOLDOWN)
    assert c is not None
    return c.as_dict()


def checked(c: dict) -> dict:
    """The invariants every case file must keep, whatever the age; returns the case for chaining."""
    json.dumps(c, allow_nan=False)
    a = assess(c)
    assert validate(a, c) == [], "every finding cites something the case file holds"
    decay = c["aggregate"]["decay"]
    if decay is not None:
        assert c["aggregate"]["confidence"] <= decay["confidence_before"]
    return c


# ======================================================================= a domain, months later
def test_an_old_domain_keeps_its_score_and_verdict_and_loses_confidence(db: Session):
    fresh = checked(case(db, DOMAIN)) if run(db, DOMAIN).status == "fetched" else None
    assert fresh is not None and fresh["aggregate"]["decay"]["applied"] is False
    age(db, 210)
    old = checked(case(db, DOMAIN))
    agg, before = old["aggregate"], fresh["aggregate"]
    assert (agg["verdict"], agg["score"]) == (before["verdict"], before["score"]) == ("malicious", 97)
    assert agg["confidence"] < before["confidence"] == agg["decay"]["confidence_before"]
    assert agg["decay"]["kind"] == "domain" and agg["decay"]["newest_age_days"] == 210
    assert all(o["age_days"] == 210 and o["decay_factor"] < 1 for o in agg["opinions"])
    assert any(r.startswith("Evidence ageing") for r in agg["rationale"])


def test_the_assessment_explains_the_lower_confidence_and_stops_recommending_a_block(db: Session):
    run(db, DOMAIN)
    fresh = assess(case(db, DOMAIN))
    age(db, 400)
    old = assess(checked(case(db, DOMAIN)))
    caveat = next(f for f in old.findings if f.kind == "caveat" and "days old" in f.text)
    assert "400 days old" in caveat.text and "Domain evidence ages" in caveat.text and "Refresh" in caveat.text
    assert {"source:virustotal", "source:otx"} <= set(caveat.evidence)
    assert "lowered from" in next(f.text for f in old.findings if f.text.startswith("Confidence"))
    assert old.confidence < fresh.confidence and old.confidence_label != fresh.confidence_label
    assert any(r.action.startswith("Block") for r in fresh.recommendations), "fresh: two sources agree, act on it"
    assert not any(r.action.startswith("Block") for r in old.recommendations), "a year later: re-check first"
    assert any("Refresh" in r.action for r in old.recommendations)


def test_serving_an_old_answer_does_not_rewrite_what_was_stored(db: Session):
    """The decayed confidence is computed when the case file is built; the observable keeps the
    confidence it was assessed with (and `assessed_at` says when) - a read never writes."""
    run(db, DOMAIN)
    stored = db.execute(text("SELECT confidence, assessed_at FROM observables WHERE value = :v"), {"v": DOMAIN}).one()
    age(db, 300)
    assert run(db, DOMAIN).status == "served"
    assert db.execute(text("SELECT confidence, assessed_at FROM observables WHERE value = :v"), {"v": DOMAIN}).one() == stored


# ======================================================================= Refresh
def test_a_refresh_that_gets_the_same_answers_restores_the_confidence(db: Session):
    run(db, DOMAIN)
    fresh = case(db, DOMAIN)["aggregate"]["confidence"]
    age(db, 300)
    assert case(db, DOMAIN)["aggregate"]["confidence"] < fresh
    assert run(db, DOMAIN, refresh=True).status == "fetched"
    again = checked(case(db, DOMAIN))["aggregate"]
    assert again["confidence"] == fresh and again["decay"]["applied"] is False and again["decay"]["newest_age_days"] == 0
    rows = db.execute(text("SELECT count(*) FROM source_observations o JOIN nodes n ON n.id = o.node_id "
                           "WHERE n.lookup_key = 'domain:facaai3.com'")).scalar()
    assert rows == 4, ("VirusTotal, OTX, RDAP and urlscan.io (AbuseIPDB covers IPs only): an identical answer advances "
                       "checked_at, no new row")


def test_a_partial_refresh_restores_only_what_answered(db: Session):
    run(db, DOMAIN)
    fresh = case(db, DOMAIN)["aggregate"]["confidence"]
    age(db, 300)
    old = case(db, DOMAIN)["aggregate"]["confidence"]
    assert run(db, DOMAIN, FakeNetwork(fail={"alienvault.com": 500}), refresh=True).status == "fetched"
    partial = checked(case(db, DOMAIN))["aggregate"]
    ages = {o["source"]: o["age_days"] for o in partial["opinions"]}
    assert ages == {"virustotal": 0, "otx": 300}, "the failed source keeps its old answer, and its age"
    assert old < partial["confidence"] < fresh
    assert partial["decay"]["newest_age_days"] == 0 and partial["decay"]["oldest_age_days"] == 300


# ======================================================================= by kind
def test_at_the_same_age_an_ip_loses_more_than_a_domain_and_a_file_nothing(db: Session):
    for value in (DOMAIN, IP, SHA):
        run(db, value)
    fresh = {v: case(db, v)["aggregate"]["confidence"] for v in (DOMAIN, IP, SHA)}
    age(db, 90)
    share = {v: checked(case(db, v))["aggregate"]["confidence"] / fresh[v] for v in (DOMAIN, IP, SHA)}
    assert share[IP] < share[DOMAIN] < share[SHA] == 1.0
    assert case(db, SHA)["aggregate"]["decay"]["kind"] is None


def test_the_caveat_names_the_kind_properly(db: Session):
    run(db, IP)
    age(db, 100)
    caveat = next(f.text for f in assess(checked(case(db, IP))).findings if f.kind == "caveat" and "evidence ages" in f.text)
    assert "IP address evidence ages: after 7 days it counts half every 30 days" in caveat


def test_a_decade_old_answer_is_floored_not_zero(db: Session):
    run(db, IP)
    age(db, 3650)
    agg = checked(case(db, IP))["aggregate"]
    assert agg["confidence"] > 0 and all(o["decay_factor"] == DECAY_FLOOR for o in agg["opinions"])


def test_a_url_shows_its_hosts_confidence_aged_too(db: Session):
    run(db, DOMAIN)
    run(db, URL)
    fresh_host = case(db, URL)["host"]
    age(db, 300, DOMAIN)                 # only the host's answers are old
    old = checked(case(db, URL))
    assert old["host"]["verdict"] == fresh_host["verdict"] and old["host"]["score"] == fresh_host["score"]
    assert old["host"]["confidence"] < fresh_host["confidence"]
    assert not (old["aggregate"]["decay"] or {}).get("applied"), "the URL's own answers (if any) are not the host's"


# ======================================================================= clock edges
def test_an_answer_stamped_after_the_case_file_clock_is_age_zero(db: Session):
    """`now` is taken when a lookup starts; its answers are stamped a moment later."""
    run(db, DOMAIN)
    c = build_casefile(db, detect(DOMAIN), now=now() - dt.timedelta(minutes=5), cooldown_seconds=COOLDOWN).as_dict()
    assert all(o["age_days"] == 0 for o in c["aggregate"]["opinions"]) and c["aggregate"]["decay"]["applied"] is False


def test_the_scheduled_and_batch_paths_see_no_change_from_age_alone(db: Session):
    """Scheduled searches diff the stored verdict, and ageing never moves a verdict: a quiet indicator
    must not be reported as "changed" just because time passed."""
    run(db, DOMAIN)
    before = db.execute(text("SELECT verdict, threat_score FROM observables WHERE value = :v"), {"v": DOMAIN}).one()
    age(db, 500)
    case(db, DOMAIN)
    assert db.execute(text("SELECT verdict, threat_score FROM observables WHERE value = :v"), {"v": DOMAIN}).one() == before
