"""Evidence ageing (aggregate rule 8, ADR 0027): pure, no I/O. Exact values, then properties over
random opinions, ages and indicator types - the score and verdict must never move, and the
confidence must only ever fall with age and come back with a fresh answer."""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import math
import random

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from banteay.pipeline.aggregate import (
    DECAY_FLOOR,
    DECAY_KIND,
    DECAY_KIND_NAMES,
    DECAY_RULES,
    Opinion,
    age_days,
    aggregate,
    decay_factor,
)

pytestmark = pytest.mark.unit
NOW = dt.datetime(2026, 10, 9, 12, 0, tzinfo=dt.UTC)
VT, AB, OTX = ("virustotal", "VirusTotal", "A", 1.5), ("abuseipdb", "AbuseIPDB", "B", 1.0), ("otx", "AlienVault OTX", "C", 0.8)
PUBLISHERS = [{"source": "cisco-talos", "name": "Cisco Talos", "grade": "A", "weight": 1.0},
              {"source": "the-record", "name": "The Record", "grade": "C", "weight": 0.6}]


def op(src, verdict, score, *, days: float | None = 0, status="ok", benign=False):
    slug, name, grade, weight = src
    checked = None if days is None else NOW - dt.timedelta(days=days)
    return Opinion(slug, name, grade, weight, status, verdict, score, "", benign, checked)


def facaai3(days: float, **kw):
    return aggregate([op(VT, "malicious", 100, days=days), op(OTX, "malicious", 90, days=days),
                      op(AB, "unknown", None, days=days)], now=NOW, **kw)


# ======================================================================= the factor
@pytest.mark.parametrize("ioc_type, age, expected", [
    ("ipv4", 0, 1.0), ("ipv4", 7, 1.0), ("ipv4", 37, 0.5), ("ipv4", 67, 0.25), ("ipv4", 10_000, DECAY_FLOOR),
    ("ipv6", 37, 0.5), ("cidr", 37, 0.5), ("url", 37, 0.5),
    ("domain", 30, 1.0), ("domain", 120, 0.5), ("domain", 210, 0.25),
    ("sha256", 10_000, 1.0), ("md5", 10_000, 1.0), ("sha1", 10_000, 1.0), ("sha512", 10_000, 1.0),
    ("email", 10_000, 1.0), ("cve", 10_000, 1.0), (None, 10_000, 1.0), ("", 10_000, 1.0), ("nonsense", 500, 1.0),
    ("ipv4", None, 1.0), ("ipv4", math.inf, 1.0), ("ipv4", math.nan, 1.0),
])
def test_decay_factor_exact_values(ioc_type, age, expected):
    assert decay_factor(ioc_type, age) == pytest.approx(expected)


def test_ips_age_faster_than_domains_and_hashes_never():
    for age in (10, 40, 90, 180, 365):
        assert decay_factor("ipv4", age) <= decay_factor("domain", age) <= decay_factor("sha256", age) == 1.0


def test_every_decaying_type_has_a_rule():
    assert set(DECAY_KIND.values()) == set(DECAY_RULES) == set(DECAY_KIND_NAMES)
    assert all(grace >= 0 and half > 0 for grace, half in DECAY_RULES.values())


@given(st.sampled_from([*DECAY_KIND, "sha256", "keyword", "asn"]), st.floats(0, 1e7), st.floats(0, 1e7))
def test_the_factor_is_bounded_and_never_rises_with_age(ioc_type, a, b):
    lo, hi = sorted((a, b))
    f_lo, f_hi = decay_factor(ioc_type, lo), decay_factor(ioc_type, hi)
    assert DECAY_FLOOR <= f_hi <= f_lo <= 1.0


# ======================================================================= age
def test_age_is_clamped_naive_is_utc_and_unknown_is_none():
    assert age_days(NOW + dt.timedelta(seconds=3), NOW) == 0.0, "a lookup's `now` precedes its own answers"
    assert age_days(NOW.replace(tzinfo=None) - dt.timedelta(days=2), NOW) == pytest.approx(2)
    assert age_days(NOW - dt.timedelta(days=2), NOW.replace(tzinfo=None)) == pytest.approx(2)
    assert age_days(None, NOW) is None and age_days(NOW, None) is None
    other_zone = NOW.astimezone(dt.timezone(dt.timedelta(hours=7)))      # Phnom Penh: same instant
    assert age_days(other_zone, NOW) == 0.0


def test_extreme_dates_do_not_overflow():
    assert decay_factor("ipv4", age_days(dt.datetime.min.replace(tzinfo=dt.UTC), NOW)) == DECAY_FLOOR
    assert age_days(dt.datetime.max.replace(tzinfo=dt.UTC), NOW) == 0.0


# ======================================================================= the aggregate, real cases
def test_within_the_grace_period_nothing_changes():
    fresh, week = facaai3(0, ioc_type="domain"), facaai3(29, ioc_type="domain")
    assert (week.verdict, week.score, week.confidence) == (fresh.verdict, fresh.score, fresh.confidence) == ("malicious", 97, 61)
    assert week.decay["applied"] is False and not any("Evidence ageing" in r for r in week.rationale)


def test_an_old_domain_keeps_its_score_and_loses_confidence():
    old = facaai3(210, ioc_type="domain")
    assert (old.verdict, old.score, old.disagreement) == ("malicious", 97, False), "the sources' answer is not rewritten"
    assert old.confidence < 61 and old.decay["applied"] and old.decay["confidence_before"] == 61
    assert old.decay["newest_age_days"] == old.decay["oldest_age_days"] == 210
    line = next(r for r in old.rationale if r.startswith("Evidence ageing"))
    assert f"from 61% to {old.confidence}%" in line and "210 days old" in line and "Refresh" in line


def test_the_same_age_costs_an_ip_more_than_a_domain_and_a_hash_nothing():
    ip, domain, file = (facaai3(90, ioc_type=t).confidence for t in ("ipv4", "domain", "sha256"))
    assert ip < domain < file == 61


def test_one_fresh_source_keeps_the_confidence_up():
    """A partial refresh: VirusTotal answered today, OTX's answer is 200 days old."""
    mixed = aggregate([op(VT, "malicious", 100, days=0), op(OTX, "malicious", 90, days=200)], now=NOW, ioc_type="ipv4")
    both_old = aggregate([op(VT, "malicious", 100, days=200), op(OTX, "malicious", 90, days=200)], now=NOW, ioc_type="ipv4")
    assert both_old.confidence < mixed.confidence < mixed.decay["confidence_before"]
    assert mixed.decay["newest_age_days"] == 0 and mixed.decay["oldest_age_days"] == 200
    ages = {o["source"]: (o["age_days"], o["decay_factor"]) for o in mixed.as_dict()["opinions"]}
    assert ages == {"virustotal": (0, 1.0), "otx": (200, DECAY_FLOOR)}


def test_report_corroboration_ages_with_the_freshest_source():
    fresh = facaai3(0, ioc_type="ipv4", publishers=PUBLISHERS)
    old = facaai3(400, ioc_type="ipv4", publishers=PUBLISHERS)
    assert fresh.corroborated_by == old.corroborated_by == ("Cisco Talos",)
    assert old.confidence < old.decay["confidence_before"] == fresh.confidence
    # Both sources at the floor (0.1) and Talos scaled by the freshest factor (also 0.1); all agree:
    # evidence = (1.5 + 0.8) * 0.1 + 0.5 * 1.0 * 0.1 = 0.28  ->  0.28 / 1.78 = 16 %. Unscaled it would be 33 %.
    assert old.confidence == 16


def test_without_now_or_checked_at_nothing_decays():
    """Opt-in: every caller that does not pass `now` sees exactly the old behaviour."""
    no_now = aggregate([op(VT, "malicious", 100, days=500)], ioc_type="ipv4")
    no_date = aggregate([op(VT, "malicious", 100, days=None)], now=NOW, ioc_type="ipv4")
    assert no_now.confidence == no_date.confidence == aggregate([op(VT, "malicious", 100)]).confidence
    assert no_now.decay is None and no_now.as_dict()["decay"] is None
    assert no_date.decay["applied"] is False and no_date.decay["newest_age_days"] is None


def test_no_opinion_has_no_decay_to_report():
    a = aggregate([op(AB, "unknown", None, days=900)], now=NOW, ioc_type="ipv4")
    assert (a.verdict, a.confidence, a.decay) == ("unknown", 0, None)


def test_a_benign_answer_ages_too():
    """An address that was clean in March can be a C2 server now: confidence in "benign" ages as well."""
    a = aggregate([op(VT, "benign", 0, days=120)], now=NOW, ioc_type="ipv4")
    assert a.verdict == "benign" and a.confidence < a.decay["confidence_before"]


def test_the_case_file_form_is_json_safe_and_carries_no_per_source_list_twice():
    d = facaai3(300, ioc_type="ipv4").as_dict()
    json.dumps(d, allow_nan=False)
    assert "sources" not in d["decay"], "per-source ages ride on each opinion line instead"
    assert set(d["decay"]) == {"applied", "kind", "grace_days", "half_life_days", "floor", "confidence_before",
                               "newest_age_days", "oldest_age_days"}


# ======================================================================= properties
SOURCES = [VT, AB, OTX, ("x1", "X1", "D", 0.0), ("x2", "X2", "F", 0.3), ("x3", "X3", "A", 2.0)]
VERDICTS = ["malicious", "suspicious", "benign", "unknown"]
TYPES = ["ipv4", "ipv6", "url", "domain", "sha256", "md5", "email", "keyword", None]


@st.composite
def opinion_sets(draw):
    chosen = draw(st.lists(st.sampled_from(SOURCES), min_size=1, max_size=len(SOURCES), unique=True))
    out = []
    for src in chosen:
        verdict = draw(st.sampled_from(VERDICTS))
        score = draw(st.one_of(st.none(), st.integers(0, 100)))
        days = draw(st.one_of(st.none(), st.floats(-5, 20_000, allow_nan=False)))
        status = draw(st.sampled_from(["ok", "ok", "ok", "not_found", "error", "rate_limited"]))
        out.append(op(src, verdict, score, days=days, status=status, benign=draw(st.booleans())))
    return out


FUZZ = settings(max_examples=3000, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(opinion_sets(), st.sampled_from(TYPES), st.booleans())
def test_age_never_moves_the_score_verdict_or_anything_but_the_confidence(opinions, ioc_type, with_reports):
    pubs = PUBLISHERS if with_reports else None
    aged = aggregate(opinions, pubs, now=NOW, ioc_type=ioc_type)
    plain = aggregate(opinions, pubs)
    assert (aged.verdict, aged.score, aged.disagreement, aged.benign_context) == \
           (plain.verdict, plain.score, plain.disagreement, plain.benign_context)
    assert aged.opinions == plain.opinions and aged.silent == plain.silent and aged.corroborated_by == plain.corroborated_by
    assert isinstance(aged.confidence, int) and 0 <= aged.confidence <= plain.confidence <= 100
    if aged.decay is not None:
        assert aged.decay["confidence_before"] == plain.confidence
        assert aged.decay["applied"] == (aged.confidence < plain.confidence)
        assert any(r.startswith("Evidence ageing") for r in aged.rationale) == aged.decay["applied"]
    json.dumps(aged.as_dict(), allow_nan=False, default=str)


@FUZZ
@given(opinion_sets(), st.sampled_from(TYPES), st.integers(0, 2**32 - 1))
def test_the_order_opinions_arrive_in_does_not_matter(opinions, ioc_type, seed):
    shuffled = list(opinions)
    random.Random(seed).shuffle(shuffled)
    a, b = aggregate(opinions, now=NOW, ioc_type=ioc_type), aggregate(shuffled, now=NOW, ioc_type=ioc_type)
    assert a.as_dict() == b.as_dict()


@FUZZ
@given(opinion_sets(), st.sampled_from(TYPES), st.data())
def test_making_one_answer_older_never_raises_the_confidence(opinions, ioc_type, data):
    i = data.draw(st.integers(0, len(opinions) - 1))
    extra = data.draw(st.floats(0, 5000, allow_nan=False))
    target = opinions[i]
    assume(target.checked_at is not None)
    older = list(opinions)
    older[i] = dataclasses.replace(target, checked_at=target.checked_at - dt.timedelta(days=extra))
    assert aggregate(older, PUBLISHERS, now=NOW, ioc_type=ioc_type).confidence <= \
           aggregate(opinions, PUBLISHERS, now=NOW, ioc_type=ioc_type).confidence


@FUZZ
@given(opinion_sets(), st.sampled_from(TYPES))
def test_a_refresh_that_gets_the_same_answers_restores_the_confidence(opinions, ioc_type):
    refreshed = [dataclasses.replace(o, checked_at=NOW) for o in opinions]
    assert aggregate(refreshed, PUBLISHERS, now=NOW, ioc_type=ioc_type).confidence == aggregate(opinions, PUBLISHERS).confidence


@FUZZ
@given(opinion_sets(), st.sampled_from(["sha256", "md5", "sha1", "sha512", "email", "keyword", None]))
def test_types_that_never_decay_are_untouched_at_any_age(opinions, ioc_type):
    aged = aggregate(opinions, PUBLISHERS, now=NOW, ioc_type=ioc_type)
    assert aged.confidence == aggregate(opinions, PUBLISHERS).confidence
    assert aged.decay is None or aged.decay["applied"] is False


@FUZZ
@given(opinion_sets(), st.sampled_from(TYPES))
def test_the_reported_ages_match_the_inputs(opinions, ioc_type):
    a = aggregate(opinions, now=NOW, ioc_type=ioc_type)
    if a.decay is None:
        return
    for line in a.as_dict()["opinions"]:
        o = next(x for x in opinions if x.source == line["source"])
        expected = age_days(o.checked_at, NOW)
        assert line["age_days"] == (None if expected is None else int(expected))
        assert line["decay_factor"] == round(decay_factor(ioc_type, expected), 3)
        assert DECAY_FLOOR <= line["decay_factor"] <= 1
