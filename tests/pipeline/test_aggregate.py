"""Aggregation: several opinions -> one verdict, with reasons. Pure, no I/O."""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.pipeline.aggregate import (
    Opinion,
    aggregate,
    benign_context_from,
)

pytestmark = pytest.mark.unit
VT, AB, OTX = ("virustotal", "VirusTotal", "A", 1.5), ("abuseipdb", "AbuseIPDB", "B", 1.0), ("otx", "AlienVault OTX", "C", 0.8)


def op(src, verdict, score, status="ok", benign=False, summary=""):
    slug, name, grade, weight = src
    return Opinion(slug, name, grade, weight, status, verdict, score, summary, benign)


# ------------------------------------------------------------- the real cases
def test_facaai3_vt_and_otx_malicious_abuseipdb_silent():
    a = aggregate([op(VT, "malicious", 100), op(OTX, "malicious", 90), op(AB, "unknown", None)])
    assert (a.verdict, a.score, a.disagreement) == ("malicious", 97, False)
    assert [o.source for o in a.opinions] == ["virustotal", "otx"], "heaviest weight first"
    assert [o.source for o in a.silent] == ["abuseipdb"]
    assert any("silence is not innocence" in line for line in a.rationale)


def test_silence_never_drags_a_verdict_towards_clean():
    """The reason AbuseIPDB's 'no reports' is `unknown`, not `benign`."""
    with_silence = aggregate([op(VT, "malicious", 100), op(AB, "unknown", None)])
    alone = aggregate([op(VT, "malicious", 100)])
    assert (with_silence.verdict, with_silence.score) == (alone.verdict, alone.score) == ("malicious", 100)


def test_conflict_is_surfaced_not_averaged_away():
    a = aggregate([op(VT, "malicious", 100), op(OTX, "benign", 0)])
    assert (a.verdict, a.score, a.disagreement) == ("suspicious", 65, True)
    assert a.confidence < 30, "a conflict must be low-confidence"
    conflict = next(line for line in a.rationale if line.startswith("SOURCES DISAGREE"))
    assert "VirusTotal say malicious" in conflict and "AlienVault OTX say benign" in conflict


def test_all_benign():
    a = aggregate([op(VT, "benign", 0), op(AB, "benign", 0), op(OTX, "benign", 0)])
    assert (a.verdict, a.score, a.disagreement) == ("benign", 0, False)
    assert a.confidence > 60


def test_no_opinion_at_all_is_unknown_with_an_explanation():
    a = aggregate([op(VT, "unknown", None, status="no_key"), op(OTX, "unknown", None), op(AB, "unknown", None, status="rate_limited")])
    assert (a.verdict, a.score, a.confidence) == ("unknown", None, 0)
    assert a.rationale[0] == "No source has an opinion yet."
    assert "no key" in a.rationale[1] and "rate limited" in a.rationale[1]


def test_an_empty_input_is_unknown():
    a = aggregate([])
    assert (a.verdict, a.score, a.confidence, a.opinions, a.silent) == ("unknown", None, 0, (), ())


@pytest.mark.parametrize("status", ["not_found", "error", "rate_limited", "no_key", "unsupported"])
def test_only_an_ok_answer_can_carry_an_opinion(status):
    a = aggregate([op(VT, "malicious", 100, status=status)])
    assert a.verdict == "unknown" and len(a.silent) == 1 and not a.opinions


# ------------------------------------------------------------- thresholds
@pytest.mark.parametrize("score, verdict", [(0, "benign"), (29, "benign"), (30, "suspicious"), (69, "suspicious"),
                                            (70, "malicious"), (100, "malicious")])
def test_verdict_thresholds(score, verdict):
    assert aggregate([op(VT, "suspicious", score)]).verdict == verdict


def test_a_missing_score_falls_back_to_the_verdicts_default():
    assert aggregate([op(VT, "malicious", None)]).score == 90
    assert aggregate([op(VT, "benign", None)]).score == 0


def test_weights_decide_who_wins_a_split():
    heavy_malicious = aggregate([op(VT, "malicious", 100), op(OTX, "benign", 0)])
    heavy_benign = aggregate([op(VT, "benign", 0), op(OTX, "malicious", 100)])
    assert heavy_malicious.score > 50 > heavy_benign.score


# ------------------------------------------------------------- confidence
def test_confidence_rises_with_independent_agreeing_evidence():
    one = aggregate([op(VT, "malicious", 100)]).confidence
    two = aggregate([op(VT, "malicious", 100), op(OTX, "malicious", 90)]).confidence
    three = aggregate([op(VT, "malicious", 100), op(OTX, "malicious", 90), op(AB, "malicious", 95)]).confidence
    assert one < two < three <= 100 and one == 50


def test_a_grade_a_source_alone_is_not_certainty():
    assert aggregate([op(VT, "malicious", 100)]).confidence == 50
    assert any("Confidence 50%" in line and "1 source " in line for line in aggregate([op(VT, "malicious", 100)]).rationale)


def test_the_rationale_names_every_counted_source_with_its_reason():
    a = aggregate([op(VT, "malicious", 100, summary="14 of 89 engines"), op(OTX, "malicious", 90, summary="4 pulses")])
    text = "\n".join(a.rationale)
    assert "VirusTotal (grade A, weight 1.5): malicious 100/100 - 14 of 89 engines" in text and "4 pulses" in text


# ------------------------------------------------------------- benign context
def test_benign_context_is_reported_from_the_opinions_that_voted():
    assert aggregate([op(OTX, "benign", 0, benign=True), op(VT, "benign", 0)]).benign_context
    assert not aggregate([op(OTX, "benign", 0), op(VT, "benign", 0)]).benign_context


@pytest.mark.parametrize("slug, evidence, expected", [
    ("otx", {"benign_infrastructure": True}, True), ("otx", {"benign_infrastructure": False}, False), ("otx", {}, False),
    ("abuseipdb", {"is_whitelisted": True}, True), ("abuseipdb", {"is_whitelisted": False}, False),
    ("virustotal", {"popularity_ranks": {"Alexa": 1, "Majestic": 5}}, True),
    ("virustotal", {"popularity_ranks": {"Alexa": 1}}, False),               # one list is not enough
    ("virustotal", {"popularity_ranks": {"Alexa": 5000, "Majestic": 9000}}, False),
    ("virustotal", {"popularity_ranks": "x"}, False), ("virustotal", None, False), ("nobody", {"x": 1}, False),
])
def test_benign_context_from_each_sources_own_evidence(slug, evidence, expected):
    assert benign_context_from(slug, evidence) is expected


# ------------------------------------------------------------- properties
FUZZ = settings(max_examples=400, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
SOURCES = st.sampled_from([VT, AB, OTX])
OPINION = st.builds(
    lambda s, verdict, score, status: op(s, verdict, score, status),
    SOURCES, st.sampled_from(["unknown", "benign", "suspicious", "malicious"]),
    st.one_of(st.none(), st.integers(-50, 200)), st.sampled_from(["ok", "ok", "ok", "not_found", "error", "no_key", "rate_limited"]))


@FUZZ
@given(st.lists(OPINION, max_size=8))
def test_aggregate_is_total_bounded_and_order_independent(opinions):
    a = aggregate(opinions)
    assert a.verdict in ("unknown", "benign", "suspicious", "malicious")
    assert a.score is None or 0 <= a.score <= 100
    assert 0 <= a.confidence <= 100
    assert (a.verdict == "unknown") == (a.score is None) == (not a.opinions)
    assert a.rationale, "there is always a reason"
    reversed_ = aggregate(list(reversed(opinions)))
    assert (a.verdict, a.score, a.confidence, a.disagreement) == (reversed_.verdict, reversed_.score, reversed_.confidence, reversed_.disagreement)


@FUZZ
@given(st.lists(OPINION, min_size=1, max_size=8))
def test_adding_silence_never_changes_the_verdict(opinions):
    base = aggregate(opinions)
    with_silence = aggregate([*opinions, op(AB, "unknown", None), op(OTX, "unknown", None, status="no_key")])
    assert (with_silence.verdict, with_silence.score, with_silence.confidence) == (base.verdict, base.score, base.confidence)


# ---- rule 6: reports corroborate, they do not vote
TALOS = {"source": "cisco-talos", "name": "Cisco Talos", "grade": "B", "weight": 0.9}
CISA = {"source": "cisa-advisories", "name": "CISA Advisories", "grade": "A", "weight": 1.0}
MSFT = {"source": "microsoft-security-blog", "name": "Microsoft Security Blog", "grade": "B", "weight": 0.9}
NEWS = {"source": "the-hacker-news", "name": "The Hacker News", "grade": "C", "weight": 0.8}


def test_a_report_raises_confidence_but_never_the_score_or_verdict():
    alone = aggregate([op(VT, "malicious", 100)])
    backed = aggregate([op(VT, "malicious", 100)], [TALOS])
    assert (backed.verdict, backed.score) == (alone.verdict, alone.score)
    assert backed.confidence > alone.confidence and backed.corroborated_by == ("Cisco Talos",)
    assert "corroborated by reports from Cisco Talos" in backed.rationale[-1]


def test_a_report_cannot_create_a_verdict_or_back_a_benign_or_disputed_one():
    assert aggregate([], [TALOS]).verdict == "unknown"
    assert aggregate([op(VT, "benign", 0)], [TALOS]).corroborated_by == ()
    split = [op(VT, "malicious", 100), op(OTX, "benign", 0)]
    assert aggregate(split, [TALOS]).confidence == aggregate(split).confidence


def test_only_graded_publishers_count_and_at_most_two():
    base = [op(VT, "malicious", 100)]
    assert aggregate(base, [NEWS]).confidence == aggregate(base).confidence, "grade C news does not corroborate"
    two = aggregate(base, [CISA, TALOS])
    assert aggregate(base, [CISA, TALOS, MSFT]).confidence == two.confidence
    assert two.confidence < 100
