"""When a scheduled run sends a Telegram alert (ADR 0028, alerts/rules.py).

The decisions under test: never for a first run (the baseline), never for "nothing changed" or for
"no longer returned" alone, never for a move to `unknown`; always for a worse verdict, a new
malicious/suspicious indicator, or a new report; a failed run is its own kind of alert.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from banteay.alerts.rules import decide, worse_verdict

pytestmark = pytest.mark.unit
VERDICTS = ["malicious", "suspicious", "unknown", "benign", None]


def node(verdict: str | None, new: bool = True) -> dict:
    return {"kind": "node", "is_new": new, "detail": {"verdict": verdict}}


def report(new: bool = True) -> dict:
    return {"kind": "report", "is_new": new, "detail": {}}


def test_a_first_run_never_alerts_even_with_bad_things_in_it():
    d = decide("completed", {"first_run": True}, [node("malicious"), report()])
    assert not d.send and "baseline" in d.reasons[0]


def test_nothing_new_does_not_alert():
    d = decide("completed", {"first_run": False, "removed": 4}, [node("malicious", new=False), report(new=False)])
    assert not d.send and d.reasons == ("nothing that matters changed",)


@pytest.mark.parametrize("hits, reason", [
    ([node("malicious")], "1 new malicious or suspicious indicator"),
    ([node("suspicious"), node("malicious")], "2 new malicious or suspicious indicators"),
    ([report(), report()], "2 new reports"),
])
def test_new_bad_indicators_and_new_reports_alert(hits, reason):
    d = decide("completed_with_errors", {"first_run": False}, hits)
    assert d.send and d.kind == "run" and reason in d.reasons


def test_new_benign_or_unknown_indicators_do_not_alert():
    assert not decide("completed", {"first_run": False}, [node("benign"), node("unknown"), node(None)]).send


@pytest.mark.parametrize("before, now, alerts", [
    ("suspicious", "malicious", True), ("benign", "suspicious", True), ("unknown", "malicious", True),
    ("malicious", "suspicious", False), ("benign", "unknown", False), ("malicious", "malicious", False),
    (None, "malicious", False), ("suspicious", None, False),
])
def test_only_a_worse_verdict_alerts(before, now, alerts):
    d = decide("completed", {"first_run": False, "verdict_before": before, "verdict_now": now}, [])
    assert d.send is alerts and worse_verdict(before, now) is alerts
    if alerts:
        assert f"{before} -> {now}" in d.reasons[0]


def test_a_failed_run_is_a_failure_alert():
    d = decide("failed", {}, [])
    assert d.send and d.kind == "failure"


@settings(max_examples=500, deadline=None)
@given(st.lists(st.one_of(st.builds(node, st.sampled_from(VERDICTS), st.booleans()), st.builds(report, st.booleans())),
                max_size=20),
       st.booleans(), st.sampled_from(VERDICTS), st.sampled_from(VERDICTS))
def test_the_rules_over_random_runs(hits, first, before, now):
    d = decide("completed", {"first_run": first, "verdict_before": before, "verdict_now": now}, hits)
    new_bad = any(h["is_new"] and h["kind"] == "node" and h["detail"]["verdict"] in ("malicious", "suspicious")
                  for h in hits)
    new_report = any(h["is_new"] and h["kind"] == "report" for h in hits)
    expected = not first and (new_bad or new_report or worse_verdict(before, now))
    assert d.send is expected
    assert d.reasons, "a decision always says why"
