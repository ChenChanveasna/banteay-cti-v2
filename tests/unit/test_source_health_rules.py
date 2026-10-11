"""Source health rules (pipeline/health.py): what counts as a request, and what makes a source
degraded or failing.

The decisions under test: only requests really sent count (switched off, no key, unsupported value
are not requests; our own budget refusing is counted apart, never as the source's failure); a
timeout is an error and counted apart; failures in a row at the end make a source failing even
with few requests; a failure rate needs enough requests to mean anything; a source that answers
but close to (or past) its timeout is degraded; the first matching rule wins.
"""

from __future__ import annotations

import datetime as dt

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from banteay.pipeline.health import (
    DEGRADED_FAILURE_RATE,
    FAILING_STREAK,
    MIN_REQUESTS,
    Attempt,
    SourceHealth,
    _percentile,
    classify,
    summarise,
)

pytestmark = pytest.mark.unit
T0 = dt.datetime(2026, 10, 1, tzinfo=dt.UTC)


def ev(status: str | None, *, live: bool | None = True, latency: int | None = 500, message: str = "", **detail) -> dict:
    d = {**({"status": status} if status else {}), **({"live": live} if live is not None else {}),
         **({"latency_ms": latency} if latency is not None else {}), **detail}
    return {"source": "otx", "at": T0, "level": "error" if status == "error" else "info", "message": message,
            "detail": d, "kind": "lookup"}


def health(*statuses: str, latency: int = 500, timeout_s: float = 15, quota: int = 0, **kw) -> SourceHealth:
    attempts = [Attempt(T0 + dt.timedelta(minutes=i), "error" if s == "timeout" else s, latency,
                        s == "timeout", f"{s} #{i}", "lookup") for i, s in enumerate(statuses)]
    h = SourceHealth(slug="otx", name="AlienVault OTX", category="reputation", enabled=kw.get("enabled", True),
                     key_missing=kw.get("key_missing", False), timeout_seconds=timeout_s)
    return summarise(h, attempts, quota)


@pytest.mark.parametrize("event, expected", [
    (ev("ok"), "ok"), (ev("not_found"), "not_found"), (ev("error"), "error"),
    (ev("rate_limited"), "rate_limited"),                    # the provider said 429: the source's limit
    (ev("rate_limited", live=False), "quota"),                # our budget said no: not the source
    (ev("unsupported", live=False), None), (ev("no_key", live=False), None), (ev("disabled", live=None), None),
    (ev("ok", live=False), None),                             # served without a request
    (ev(None, live=None, latency=None), None),                # a note ("nothing to request")
    (ev(None, live=None, latency=None, group="resolutions"), "ok"),      # an old expansion event
    ({**ev(None, live=None, latency=None, group="resolutions"), "level": "error"}, "error"),
    (ev("ok", live=None), "ok"),                              # feed batches carry no `live`: always a request
])
def test_what_counts_as_a_request(event, expected):
    got = classify(event)
    assert (got.status if isinstance(got, Attempt) else got) == expected


def test_a_timeout_is_an_error_counted_apart():
    a = classify(ev("error", message="AlienVault OTX did not answer within 15s.", latency=15111))
    b = classify(ev("error", message="VirusTotal did not finish within 45s."))
    c = classify(ev("error", message="Could not reach X: ConnectError."))
    assert a.timeout and b.timeout and not c.timeout


def test_failures_in_a_row_make_it_failing_even_with_few_requests():
    h = health(*["ok"] * 10, *["timeout"] * FAILING_STREAK)
    assert h.status == "failing" and f"last {FAILING_STREAK} requests failed" in h.reason


def test_one_answer_ends_a_streak():
    assert health("error", "error", "error", "ok").status != "failing"


def test_a_failure_rate_needs_enough_requests():
    assert health("ok", "error").status == "ok"                     # 50% of 2 says nothing
    bad = max(1, round(DEGRADED_FAILURE_RATE * MIN_REQUESTS))
    h = health(*["error"] * bad, *["ok"] * (MIN_REQUESTS - bad))
    assert h.status == "degraded" and f"{bad} of {MIN_REQUESTS} requests failed" in h.reason


def test_slow_answers_near_or_past_the_timeout_are_degraded():
    assert health(*["ok"] * 6, latency=13_000, timeout_s=15).status == "degraded"
    past = health(*["ok"] * 6, latency=26_600, timeout_s=15)
    assert past.status == "degraded" and "beyond its 15 s timeout" in past.reason
    assert health(*["ok"] * 6, latency=5_000, timeout_s=15).status == "ok"


def test_off_no_key_and_idle_come_first():
    assert health("error", "error", "error", enabled=False).status == "off"
    assert health(key_missing=True).status == "no_key"
    idle = health(quota=4)
    assert idle.status == "idle" and "4 stopped by our own request budget" in idle.reason


def test_the_numbers():
    h = health("ok", "not_found", "error", "timeout", "rate_limited", "ok", latency=800)
    assert (h.requests, h.answered, h.errors, h.timeouts, h.throttled, h.failures) == (6, 3, 2, 1, 1, 3)
    assert h.success_rate == 0.5 and h.p50_ms == 800 and len(h.recent) == 6
    assert [r["status"] for r in h.recent] == ["ok", "not_found", "error", "timeout", "rate_limited", "ok"]
    assert h.last_failure == "rate_limited #4" and h.streak == 0


@pytest.mark.parametrize("values, q, expected", [([], 0.5, None), ([5], 0.95, 5), ([1, 2, 3, 4], 0.5, 2),
                                                  (list(range(1, 101)), 0.95, 95), ([10, 1000], 0.95, 1000)])
def test_percentile_is_nearest_rank(values, q, expected):
    assert _percentile(values, q) == expected


@settings(max_examples=1000, deadline=None)
@given(st.lists(st.sampled_from(["ok", "not_found", "error", "timeout", "rate_limited"]), max_size=60),
       st.integers(0, 60_000), st.booleans(), st.booleans(), st.integers(0, 5))
def test_any_history_gives_one_consistent_verdict(statuses, latency, enabled, key_missing, quota):
    h = health(*statuses, latency=latency, enabled=enabled, key_missing=key_missing, quota=quota)
    assert h.status in {"ok", "degraded", "failing", "idle", "off", "no_key"} and h.reason
    assert h.answered + h.failures == h.requests == len(statuses)
    if enabled and not key_missing and statuses:
        assert (h.status == "failing") == (h.streak >= FAILING_STREAK)
