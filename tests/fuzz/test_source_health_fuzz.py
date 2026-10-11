"""Any event shape in the job log - old formats, odd types, missing keys - is classified or
ignored, never raised on: one malformed event must not take the whole health page down."""

from __future__ import annotations

import datetime as dt

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from banteay.pipeline.health import Attempt, classify

pytestmark = [pytest.mark.unit, pytest.mark.fuzz]
json_ish = st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=20),
                        lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(max_size=10), inner, max_size=3),
                        max_leaves=12)
detail = st.one_of(json_ish, st.fixed_dictionaries({}, optional={
    "status": st.one_of(st.sampled_from(["ok", "not_found", "error", "rate_limited", "no_key", "unsupported"]), json_ish),
    "live": json_ish, "latency_ms": json_ish, "group": json_ish}))


@settings(max_examples=3000, deadline=None)
@given(detail, json_ish, json_ish, json_ish)
def test_any_event_is_classified_or_ignored(d, level, message, kind):
    got = classify({"source": "x", "at": dt.datetime(2026, 1, 1, tzinfo=dt.UTC), "detail": d, "level": level,
                    "message": message, "kind": kind})
    assert got is None or got == "quota" or isinstance(got, Attempt)
    if isinstance(got, Attempt):
        assert got.latency_ms is None or (type(got.latency_ms) is int and got.latency_ms >= 0)
