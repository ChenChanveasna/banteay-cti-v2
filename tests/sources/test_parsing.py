"""The shared read-untrusted-JSON helpers must be TOTAL: whatever they are given,
they return a neutral value instead of raising."""

from __future__ import annotations

import datetime as dt

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.sources.parsing import (
    as_dict,
    as_list,
    dig,
    hostname,
    non_negative_int,
    to_datetime,
    to_iso,
)

pytestmark = [pytest.mark.unit, pytest.mark.fuzz]
FUZZ = settings(max_examples=500, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
ANYTHING = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=30) | st.binary(max_size=8),
    lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=5), c, max_size=3), max_leaves=10)


def test_dig():
    doc = {"a": {"b": [10, {"c": 5}]}}
    assert dig(doc, "a", "b", 1, "c") == 5
    assert dig(doc, "a", "x", default="d") == "d" and dig(doc, "a", "b", 9) is None and dig(None, "a") is None
    assert dig("text", "a") is None and dig(5, 0) is None


def test_as_dict_and_list():
    assert as_dict({"a": 1}) == {"a": 1} and as_dict(None) == {} and as_dict([1]) == {} and as_dict("x") == {}
    assert as_list([1]) == [1] and as_list(None) == [] and as_list({"a": 1}) == []


@pytest.mark.parametrize("value, expected", [
    (1779444906, dt.datetime(2026, 5, 22, 10, 15, 6, tzinfo=dt.UTC)),
    (1779444906.0, dt.datetime(2026, 5, 22, 10, 15, 6, tzinfo=dt.UTC)),
    ("2026-09-20T03:46:50+00:00", dt.datetime(2026, 9, 20, 3, 46, 50, tzinfo=dt.UTC)),
    ("2026-09-20T03:46:50Z", dt.datetime(2026, 9, 20, 3, 46, 50, tzinfo=dt.UTC)),
    ("2027-04-10 15:07:30", dt.datetime(2027, 4, 10, 15, 7, 30, tzinfo=dt.UTC)),
    ("2026-09-20T05:46:50+02:00", dt.datetime(2026, 9, 20, 3, 46, 50, tzinfo=dt.UTC)),
])
def test_to_datetime_accepts_the_shapes_the_sources_send(value, expected):
    assert to_datetime(value) == expected


@pytest.mark.parametrize("value", [None, "", 0, True, False, "yesterday", "9999-99-99", 10**30, -10**30, float("nan"),
                                   float("inf"), [], {}, b"1"])
def test_to_datetime_rejects_the_rest_quietly(value):
    assert to_datetime(value) is None and to_iso(value) is None


def test_hostname():
    assert hostname(" NS1.Example.COM. ") == "ns1.example.com"
    assert hostname("") is None and hostname("  ") is None and hostname(None) is None and hostname(5) is None


@pytest.mark.parametrize("value, ok", [(0, True), (5, True), (10, True), (11, False), (-1, False), (True, False),
                                       (1.0, False), ("5", False), (None, False), (float("nan"), False)])
def test_non_negative_int(value, ok):
    assert (non_negative_int(value, maximum=10) is not None) is ok


@FUZZ
@given(ANYTHING)
def test_every_helper_is_total(value):
    dig(value, "a", 0, "b")
    assert isinstance(as_dict(value), dict) and isinstance(as_list(value), list)
    result = to_datetime(value)
    assert result is None or result.tzinfo is not None
    assert to_iso(value) is None or isinstance(to_iso(value), str)
    assert hostname(value) is None or isinstance(hostname(value), str)
    n = non_negative_int(value, maximum=100)
    assert n is None or 0 <= n <= 100
