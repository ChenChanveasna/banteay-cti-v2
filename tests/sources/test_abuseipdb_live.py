"""Live checks against the real AbuseIPDB API. Opt-in: `pytest -m network`.
Spends real quota (1,000 checks/day) and needs a key; never runs in CI."""

from __future__ import annotations

import pytest

from banteay.config import secret
from banteay.indicators import detect
from banteay.sources import AbuseIPDBAdapter

pytestmark = pytest.mark.network
KEY = secret("ABUSEIPDB_API_KEY")
needs_key = pytest.mark.skipif(not KEY, reason="ABUSEIPDB_API_KEY is not set")


@needs_key
def test_live_lookup_returns_a_valid_observation_and_quota_headers():
    o = AbuseIPDBAdapter().fetch(detect("8.8.8.8"), api_key=KEY)
    assert o.status == "ok", o.summary
    assert o.verdict == "benign" and o.facts["country"] == "US"
    assert o.evidence["volatile"]["rate_limit"].get("limit"), "the free tier reports its daily limit"


@needs_key
def test_live_wrong_key_is_a_clean_error():
    o = AbuseIPDBAdapter().fetch(detect("8.8.8.8"), api_key="0" * 80)
    assert o.status == "error" and o.http_status == 401 and o.verdict == "unknown"
