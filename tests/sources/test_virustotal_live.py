"""Live checks against the real VirusTotal API. Opt-in: `pytest -m network`.

Never runs in CI or in `make test`: it spends real quota (4/min, 500/day) and needs
a key. It exists to answer one question the recordings cannot - does the adapter,
as written, still work against the API as it is TODAY? If VirusTotal changes a
field, this fails first; then re-record the fixtures with `scripts/record_golden.py`
and the offline tests will show exactly what moved.
"""

from __future__ import annotations

import time

import pytest

from banteay.config import secret
from banteay.indicators import detect
from banteay.sources import VirusTotalAdapter

pytestmark = pytest.mark.network

KEY = secret("VIRUSTOTAL_API_KEY")
needs_key = pytest.mark.skipif(not KEY, reason="VIRUSTOTAL_API_KEY is not set")


@needs_key
def test_live_domain_lookup_returns_a_valid_observation():
    o = VirusTotalAdapter().fetch(detect("facaai3.com"), api_key=KEY)
    assert o.status == "ok", o.summary
    assert o.verdict in ("malicious", "suspicious", "benign") and o.score is not None
    assert o.is_live and o.latency_ms is not None and o.http_status == 200
    assert o.facts.get("registrar") and o.raw["data"]["id"] == "facaai3.com"


@needs_key
def test_live_unknown_hash_is_not_found_and_a_real_404_is_understood():
    time.sleep(16)  # stay inside 4 requests/minute
    unknown = "891ad66ebd28bae531499b9d90f150f23bc96b82b326f67582d463652316fec6"
    o = VirusTotalAdapter().fetch(detect(unknown), api_key=KEY)
    assert o.status == "not_found" and o.http_status == 404


@needs_key
def test_live_wrong_key_is_an_error_not_a_crash():
    time.sleep(16)
    o = VirusTotalAdapter().fetch(detect("facaai3.com"), api_key="0" * 64)
    assert o.status == "error" and o.http_status in (401, 403) and o.verdict == "unknown"
