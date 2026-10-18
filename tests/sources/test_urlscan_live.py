"""Live check against the real urlscan.io search. Opt-in: `pytest -m network`. Keyless (30 searches a
minute per address); never submits a scan."""

from __future__ import annotations

import pytest

from banteay.config import secret
from banteay.indicators import detect
from banteay.sources import URLScanAdapter

pytestmark = pytest.mark.network


def test_live_search_of_a_busy_domain_is_context_with_scans():
    o = URLScanAdapter().fetch(detect("gitlab.com"), api_key=secret("URLSCAN_API_KEY") or None)
    assert o.status == "ok" and o.verdict == "unknown" and o.score is None, o.summary
    assert o.evidence["scans"] and o.evidence["total"] > 0
