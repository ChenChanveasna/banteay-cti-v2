"""ThreatFox, URLhaus and MalwareBazaar must never raise, whatever abuse.ch sends (ADR 0042).

Real recordings are corrupted at random (keys deleted, wrong types, huge strings, nested junk) and
pushed through the whole adapter: HTTP mapping, `query_status`, parsing, contracts. A valid answer or
a non-answer without a verdict are the only acceptable outcomes.
"""

from __future__ import annotations

import pytest
from adapter_helpers import FAKE_KEY, assert_well_formed, corrupt, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import detect
from banteay.sources import MalwareBazaarAdapter, ThreatFoxAdapter, URLhausAdapter

pytestmark = [pytest.mark.contract, pytest.mark.fuzz]

FUZZ = settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
RUSTY = "83da0e8a179cf390198e2576f2c2a0046367e8f5b5bfa02835ba9cdaca50be97"
PAYLOAD = "18d46c6383ead81b7ba287f642958e6cd8341f3825d3bc498f7fbc868f26ccab"
CASES = [
    (ThreatFoxAdapter, "8.212.181.6", "threatfox_ioc_wildcard_8.212.181.6.json"),
    (ThreatFoxAdapter, "bociljp.online", "threatfox_ioc_bociljp.online.json"),
    (ThreatFoxAdapter, "https://ba.9nawin.org/kry/", "threatfox_ioc_https___ba.9nawin.org_kry_.json"),
    (URLhausAdapter, "http://45.153.34.235:8765/bins/dlr.mpsl", "urlhaus_url_http___45.153.34.235_8765_bins_dlr.mpsl.json"),
    (URLhausAdapter, "45.153.34.235", "urlhaus_host_45.153.34.235.json"),
    (URLhausAdapter, "gitlab.com", "urlhaus_host_gitlab.com.json"),
    (URLhausAdapter, PAYLOAD, f"urlhaus_payload_{PAYLOAD}.json"),
    (MalwareBazaarAdapter, RUSTY, f"malwarebazaar_file_{RUSTY}.json"),
]


@FUZZ
@given(st.sampled_from(CASES), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_answers_never_raise(case, rnd, n):
    adapter, value, name = case
    body = corrupt(golden(name), rnd, n)
    assert_well_formed(adapter(replying(200, body).client).fetch(detect(value), api_key=FAKE_KEY))


@FUZZ
@given(st.randoms(use_true_random=False), st.integers(1, 6))
def test_a_corrupted_related_iocs_page_never_raises(rnd, n):
    body = corrupt(golden("threatfox_hash_019a454a178d7c22cb9770d5722c1873.json"), rnd, n)
    page = ThreatFoxAdapter(replying(200, body).client).fetch_relations(
        detect("019a454a178d7c22cb9770d5722c1873"), "related_iocs", api_key=FAKE_KEY)
    assert_well_formed(page)
