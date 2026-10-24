"""ThreatFox, URLhaus and MalwareBazaar must never raise, whatever abuse.ch sends (ADR 0042).

Real recordings are corrupted at random (keys deleted, wrong types, huge strings, nested junk) and
pushed through the whole adapter: HTTP mapping, `query_status`, parsing, contracts. A valid answer or
a non-answer without a verdict are the only acceptable outcomes.
"""

from __future__ import annotations

import json

import pytest
from adapter_helpers import FAKE_KEY, assert_well_formed, corrupt, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import detect
from banteay.pipeline.casefile import sample_details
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


# ------------------------------------------------ the "Sample details" panel (casefile.sample_details)
# MalwareBazaar's vendor data reaches the lookup page as text and links: hostile answers must come out
# bounded, JSON-safe, and with links that can only be web addresses.
HOSTILE_LINKS = ["javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "\tjavascript:alert(1)",
                 "data:text/html,<script>alert(1)</script>", "vbscript:msgbox(1)", "//evil.example/x",
                 "file:///etc/passwd", "https:evil.example", "http//evil.example"]


def assert_safe_sample(sample: dict) -> None:
    json.dumps(sample, allow_nan=False)
    for k in ("signature", "origin_country", "delivery_method", "reporter", "imphash", "tlsh"):
        assert sample[k] is None or (isinstance(sample[k], str) and len(sample[k]) <= 120)
    for k in ("tags", "clamav"):    # the page calls .map() on these
        assert isinstance(sample[k], list) and len(sample[k]) <= 30 and all(isinstance(t, str) for t in sample[k])
    vendors = sample["vendors"]
    assert isinstance(vendors, dict) and len(vendors) <= 16
    for name, v in vendors.items():
        assert isinstance(name, str) and len(name) <= 40
        assert set(v) == {"verdict", "family", "link"}
        assert all(x is None or (isinstance(x, str) and len(x) <= 120) for x in v.values())
        assert v["link"] is None or v["link"].startswith(("https://", "http://"))


def mb_with_vendors(vendor_intel) -> dict:
    body = golden(f"malwarebazaar_file_{RUSTY}.json")
    body["data"][0]["vendor_intel"] = vendor_intel
    return body


@FUZZ
@given(st.randoms(use_true_random=False), st.integers(1, 6))
def test_a_corrupted_sample_record_reaches_the_ui_bounded_and_link_safe(rnd, n):
    o = MalwareBazaarAdapter(replying(200, corrupt(golden(f"malwarebazaar_file_{RUSTY}.json"), rnd, n)).client).fetch(
        detect(RUSTY), api_key=FAKE_KEY)
    assert_well_formed(o)
    if o.status == "ok":
        assert_safe_sample(sample_details(o.evidence))


_text = st.one_of(st.sampled_from(HOSTILE_LINKS), st.text(max_size=300))


@FUZZ
@given(st.dictionaries(_text, st.one_of(
    st.lists(st.dictionaries(st.sampled_from(["verdict", "status", "malware_family", "analysis_url", "link", "report_link"]),
                             st.one_of(_text, st.integers(), st.none(), st.floats(allow_nan=False))), max_size=3),
    st.dictionaries(st.sampled_from(["verdict", "threat_name", "link"]), _text), _text, st.none()), max_size=40))
def test_hostile_vendor_reports_never_raise_and_never_yield_a_script_link(vendor_intel):
    o = MalwareBazaarAdapter(replying(200, mb_with_vendors(vendor_intel)).client).fetch(detect(RUSTY), api_key=FAKE_KEY)
    assert_well_formed(o)
    if o.status == "ok":
        assert_safe_sample(sample_details(o.evidence))


def test_only_web_links_survive_and_markup_stays_plain_text():
    vendors = {f"V{i}": {"verdict": "Malicious", "analysis_url": link} for i, link in enumerate(HOSTILE_LINKS)}
    vendors["<img src=x onerror=alert(1)>"] = {"verdict": "<script>alert(1)</script>", "analysis_url": "https://ok.example/r"}
    o = MalwareBazaarAdapter(replying(200, mb_with_vendors(vendors)).client).fetch(detect(RUSTY), api_key=FAKE_KEY)
    sample = sample_details(o.evidence)
    assert_safe_sample(sample)
    assert [n for n, v in sample["vendors"].items() if v["link"]] == ["<img src=x onerror=alert(1)>"]
    # kept as text, not stripped or decoded: React renders it inert, and an analyst should see what was sent
    assert sample["vendors"]["<img src=x onerror=alert(1)>"]["verdict"] == "<script>alert(1)</script>"


@pytest.mark.parametrize("evidence", [{}, {"vendors": None}, {"vendors": "x"}, {"vendors": ["a"]},
                                      {"vendors": {"A": "x", "B": None, "C": {"link": 5}}}, {"tags": 7}])
def test_a_misshapen_stored_record_never_breaks_the_case_file(evidence):
    assert_safe_sample(sample_details(evidence))
