"""urlscan.io search (ADR 0043), offline, against answers recorded without a key on 2026-10-18.

The decisions under test: one GET search, never a scan submission; the value is quoted in the query;
the key is sent only when there is one, in the `API-Key` header; the answer is context (no verdict,
no score); the page's server address becomes an edge, the files a URL made the browser download
become edges; no scans is `not_found`; internal values are never searched.
"""

from __future__ import annotations

import pytest
from adapter_helpers import FAKE_KEY, assert_well_formed, corrupt, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import IocType, RelType, detect
from banteay.sources import URLScanAdapter
from banteay.sources.urlscan import query_for

pytestmark = pytest.mark.contract
URL = "https://gitlab.com/brisslands/decode/-/raw/main/ZPHX0SR08XD4.exe"
URL_FIXTURE = "urlscan_url_https___gitlab.com_brisslands_decode_-_raw_main_ZPHX0SR08XD4.exe.json"
CF_IPV6 = "2606:4700:90:0:f22e:fbec:5bed:a9b9"


def ask(value: str, fixture: str, key: str | None = None, status: int = 200):
    rec = replying(status, golden(fixture))
    return URLScanAdapter(rec.client).fetch(detect(value), api_key=key), rec


def test_a_domain_is_one_search_of_the_pages_on_it_and_never_a_scan():
    o, rec = ask("gitlab.com", "urlscan_domain_gitlab.com.json")
    (req,) = rec.requests
    assert req.method == "GET" and req.url.path == "/api/v1/search/"
    assert dict(req.url.params) == {"q": 'page.domain:"gitlab.com"', "size": "10"}
    assert "API-Key" not in req.headers, "no key: none is sent (anonymous search works)"
    assert (o.status, o.verdict, o.score) == ("ok", "unknown", None), "context only: never an opinion"
    assert "8365 public scans in the last 30 days" in o.summary
    assert len(o.evidence["scans"]) == 10 and o.evidence["scans"][0]["screenshot"].startswith("https://urlscan.io/screenshots/")
    assert {r.rel_type for r in o.relations} == {RelType.RESOLVES_TO} and o.relations[0].attributes["seen_by"] == "urlscan.io scan"


def test_a_url_brings_its_server_and_the_file_it_made_the_browser_download():
    o, rec = ask(URL, URL_FIXTURE)
    assert rec.requests[0].url.params["q"] == f'page.url:"{URL}"'
    assert (RelType.HOSTED_ON, "out", CF_IPV6) in {(r.rel_type, r.direction, r.target_value) for r in o.relations}
    (download,) = [r for r in o.relations if r.rel_type is RelType.DOWNLOADS_FROM]
    assert (download.direction, download.target_value) == ("in", "e1deea1ed7bb74a68f6fefedc1859ee7aeb8f5a0565bd6b749fe06f1f4bf8be8")
    assert "submitted by urlhaus" in o.summary and "download 1 file" in o.summary
    assert o.evidence_url.startswith("https://urlscan.io/result/")


def test_an_address_search_works_for_ipv6_too():
    o, rec = ask(CF_IPV6, f"urlscan_ip_{CF_IPV6.replace(':', '_')}.json")
    assert rec.requests[0].url.params["q"] == f'page.ip:"{CF_IPV6}"' and o.status == "ok" and o.relations == []


@pytest.mark.parametrize("value, fixture", [("facaai3.com", "urlscan_domain_facaai3.com.json"),
                                            ("45.153.34.235", "urlscan_ip_45.153.34.235.json")])
def test_no_scans_is_not_found_and_says_the_window(value: str, fixture: str):
    o, _ = ask(value, fixture)
    assert (o.status, o.verdict) == ("not_found", "unknown") and "in the last 30 days" in o.summary


def test_a_key_is_sent_when_there_is_one_and_nowhere_else():
    o, rec = ask("gitlab.com", "urlscan_domain_gitlab.com.json", key=FAKE_KEY)
    assert rec.requests[0].headers["API-Key"] == FAKE_KEY and FAKE_KEY not in str(rec.requests[0].url)
    assert FAKE_KEY not in o.model_dump_json()


@pytest.mark.parametrize("value", ['http://evil.example/a"b', 'http://evil.example/x"OR"page.domain:"y'])
def test_a_quote_cannot_break_out_of_the_query(value: str):
    q = query_for(detect(value))
    field, _, quoted = q.partition(":")
    assert field == "page.url" and quoted.startswith('"') and quoted.endswith('"')
    assert '"' not in quoted[1:-1].replace('\\"', ""), f"an unescaped quote ends the value early: {q}"


@pytest.mark.parametrize("value", ["10.0.0.5", "dc01.corp.local", "http://192.168.1.1/x"])
def test_internal_values_are_never_searched(value: str):
    rec = replying(200, {})
    assert URLScanAdapter(rec.client).fetch(detect(value), api_key=None).status == "unsupported" and rec.requests == []


@pytest.mark.parametrize("status, body, expect", [
    (403, {"message": "Your current plan does not allow you to search field 'x'", "status": 403}, "error"),
    (429, {"message": "Rate limit exceeded", "status": 429}, "rate_limited"),
    (200, {"results": "nope"}, "error"),
    (200, "<html>", "error"),
])
def test_refusals_and_junk_are_non_answers(status, body, expect):
    o = URLScanAdapter(replying(status, body).client).fetch(detect("gitlab.com"), api_key=None)
    assert o.status == expect and o.verdict == "unknown" and o.relations == []


def test_hashes_and_cves_are_not_covered():
    assert not URLScanAdapter().supports(detect("a" * 64)) and not URLScanAdapter().supports(detect("CVE-2021-44228"))
    assert URLScanAdapter().supports(detect(CF_IPV6)) and detect(CF_IPV6).type is IocType.IPV6


@settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(st.sampled_from([("gitlab.com", "urlscan_domain_gitlab.com.json"), (URL, URL_FIXTURE)]),
       st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_answers_never_raise(case, rnd, n):
    value, name = case
    assert_well_formed(URLScanAdapter(replying(200, corrupt(golden(name), rnd, n)).client).fetch(detect(value), api_key=None))
