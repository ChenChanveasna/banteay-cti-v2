"""AbuseIPDB: parsing, policy, HTTP behaviour and never-raises fuzz - offline, against
real recordings (including the real 401 and 422 error bodies)."""

from __future__ import annotations

import httpx
import pytest
from adapter_helpers import (
    FAKE_KEY,
    Recorder,
    assert_well_formed,
    corrupt,
    golden,
    replying,
)
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import detect
from banteay.repository.observations import content_hash
from banteay.sources import AbuseIPDBAdapter
from banteay.sources.abuseipdb import SPEC, assess, parse_check

pytestmark = pytest.mark.contract

FIXTURES = {
    "silent": ("154.23.182.117", "abuseipdb_ip_154.23.182.117.json"),
    "whitelisted": ("8.8.8.8", "abuseipdb_ip_8.8.8.8.json"),
    "tor": ("185.220.101.34", "abuseipdb_ip_185.220.101.34.json"),
    "constructed": ("203.0.113.44", "abuseipdb_ip_203.0.113.44.json"),
}


def check(which: str, **kw):
    value, name = FIXTURES[which]
    return parse_check(detect(value), golden(name), latency_ms=9, **kw)


def fetch(value: str, rec: Recorder, key: str | None = FAKE_KEY):
    return AbuseIPDBAdapter(rec.client).fetch(detect(value), api_key=key)


# ------------------------------------------------- the policy, on real answers
def test_no_reports_is_silence_not_innocence():
    """154.23.182.117: score 0, 0 reports - while VirusTotal calls it malicious."""
    o = check("silent")
    assert (o.status, o.verdict, o.score) == ("ok", "unknown", None)
    assert "silence" in o.summary and "not proof" in o.summary


def test_a_whitelisted_address_is_benign_despite_many_reports():
    o = check("whitelisted")
    assert (o.verdict, o.score) == ("benign", 0)
    assert "Whitelisted" in o.summary and "203 reports" in o.summary
    assert o.facts["hostnames"] == ["dns.google"]


def test_a_tor_exit_is_flagged_as_such():
    o = check("tor")
    assert (o.verdict, o.score) == ("malicious", 100)
    assert o.facts["is_tor_exit"] is True and o.facts["abuse_reports"] == 199
    assert "Tor exit node" in o.summary and "82 distinct users" in o.summary


def test_a_sample_missing_optional_keys_still_parses():
    """The older constructed fixture has no isTor / isWhitelisted / ipVersion."""
    o = check("constructed")
    assert (o.verdict, o.score) == ("suspicious", 74)
    assert "is_tor_exit" not in o.facts and o.evidence["is_tor"] is None


@pytest.mark.parametrize("score, reports, whitelisted, expected", [
    (0, 0, False, ("unknown", None)),
    (100, 0, False, ("unknown", None)),          # reports=0 wins: nothing to base a verdict on
    (None, 5, False, ("unknown", None)),
    (0, 12, False, ("benign", 0)),               # reported, but the service itself doubts them
    (24, 12, False, ("benign", 24)),
    (25, 12, False, ("suspicious", 25)),
    (74, 12, False, ("suspicious", 74)),
    (75, 12, False, ("malicious", 75)),
    (100, 1, False, ("malicious", 100)),
    (100, 500, True, ("benign", 10)),            # whitelist beats everything
    (0, 0, True, ("benign", 0)),
    (-5, 3, False, ("benign", 0)),               # clamped
    (500, 3, False, ("malicious", 100)),
])
def test_assess_thresholds(score, reports, whitelisted, expected):
    assert assess(score, reports, whitelisted=whitelisted) == expected


def test_facts_are_typed_and_only_assert_what_is_known():
    f = check("silent").facts
    assert f == {"country": "HK", "isp": "STARCLOUD GLOBAL PTE. LTD.", "usage_type": "Data Center/Web Hosting/Transit",
                 "is_tor_exit": False, "is_hosting": True, "abuse_reports": 0}
    assert "is_hosting" not in check("whitelisted").facts, "a CDN is not asserted to be hosting or not-hosting"


def test_the_isp_domain_is_evidence_never_an_edge():
    """`domain` on an AbuseIPDB answer is the ISP's own (google.com for 8.8.8.8), not
    something this address serves - turning it into an edge would be a false link."""
    o = check("whitelisted")
    assert o.relations == [] and o.evidence["isp_domain"] == "google.com"


def test_full_response_is_kept_as_raw():
    for which, (_, name) in FIXTURES.items():
        assert check(which).raw == golden(name)


def test_evidence_url_points_at_the_check_page():
    assert check("tor").evidence_url == "https://www.abuseipdb.com/check/185.220.101.34"


# ----------------------------------------------------------- history hygiene
def test_remaining_quota_is_stored_but_never_makes_a_history_row():
    """`x-ratelimit-remaining` changes on every call; hashing it would append a row each time."""
    one = check("tor", rate_limit={"limit": "1000", "remaining": "999", "reset": "1789948800"})
    two = check("tor", rate_limit={"limit": "1000", "remaining": "412", "reset": "1789948800"})
    h = lambda o: content_hash(o.status, o.verdict, o.score, o.evidence)  # noqa: E731
    assert h(one) == h(two)
    assert one.evidence["volatile"]["rate_limit"]["remaining"] == "999"


def test_more_reports_is_a_real_change_and_does_change_the_hash():
    a = check("tor")
    body = golden(FIXTURES["tor"][1])
    body["data"]["totalReports"] += 5
    b = parse_check(detect("185.220.101.34"), body)
    h = lambda o: content_hash(o.status, o.verdict, o.score, o.evidence)  # noqa: E731
    assert h(a) != h(b)


# ------------------------------------------------------------------- HTTP
def test_a_real_answer_round_trips_and_records_the_quota_headers():
    rec = replying(200, golden(FIXTURES["tor"][1]),
                   headers={"x-ratelimit-limit": "1000", "x-ratelimit-remaining": "997", "x-ratelimit-reset": "1789948800"})
    o = fetch("185.220.101.34", rec)
    assert (o.status, o.verdict) == ("ok", "malicious") and o.is_live and o.latency_ms is not None
    assert o.evidence["volatile"]["rate_limit"] == {"limit": "1000", "remaining": "997", "reset": "1789948800"}
    assert len(rec.requests) == 1


def test_request_shape_key_header_and_window():
    rec = replying(200, golden(FIXTURES["tor"][1]))
    o = fetch("185.220.101.34", rec)
    (r,) = rec.requests
    assert r.url.path == "/api/v2/check"
    assert dict(r.url.params) == {"ipAddress": "185.220.101.34", "maxAgeInDays": "90"}
    assert r.headers["Key"] == FAKE_KEY and FAKE_KEY not in str(r.url) and FAKE_KEY not in o.model_dump_json()


def test_ipv6_is_supported():
    rec = replying(200, golden(FIXTURES["tor"][1]))
    fetch("2606:4700:4700::1111", rec)
    assert rec.requests[0].url.params["ipAddress"] == "2606:4700:4700::1111"


@pytest.mark.parametrize("asked, sent", [(90, "90"), (0, "1"), (-3, "1"), (9999, "365"), (30, "30")])
def test_lookback_window_is_clamped(asked, sent):
    rec = replying(200, golden(FIXTURES["tor"][1]))
    AbuseIPDBAdapter(rec.client, max_age_days=asked).fetch(detect("185.220.101.34"), api_key=FAKE_KEY)
    assert rec.requests[0].url.params["maxAgeInDays"] == sent


def test_the_real_401_body_is_understood():
    body = golden("abuseipdb_ip_8.8.8.8_badkey.json")
    assert body["errors"][0]["status"] == 401, "the recorded shape this adapter assumes"
    o = fetch("8.8.8.8", replying(401, body))
    assert o.status == "error" and "key was rejected" in o.summary and "(401)" in o.summary
    assert o.is_live and o.http_status == 401 and o.verdict == "unknown" and o.score is None


def test_the_real_422_body_is_an_error_that_says_why():
    body = golden("abuseipdb_ip_999.1.1.1.json")
    o = fetch("8.8.8.8", replying(422, body))
    assert o.status == "error" and "422" in o.summary and "valid IPv4 or IPv6" in o.summary


def test_429_is_rate_limited_with_the_wait():
    o = fetch("8.8.8.8", replying(429, {"errors": [{"detail": "Too many", "status": 429}]}, headers={"retry-after": "3600"}))
    assert o.status == "rate_limited" and "3600" in o.summary and o.http_status == 429


@pytest.mark.parametrize("status", [500, 502, 503])
def test_server_errors(status):
    o = fetch("8.8.8.8", replying(status, {"errors": [{"detail": "boom", "status": status}]}))
    assert o.status == "error" and str(status) in o.summary


def test_timeout_and_connection_failure_were_attempted():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request):
        raise httpx.ConnectError("no", request=request)

    for handler, needle in ((slow, "did not answer"), (refused, "ConnectError")):
        o = fetch("8.8.8.8", Recorder(handler))
        assert o.status == "error" and needle in o.summary and o.is_live and o.latency_ms is not None


@pytest.mark.parametrize("body", ["<html>gateway</html>", b"", "null", "[]", '"text"', "123"])
def test_a_200_that_is_not_the_expected_json_is_an_error(body):
    o = fetch("8.8.8.8", replying(200, body))
    assert o.status == "error" and o.verdict == "unknown" and o.score is None


def test_a_200_with_the_wrong_shape_keeps_the_raw_payload():
    o = fetch("8.8.8.8", replying(200, {"data": {"unrelated": 1}}))
    assert o.status == "error" and o.raw == {"data": {"unrelated": 1}} and "could not be understood" in o.summary


# --------------------------------------------------------- the gate: nothing sent
@pytest.mark.parametrize("value, needle", [
    ("facaai3.com", "does not answer for domain"),
    ("d41d8cd98f00b204e9800998ecf8427e", "does not answer for md5"),
    ("http://facaai3.com/", "does not answer for url"),
    ("CVE-2021-44228", "does not answer for cve"),
    ("10.0.0.5", "not a routable address"),
    ("100.64.1.1", "carrier-grade NAT"),
    ("fe80::1", "not a routable address"),
])
def test_unsupported_and_internal_values_are_never_sent(value, needle):
    rec = replying(200, {})
    o = fetch(value, rec)
    assert o.status == "unsupported" and needle in o.summary
    assert rec.requests == [] and not o.is_live and o.latency_ms is None


@pytest.mark.parametrize("key", [None, "", "  "])
def test_no_key_makes_no_request(key):
    rec = replying(200, {})
    o = fetch("8.8.8.8", rec, key=key)
    assert o.status == "no_key" and "ABUSEIPDB_API_KEY" in o.summary and rec.requests == []


def test_spec():
    assert (SPEC.slug, SPEC.reliability_grade, SPEC.rate_limit_per_day, SPEC.requires_api_key) == ("abuseipdb", "B", 1000, True)
    a = AbuseIPDBAdapter()
    assert a.supports(detect("8.8.8.8")) and a.supports(detect("2001:4860:4860::8888")) and not a.supports(detect("facaai3.com"))


# ------------------------------------------------- never raises, whatever it gets
FUZZ = settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(st.sampled_from(list(FIXTURES.values())), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_responses_never_raise(case, rnd, n):
    value, name = case
    body = corrupt(golden(name), rnd, n)
    assert_well_formed(AbuseIPDBAdapter(replying(200, body).client).fetch(detect(value), api_key=FAKE_KEY))


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)


@FUZZ
@given(JSON, st.sampled_from([200, 200, 200, 201, 301, 400, 401, 404, 422, 429, 500]))
def test_arbitrary_json_with_any_status_never_raises(body, status):
    assert_well_formed(AbuseIPDBAdapter(replying(status, body).client).fetch(detect("8.8.8.8"), api_key=FAKE_KEY))


@pytest.mark.parametrize("field, value", [
    ("abuseConfidenceScore", 1e308), ("abuseConfidenceScore", float("nan")), ("abuseConfidenceScore", True),
    ("abuseConfidenceScore", -50), ("totalReports", 10**30), ("totalReports", -1), ("totalReports", "many"),
    ("numDistinctUsers", 1e308), ("hostnames", "not-a-list"), ("hostnames", [None, 5, "A" * 5000]),
    ("countryCode", "USA"), ("countryCode", None), ("lastReportedAt", "not a date"), ("isTor", "yes"),
    ("usageType", "A" * 500), ("ipAddress", None), ("isp", 5),
])
def test_targeted_bad_field_values_never_raise(field, value):
    body = golden(FIXTURES["tor"][1])
    body["data"][field] = value
    o = AbuseIPDBAdapter(replying(200, body).client).fetch(detect("185.220.101.34"), api_key=FAKE_KEY)
    assert_well_formed(o)
    if o.status == "ok":
        assert o.score is None or 0 <= o.score <= 100
