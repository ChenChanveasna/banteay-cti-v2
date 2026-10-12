"""Shodan InternetDB: parsing, policy, HTTP behaviour and never-raises fuzz - offline, against real
recordings (2026-10-12: a scanner, a host with CVEs, one with 232 CVEs, a CDN, Google DNS, a Tor
exit, Cloudflare IPv6, and the real 404). The decisions under test (ADR 0032): exposure is not
malice (never a verdict), only `cloud`/`cdn` assert a fact, CVEs become capped low-confidence edges,
hostnames stay evidence, and nothing internal is ever sent."""

from __future__ import annotations

import httpx
import pytest
from adapter_helpers import Recorder, assert_well_formed, corrupt, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import IocType, RelType, detect
from banteay.repository.observations import content_hash
from banteay.sources import InternetDBAdapter
from banteay.sources.internetdb import EDGE_CONFIDENCE, MAX_CVE_EDGES, SPEC, parse_host

pytestmark = pytest.mark.contract

FIXTURES = {
    "scanner": "66.240.205.34", "cves": "103.160.59.97", "many_cves": "3.209.137.175", "cdn": "162.159.26.234",
    "google": "8.8.8.8", "tor": "185.220.101.34", "ipv6": "2606:4700:4700::1111", "cloudflare": "1.0.0.33",
}


def name(ip: str) -> str:
    return "shodan-internetdb_ip_" + "".join(c if c.isalnum() or c in "._-" else "_" for c in ip) + ".json"


def host(which: str):
    ip = FIXTURES[which]
    return parse_host(detect(ip), golden(name(ip)), latency_ms=7)


def fetch(value: str, rec: Recorder):
    return InternetDBAdapter(rec.client).fetch(detect(value))


# ------------------------------------------------- the policy, on real answers
@pytest.mark.parametrize("which", list(FIXTURES))
def test_exposure_is_never_a_verdict(which):
    o = host(which)
    assert (o.status, o.verdict, o.score) == ("ok", "unknown", None)


def test_a_scanner_is_said_in_words_and_asserts_nothing():
    o = host("scanner")
    assert "scanner" in o.summary and "mass-scanner" in o.summary
    assert o.facts == {} and o.relations == [] and o.evidence["tags"] == ["scanner"]
    assert o.evidence["ports"] == [22, 111, 9002]


def test_cves_become_low_confidence_edges_newest_first():
    o = host("cves")
    assert [(r.rel_type, r.target_value, r.target_type, r.confidence, r.direction) for r in o.relations] == [
        (RelType.HAS_VULNERABILITY, "CVE-2025-23419", IocType.CVE, EDGE_CONFIDENCE, "out"),
        (RelType.HAS_VULNERABILITY, "CVE-2023-44487", IocType.CVE, EDGE_CONFIDENCE, "out")]
    assert "2 CVEs inferred from software versions" in o.summary and "not that it is malicious" in o.summary
    assert "eol-product" in o.summary


def test_a_host_with_232_cves_gets_25_edges_and_keeps_the_full_list():
    o = host("many_cves")
    assert len(o.relations) == MAX_CVE_EDGES and o.evidence["vuln_count"] == 232 == len(o.evidence["vulns"])
    years = [int(r.target_value.split("-")[1]) for r in o.relations]
    assert years == sorted(years, reverse=True) and years[0] >= max(int(v.split("-")[1]) for v in o.evidence["vulns"])


@pytest.mark.parametrize("which, hosting", [("cdn", True), ("ipv6", True), ("many_cves", True),
                                            ("google", False), ("scanner", False), ("tor", False)])
def test_only_cloud_and_cdn_assert_is_hosting(which, hosting):
    assert host(which).facts == ({"is_hosting": True} if hosting else {})


def test_hostnames_are_evidence_never_facts_or_edges():
    """8.8.8.8 lists an unrelated physiotherapy site; a resolves-to edge from it would be wrong."""
    o = host("google")
    assert "www.limberupphysio.pthealth.ca" in o.evidence["hostnames"]
    assert "hostnames" not in o.facts and o.relations == []


def test_a_tor_exit_is_not_tagged_tor_by_shodan():
    """Measured: Shodan does not tag this Tor exit, so the Tor label stays AbuseIPDB's job."""
    o = host("tor")
    assert o.evidence["tags"] == [] and "tor" not in o.summary.lower().replace("tor-exit", "")


def test_the_answer_is_order_independent():
    """Shodan's list order can change between scans with the same data: no new history row for that."""
    body = golden(name(FIXTURES["many_cves"]))
    shuffled = {**body, "vulns": list(reversed(body["vulns"])), "ports": list(reversed(body["ports"])),
                "cpes": list(reversed(body["cpes"])), "tags": list(reversed(body["tags"]))}
    a, b = (parse_host(detect(FIXTURES["many_cves"]), x) for x in (body, shuffled))
    assert content_hash(a.status, a.verdict, a.score, a.evidence) == content_hash(b.status, b.verdict, b.score, b.evidence)


def test_full_response_is_kept_as_raw_and_links_to_shodan():
    o = host("ipv6")
    assert o.raw == golden(name(FIXTURES["ipv6"]))
    assert o.evidence_url == "https://www.shodan.io/host/2606:4700:4700::1111"


# --------------------------------------------------------------- HTTP behaviour
def test_a_real_answer_round_trips_with_no_key_and_the_right_url():
    rec = replying(200, golden(name("103.160.59.97")))
    o = fetch("103.160.59.97", rec)
    assert o.status == "ok" and o.is_live and len(o.relations) == 2
    assert [str(r.url) for r in rec.requests] == ["https://internetdb.shodan.io/103.160.59.97"]
    assert not any(h.lower() in ("authorization", "key", "x-apikey") for h in rec.requests[0].headers)


def test_ipv6_goes_in_the_path_unescaped():
    rec = replying(200, golden(name("2606:4700:4700::1111")))
    assert fetch("2606:4700:4700::1111", rec).status == "ok"
    assert rec.requests[0].url.path == "/2606:4700:4700::1111"


def test_the_real_404_is_not_found_never_clean():
    """154.23.182.117 (VirusTotal: malicious) is simply unknown to Shodan."""
    o = fetch("154.23.182.117", replying(404, golden(name("154.23.182.117"))))
    assert (o.status, o.verdict, o.score) == ("not_found", "unknown", None)


def test_429_is_rate_limited():
    o = fetch("8.8.8.8", replying(429, {"detail": "Too many requests"}, headers={"retry-after": "60"}))
    assert o.status == "rate_limited" and o.verdict == "unknown"


@pytest.mark.parametrize("status", [500, 502, 503])
def test_server_errors(status):
    o = fetch("8.8.8.8", replying(status, {"detail": "boom"}))
    assert o.status == "error" and o.score is None


def test_timeout_and_connection_failure_were_attempted():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request):
        raise httpx.ConnectError("no", request=request)

    for handler, needle in ((slow, "did not answer"), (refused, "ConnectError")):
        o = fetch("8.8.8.8", Recorder(handler))
        assert o.status == "error" and needle in o.summary and o.is_live


@pytest.mark.parametrize("body", ["<html>gateway</html>", b"", "null", "[]", '"text"', "123", {"ports": "22"}, {}])
def test_a_200_that_is_not_the_expected_json_is_an_error(body):
    o = fetch("8.8.8.8", replying(200, body))
    assert o.status == "error" and o.verdict == "unknown" and o.score is None


# --------------------------------------------------------- the gate: nothing sent
@pytest.mark.parametrize("value, needle", [
    ("facaai3.com", "does not answer for domain"),
    ("http://facaai3.com/", "does not answer for url"),
    ("d41d8cd98f00b204e9800998ecf8427e", "does not answer for md5"),
    ("CVE-2021-44228", "does not answer for cve"),
    ("10.0.0.5", "not a routable address"),
    ("100.64.1.1", "carrier-grade NAT"),
    ("169.254.169.254", "not a routable address"),
    ("fe80::1", "not a routable address"),
])
def test_unsupported_and_internal_values_are_never_sent(value, needle):
    rec = replying(200, {})
    o = fetch(value, rec)
    assert o.status == "unsupported" and needle in o.summary and rec.requests == []


def test_spec_works_with_zero_keys():
    assert (SPEC.slug, SPEC.requires_api_key, SPEC.api_key_env, SPEC.reliability_grade) == (
        "shodan-internetdb", False, None, "B")
    a = InternetDBAdapter()
    assert a.will_request(detect("8.8.8.8"), api_key=None) and not a.supports(detect("facaai3.com"))


# ------------------------------------------------- never raises, whatever it gets
FUZZ = settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(st.sampled_from(list(FIXTURES.values())), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_responses_never_raise(ip, rnd, n):
    o = InternetDBAdapter(replying(200, corrupt(golden(name(ip)), rnd, n)).client).fetch(detect(ip))
    assert_well_formed(o)
    if o.status == "ok":
        assert o.verdict == "unknown" and len(o.relations) <= MAX_CVE_EDGES


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)


@FUZZ
@given(JSON, st.sampled_from([200, 200, 200, 201, 301, 400, 404, 422, 429, 500]))
def test_arbitrary_json_with_any_status_never_raises(body, status):
    assert_well_formed(InternetDBAdapter(replying(status, body).client).fetch(detect("8.8.8.8")))


@FUZZ
@given(st.lists(st.one_of(st.text(max_size=30), st.from_regex(r"[Cc][Vv][Ee]-\d{4}-\d{1,9}", fullmatch=True),
                          st.integers(), st.none()), max_size=60),
       st.lists(st.one_of(st.integers(-(2**40), 2**40), st.booleans(), st.text(max_size=5)), max_size=30))
def test_any_vulns_and_ports_give_valid_edges_and_ports(vulns, ports):
    o = parse_host(detect("8.8.8.8"), {"ports": ports, "vulns": vulns})
    assert all(0 <= p <= 65535 and type(p) is int for p in o.evidence["ports"])
    assert len(o.relations) <= MAX_CVE_EDGES
    assert all(detect(r.target_value).type is IocType.CVE for r in o.relations)
    assert len({r.target_value for r in o.relations}) == len(o.relations)
