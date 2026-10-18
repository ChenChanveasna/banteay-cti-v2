"""The VirusTotal adapter's HTTP behaviour, with a fake transport.

Every failure mode a real request can have, and the rule that ties them together:
`fetch` NEVER raises, and a non-answer can never carry a verdict.
"""

from __future__ import annotations

import ast
from pathlib import Path

import httpx
import pytest
from adapter_helpers import FAKE_KEY, SHA, UNKNOWN_SHA, Recorder, golden, replying

from banteay.config import settings
from banteay.indicators import IocType, detect
from banteay.sources import VirusTotalAdapter
from banteay.sources.virustotal import FILE_GROUPS, SPEC

pytestmark = pytest.mark.contract


def fetch(value: str, rec: Recorder, key: str | None = FAKE_KEY):
    return VirusTotalAdapter(rec.client).fetch(detect(value), api_key=key)


# ------------------------------------------------------------------- success
def test_a_real_answer_round_trips_through_the_adapter():
    rec = replying(200, golden("virustotal_domain_facaai3.com.json"))
    o = fetch("facaai3.com", rec)
    assert (o.status, o.verdict, o.score) == ("ok", "malicious", 100)
    assert o.is_live and o.http_status == 200 and o.latency_ms is not None and o.latency_ms >= 0
    assert len(rec.requests) == 1, "one paid request per lookup"


def test_key_goes_in_the_header_and_nowhere_else():
    rec = replying(200, golden("virustotal_domain_facaai3.com.json"))
    o = fetch("facaai3.com", rec)
    (request,) = rec.requests
    assert request.headers["x-apikey"] == FAKE_KEY
    assert FAKE_KEY not in str(request.url)
    assert FAKE_KEY not in o.model_dump_json()


@pytest.mark.parametrize("value, path", [
    ("154.23.182.117", "/api/v3/ip_addresses/154.23.182.117"),
    ("2606:4700:4700::1111", "/api/v3/ip_addresses/2606:4700:4700::1111"),
    ("facaai3.com", "/api/v3/domains/facaai3.com"),
    (SHA, f"/api/v3/files/{SHA}"),
    ("d41d8cd98f00b204e9800998ecf8427e", "/api/v3/files/d41d8cd98f00b204e9800998ecf8427e"),
    ("http://facaai3.com/", "/api/v3/urls/aHR0cDovL2ZhY2FhaTMuY29tLw"),   # unpadded url-safe base64
])
def test_request_paths(value: str, path: str):
    rec = replying(404, golden(f"virustotal_file_{UNKNOWN_SHA}.json"))
    fetch(value, rec)
    assert rec.requests[0].url.path == path


# --------------------------------------------------------------- HTTP outcomes
def test_404_is_not_found_not_an_error_and_keeps_the_body():
    rec = replying(404, golden(f"virustotal_file_{UNKNOWN_SHA}.json"))
    o = fetch(UNKNOWN_SHA, rec)
    assert (o.status, o.verdict, o.score) == ("not_found", "unknown", None)
    assert o.is_live and o.http_status == 404
    assert o.raw["error"]["code"] == "NotFoundError"


def test_the_recorded_404_matches_what_the_adapter_assumes():
    """The fixture is a real response: guards the 'error.code/message' shape."""
    body = golden(f"virustotal_file_{UNKNOWN_SHA}.json")
    assert body["error"]["code"] == "NotFoundError" and UNKNOWN_SHA in body["error"]["message"]


def test_429_is_rate_limited_with_the_wait():
    o = fetch("facaai3.com", replying(429, {"error": {"code": "QuotaExceededError", "message": "x"}},
                                      headers={"retry-after": "37"}))
    assert o.status == "rate_limited" and "37" in o.summary and o.is_live and o.http_status == 429


def test_retry_after_is_per_request_not_shared_state():
    """One adapter serves many threads: a stored header from request A must never
    be reported on request B."""
    adapter = VirusTotalAdapter(replying(429, {}, headers={"retry-after": "37"}).client)
    a = adapter.fetch(detect("a-one.com"), api_key=FAKE_KEY)
    adapter._client = replying(429, {}).client
    b = adapter.fetch(detect("b-two.com"), api_key=FAKE_KEY)
    assert "37" in a.summary and "37" not in b.summary


@pytest.mark.parametrize("status, needle", [(401, "key was rejected"), (403, "not authorised")])
def test_auth_failures_are_errors_that_say_why(status: int, needle: str):
    o = fetch("facaai3.com", replying(status, {"error": {"code": "ForbiddenError", "message": "no"}}))
    assert o.status == "error" and needle in o.summary and o.http_status == status


@pytest.mark.parametrize("status", [500, 502, 503])
def test_server_errors_are_errors(status: int):
    o = fetch("facaai3.com", replying(status, {"error": {"message": "boom"}}))
    assert o.status == "error" and str(status) in o.summary and o.verdict == "unknown" and o.score is None


def test_timeout_is_an_error_that_was_attempted():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)
    o = fetch("facaai3.com", Recorder(handler))
    assert o.status == "error" and "did not answer" in o.summary
    assert o.is_live and o.latency_ms is not None, "a timeout WAS attempted; the old build reported live=False"


def test_connection_failure_is_an_error():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)
    o = fetch("facaai3.com", Recorder(handler))
    assert o.status == "error" and "ConnectError" in o.summary and o.is_live


@pytest.mark.parametrize("body", ["<html>gateway</html>", b"", "null", "[]", "123", '"text"'])
def test_a_200_that_is_not_the_expected_json_is_an_error_not_a_crash(body):
    o = fetch("facaai3.com", replying(200, body))
    assert o.status == "error" and o.verdict == "unknown" and o.score is None


def test_a_200_with_the_wrong_shape_keeps_the_raw_payload_for_debugging():
    o = fetch("facaai3.com", replying(200, {"data": {"attributes": None}}))
    assert o.status == "error" and o.raw == {"data": {"attributes": None}}
    assert "could not be understood" in o.summary


# --------------------------------------------------- the gate: nothing is sent
@pytest.mark.parametrize("value, reason", [
    ("CVE-2021-44228", "does not answer for cve"),
    ("sha512-not-supported", None),
    ("10.0.0.5", "not a routable address"),
    ("100.64.1.1", "carrier-grade NAT"),
    ("dc01.corp.local", "internal hostname"),
    ("http://169.254.169.254/latest/meta-data/", "URL host"),
    ("http://intranet.corp.local/login", "URL host"),
])
def test_unsupported_and_internal_values_are_never_sent(value: str, reason: str | None):
    rec = replying(200, {})
    o = fetch(value, rec)
    assert rec.requests == [], "no request may be made for this value"
    if reason:
        assert o.status == "unsupported" and reason in o.summary
    assert not o.is_live and o.latency_ms is None


def test_sha512_is_unsupported_by_virustotal():
    rec = replying(200, {})
    o = fetch("a" * 128, rec)
    assert detect("a" * 128).type is IocType.SHA512
    assert o.status == "unsupported" and rec.requests == []


@pytest.mark.parametrize("key", [None, "", "   "])
def test_no_key_makes_no_request_and_says_so(key):
    rec = replying(200, {})
    o = fetch("facaai3.com", rec, key=key)
    assert o.status == "no_key" and "VIRUSTOTAL_API_KEY" in o.summary
    assert rec.requests == [] and not o.is_live


def test_unsupported_type_wins_over_missing_key():
    """`no_key` describes our setup and is never stored: it must not be reported
    for something that would never have been sent anyway."""
    assert fetch("CVE-2021-44228", replying(200, {}), key=None).status == "unsupported"


# ---------------------------------------------------------------- tier 2 pages
def test_communicating_files_page_and_pagination_parameters():
    rec = replying(200, golden("virustotal_domain_communicating_files_facaai3.com.json"))
    page = VirusTotalAdapter(rec.client).fetch_relations(detect("facaai3.com"), "communicating_files",
                                                        api_key=FAKE_KEY, cursor="abc", limit=3)
    assert (page.status, page.total, len(page.relations)) == ("ok", 66, 3)
    assert page.next_cursor and "3 of 66" in page.summary
    request = rec.requests[0]
    assert request.url.path == "/api/v3/domains/facaai3.com/communicating_files"
    assert dict(request.url.params) == {"limit": "3", "cursor": "abc"}


@pytest.mark.parametrize("asked, sent", [(500, "40"), (0, "1"), (-5, "1"), (10, "10")])
def test_page_size_is_clamped_to_what_virustotal_allows(asked: int, sent: str):
    rec = replying(200, golden("virustotal_domain_resolutions_facaai3.com.json"))
    VirusTotalAdapter(rec.client).fetch_relations(detect("facaai3.com"), "resolutions", api_key=FAKE_KEY, limit=asked)
    assert rec.requests[0].url.params["limit"] == sent


def test_mitre_page_for_a_file_takes_no_paging_parameters():
    rec = replying(200, golden(f"virustotal_file_behaviour_mitre_{SHA}.json"))
    page = VirusTotalAdapter(rec.client).fetch_relations(detect(SHA), "mitre", api_key=FAKE_KEY, cursor="x", limit=9)
    assert page.status == "ok" and page.total == 17 and page.next_cursor is None
    assert rec.requests[0].url.path == f"/api/v3/files/{SHA}/behaviour_mitre_trees"
    assert "limit" not in rec.requests[0].url.params


@pytest.mark.parametrize("group", FILE_GROUPS)
def test_a_files_sandbox_groups_ask_its_relationship_endpoint(group: str):
    rec = replying(200, {"data": [], "meta": {"count": 0}})
    page = VirusTotalAdapter(rec.client).fetch_relations(detect(SHA), group, api_key=FAKE_KEY, cursor="c1", limit=10)
    assert (page.status, page.total, page.relations) == ("ok", 0, [])
    assert rec.requests[0].url.path == f"/api/v3/files/{SHA}/{group}"
    assert dict(rec.requests[0].url.params) == {"limit": "10", "cursor": "c1"}


def test_the_sandbox_groups_are_offered_for_files_only():
    vt = VirusTotalAdapter()
    assert vt.relation_groups(detect(SHA)) == ("mitre", "contacted_domains", "contacted_ips", "contacted_urls", "dropped_files")
    assert vt.relation_groups(detect("d41d8cd98f00b204e9800998ecf8427e")) == vt.relation_groups(detect(SHA))
    assert vt.relation_groups(detect("facaai3.com")) == ("resolutions", "communicating_files")
    assert vt.relation_groups(detect("http://facaai3.com/")) == ()


@pytest.mark.parametrize("value, group", [
    ("facaai3.com", "mitre"), (SHA, "resolutions"), ("http://facaai3.com/", "resolutions"), ("facaai3.com", "urls"),
    ("facaai3.com", "dropped_files"), ("154.23.182.117", "contacted_ips"),
])
def test_impossible_groups_are_unsupported_and_free(value: str, group: str):
    rec = replying(200, {})
    page = VirusTotalAdapter(rec.client).fetch_relations(detect(value), group, api_key=FAKE_KEY)
    assert page.status == "unsupported" and rec.requests == [] and not page.relations


def test_page_403_from_a_premium_endpoint_is_a_clear_error():
    page = VirusTotalAdapter(replying(403, {"error": {"code": "ForbiddenError", "message": "no"}}).client) \
        .fetch_relations(detect("facaai3.com"), "resolutions", api_key=FAKE_KEY)
    assert page.status == "error" and "not authorised" in page.summary and not page.relations


def test_internal_values_are_not_paged_either():
    rec = replying(200, {})
    page = VirusTotalAdapter(rec.client).fetch_relations(detect("10.0.0.5"), "resolutions", api_key=FAKE_KEY)
    assert page.status == "unsupported" and rec.requests == []


# ------------------------------------------------------------- source identity
def test_the_spec_describes_the_free_tier_and_the_reliability_grade():
    assert (SPEC.slug, SPEC.reliability_grade, SPEC.rate_limit_per_min, SPEC.rate_limit_per_day) == ("virustotal", "A", 4, 500)
    assert SPEC.requires_api_key and SPEC.api_key_env == "VIRUSTOTAL_API_KEY"
    assert VirusTotalAdapter().supports(detect("facaai3.com")) and not VirusTotalAdapter().supports(detect("CVE-2021-44228"))


def test_default_timeout_comes_from_settings():
    assert settings.http_timeout_seconds > 0


# ------------------------------------- ADR 0002: adapters never touch the database
ADAPTER_FILES = [p for p in (Path(__file__).resolve().parents[2] / "src" / "banteay" / "sources").glob("*.py")
                 if p.name != "catalogue.py"]
FORBIDDEN = ("banteay.db", "banteay.repository", "sqlalchemy", ".db", ".repository")


@pytest.mark.parametrize("path", ADAPTER_FILES, ids=lambda p: p.name)
def test_adapters_never_import_the_database_or_repository(path: Path):
    """They run on worker threads; a Session must never reach them (ADR 0002)."""
    tree = ast.parse(path.read_text())
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(("." * node.level) + (node.module or ""))
    bad = [m for m in imported if any(m == f or m.startswith(f + ".") for f in FORBIDDEN) or m in ("..db", "..repository")]
    assert not bad, f"{path.name} imports {bad}"


def test_the_only_module_allowed_to_touch_the_repository_is_the_catalogue():
    assert (Path(__file__).resolve().parents[2] / "src/banteay/sources/catalogue.py").exists()


# -------- regressions found by the 8,000-case corruption run (not by the 250-case one)
def test_a_huge_engine_count_does_not_overflow_the_score():
    """`1e308` in the stats overflowed the score arithmetic and escaped as OverflowError."""
    body = golden("virustotal_domain_facaai3.com.json")
    body["data"]["attributes"]["last_analysis_stats"]["malicious"] = 1e308
    o = fetch("facaai3.com", replying(200, body))
    assert isinstance(o.status, str) and o.score in (None, 100)


@pytest.mark.parametrize("meta", [{"count": -3}, {"count": True}, {"count": 10**15}, {"count": "66"},
                                  {"cursor": "x" * 100_000}, {"cursor": ""}, {"cursor": 5}, None, [], "meta"])
def test_a_corrupted_page_meta_never_raises(meta):
    body = golden("virustotal_domain_communicating_files_facaai3.com.json")
    body["meta"] = meta
    page = VirusTotalAdapter(replying(200, body).client).fetch_relations(detect("facaai3.com"), "communicating_files", api_key=FAKE_KEY)
    assert page.status == "ok" and (page.total is None or 0 <= page.total <= 10**9)
    assert page.next_cursor is None or len(page.next_cursor) <= 4096


def test_the_real_401_body_is_understood():
    """Recorded with a deliberately wrong key: VirusTotal's real error shape."""
    body = golden("virustotal_ip_8.8.8.8_badkey.json")
    assert body["error"]["code"] == "WrongCredentialsError", "the recorded shape this adapter assumes"
    o = fetch("8.8.8.8", replying(401, body))
    assert o.status == "error" and "key was rejected" in o.summary and "(WrongCredentialsError)" in o.summary
    assert o.is_live and o.http_status == 401 and o.verdict == "unknown" and o.score is None
