"""ThreatFox, URLhaus and MalwareBazaar (abuse.ch, ADR 0042), offline, against responses recorded
from the live APIs on 2026-10-18, plus every failure an HTTP call can have.

The decisions under test: a lookup is one POST with the key in the `Auth-Key` header only; an
address is searched in ThreatFox without `exact_match` and only entries for that exact host are kept
(entries are `ip:port`); "nothing found" is `not_found`, a rejected key is an `error` that names the
setting; a shared platform (gitlab.com) gets no verdict from its URLhaus host page; families become
entities, payloads and URLs become edges; nothing is sent without a key or for an internal value.
"""

from __future__ import annotations

import json

import pytest
from adapter_helpers import FAKE_KEY, UNKNOWN_SHA, golden, replying

from banteay.indicators import IocType, RelType, detect
from banteay.sources import MalwareBazaarAdapter, ThreatFoxAdapter, URLhausAdapter

pytestmark = pytest.mark.contract

TF_SHA_MD5 = "019a454a178d7c22cb9770d5722c1873"      # a ValleyRAT (Winos) sample in ThreatFox
RUSTY = "83da0e8a179cf390198e2576f2c2a0046367e8f5b5bfa02835ba9cdaca50be97"   # RustyStealer in MalwareBazaar
SILVER_FOX = "00ef65d6480a793cfcd2a357edd2b738e3c4fe8b5d44b53effc2888b890ea965"
URL = "http://45.153.34.235:8765/bins/dlr.mpsl"


def ask(adapter, value: str, fixture: str, status: int = 200, key: str | None = FAKE_KEY):
    rec = replying(status, golden(fixture))
    return adapter(rec.client).fetch(detect(value), api_key=key), rec


# ------------------------------------------------------------------ ThreatFox
def test_an_address_is_searched_without_its_port_and_kept_only_for_that_host():
    o, rec = ask(ThreatFoxAdapter, "8.212.181.6", "threatfox_ioc_wildcard_8.212.181.6.json")
    (req,) = rec.requests
    assert req.method == "POST" and req.url.host == "threatfox-api.abuse.ch"
    assert json.loads(req.content) == {"query": "search_ioc", "search_term": "8.212.181.6", "exact_match": False}
    assert req.headers["Auth-Key"] == FAKE_KEY and FAKE_KEY not in str(req.url) and FAKE_KEY not in o.model_dump_json()
    assert (o.status, o.verdict, o.score) == ("ok", "malicious", 100)
    assert "Cobalt Strike botnet C2 on port 80" in o.summary and o.evidence["ports"] == [80]
    assert [(e.name, e.rel_type) for e in o.entities] == [("Cobalt Strike", RelType.INDICATES)]
    assert o.evidence_url == "https://threatfox.abuse.ch/ioc/1972358/"


def test_an_exact_search_for_a_bare_address_finds_nothing_which_is_why_it_is_not_used():
    """[measured] exact `8.212.181.6` -> no_result while `8.212.181.6:80` is listed."""
    assert golden("threatfox_ioc_8.212.181.6.json")["query_status"] == "no_result"
    assert golden("threatfox_ioc_8.212.181.6_80.json")["query_status"] == "ok"


def test_the_wildcard_search_drops_entries_for_other_addresses():
    body = golden("threatfox_ioc_wildcard_8.212.181.6.json")
    other = dict(body["data"][0], ioc="18.212.181.60:443", id="1")
    o = ThreatFoxAdapter(replying(200, {"query_status": "ok", "data": [other]}).client).fetch(detect("8.212.181.6"), api_key=FAKE_KEY)
    assert o.status == "not_found" and o.verdict == "unknown"


@pytest.mark.parametrize("value, fixture, family, words", [
    ("bociljp.online", "threatfox_ioc_bociljp.online.json", "ClearFake", "payload-delivery site"),
    ("https://ba.9nawin.org/kry/", "threatfox_ioc_https___ba.9nawin.org_kry_.json", "Vidar", "compromised legitimate site"),
    (TF_SHA_MD5, f"threatfox_ioc_{TF_SHA_MD5}.json", "ValleyRAT", "malware sample"),
])
def test_domains_urls_and_hashes_are_exact_searches(value: str, fixture: str, family: str, words: str):
    o, rec = ask(ThreatFoxAdapter, value, fixture)
    assert json.loads(rec.requests[0].content)["exact_match"] is True
    assert o.status == "ok" and o.verdict == "malicious" and words in o.summary
    assert [e.name for e in o.entities] == [family]


def test_not_listed_is_not_found_never_clean():
    o, _ = ask(ThreatFoxAdapter, "facaai3.com", "threatfox_ioc_facaai3.com.json")
    assert (o.status, o.verdict, o.score) == ("not_found", "unknown", None)


def test_a_samples_related_iocs_are_its_c2s_with_the_port_kept():
    rec = replying(200, golden(f"threatfox_hash_{TF_SHA_MD5}.json"))
    page = ThreatFoxAdapter(rec.client).fetch_relations(detect(TF_SHA_MD5), "related_iocs", api_key=FAKE_KEY)
    assert json.loads(rec.requests[0].content) == {"query": "search_hash", "hash": TF_SHA_MD5}
    (r,) = page.relations
    assert (page.status, page.total) == ("ok", 1)
    assert (r.rel_type, r.direction, r.target_value) == (RelType.COMMUNICATES_WITH, "out", "47.76.205.190")
    assert r.attributes["port"] == 443 and r.attributes["malware"] == "ValleyRAT"


def test_related_iocs_exist_for_md5_and_sha256_only():
    tf = ThreatFoxAdapter()
    assert tf.relation_groups(detect(SILVER_FOX)) == ("related_iocs",)
    assert tf.relation_groups(detect("6b71e4fe30d9bec5ac30b0dbd494041efd39348a")) == (), "[measured] sha1 -> illegal_hash"
    assert tf.relation_groups(detect("8.212.181.6")) == ()


# ------------------------------------------------------------------ URLhaus
def test_a_url_is_malicious_with_how_current_it_is_and_brings_its_payload_and_host():
    o, rec = ask(URLhausAdapter, URL, "urlhaus_url_http___45.153.34.235_8765_bins_dlr.mpsl.json")
    (req,) = rec.requests
    assert req.method == "POST" and req.url.path == "/v1/url/" and req.content == b"url=http%3A%2F%2F45.153.34.235%3A8765%2Fbins%2Fdlr.mpsl"
    assert (o.verdict, o.score) == ("malicious", 95) and "now online" in o.summary
    edges = {(r.rel_type, r.direction, r.target_value) for r in o.relations}
    assert (RelType.HOSTED_ON, "out", "45.153.34.235") in edges
    payload = next(r for r in o.relations if r.rel_type is RelType.DOWNLOADS_FROM)
    assert payload.direction == "in" and payload.target_facts["file_type"] == "elf" and payload.target_facts["names"] == ["dlr.mpsl"]


def test_an_offline_url_is_still_malicious_but_scores_lower():
    o, _ = ask(URLhausAdapter, "http://42.227.37.65:56329/bin.sh", "urlhaus_url_http___42.227.37.65_56329_bin.sh.json")
    assert (o.verdict, o.score) == ("malicious", 70) and "now offline" in o.summary


def test_an_address_with_online_malware_urls_is_malicious_and_lists_them():
    o, rec = ask(URLhausAdapter, "45.153.34.235", "urlhaus_host_45.153.34.235.json")
    assert rec.requests[0].url.path == "/v1/host/"
    assert (o.verdict, o.score) == ("malicious", 85) and "69 malware URLs" in o.summary
    assert len(o.relations) == 10 and {r.direction for r in o.relations} == {"in"}
    assert o.evidence["blacklists"] == {"spamhaus_dbl": "not listed", "surbl": "not listed"}, \
        "[measured] given for an IPv4 host too, though the documentation says it is not"


def test_a_shared_platform_gets_no_verdict_from_its_host_page():
    o, _ = ask(URLhausAdapter, "gitlab.com", "urlhaus_host_gitlab.com.json")
    assert (o.status, o.verdict, o.score) == ("ok", "unknown", None)
    assert "1050 malware URLs" in o.summary and "shared platform" in o.summary and o.evidence["shared_platform"] is True


def test_a_payload_is_joined_to_the_urls_that_served_it():
    sha = "18d46c6383ead81b7ba287f642958e6cd8341f3825d3bc498f7fbc868f26ccab"
    o, rec = ask(URLhausAdapter, sha, f"urlhaus_payload_{sha}.json")
    assert rec.requests[0].url.path == "/v1/payload/" and rec.requests[0].content == f"sha256_hash={sha}".encode()
    assert (o.verdict, o.score) == ("malicious", 85)
    assert {(r.rel_type, r.direction, r.target_value) for r in o.relations} == {
        (RelType.DOWNLOADS_FROM, "out", "http://176.65.139.169/bot.x86_64"),
        (RelType.DOWNLOADS_FROM, "out", "http://176.65.139.169/x86_64")}
    assert o.facts["file_type"] == "elf" and o.facts["size_bytes"] == 1368440


def test_an_md5_is_sent_as_md5_hash():
    rec = replying(200, {"query_status": "no_results"})
    URLhausAdapter(rec.client).fetch(detect(TF_SHA_MD5), api_key=FAKE_KEY)
    assert rec.requests[0].content == f"md5_hash={TF_SHA_MD5}".encode()


@pytest.mark.parametrize("value, fixture", [
    ("http://facaai3.com/", "urlhaus_url_http___facaai3.com_.json"),
    ("facaai3.com", "urlhaus_host_facaai3.com.json"),
    (SILVER_FOX, f"urlhaus_payload_{SILVER_FOX}.json"),
])
def test_urlhaus_silence_is_not_found(value: str, fixture: str):
    o, _ = ask(URLhausAdapter, value, fixture)
    assert (o.status, o.verdict, o.score) == ("not_found", "unknown", None)


# ------------------------------------------------------------------ MalwareBazaar
def test_a_sample_brings_its_family_yara_and_vendor_verdicts():
    o, rec = ask(MalwareBazaarAdapter, RUSTY, f"malwarebazaar_file_{RUSTY}.json")
    assert rec.requests[0].content == f"query=get_info&hash={RUSTY}".encode()
    assert (o.verdict, o.score) == ("malicious", 90)
    assert o.facts["malware_families"] == ["RustyStealer"] and len(o.facts["yara_rules"]) == 11
    assert o.facts["sha256"] == RUSTY and o.facts["file_type"] == "exe"
    assert o.evidence["vendors"]["ReversingLabs"]["verdict"] == "MALICIOUS"
    assert o.evidence["vendors"]["ANY.RUN"]["link"].startswith("https://app.any.run/")
    assert [e.name for e in o.entities] == ["RustyStealer"]
    assert o.evidence_url == f"https://bazaar.abuse.ch/sample/{RUSTY}/"


def test_an_md5_finds_the_same_sample():
    """[measured] get_info by the MD5 returned the RustyStealer record."""
    o, _ = ask(MalwareBazaarAdapter, "168e1a936c2d9b1fcfa99c190fcc27ca", "malwarebazaar_file_168e1a936c2d9b1fcfa99c190fcc27ca.json")
    assert o.facts["sha256"] == RUSTY


@pytest.mark.parametrize("value", [SILVER_FOX, UNKNOWN_SHA])
def test_a_hash_bazaar_never_saw_is_not_found(value: str):
    o, _ = ask(MalwareBazaarAdapter, value, f"malwarebazaar_file_{value}.json")
    assert (o.status, o.verdict) == ("not_found", "unknown")


# ------------------------------------------------------------------ shared rules
ADAPTERS = [ThreatFoxAdapter, URLhausAdapter, MalwareBazaarAdapter]
BAD_KEY = {ThreatFoxAdapter: "threatfox_ioc_8.212.181.6_badkey.json", URLhausAdapter: "urlhaus_host_45.153.34.235_badkey.json",
           MalwareBazaarAdapter: f"malwarebazaar_file_{UNKNOWN_SHA}_badkey.json"}
VALUE = {ThreatFoxAdapter: "8.212.181.6", URLhausAdapter: "45.153.34.235", MalwareBazaarAdapter: UNKNOWN_SHA}


@pytest.mark.parametrize("adapter", ADAPTERS)
def test_a_rejected_key_says_which_setting_to_check(adapter):
    o, _ = ask(adapter, VALUE[adapter], BAD_KEY[adapter], status=403)
    assert o.status == "error" and "unknown_auth_key" in o.summary and "ABUSECH_API_KEY" in o.summary
    assert o.verdict == "unknown" and o.score is None


@pytest.mark.parametrize("adapter", ADAPTERS)
@pytest.mark.parametrize("key", [None, ""])
def test_no_key_makes_no_request(adapter, key):
    rec = replying(200, {})
    o = adapter(rec.client).fetch(detect(VALUE[adapter]), api_key=key)
    assert o.status == "no_key" and rec.requests == [] and "ABUSECH_API_KEY" in o.summary


@pytest.mark.parametrize("adapter", ADAPTERS)
@pytest.mark.parametrize("value", ["10.0.0.5", "dc01.corp.local", "http://192.168.1.1/admin"])
def test_internal_values_are_never_sent(adapter, value):
    rec = replying(200, {})
    o = adapter(rec.client).fetch(detect(value), api_key=FAKE_KEY)
    assert o.status == "unsupported" and rec.requests == []


@pytest.mark.parametrize("adapter, value", [(ThreatFoxAdapter, "CVE-2021-44228"), (URLhausAdapter, "a" * 40),
                                            (MalwareBazaarAdapter, "facaai3.com"), (ThreatFoxAdapter, "2606:4700::1")])
def test_types_a_source_does_not_cover_cost_nothing(adapter, value):
    rec = replying(200, {})
    assert adapter(rec.client).fetch(detect(value), api_key=FAKE_KEY).status == "unsupported" and rec.requests == []


@pytest.mark.parametrize("adapter", ADAPTERS)
@pytest.mark.parametrize("status, body, expect", [
    (200, {"query_status": "illegal_search_term"}, "error"),
    (200, "<html>maintenance</html>", "error"),
    (429, {"query_status": "rate_limited"}, "rate_limited"),
    (500, {}, "error"),
    (200, {"query_status": "ok", "data": "not a list"}, None),     # parsed or refused, never raised
])
def test_every_other_answer_is_a_non_answer_or_a_clean_parse(adapter, status, body, expect):
    o = adapter(replying(status, body).client).fetch(detect(VALUE[adapter]), api_key=FAKE_KEY)
    if expect:
        assert o.status == expect
    if o.status not in ("ok",):
        assert o.verdict == "unknown" and o.score is None and o.relations == []


def test_the_three_share_one_key_and_never_import_the_database():
    assert {a.spec.api_key_env for a in ADAPTERS} == {"ABUSECH_API_KEY"}
    assert {a.spec.reliability_grade for a in ADAPTERS} == {"B"}
    assert all(a().supports(detect(VALUE[a])) for a in ADAPTERS)
    assert detect("504b85bb48ca13b8182199fb222ba317eb30f24f").type is IocType.SHA1
    assert MalwareBazaarAdapter().supports(detect("504b85bb48ca13b8182199fb222ba317eb30f24f")), "get_info takes a SHA-1"
