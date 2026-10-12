"""OTX: parsing, policy, HTTP behaviour and never-raises fuzz - offline, against real
recordings. OTX differs from the other two in ways that are easy to get wrong, so the
distinguishing facts are tests, not comments:

  * the key is OPTIONAL (identical answers with none / a real / a wrong key);
  * there is NO 404 - an unknown indicator is 200 with zero pulses;
  * pulses are labels (adversary, families, TLP), not prose;
  * `validation` carries the benign-infrastructure signal.
"""

from __future__ import annotations

import httpx
import pytest
from adapter_helpers import (
    FAKE_KEY,
    SHA,
    UNKNOWN_SHA,
    Recorder,
    assert_well_formed,
    corrupt,
    golden,
    replying,
)
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import IocType, RelType, detect
from banteay.repository.observations import content_hash
from banteay.sources import OTXAdapter
from banteay.sources.otx import (
    SPEC,
    assess,
    benign_context,
    compact_pulse,
    parse_general,
    parse_malware,
    parse_passive_dns,
    parse_url_list,
)
from banteay.validation.contracts import EntityKind, EntityMention

pytestmark = pytest.mark.contract

GENERAL = {
    "domain": ("facaai3.com", "otx_domain_facaai3.com.json"),
    "ip": ("154.23.182.117", "otx_ip_154.23.182.117.json"),
    "benign_ip": ("8.8.8.8", "otx_ip_8.8.8.8.json"),
    "benign_domain": ("google.com", "otx_domain_google.com.json"),
    "file": (SHA, f"otx_file_{SHA}.json"),
    "unknown_file": (UNKNOWN_SHA, f"otx_file_{UNKNOWN_SHA}.json"),
    "url": ("http://facaai3.com/", "otx_url_http___facaai3.com_.json"),
}


def general(which: str, **kw):
    value, name = GENERAL[which]
    return parse_general(detect(value), golden(name), latency_ms=6, **kw)


# ------------------------------------------------------------- the policy
def test_an_attributed_pulse_makes_a_domain_malicious():
    o = general("domain")
    assert (o.status, o.verdict, o.score) == ("ok", "malicious", 90)
    assert o.evidence["pulse_count"] == 4 and o.evidence["attributed_pulses"] == 1
    assert "APT-Q-27" in o.summary and "Cambodia" in o.summary and "4 OTX pulses" in o.summary


def test_the_curated_pulse_is_told_apart_from_the_auto_generated_feeds():
    pulses = {p["name"]: p for p in general("domain").evidence["pulses"]}
    curated = pulses["Gh0stRAT Targeted Cambodian (Compromised Telegram User)"]
    assert curated["adversary"] == "APT-Q-27" and curated["malware_families"] == ["Trojan:Win32/GhostRAT"]
    assert curated["targeted_countries"] == ["Cambodia"] and curated["tlp"] == "white"
    feed = pulses["Twitter Feed - smica83 - 14-07-2026"]
    assert feed["adversary"] is None and feed["malware_families"] == []


def test_zero_pulses_is_silence_not_not_found_and_not_benign():
    """OTX has no 404: an unknown hash is 200 / count 0."""
    o = general("unknown_file")
    assert (o.status, o.verdict, o.score) == ("ok", "unknown", None)
    assert "silence" in o.summary and "not proof of safety" in o.summary


def test_a_url_with_no_pulses_is_unknown_too():
    assert general("url").verdict == "unknown"


def test_whitelisted_infrastructure_is_benign_from_otxs_own_evidence():
    ip = general("benign_ip")
    assert (ip.verdict, ip.score) == ("benign", 0) and ip.evidence["benign_infrastructure"] is True
    assert "Whitelisted IP" in ip.summary and "Known False Positive" in ip.summary
    dom = general("benign_domain")
    assert dom.verdict == "benign" and "Listed on Alexa" in dom.summary and "Akamai Popular Domain" in dom.summary
    assert dom.summary.count("Whitelisted domain") == 1, "the same reason must not be listed twice"


def test_facts_for_an_ip_come_from_otx_at_grade_c():
    f = general("ip").facts
    assert f["asn"] == 140227 and f["continent"] == "NA"
    # OTX geolocates the test IP to the US; VirusTotal and AbuseIPDB say HK. It is stored
    # (and attributed) - the grade-C source only wins when nobody better answers.
    assert f["country"] == "US"


def test_non_ip_indicators_carry_no_facts():
    assert general("domain").facts == {} and general("file").facts == {}


def test_actor_and_family_become_entity_mentions_not_edges_to_keywords():
    o = general("domain")
    mentions = {(e.kind, e.name, e.rel_type) for e in o.entities}
    assert mentions == {(EntityKind.THREAT_ACTOR, "APT-Q-27", RelType.ATTRIBUTED_TO),
                        (EntityKind.MALWARE_FAMILY, "Trojan:Win32/GhostRAT", RelType.INDICATES)}
    assert o.relations == []


def test_the_empty_malware_family_placeholder_is_not_an_entity():
    """The real pulse lists a family with `display_name: ""` next to the real one."""
    assert all(e.name for e in general("domain").entities)
    assert compact_pulse({"id": "x", "malware_families": [{"id": "", "display_name": ""}, {"display_name": "N/A"}]})["malware_families"] == []


def test_full_response_is_kept_as_raw():
    for which, (_, name) in GENERAL.items():
        assert general(which).raw == golden(name)


def test_author_profile_is_not_in_the_evidence_but_raw_stays_untouched():
    """Evidence (what the UI and graph read) keeps only the public handle. `raw` is the
    response verbatim by design (schema fix 3), so it still holds whatever OTX sent."""
    o = general("domain")
    evidence = str(o.evidence)
    assert "avatar" not in evidence and "subscriber_count" not in evidence and "follower" not in evidence
    assert all(isinstance(p["author"], str) or p["author"] is None for p in o.evidence["pulses"])
    assert "avatar_url" in o.model_dump_json(), "raw is deliberately the untouched response"


@pytest.mark.parametrize("pulses, attributed, benign, expected", [
    (0, 0, False, ("unknown", None)),
    (1, 0, False, ("suspicious", 15)),
    (4, 0, False, ("suspicious", 60)),
    (5, 0, False, ("malicious", 60)),             # many unattributed pulses
    (9, 0, False, ("malicious", 60)),             # per-pulse contribution is capped
    (1, 1, False, ("malicious", 45)),             # one curated attribution is enough
    (4, 1, False, ("malicious", 90)),
    (8, 3, False, ("malicious", 100)),
    (0, 0, True, ("benign", 0)),
    (3, 0, True, ("benign", 10)),                 # mentioned, but benign infrastructure
    (3, 1, True, ("suspicious", 30)),             # whitelisted host named by an attributed pulse: surface it
])
def test_assess(pulses, attributed, benign, expected):
    assert assess(pulses, attributed, benign=benign) == expected


@pytest.mark.parametrize("source", ["whitelist", "false_positive", "alexa", "akamai", "ad_network"])
def test_each_benign_source_is_recognised(source):
    assert benign_context([{"source": source, "name": "x", "message": "y"}])[0] is True


@pytest.mark.parametrize("validation", [[], None, "x", 5, [{"source": "other"}], [None, 3], [{"source": None}]])
def test_no_benign_signal_from_anything_else(validation):
    assert benign_context(validation)[0] is False


def test_pulse_edits_change_the_hash_but_counters_do_not_exist_to_change_it():
    base = golden(GENERAL["domain"][1])
    a = parse_general(detect("facaai3.com"), base)
    changed = golden(GENERAL["domain"][1])
    changed["pulse_info"]["pulses"][0]["follower_count"] = 999
    changed["pulse_info"]["pulses"][0]["votes_count"] = 999
    h = lambda o: content_hash(o.status, o.verdict, o.score, o.evidence)  # noqa: E731
    assert h(a) == h(parse_general(detect("facaai3.com"), changed)), "popularity counters are never stored"
    changed["pulse_info"]["pulses"][0]["modified"] = "2030-01-01T00:00:00"
    assert h(a) != h(parse_general(detect("facaai3.com"), changed)), "an edited pulse IS a change"


# ------------------------------------------------------------- tier-2 groups
def test_domain_passive_dns_keeps_only_edges_of_the_looked_up_domain():
    relations, total, cursor = parse_passive_dns(detect("facaai3.com"), golden("otx_domain_passive_dns_facaai3.com.json"))
    assert total == 5 and cursor is None
    got = {(r.rel_type, r.target_value, r.direction) for r in relations}
    assert got == {(RelType.USES_NAMESERVER, f"ns{n}.dnsowl.com", "out") for n in (1, 2, 3)} | \
                  {(RelType.RESOLVES_TO, "154.23.182.117", "out")}
    assert all(r.attributes["first_seen"] and r.attributes["last_seen"] for r in relations), "a real timeline"
    assert not any(r.attributes["record_type"] == "SOA" for r in relations)


def test_ip_passive_dns_is_the_hosts_pointing_in():
    relations, total, _ = parse_passive_dns(detect("154.23.182.117"), golden("otx_ip_passive_dns_154.23.182.117.json"))
    assert total == 31 and len(relations) == 31
    assert {r.direction for r in relations} == {"in"} and {r.rel_type for r in relations} == {RelType.RESOLVES_TO}
    assert {"facaai3.com", "faccai22.com"} <= {r.target_value for r in relations}


def test_a_popular_addresss_passive_dns_is_capped_and_reports_the_real_total():
    """OTX returns up to 500 records for 8.8.8.8 (169 KB)."""
    body = golden("otx_ip_passive_dns_8.8.8.8.json")
    body["passive_dns"] = body["passive_dns"] * 20
    relations, total, _ = parse_passive_dns(detect("8.8.8.8"), body)
    assert total == 500 and len(relations) <= 100


def test_records_about_other_names_are_not_edges_of_the_subject():
    body = {"count": 2, "passive_dns": [
        {"address": "9.9.9.9", "hostname": "other.example.org", "record_type": "A", "first": "2026-01-01T00:00:00", "last": "2026-01-02T00:00:00"},
        {"address": "154.23.182.117", "hostname": "sub.facaai3.com", "record_type": "A", "first": "2026-01-01T00:00:00", "last": "2026-01-02T00:00:00"}]}
    assert parse_passive_dns(detect("facaai3.com"), body)[0] == []


def test_url_list_pages_and_direction():
    relations, total, cursor = parse_url_list(golden("otx_domain_url_list_facaai3.com.json"))
    assert total == 3 and cursor is None
    assert {r.target_value for r in relations} == {"http://facaai3.com/", "https://facaai3.com", "http://facaai3.com"}
    assert {(r.rel_type, r.direction, r.target_type) for r in relations} == {(RelType.HOSTED_ON, "in", IocType.URL)}
    body = golden("otx_domain_url_list_facaai3.com.json")
    body.update(has_next=True, page_num=2)
    assert parse_url_list(body)[2] == "3"


def test_the_real_malware_sample_becomes_a_file_edge_with_its_label():
    relations, total, _ = parse_malware(golden("otx_domain_malware_malware.wicar.org.json"))
    (r,) = relations
    assert total == 1 and (r.rel_type, r.direction) == (RelType.COMMUNICATES_WITH, "in")
    assert r.target_value == "3fc79d4ce96c43706a668d5ffb8e69c742ae09a0b0d063f5ccb0f449763a1be4"
    assert r.target_facts["threat_label"] == "Ransom:Win32/Paradise.BG!MTB" and r.target_facts["sha256"] == r.target_value


def test_an_empty_malware_response_is_a_valid_empty_page():
    assert parse_malware(golden("otx_domain_malware_facaai3.com.json"))[:2] == ([], 0)


# ------------------------------------------------------------------- HTTP
def fetch(value: str, rec: Recorder, key: str | None = FAKE_KEY):
    return OTXAdapter(rec.client).fetch(detect(value), api_key=key)


def test_a_real_answer_round_trips():
    rec = replying(200, golden(GENERAL["domain"][1]))
    o = fetch("facaai3.com", rec)
    assert (o.status, o.verdict) == ("ok", "malicious") and o.is_live and o.latency_ms is not None
    assert rec.requests[0].url.path == "/api/v1/indicators/domain/facaai3.com/general"


@pytest.mark.parametrize("key", [None, "", "   "])
def test_no_key_still_queries_because_otx_does_not_need_one(key):
    """Measured: identical 200 with no key, a real key and a wrong key."""
    rec = replying(200, golden(GENERAL["domain"][1]))
    o = fetch("facaai3.com", rec, key=key)
    assert o.status == "ok" and len(rec.requests) == 1
    assert "x-otx-api-key" not in rec.requests[0].headers


def test_a_key_is_sent_when_there_is_one_and_never_echoed():
    rec = replying(200, golden(GENERAL["domain"][1]))
    o = fetch("facaai3.com", rec)
    assert rec.requests[0].headers["x-otx-api-key"] == FAKE_KEY and FAKE_KEY not in o.model_dump_json()


def test_the_recorded_wrong_key_response_was_a_normal_200():
    """Recorded with a deliberately wrong key: OTX answered normally. The adapter
    therefore cannot - and must not pretend to - detect a bad key."""
    meta = golden("otx_ip_8.8.8.8_badkey.json")
    assert meta["indicator"] == "8.8.8.8" and "pulse_info" in meta
    o = fetch("8.8.8.8", replying(200, meta), key="0" * 64)
    assert o.status == "ok" and o.verdict == "benign"


def test_spec_says_the_key_is_optional():
    assert SPEC.requires_api_key is False and SPEC.api_key_env == "OTX_API_KEY" and SPEC.reliability_grade == "C"


@pytest.mark.parametrize("value, path", [
    ("154.23.182.117", "/api/v1/indicators/IPv4/154.23.182.117/general"),
    ("2606:4700:4700::1111", "/api/v1/indicators/IPv6/2606:4700:4700::1111/general"),
    ("facaai3.com", "/api/v1/indicators/domain/facaai3.com/general"),
    (SHA, f"/api/v1/indicators/file/{SHA}/general"),
    ("http://facaai3.com/", "/api/v1/indicators/url/http%3A%2F%2Ffacaai3.com%2F/general"),
])
def test_request_paths(value, path):
    rec = replying(200, golden(GENERAL["domain"][1]))
    fetch(value, rec)
    assert rec.requests[0].url.raw_path.decode().split("?")[0] == path


def test_the_real_400_body_is_an_error_that_says_why():
    body = golden("otx_ip_999.1.1.1.json")
    assert body == {"detail": "Invalid IP (999.1.1.1)"}, "the recorded shape this adapter assumes"
    o = fetch("8.8.8.8", replying(400, body))
    assert o.status == "error" and "400" in o.summary and "Invalid IP" in o.summary and o.verdict == "unknown"


@pytest.mark.parametrize("status, expected", [(429, "rate_limited"), (500, "error"), (502, "error"), (403, "error"), (404, "not_found")])
def test_other_statuses(status, expected):
    assert fetch("8.8.8.8", replying(status, {"detail": "x"})).status == expected


def test_timeout_and_connection_failure_were_attempted():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request):
        raise httpx.ConnectError("no", request=request)

    for handler, needle in ((slow, "did not answer"), (refused, "ConnectError")):
        o = fetch("8.8.8.8", Recorder(handler))
        assert o.status == "error" and needle in o.summary and o.is_live and o.latency_ms is not None


@pytest.mark.parametrize("body", ["<html/>", b"", "null", "[]", "123"])
def test_a_200_that_is_not_the_expected_json_is_an_error(body):
    o = fetch("8.8.8.8", replying(200, body))
    assert o.status == "error" and o.verdict == "unknown" and o.score is None


def test_a_200_with_the_wrong_shape_keeps_the_raw_payload():
    o = fetch("8.8.8.8", replying(200, {"pulse_info": "nope"}))
    assert o.status == "error" and o.raw == {"pulse_info": "nope"}


@pytest.mark.parametrize("value, needle", [
    ("CVE-2021-44228", "does not answer for cve"), ("a" * 128, "does not answer for sha512"),
    ("10.0.0.5", "not a routable address"), ("dc01.corp.local", "internal hostname"),
    ("http://169.254.169.254/x", "URL host"),
])
def test_unsupported_and_internal_values_are_never_sent(value, needle):
    rec = replying(200, {})
    o = fetch(value, rec)
    assert o.status == "unsupported" and needle in o.summary and rec.requests == [] and not o.is_live


# -------------------------------------------------------------- tier-2 HTTP
def relations(value, group, rec, **kw):
    return OTXAdapter(rec.client).fetch_relations(detect(value), group, api_key=FAKE_KEY, **kw)


def test_passive_dns_page():
    rec = replying(200, golden("otx_domain_passive_dns_facaai3.com.json"))
    page = relations("facaai3.com", "passive_dns", rec)
    assert (page.status, page.total, len(page.relations)) == ("ok", 5, 4)
    assert rec.requests[0].url.path.endswith("/domain/facaai3.com/passive_dns") and not rec.requests[0].url.params


def test_url_list_paging_parameters_and_clamp():
    rec = replying(200, golden("otx_domain_url_list_facaai3.com.json"))
    relations("facaai3.com", "url_list", rec, cursor="3", limit=500)
    assert dict(rec.requests[0].url.params) == {"limit": "50", "page": "3"}
    rec = replying(200, golden("otx_domain_url_list_facaai3.com.json"))
    relations("facaai3.com", "url_list", rec, cursor="garbage", limit=0)
    assert dict(rec.requests[0].url.params) == {"limit": "1", "page": "1"}


@pytest.mark.parametrize("value, group", [(SHA, "passive_dns"), ("http://facaai3.com/", "malware"), ("facaai3.com", "resolutions")])
def test_impossible_groups_are_unsupported_and_free(value, group):
    rec = replying(200, {})
    page = relations(value, group, rec)
    assert page.status == "unsupported" and rec.requests == []


# --------------------------------------------------------- EntityMention contract
@pytest.mark.parametrize("name", ["", "  ", "N/A", "none", "Unknown", "-", "NULL"])
def test_placeholder_names_are_not_entities(name):
    with pytest.raises(ValueError):
        EntityMention(kind=EntityKind.MALWARE_FAMILY, name=name, rel_type=RelType.INDICATES)


def test_an_entity_mention_cannot_use_a_nonsense_relation():
    with pytest.raises(ValueError):
        EntityMention(kind=EntityKind.THREAT_ACTOR, name="APT29", rel_type=RelType.RESOLVES_TO)


def test_nul_is_stripped_from_names_and_attributes():
    e = EntityMention(kind=EntityKind.THREAT_ACTOR, name="APT\x0029", rel_type=RelType.ATTRIBUTED_TO, attributes={"a": "b\x00"})
    assert e.name == "APT29" and e.attributes == {"a": "b"}


def test_a_non_answer_cannot_carry_entities():
    from banteay.validation.contracts import Observation
    e = EntityMention(kind=EntityKind.THREAT_ACTOR, name="APT29", rel_type=RelType.ATTRIBUTED_TO)
    with pytest.raises(ValueError):
        Observation(source="otx", status="error", entities=[e])


# ------------------------------------------------- never raises, whatever it gets
FUZZ = settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(st.sampled_from(list(GENERAL.values())), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_general_responses_never_raise(case, rnd, n):
    value, name = case
    body = corrupt(golden(name), rnd, n)
    assert_well_formed(OTXAdapter(replying(200, body).client).fetch(detect(value)))


PAGES = [("facaai3.com", "passive_dns", "otx_domain_passive_dns_facaai3.com.json"),
         ("154.23.182.117", "passive_dns", "otx_ip_passive_dns_154.23.182.117.json"),
         ("facaai3.com", "url_list", "otx_domain_url_list_facaai3.com.json"),
         ("malware.wicar.org", "malware", "otx_domain_malware_malware.wicar.org.json")]


@FUZZ
@given(st.sampled_from(PAGES), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_pages_never_raise(case, rnd, n):
    value, group, name = case
    body = corrupt(golden(name), rnd, n)
    assert_well_formed(OTXAdapter(replying(200, body).client).fetch_relations(detect(value), group))


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)


@FUZZ
@given(st.sampled_from(list(GENERAL.values())), JSON, st.sampled_from([200, 200, 200, 301, 400, 404, 429, 500]))
def test_arbitrary_json_with_any_status_never_raises(case, body, status):
    assert_well_formed(OTXAdapter(replying(status, body).client).fetch(detect(case[0])))


@pytest.mark.parametrize("path, value", [
    (("pulse_info", "count"), -1), (("pulse_info", "count"), 1e308), (("pulse_info", "count"), "many"),
    (("pulse_info", "pulses"), "not-a-list"), (("pulse_info", "pulses"), [None, 5, "x", {}]),
    (("validation",), "x"), (("asn",), None), (("asn",), "AS99999999999999999999 owner"), (("country_code",), "USA"),
    (("reputation",), True),
])
def test_targeted_bad_field_values_never_raise(path, value):
    body = golden(GENERAL["ip"][1])
    node = body
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    o = OTXAdapter(replying(200, body).client).fetch(detect("154.23.182.117"))
    assert_well_formed(o)
    if o.status == "ok":
        assert o.score is None or 0 <= o.score <= 100


# ------------------------------------- tier 2 is not all anonymous (measured)
def test_the_real_anonymous_429_is_recorded_and_understood():
    body = golden("otx_domain_passive_dns_facaai3.com_nokey.json")
    assert body == {"detail": "Anonymous access to this endpoint is limited. Please authenticate."}
    page = OTXAdapter(replying(429, body).client).fetch_relations(detect("facaai3.com"), "passive_dns", api_key="k")
    assert page.status == "rate_limited" and "Please authenticate" in page.summary and not page.relations


def test_passive_dns_without_a_key_is_refused_before_a_request_is_wasted():
    rec = replying(200, golden("otx_domain_passive_dns_facaai3.com.json"))
    page = OTXAdapter(rec.client).fetch_relations(detect("facaai3.com"), "passive_dns")
    assert page.status == "no_key" and "OTX_API_KEY" in page.summary and rec.requests == [] and not page.is_live


@pytest.mark.parametrize("group, fixture, value", [
    ("url_list", "otx_domain_url_list_facaai3.com.json", "facaai3.com"),
    ("malware", "otx_domain_malware_malware.wicar.org.json", "malware.wicar.org"),
])
def test_the_other_groups_work_anonymously(group, fixture, value):
    rec = replying(200, golden(fixture))
    page = OTXAdapter(rec.client).fetch_relations(detect(value), group)
    assert page.status == "ok" and len(rec.requests) == 1 and "x-otx-api-key" not in rec.requests[0].headers


def test_otx_waits_longer_than_the_default_http_timeout():
    """OTX `general` took 24.8 s for facaai3.com (measured 2026-09-30); the 15 s default cut it."""
    import httpx

    from banteay.config import settings
    from banteay.sources.base import fetch_json
    from banteay.sources.otx import SPEC

    seen: list[dict] = []

    def slow(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions["timeout"])
        raise httpx.ReadTimeout("slow", request=request)

    with httpx.Client(transport=httpx.MockTransport(slow)) as client:
        result = fetch_json(SPEC, client, "https://otx.alienvault.com/api/v1/x", headers={})
    assert SPEC.timeout_seconds > settings.http_timeout_seconds
    assert SPEC.timeout_seconds < settings.lookup_timeout_seconds, "the lookup must not give up first"
    assert seen[0]["read"] == SPEC.timeout_seconds
    assert result.status == "error" and f"within {SPEC.timeout_seconds:g}s" in result.summary


# ---------------------------------------------------------------- TLP (ADR 0031)
@pytest.mark.parametrize("labels, expected", [
    ([], "clear"),
    (["white"], "clear"),                  # TLP 1.0's name for clear
    (["white", "green", "WHITE"], "green"),
    (["green", "Amber"], "amber"),
    (["amber+strict", "amber"], "amber+strict"),
    (["red", "white"], "red"),
    (["purple"], "amber"),                 # unknown label: fail closed, never public
    ([None, "", "  "], "clear"),           # no label at all
])
def test_the_answer_carries_the_most_restricted_pulse_tlp(labels, expected):
    payload = {"pulse_info": {"count": len(labels), "pulses": [
        {"id": f"p{i}", "name": f"pulse {i}", "TLP": t} for i, t in enumerate(labels)]}}
    assert parse_general(detect("facaai3.com"), payload).tlp == expected


def test_real_recordings_carry_their_pulse_tlp():
    assert general("domain").tlp == "green"        # 3 green + 1 white pulse
    assert general("file").tlp == "clear"          # 1 white pulse
    assert general("unknown_file").tlp == "clear"  # no pulse
