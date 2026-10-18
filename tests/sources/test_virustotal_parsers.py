"""VirusTotal parsing, offline, against real recorded responses.

Nothing here touches the network or a database: the pure parsers are run on the
files in tests/fixtures/golden/, which were captured from the live API. That is
the point of recording them - a constructed fixture can only confirm what its
author already believed.
"""

from __future__ import annotations

import datetime as dt

import pytest
from adapter_helpers import SHA, golden

from banteay.indicators import IocType, RelType, detect
from banteay.repository.observations import content_hash
from banteay.sources.virustotal import (
    assess,
    parse_communicating_files,
    parse_file_relations,
    parse_mitre_trees,
    parse_object,
    parse_resolutions,
)

pytestmark = pytest.mark.contract


def obj(value: str, fixture_name: str):
    return parse_object(detect(value), golden(fixture_name), latency_ms=12)


# ------------------------------------------------------------ the five objects
def test_malicious_domain():
    o = obj("facaai3.com", "virustotal_domain_facaai3.com.json")
    assert (o.status, o.verdict, o.score) == ("ok", "malicious", 100)
    assert o.summary.startswith("14 of 89 engines flagged this domain as malicious (3 suspicious).")
    assert "NameSilo" in o.summary and "2026-05-22" in o.summary
    f = o.facts
    assert f["registrar"] == "NameSilo, LLC"
    assert f["registered_at"] == dt.datetime(2026, 5, 22, 10, 15, 6, tzinfo=dt.UTC)
    assert f["nameservers"] == ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"]
    assert f["resolved_ips"] == ["154.23.182.117"]
    assert o.evidence_url == "https://www.virustotal.com/gui/domain/facaai3.com"
    assert o.is_live and o.latency_ms == 12 and o.http_status == 200


def test_domain_edges_from_the_one_call_already_paid_for():
    o = obj("facaai3.com", "virustotal_domain_facaai3.com.json")
    edges = {(r.rel_type, r.target_value, r.direction) for r in o.relations}
    assert edges == {
        (RelType.RESOLVES_TO, "154.23.182.117", "out"),
        (RelType.USES_NAMESERVER, "ns1.dnsowl.com", "out"),
        (RelType.USES_NAMESERVER, "ns2.dnsowl.com", "out"),
        (RelType.USES_NAMESERVER, "ns3.dnsowl.com", "out"),
    }


def test_malicious_ip_carries_asn_and_owner():
    o = obj("154.23.182.117", "virustotal_ip_154.23.182.117.json")
    assert (o.verdict, o.score) == ("malicious", 100)
    assert o.facts == {
        "asn": 140227, "as_owner": "Hong Kong Communications International Co., Limited",
        "network": "154.23.180.0/22", "country": "HK", "continent": "AS", "rir": "APNIC",
    }
    assert "AS140227" in o.summary
    assert o.evidence["certificate"]["subject_cn"] == "www.tne88.com"
    assert o.evidence["jarm"]


def test_benign_public_resolver():
    o = obj("8.8.8.8", "virustotal_ip_8.8.8.8.json")
    assert (o.verdict, o.score) == ("benign", 0)
    assert o.facts["as_owner"] == "Google LLC" and o.facts["asn"] == 15169


def test_popular_domain_with_two_detections_is_benign_not_suspicious():
    """google.com: 2 of 89 engines say malicious. A raw count would mislabel it."""
    o = obj("google.com", "virustotal_domain_google.com.json")
    assert (o.verdict, o.score) == ("benign", 10)
    assert "false positives" in o.summary
    assert o.facts["popularity_rank"] == 1
    assert o.evidence["popularity_ranks"]["Alexa"] == 1


def test_redacted_registrant_is_not_reported_as_an_organisation():
    """VT replaces redacted names with a hex digest (`3307059bbb3149c4` on google.com)."""
    assert "registrant_org" not in obj("google.com", "virustotal_domain_google.com.json").facts


def test_file_facts():
    o = obj(SHA, f"virustotal_file_{SHA}.json")
    assert (o.verdict, o.score) == ("malicious", 100)
    f = o.facts
    assert f["sha256"] == SHA and f["md5"] == "660377cd2d194d92db067639b5fd7803"
    assert f["file_type"] == "Win32 EXE" and f["size_bytes"] == 17707344
    assert f["detection_ratio"] == "37/65"
    assert f["threat_label"] == "trojan.generickdq/farfli"
    assert f["names"][0] == "WinBox-Windows.exe"
    assert "r023c0dfh26" not in f["malware_families"], "one-off vendor noise must not become a family"
    assert f["malware_families"] == ["generickdq", "farfli"]
    assert o.evidence["imphash"] and o.evidence["sandbox_verdicts"]


def test_url():
    o = obj("http://facaai3.com/", "virustotal_url_http___facaai3.com_.json")
    assert o.verdict == "malicious" and o.facts == {}
    assert o.evidence["threat_names"] == ["Mal/HTMLGen-A"]
    assert o.evidence_url.startswith("https://www.virustotal.com/gui/url/")


@pytest.mark.parametrize("value, name", [
    ("facaai3.com", "virustotal_domain_facaai3.com.json"),
    ("154.23.182.117", "virustotal_ip_154.23.182.117.json"),
    ("google.com", "virustotal_domain_google.com.json"),
    (SHA, f"virustotal_file_{SHA}.json"),
])
def test_full_response_is_kept_as_raw_and_flagged_engines_named(value: str, name: str):
    o = obj(value, name)
    assert o.raw == golden(name), "raw must be the untouched response (schema fix 3)"
    assert all(set(e) == {"engine", "category", "result"} for e in o.evidence["flagged_by"])


def test_the_engines_that_objected_are_named():
    flagged = obj("facaai3.com", "virustotal_domain_facaai3.com.json").evidence["flagged_by"]
    assert len([e for e in flagged if e["category"] == "malicious"]) == 14
    assert {"BitDefender", "Sophos", "Webroot"} <= {e["engine"] for e in flagged}


# ---------------------------------------------------------------- the policy
@pytest.mark.parametrize("stats, verdict, score", [
    ({}, "unknown", None),
    ({"malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0}, "unknown", None),
    ({"harmless": 60, "undetected": 20}, "benign", 0),
    ({"malicious": 1, "harmless": 80}, "suspicious", 10),
    ({"malicious": 4, "harmless": 80}, "suspicious", 40),
    ({"malicious": 5, "harmless": 80}, "malicious", 50),
    ({"malicious": 10, "harmless": 80}, "malicious", 100),
    ({"malicious": 80, "harmless": 10}, "malicious", 100),     # saturates, never > 100
    ({"suspicious": 2, "harmless": 80}, "benign", 10),
    ({"suspicious": 3, "harmless": 80}, "suspicious", 15),
    ({"timeout": 5, "failure": 3}, "unknown", None),            # engines that did not answer do not count
])
def test_assess_thresholds(stats, verdict, score):
    a = assess(stats)
    assert (a.verdict, a.score) == (verdict, score)


def test_popularity_override_is_bounded():
    popular = {"Alexa": {"rank": 1}, "Majestic": {"rank": 5}}
    assert assess({"malicious": 3, "harmless": 80}, popular).verdict == "benign"
    assert assess({"malicious": 4, "harmless": 80}, popular).verdict == "suspicious"   # too many to excuse
    assert assess({"malicious": 6, "harmless": 80}, popular).verdict == "malicious"    # never overridden
    assert assess({"malicious": 2, "harmless": 80}, {"Alexa": {"rank": 1}}).verdict == "suspicious"  # one list is not enough
    assert assess({"malicious": 2, "harmless": 80}, {"a": 500, "b": 900}).verdict == "benign"        # plain ints work too
    assert assess({"malicious": 2, "harmless": 80}, {"a": 500_000, "b": 900_000}).verdict == "suspicious"


# ------------------------------------------------- churn must not write history
def test_volatile_fields_do_not_change_the_content_hash():
    """`times_submitted`, votes and modification dates drift constantly. If they
    were hashed, every refresh would append a 'changed' row."""
    base = golden("virustotal_domain_facaai3.com.json")
    a = parse_object(detect("facaai3.com"), base)
    drifted = golden("virustotal_domain_facaai3.com.json")
    attrs = drifted["data"]["attributes"]
    attrs["total_votes"] = {"harmless": 9, "malicious": 9}
    attrs["last_modification_date"] = 1
    attrs["last_analysis_date"] = 1
    b = parse_object(detect("facaai3.com"), drifted)
    digest = lambda o: content_hash(o.status, o.verdict, o.score, o.evidence)  # noqa: E731
    assert digest(a) == digest(b)


def test_a_real_change_in_detections_does_change_the_hash():
    a = obj("facaai3.com", "virustotal_domain_facaai3.com.json")
    changed = golden("virustotal_domain_facaai3.com.json")
    changed["data"]["attributes"]["last_analysis_stats"]["malicious"] += 1
    b = parse_object(detect("facaai3.com"), changed)
    digest = lambda o: content_hash(o.status, o.verdict, o.score, o.evidence)  # noqa: E731
    assert digest(a) != digest(b)


# ----------------------------------------------------------- tier-2 pages
def test_domain_resolutions():
    relations, total, cursor = parse_resolutions(detect("facaai3.com"), golden("virustotal_domain_resolutions_facaai3.com.json"))
    assert total == 1 and cursor is None
    (r,) = relations
    assert (r.rel_type, r.target_value, r.direction) == (RelType.RESOLVES_TO, "154.23.182.117", "out")
    assert r.attributes["vt_last_analysis_stats"]["malicious"] == 12
    assert r.attributes["observed"].startswith("2026-05-24")


def test_ip_resolutions_are_the_co_hosted_domains_pointing_in():
    relations, total, cursor = parse_resolutions(detect("154.23.182.117"), golden("virustotal_ip_resolutions_154.23.182.117.json"))
    assert total == 39 and cursor, "the UI needs the total and a cursor to say '10 of 39' and load more"
    assert len(relations) == 10
    assert {r.direction for r in relations} == {"in"}, "host --resolves-to--> ip, so the host is the source"
    assert {"facaai3.com", "faccai22.com", "nlinkxai.com"} <= {r.target_value for r in relations}


def test_communicating_files_carry_typed_facts_not_the_whole_file_object():
    relations, total, cursor = parse_communicating_files(golden("virustotal_domain_communicating_files_facaai3.com.json"))
    assert total == 66 and cursor and len(relations) == 3
    first = relations[0]
    assert (first.rel_type, first.direction, first.target_type) == (RelType.COMMUNICATES_WITH, "in", IocType.SHA256)
    assert first.target_value == SHA
    assert first.target_facts["detection_ratio"] == "37/65"
    assert first.target_facts["threat_label"] == "trojan.generickdq/farfli"
    assert "last_analysis_results" not in first.attributes, "a 24 KB file object must not ride along on every edge"
    assert len(first.model_dump_json()) < 3000


def test_mitre_trees_become_one_edge_per_technique_with_corroboration():
    relations, total, cursor = parse_mitre_trees(golden(f"virustotal_file_behaviour_mitre_{SHA}.json"))
    assert total == 17 and cursor is None
    by_id = {r.target_value: r for r in relations}
    assert len(by_id) == len(relations), "a technique seen by two sandboxes is still one edge"
    two = by_id["T1027"]
    assert two.attributes["seen_in"] == ["CAPA", "CAPE Sandbox"]
    assert two.confidence > by_id["T1012"].confidence, "a second sandbox agreeing raises confidence"
    assert {r.rel_type for r in relations} == {RelType.USES}
    assert all(detect(t).type is IocType.ATTACK_TECHNIQUE for t in by_id)
    assert "TA0005 Stealth" in two.attributes["tactics"] or two.attributes["tactics"]


def test_edges_never_point_at_a_keyword():
    """Every relation target must be something layer 0 accepts as an indicator
    (the Relation contract enforces it; this proves the real data satisfies it)."""
    for name, fn in [
        ("virustotal_domain_communicating_files_facaai3.com.json", parse_communicating_files),
        (f"virustotal_file_behaviour_mitre_{SHA}.json", parse_mitre_trees),
    ]:
        for r in fn(golden(name))[0]:
            assert detect(r.target_value).type is not IocType.KEYWORD


# ------------------------------------------------- a file's sandbox relations (ADR 0041)
def test_a_files_contacted_domains_point_out_from_the_file_with_their_own_detections():
    relations, total, cursor = parse_file_relations("contacted_domains", golden(f"virustotal_file_contacted_domains_{SHA}.json"))
    assert total == 7 and cursor is None and len(relations) == 7
    by = {r.target_value: r for r in relations}
    c2 = by["facaai3.com"]
    assert (c2.rel_type, c2.direction) == (RelType.COMMUNICATES_WITH, "out")
    assert c2.attributes["vt_last_analysis_stats"]["malicious"] == 14
    assert by["time.windows.com"].attributes["vt_last_analysis_stats"]["malicious"] == 0, \
        "the sandbox's own Windows traffic is kept, told apart by its stats"


def test_a_files_contacted_ips_come_in_pages():
    relations, total, cursor = parse_file_relations("contacted_ips", golden(f"virustotal_file_contacted_ips_{SHA}.json"))
    assert total == 20 and cursor and len(relations) == 10, "the UI says '10 of 20' and can load more"
    assert {detect(r.target_value).type for r in relations} == {IocType.IPV4}
    c2 = next(r for r in relations if r.target_value == "154.23.182.117")
    assert c2.attributes["vt_last_analysis_stats"]["malicious"] == 9


def test_contacted_urls_are_read_from_the_url_and_an_odd_item_is_skipped_not_fatal():
    empty, total, _ = parse_file_relations("contacted_urls", golden(f"virustotal_file_contacted_urls_{SHA}.json"))
    assert (empty, total) == ([], 0), "the real page for this file is empty"
    relations, total, _ = parse_file_relations(
        "contacted_urls", golden(f"virustotal_file_contacted_urls_constructed_{SHA}.json"))
    assert total == 3 and [r.target_value for r in relations] == ["http://payload.example.com/stage2.bin"]
    assert relations[0].attributes["vt_last_analysis_stats"]["malicious"] == 14


def test_dropped_files_carry_file_facts_and_an_unanalysed_one_still_makes_an_edge():
    relations, total, cursor = parse_file_relations("dropped_files", golden(f"virustotal_file_dropped_files_{SHA}.json"))
    assert total == 6 and cursor is None and len(relations) == 6
    assert {(r.rel_type, r.direction, r.target_type) for r in relations} == {(RelType.DROPS, "out", IocType.SHA256)}
    by = {r.target_value: r for r in relations}
    bad = by["4a759b3b2dc5eadf704e70cf0ef1b133b77b630ae88180ab622d37e4d6fe4550"]
    assert bad.target_facts["detection_ratio"] == "41/68" and bad.target_facts["names"][0] == "WIWTeFCoxpS.exe"
    stub = by["38c4a4e10de77aae0e9e17ffdcfb2473f74d7799abc410355d2e60f582b6b460"]
    assert stub.target_facts == {} and stub.attributes["vt_last_analysis_stats"] == {}
    assert all(len(r.model_dump_json()) < 3000 for r in relations), "a 25 KB file object must not ride on the edge"
