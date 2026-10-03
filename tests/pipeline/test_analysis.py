"""The rule-based assessment (ADR 0019), on case files built by real lookups over recorded responses.

Each test names a decision an analyst would check: the verdict is the aggregate's, the confidence is
explained, silence is not innocence, a single source does not justify blocking, known infrastructure
and Tor exits are not treated as attackers, a victim is not an IOC, and every cited id exists.
"""

from __future__ import annotations

import copy
import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, SHA, FakeNetwork, keys
from sqlalchemy.orm import Session

from banteay.indicators import detect
from banteay.pipeline import default_adapters, lookup
from banteay.pipeline.analysis import Assessment, assess, validate
from banteay.pipeline.casefile import build_casefile
from banteay.sources import NVDAdapter

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def case_for(db: Session, query: str, net: FakeNetwork | None = None, *, key_for=ALL_KEYS, only=None) -> dict:
    net = net or FakeNetwork()
    adapters = [a for a in default_adapters(net.client) if only is None or a.spec.slug in only]
    lookup(db, query, adapters=adapters, key_for=key_for, now=dt.datetime.now(dt.UTC),
           cooldown_seconds=300, nvd_adapter=NVDAdapter(net.client))
    built = build_casefile(db, detect(query))
    assert built is not None
    return built.as_dict()


def kinds(a: Assessment, kind: str) -> list[str]:
    return [f.text for f in a.findings if f.kind == kind]


def actions(a: Assessment) -> str:
    return " | ".join(r.action for r in a.recommendations)


def checked(case: dict) -> Assessment:
    a = assess(case)
    assert validate(a, case) == [], "the rule engine must always pass its own validator"
    return a


# ================================================================ corroborated malicious
def test_a_corroborated_malicious_domain_is_contained_with_reasons(db: Session):
    a = checked(case_for(db, "facaai3.com"))
    assert a.verdict == "malicious" and a.confidence_label == "moderate"
    assert "MALICIOUS" in a.summary and "VirusTotal" in a.summary
    assert any(t.startswith("Confidence") for t in kinds(a, "judgment")), "the confidence is always explained"
    assert "Block the domain at the DNS resolver" in actions(a)
    assert any("Resolves to 154.23.182.117" in t for t in kinds(a, "fact"))
    assert any("one community source" in t for t in kinds(a, "caveat")), "OTX-only attribution is a lead"
    assert any("Registered 2026-05-22" in t for t in kinds(a, "fact"))


def test_silence_is_listed_and_never_counted_as_clean(db: Session):
    case_for(db, "facaai3.com")                     # creates the domain -> IP edge
    a = checked(case_for(db, "154.23.182.117"))
    assert any("AbuseIPDB" in t and "silence is not a clean bill of health" in t for t in kinds(a, "fact"))
    assert a.verdict == "malicious" and "2 of 3 sources flag it" in a.summary
    assert any("Resolved to by facaai3.com" in t for t in kinds(a, "fact"))


# ================================================================ benign / known infrastructure
def test_known_benign_infrastructure_is_not_blocked(db: Session):
    a = checked(case_for(db, "8.8.8.8"))
    assert a.verdict == "benign"
    assert "No action needed" in actions(a) and "collateral" in a.recommendations[0].why
    assert not any("Block" in r.action for r in a.recommendations)


def test_popular_domain_flagged_by_a_couple_of_engines_is_explained_not_blocked(db: Session):
    a = checked(case_for(db, "google.com"))
    assert a.verdict == "benign" and not any("Block" in r.action for r in a.recommendations)


# ================================================================ single source / Tor
def test_one_source_alone_does_not_justify_blocking(db: Session):
    """Only VirusTotal is asked: a malicious verdict from one source is a lead to corroborate."""
    a = checked(case_for(db, "facaai3.com", only={"virustotal"}))
    assert a.verdict == "malicious"      # confidence is the aggregate's (moderate for one grade-A source)
    assert any("Only VirusTotal flags it" in t for t in kinds(a, "caveat"))
    assert any("rests on one source (VirusTotal, grade A)" in t for t in kinds(a, "judgment"))
    assert "Do not block yet" in actions(a) and "Block the domain" not in actions(a)


def test_a_tor_exit_is_relay_infrastructure_not_an_attacker(db: Session):
    a = checked(case_for(db, "185.220.101.34"))
    assert any("Tor exit node" in t for t in kinds(a, "fact"))
    assert "Decide by policy whether to block Tor exits" in actions(a)
    assert "Block the address at the perimeter firewall." not in actions(a)


# ================================================================ unknown / internal / zero keys
def test_no_opinion_is_unknown_not_clean_and_says_why(db: Session):
    a = checked(case_for(db, "facaai3.com", key_for=keys()))       # zero keys: OTX still answers keyless
    b = checked(case_for(db, "d41d8cd98f00b204e9800998ecf8427e", key_for=keys()))
    for x in (a, b):
        assert x.verdict != "benign" or x.confidence_label != "none"
    assert b.verdict == "unknown" and "not cleared" in b.summary and "Treat it as unknown, not safe." in actions(b)
    assert "VirusTotal: no key" in b.summary, "it must not claim nothing covers an MD5"
    assert any("VirusTotal was not asked: no API key is configured" in t for t in kinds(b, "caveat"))
    assert "Configure the missing source API keys." in actions(b)


def test_an_internal_address_is_assessed_on_local_data_only(db: Session):
    a = checked(case_for(db, "10.0.0.5"))
    assert a.verdict == "unknown" and any("never sent to outside sources" in t for t in kinds(a, "caveat"))


# ================================================================ disagreement
def test_disagreement_is_named_and_blocks_containment(db: Session):
    case = case_for(db, "8.8.8.8")
    agg = case["aggregate"]
    flip = copy.deepcopy(agg["opinions"][0])
    flip.update(source="abuseipdb", name="AbuseIPDB", grade="B", verdict="malicious", score=95,
                summary="Abuse confidence 95%.")
    agg["opinions"] = [o for o in agg["opinions"] if o["source"] != "abuseipdb"] + [flip]
    agg.update(verdict="suspicious", disagreement=True, benign_context=False, confidence=22)
    a = checked(case)
    assert any(t.startswith("Sources disagree: AbuseIPDB flag") for t in kinds(a, "judgment"))
    assert "The sources disagree" in a.summary and "Do not block yet" in actions(a)


# ================================================================ files, CVEs
def test_a_file_hash_gets_endpoint_actions_and_its_attack_techniques_are_graph_backed(db: Session):
    case = case_for(db, SHA)
    a = checked(case)
    if a.verdict == "malicious" and a.confidence_label != "low":
        assert "Add the hash to the EDR blocklist." in actions(a)
    assert set(a.attack_techniques) <= {e["name"] for e in case["entities"] if e["type"] == "attack_technique"}


def test_a_kev_cve_is_urgent_and_has_no_malicious_benign_verdict(db: Session):
    a = checked(case_for(db, "CVE-2021-44228"))
    assert a.confidence_label == "none" and a.score is None
    assert "exploited in the wild (CISA KEV)" in a.summary or "CVSS" in a.summary
    assert a.recommendations and "patch" in a.recommendations[0].action.lower()


# ================================================================ the validator (invariant 12)
def test_the_validator_rejects_invented_evidence_techniques_and_verdicts(db: Session):
    case = case_for(db, "facaai3.com")
    bad = assess(case).as_dict()
    bad["findings"].append({"kind": "fact", "text": "Mandiant says APT29.", "evidence": ["source:mandiant", "report:999999"]})
    bad["attack_techniques"] = ["T1059"]
    bad["verdict"] = "benign"
    problems = validate(bad, case)
    assert "finding cites source:mandiant, which is not in the case file" in problems
    assert "finding cites report:999999, which is not in the case file" in problems
    assert "ATT&CK id T1059 is not in the graph" in problems
    assert any(p.startswith("verdict benign differs") for p in problems)


def test_the_same_case_file_gives_the_same_assessment(db: Session):
    case = case_for(db, "facaai3.com")
    assert assess(case).as_dict() == assess(copy.deepcopy(case)).as_dict()


# ================================================================ warninglists (ADR 0024)
def test_a_known_scanner_is_said_with_no_api_key_at_all(db: Session):
    case = case_for(db, "162.142.125.10", key_for=keys())
    assert [w["name"] for w in case["warninglists"]] == ["censys-scanning"]
    assert case["aggregate"]["verdict"] == "unknown" and case["aggregate"]["benign_context"]
    a = checked(case)
    assert any("Censys" in t and "(scanner)" in t for t in kinds(a, "fact"))


def test_a_flagged_scanner_is_background_noise_not_a_targeted_attack(db: Session):
    case = case_for(db, "facaai3.com")
    case["warninglists"] = [{"name": "censys-scanning", "title": "Censys scanning", "kind": "scanner",
                             "note": "Internet-wide research scanner.", "matched": "x", "via_host": False}]
    a = checked(case)
    assert any("not an attack aimed at you" in t for t in kinds(a, "judgment"))


def test_open_resolver_and_hosting_lists_are_context_and_clear_nothing(db: Session):
    case = case_for(db, "8.8.8.8")
    assert [(w["name"], w["kind"]) for w in case["warninglists"]] == [("public-dns-v4", "context")]
    a = checked(case)
    assert any("Open DNS resolver" in t for t in kinds(a, "fact"))


def test_a_url_on_a_listed_host_is_not_cleared_by_it(db: Session):
    case = case_for(db, "https://docs.google.com/forms/d/x/viewform")
    assert case["warninglists"] and all(w["via_host"] for w in case["warninglists"])
    assert not case["aggregate"]["benign_context"]
    a = checked(case)
    assert any(t.startswith("Its host docs.google.com is on the MISP warninglist") for t in kinds(a, "fact"))


def test_the_validator_rejects_an_invented_warninglist(db: Session):
    case = case_for(db, "facaai3.com")
    bad = assess(case).as_dict()
    bad["findings"].append({"kind": "fact", "text": "On a list.", "evidence": ["warninglist:tranco10k"]})
    assert validate(bad, case) == ["finding cites warninglist:tranco10k, which is not in the case file"]
