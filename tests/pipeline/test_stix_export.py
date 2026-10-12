"""STIX 2.1 export of a case file (ADR 0029), against the test database and recorded responses.

The decisions under test: every bundle is valid STIX 2.1 (parsed back by the OASIS library with
custom content refused); the indicator carries a working detection pattern, our verdict as an
indicator type, and the confidence; neighbours keep their relationships (an observable "indicates"
a named thing through its Indicator); ids are stable across exports; internal values and
TLP:AMBER/RED never appear (left out and counted in a note, or the export refused when it is the
subject); demo data is labelled; the analyst's verdict becomes an opinion; ATT&CK data carries
MITRE's attribution.
"""

from __future__ import annotations

import json

import pytest
import stix2
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session
from stix2patterns.validator import run_validator

from banteay.indicators import EntityType, RelType, detect
from banteay.pipeline import default_adapters, lookup
from banteay.pipeline.stix import ExportRefused, export_stix, observable
from banteay.repository import upsert_relationship
from banteay.repository.annotations import add_tag, set_verdict
from banteay.repository.graph import upsert_entity, upsert_observable

pytestmark = [pytest.mark.db, pytest.mark.integrity]


@pytest.fixture
def domain(db: Session) -> int:
    """facaai3.com looked up once against the recorded responses: VT, OTX, AbuseIPDB."""
    lookup(db, "facaai3.com", adapters=default_adapters(FakeNetwork().client), key_for=ALL_KEYS)
    db.flush()
    return db.execute(text("SELECT id FROM nodes WHERE lookup_key = 'domain:facaai3.com'")).scalar()


def objects(bundle: dict, kind: str) -> list[dict]:
    return [o for o in bundle["objects"] if o["type"] == kind]


def strict_parse(bundle: dict) -> None:
    stix2.parse(json.dumps(bundle), allow_custom=False)       # raises on anything the spec forbids


def link(db: Session, a: int, value: str, rel: RelType = RelType.RESOLVES_TO, **kw) -> int:
    nid = upsert_observable(db, detect(value), provenance="vendor-report", **kw)[0]
    upsert_relationship(db, source_node_id=a, target_node_id=nid, rel_type=rel, confidence=70)
    return nid


def test_a_case_file_is_a_valid_bundle_with_a_working_pattern(db: Session, domain: int):
    out = export_stix(db, detect("facaai3.com"))
    strict_parse(out.bundle)
    ind = objects(out.bundle, "indicator")[0]
    assert ind["pattern"] == "[domain-name:value = 'facaai3.com']" and ind["pattern_type"] == "stix"
    assert ind["indicator_types"] == ["malicious-activity"] and 0 < ind["confidence"] <= 100
    assert "Banteay verdict: malicious" in ind["description"]
    assert {r["source_name"] for r in ind["external_references"]} >= {"VirusTotal"}
    rels = {(r["relationship_type"], r["source_ref"].split("--")[0], r["target_ref"].split("--")[0])
            for r in objects(out.bundle, "relationship")}
    assert ("based-on", "indicator", "domain-name") in rels
    assert ("resolves-to", "domain-name", "ipv4-addr") in rels
    assert ("indicates", "indicator", "threat-actor") in rels and ("indicates", "indicator", "malware") in rels
    assert objects(out.bundle, "identity")[0]["name"] == "Banteay CTI"
    assert out.filename == "banteay-facaai3.com.stix.json" and out.withheld == 0


def test_ids_are_stable_across_exports(db: Session, domain: int):
    a, b = (export_stix(db, detect("facaai3.com")).bundle for _ in range(2))
    assert {o["id"] for o in a["objects"]} == {o["id"] for o in b["objects"]}


def test_internal_neighbours_are_left_out_and_counted(db: Session, domain: int):
    link(db, domain, "10.20.30.40")
    link(db, domain, "dc01.corp.local", RelType.USES_NAMESERVER)
    out = export_stix(db, detect("facaai3.com"))
    strict_parse(out.bundle)
    dumped = json.dumps(out.bundle)
    assert "10.20.30.40" not in dumped and "corp.local" not in dumped
    assert out.withheld == 2 and "2 related item(s) were left out" in objects(out.bundle, "note")[0]["content"]


def test_tlp_amber_is_never_exported(db: Session, domain: int, source):
    link(db, domain, "203.0.113.9", tlp="amber")
    rid = db.execute(text("INSERT INTO intel_reports (source_id, url, title, summary, tlp) VALUES "
                          "(:s, 'https://example.org/amber', 'Partner-only', 'x', 'red') RETURNING id"), {"s": source.id}).scalar()
    db.execute(text("INSERT INTO report_nodes (report_id, node_id) VALUES (:r, :n)"), {"r": rid, "n": domain})
    out = export_stix(db, detect("facaai3.com"))
    dumped = json.dumps(out.bundle)
    assert "203.0.113.9" not in dumped and "Partner-only" not in dumped and out.withheld == 2
    upsert_observable(db, detect("198.51.100.77"), tlp="amber")
    with pytest.raises(ExportRefused) as refused:
        export_stix(db, detect("198.51.100.77"))
    assert refused.value.code == "restricted_tlp"


@pytest.mark.parametrize("value, code", [("10.0.0.5", "internal_value"), ("never-seen.example.org", "not_found")])
def test_the_subject_itself_can_be_refused(db: Session, value: str, code: str):
    if code == "internal_value":
        upsert_observable(db, detect(value))
    with pytest.raises(ExportRefused) as refused:
        export_stix(db, detect(value))
    assert refused.value.code == code


def test_a_report_mentioning_it_is_a_report_object(db: Session, domain: int, source):
    rid = db.execute(text("INSERT INTO intel_reports (source_id, url, title, summary, published_at) VALUES "
                          "(:s, 'https://blog.example.org/silverfox', 'Silver Fox targets Cambodia', 'lead', now()) "
                          "RETURNING id"), {"s": source.id}).scalar()
    db.execute(text("INSERT INTO report_nodes (report_id, node_id) VALUES (:r, :n)"), {"r": rid, "n": domain})
    out = export_stix(db, detect("facaai3.com"))
    strict_parse(out.bundle)
    rep = objects(out.bundle, "report")[0]
    ind = objects(out.bundle, "indicator")[0]
    assert rep["name"] == "Silver Fox targets Cambodia" and rep["object_refs"] == [ind["id"]]
    assert rep["external_references"][0]["url"] == "https://blog.example.org/silverfox"


def test_the_analyst_verdict_is_an_opinion_and_tags_are_labels(db: Session, domain: int):
    set_verdict(db, domain, verdict="benign", reason="Our own test domain", username="sokha-k77")
    add_tag(db, domain, "Phishing Campaign Sept")
    out = export_stix(db, detect("facaai3.com"))
    strict_parse(out.bundle)
    op = objects(out.bundle, "opinion")[0]
    assert op["opinion"] == "strongly-disagree" and "Our own test domain" in op["explanation"]
    assert "sokha-k77" not in json.dumps(out.bundle), "analyst names stay inside Banteay"
    assert "phishing-campaign-sept" in objects(out.bundle, "indicator")[0]["labels"]


def test_demo_data_is_labelled(db: Session):
    upsert_observable(db, detect("198.51.100.23"), verdict="malicious", is_synthetic=True)
    ind = objects(export_stix(db, detect("198.51.100.23")).bundle, "indicator")[0]
    assert "synthetic-demo" in ind["labels"] and ind["description"].startswith("[DEMO]")


def test_attack_data_is_mapped_and_attributed(db: Session):
    tech = upsert_entity(db, ent_type=EntityType.ATTACK_TECHNIQUE, name="Command and Scripting Interpreter",
                         external_id="T1059", external_url="https://attack.mitre.org/techniques/T1059")[0]
    group = upsert_entity(db, ent_type=EntityType.ATTACK_GROUP, name="APT29", aliases=["Cozy Bear"], external_id="G0016")[0]
    tool = upsert_entity(db, ent_type=EntityType.ATTACK_SOFTWARE, name="AdFind", external_id="S0552",
                         attributes={"software_kind": "tool"})[0]
    for src in (group, tool):
        upsert_relationship(db, source_node_id=src, target_node_id=tech, rel_type=RelType.USES)
    out = export_stix(db, detect("T1059"))
    strict_parse(out.bundle)
    ap = objects(out.bundle, "attack-pattern")[0]
    assert ap["external_references"][0] == {"source_name": "mitre-attack", "external_id": "T1059",
                                            "url": "https://attack.mitre.org/techniques/T1059"}
    assert objects(out.bundle, "intrusion-set")[0]["aliases"] == ["Cozy Bear"] and objects(out.bundle, "tool")
    assert {r["relationship_type"] for r in objects(out.bundle, "relationship")} == {"uses"}
    assert any("The MITRE Corporation" in n["content"] for n in objects(out.bundle, "note"))


@pytest.mark.parametrize("ioc_type, value", [
    ("url", "http://evil.example.com/a'b\\c?x=1&y='2'"), ("domain", "xn--80ak6aa92e.com"),
    ("sha256", "a" * 64), ("md5", "b" * 32), ("ipv6", "2001:db8::1"), ("cidr", "198.51.100.0/24"),
    ("email", "o'brien@example.com"), ("file_name", "inv'oice.pdf.exe"), ("asn", "AS15169"),
    ("mutex", "Global\\Mtx'1"), ("registry_key", "HKLM\\Software\\Run'x"),
])
def test_every_pattern_is_valid_and_quotes_are_escaped(ioc_type: str, value: str):
    _, pattern = observable(ioc_type, value)
    assert run_validator(pattern, stix_version="2.1") == [], pattern
    stix2.Indicator(pattern=pattern, pattern_type="stix", valid_from="2026-01-01T00:00:00Z")


def test_a_lookup_marks_the_indicator_with_its_sources_tlp(db: Session, monkeypatch):
    """ADR 0031: the TLP of an OTX answer reaches the observable, so the export refuses an indicator
    known only from an AMBER pulse, and a later lookup with public pulses does not lower it again."""
    import pipeline_helpers

    real = pipeline_helpers.golden

    def amber(name):
        data = real(name)
        if name == "otx_domain_facaai3.com.json":
            data["pulse_info"]["pulses"][0]["TLP"] = "amber"
        return data

    monkeypatch.setattr(pipeline_helpers, "golden", amber)
    lookup(db, "facaai3.com", adapters=default_adapters(FakeNetwork().client), key_for=ALL_KEYS)
    db.flush()
    with pytest.raises(ExportRefused) as refused:
        export_stix(db, detect("facaai3.com"))
    assert refused.value.code == "restricted_tlp"

    monkeypatch.setattr(pipeline_helpers, "golden", real)
    lookup(db, "facaai3.com", refresh=True, adapters=default_adapters(FakeNetwork().client), key_for=ALL_KEYS,
           cooldown_seconds=0)
    db.flush()
    assert db.execute(text("SELECT o.tlp::text FROM observables o JOIN nodes n ON n.id = o.node_id "
                           "WHERE n.lookup_key = 'domain:facaai3.com'")).scalar() == "amber"


def test_green_data_is_marked_green_not_white(db: Session, domain: int):
    """The recorded facaai3.com answer has TLP:GREEN pulses: the export must say GREEN."""
    out = export_stix(db, detect("facaai3.com"))
    ind = next(o for o in objects(out.bundle, "indicator") if "facaai3.com" in o["pattern"])
    assert ind["object_marking_refs"] == [stix2.TLP_GREEN.id]
    # and the lookup page gets it to show (the TLP chip)
    from banteay.pipeline.casefile import build_casefile
    case = build_casefile(db, detect("facaai3.com"))
    assert case is not None and case.indicator["tlp"] == "green"
    ip = build_casefile(db, detect("154.23.182.117"))   # a neighbour: the domain's pulses do not mark it
    assert ip is not None and ip.indicator["tlp"] == "clear"


def test_the_backfill_migration_raises_rows_written_before_the_fix(db: Session, domain: int):
    """Migration 013 on a row the old code left at 'clear' while its OTX answer had GREEN pulses."""
    from pathlib import Path

    db.execute(text("UPDATE observables SET tlp = 'clear' WHERE node_id = :n"), {"n": domain})
    sql = (Path(__file__).resolve().parents[2] / "db" / "migrations" / "013_observable_tlp_backfill.sql").read_text()
    db.connection().exec_driver_sql(sql)
    assert db.execute(text("SELECT tlp::text FROM observables WHERE node_id = :n"), {"n": domain}).scalar() == "green"
    db.execute(text("UPDATE observables SET tlp = 'red' WHERE node_id = :n"), {"n": domain})
    db.connection().exec_driver_sql(sql)      # never lowers
    assert db.execute(text("SELECT tlp::text FROM observables WHERE node_id = :n"), {"n": domain}).scalar() == "red"
