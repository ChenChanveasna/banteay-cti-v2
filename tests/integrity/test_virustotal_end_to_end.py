"""Step 3's own definition of done (docs/00-BUILD-ORDER.md):

    "a real VT lookup writes one `source_observations` row with its raw payload,
     merges into `ip_facts`, and re-running it appends nothing."

Done here offline: the adapter runs against a recorded response through a fake
transport, and its output goes through the real repository into the real (test)
database. The pipeline (Step 4) will do exactly this composition; doing it by
hand here proves the two halves fit before the glue exists.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sources"))
from adapter_helpers import FAKE_KEY, SHA, golden, replying

from banteay.db.models import (
    DomainFacts,
    FileFacts,
    IpFacts,
    Source,
    SourceObservation,
)
from banteay.indicators import detect
from banteay.repository import (
    merge_facts,
    record_observation,
    upsert_observable,
    upsert_relationship,
)
from banteay.repository.observations import (
    answered_observations,
    last_analysed_at,
)
from banteay.sources import VirusTotalAdapter
from banteay.sources.catalogue import SPECS, register_sources

pytestmark = [pytest.mark.db, pytest.mark.integrity]

FACT_TABLE = {"ipv4": "ipv4", "domain": "domain", "sha256": "sha256"}


def ingest(db: Session, source: Source, value: str, fixture: str):
    """What the pipeline will do for one lookup, by hand."""
    indicator = detect(value)
    node_id, _ = upsert_observable(db, indicator)
    observation = VirusTotalAdapter(replying(200, golden(fixture)).client).fetch(indicator, api_key=FAKE_KEY)
    row = record_observation(
        db, node_id=node_id, source=source, status=observation.status, verdict=observation.verdict,
        score=observation.score, summary=observation.summary, evidence=observation.evidence,
        raw=observation.raw, evidence_url=observation.evidence_url, is_live=observation.is_live,
        latency_ms=observation.latency_ms, http_status=observation.http_status)
    if observation.facts:
        merge_facts(db, node_id=node_id, ioc_type=indicator.type.value, source=source, facts=observation.facts)
    return node_id, observation, row


@pytest.fixture
def vt(db: Session) -> Source:
    return register_sources(db)["virustotal"]


def test_one_lookup_one_row_with_its_raw_payload(db: Session, vt: Source) -> None:
    node, _observation, _row = ingest(db, vt, "154.23.182.117", "virustotal_ip_154.23.182.117.json")
    rows = db.query(SourceObservation).filter_by(node_id=node).all()
    assert len(rows) == 1 and rows[0].is_current
    assert rows[0].status == "ok" and rows[0].verdict == "malicious" and rows[0].score == 100
    assert rows[0].raw == golden("virustotal_ip_154.23.182.117.json"), "the untouched response is stored"
    assert rows[0].is_live and rows[0].http_status == 200
    assert rows[0].evidence["stats"]["malicious"] == 12
    assert rows[0].evidence_url == "https://www.virustotal.com/gui/ip-address/154.23.182.117"


def test_facts_are_merged_into_the_typed_table_with_attribution(db: Session, vt: Source) -> None:
    node, _, _ = ingest(db, vt, "154.23.182.117", "virustotal_ip_154.23.182.117.json")
    facts = db.get(IpFacts, node)
    assert (facts.asn, facts.country, facts.rir, facts.network) == (140227, "HK", "APNIC", "154.23.180.0/22")
    assert facts.as_owner.startswith("Hong Kong Communications")
    assert facts.field_sources["asn"]["source"] == "virustotal" and facts.field_sources["asn"]["grade"] == "A"


def test_running_it_again_appends_nothing(db: Session, vt: Source) -> None:
    node, _, first = ingest(db, vt, "154.23.182.117", "virustotal_ip_154.23.182.117.json")
    _, _, second = ingest(db, vt, "154.23.182.117", "virustotal_ip_154.23.182.117.json")
    assert second.id == first.id
    assert db.query(SourceObservation).filter_by(node_id=node).count() == 1
    assert db.query(IpFacts).filter_by(node_id=node).count() == 1


def test_a_changed_detection_count_appends_history_not_an_overwrite(db: Session, vt: Source) -> None:
    node, _, _ = ingest(db, vt, "facaai3.com", "virustotal_domain_facaai3.com.json")
    body = golden("virustotal_domain_facaai3.com.json")
    body["data"]["attributes"]["last_analysis_stats"]["malicious"] = 20
    indicator = detect("facaai3.com")
    obs = VirusTotalAdapter(replying(200, body).client).fetch(indicator, api_key=FAKE_KEY)
    record_observation(db, node_id=node, source=vt, status=obs.status, verdict=obs.verdict, score=obs.score,
                       summary=obs.summary, evidence=obs.evidence, raw=obs.raw)
    rows = db.query(SourceObservation).filter_by(node_id=node).order_by(SourceObservation.id).all()
    assert [r.is_current for r in rows] == [False, True]
    assert [r.evidence["stats"]["malicious"] for r in rows] == [14, 20], "VT going 14 -> 20 is now a query"


def test_volatile_drift_alone_does_not_append_a_row(db: Session, vt: Source) -> None:
    node, _, _ = ingest(db, vt, "facaai3.com", "virustotal_domain_facaai3.com.json")
    body = golden("virustotal_domain_facaai3.com.json")
    body["data"]["attributes"].update(total_votes={"harmless": 50, "malicious": 50}, last_modification_date=1, last_analysis_date=2)
    obs = VirusTotalAdapter(replying(200, body).client).fetch(detect("facaai3.com"), api_key=FAKE_KEY)
    record_observation(db, node_id=node, source=vt, status=obs.status, verdict=obs.verdict, score=obs.score,
                       summary=obs.summary, evidence=obs.evidence, raw=obs.raw)
    assert db.query(SourceObservation).filter_by(node_id=node).count() == 1


def test_domain_facts_and_file_facts_land_in_their_own_tables(db: Session, vt: Source) -> None:
    dnode, _, _ = ingest(db, vt, "facaai3.com", "virustotal_domain_facaai3.com.json")
    fnode, _, _ = ingest(db, vt, SHA, f"virustotal_file_{SHA}.json")
    domain, file = db.get(DomainFacts, dnode), db.get(FileFacts, fnode)
    assert domain.registrar == "NameSilo, LLC" and domain.nameservers == ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"]
    assert domain.resolved_ips == ["154.23.182.117"]
    assert file.sha256 == SHA and file.detection_ratio == "37/65" and file.threat_label == "trojan.generickdq/farfli"


def test_the_typed_table_answers_a_pivot_a_json_blob_could_not(db: Session, vt: Source) -> None:
    """Schema fix 2's point: 'every IP in AS140227' is a query, not a scan of JSON."""
    from banteay.repository.facts import find_by_asn
    node, _, _ = ingest(db, vt, "154.23.182.117", "virustotal_ip_154.23.182.117.json")
    assert find_by_asn(db, 140227) == [node]


def test_relations_from_the_object_write_edges_through_the_repository(db: Session, vt: Source) -> None:
    node, observation, _ = ingest(db, vt, "facaai3.com", "virustotal_domain_facaai3.com.json")
    for r in observation.relations:
        target = detect(r.target_value)
        target_id, _ = upsert_observable(db, target)
        a, b = (node, target_id) if r.direction == "out" else (target_id, node)
        upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type=r.rel_type, confidence=r.confidence,
                            source_id=vt.id, attributes=r.attributes)
    from sqlalchemy import text
    edges = set(db.execute(text("select rel_type, t.lookup_key from relationships r join nodes t on t.id = r.target_node_id")).all())
    assert edges == {("resolves-to", "ipv4:154.23.182.117"), ("uses-nameserver", "domain:ns1.dnsowl.com"),
                     ("uses-nameserver", "domain:ns2.dnsowl.com"), ("uses-nameserver", "domain:ns3.dnsowl.com")}


def test_a_not_found_is_stored_as_an_answer_and_served(db: Session, vt: Source) -> None:
    indicator = detect("891ad66ebd28bae531499b9d90f150f23bc96b82b326f67582d463652316fec6")
    node, _ = upsert_observable(db, indicator)
    obs = VirusTotalAdapter(replying(404, golden("virustotal_file_891ad66ebd28bae531499b9d90f150f23bc96b82b326f67582d463652316fec6.json")).client).fetch(indicator, api_key=FAKE_KEY)
    record_observation(db, node_id=node, source=vt, status=obs.status, verdict=obs.verdict, score=obs.score, summary=obs.summary, raw=obs.raw)
    assert [o.status for o in answered_observations(db, node_id=node)] == ["not_found"]
    assert last_analysed_at(db, node_id=node) is not None


def test_no_key_and_unsupported_leave_nothing_behind(db: Session, vt: Source) -> None:
    node, _ = upsert_observable(db, detect("facaai3.com"))
    none = VirusTotalAdapter(replying(200, {}).client).fetch(detect("facaai3.com"), api_key=None)
    assert record_observation(db, node_id=node, source=vt, status=none.status, summary=none.summary) is None
    assert db.query(SourceObservation).count() == 0


# ------------------------------------------------------------------ catalogue
def test_register_sources_creates_the_virustotal_row_from_its_spec(db: Session) -> None:
    rows = register_sources(db)
    vt = rows["virustotal"]
    assert (vt.name, vt.category, vt.reliability_grade, vt.rate_limit_per_min, vt.rate_limit_per_day) == \
        ("VirusTotal", "reputation", "A", 4, 500)
    assert vt.requires_api_key and vt.api_key_env == "VIRUSTOTAL_API_KEY" and float(vt.weight) == 1.5


def test_register_sources_is_idempotent_and_keeps_an_admin_tuning(db: Session) -> None:
    register_sources(db)
    db.execute(__import__("sqlalchemy").text("update sources set config = '{\"endpoint\": \"https://proxy.example/v3\"}' where slug = 'virustotal'"))
    rows = register_sources(db)
    assert db.query(Source).filter_by(slug="virustotal").count() == 1
    assert rows["virustotal"].config["endpoint"] == "https://proxy.example/v3", "config is merged, not replaced"
    assert len(rows) == len(SPECS)
