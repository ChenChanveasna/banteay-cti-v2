"""All three sources through the real repository, for `facaai3.com` / `154.23.182.117`.

What only three sources can prove:
  * an edge that VirusTotal AND OTX both assert exists once, attributed to both
    (ADR 0009 - this is the case that motivated `relationship_sources`);
  * the merged facts are the same in all 6 arrival orders, and the grade-C source
    that disagrees (OTX says US, the others HK) never wins;
  * verdicts stay per-source: malicious / unknown / malicious, none averaged away.
"""

from __future__ import annotations

import sys
from itertools import permutations
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sources"))
from adapter_helpers import FAKE_KEY, golden, replying

from banteay.db.models import IpFacts, RelationshipSource, Source
from banteay.indicators import detect
from banteay.repository import (
    merge_facts,
    record_observation,
    upsert_observable,
    upsert_relationship,
)
from banteay.repository.observations import answered_observations
from banteay.sources import AbuseIPDBAdapter, OTXAdapter, VirusTotalAdapter
from banteay.sources.catalogue import register_sources

pytestmark = [pytest.mark.db, pytest.mark.integrity]

IP, DOMAIN = "154.23.182.117", "facaai3.com"


@pytest.fixture
def sources(db: Session) -> dict[str, Source]:
    return register_sources(db)


def lookup(which: str, value: str):
    ind = detect(value)
    if which == "virustotal":
        name = "virustotal_ip_154.23.182.117.json" if ind.value == IP else "virustotal_domain_facaai3.com.json"
        return VirusTotalAdapter(replying(200, golden(name)).client).fetch(ind, api_key=FAKE_KEY)
    if which == "abuseipdb":
        return AbuseIPDBAdapter(replying(200, golden("abuseipdb_ip_154.23.182.117.json")).client).fetch(ind, api_key=FAKE_KEY)
    name = "otx_ip_154.23.182.117.json" if ind.value == IP else "otx_domain_facaai3.com.json"
    return OTXAdapter(replying(200, golden(name)).client).fetch(ind)      # no key at all


def ingest(db: Session, sources: dict[str, Source], which: str, value: str):
    obs = lookup(which, value)
    assert obs.status == "ok", obs.summary
    node, _ = upsert_observable(db, detect(value))
    record_observation(db, node_id=node, source=sources[which], status=obs.status, verdict=obs.verdict,
                       score=obs.score, summary=obs.summary, evidence=obs.evidence, raw=obs.raw)
    if obs.facts:
        merge_facts(db, node_id=node, ioc_type=detect(value).type.value, source=sources[which], facts=obs.facts)
    return node, obs


def test_the_catalogue_now_holds_three_sources_and_otx_needs_no_key(sources):
    grades = {s.slug: s.reliability_grade for s in sources.values()}
    assert {k: grades[k] for k in ("virustotal", "abuseipdb", "otx")} == {"virustotal": "A", "abuseipdb": "B", "otx": "C"}
    assert sources["otx"].requires_api_key is False and sources["virustotal"].requires_api_key is True


@pytest.mark.parametrize("order", list(permutations(["virustotal", "abuseipdb", "otx"])))
def test_merged_ip_facts_are_identical_in_every_arrival_order(db: Session, sources, order):
    for which in order:
        ingest(db, sources, which, IP)
    node, _ = upsert_observable(db, detect(IP))
    row = db.get(IpFacts, node)
    assert (row.asn, row.country, row.continent) == (140227, "HK", "AS"), \
        "OTX says US / NA; VirusTotal (grade A) says HK / AS and must win in every order"
    who = {f: s["source"] for f, s in row.field_sources.items()}
    assert who["country"] == "virustotal" and who["asn"] == "virustotal" and who["abuse_reports"] == "abuseipdb"
    assert row.as_owner.startswith("Hong Kong Communications"), "VT's capitalised owner beats OTX's lower-cased one"


def test_a_grade_c_source_fills_gaps_it_does_not_overwrite(db: Session, sources):
    """OTX is the only one that knows the continent here (VT gives AS, so VT wins it too):
    check with OTX arriving alone, then the better sources arriving after."""
    node, _ = ingest(db, sources, "otx", IP)
    assert db.get(IpFacts, node).country == "US"
    ingest(db, sources, "abuseipdb", IP)
    assert db.get(IpFacts, node).country == "HK", "grade B replaces grade C"
    ingest(db, sources, "virustotal", IP)
    assert db.get(IpFacts, node).field_sources["country"]["source"] == "virustotal", "grade A replaces grade B"


def test_each_source_keeps_its_own_verdict_and_none_is_averaged_away(db: Session, sources):
    node, _ = upsert_observable(db, detect(IP))
    for which in ("virustotal", "abuseipdb", "otx"):
        ingest(db, sources, which, IP)
    got = {o.source_id: (o.verdict, o.score) for o in answered_observations(db, node_id=node)}
    assert got[sources["virustotal"].id] == ("malicious", 100)
    assert got[sources["abuseipdb"].id] == ("unknown", None), "silence, not innocence"
    assert got[sources["otx"].id] == ("malicious", 90)


def test_otx_answers_are_stored_without_a_key_and_with_pulses_as_evidence(db: Session, sources):
    node, _ = ingest(db, sources, "otx", DOMAIN)
    (row,) = answered_observations(db, node_id=node)
    assert row.evidence["pulse_count"] == 4 and row.evidence["attributed_pulses"] == 1
    assert {p["adversary"] for p in row.evidence["pulses"] if p["adversary"]} == {"APT-Q-27"}
    assert row.raw["indicator"] == DOMAIN


def _write_edges(db: Session, node: int, sources, which: str, relations) -> None:
    for r in relations:
        target, _ = upsert_observable(db, detect(r.target_value))
        a, b = (node, target) if r.direction == "out" else (target, node)
        upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type=r.rel_type, confidence=r.confidence,
                            source_id=sources[which].id, attributes=r.attributes)


def test_an_edge_two_sources_assert_exists_once_attributed_to_both(db: Session, sources):
    """VirusTotal's DNS records and OTX's passive DNS both say facaai3.com resolves to the
    IP and uses the same three nameservers."""
    node, vt = ingest(db, sources, "virustotal", DOMAIN)
    _write_edges(db, node, sources, "virustotal", vt.relations)
    from banteay.sources.otx import parse_passive_dns
    otx_edges, _, _ = parse_passive_dns(detect(DOMAIN), golden("otx_domain_passive_dns_facaai3.com.json"))
    _write_edges(db, node, sources, "otx", otx_edges)

    edges = db.execute(text("select r.id, r.rel_type, t.lookup_key from relationships r join nodes t on t.id = r.target_node_id order by 2, 3")).all()
    assert [(e[1], e[2]) for e in edges] == [
        ("resolves-to", "ipv4:154.23.182.117"), ("uses-nameserver", "domain:ns1.dnsowl.com"),
        ("uses-nameserver", "domain:ns2.dnsowl.com"), ("uses-nameserver", "domain:ns3.dnsowl.com")], \
        "four edges, not eight"
    for edge_id, *_ in edges:
        who = {r.source_id for r in db.query(RelationshipSource).filter_by(relationship_id=edge_id)}
        assert who == {sources["virustotal"].id, sources["otx"].id}, "each edge remembers BOTH sources"


def test_the_shared_edge_keeps_the_stronger_confidence_and_both_sources_attributes(db: Session, sources):
    node, vt = ingest(db, sources, "virustotal", DOMAIN)
    _write_edges(db, node, sources, "virustotal", vt.relations)
    from banteay.sources.otx import parse_passive_dns
    _write_edges(db, node, sources, "otx", parse_passive_dns(detect(DOMAIN), golden("otx_domain_passive_dns_facaai3.com.json"))[0])
    conf, attrs = db.execute(text("select r.confidence, r.attributes from relationships r join nodes t on t.id = r.target_node_id "
                                  "where t.lookup_key = 'ipv4:154.23.182.117'")).one()
    assert conf == 80, "VT's 80 beat OTX's 75; a weaker sighting never lowers it"
    assert attrs["observed"] and attrs["first_seen"] and attrs["last_seen"], "VT's observation date and OTX's real timeline, merged"


def test_otx_only_edges_are_still_attributed_to_otx(db: Session, sources):
    """The IP's passive DNS: 31 hosts pointing in. VirusTotal's tier-1 has none of these."""
    node, _ = upsert_observable(db, detect(IP))
    from banteay.sources.otx import parse_passive_dns
    relations, _, _ = parse_passive_dns(detect(IP), golden("otx_ip_passive_dns_154.23.182.117.json"))
    _write_edges(db, node, sources, "otx", relations)
    assert db.execute(text("select count(*) from relationships")).scalar() == 31
    assert {r.source_id for r in db.query(RelationshipSource)} == {sources["otx"].id}
