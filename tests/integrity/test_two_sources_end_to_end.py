"""Two real sources through the real repository.

VirusTotal alone can prove "one lookup, one row, re-run appends nothing". Only a
second source can prove the harder things the schema was redesigned for:

  * two sources' facts for ONE address merge into one typed row, each field
    attributed to whoever supplied it;
  * the result does not depend on which source answered first;
  * a lower-graded source never overwrites a higher-graded one;
  * one source's silence does not cancel another's verdict.
"""

from __future__ import annotations

import sys
from itertools import permutations
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sources"))
from adapter_helpers import FAKE_KEY, golden, replying

from banteay.db.models import IpFacts, Source, SourceObservation
from banteay.indicators import detect
from banteay.repository import merge_facts, record_observation, upsert_observable
from banteay.repository.observations import answered_observations
from banteay.sources import AbuseIPDBAdapter, VirusTotalAdapter
from banteay.sources.catalogue import register_sources

pytestmark = [pytest.mark.db, pytest.mark.integrity]

IP = "154.23.182.117"
VT_FIXTURE = "virustotal_ip_154.23.182.117.json"
ABUSE_FIXTURE = "abuseipdb_ip_154.23.182.117.json"


def run(db: Session, node: int, sources: dict[str, Source], which: str, *, abuse_body: dict | None = None):
    indicator = detect(IP)
    if which == "virustotal":
        obs = VirusTotalAdapter(replying(200, golden(VT_FIXTURE)).client).fetch(indicator, api_key=FAKE_KEY)
    else:
        obs = AbuseIPDBAdapter(replying(200, abuse_body or golden(ABUSE_FIXTURE)).client).fetch(indicator, api_key=FAKE_KEY)
    assert obs.status == "ok", obs.summary
    record_observation(db, node_id=node, source=sources[which], status=obs.status, verdict=obs.verdict,
                       score=obs.score, summary=obs.summary, evidence=obs.evidence, raw=obs.raw,
                       is_live=obs.is_live, latency_ms=obs.latency_ms, http_status=obs.http_status)
    merge_facts(db, node_id=node, ioc_type="ipv4", source=sources[which], facts=obs.facts)
    return obs


@pytest.fixture
def sources(db: Session) -> dict[str, Source]:
    return register_sources(db)


def test_both_sources_registered_with_their_grades(sources):
    """A subset check, not equality: the catalogue grows as adapters are added."""
    assert {("virustotal", "A"), ("abuseipdb", "B")} <= {(s.slug, s.reliability_grade) for s in sources.values()}


def test_facts_from_two_sources_merge_into_one_row_each_field_attributed(db: Session, sources):
    node, _ = upsert_observable(db, detect(IP))
    run(db, node, sources, "virustotal")
    run(db, node, sources, "abuseipdb")
    assert db.query(IpFacts).filter_by(node_id=node).count() == 1
    row = db.get(IpFacts, node)
    who = {field: stamp["source"] for field, stamp in row.field_sources.items()}
    # VirusTotal alone knows the routing facts; AbuseIPDB alone knows the abuse facts.
    assert who["asn"] == who["as_owner"] == who["network"] == who["rir"] == "virustotal"
    assert who["isp"] == who["usage_type"] == who["abuse_reports"] == who["is_hosting"] == "abuseipdb"
    assert (row.asn, row.country, row.isp, row.is_hosting, row.abuse_reports) == (140227, "HK", "STARCLOUD GLOBAL PTE. LTD.", True, 0)


def test_a_field_both_know_goes_to_the_higher_grade_source(db: Session, sources):
    """Both say country HK. The grade-A source keeps the attribution."""
    node, _ = upsert_observable(db, detect(IP))
    run(db, node, sources, "abuseipdb")
    run(db, node, sources, "virustotal")
    assert db.get(IpFacts, node).field_sources["country"]["source"] == "virustotal"


@pytest.mark.parametrize("order", list(permutations(["virustotal", "abuseipdb"])))
def test_the_merged_facts_do_not_depend_on_who_answered_first(db: Session, sources, order):
    node, _ = upsert_observable(db, detect(IP))
    for which in order:
        run(db, node, sources, which)
    row = db.get(IpFacts, node)
    assert (row.asn, row.country, row.isp, row.usage_type, row.abuse_reports) == \
        (140227, "HK", "STARCLOUD GLOBAL PTE. LTD.", "Data Center/Web Hosting/Transit", 0)
    assert row.field_sources["country"]["source"] == "virustotal"


def test_a_lower_graded_source_disagreeing_does_not_overwrite(db: Session, sources):
    """AbuseIPDB (grade B) claims a different country than VirusTotal (grade A)."""
    node, _ = upsert_observable(db, detect(IP))
    run(db, node, sources, "virustotal")
    body = golden(ABUSE_FIXTURE)
    body["data"]["countryCode"] = "US"
    run(db, node, sources, "abuseipdb", abuse_body=body)
    row = db.get(IpFacts, node)
    assert row.country == "HK" and row.field_sources["country"]["source"] == "virustotal"


def test_one_sources_silence_does_not_cancel_anothers_verdict(db: Session, sources):
    """VirusTotal: malicious. AbuseIPDB: 0 reports. The second must be `unknown`, not
    `benign`, or the pair would average towards clean exactly where one source has nothing to say."""
    node, _ = upsert_observable(db, detect(IP))
    run(db, node, sources, "virustotal")
    run(db, node, sources, "abuseipdb")
    verdicts = {o.source_id: (o.verdict, o.score) for o in answered_observations(db, node_id=node)}
    assert verdicts[sources["virustotal"].id] == ("malicious", 100)
    assert verdicts[sources["abuseipdb"].id] == ("unknown", None)


def test_each_source_keeps_its_own_current_row_and_history(db: Session, sources):
    node, _ = upsert_observable(db, detect(IP))
    for _ in range(2):
        run(db, node, sources, "virustotal")
        run(db, node, sources, "abuseipdb")
    assert db.query(SourceObservation).filter_by(node_id=node).count() == 2, "a re-run of an unchanged answer appends nothing"
    assert db.query(SourceObservation).filter_by(node_id=node, is_current=True).count() == 2


def test_a_growing_report_count_appends_history(db: Session, sources):
    node, _ = upsert_observable(db, detect("185.220.101.34"))
    indicator = detect("185.220.101.34")

    def observe(reports: int):
        body = golden("abuseipdb_ip_185.220.101.34.json")
        body["data"]["totalReports"] = reports
        o = AbuseIPDBAdapter(replying(200, body).client).fetch(indicator, api_key=FAKE_KEY)
        record_observation(db, node_id=node, source=sources["abuseipdb"], status=o.status, verdict=o.verdict,
                           score=o.score, summary=o.summary, evidence=o.evidence, raw=o.raw)

    observe(199)
    observe(199)
    observe(230)
    rows = db.query(SourceObservation).filter_by(node_id=node).order_by(SourceObservation.id).all()
    assert [r.evidence["total_reports"] for r in rows] == [199, 230]
    assert [r.is_current for r in rows] == [False, True]
