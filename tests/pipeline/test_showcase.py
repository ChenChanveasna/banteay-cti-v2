"""The showcase corpus (ADR 0055): invented, flagged underneath, quiet on screen, idempotent, and never mixed with real data."""

from __future__ import annotations

import ipaddress
import re

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import EntityType
from banteay.pipeline.showcase import SOURCES, ShowcaseRefused, seed_showcase
from banteay.repository import upsert_entity, upsert_report
from banteay.validation import run_checks

pytestmark = [pytest.mark.db, pytest.mark.integrity]

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


@pytest.fixture
def seeded(db: Session) -> Session:
    seed_showcase(db, with_attack=False)
    return db


def table_counts(db: Session) -> dict[str, int]:
    return {t: db.execute(text(f"SELECT count(*) FROM {t}")).scalar() for t in
            ("intel_reports", "report_nodes", "nodes", "relationships", "source_observations", "ip_facts", "domain_facts", "file_facts")}


def test_it_is_a_lot_of_data(seeded: Session):
    c = table_counts(seeded)
    assert c["intel_reports"] >= 100 and c["relationships"] >= 300 and c["ip_facts"] >= 40 and c["file_facts"] >= 40
    assert seeded.execute(text("SELECT count(*) FROM entities WHERE ent_type = 'ransomware_group'")).scalar() == 10


def test_nothing_visible_says_demo(seeded: Session):
    """The point of the showcase: no title, summary, excerpt, description, publisher or source name mentions it."""
    pat = re.compile(r"demo|synthetic|sample data|fictional", re.I)
    texts = [r for row in seeded.execute(text(
        "SELECT title, summary, excerpt, publisher, url FROM intel_reports")).all() for r in row]
    texts += [r for row in seeded.execute(text("SELECT name, description, array_to_string(aliases, ' ') FROM entities")).all() for r in row if r]
    texts += [r for row in seeded.execute(text("SELECT name, description, homepage FROM sources")).all() for r in row if r]
    texts += [r for (r,) in seeded.execute(text("SELECT summary FROM source_observations")).all()]
    assert [t for t in texts if pat.search(t)] == []


def test_the_rows_are_flagged_underneath(seeded: Session):
    assert seeded.execute(text("SELECT count(*) FROM observables WHERE NOT is_synthetic OR provenance <> 'synthetic-demo'")).scalar() == 0
    assert seeded.execute(text("SELECT count(*) FROM entities WHERE NOT is_synthetic OR provenance <> 'synthetic-demo'")).scalar() == 0
    assert seeded.execute(text("SELECT count(*) FROM intel_reports WHERE attributes->>'synthetic' IS DISTINCT FROM 'true'")).scalar() == 0


def test_infrastructure_can_belong_to_no_one(seeded: Session):
    ips = [r[0] for r in seeded.execute(text("SELECT value FROM observables WHERE obs_type = 'ipv4'")).all()]
    assert ips and all(any(ipaddress.ip_address(i) in n for n in DOC_NETS) for i in ips)
    domains = [r[0] for r in seeded.execute(text("SELECT value FROM observables WHERE obs_type = 'domain'")).all()]
    assert domains and all(re.search(r"\.example\.(com|net|org)$", d) for d in domains)
    hosts = [r[0] for r in seeded.execute(text("SELECT split_part(split_part(url, '//', 2), '/', 1) FROM intel_reports")).all()]
    assert all(re.search(r"example\.(com|net|org)$", h) for h in hosts)


def test_verdicts_come_from_the_observations_not_from_typing(seeded: Session):
    row = seeded.execute(text("""
        SELECT o.value, o.verdict, o.threat_score, o.confidence, count(so.id) AS n FROM observables o
        JOIN source_observations so ON so.node_id = o.node_id WHERE o.obs_type = 'ipv4'
        GROUP BY 1, 2, 3, 4 ORDER BY n DESC, 1 LIMIT 1""")).one()
    assert row.verdict in ("malicious", "suspicious") and row.threat_score >= 30 and row.confidence > 0 and row.n >= 2
    assert not [r.check.name for r in run_checks(seeded) if not r.passed and r.check.severity == "error"]


def test_every_ip_has_a_country_for_its_flag(seeded: Session):
    assert seeded.execute(text("SELECT count(*) FROM observables o LEFT JOIN ip_facts f ON f.node_id = o.node_id "
                               "WHERE o.obs_type = 'ipv4' AND f.country IS NULL")).scalar() == 0


def test_running_it_twice_changes_nothing(db: Session):
    seed_showcase(db, with_attack=False)
    before = table_counts(db)
    seed_showcase(db, with_attack=False)
    assert table_counts(db) == before


def test_same_names_and_hashes_every_time(db: Session):
    seed_showcase(db, with_attack=False)
    first = sorted(r[0] for r in db.execute(text("SELECT value FROM observables")).all())
    db.execute(text("DELETE FROM nodes"))
    db.execute(text("DELETE FROM intel_reports"))
    seed_showcase(db, with_attack=False)
    assert sorted(r[0] for r in db.execute(text("SELECT value FROM observables")).all()) == first


def test_it_refuses_a_database_with_a_real_report(db: Session):
    upsert_report(db, url="https://news.example.invalid/real", title="A real story", source_id=None)
    with pytest.raises(ShowcaseRefused, match="1 reports"):
        seed_showcase(db, with_attack=False)
    assert db.execute(text("SELECT count(*) FROM entities")).scalar() == 0   # nothing was written


def test_it_refuses_a_database_with_a_real_group(db: Session):
    upsert_entity(db, ent_type=EntityType.RANSOMWARE_GROUP, name="Some Real Crew", provenance="open-feed")
    with pytest.raises(ShowcaseRefused, match="named entities"):
        seed_showcase(db, with_attack=False)


def test_the_invented_sources_are_listed(seeded: Session):
    slugs = {r[0] for r in seeded.execute(text("SELECT slug FROM sources")).all()}
    assert set(SOURCES) <= slugs
