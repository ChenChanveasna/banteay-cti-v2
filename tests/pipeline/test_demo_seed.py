"""The demo corpus (ADR 0054): searchable, labelled synthetic, idempotent, and never merged into real data."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import EntityType
from banteay.pipeline.demo import SOURCE_SLUG, URL_BASE, seed_demo
from banteay.repository import upsert_entity
from banteay.repository.browse import list_reports
from banteay.repository.search import search_entities
from banteay.validation import run_checks

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def report_titles(db: Session, query: str) -> list[str]:
    return [r[0] for r in db.execute(text(
        "SELECT title FROM intel_reports WHERE search_vector @@ websearch_to_tsquery('simple', :q) ORDER BY id"),
        {"q": query}).all()]


def test_both_searches_find_something(db: Session):
    seed_demo(db)
    hits = search_entities(db, "Krybit ransomware")
    assert [(h["name"], h["match"]) for h in hits] == [("Krybit", "text")]
    assert len(report_titles(db, "Krybit ransomware")) == 3
    assert len(report_titles(db, "Microsoft outage")) == 3


def test_everything_is_labelled_synthetic(db: Session):
    seed_demo(db)
    rows = db.execute(text("SELECT title, url, publisher, attributes FROM intel_reports")).all()
    assert len(rows) == 6
    assert all(t.startswith("[DEMO] ") and u.startswith(URL_BASE) and a["synthetic"] is True for t, u, _, a in rows)
    group = db.execute(text("SELECT is_synthetic, provenance, description FROM entities WHERE ent_type = 'ransomware_group'")).one()
    assert group.is_synthetic and group.provenance == "synthetic-demo" and group.description.startswith("[DEMO]")
    src = db.execute(text("SELECT is_enabled, reliability_grade, weight FROM sources WHERE slug = :s"), {"s": SOURCE_SLUG}).one()
    assert (src.is_enabled, src.reliability_grade, float(src.weight)) == (False, "F", 0.0)


def test_the_group_is_never_an_indicator_and_has_no_edges(db: Session):
    seed_demo(db)
    assert all(r["indicator_count"] == 0 for r in list_reports(db, limit=50).items)
    assert db.execute(text("SELECT count(*) FROM relationships")).scalar() == 0
    assert db.execute(text("SELECT count(*) FROM node_sightings")).scalar() == 0


def test_running_it_twice_changes_nothing(db: Session):
    first = seed_demo(db)
    second = seed_demo(db)
    assert (first.reports_created, first.group_created) == (6, True)
    assert (second.reports_created, second.reports_unchanged, second.group_created) == (0, 6, False)
    assert db.execute(text("SELECT count(*) FROM entities")).scalar() == 1
    assert db.execute(text("SELECT count(*) FROM report_nodes")).scalar() == 3


def test_a_real_krybit_is_left_alone(db: Session):
    upsert_entity(db, ent_type=EntityType.RANSOMWARE_GROUP, name="Krybit", aliases=["krybit"], provenance="open-feed")
    result = seed_demo(db)
    assert result.notes and "real group" in result.notes[0]
    row = db.execute(text("SELECT is_synthetic, provenance, description FROM entities WHERE ent_type = 'ransomware_group'")).one()
    assert (row.is_synthetic, row.provenance, row.description) == (False, "open-feed", "")
    assert db.execute(text("SELECT count(*) FROM report_nodes")).scalar() == 0
    assert len(report_titles(db, "Krybit")) == 0                       # no demo report about the real group
    assert len(report_titles(db, "Microsoft outage")) == 3             # the unrelated topic is still seeded


def test_the_integrity_checks_still_pass(db: Session):
    seed_demo(db)
    failed = [r.check.name for r in run_checks(db) if not r.passed and r.check.severity == "error"]
    assert failed == []
