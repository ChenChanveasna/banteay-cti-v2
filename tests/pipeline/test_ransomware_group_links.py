"""Ransomware groups written by the feed (ADR 0037), on the recorded ransomware.live and RansomLook feeds:
one group however each tracker spells it, never counted as an indicator, curated ATT&CK links only."""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import EntityType
from banteay.pipeline import default_feed_adapters, run_feed
from banteay.pipeline.ransomware import backfill, display_name, link_posting
from banteay.repository import upsert_entity
from banteay.repository.browse import list_reports

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def run_both(db: Session) -> None:
    adapters = default_feed_adapters(FakeNetwork().client)
    now = dt.datetime.now(dt.UTC)
    run_feed(db, adapters["ransomware-live"], now=now)   # recorded: Zawoo x2, Bravox, N0n, Emperador, Nightspire
    run_feed(db, adapters["ransomlook"], now=now)        # recorded: zawoo x3, bravox, shinyhunters, unsafe


def groups(db: Session) -> dict[str, tuple[str, list[str], int]]:
    """lookup_key -> (shown name, aliases, postings linked)."""
    rows = db.execute(text("""
        SELECT n.lookup_key, e.name, e.aliases, (SELECT count(*) FROM report_nodes rn WHERE rn.node_id = n.id AND rn.role = 'group')
        FROM entities e JOIN nodes n ON n.id = e.node_id WHERE e.ent_type = 'ransomware_group'""")).all()
    return {r[0]: (r[1], r[2], r[3]) for r in rows}


def edges(db: Session, rel_type: str) -> list[tuple[str, str, bool, int]]:
    return [tuple(r) for r in db.execute(text("""
        SELECT a.lookup_key, b.lookup_key, r.is_inferred, r.confidence FROM relationships r
        JOIN nodes a ON a.id = r.source_node_id JOIN nodes b ON b.id = r.target_node_id
        WHERE r.rel_type = :t ORDER BY 1, 2"""), {"t": rel_type}).all()]


def test_both_trackers_give_one_group_per_name(db: Session):
    run_both(db)
    g = groups(db)
    assert set(g) == {f"ransomware_group:{k}" for k in
                      ("zawoo", "bravox", "n0n", "emperador", "nightspire", "shinyhunters", "unsafe")}
    assert g["ransomware_group:zawoo"] == ("Zawoo", ["Zawoo", "zawoo"], 5)     # 2 + 3 postings, one entity
    assert g["ransomware_group:bravox"][2] == 2
    assert g["ransomware_group:n0n"][0] == "N0n"


def test_a_group_is_not_an_indicator_of_its_posting(db: Session):
    run_both(db)
    page = list_reports(db, limit=50).items
    assert all(r["indicator_count"] == 0 for r in page)
    assert list_reports(db, has_indicators=True, limit=50).items == []
    assert db.execute(text("SELECT count(*) FROM node_sightings")).scalar() == 0


def test_a_victim_given_as_a_node_is_targeted_by_its_group(db: Session):
    run_both(db)                                         # `voltgames.io By unsafe`
    assert ("ransomware_group:unsafe", "domain:voltgames.io", False, 50) in edges(db, "targets")


def test_attack_links_come_from_the_curated_map_only(db: Session):
    upsert_entity(db, ent_type=EntityType.ATTACK_GROUP, name="ShinyHunters", external_id="G1057")
    upsert_entity(db, ent_type=EntityType.ATTACK_SOFTWARE, name="Chaos", external_id="S0220")   # unrelated malware
    run_both(db)
    report_id = db.execute(text("SELECT min(id) FROM intel_reports")).scalar()
    link_posting(db, report_id=report_id, source_id=1, slug="ransomlook", title="Example Org By chaos", published_at=None)
    assert edges(db, "alias-of") == [("ransomware_group:shinyhunters", "attack_group:G1057", True, 90)]


def test_the_shown_name_does_not_depend_on_which_tracker_came_first():
    assert display_name(["Thegentlemen", "the gentlemen"]) == display_name(["the gentlemen", "Thegentlemen"]) \
        == "The Gentlemen"
    assert display_name(["n0n", "N0n"]) == "N0n" and display_name(["clop"]) == "Clop"
    assert display_name(["Shadowbyt3$"]) == "Shadowbyt3$"


def test_backfill_links_stored_postings_once(db: Session):
    run_both(db)
    before = groups(db)
    db.execute(text("DELETE FROM nodes WHERE node_type = 'ransomware_group'"))   # reports stored before groups existed
    assert groups(db) == {}
    assert backfill(db) == 12
    assert groups(db) == before
    links = db.execute(text("SELECT count(*) FROM report_nodes")).scalar()
    assert backfill(db) == 12 and db.execute(text("SELECT count(*) FROM report_nodes")).scalar() == links


def test_reextracting_a_posting_keeps_its_group(db: Session):
    run_both(db)
    run_feed(db, default_feed_adapters(FakeNetwork().client)["ransomlook"], now=dt.datetime.now(dt.UTC), reextract=True)
    assert groups(db)["ransomware_group:zawoo"][2] == 5


def test_searching_a_group_by_name_lists_its_postings_from_both_trackers(db: Session):
    """A word search for "the gentlemen" found RansomLook's 17 postings and missed ransomware.live's
    `Thegentlemen` (124 in all on the dev database). An exact group match lists the linked postings."""
    from pipeline_helpers import keys

    from banteay.pipeline import lookup

    run_both(db)
    r = lookup(db, "zawoo", adapters=[], key_for=keys(), now=dt.datetime.now(dt.UTC))
    assert r.status == "keyword" and r.report_total == 5
    assert {"Ransomware.live", "RansomLook"} == {p["source_name"] for p in r.reports}
