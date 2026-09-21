"""Entity identity against the real (test) database - the bugs found on 2026-09-20 and
the guarantees that replace them. Migration 003 adds the shape CHECKs."""

from __future__ import annotations

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import Entity
from banteay.indicators import EntityType, detect
from banteay.repository import upsert_entity
from banteay.repository.graph import find_node, node_id_for, upsert_indicator
from banteay.validation.checks import run_checks, verify_canonical_drift

pytestmark = [pytest.mark.db, pytest.mark.integrity]


# ------------------------------------ a catalogue entity is found by its indicator
@pytest.mark.parametrize("value", ["CVE-2021-44228", "cve-2021-44228", "T1059.001", "G0016", "S0154", "TA0001"])
def test_a_catalogue_entity_is_found_again_by_its_own_indicator(db: Session, value: str):
    """Was 0 of 5: stored `cve:cve-2021-44228`, looked up `cve:CVE-2021-44228`."""
    indicator = detect(value)
    node, created = upsert_indicator(db, indicator)
    assert created and node_id_for(db, indicator) == node
    assert find_node(db, indicator).lookup_key == indicator.lookup_key


def test_seeding_an_entity_by_name_and_id_the_way_v1_did_is_still_findable(db: Session):
    node, _ = upsert_entity(db, ent_type="cve", name="Log4Shell", external_id="CVE-2021-44228")
    assert node_id_for(db, detect("CVE-2021-44228")) == node


def test_the_same_entity_via_two_routes_is_one_node(db: Session):
    a, created_a = upsert_indicator(db, detect("CVE-2021-44228"))
    b, created_b = upsert_entity(db, ent_type="cve", name="Log4Shell", external_id="cve-2021-44228", severity=95)
    assert a == b and created_a and not created_b
    assert db.query(Entity).one().severity == 95


# ------------------------------------------------------------ vocabulary
def test_one_actor_is_one_node_however_the_type_and_name_are_spelt(db: Session):
    """Was four node types (`actor`, `threat-actor`, `Threat-Actor`, `THREAT_ACTOR`)."""
    ids = {upsert_entity(db, ent_type=t, name=n)[0]
           for t, n in [("threat_actor", "APT-Q-27"), ("Threat-Actor", "apt-q-27"), (EntityType.THREAT_ACTOR, " APT-Q-27 "),
                        ("THREAT_ACTOR", "ＡＰＴ-Ｑ-27")]}  # noqa: RUF001 - full-width on purpose
    assert len(ids) == 1
    assert db.execute(text("select array_agg(distinct node_type) from nodes")).scalar() == ["threat_actor"]
    assert db.execute(text("select array_agg(distinct ent_type) from entities")).scalar() == ["threat_actor"]


@pytest.mark.parametrize("bad", ["actor", "threat_actors", "malware", "vulnerability", ""])
def test_an_unknown_type_is_refused_and_nothing_is_written(db: Session, bad: str):
    with pytest.raises(ValueError, match="unknown entity type"):
        upsert_entity(db, ent_type=bad, name="APT29")
    assert db.execute(text("select count(*) from nodes")).scalar() == 0


def test_a_cve_without_a_recognisable_id_is_refused(db: Session):
    with pytest.raises(ValueError, match="needs an id layer 0 recognises"):
        upsert_entity(db, ent_type="cve", name="Log4Shell")
    assert db.execute(text("select count(*) from nodes")).scalar() == 0


def test_named_and_catalogue_entities_get_their_own_type_prefixes(db: Session):
    upsert_entity(db, ent_type="threat_actor", name="Lazarus Group")
    upsert_entity(db, ent_type="attack_group", name="Lazarus Group", external_id="G0032")
    keys = {r[0] for r in db.execute(text("select lookup_key from nodes"))}
    assert keys == {"threat_actor:lazarus group", "attack_group:G0032"}


def test_display_name_keeps_the_original_spelling(db: Session):
    node, _ = upsert_entity(db, ent_type="threat_actor", name="APT-Q-27")
    upsert_entity(db, ent_type="threat_actor", name="apt-q-27")
    name = db.execute(text("select display_name from nodes where id = :i"), {"i": node}).scalar()
    assert name.lower() == "apt-q-27"


# --------------------------------------------------- the database's own guard
@pytest.mark.parametrize("bad", ["Threat-Actor", "THREAT_ACTOR", "threat actor", "1actor", "", "actor__x", "actor_"])
def test_the_database_refuses_a_badly_shaped_ent_type_even_from_raw_sql(db: Session, bad: str):
    node, _ = upsert_entity(db, ent_type="threat_actor", name="APT29")
    with pytest.raises(Exception, match="ent_type_shape"), db.begin_nested():
        db.execute(text("update entities set ent_type = :t where node_id = :n"), {"t": bad, "n": node})


def test_the_database_refuses_a_badly_shaped_node_type(db: Session):
    with pytest.raises(Exception, match="node_type_shape"), db.begin_nested():
        db.execute(text("insert into nodes (kind, node_type, lookup_key, display_name) values ('entity', 'Threat-Actor', 'x:1', 'x')"))


# --------------------------------------------------------- integrity checks
def _check(db: Session, name: str):
    return next(r for r in run_checks(db) if r.check.name == name)


def test_a_well_shaped_but_unknown_type_is_caught_by_the_membership_check(db: Session):
    node, _ = upsert_entity(db, ent_type="threat_actor", name="APT29")
    assert _check(db, "entity_types_are_known").passed
    db.execute(text("update entities set ent_type = 'threat_actors' where node_id = :n"), {"n": node})
    db.execute(text("update nodes set node_type = 'threat_actors' where id = :n"), {"n": node})
    assert not _check(db, "entity_types_are_known").passed


def test_a_type_that_disagrees_with_its_node_is_caught(db: Session):
    node, _ = upsert_entity(db, ent_type="threat_actor", name="APT29")
    assert _check(db, "entity_type_matches_its_node").passed
    db.execute(text("update entities set ent_type = 'malware_family' where node_id = :n"), {"n": node})
    assert not _check(db, "entity_type_matches_its_node").passed


def test_clean_entities_pass_the_extended_drift_check(db: Session):
    upsert_indicator(db, detect("CVE-2021-44228"))
    upsert_entity(db, ent_type="threat_actor", name="APT-Q-27")
    upsert_entity(db, ent_type="attack_group", name="APT29", external_id="G0016")
    assert verify_canonical_drift(db) == []


def test_drift_check_now_catches_the_bug_that_used_to_slip_through(db: Session):
    """Rewrite a catalogue entity's key to the old lowercase form: the check must fire."""
    node, _ = upsert_indicator(db, detect("CVE-2021-44228"))
    db.execute(text("update nodes set lookup_key = 'cve:cve-2021-44228' where id = :n"), {"n": node})
    drifted = verify_canonical_drift(db)
    assert [d["node_id"] for d in drifted] == [node]
    assert drifted[0]["current_code_would_produce"] == "cve:CVE-2021-44228"


def test_drift_check_reports_an_entity_layer_0_would_now_reject(db: Session):
    node, _ = upsert_entity(db, ent_type="threat_actor", name="APT29")
    db.execute(text("update entities set name = '   ' where node_id = :n"), {"n": node})
    assert "rejected" in verify_canonical_drift(db)[0]["current_code_would_produce"]
