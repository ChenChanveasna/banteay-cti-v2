"""ATT&CK in the graph: seeding, identity with other sources, revoked ids, and name search.

Most tests seed a SLICE of the real shipped extract (a dozen real objects and the real edges between
them), because the full seed takes ~18 s. One test seeds everything and checks the counts and the
integrity checks. The decisions under test:

* an ATT&CK object is one node however it arrives (seed, VirusTotal sandbox, report);
* a later touch that knows less never makes a node poorer (name, aliases, search text);
* a revoked id (T1562) resolves to the current object (T1685) - in lookup and at write time;
* name search: exact id / name / alias first, whole words only, fuzzy only as a fallback.
"""

from __future__ import annotations

import datetime as dt

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import Entity, Node
from banteay.indicators import EntityType, RelType, detect
from banteay.pipeline import default_adapters, lookup
from banteay.pipeline.attack import (
    attack_status,
    load_attack_file,
    resolve_attack_id,
    seed_attack,
)
from banteay.pipeline.writer import WriteStats, write_relations
from banteay.repository import upsert_entity, upsert_relationship, upsert_relationships
from banteay.repository.graph import upsert_indicator
from banteay.repository.search import search_entities
from banteay.sources import NVDAdapter
from banteay.sources.attack import AttackCatalogue
from banteay.validation import run_checks
from banteay.validation.contracts import Relation

pytestmark = [pytest.mark.db, pytest.mark.integrity]

SLICE = {"TA0002", "TA0005", "TA0112", "TA0040", "T1059", "T1059.001", "T1685", "T1685.001", "T1486",
         "G0016", "G0007", "G0032", "S0002", "S0154", "S0575"}


@pytest.fixture(scope="module")
def full() -> AttackCatalogue:
    return load_attack_file()


@pytest.fixture(scope="module")
def small(full: AttackCatalogue) -> AttackCatalogue:
    objects = [o for o in full.objects if o.external_id in SLICE]
    return AttackCatalogue(full.version, objects, [u for u in full.uses if u[0] in SLICE and u[1] in SLICE],
                           {k: v for k, v in full.revoked_map.items() if v in SLICE})


def entity(db: Session, ext: str) -> Entity:
    return db.query(Entity).filter_by(external_id=ext).populate_existing().one()


def node(db: Session, key: str) -> Node:
    return db.query(Node).filter_by(lookup_key=key).populate_existing().one()


def look(db: Session, query: str, net: FakeNetwork | None = None):
    net = net or FakeNetwork()
    return lookup(db, query, adapters=default_adapters(net.client), key_for=ALL_KEYS, cooldown_seconds=300,
                  nvd_adapter=NVDAdapter(net.client))


def errors_in_checks(db: Session) -> list[str]:
    return [r.check.name for r in run_checks(db) if not r.passed and r.check.severity == "error"]


# ================================================================ seeding
def test_seeding_writes_entities_edges_and_is_idempotent(db: Session, small: AttackCatalogue):
    first = seed_attack(db, small)
    assert first.counts == {"tactic": 4, "technique": 5, "group": 3, "software": 3}
    assert sum(first.created.values()) == 15 and first.edges_created == first.edges_total > 0
    g = entity(db, "G0016")
    assert (g.ent_type, g.name, g.confidence) == ("attack_group", "APT29", 100) and "Cozy Bear" in g.aliases
    t = entity(db, "T1685")
    assert set(t.aliases) >= {"T1562", "T1562.001"} and t.attributes["tactics"] == ["defense-impairment"]
    assert t.attributes["attack_version"] == "19.2" and "T1562" in t.attributes["revoked_ids"]
    edge = db.execute(text(
        "select r.rel_type, r.confidence from relationships r join nodes a on a.id = r.source_node_id "
        "join nodes b on b.id = r.target_node_id where a.lookup_key = 'attack_technique:T1059.001' "
        "and b.lookup_key = 'attack_technique:T1059'")).one()
    assert edge == ("subtechnique-of", 100)
    assert db.execute(text("select count(*) from relationship_sources")).scalar() == first.edges_total

    again = seed_attack(db, small)
    assert sum(again.created.values()) == 0 and again.edges_created == 0
    assert db.execute(text("select count(*) from relationships")).scalar() == first.edges_total
    assert errors_in_checks(db) == []


def test_the_full_extract_seeds_every_object_and_edge(db: Session, full: AttackCatalogue):
    result = seed_attack(db, full)
    assert result.counts == {"tactic": 15, "technique": 697, "group": 176, "software": 825,
                             "deprecated technique": 12, "deprecated group": 9, "deprecated software": 1}
    assert result.edges_total == 17139 + 475 and result.edges_created == result.edges_total
    assert attack_status(db) == {"counts": {"attack_group": 185, "attack_software": 826, "attack_tactic": 15,
                                            "attack_technique": 709}, "versions": {"19.2": 1735}, "not_in_reference_data": 0}
    assert errors_in_checks(db) == []
    failing_warnings = [r.check.name for r in run_checks(db) if not r.passed]
    assert failing_warnings == []


# ================================================================ one node, however it arrives
def test_a_stub_created_by_a_sandbox_gets_its_real_name_from_the_seed(db: Session, small: AttackCatalogue):
    upsert_indicator(db, detect("T1059"), provenance="vendor-report")   # VirusTotal behaviour_mitre, before any seed
    assert entity(db, "T1059").name == "T1059"
    [unloaded] = [r for r in run_checks(db, only="attack_ids_are_in") if r.check.name == "attack_ids_are_in_the_reference_data"]
    assert unloaded.passed, "no reference data yet: nothing to compare the stub against"
    seed_attack(db, small)
    assert entity(db, "T1059").name == "Command and Scripting Interpreter"
    assert node(db, "attack_technique:T1059").display_name == "Command and Scripting Interpreter"
    assert db.query(Entity).filter_by(ent_type="attack_technique", external_id="T1059").count() == 1


def test_a_later_touch_that_knows_only_the_id_does_not_erase_the_name(db: Session, small: AttackCatalogue):
    """upsert_node used to overwrite display_name and search_text on every touch: after the seed,
    one sandbox edge to T1059 renamed the node 'T1059' and wiped its aliases from search."""
    seed_attack(db, small)
    upsert_indicator(db, detect("G0016"), provenance="vendor-report")
    upsert_indicator(db, detect("T1059"), provenance="vendor-report")
    assert entity(db, "G0016").name == "APT29"
    n = node(db, "attack_group:G0016")
    assert n.display_name == "APT29" and "Cozy Bear" in n.search_text
    assert node(db, "attack_technique:T1059").display_name == "Command and Scripting Interpreter"
    assert [m["name"] for m in search_entities(db, "Cozy Bear")][:1] == ["APT29"]


def test_the_attack_catalogue_entries_are_findable_by_their_own_indicator(db: Session, small: AttackCatalogue):
    seed_attack(db, small)
    for ext in SLICE:
        assert node(db, detect(ext).lookup_key).kind == "entity"


# ================================================================ revoked ids
def test_a_revoked_id_is_served_as_its_replacement(db: Session, small: AttackCatalogue):
    seed_attack(db, small)
    r = look(db, "T1562")
    assert r.status == "served" and r.casefile.indicator["value"] == "T1685"
    assert "T1562 was revoked in ATT&CK; it is now T1685" in r.message
    assert resolve_attack_id(db, detect("T1685"))[1] is None, "a current id is never redirected"
    assert resolve_attack_id(db, detect("G0118"))[0].value == "G0016"
    assert resolve_attack_id(db, detect("T9999"))[1] is None


def test_a_source_that_says_a_revoked_id_lands_on_the_current_technique(db: Session, small: AttackCatalogue):
    seed_attack(db, small)
    subject, _ = upsert_indicator(db, detect(f"{'a' * 64}"))
    vt = db.execute(text("select id from sources where slug = 'mitre-attack'")).scalar()
    from banteay.db.models import Source
    source = db.get(Source, vt)
    write_relations(db, subject, source, [Relation(rel_type="uses", target_type="attack_technique",
                                                   target_value="T1562.002")], WriteStats())
    assert db.query(Node).filter_by(lookup_key="attack_technique:T1562.002").count() == 0, "no stub for a revoked id"
    target = db.execute(text("select b.lookup_key from relationships r join nodes b on b.id = r.target_node_id "
                             "where r.source_node_id = :s"), {"s": subject}).scalar()
    assert target == "attack_technique:T1685.001"


def test_a_report_that_cites_a_revoked_id_links_the_current_technique(db: Session, small: AttackCatalogue):
    """Microsoft cited revoked T1656; the feed writer made a nameless stub that `make check` warned about."""
    from banteay.db.models import Source
    from banteay.pipeline.feeds import FeedStats, write_report
    from banteay.validation.contracts import FeedItem

    seed_attack(db, small)
    source = db.query(Source).filter_by(slug="mitre-attack").one()
    item = FeedItem(source="mitre-attack", kind="report", title="Impairing defences",
                    url="https://blog.example/post", body="The actor used T1562 to disable logging.")
    report_id = write_report(db, source, None, item, FeedStats())
    linked = db.execute(text("select n.lookup_key from report_nodes rn join nodes n on n.id = rn.node_id "
                             "where rn.report_id = :r"), {"r": report_id}).scalars().all()
    assert linked == ["attack_technique:T1685"]
    assert db.query(Node).filter_by(lookup_key="attack_technique:T1562").count() == 0, "no stub for a revoked id"


def test_a_stub_for_a_revoked_id_made_before_the_seed_is_flagged(db: Session, small: AttackCatalogue):
    upsert_indicator(db, detect("T1562"), provenance="vendor-report")
    seed_attack(db, small)
    flagged = [r for r in run_checks(db, only="revoked_attack_ids") if r.check.name == "revoked_attack_ids_are_not_nodes"]
    assert flagged and not flagged[0].passed and flagged[0].samples[0]["now_is"] == "T1685"


def test_an_id_the_reference_data_lacks_is_flagged_once_it_is_loaded(db: Session, small: AttackCatalogue):
    upsert_indicator(db, detect("T1999"), provenance="vendor-report")
    [before] = [r for r in run_checks(db, only="attack_ids_are_in") if r.check.name == "attack_ids_are_in_the_reference_data"]
    assert before.passed, "without reference data there is nothing to compare against"
    seed_attack(db, small)
    [after] = [r for r in run_checks(db, only="attack_ids_are_in") if r.check.name == "attack_ids_are_in_the_reference_data"]
    assert not after.passed and after.samples[0]["external_id"] == "T1999"


def test_a_deprecated_id_from_a_sandbox_is_named_but_kept_out_of_the_matrix_lists_and_name_links(
        db: Session, full: AttackCatalogue, small: AttackCatalogue):
    """VirusTotal's sandbox cited T1064 Scripting, deprecated by MITRE with no replacement: it used to stay
    a nameless stub (make check warned). It gets MITRE's name and text, and nothing treats it as current."""
    from dataclasses import replace

    from banteay.repository.browse import attack_matrix, dashboard_counts, list_entities
    upsert_indicator(db, detect("T1064"), provenance="vendor-report")
    deprecated = [o for o in full.deprecated if o.external_id in {"T1064", "G0014"}]
    seed_attack(db, replace(small, deprecated=deprecated))
    t = entity(db, "T1064")
    assert (t.name, t.attributes["deprecated"]) == ("Scripting", True) and "deprecated" in t.description
    assert entity(db, "T1059").attributes["deprecated"] is False
    assert all(r.passed for r in run_checks(db, only="attack_ids_are_in"))
    in_matrix = {x["external_id"] for tactic in attack_matrix(db) for x in tactic["techniques"]}
    assert "T1059" in in_matrix and "T1064" not in in_matrix
    listed = {i["external_id"] for q in ("Scripting", "T1064", "Night Dragon") for i in list_entities(db, q=q).items}
    assert listed == {"T1059"}, "Command and Scripting Interpreter matches the word; the deprecated ones are hidden"
    assert dashboard_counts(db, now=dt.datetime.now(dt.UTC))["actors"] == 3, "G0014 is not counted"
    assert _alias_target(db, _mention(db, "threat_actor", "Night Dragon")) == [], "never name-linked"
    assert look(db, "T1064").casefile.entity["name"] == "Scripting", "still reachable by its id"

    # MITRE brings it back: attributes merge, so the flag must be written as False, not left behind
    seed_attack(db, replace(small, objects=[*small.objects, replace(deprecated[1], attributes={"tactics": ["execution"]})]))
    assert entity(db, "T1064").attributes["deprecated"] is False
    assert "T1064" in {x["external_id"] for tactic in attack_matrix(db) for x in tactic["techniques"]}


# ================================================================ name search
@pytest.mark.parametrize("term, first, match", [
    ("APT29", "APT29", "name"), ("apt29", "APT29", "name"), ("  Cozy   Bear ", "APT29", "alias"),
    ("g0016", "APT29", "id"), ("T1059", "Command and Scripting Interpreter", "id"),
    ("Fancy Bear", "APT28", "alias"), ("mimikatz", "Mimikatz", "name"), ("Conti", "Conti", "name"),
    ("powershell", "PowerShell", "name"), ("Hidden Cobra", "Lazarus Group", "alias"),
])
def test_search_finds_by_id_name_and_alias_first(db: Session, small: AttackCatalogue, term, first, match):
    seed_attack(db, small)
    hits = search_entities(db, term)
    assert hits and (hits[0]["name"], hits[0]["match"]) == (first, match), hits[:3]


def test_an_exact_hit_suppresses_fuzzy_neighbours(db: Session, small: AttackCatalogue):
    """similarity('APT29', 'APT28') = 0.5 (measured): fuzzy results next to an exact hit would list
    the wrong group beside the right one."""
    seed_attack(db, small)
    assert "APT28" not in [h["name"] for h in search_entities(db, "APT29")]


def test_fuzzy_matching_is_only_a_fallback_and_respects_the_threshold(db: Session, small: AttackCatalogue):
    seed_attack(db, small)
    hits = search_entities(db, "Lazarus Grp")
    assert hits and hits[0]["name"] == "Lazarus Group" and hits[0]["match"] in ("text", "similar")
    assert search_entities(db, "Mimikatzz")[0]["match"] == "similar"
    assert all(h["name"] != "APT41" for h in search_entities(db, "APT4"))


def test_search_matches_whole_words_only(db: Session, small: AttackCatalogue):
    """The previous build matched `"conti" in "elenaconti"`."""
    seed_attack(db, small)
    upsert_entity(db, ent_type=EntityType.THREAT_ACTOR, name="ElenaConti", description="a surname, not a gang")
    names = [h["name"] for h in search_entities(db, "conti")]
    assert names[0] == "Conti" and "ElenaConti" not in names


@pytest.mark.parametrize("term", ["", "   ", "\x00", "\t\n"])
def test_an_empty_search_finds_nothing(db: Session, small: AttackCatalogue, term):
    seed_attack(db, small)
    assert search_entities(db, term) == []


@pytest.mark.fuzz
@settings(max_examples=200, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(st.text(max_size=300))
def test_search_never_raises_on_any_text(db: Session, small: AttackCatalogue, term):
    nested = db.begin_nested()
    try:
        if not db.query(Entity).filter_by(external_id="G0016").count():
            seed_attack(db, small)
        hits = search_entities(db, term)
        assert len(hits) <= 20 and all(h["match"] in ("id", "name", "alias", "text", "similar") for h in hits)
    finally:
        nested.rollback()


# ================================================================ search through lookup()
def test_a_name_lookup_returns_the_matches_and_the_case_file_of_the_only_exact_one(db: Session, small: AttackCatalogue):
    seed_attack(db, small)
    r = look(db, "Cozy Bear")
    assert r.status == "keyword" and r.matches[0]["external_id"] == "G0016"
    assert r.casefile is not None and r.casefile.indicator["value"] == "G0016"
    uses = {e["rel_type"] for e in r.casefile.edges}
    assert "uses" in uses and "Showing the only exact match" in r.message


def test_a_lookup_by_name_before_the_seed_says_how_to_load_it(db: Session):
    r = look(db, "APT29")
    assert r.status == "keyword" and r.matches == [] and "banteay attack seed" in r.message
    r = look(db, "T1059")
    assert r.status == "not_found" and "banteay attack seed" in r.message


def test_free_text_never_sends_a_request(db: Session, small: AttackCatalogue):
    seed_attack(db, small)
    net = FakeNetwork()
    for term in ("APT29", "nothing like this exists", "Lazarus Grp"):
        look(db, term, net)
    assert net.requests == []


# ================================================================ bulk edges == single edges
EDGE = st.tuples(st.integers(0, 4), st.integers(0, 4), st.sampled_from([RelType.USES, RelType.SUBTECHNIQUE_OF, "Resolves_To"]),
                 st.integers(0, 100), st.sampled_from(["", "a", "b"]), st.booleans(),
                 st.sampled_from([{}, {"k": 1}, {"k": 2, "j": 3}]))


@pytest.mark.fuzz
@settings(max_examples=60, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(st.lists(st.lists(EDGE, max_size=8), min_size=1, max_size=3))
def test_bulk_edge_upsert_leaves_the_same_rows_as_one_at_a_time(db: Session, batches):
    """Each batch applied (a) edge by edge with upsert_relationship to one set of nodes and (b) with
    upsert_relationships to another; the resulting edges must be identical."""
    nested = db.begin_nested()
    try:
        source = db.execute(text("insert into sources (slug, name, category) values ('eq-test', 'Eq', 'feed') "
                                 "on conflict (slug) do update set name = 'Eq' returning id")).scalar()
        a = [upsert_indicator(db, detect(f"198.51.100.{i + 1}"))[0] for i in range(5)]
        b = [upsert_indicator(db, detect(f"203.0.113.{i + 1}"))[0] for i in range(5)]
        for batch in batches:
            for s, t, rel, conf, desc, inferred, attrs in batch:
                upsert_relationship(db, source_node_id=a[s], target_node_id=a[t], rel_type=rel, confidence=conf,
                                    description=desc, source_id=source, is_inferred=inferred, attributes=attrs)
            upsert_relationships(db, [{"source_node_id": b[s], "target_node_id": b[t], "rel_type": rel,
                                       "confidence": conf, "description": desc, "is_inferred": inferred,
                                       "attributes": attrs} for s, t, rel, conf, desc, inferred, attrs in batch],
                                 source_id=source)

        def edges(nodes):
            index = {n: i for i, n in enumerate(nodes)}
            rows = db.execute(text(
                "select r.source_node_id, r.target_node_id, r.rel_type, r.confidence, r.description, r.is_inferred, "
                "r.attributes, r.source_id, (select count(*) from relationship_sources x where x.relationship_id = r.id) "
                "from relationships r where r.source_node_id = any(:n)"), {"n": nodes}).all()
            return sorted((index[r[0]], index[r[1]], *r[2:]) for r in rows)

        assert edges(a) == edges(b)
    finally:
        nested.rollback()


def test_bulk_edges_ignore_self_edges_and_reject_unknown_types(db: Session):
    x, _ = upsert_indicator(db, detect("198.51.100.7"))
    y, _ = upsert_indicator(db, detect("198.51.100.8"))
    assert upsert_relationships(db, [(x, x, "uses"), (x, y, "uses"), (x, y, "USES")]) == 1
    with pytest.raises(ValueError):
        upsert_relationships(db, [(x, y, "not-a-real-edge")])


def test_seeding_does_not_disturb_existing_lookups(db: Session, small: AttackCatalogue):
    before = look(db, "facaai3.com")
    seed_attack(db, small)
    after = look(db, "facaai3.com")
    assert before.status == "fetched" and after.status == "served"
    assert after.casefile.aggregate.score == before.casefile.aggregate.score
    assert dt.datetime.now(dt.UTC) >= after.casefile.generated_at - dt.timedelta(seconds=5)


# ================================================================ source-named actors / malware -> ATT&CK
def _mention(db: Session, kind: str, name: str) -> int:
    from banteay.db.models import Source
    from banteay.pipeline.writer import write_entities
    from banteay.validation.contracts import EntityMention

    subject, _ = upsert_indicator(db, detect("198.51.100.77"))
    otx_source = db.execute(text("select id from sources where slug = 'otx'")).scalar()
    if otx_source is None:
        from banteay.pipeline import ensure_sources
        otx_source = ensure_sources(db)["otx"].id
    rel = "attributed-to" if kind == "threat_actor" else "indicates"
    write_entities(db, subject, db.get(Source, otx_source), [EntityMention(kind=kind, name=name, rel_type=rel)], WriteStats())
    return db.execute(text("select node_id from entities where ent_type = :t and name = :n"), {"t": kind, "n": name}).scalar()


def _alias_target(db: Session, node_id: int) -> list[str]:
    return [r[0] for r in db.execute(text(
        "select b.external_id from relationships r join entities b on b.node_id = r.target_node_id "
        "where r.source_node_id = :n and r.rel_type = 'alias-of'"), {"n": node_id}).all()]


@pytest.mark.parametrize("kind, name, expected", [
    ("threat_actor", "Fancy Bear", ["G0007"]),            # an alias
    ("threat_actor", "apt-28", ["G0007"]),                # the name, punctuation and case ignored
    ("malware_family", "HackTool:Win32/Mimikatz!MTB", ["S0002"]),   # a vendor detection name
    ("malware_family", "Cobalt Strike", ["S0154"]),
    ("threat_actor", "APT-Q-27", []),                     # not in ATT&CK (the real OTX fixture's actor)
    ("malware_family", "Trojan:Win32/GhostRAT", []),      # ATT&CK spells it gh0st RAT: no spelling tolerance
    ("threat_actor", "Mimikatz", []),                     # an actor is only linked to a GROUP
])
def test_a_source_named_actor_or_malware_is_linked_to_its_attack_object(db: Session, small: AttackCatalogue,
                                                                        kind, name, expected):
    seed_attack(db, small)
    node_id = _mention(db, kind, name)
    assert _alias_target(db, node_id) == expected
    if expected:
        edge = db.execute(text("select is_inferred, confidence from relationships where source_node_id = :n "
                               "and rel_type = 'alias-of'"), {"n": node_id}).one()
        assert edge == (True, 80), "a name match is an inference, visible as one"


def test_names_that_arrived_before_the_seed_are_linked_by_it(db: Session, small: AttackCatalogue):
    node_id = _mention(db, "threat_actor", "Cozy Bear")
    assert _alias_target(db, node_id) == []
    result = seed_attack(db, small)
    assert _alias_target(db, node_id) == ["G0016"] and result.named_links == 1
    assert seed_attack(db, small).named_links == 1, "re-seeding does not duplicate the link"


def test_an_ambiguous_name_is_left_unlinked(db: Session, full: AttackCatalogue):
    """`Thrip` is both G0076's name and an alias of G0030 (measured: 5 of 1,679 keys are shared)."""
    keep = {"G0076", "G0030"}
    seed_attack(db, AttackCatalogue(full.version, [o for o in full.objects if o.external_id in keep], [], {}))
    assert _alias_target(db, _mention(db, "threat_actor", "Thrip")) == []
