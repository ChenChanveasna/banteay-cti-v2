"""Write-path defects found by fuzzing on 2026-09-20, all now fixed. Numbers refer
to "Known defects" in CLAUDE.md. Each was first pinned as `xfail(strict=True)`;
it flipped to XPASS(strict) when the fix landed, proving the test really did
exercise the defect, and was then made an ordinary test.
"""

from __future__ import annotations

import datetime as dt
import random
import threading

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from banteay.db.models import (
    DomainFacts,
    Entity,
    IpFacts,
    Observable,
    Source,
    SourceObservation,
)
from banteay.indicators import detect
from banteay.repository import (
    add_job_target,
    log_event,
    merge_facts,
    record_observation,
    start_job,
    upsert_entity,
    upsert_observable,
    upsert_relationship,
    upsert_source,
)
from banteay.repository.graph import upsert_indicator
from banteay.validation.checks import run_checks

pytestmark = [pytest.mark.db, pytest.mark.integrity, pytest.mark.fuzz]
UTC = dt.UTC


def _node(db: Session, value: str = "evil.example.com") -> int:
    return upsert_observable(db, detect(value))[0]


# ------------------------------------------------ #5 long URLs are storable
@pytest.mark.parametrize("length", [500, 2600, 3000, 8000, 20000])
def test_very_long_url_can_be_stored_and_found_again(db: Session, length: int) -> None:
    rng = random.Random(length)  # random text: PostgreSQL cannot compress it away
    url = "http://evil.example.com/" + "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789")
                                              for _ in range(length))
    indicator = detect(url)
    first, created = upsert_observable(db, indicator)
    second, created_again = upsert_observable(db, indicator)
    assert created and not created_again and first == second


def test_long_key_does_not_trip_the_lookup_key_integrity_check(db: Session) -> None:
    upsert_observable(db, detect("http://evil.example.com/" + "x" * 5000))
    result = next(r for r in run_checks(db) if r.check.name == "lookup_key_matches_its_row")
    assert result.passed, result.rows


# ------------------------------------- #6 entity re-touch never loses data
def test_touching_an_entity_with_only_its_id_keeps_everything_else(db: Session) -> None:
    upsert_entity(db, ent_type="cve", name="CVE-2021-44228", external_id="CVE-2021-44228",
                  description="Log4Shell RCE", aliases=["log4shell"], severity=95,
                  external_url="https://nvd.nist.gov/x", attributes={"cvss": 10.0})
    upsert_indicator(db, detect("CVE-2021-44228"))  # a report that merely mentions it
    entity = db.query(Entity).one()
    assert entity.description == "Log4Shell RCE"
    assert entity.aliases == ["log4shell"]
    assert entity.severity == 95
    assert entity.external_url == "https://nvd.nist.gov/x"
    assert entity.attributes == {"cvss": 10.0}


def test_entity_retouch_unions_aliases_and_merges_attributes(db: Session) -> None:
    kw = dict(ent_type="attack_group", name="APT29", external_id="G0016")
    upsert_entity(db, **kw, aliases=["Cozy Bear"], attributes={"a": 1})
    upsert_entity(db, **kw, aliases=["The Dukes", "cozy bear"], attributes={"b": 2})
    entity = db.query(Entity).one()
    assert entity.aliases == ["Cozy Bear", "The Dukes", "cozy bear"]
    assert entity.attributes == {"a": 1, "b": 2}


def test_entity_can_still_be_improved_by_a_richer_touch(db: Session) -> None:
    upsert_entity(db, ent_type="cve", name="CVE-2021-44228", external_id="CVE-2021-44228")
    upsert_entity(db, ent_type="cve", name="CVE-2021-44228", external_id="CVE-2021-44228",
                  description="Log4Shell", severity=99)
    entity = db.query(Entity).one()
    assert (entity.description, entity.severity) == ("Log4Shell", 99)


def test_new_entity_still_gets_default_severity_and_confidence(db: Session) -> None:
    upsert_entity(db, ent_type="cve", name="CVE-2020-0001", external_id="CVE-2020-0001")
    entity = db.query(Entity).one()
    assert (entity.severity, entity.confidence) == (50, 60)


# ------------------------------- #7 first_seen only ever moves earlier
def test_first_seen_moves_earlier_when_a_feed_knows_better(db: Session) -> None:
    indicator = detect("evil.example.com")
    upsert_observable(db, indicator)
    real = dt.datetime(2022, 1, 1, tzinfo=UTC)
    upsert_observable(db, indicator, first_seen=real)
    assert db.query(Observable).one().first_seen <= real


def test_first_seen_never_moves_later(db: Session) -> None:
    indicator = detect("evil.example.com")
    early = dt.datetime(2022, 1, 1, tzinfo=UTC)
    upsert_observable(db, indicator, first_seen=early)
    upsert_observable(db, indicator)  # ingested again today
    upsert_observable(db, indicator, first_seen=dt.datetime(2025, 1, 1, tzinfo=UTC))
    assert db.query(Observable).one().first_seen == early


def test_entity_first_seen_also_only_moves_earlier(db: Session) -> None:
    kw = dict(ent_type="cve", name="CVE-2021-44228", external_id="CVE-2021-44228")
    upsert_entity(db, **kw)
    upsert_entity(db, **kw, first_seen=dt.datetime(2021, 12, 10, tzinfo=UTC))
    upsert_entity(db, **kw)
    assert db.query(Entity).one().first_seen == dt.datetime(2021, 12, 10, tzinfo=UTC)


# ------------------------- #8 untrusted data never crashes a write
def test_nul_nan_and_datetime_in_an_answer_are_stored_repaired(db: Session, source: Source) -> None:
    node = _node(db)
    row = record_observation(
        db, node_id=node, source=source, status="ok", verdict="malicious", score=90,
        summary="ev\x00il", evidence={"names": ["a\x00b.exe"], "nan": float("nan"),
                                      "when": dt.datetime(2026, 9, 20, tzinfo=UTC)},
        raw={"n": "a\x00b"})
    db.refresh(row)
    assert row.summary == "evil"
    assert row.evidence["names"] == ["ab.exe"] and row.evidence["nan"] is None
    assert row.evidence["when"].startswith("2026-09-20")
    assert row.raw == {"n": "ab"}


@pytest.mark.parametrize("value", ["a\x00b", "\x00"])
def test_nul_in_a_job_query_or_target_is_repaired(db: Session, value: str) -> None:
    job = start_job(db, kind="lookup", query=value)
    add_job_target(db, job, raw_input=value)
    log_event(db, job, level="info", message=value, detail={"x": value})
    assert "\x00" not in (job.query or "")


# ------------------------------------- #15 default target position
def test_add_job_target_default_positions_do_not_collide(db: Session) -> None:
    job = start_job(db, kind="batch")
    targets = [add_job_target(db, job, raw_input=f"{n}.example.com") for n in range(5)]
    assert [t.position for t in targets] == [0, 1, 2, 3, 4]


def test_add_job_target_default_continues_after_an_explicit_position(db: Session) -> None:
    job = start_job(db, kind="batch")
    add_job_target(db, job, raw_input="a.example.com", position=7)
    assert add_job_target(db, job, raw_input="b.example.com").position == 8


# ------------------------------- randomised invariants (held on first run)
def test_history_random_walk_keeps_exactly_one_current_row(db: Session, source: Source) -> None:
    node, rnd = _node(db), random.Random(7)
    for _ in range(300):
        status = rnd.choice(["ok", "not_found", "error", "rate_limited"])
        answered = status in ("ok", "not_found")
        verdict = rnd.choice(["unknown", "benign", "suspicious", "malicious"]) if answered else "unknown"
        if status == "not_found" and verdict == "malicious":
            verdict = "unknown"
        record_observation(db, node_id=node, source=source, status=status, verdict=verdict,
                           score=rnd.choice([None, 0, 5, 90]) if answered else None,
                           summary="s", evidence={"k": rnd.choice([1, 2])})
        current = db.query(SourceObservation).filter_by(
            node_id=node, source_id=source.id, is_current=True).count()
        assert current == 1


def test_merge_precedence_random_walk(db: Session) -> None:
    grade_a = upsert_source(db, slug="src-a", name="A", category="reputation", reliability_grade="A")
    grade_c = upsert_source(db, slug="src-c", name="C", category="reputation", reliability_grade="C")
    node, rnd = _node(db, "154.23.182.117"), random.Random(3)
    for step in range(400):
        source = rnd.choice([grade_a, grade_c])
        facts: dict = {}
        if rnd.random() < .6:
            facts["country"] = rnd.choice(["HK", "US", "CN", None])
        if rnd.random() < .5:
            facts["isp"] = rnd.choice(["x", "y", None, ""])
        if rnd.random() < .5:
            facts["hostnames"] = rnd.sample(["a.com", "b.com", "c.com", "d.com"], rnd.randint(0, 3))
        if rnd.random() < .3:
            facts["is_tor_exit"] = rnd.choice([True, False, None])
        before = db.get(IpFacts, node)
        previous = {c.key: getattr(before, c.key) for c in IpFacts.__table__.columns} if before else {}
        stamps = dict(before.field_sources or {}) if before else {}
        merge_facts(db, node_id=node, ioc_type="ipv4", source=source, facts=facts)
        row = db.get(IpFacts, node)
        for key in ("country", "isp", "is_tor_exit"):
            if previous.get(key) not in (None, ""):
                assert getattr(row, key) not in (None, ""), f"step {step}: NULL erased {key}"
                if source is grade_c and (stamps.get(key) or {}).get("grade") == "A":
                    assert getattr(row, key) == previous[key], f"step {step}: C overwrote A on {key}"
        assert set(previous.get("hostnames") or []) <= set(row.hostnames or [])


# ------------------------------------------ integrity checks track the scope
@pytest.mark.parametrize("value", ["100.64.1.1", "169.254.169.254", "dc01.corp.local", "fileserver.lan"])
def test_private_send_audit_now_catches_cgnat_and_internal_hosts(db: Session, source: Source, value: str) -> None:
    node = _node(db, value)
    record_observation(db, node_id=node, source=source, status="ok", verdict="benign", score=0,
                       summary="answered", is_live=True, latency_ms=10)
    result = next(r for r in run_checks(db) if r.check.name == "no_private_addresses_sent_to_sources")
    assert not result.passed, f"{value} was sent to a third party and the audit did not notice"


def test_private_send_audit_stays_quiet_for_public_values(db: Session, source: Source) -> None:
    for value in ("8.8.8.8", "github.com", "203.0.113.9"):
        record_observation(db, node_id=_node(db, value), source=source, status="ok",
                           verdict="benign", score=0, summary="ok", is_live=True, latency_ms=10)
    result = next(r for r in run_checks(db) if r.check.name == "no_private_addresses_sent_to_sources")
    assert result.passed, result.rows


# ===================================== formerly open, fixed in the second round
def test_9_raw_payload_is_bounded_by_max_raw_bytes(db: Session, source: Source) -> None:
    from banteay.config import settings
    row = record_observation(db, node_id=_node(db), source=source, status="ok", verdict="benign",
                             score=0, summary="x", raw={"blob": "A" * settings.max_raw_bytes * 4})
    import json
    assert len(json.dumps(row.raw)) <= settings.max_raw_bytes * 2


def test_10_asn_above_2_31_fits_the_column(db: Session, source: Source) -> None:
    with db.begin_nested():
        merge_facts(db, node_id=_node(db, "154.23.182.117"), ioc_type="ipv4", source=source,
                    facts={"asn": 4_200_000_000})  # valid 32-bit, private-use range


@pytest.mark.parametrize("bad", ["error", "rate_limited", "unsupported"])
def test_11_failed_refresh_keeps_the_last_good_answer(db: Session, source: Source, bad: str) -> None:
    node = _node(db)
    record_observation(db, node_id=node, source=source, status="ok", verdict="malicious",
                       score=90, summary="14 engines")
    record_observation(db, node_id=node, source=source, status=bad)
    current = db.query(SourceObservation).filter_by(
        node_id=node, source_id=source.id, is_current=True).all()
    assert [c.status for c in current] == ["ok"]


def test_17_relationship_keeps_the_stronger_confidence(db: Session) -> None:
    a, b = _node(db), _node(db, "154.23.182.117")
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to", confidence=95)
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to", confidence=20)
    assert db.execute(text("select confidence from relationships")).scalar() == 95


def test_rel_type_spellings_are_one_edge(db: Session) -> None:
    a, b = _node(db), _node(db, "154.23.182.117")
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to")
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="Resolves-To")
    assert db.execute(text("select count(*) from relationships")).scalar() == 1


def test_array_facts_do_not_keep_case_duplicates(db: Session, source: Source) -> None:
    node = _node(db)
    merge_facts(db, node_id=node, ioc_type="domain", source=source,
                facts={"nameservers": ["NS1.dnsowl.com", "ns2.dnsowl.com"]})
    merge_facts(db, node_id=node, ioc_type="domain", source=source,
                facts={"nameservers": ["ns1.dnsowl.com"]})
    names = db.get(DomainFacts, node).nameservers
    assert len({n.lower() for n in names}) == len(names)


def test_16_logging_1500_events_is_fast(db: Session) -> None:
    import time
    job = start_job(db, kind="batch")
    started = time.perf_counter()
    for i in range(1500):
        log_event(db, job, level="info", message=f"e{i}")
    assert time.perf_counter() - started < 1.0


def test_4_concurrent_writers_do_not_crash(engine) -> None:
    """Real commits from real connections, so it cleans up after itself."""
    maker = sessionmaker(bind=engine, expire_on_commit=False)
    with maker() as s:
        src = upsert_source(s, slug="race-vt", name="RaceVT", category="reputation", reliability_grade="A")
        node = upsert_observable(s, detect("race.example.com"))[0]
        s.commit()
        source_id = src.id
    errors: list[str] = []
    barrier = threading.Barrier(6)

    def worker(i: int) -> None:
        with maker() as s:
            src = s.get(Source, source_id)
            barrier.wait()
            try:
                record_observation(s, node_id=node, source=src, status="ok", verdict="malicious",
                                   score=50 + i, summary=f"w{i}", evidence={"i": i})
                s.commit()
            except Exception as exc:
                s.rollback()
                errors.append(type(exc).__name__)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    with maker() as s:  # leave the shared test database as we found it
        s.execute(text("DELETE FROM nodes WHERE lookup_key = 'domain:race.example.com'"))
        s.execute(text("DELETE FROM sources WHERE slug = 'race-vt'"))
        s.commit()
    assert not errors, f"{len(errors)}/6 writers crashed: {set(errors)}"


# ======================================================= second-round additions
from banteay.db.models import RelationshipSource  # noqa: E402
from banteay.indicators import RelType, normalise_rel_type  # noqa: E402
from banteay.repository.jobs import MAX_JOB_EVENTS  # noqa: E402
from banteay.repository.observations import (  # noqa: E402
    answered_observations,
    bound_raw,
    last_analysed_at,
)


def _two_nodes(db: Session) -> tuple[int, int]:
    return _node(db), _node(db, "154.23.182.117")


# --- edge types
@pytest.mark.parametrize("spelling", ["resolves-to", "Resolves-To", "resolves_to", "  RESOLVES_TO  ",
                                      RelType.RESOLVES_TO])
def test_every_spelling_of_an_edge_type_is_one_edge(db: Session, spelling: str) -> None:
    a, b = _two_nodes(db)
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type=spelling)
    assert db.execute(text("select count(*), min(rel_type) from relationships")).one() == (1, "resolves-to")


def test_unknown_edge_type_is_refused_not_stored(db: Session) -> None:
    a, b = _two_nodes(db)
    with pytest.raises(ValueError, match="unknown relationship type"):
        upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolvez-to")
    assert db.execute(text("select count(*) from relationships")).scalar() == 0


def test_database_refuses_a_badly_shaped_edge_type_even_from_raw_sql(db: Session) -> None:
    a, b = _two_nodes(db)
    with pytest.raises(Exception, match="rel_type_shape"), db.begin_nested():
        db.execute(text("insert into relationships (source_node_id, target_node_id, rel_type) "
                        "values (:a, :b, 'Resolves_To')"), {"a": a, "b": b})


def test_every_reltype_value_is_well_formed() -> None:
    import re
    assert all(re.fullmatch(r"[a-z][a-z0-9]*(-[a-z0-9]+)*", r.value) for r in RelType)
    assert normalise_rel_type("Related_To") is RelType.RELATED_TO


# --- edge attribution and confidence
def test_two_sources_asserting_one_edge_are_both_recorded(db: Session, source: Source) -> None:
    other = upsert_source(db, slug="otx", name="OTX", category="reputation", reliability_grade="B")
    a, b = _two_nodes(db)
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to", source_id=source.id)
    created = upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to",
                                  source_id=other.id)
    assert created is False
    sources = {r.source_id for r in db.query(RelationshipSource).all()}
    assert sources == {source.id, other.id}
    assert db.execute(text("select source_id from relationships")).scalar() == source.id  # first to assert


def test_edge_confidence_only_ever_rises(db: Session) -> None:
    a, b = _two_nodes(db)
    for value in (40, 95, 20, 60):
        upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to", confidence=value)
    assert db.execute(text("select confidence from relationships")).scalar() == 95


def test_a_stated_edge_stops_being_inferred(db: Session) -> None:
    a, b = _two_nodes(db)
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="related-to", is_inferred=True)
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="related-to", is_inferred=False)
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="related-to", is_inferred=True)
    assert db.execute(text("select is_inferred from relationships")).scalar() is False


def test_edge_attributes_merge_rather_than_replace(db: Session) -> None:
    a, b = _two_nodes(db)
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to", attributes={"date": "2026-05-24"})
    upsert_relationship(db, source_node_id=a, target_node_id=b, rel_type="resolves-to", attributes={"vt_malicious": 14})
    assert db.execute(text("select attributes from relationships")).scalar() == {"date": "2026-05-24", "vt_malicious": 14}


# --- failed refresh keeps the last good answer (#11), in detail
def test_failed_refresh_does_not_advance_last_analysis_date(db: Session, source: Source) -> None:
    node = _node(db)
    good = record_observation(db, node_id=node, source=source, status="ok", verdict="malicious",
                              score=90, summary="14 engines")
    stamp = good.checked_at
    record_observation(db, node_id=node, source=source, status="rate_limited")
    db.refresh(good)
    assert good.is_current and good.checked_at == stamp
    assert last_analysed_at(db, node_id=node) == stamp


def test_failed_refresh_returns_the_answer_that_is_still_current(db: Session, source: Source) -> None:
    node = _node(db)
    good = record_observation(db, node_id=node, source=source, status="ok", verdict="benign",
                              score=0, summary="clean")
    assert record_observation(db, node_id=node, source=source, status="error").id == good.id


def test_a_first_ever_failure_is_still_recorded_but_is_not_served(db: Session, source: Source) -> None:
    node = _node(db)
    row = record_observation(db, node_id=node, source=source, status="error")
    assert row is not None and row.status == "error"
    assert answered_observations(db, node_id=node) == []
    assert last_analysed_at(db, node_id=node) is None


def test_a_good_answer_after_a_failure_replaces_it(db: Session, source: Source) -> None:
    node = _node(db)
    record_observation(db, node_id=node, source=source, status="error")
    record_observation(db, node_id=node, source=source, status="ok", verdict="malicious", score=80, summary="x")
    assert [o.status for o in answered_observations(db, node_id=node)] == ["ok"]


def test_no_key_is_still_never_persisted(db: Session, source: Source) -> None:
    node = _node(db)
    assert record_observation(db, node_id=node, source=source, status="no_key") is None
    assert db.query(SourceObservation).count() == 0


def test_answered_observations_ignore_age(db: Session, source: Source) -> None:
    """'Serve from the database regardless of age': an expired answer is still an answer."""
    node = _node(db)
    row = record_observation(db, node_id=node, source=source, status="ok", verdict="benign",
                             score=0, summary="clean", ttl_seconds=0)
    assert row.expires_at <= dt.datetime.now(UTC) + dt.timedelta(seconds=1)
    assert [o.id for o in answered_observations(db, node_id=node)] == [row.id]


def test_last_analysed_at_moves_when_an_unchanged_answer_is_reconfirmed(db: Session, source: Source) -> None:
    node = _node(db)
    kw = dict(node_id=node, source=source, status="ok", verdict="malicious", score=90, summary="x")
    first = record_observation(db, **kw)
    fetched, first_stamp = first.fetched_at, first.checked_at
    again = record_observation(db, **kw)
    assert again.id == first.id and again.fetched_at == fetched
    assert last_analysed_at(db, node_id=node) >= first_stamp


# --- raw cap (#9), as a pure function
def test_small_raw_is_returned_untouched() -> None:
    raw = {"data": {"id": "x", "attributes": {"a": 1}}}
    assert bound_raw(raw, 10_000) is raw


def test_oversized_raw_is_cut_under_the_cap_and_marked() -> None:
    raw = {"data": [{"id": i, "blob": "x" * 500} for i in range(400)], "meta": {"count": 400}}
    bounded = bound_raw(raw, 20_000)
    import json
    assert len(json.dumps(bounded)) <= 20_000
    assert bounded["_truncated"]["original_bytes"] > 20_000
    assert bounded["meta"] == {"count": 400}, "small, valuable parts must survive"


def test_one_giant_string_is_still_bounded() -> None:
    import json
    bounded = bound_raw({"blob": "A" * 1_000_000}, 5_000)
    assert len(json.dumps(bounded)) <= 5_000 and "_truncated" in bounded


def test_stored_raw_respects_the_configured_cap(db: Session, source: Source) -> None:
    from banteay.config import settings
    row = record_observation(db, node_id=_node(db), source=source, status="ok", verdict="benign",
                             score=0, summary="x", raw={"blob": "A" * settings.max_raw_bytes * 4})
    import json
    assert len(json.dumps(row.raw)) <= settings.max_raw_bytes
    assert row.raw["_truncated"]["original_bytes"] > settings.max_raw_bytes


# --- job log cap (#16)
def test_job_event_log_is_capped_and_errors_still_count(db: Session) -> None:
    job = start_job(db, kind="feed")
    for i in range(MAX_JOB_EVENTS + 50):
        log_event(db, job, level="error" if i % 100 == 0 else "info", message=f"e{i}")
    assert len(job.events) == MAX_JOB_EVENTS + 1  # +1: the "capped" notice
    assert "capped" in job.events[-1]["message"]
    assert job.errors_count == (MAX_JOB_EVENTS + 50 + 99) // 100


# --- integrity check for edge types
def test_integrity_check_flags_an_unknown_but_well_shaped_edge_type(db: Session) -> None:
    a, b = _two_nodes(db)
    db.execute(text("insert into relationships (source_node_id, target_node_id, rel_type) "
                    "values (:a, :b, 'resolvez-to')"), {"a": a, "b": b})
    result = next(r for r in run_checks(db) if r.check.name == "relationship_types_are_known")
    assert not result.passed


# ------------------------------- TLP only ever rises (ADR 0031)
def test_tlp_only_rises(db: Session) -> None:
    """A later write may make an indicator MORE restricted, never less: an indicator once seen in a
    TLP:AMBER pulse must not become exportable because a later lookup wrote the default `clear`."""
    indicator = detect("evil.example.com")

    def tlp() -> str:
        db.expire_all()
        return db.execute(text("SELECT tlp::text FROM observables")).scalar_one()

    upsert_observable(db, indicator)
    assert tlp() == "clear"
    upsert_observable(db, indicator, tlp="amber")
    assert tlp() == "amber"
    upsert_observable(db, indicator)                  # a plain re-touch, default clear
    upsert_observable(db, indicator, tlp="green")
    assert tlp() == "amber"
    upsert_observable(db, indicator, tlp="red")
    assert tlp() == "red"
