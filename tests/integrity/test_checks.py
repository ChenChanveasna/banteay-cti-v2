"""Tests for the integrity checks themselves.

A check that never fires is worse than no check: it produces a green
dashboard while the data rots. So each one is tested twice - once against
clean data (must pass) and once against a deliberately corrupted row (must
fire). The corruption is inserted with raw SQL, bypassing the repository,
because that is exactly how real corruption arrives: through code that did
not go via the write path.
"""

from __future__ import annotations

import datetime as dt

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import Source
from banteay.indicators import detect, extract_iocs
from banteay.repository import record_observation, upsert_observable
from banteay.validation import run_checks, verify_canonical_drift

pytestmark = [pytest.mark.db, pytest.mark.integrity]
UTC = dt.UTC


def _result(db: Session, name: str):
    matches = [r for r in run_checks(db, only=name) if r.check.name == name]
    assert matches, f"no check named {name!r} is registered"
    return matches[0]


def _seed_clean(db: Session, source: Source) -> int:
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    record_observation(db, node_id=node_id, source=source, status="ok",
                       verdict="malicious", score=92, summary="48/72 engines",
                       is_live=True, latency_ms=310)
    return node_id


# ------------------------------------------------------------- happy path
def test_clean_data_passes_every_check(db: Session, source: Source) -> None:
    _seed_clean(db, source)
    failures = [r for r in run_checks(db) if not r.passed]
    assert not failures, [
        (r.check.name, r.check.severity, r.samples) for r in failures
    ]


def test_an_empty_database_passes_every_check(db: Session) -> None:
    """Nothing may fire on an empty database, or a fresh install looks broken."""
    assert not [r for r in run_checks(db) if not r.passed]


# --------------------------------------------------- each check does fire
def test_detects_a_node_with_no_subtype_row(db: Session) -> None:
    db.execute(
        text(
            "INSERT INTO nodes (kind, node_type, lookup_key, display_name) "
            "VALUES ('observable', 'ipv4', 'ipv4:198.51.100.99', '198.51.100.99')"
        )
    )
    db.flush()
    assert not _result(db, "node_has_exactly_one_subtype").passed


def test_detects_a_lookup_key_that_does_not_match_its_row(db: Session) -> None:
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    db.execute(
        text("UPDATE nodes SET lookup_key = 'ipv4:something-else' WHERE id = :id"),
        {"id": node_id},
    )
    db.flush()
    assert not _result(db, "lookup_key_matches_its_row").passed


def test_detects_a_cached_missing_key(db: Session, source: Source) -> None:
    """record_observation() refuses to write this, so it can only arrive
    through code that bypassed the repository - which is the point."""
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    db.execute(
        text(
            "INSERT INTO source_observations "
            "(node_id, source_id, status, expires_at) "
            "VALUES (:n, :s, 'no_key', now() + interval '6 hours')"
        ),
        {"n": node_id, "s": source.id},
    )
    db.flush()
    assert not _result(db, "no_cached_missing_key").passed


def test_detects_an_error_row_carrying_a_verdict(db: Session, source: Source) -> None:
    """The failure mode this prevents: 'we could not check this' being
    aggregated as 'this is clean'."""
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    db.execute(
        text(
            "INSERT INTO source_observations "
            "(node_id, source_id, status, verdict, score, expires_at) "
            "VALUES (:n, :s, 'error', 'benign', 0, now() + interval '1 hour')"
        ),
        {"n": node_id, "s": source.id},
    )
    db.flush()
    assert not _result(db, "non_answer_carries_no_verdict").passed


def test_detects_an_inverted_timeline(db: Session) -> None:
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    db.execute(
        text("UPDATE observables SET first_seen = now(), last_seen = now() - interval '1 year' "
             "WHERE node_id = :id"),
        {"id": node_id},
    )
    db.flush()
    assert not _result(db, "first_seen_precedes_last_seen").passed


def test_detects_a_verdict_with_no_evidence_behind_it(db: Session) -> None:
    """An assessment nobody can explain to an analyst."""
    node_id, _ = upsert_observable(db, detect("203.0.113.44"), verdict="malicious",
                                   threat_score=90)
    db.flush()
    assert not _result(db, "verdict_has_supporting_evidence").passed
    assert node_id


def test_detects_a_private_address_sent_to_a_third_party(
    db: Session, source: Source
) -> None:
    """A disclosure check, not a data-quality one: internal network layout
    must never reach VirusTotal."""
    node_id, _ = upsert_observable(db, detect("192.168.1.50"))
    db.execute(
        text(
            "INSERT INTO source_observations "
            "(node_id, source_id, status, is_live, latency_ms, expires_at) "
            "VALUES (:n, :s, 'ok', true, 120, now() + interval '1 hour')"
        ),
        {"n": node_id, "s": source.id},
    )
    db.flush()
    assert not _result(db, "no_private_addresses_sent_to_sources").passed


def test_detects_unlabelled_synthetic_data(db: Session) -> None:
    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    db.execute(
        text("UPDATE observables SET provenance = 'synthetic-demo', is_synthetic = false "
             "WHERE node_id = :id"),
        {"id": node_id},
    )
    db.flush()
    assert not _result(db, "synthetic_data_is_labelled").passed


def test_detects_a_job_stuck_running(db: Session) -> None:
    db.execute(
        text("INSERT INTO jobs (kind, status, started_at) "
             "VALUES ('feed', 'running', now() - interval '3 hours')")
    )
    db.flush()
    assert not _result(db, "no_jobs_stuck_running").passed


# ------------------------------------------------------- canonical drift
def test_canonical_drift_is_clean_for_normally_written_data(db: Session) -> None:
    for value in ("203.0.113.44", "evil.example", "http://evil.example/a",
                  "d41d8cd98f00b204e9800998ecf8427e"):
        upsert_observable(db, detect(value))
    db.flush()
    assert verify_canonical_drift(db) == []


def test_canonical_drift_catches_a_value_layer_zero_would_now_reject(db: Session) -> None:
    """The most dangerous change in the codebase: a tweak to normalisation
    that silently orphans every node written before it. Nothing else would
    notice - the rows still exist, they are simply unfindable."""
    db.execute(
        text(
            "INSERT INTO nodes (kind, node_type, lookup_key, display_name) "
            "VALUES ('observable', 'url', 'url:HTTP://EVIL.COM/a', 'HTTP://EVIL.COM/a') "
            "RETURNING id"
        )
    )
    node_id = db.execute(text("SELECT id FROM nodes WHERE node_type = 'url'")).scalar()
    db.execute(
        text(
            "INSERT INTO observables (node_id, obs_type, value, value_raw) "
            "VALUES (:id, 'url', 'HTTP://EVIL.COM/a', 'HTTP://EVIL.COM/a')"
        ),
        {"id": node_id},
    )
    db.flush()

    drift = verify_canonical_drift(db)
    assert len(drift) == 1
    assert drift[0]["current_code_would_produce"] == "url:http://evil.com/a"


def test_canonical_drift_accepts_both_readings_of_a_tld_that_is_also_a_file_extension(db: Session) -> None:
    """R10 (2026-09-24): `https://paste.sh/x` in a Talos post stored its host as `domain:paste.sh`
    (right: .sh is a ccTLD), but a bare `paste.sh` detects as a file name, so the check re-derived
    `file_name:paste.sh` and reported drift that was not there. The stored type is the reading
    chosen from context; the check must hold it to that type's normalisation, not re-guess it."""
    for indicator in extract_iocs("payload fetched from https://paste.sh/abc and saved as evil.sh"):
        upsert_observable(db, indicator)
    db.flush()
    keys = set(db.execute(text("SELECT lookup_key FROM nodes")).scalars())
    assert {"domain:paste.sh", "file_name:evil.sh"} <= keys
    assert verify_canonical_drift(db) == []


def test_canonical_drift_still_catches_an_ambiguous_domain_stored_non_canonically(db: Session) -> None:
    node_id = db.execute(text(
        "INSERT INTO nodes (kind, node_type, lookup_key, display_name) "
        "VALUES ('observable', 'domain', 'domain:PASTE.SH', 'PASTE.SH') RETURNING id")).scalar()
    db.execute(text("INSERT INTO observables (node_id, obs_type, value, value_raw) "
                    "VALUES (:id, 'domain', 'PASTE.SH', 'PASTE.SH')"), {"id": node_id})
    db.flush()
    assert [d["stored"] for d in verify_canonical_drift(db)] == ["domain:PASTE.SH"]


# ------------------------------------------------ feed links (R7, R8, R12; 2026-09-24)
def _feed_report(db: Session, slug: str) -> tuple[int, int]:
    from banteay.repository import upsert_report, upsert_source

    src = upsert_source(db, slug=slug, name=slug, category="rss")
    report_id, _, _ = upsert_report(db, url=f"https://{slug}.example/1", title="t", source_id=src.id)
    return src.id, report_id


def test_victim_links_record_no_sightings_passes_for_a_clean_victim_link(db: Session) -> None:
    from banteay.repository import link_report_node

    _, report_id = _feed_report(db, "ransomlook")
    node_id, _ = upsert_observable(db, detect("victim-corp.com"), provenance="open-feed")
    link_report_node(db, report_id=report_id, node_id=node_id, role="victim")
    db.flush()
    assert _result(db, "victim_links_record_no_sightings").passed


def test_victim_links_record_no_sightings_fires_on_a_sighting_of_a_victim(db: Session) -> None:
    from banteay.repository import link_report_node, record_sighting

    source_id, report_id = _feed_report(db, "ransomlook")
    node_id, _ = upsert_observable(db, detect("victim-corp.com"), provenance="open-feed")
    link_report_node(db, report_id=report_id, node_id=node_id, role="victim")
    record_sighting(db, node_id=node_id, source_id=source_id)
    db.flush()
    assert not _result(db, "victim_links_record_no_sightings").passed
    # ...unless the same source also names it as an indicator somewhere
    other, _, _ = upsert_report_for(db, source_id, "https://ransomlook.example/2")
    link_report_node(db, report_id=other, node_id=node_id, role="mention")
    db.flush()
    assert _result(db, "victim_links_record_no_sightings").passed


def test_group_links_name_ransomware_groups_passes_for_a_group(db: Session) -> None:
    from banteay.repository import link_report_node, upsert_entity

    _, report_id = _feed_report(db, "ransomlook")
    node_id, _ = upsert_entity(db, ent_type="ransomware_group", name="the gentlemen")
    link_report_node(db, report_id=report_id, node_id=node_id, role="group")
    db.flush()
    assert _result(db, "group_links_name_ransomware_groups").passed


def test_group_links_name_ransomware_groups_fires_on_a_victim_recorded_as_the_group(db: Session) -> None:
    from banteay.repository import link_report_node

    _, report_id = _feed_report(db, "ransomlook")
    node_id, _ = upsert_observable(db, detect("victim-corp.com"), provenance="open-feed")
    link_report_node(db, report_id=report_id, node_id=node_id, role="group")
    db.flush()
    assert not _result(db, "group_links_name_ransomware_groups").passed


def upsert_report_for(db: Session, source_id: int, url: str):
    from banteay.repository import upsert_report

    return upsert_report(db, url=url, title="t2", source_id=source_id)


def test_feed_nodes_are_still_linked_passes_while_a_report_names_them(db: Session) -> None:
    from banteay.repository import link_report_node

    _, report_id = _feed_report(db, "cisco-talos")
    node_id, _ = upsert_observable(db, detect("bad-host.net"), provenance="open-feed")
    link_report_node(db, report_id=report_id, node_id=node_id)
    db.flush()
    assert _result(db, "feed_nodes_are_still_linked").passed


def test_feed_nodes_are_still_linked_fires_on_an_unlinked_feed_node_and_prune_removes_it(db: Session) -> None:
    from banteay.repository import prune_unlinked_feed_nodes, record_sighting

    source_id, _ = _feed_report(db, "cisco-talos")
    orphan, _ = upsert_observable(db, detect("w32.228c316455-95.sbx.tg"), provenance="open-feed")
    record_sighting(db, node_id=orphan, source_id=source_id)
    db.flush()
    assert not _result(db, "feed_nodes_are_still_linked").passed
    assert prune_unlinked_feed_nodes(db, dry_run=True) == ["domain:w32.228c316455-95.sbx.tg"]
    assert db.execute(text("SELECT count(*) FROM nodes WHERE id = :n"), {"n": orphan}).scalar() == 1, "dry run"
    assert prune_unlinked_feed_nodes(db) == ["domain:w32.228c316455-95.sbx.tg"]
    assert db.execute(text("SELECT count(*) FROM node_sightings WHERE node_id = :n"), {"n": orphan}).scalar() == 0
    assert _result(db, "feed_nodes_are_still_linked").passed


def test_prune_keeps_anything_else_refers_to(db: Session, source: Source) -> None:
    """Not open-feed, a source answered for it, or it is in a lookup job: kept."""
    from banteay.repository import add_job_target, prune_unlinked_feed_nodes, start_job

    user_node, _ = upsert_observable(db, detect("user-typed.net"))                       # user-submitted
    answered, _ = upsert_observable(db, detect("answered.net"), provenance="open-feed")
    record_observation(db, node_id=answered, source=source, status="ok", verdict="benign", score=0)
    looked_up, _ = upsert_observable(db, detect("looked-up.net"), provenance="open-feed")
    job = start_job(db, kind="lookup")
    add_job_target(db, job, raw_input="looked-up.net", node_id=looked_up)
    db.flush()
    assert prune_unlinked_feed_nodes(db) == []
    assert {user_node, answered, looked_up} <= set(db.execute(text("SELECT id FROM nodes")).scalars())


# ------------------------------------------------------------- meta checks
def test_every_check_explains_itself() -> None:
    """A check whose description does not say what a violation *means* is
    useless to whoever is reading the failure at 2am."""
    from banteay.validation import CHECKS

    for check in CHECKS:
        assert check.severity in ("error", "warning"), check.name
        assert len(check.description) > 60, f"{check.name} needs a real explanation"
        assert "LIMIT" in check.sql.upper(), f"{check.name} must bound its result set"


def test_check_names_are_unique() -> None:
    from banteay.validation import CHECKS

    names = [c.name for c in CHECKS]
    assert len(names) == len(set(names))


# ------------------------------------------------------------- batch targets
def _batch_with_targets(db: Session, job_status: str, *statuses: str) -> int:
    job_id = db.execute(text("INSERT INTO jobs (kind, status) VALUES ('batch', :s) RETURNING id"),
                        {"s": job_status}).scalar()
    for position, status in enumerate(statuses):
        db.execute(text("INSERT INTO job_targets (job_id, position, raw_input, status) VALUES (:j, :p, 'x', :s)"),
                   {"j": job_id, "p": position, "s": status})
    db.flush()
    return job_id


def test_known_target_statuses_pass(db: Session) -> None:
    _batch_with_targets(db, "running", "pending", "fetched", "served", "duplicate", "invalid", "error")
    assert _result(db, "job_target_statuses_are_known").passed


def test_detects_an_unknown_target_status(db: Session) -> None:
    _batch_with_targets(db, "running", "fetched", "Fetched")
    assert not _result(db, "job_target_statuses_are_known").passed


def test_a_finished_batch_with_nothing_pending_passes(db: Session) -> None:
    _batch_with_targets(db, "completed", "fetched", "served")
    _batch_with_targets(db, "queued", "fetched", "pending")          # paused: pending is expected
    assert _result(db, "finished_batches_have_no_pending_targets").passed


@pytest.mark.parametrize("status", ["completed", "completed_with_errors", "cancelled", "failed"])
def test_detects_a_finished_batch_that_skipped_lines(db: Session, status: str) -> None:
    _batch_with_targets(db, status, "fetched", "pending")
    assert not _result(db, "finished_batches_have_no_pending_targets").passed


# ------------------------------------------------------------------ accounts (ADR 0017)
def _account(db: Session, name: str, role: str, active: bool = True) -> None:
    db.execute(text("INSERT INTO users (username, role, password_hash, is_active) VALUES (:n, :r, :h, :a)"),
               {"n": name, "r": role, "h": "$2b$04$" + "a" * 53, "a": active})


def test_accounts_with_an_active_admin_pass(db: Session) -> None:
    _account(db, "root", "admin")
    _account(db, "ana", "analyst")
    assert _result(db, "accounts_have_an_active_admin").passed


def test_detects_accounts_with_no_active_admin(db: Session) -> None:
    _account(db, "root", "admin", active=False)
    _account(db, "ana", "analyst")
    assert not _result(db, "accounts_have_an_active_admin").passed


# ----------------------------------------------------------- analyst annotations (ADR 0025)
def test_analyst_verdicts_are_on_indicators_passes_for_a_verdict_on_an_indicator(db: Session) -> None:
    from banteay.repository.annotations import set_verdict

    node_id, _ = upsert_observable(db, detect("203.0.113.44"))
    set_verdict(db, node_id, verdict="benign", reason="our scanner")
    assert _result(db, "analyst_verdicts_are_on_indicators").passed


def test_analyst_verdicts_are_on_indicators_fires_on_a_verdict_on_a_cve(db: Session) -> None:
    from banteay.repository.annotations import AnnotationError, set_verdict
    from banteay.repository.graph import upsert_indicator

    cve, _ = upsert_indicator(db, detect("CVE-2021-44228"))
    with pytest.raises(AnnotationError):                    # the write path refuses it...
        set_verdict(db, cve, verdict="malicious", reason="bad")
    db.execute(text("INSERT INTO analyst_verdicts (node_id, verdict, reason) VALUES (:n, 'malicious', 'x')"),
               {"n": cve})                                  # ...so corruption arrives another way
    assert not _result(db, "analyst_verdicts_are_on_indicators").passed


def test_prune_keeps_a_feed_node_an_analyst_has_annotated(db: Session) -> None:
    """A verdict, a note or a tag is a person's work: losing every report link must not delete it."""
    from banteay.repository import prune_unlinked_feed_nodes
    from banteay.repository.annotations import add_note, add_tag, set_verdict

    judged, _ = upsert_observable(db, detect("judged.net"), provenance="open-feed")
    noted, _ = upsert_observable(db, detect("noted.net"), provenance="open-feed")
    tagged, _ = upsert_observable(db, detect("tagged.net"), provenance="open-feed")
    upsert_observable(db, detect("orphan.net"), provenance="open-feed")
    set_verdict(db, judged, verdict="benign", reason="ours")
    add_note(db, noted, body="seen in the 2 Oct wave")
    add_tag(db, tagged, "campaign-x")
    db.flush()
    assert prune_unlinked_feed_nodes(db) == ["domain:orphan.net"]
