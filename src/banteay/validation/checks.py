"""Integrity checks - validating the data already in the database.

`contracts.py` guards the front door: nothing malformed gets in. This module
audits what is already inside, which catches a different and more dangerous
class of problem:

  * a bug that existed before the contract did,
  * a migration that moved data incorrectly,
  * an invariant that code is supposed to maintain and quietly stopped
    maintaining (the previous build lost `first_seen` on 868 of 878 rows
    this way, and nobody noticed for months because nothing ever checked),
  * canonicalisation drift - a change to layer 0 that makes stored
    `lookup_key`s no longer match what the current code would produce.

Every check is a pure SQL query plus a description of what a violation
means. Run them:

    make check                      # or: python -m banteay.cli check
    pytest -m db tests/integrity    # the same checks, as tests

Severity
    error   - the data is wrong. Fix it; do not ship.
    warning - suspicious, may be legitimate. Look at it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..indicators import EntityType, RelType
from ..repository.reports import UNLINKED_FEED_NODES_SQL


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    severity: str  # 'error' | 'warning'
    description: str
    """What a violation means and what to do about it - read by whoever is
    staring at a failure at 2am, so it says the *consequence*, not the SQL."""
    sql: str
    """Must return the offending rows. Zero rows means the check passed."""


@dataclass(slots=True)
class CheckResult:
    check: Check
    violations: int
    samples: list[dict[str, Any]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.violations == 0


#: Every status a `job_targets` row may have; pipeline.batch uses this set (meanings are there).
JOB_TARGET_STATUSES = frozenset({"pending", "served", "fetched", "cooldown", "unsupported", "not_found",
                                 "invalid", "duplicate", "error", "cancelled", "done", "match"})

CHECKS: tuple[Check, ...] = (
    # ------------------------------------------------- structural integrity
    Check(
        name="node_has_exactly_one_subtype",
        severity="error",
        description=(
            "Every node must have a row in observables OR entities - never "
            "neither, never both. A node with neither is invisible in every "
            "list view while still occupying its lookup_key, so re-ingesting "
            "the same indicator silently does nothing."
        ),
        sql="""
            SELECT n.id, n.lookup_key, n.kind,
                   (o.node_id IS NOT NULL) AS has_observable,
                   (e.node_id IS NOT NULL) AS has_entity
            FROM nodes n
            LEFT JOIN observables o ON o.node_id = n.id
            LEFT JOIN entities    e ON e.node_id = n.id
            WHERE (o.node_id IS NULL AND e.node_id IS NULL)
               OR (o.node_id IS NOT NULL AND e.node_id IS NOT NULL)
            LIMIT 20
        """,
    ),
    Check(
        name="lookup_key_matches_its_row",
        severity="error",
        description=(
            "lookup_key must be '<node_type>:<canonical value>'. A mismatch "
            "means something wrote a node without going through layer 0, and "
            "that row can never be found again by a normal lookup."
        ),
        sql="""
            SELECT n.id, n.lookup_key, n.node_type, o.value
            FROM nodes n
            JOIN observables o ON o.node_id = n.id
            WHERE n.lookup_key <> (n.node_type || ':' || o.value)
              -- A value too long to index (> MAX_KEY_BYTES in indicators/types.py)
              -- is stored as '<readable prefix>~sha256:<64 hex>' on purpose.
              AND NOT (octet_length(n.node_type || ':' || o.value) > 2000
                       AND n.lookup_key ~ '~sha256:[0-9a-f]{64}$')
            LIMIT 20
        """,
    ),
    Check(
        name="relationship_types_are_known",
        severity="error",
        description=(
            "relationships.rel_type must be a member of indicators.types.RelType. "
            "The database only guarantees the shape (lowercase kebab-case); a "
            "well-shaped typo such as 'resolvez-to' is a second, silent edge type."
        ),
        sql="SELECT id, rel_type FROM relationships WHERE rel_type NOT IN (" + ", ".join(
            "'" + r.value + "'" for r in RelType) + ") LIMIT 20",
    ),
    Check(
        name="entity_types_are_known",
        severity="error",
        description=(
            "entities.ent_type must be a member of indicators.types.EntityType. The database "
            "only guarantees the shape (lowercase snake_case); a well-shaped typo such as "
            "'threat_actors' is a second, silent entity type."
        ),
        sql="SELECT node_id, ent_type FROM entities WHERE ent_type NOT IN (" + ", ".join(
            "'" + t.value + "'" for t in EntityType) + ") LIMIT 20",
    ),
    Check(
        name="entity_type_matches_its_node",
        severity="error",
        description=(
            "entities.ent_type and nodes.node_type are the same string in two tables and are "
            "written by one function; a mismatch means one was edited or written around it, and "
            "the lookup_key prefix no longer says what the row is."
        ),
        sql="""
            SELECT e.node_id, e.ent_type, n.node_type
            FROM entities e JOIN nodes n ON n.id = e.node_id
            WHERE e.ent_type <> n.node_type
            LIMIT 20
        """,
    ),
    Check(
        name="no_self_referencing_edges",
        severity="error",
        description=(
            "A relationship from a node to itself renders as an unreadable "
            "loop in the graph and inflates every connectivity ranking."
        ),
        sql="""
            SELECT id, source_node_id, rel_type
            FROM relationships WHERE source_node_id = target_node_id LIMIT 20
        """,
    ),
    # --------------------------------------------- append-only observations
    Check(
        name="single_current_observation_per_source",
        severity="error",
        description=(
            "At most one observation per (node, source) may be current. More "
            "than one means the cache can serve either answer at random. The "
            "partial unique index should make this impossible - a violation "
            "means the index is missing on this database."
        ),
        sql="""
            SELECT node_id, source_id, count(*) AS current_rows
            FROM source_observations WHERE is_current
            GROUP BY node_id, source_id HAVING count(*) > 1 LIMIT 20
        """,
    ),
    Check(
        name="darkweb_search_counts_match",
        severity="error",
        description=(
            "A stored dark-web search must say how many links it holds, and a hit must be an http(s) link. A "
            "count that disagrees with the rows means something wrote hits outside repository.darkweb, and "
            "the panel would show a number the page does not back up (ADR 0045)."
        ),
        sql="""
            SELECT * FROM (
                SELECT s.id, s.query_key AS detail, s.hit_count, count(h.id) AS stored_hits
                FROM darkweb_searches s LEFT JOIN darkweb_hits h ON h.search_id = s.id
                GROUP BY s.id HAVING count(h.id) <> s.hit_count
                UNION ALL
                SELECT h.search_id, h.url, NULL, NULL FROM darkweb_hits h WHERE h.url !~* '^https?://'
            ) v LIMIT 20
        """,
    ),
    Check(
        name="no_cached_missing_key",
        severity="error",
        description=(
            "A 'no_key' status describes our configuration, not the "
            "indicator. Persisting it means that adding an API key has no "
            "effect until the row expires - reproduced in the previous "
            "build, where a real key kept serving 'no API key configured' "
            "for six hours."
        ),
        sql="SELECT id, node_id, source_id FROM source_observations WHERE status = 'no_key' LIMIT 20",
    ),
    Check(
        name="non_answer_carries_no_verdict",
        severity="error",
        description=(
            "A source that errored, was rate-limited or does not support the "
            "type has no opinion. If such a row carries a verdict or score it "
            "will be counted in the aggregate, and 'we could not check this' "
            "becomes 'this is clean'."
        ),
        sql="""
            SELECT id, node_id, source_id, status, verdict, score
            FROM source_observations
            WHERE status IN ('error', 'no_key', 'unsupported', 'rate_limited')
              AND (verdict <> 'unknown' OR score IS NOT NULL)
            LIMIT 20
        """,
    ),
    Check(
        name="observation_has_content_hash",
        severity="warning",
        description=(
            "Without a content_hash the deduplication in record_observation() "
            "cannot fire, so every refresh appends an identical row and the "
            "history becomes unreadable."
        ),
        sql="""
            SELECT id, node_id, source_id FROM source_observations
            WHERE content_hash IS NULL AND status IN ('ok', 'not_found') LIMIT 20
        """,
    ),
    Check(
        name="live_observation_has_latency",
        severity="warning",
        description=(
            "is_live=true with no latency means no request was actually "
            "measured. In the previous build the adapter error path always "
            "reported live=false/latency=0, so 'tried and was rejected' was "
            "indistinguishable from 'never attempted'."
        ),
        sql="SELECT id, node_id, source_id FROM source_observations WHERE is_live AND latency_ms IS NULL LIMIT 20",
    ),
    # ------------------------------------------------------------ timelines
    Check(
        name="first_seen_precedes_last_seen",
        severity="error",
        description=(
            "An indicator cannot last be seen before it was first seen. This "
            "is the shape of the bug that wiped first_seen across an entire "
            "corpus in the previous build."
        ),
        sql="""
            SELECT node_id, first_seen, last_seen FROM observables WHERE first_seen > last_seen
            UNION ALL
            SELECT node_id, first_seen, last_seen FROM entities   WHERE first_seen > last_seen
            LIMIT 20
        """,
    ),
    Check(
        name="no_future_timestamps",
        severity="warning",
        description=(
            "A timestamp in the future usually means a feed's date was parsed "
            "with the wrong format or timezone. Such rows sort above every "
            "genuine item forever."
        ),
        sql="""
            SELECT node_id, last_seen FROM observables
            WHERE last_seen > now() + interval '2 days' LIMIT 20
        """,
    ),
    # ---------------------------------------------------- evidence backing
    Check(
        name="verdict_has_supporting_evidence",
        severity="warning",
        description=(
            "An observable carrying a non-unknown verdict with no observation "
            "behind it cannot be explained to an analyst. Either a source "
            "answer was deleted, or something wrote a verdict directly "
            "instead of deriving it from evidence."
        ),
        sql="""
            SELECT o.node_id, o.value, o.verdict, o.threat_score
            FROM observables o
            WHERE o.verdict <> 'unknown'
              AND NOT EXISTS (
                  SELECT 1 FROM source_observations s
                  WHERE s.node_id = o.node_id AND s.status IN ('ok', 'not_found')
              )
            LIMIT 20
        """,
    ),
    Check(
        name="facts_rows_have_a_live_node",
        severity="error",
        description=(
            "A fact row whose node no longer exists is unreachable data: it "
            "can never be joined back to anything, but it still counts "
            "towards table size and towards any aggregate over the facts "
            "table. It means a delete bypassed the ON DELETE CASCADE."
        ),
        sql="""
            SELECT f.node_id FROM ip_facts f LEFT JOIN nodes n ON n.id = f.node_id
            WHERE n.id IS NULL
            UNION ALL
            SELECT f.node_id FROM domain_facts f LEFT JOIN nodes n ON n.id = f.node_id
            WHERE n.id IS NULL
            UNION ALL
            SELECT f.node_id FROM file_facts f LEFT JOIN nodes n ON n.id = f.node_id
            WHERE n.id IS NULL
            LIMIT 20
        """,
    ),
    Check(
        name="facts_have_attributed_sources",
        severity="warning",
        description=(
            "field_sources records which source supplied each fact. Empty "
            "attribution means a disagreement between two sources cannot be "
            "resolved, or even noticed."
        ),
        sql="""
            SELECT node_id FROM ip_facts WHERE field_sources = '{}'::jsonb
            UNION ALL
            SELECT node_id FROM domain_facts WHERE field_sources = '{}'::jsonb
            UNION ALL
            SELECT node_id FROM file_facts WHERE field_sources = '{}'::jsonb
            LIMIT 20
        """,
    ),
    # ------------------------------------------------------- feed links (R7, R8, R12)
    Check(
        name="victim_links_record_no_sightings",
        severity="error",
        description=(
            "A ransomware leak-site tracker named this node as a VICTIM, yet the same source also "
            "has a sighting of it - which the case file presents as 'this source saw this indicator'. "
            "A victim is not an indicator. Allowed only when the same source also mentions the node "
            "as an indicator in some report. Delete the sighting (migration 008 did this once)."
        ),
        sql="""
            SELECT rn.node_id, s.slug AS source
            FROM report_nodes rn
            JOIN intel_reports r ON r.id = rn.report_id
            JOIN sources s ON s.id = r.source_id
            JOIN node_sightings ns ON ns.node_id = rn.node_id AND ns.source_id = r.source_id
            WHERE rn.role = 'victim'
              AND NOT EXISTS (SELECT 1 FROM report_nodes m JOIN intel_reports r2 ON r2.id = m.report_id
                              WHERE m.node_id = rn.node_id AND r2.source_id = r.source_id AND m.role = 'mention')
            LIMIT 20
        """,
    ),
    Check(
        name="group_links_name_ransomware_groups",
        severity="error",
        description=(
            "A report links this node with role 'group' (the ransomware group that posted a leak-site "
            "listing, ADR 0037), but the node is not a ransomware_group entity: a victim or an "
            "indicator was recorded as the poster. Re-run `banteay feed groups` after fixing the writer."
        ),
        sql="""
            SELECT rn.report_id, n.lookup_key
            FROM report_nodes rn JOIN nodes n ON n.id = rn.node_id
            WHERE rn.role = 'group' AND n.node_type <> 'ransomware_group'
            LIMIT 20
        """,
    ),
    Check(
        name="feed_nodes_are_still_linked",
        severity="warning",
        description=(
            "An indicator a feed created is no longer named by any report and nothing else refers "
            "to it (no source answer, lookup, edge or facts): re-extraction dropped the link that "
            "created it, usually because it was noise (an antivirus detection name, a publisher's own "
            "site). It still shows in the indicator list. Remove them with `banteay feed prune`."
        ),
        sql=UNLINKED_FEED_NODES_SQL + " LIMIT 20",
    ),
    # ------------------------------------------------------- privacy / scope
    Check(
        name="no_private_addresses_sent_to_sources",
        severity="error",
        description=(
            "A private, loopback, link-local or carrier-grade-NAT address, an "
            "internal hostname, or a URL pointing at one, must never have a live "
            "answer from a third-party source: that would mean internal network "
            "layout was transmitted to VirusTotal or AbuseIPDB. This is a "
            "disclosure check, not a data-quality one. Mirrors "
            "indicators/scope.py - keep the two in step."
        ),
        sql="""
            SELECT o.node_id, o.value, s.source_id
            FROM observables o
            JOIN source_observations s ON s.node_id = o.node_id
            WHERE s.is_live
              AND (
                (o.obs_type = 'ipv4' AND (
                     o.value::inet << '10.0.0.0/8'::inet
                  OR o.value::inet << '172.16.0.0/12'::inet
                  OR o.value::inet << '192.168.0.0/16'::inet
                  OR o.value::inet << '127.0.0.0/8'::inet
                  OR o.value::inet << '169.254.0.0/16'::inet
                  OR o.value::inet << '100.64.0.0/10'::inet
                  OR o.value::inet << '0.0.0.0/8'::inet))
                OR (o.obs_type = 'ipv6' AND (
                     o.value::inet << 'fc00::/7'::inet
                  OR o.value::inet << 'fe80::/10'::inet
                  OR o.value::inet << '::1/128'::inet))
                OR (o.obs_type = 'domain' AND (
                     position('.' in o.value) = 0
                  OR o.value ~ '\\.(local|localhost|localdomain|lan|internal|intranet|corp|home|private)$'
                  OR o.value ~ '\\.(home|in-addr|ip6)\\.arpa$'))
              )
            LIMIT 20
        """,
    ),
    Check(
        name="synthetic_data_is_labelled",
        severity="error",
        description=(
            "Demo indicators must be flagged is_synthetic and confined to "
            "reserved ranges. An unlabelled synthetic row is indistinguishable "
            "from real intelligence, which is how a demo corpus ends up cited "
            "in a report."
        ),
        sql="""
            SELECT node_id, value FROM observables
            WHERE provenance = 'synthetic-demo' AND NOT is_synthetic LIMIT 20
        """,
    ),
    # ------------------------------------------------------------- job state
    Check(
        name="no_jobs_stuck_running",
        severity="warning",
        description=(
            "A job left in 'running' for over an hour means the process died "
            "mid-flight. Its partial writes are still in the graph, attributed "
            "to a job that never reported."
        ),
        sql="""
            SELECT id, kind, started_at FROM jobs
            WHERE status = 'running' AND started_at < now() - interval '1 hour' LIMIT 20
        """,
    ),
    Check(
        name="finished_jobs_have_a_duration",
        severity="warning",
        description="A completed job with no duration means finish_job() was bypassed.",
        sql="""
            SELECT id, kind, status FROM jobs
            WHERE finished_at IS NOT NULL AND duration_ms IS NULL LIMIT 20
        """,
    ),
    # --------------------------------------------------------- ATT&CK reference
    Check(
        name="revoked_attack_ids_are_not_nodes",
        severity="warning",
        description=(
            "An ATT&CK id that the reference data lists as revoked (an alias of the object that "
            "replaced it) also exists as its own node. It was created before the reference data was "
            "loaded; its edges belong on the current object. Re-point them and delete the stub."
        ),
        sql="""
            SELECT stub.node_id, stub.external_id, cur.external_id AS now_is
            FROM entities stub JOIN entities cur
              ON cur.ent_type = stub.ent_type AND cur.node_id <> stub.node_id
             AND stub.external_id = ANY(cur.aliases) AND cur.attributes ? 'attack_version'
            WHERE stub.ent_type LIKE 'attack\\_%' LIMIT 20
        """,
    ),
    Check(
        name="attack_ids_are_in_the_reference_data",
        severity="warning",
        description=(
            "A source named an ATT&CK id that the loaded reference data does not contain (a newer "
            "ATT&CK version, or a typo in the source). It has no name, tactic or description, so it "
            "cannot be validated. Only checked once reference data is loaded."
        ),
        sql="""
            SELECT node_id, ent_type, external_id FROM entities
            WHERE ent_type LIKE 'attack\\_%' AND NOT attributes ? 'attack_version'
              AND EXISTS (SELECT 1 FROM entities WHERE ent_type LIKE 'attack\\_%' AND attributes ? 'attack_version')
            LIMIT 20
        """,
    ),
    Check(
        name="job_target_statuses_are_known",
        severity="error",
        description=(
            "A job target whose status is outside the vocabulary will never be picked up by a "
            "batch run (it only claims 'pending') and is counted as nothing in a batch report."
        ),
        sql=f"""
            SELECT id, job_id, position, status FROM job_targets
            WHERE status NOT IN ({", ".join(f"'{s}'" for s in sorted(JOB_TARGET_STATUSES))}) LIMIT 20
        """,
    ),
    Check(
        name="finished_batches_have_no_pending_targets",
        severity="error",
        description=(
            "A batch reported as completed still has lines that were never looked up. The "
            "analyst was told the list was checked when part of it was not."
        ),
        sql="""
            SELECT j.id, j.status, count(*) AS pending FROM jobs j
            JOIN job_targets t ON t.job_id = j.id AND t.status = 'pending'
            WHERE j.kind = 'batch' AND j.status IN ('completed', 'completed_with_errors', 'failed', 'cancelled')
            GROUP BY j.id, j.status LIMIT 20
        """,
    ),
    # ----------------------------------------------------------- analyst annotations (ADR 0025)
    Check(
        name="analyst_verdicts_are_on_indicators",
        severity="error",
        description=(
            "An analyst verdict is attached to something that is not an indicator (a CVE, an ATT&CK "
            "object, an actor). Those are never malicious or benign, so no page shows the verdict and "
            "the analyst believes a decision was recorded that nobody will see. "
            "repository.annotations refuses this; a row here was written another way."
        ),
        sql="""
            SELECT v.id, v.node_id, n.lookup_key FROM analyst_verdicts v JOIN nodes n ON n.id = v.node_id
            WHERE NOT EXISTS (SELECT 1 FROM observables o WHERE o.node_id = v.node_id) LIMIT 20
        """,
    ),
    # ----------------------------------------------------------- accounts (ADR 0017)
    Check(
        name="accounts_have_an_active_admin",
        severity="error",
        description=(
            "Accounts exist but none of them is an active admin, so nobody can create, re-enable "
            "or reset an account through the API. repository.users refuses the change that would "
            "cause this; if it happened anyway, make one with: banteay user create <name> --role admin"
        ),
        sql="""
            SELECT count(*) AS accounts FROM users
            HAVING count(*) > 0 AND count(*) FILTER (WHERE role = 'admin' AND is_active) = 0 LIMIT 1
        """,
    ),
)


def run_checks(session: Session, *, only: str | None = None) -> list[CheckResult]:
    """Execute every check. Returns one result per check, in declared order."""
    results: list[CheckResult] = []
    for check in CHECKS:
        if only and only not in check.name:
            continue
        rows = session.execute(text(check.sql)).mappings().all()
        results.append(
            CheckResult(check=check, violations=len(rows), samples=[dict(r) for r in rows[:5]])
        )
    return results


def _other_reading_of_ambiguous_name(stored_key: str, value: str) -> bool:
    """`paste.sh` is a domain in `https://paste.sh/x` and a file name on its own: .sh, .zip, .mov,
    .app… are both TLDs and file extensions, and bare `detect()` deliberately picks one reading.
    A node stored as the OTHER reading was typed from context (extraction), so it is not drift,
    provided that type's own normalisation still reproduces the stored value exactly."""
    from ..indicators import normalise_domain
    from ..indicators.patterns import TLD_AND_EXTENSION

    kind, _, stored_value = stored_key.partition(":")
    if stored_value != value or value.rsplit(".", 1)[-1] not in TLD_AND_EXTENSION:
        return False
    if kind == "domain":
        parsed = normalise_domain(value)
        return parsed is not None and parsed[0] == value
    return kind == "file_name" and value == value.lower()


def verify_canonical_drift(session: Session, *, limit: int = 5000) -> list[dict[str, Any]]:
    """Re-derive every node's lookup_key with the *current* layer 0 and report the ones
    that no longer match.

    This cannot be a SQL check, because it needs the Python normalisation code to run. It
    is the check that catches the most dangerous kind of change: a well-intentioned tweak
    to `normalise_url()` that silently orphans every URL node written before it.

    Covers observables AND entities. Entities were missing from it, which is how
    `upsert_entity` came to store `cve:cve-2021-44228` for an indicator that looks for
    `cve:CVE-2021-44228` without any check noticing.
    """
    from ..indicators import detect, entity_lookup_key

    drifted: list[dict[str, Any]] = []
    observables = session.execute(
        text(
            "SELECT n.id, n.lookup_key, o.value FROM nodes n "
            "JOIN observables o ON o.node_id = n.id LIMIT :limit"
        ),
        {"limit": limit},
    ).mappings()
    for row in observables:
        redetected = detect(row["value"])
        if redetected.lookup_key != row["lookup_key"] and not _other_reading_of_ambiguous_name(row["lookup_key"], row["value"]):
            drifted.append({"node_id": row["id"], "stored": row["lookup_key"],
                            "current_code_would_produce": redetected.lookup_key})

    entities = session.execute(
        text(
            "SELECT n.id, n.lookup_key, e.ent_type, e.name, e.external_id FROM nodes n "
            "JOIN entities e ON e.node_id = n.id LIMIT :limit"
        ),
        {"limit": limit},
    ).mappings()
    for row in entities:
        try:
            expected = entity_lookup_key(row["ent_type"], name=row["name"], external_id=row["external_id"])
        except ValueError as exc:
            drifted.append({"node_id": row["id"], "stored": row["lookup_key"],
                            "current_code_would_produce": f"<rejected: {exc}>"})
            continue
        if expected != row["lookup_key"]:
            drifted.append({"node_id": row["id"], "stored": row["lookup_key"],
                            "current_code_would_produce": expected})
    return drifted
