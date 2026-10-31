"""Read queries the pipeline and API need. Layer 2 holds these next to the writers so the
SQL for "the graph around a node" lives in one place, not in every caller."""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


def edges_of(session: Session, node_id: int, *, limit: int = 100) -> list[dict[str, Any]]:
    """Every edge touching `node_id`, strongest first, with the node on the other end and
    EVERY source that asserted it (`relationship_sources`, ADR 0009)."""
    rows = session.execute(
        text(
            """
            SELECT r.id, r.rel_type, r.confidence, r.first_seen, r.last_seen, r.is_inferred, r.attributes,
                   CASE WHEN r.source_node_id = :n THEN 'out' ELSE 'in' END AS direction,
                   o.id AS other_id, o.kind AS other_kind, o.node_type AS other_type,
                   o.lookup_key AS other_key, o.display_name AS other_name,
                   COALESCE((SELECT array_agg(s.slug ORDER BY s.slug)
                             FROM relationship_sources rs JOIN sources s ON s.id = rs.source_id
                             WHERE rs.relationship_id = r.id), '{}') AS sources
            FROM relationships r
            JOIN nodes o ON o.id = CASE WHEN r.source_node_id = :n THEN r.target_node_id ELSE r.source_node_id END
            WHERE r.source_node_id = :n OR r.target_node_id = :n
            ORDER BY r.confidence DESC, r.last_seen DESC, r.id
            LIMIT :limit
            """
        ),
        {"n": node_id, "limit": limit},
    ).mappings()
    return [dict(r) for r in rows]


def edge_count(session: Session, node_id: int) -> int:
    return int(session.execute(
        text("SELECT count(*) FROM relationships WHERE source_node_id = :n OR target_node_id = :n"),
        {"n": node_id}).scalar() or 0)


def observable_row(session: Session, node_id: int) -> dict[str, Any] | None:
    row = session.execute(
        text("SELECT verdict, threat_score, confidence, assessed_at, provenance, tlp, is_synthetic, "
             "first_seen, last_seen FROM observables WHERE node_id = :n"),
        {"n": node_id},
    ).mappings().first()
    return dict(row) if row else None


def last_asked(session: Session, lookup_key: str) -> dict[str, dt.datetime]:
    """When each source was last really sent a request for this indicator, by slug: what the
    per-source Refresh cooldown counts from (ADR 0039). A lookup job lists those sources in
    `parameters.asked`; one that was not sent a request (no key, quota refused, switched off) is
    not in it, so it is not cooling. Expansion jobs have no `asked` and never start a cooldown."""
    rows = session.execute(
        text("SELECT a.slug, max(j.started_at) FROM jobs j CROSS JOIN LATERAL jsonb_array_elements_text("
             "  CASE WHEN jsonb_typeof(j.parameters -> 'asked') = 'array' THEN j.parameters -> 'asked' "
             "  ELSE CAST('[]' AS jsonb) END) AS a(slug) "
             "WHERE j.kind = 'lookup' AND j.query = :k GROUP BY a.slug"),
        {"k": lookup_key},
    ).all()
    return {slug: at for slug, at in rows}


def latest_lookup_job(session: Session, lookup_key: str) -> dict[str, Any] | None:
    row = session.execute(
        text("SELECT id, status, started_at, finished_at, duration_ms, errors_count, parameters, events "
             "FROM jobs WHERE kind = 'lookup' AND query = :k ORDER BY started_at DESC, id DESC LIMIT 1"),
        {"k": lookup_key},
    ).mappings().first()
    return dict(row) if row else None


def reports_for_node(session: Session, node_id: int, *, limit: int = 20) -> list[dict[str, Any]]:
    """Reports that name `node_id`, newest first, with the source that published each. `role` says how:
    `mention` (an indicator in the report) or `victim` (listed by a ransomware leak-site tracker)."""
    rows = session.execute(
        text(
            """
            SELECT r.id, r.title, r.url, r.published_at, r.publisher, r.summary, r.tlp, r.is_verified,
                   s.slug AS source, s.name AS source_name, rn.context, rn.confidence, rn.role
            FROM report_nodes rn
            JOIN intel_reports r ON r.id = rn.report_id
            LEFT JOIN sources s ON s.id = r.source_id
            WHERE rn.node_id = :n
            ORDER BY r.published_at DESC NULLS LAST, r.id DESC
            LIMIT :limit
            """
        ),
        {"n": node_id, "limit": limit},
    ).mappings()
    return [dict(r) for r in rows]


def report_publishers(session: Session, node_id: int) -> list[dict[str, Any]]:
    """Each distinct source whose reports name `node_id` as an indicator (`mention`, not `victim`)."""
    rows = session.execute(
        text(
            """
            SELECT DISTINCT s.slug AS source, s.name, s.reliability_grade AS grade, s.weight
            FROM report_nodes rn
            JOIN intel_reports r ON r.id = rn.report_id
            JOIN sources s ON s.id = r.source_id
            WHERE rn.node_id = :n AND rn.role = 'mention'
            ORDER BY s.slug
            """
        ),
        {"n": node_id},
    ).mappings()
    return [{**dict(r), "weight": float(r["weight"])} for r in rows]


def report_count(session: Session, node_id: int) -> int:
    return int(session.execute(text("SELECT count(*) FROM report_nodes WHERE node_id = :n"), {"n": node_id}).scalar() or 0)


def report_text_candidates(session: Session, terms: list[str], linked: list[int], *,
                           limit: int = 12) -> list[dict[str, Any]]:
    """Reports for the AI summary's passages (ADR 0044): every report in `linked` (they name the indicator)
    plus those whose text matches any of `terms` as a phrase ('simple' config, migration 016: names are not
    stemmed), linked first, then best match. Only reports
    with text (a leak-site tracker item is a bare title) and only TLP:CLEAR/GREEN ones: passages go to an
    external model (ADR 0036)."""
    query = " OR ".join(f'"{t}"' for t in (t.replace('"', " ").strip() for t in terms) if t)
    rows = session.execute(
        text(
            """
            WITH q AS (SELECT websearch_to_tsquery('simple', :q) AS tsq)
            SELECT r.id, r.title, r.url, r.publisher, r.published_at, r.summary, r.excerpt, r.tlp,
                   s.slug AS source, s.name AS source_name, r.id = ANY(:linked) AS linked,
                   CASE WHEN numnode(q.tsq) > 0 THEN ts_rank_cd(r.search_vector, q.tsq, 32) ELSE 0 END AS rank
            FROM intel_reports r LEFT JOIN sources s ON s.id = r.source_id, q
            WHERE r.summary <> '' AND r.tlp IN ('clear', 'green')
              AND (r.id = ANY(:linked) OR (numnode(q.tsq) > 0 AND r.search_vector @@ q.tsq))
            ORDER BY linked DESC, rank DESC, r.published_at DESC NULLS LAST, r.id DESC
            LIMIT :limit
            """
        ),
        {"q": query, "linked": list(linked), "limit": limit},
    ).mappings()
    return [dict(r) for r in rows]


def attack_names(session: Session) -> list[dict[str, Any]]:
    """Every ATT&CK group and software by name and aliases: what a case-file name may be matched to by its
    spelling (`passages.spelling_matches`, ADR 0046). ~1,000 short rows; descriptions are read for the few
    that match, with `entity_rows`."""
    rows = session.execute(
        text("SELECT node_id, ent_type, name, aliases FROM entities "
             "WHERE ent_type IN ('attack_group', 'attack_software') AND NOT is_synthetic "
             "AND NOT attributes @> '{\"deprecated\": true}' ORDER BY node_id"),
    ).mappings()
    return [{**dict(r), "aliases": list(r["aliases"] or [])} for r in rows]


def entity_rows(session: Session, node_ids: list[int]) -> list[dict[str, Any]]:
    """Name, aliases and reference text of the entity nodes in `node_ids`, in that order."""
    rows = session.execute(
        text("SELECT node_id, ent_type, name, external_id, aliases, description FROM entities "
             "WHERE node_id = ANY(:ids)"),
        {"ids": list(node_ids)},
    ).mappings()
    by_id = {r["node_id"]: {**dict(r), "aliases": list(r["aliases"] or [])} for r in rows}
    return [by_id[i] for i in node_ids if i in by_id]
