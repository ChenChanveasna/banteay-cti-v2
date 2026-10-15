"""Report writes: the text of a feed item, the nodes it mentions, and who has seen what.

`intel_reports` stores a URL, a summary and a CAPPED excerpt - never a dump - and `report_nodes`
links each report to the indicators and entities found in it. That link is what lets the AI
summary retrieve "reports mentioning this indicator" by an exact join rather than by guessing
(docs/00-BUILD-ORDER.md, RAG design).
"""

from __future__ import annotations

import datetime as dt
import hashlib
from typing import Any

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.jsonsafe import clean_text, json_safe
from ..db.models import FetchArchive, IntelReport, NodeSighting, ReportNode

UTC = dt.UTC
#: The table's own CHECK is `length(excerpt) <= 8000`.
MAX_EXCERPT = 8000


def _hash(title: str, summary: str, excerpt: str) -> str:
    return hashlib.sha256("\x1f".join((title, summary, excerpt)).encode("utf-8")).hexdigest()[:32]


def upsert_report(
    session: Session, *, url: str, title: str, source_id: int | None, job_id: int | None = None,
    publisher: str = "", published_at: dt.datetime | None = None, summary: str = "", excerpt: str = "",
    language: str = "en", tlp: str = "clear", is_verified: bool = True, attributes: dict[str, Any] | None = None,
) -> tuple[int, bool, bool]:
    """Create or refresh a report. Returns `(id, created, changed)`.

    `url` is the identity. An unchanged report (same title/summary/excerpt) is left exactly as it is,
    so re-running a feed rewrites nothing; a changed one is updated in place.
    """
    title, summary = clean_text(title).strip(), clean_text(summary)
    excerpt = clean_text(excerpt)[:MAX_EXCERPT]
    if not title:
        raise ValueError("a report needs a title")
    if not url:
        raise ValueError("a report needs a url - it is the dedup key")
    digest = _hash(title, summary, excerpt)
    table = IntelReport.__table__
    insert_stmt = pg_insert(table)
    row = session.execute(
        insert_stmt.values(
            url=url, title=title[:500], source_id=source_id, job_id=job_id, publisher=clean_text(publisher)[:200],
            published_at=published_at, summary=summary, excerpt=excerpt, language=language, tlp=tlp,
            content_hash=digest, is_verified=is_verified, attributes=json_safe(attributes or {}),
        ).on_conflict_do_update(
            index_elements=[table.c.url],
            set_={"title": insert_stmt.excluded.title, "summary": insert_stmt.excluded.summary,
                  "excerpt": insert_stmt.excluded.excerpt, "content_hash": insert_stmt.excluded.content_hash,
                  "published_at": insert_stmt.excluded.published_at, "job_id": insert_stmt.excluded.job_id,
                  "attributes": insert_stmt.excluded.attributes},
            where=table.c.content_hash.is_distinct_from(insert_stmt.excluded.content_hash),
        ).returning(table.c.id, text("(xmax = 0) AS was_created"))
    ).first()
    if row is not None:
        return int(row[0]), bool(row[1]), not bool(row[1])
    existing = session.execute(text("SELECT id FROM intel_reports WHERE url = :u"), {"u": url}).scalar()
    assert existing is not None, "the upsert returned no row and the url does not exist"
    return int(existing), False, False


def link_report_node(session: Session, *, report_id: int, node_id: int, context: str = "", confidence: int = 60,
                     role: str = "mention") -> bool:
    """Record that a report names a node: an indicator it `mention`s, or a ransomware `victim` it
    lists (migration 008), or the ransomware `group` that posted that listing (migration 015). True when
    the link is new."""
    if role not in ("mention", "victim", "group"):
        raise ValueError(f"unknown report link role {role!r}")
    table = ReportNode.__table__
    insert_stmt = pg_insert(table)
    row = session.execute(
        insert_stmt.values(report_id=report_id, node_id=node_id, context=clean_text(context)[:500],
                           confidence=max(0, min(100, confidence)), role=role)
        .on_conflict_do_update(index_elements=[table.c.report_id, table.c.node_id],
                               set_={"confidence": text("GREATEST(report_nodes.confidence, EXCLUDED.confidence)")})
        .returning(text("(xmax = 0) AS was_created"))
    ).first()
    return bool(row and row[0])


def record_sighting(session: Session, *, node_id: int, source_id: int, reference_url: str | None = None) -> None:
    """`source_id` has (again) seen `node_id`: count and last_seen move; first_seen never does."""
    table = NodeSighting.__table__
    insert_stmt = pg_insert(table)
    now = dt.datetime.now(UTC)
    session.execute(
        insert_stmt.values(node_id=node_id, source_id=source_id, count=1, first_seen=now, last_seen=now,
                           reference_url=reference_url)
        .on_conflict_do_update(
            index_elements=[table.c.node_id, table.c.source_id],
            set_={"count": table.c.count + 1, "last_seen": now,
                  "reference_url": text("COALESCE(EXCLUDED.reference_url, node_sightings.reference_url)")},
        )
    )


def record_fetch(
    session: Session, *, source_id: int, job_id: int | None, url: str, http_status: int | None, content_type: str,
    body: str | None, byte_size: int | None, truncated: bool, keep: int = 3,
) -> bool:
    """Archive what a feed actually sent (schema fix 3), capped by the caller.

    A parser bug found next month is only reproducible if the bytes it choked on were kept. An
    UNCHANGED body (same hash as the newest archive for this source and URL) is not stored again,
    and only the newest `keep` per (source, url) survive, so a feed polled daily does not grow the
    table without bound. Returns True when a new row was written."""
    if body is None:
        return False
    digest = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:32]
    newest = session.execute(
        text("SELECT content_hash FROM fetch_archive WHERE source_id = :s AND url = :u ORDER BY fetched_at DESC, id DESC LIMIT 1"),
        {"s": source_id, "u": url}).scalar()
    if newest == digest:
        return False
    session.add(FetchArchive(source_id=source_id, job_id=job_id, url=url[:2000], http_status=http_status,
                             content_type=content_type[:200], content_hash=digest, byte_size=byte_size or 0,
                             body=clean_text(body), truncated=truncated))
    session.flush()
    session.execute(
        text("DELETE FROM fetch_archive WHERE source_id = :s AND url = :u AND id NOT IN "
             "(SELECT id FROM fetch_archive WHERE source_id = :s AND url = :u ORDER BY fetched_at DESC, id DESC LIMIT :k)"),
        {"s": source_id, "u": url, "k": keep})
    return True


#: Feed-created indicators that nothing refers to any more. They appear when re-extraction drops a
#: link the old code made (`w32.228c316455-95.sbx.tg`), and would otherwise sit in the indicator list
#: looking like intelligence. Only `open-feed` observables qualify - never an entity (a CVE), and never
#: a node anything else touched: a source answered for it, a lookup job named it, it has an edge,
#: facts or saved expansions. Its feed sightings go with it (ON DELETE CASCADE).
#: Shared with the `feed_nodes_are_still_linked` integrity check, so the two cannot drift apart.
UNLINKED_FEED_NODES_SQL = """
    SELECT n.id AS node_id, n.lookup_key
    FROM nodes n JOIN observables o ON o.node_id = n.id
    WHERE o.provenance = 'open-feed'
      AND NOT EXISTS (SELECT 1 FROM report_nodes x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM source_observations x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM relationships x WHERE x.source_node_id = n.id OR x.target_node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM job_targets x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM relation_expansions x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM ip_facts x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM domain_facts x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM file_facts x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM analyst_verdicts x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM analyst_notes x WHERE x.node_id = n.id)
      AND NOT EXISTS (SELECT 1 FROM node_tags x WHERE x.node_id = n.id)
"""


def prune_unlinked_feed_nodes(session: Session, *, dry_run: bool = False) -> list[str]:
    """Delete the nodes `UNLINKED_FEED_NODES_SQL` finds; returns their lookup keys (sorted). With
    `dry_run`, deletes nothing and returns what would go."""
    rows = session.execute(text(UNLINKED_FEED_NODES_SQL + " ORDER BY n.lookup_key")).all()
    if rows and not dry_run:
        session.execute(text("DELETE FROM nodes WHERE id = ANY(:ids)"), {"ids": [r.node_id for r in rows]})
    return [r.lookup_key for r in rows]
