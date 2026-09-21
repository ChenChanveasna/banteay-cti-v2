"""Graph writes: nodes, observables, entities, relationships."""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.jsonsafe import clean_text, json_safe
from ..db.models import Entity, Node, Observable, Relationship, RelationshipSource
from ..indicators import (
    EntityType,
    Indicator,
    IocType,
    Kind,
    RelType,
    entity_lookup_key,
    kind_of,
    normalise_entity_type,
    normalise_rel_type,
)

UTC = dt.UTC


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def upsert_node(
    session: Session,
    *,
    kind: Kind | str,
    node_type: str,
    lookup_key: str,
    display_name: str,
    search_text: str = "",
) -> tuple[int, bool]:
    """Create or refresh the supertype row. Returns `(node_id, created)`.

    `created` comes from PostgreSQL's `xmax` system column: on a row that
    this statement inserted it is 0, on a row it updated it is the current
    transaction id. It is the only way to learn insert-vs-update from a
    single `ON CONFLICT` round trip - the alternative is SELECT-then-INSERT,
    which is both slower and racy.
    """
    display_name = clean_text(display_name)
    search_text = clean_text(search_text)
    statement = (
        pg_insert(Node.__table__)
        .values(
            kind=str(kind),
            node_type=node_type,
            lookup_key=lookup_key,
            display_name=display_name,
            search_text=search_text,
            created_at=_now(),
            updated_at=_now(),
        )
        .on_conflict_do_update(
            index_elements=[Node.__table__.c.lookup_key],
            set_={
                "display_name": display_name,
                "search_text": search_text,
                "updated_at": _now(),
            },
        )
        .returning(Node.__table__.c.id, text("(xmax = 0) AS was_created"))
    )
    row = session.execute(statement).one()
    return int(row[0]), bool(row[1])


def upsert_observable(
    session: Session,
    indicator: Indicator,
    *,
    verdict: str | None = None,
    threat_score: int | None = None,
    confidence: int | None = None,
    provenance: str = "user-submitted",
    tlp: str = "clear",
    is_synthetic: bool = False,
    first_seen: dt.datetime | None = None,
    last_seen: dt.datetime | None = None,
    attributes: dict[str, Any] | None = None,
    assessed_at: dt.datetime | None = None,
) -> tuple[int, bool]:
    """Create or refresh an observable from a classified `Indicator`.

    Takes the Indicator itself rather than loose `(ioc_type, value)`
    arguments: that makes it impossible to call with a value that skipped
    normalisation, which was the single largest source of duplicate nodes
    in the previous build.
    """
    if indicator.kind is not Kind.OBSERVABLE:
        raise ValueError(
            f"{indicator.type.value} is not an observable - use upsert_entity()"
        )

    node_id, created = upsert_node(
        session,
        kind=Kind.OBSERVABLE,
        node_type=indicator.type.value,
        lookup_key=indicator.lookup_key,
        display_name=indicator.display or indicator.value,
        search_text=indicator.value,
    )

    values: dict[str, Any] = {
        "node_id": node_id,
        "obs_type": indicator.type.value,
        "value": indicator.value,
        "value_raw": indicator.raw or indicator.value,
        "verdict": verdict or "unknown",
        "threat_score": threat_score if threat_score is not None else 0,
        "confidence": confidence if confidence is not None else 0,
        "provenance": provenance,
        "tlp": tlp,
        "is_synthetic": is_synthetic,
        "first_seen": first_seen or _now(),
        "last_seen": last_seen or _now(),
        "attributes": json_safe(attributes or {}),
        "assessed_at": assessed_at,
    }

    # `first_seen` may only ever move EARLIER. The previous build rebuilt its
    # update clause from the full values dict, so every re-ingest silently
    # reset first_seen (868 of 878 entities had lost it). The first fix made it
    # write-once - which then could never be *corrected*: a row created today
    # by an analyst's search kept today's date even when a feed later said the
    # indicator was first seen in 2022. LEAST(existing, incoming) is both.
    update: dict[str, Any] = {
        "last_seen": values["last_seen"],
        "first_seen": func.least(
            Observable.__table__.c.first_seen, pg_insert(Observable.__table__).excluded.first_seen
        ),
    }
    for field_name, supplied in (
        ("verdict", verdict is not None),
        ("threat_score", threat_score is not None),
        ("confidence", confidence is not None),
        ("assessed_at", assessed_at is not None),
    ):
        if supplied:
            update[field_name] = values[field_name]
    if attributes:
        # Merge, not replace: two sources contributing different attributes
        # must not erase each other.
        update["attributes"] = Observable.__table__.c.attributes.op("||")(json_safe(attributes))

    session.execute(
        pg_insert(Observable.__table__)
        .values(**values)
        .on_conflict_do_update(
            index_elements=[Observable.__table__.c.node_id], set_=update
        )
    )
    return node_id, created


def upsert_entity(
    session: Session,
    *,
    ent_type: EntityType | str,
    name: str,
    description: str = "",
    aliases: list[str] | None = None,
    external_id: str | None = None,
    external_url: str | None = None,
    severity: int | None = None,
    confidence: int | None = None,
    provenance: str = "public-advisory",
    is_synthetic: bool = False,
    first_seen: dt.datetime | None = None,
    last_seen: dt.datetime | None = None,
    attributes: dict[str, Any] | None = None,
) -> tuple[int, bool]:
    """Create or refresh an entity (CVE, malware family, actor, technique).

    A re-touch must never make an entity *poorer*. Fuzzing found that touching
    an existing CVE with only its ID (which is all a report that merely
    mentions it knows) reset its description, aliases, severity, URL and
    attributes to defaults. So on conflict: a field the caller did not supply
    is left alone, aliases are unioned, attributes are merged, and
    `first_seen` only moves earlier. `severity`/`confidence` default to None
    ("not supplied") and become 50/60 only when the row is first created.
    """
    entity_type = normalise_entity_type(ent_type)     # unknown / misspelt types raise
    name = clean_text(name)
    description = clean_text(description)
    alias_list = sorted({clean_text(a).strip() for a in (aliases or []) if a and a.strip()})
    # ADR 0001: identity comes from layer 0. For a CVE or ATT&CK id this is exactly
    # `Indicator.lookup_key`; it used to be a lowercased copy that no indicator could find.
    lookup_key = entity_lookup_key(entity_type, name=name, external_id=external_id)
    ent_type = entity_type.value
    search_text = " ".join(
        filter(None, [name, external_id or "", " ".join(alias_list), description[:600]])
    )
    node_id, created = upsert_node(
        session,
        kind=Kind.ENTITY,
        node_type=entity_type.value,
        lookup_key=lookup_key,
        display_name=name,
        search_text=search_text,
    )
    table = Entity.__table__
    insert_stmt = pg_insert(table)
    values: dict[str, Any] = {
        "node_id": node_id,
        "ent_type": ent_type,
        "name": name,
        "description": description,
        "aliases": alias_list,
        "external_id": external_id,
        "external_url": external_url,
        "severity": severity if severity is not None else 50,
        "confidence": confidence if confidence is not None else 60,
        "provenance": provenance,
        "is_synthetic": is_synthetic,
        "first_seen": first_seen or _now(),
        "last_seen": last_seen or _now(),
        "attributes": json_safe(attributes or {}),
    }
    update: dict[str, Any] = {
        "last_seen": func.greatest(table.c.last_seen, insert_stmt.excluded.last_seen),
        "first_seen": func.least(table.c.first_seen, insert_stmt.excluded.first_seen),
    }
    if description:
        update["description"] = description
    if alias_list:
        existing = session.scalar(
            select(table.c.aliases).where(table.c.node_id == node_id)
        )
        update["aliases"] = sorted(set(existing or []) | set(alias_list))
    if external_id is not None:
        update["external_id"] = external_id
    if external_url is not None:
        update["external_url"] = external_url
    if severity is not None:
        update["severity"] = severity
    if confidence is not None:
        update["confidence"] = confidence
    if attributes:
        update["attributes"] = table.c.attributes.op("||")(json_safe(attributes))

    session.execute(
        insert_stmt.values(**values).on_conflict_do_update(index_elements=[table.c.node_id], set_=update)
    )
    return node_id, created


def upsert_relationship(
    session: Session,
    *,
    source_node_id: int,
    target_node_id: int,
    rel_type: RelType | str,
    confidence: int = 60,
    description: str = "",
    source_id: int | None = None,
    is_inferred: bool = False,
    attributes: dict[str, Any] | None = None,
) -> bool:
    """Create or refresh an edge. Returns True when it was newly created.

    A self-edge is silently ignored rather than raising: extraction can
    legitimately produce one (a report about `evil.com` that also mentions
    `evil.com`), and that is not an error worth failing an ingest over.

    Fuzzing found four problems in the version this replaces:
      * `rel_type` was free text, so `resolves-to` / `Resolves-To` were two
        edges. It is now a `RelType` (spelling variants normalise, unknown
        values raise).
      * a later weak sighting *lowered* an edge's confidence (95 -> 20). The
        strongest evidence now stands (`GREATEST`).
      * an edge asserted by two sources recorded only the first. Every asserting
        source now lands in `relationship_sources`; `relationships.source_id`
        stays "first to assert it".
      * a stated edge could stay flagged `is_inferred`. It now stays inferred
        only while *every* assertion of it was an inference.
    """
    if source_node_id == target_node_id:
        return False
    kind = normalise_rel_type(rel_type).value
    table = Relationship.__table__
    insert_stmt = pg_insert(table)
    now = _now()
    update: dict[str, Any] = {
        "last_seen": now,
        "confidence": func.greatest(table.c.confidence, insert_stmt.excluded.confidence),
        "is_inferred": table.c.is_inferred & insert_stmt.excluded.is_inferred,
        "source_id": func.coalesce(table.c.source_id, insert_stmt.excluded.source_id),
    }
    if description:
        update["description"] = func.coalesce(func.nullif(table.c.description, ""), description)
    if attributes:
        update["attributes"] = table.c.attributes.op("||")(json_safe(attributes))
    row = session.execute(
        insert_stmt.values(
            source_node_id=source_node_id,
            target_node_id=target_node_id,
            rel_type=kind,
            confidence=confidence,
            description=clean_text(description),
            source_id=source_id,
            is_inferred=is_inferred,
            first_seen=now,
            last_seen=now,
            attributes=json_safe(attributes or {}),
        )
        .on_conflict_do_update(
            index_elements=[table.c.source_node_id, table.c.target_node_id, table.c.rel_type],
            set_=update,
        )
        .returning(table.c.id, text("(xmax = 0) AS was_created"))
    ).one()
    if source_id is not None:
        link = pg_insert(RelationshipSource.__table__)
        session.execute(
            link.values(relationship_id=row[0], source_id=source_id, first_seen=now, last_seen=now)
            .on_conflict_do_update(
                index_elements=[link.table.c.relationship_id, link.table.c.source_id],
                set_={"last_seen": now},
            )
        )
    return bool(row[1])


#: One key for "writing a source's answer into the graph". Any 64-bit constant works; this one
#: is `hashtextextended('banteay:graph-write', 0)` spelled out, so it cannot collide with the
#: per-(node, source) keys `record_observation` derives from text.
GRAPH_WRITE_LOCK = 0x42414E5445415901


def lock_graph_writes(session: Session) -> None:
    """Serialise the WRITE phase of lookups and expansions across sessions, until this
    transaction ends.

    One answer writes many nodes and edges: `facaai3.com` creates `ipv4:154.23.182.117` (the
    A record) while a lookup of `154.23.182.117` creates its own node and the domains it names.
    Two such lookups inserting the same unique keys in opposite orders deadlocked (found by two
    batch workers, real connections). Taking one transaction-level advisory lock before the
    first graph write makes the order total. It is taken AFTER the network fan-out, so what is
    serialised is milliseconds of inserts, never a slow source."""
    session.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": GRAPH_WRITE_LOCK})


def find_node(session: Session, indicator: Indicator) -> Node | None:
    """The node for an indicator, or None. (It used to select the *table* and return the
    first column, so it returned an integer id while annotated `Node | None`.)"""
    return session.scalar(select(Node).where(Node.lookup_key == indicator.lookup_key))


def node_id_for(session: Session, indicator: Indicator) -> int | None:
    row = session.execute(
        Node.__table__.select()
        .with_only_columns(Node.__table__.c.id)
        .where(Node.__table__.c.lookup_key == indicator.lookup_key)
    ).first()
    return int(row[0]) if row else None


def upsert_indicator(
    session: Session, indicator: Indicator, **kwargs: Any
) -> tuple[int, bool]:
    """Dispatch to the right upsert for any indicator.

    The single entry point ingestion uses, so no caller has to know which
    half of the graph a type belongs to.
    """
    if indicator.type is IocType.KEYWORD:
        raise ValueError("a keyword is a search term, not a graph node")
    if kind_of(indicator.type) is Kind.ENTITY:
        return upsert_entity(
            session,
            ent_type=indicator.type.value,
            name=indicator.value,
            external_id=indicator.value,
            **kwargs,
        )
    return upsert_observable(session, indicator, **kwargs)
