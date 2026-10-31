"""Load the ATT&CK reference data into the graph, and resolve ATT&CK ids against it.

`seed_attack()` writes the shipped extract (sources/attack.py) through the ordinary repository
functions, so ATT&CK objects are plain catalogue entities with the same identity rules as a CVE
(ADR 0012): `T1059` from the seed, from a VirusTotal sandbox and from a report are one node.

  tactic     -> entity `attack_tactic`     attributes: shortname
  technique  -> entity `attack_technique`  attributes: tactics (shortnames), platforms, parent;
                                           aliases: every REVOKED id that now means this one
  group      -> entity `attack_group`      aliases: the names MITRE lists (APT29: Cozy Bear, ...)
  software   -> entity `attack_software`   attributes: software_kind (malware | tool)
  T1059.001 --subtechnique-of--> T1059     confidence 100
  G0016 --uses--> T1059 / S0154            confidence 90, as MITRE documents it
  deprecated (T1064 Scripting)             attributes: deprecated=true; no edges, no replacement.
                                           Named so a sandbox citing it is not a stub; kept out of
                                           the matrix, the counts and every name match.

Idempotent: a second run of the same version changes nothing and creates nothing. A later version
updates names/descriptions in place and adds what is new; an object MITRE dropped is not deleted
(edges and reports may point at it) - it keeps its old `attack_version`, which the result counts.

Revoked ids. ATT&CK renumbers: `T1562` is now `T1685`. `resolve_attack_id()` maps an old id to the
current one using the aliases above, so a report or sandbox that still says `T1562` lands on the
current technique instead of creating an empty stub (`writer.upsert_target` uses it).
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import settings
from ..indicators import EntityType, Indicator, IocType, RelType, detect, name_match_key
from ..repository import (
    finish_job,
    log_event,
    start_job,
    upsert_entity,
    upsert_relationship,
    upsert_relationships,
)
from ..repository.graph import lock_graph_writes
from ..sources.attack import SPEC, AttackCatalogue, parse_catalogue
from .feeds import ensure_source

UTC = dt.UTC
_ENT_TYPE = {"tactic": EntityType.ATTACK_TACTIC, "technique": EntityType.ATTACK_TECHNIQUE,
             "group": EntityType.ATTACK_GROUP, "software": EntityType.ATTACK_SOFTWARE}
_ATTACK_TYPES = frozenset({IocType.ATTACK_TECHNIQUE, IocType.ATTACK_TACTIC, IocType.ATTACK_GROUP,
                           IocType.ATTACK_SOFTWARE})
MAX_FILE_BYTES = 20 * 1024 * 1024


class AttackFileError(ValueError):
    """The extract could not be read (missing, not gzip/JSON, too big, or holds nothing usable)."""


@dataclass(slots=True)
class AttackSeedResult:
    job_id: int
    version: str | None
    counts: dict[str, int] = field(default_factory=dict)        # objects written, per kind
    created: dict[str, int] = field(default_factory=dict)       # of which new nodes
    edges_created: int = 0
    edges_total: int = 0
    not_in_this_version: int = 0
    named_links: int = 0                                        # source-named actors/malware linked to ATT&CK
    skipped: dict[str, int] = field(default_factory=dict)


def load_attack_file(path: str | Path | None = None) -> AttackCatalogue:
    """Read and parse an extract (gzip or plain JSON)."""
    path = Path(path or settings.attack_file)
    try:
        raw = path.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise AttackFileError(f"{path} is {len(raw):,} bytes; the limit is {MAX_FILE_BYTES:,}")
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        data = json.loads(raw)
    except AttackFileError:
        raise
    except (OSError, EOFError, ValueError) as exc:   # JSONDecodeError and gzip errors are ValueError/OSError
        raise AttackFileError(f"cannot read the ATT&CK extract {path}: {type(exc).__name__}: {exc}") from None
    catalogue = parse_catalogue(data)
    if not catalogue.of_kind("technique"):
        raise AttackFileError(f"{path} holds no usable ATT&CK techniques")
    return catalogue


def seed_attack(session: Session, catalogue: AttackCatalogue, *, now: dt.datetime | None = None) -> AttackSeedResult:
    """Write the catalogue into the graph. The caller owns the transaction (commit after)."""
    now = now or dt.datetime.now(UTC)
    source = ensure_source(session, SPEC)
    job = start_job(session, kind="feed", trigger="manual", source_id=source.id,
                    parameters={"source": SPEC.slug, "attack_version": catalogue.version}, started_at=now)
    lock_graph_writes(session)
    result = AttackSeedResult(job.id, catalogue.version, skipped=dict(catalogue.skipped))

    old_ids: dict[str, list[str]] = {}
    for old, new in catalogue.revoked_map.items():
        old_ids.setdefault(new, []).append(old)

    node_of: dict[str, int] = {}
    # `deprecated` is written both ways: attributes merge on update, so an object MITRE brings
    # back must lose the flag it got in an earlier version
    for obj, deprecated in [*((o, False) for o in catalogue.objects), *((o, True) for o in catalogue.deprecated)]:
        node_id, created = upsert_entity(
            session, ent_type=_ENT_TYPE[obj.kind], name=obj.name, external_id=obj.external_id,
            description=obj.description, external_url=obj.url, confidence=100,
            aliases=[*obj.aliases, *old_ids.get(obj.external_id, [])],
            attributes={**obj.attributes, "attack_version": catalogue.version, "deprecated": deprecated,
                        **({"revoked_ids": sorted(old_ids[obj.external_id])} if obj.external_id in old_ids else {})},
            first_seen=now, last_seen=now)
        node_of[obj.external_id] = node_id
        kind = f"deprecated {obj.kind}" if deprecated else obj.kind
        result.counts[kind] = result.counts.get(kind, 0) + 1
        result.created[kind] = result.created.get(kind, 0) + int(created)

    edges: list[tuple[str, str, RelType, int]] = [
        (o.external_id, o.attributes["parent"], RelType.SUBTECHNIQUE_OF, 100)
        for o in catalogue.of_kind("technique") if o.attributes.get("parent")]
    edges += [(s, t, RelType.USES, 90) for s, t in catalogue.uses]
    result.edges_created = upsert_relationships(
        session, [{"source_node_id": node_of[s], "target_node_id": node_of[t], "rel_type": rel, "confidence": confidence}
                  for s, t, rel, confidence in edges],
        source_id=source.id, description="Documented in MITRE ATT&CK.")
    result.edges_total = len(edges)

    result.named_links = link_named_entities(session)
    result.not_in_this_version = int(session.execute(text(
        "SELECT count(*) FROM entities WHERE ent_type LIKE 'attack\\_%' AND attributes ? 'attack_version' "
        "AND attributes ->> 'attack_version' IS DISTINCT FROM :v"), {"v": catalogue.version}).scalar() or 0)
    job.items_fetched = len(catalogue.objects)
    job.nodes_created = sum(result.created.values())
    job.relationships_created = result.edges_created
    log_event(session, job, level="info", source=SPEC.slug, message=(
        f"ATT&CK {catalogue.version}: " + ", ".join(f"{n} {k}" for k, n in sorted(result.counts.items()))
        + f"; {result.edges_created} of {result.edges_total} edges new"),
        detail={"counts": result.counts, "created": result.created, "skipped": catalogue.skipped,
                "not_in_this_version": result.not_in_this_version})
    if catalogue.skipped:
        log_event(session, job, level="warning", source=SPEC.slug,
                  message=f"skipped malformed entries: {catalogue.skipped}")
    finish_job(session, job)
    return result


#: Which ATT&CK kind a source's named entity may be linked to.
_LINKABLE = {"threat_actor": "attack_group", "malware_family": "attack_software"}
_MATCH = text(
    """
    SELECT e.node_id FROM entities e
    WHERE e.ent_type = :target AND e.attributes ? 'attack_version' AND NOT e.attributes @> '{"deprecated": true}'
      AND (regexp_replace(lower(e.name), '[^a-z0-9]', '', 'g') = :key
           OR EXISTS (SELECT 1 FROM unnest(e.aliases) a WHERE regexp_replace(lower(a), '[^a-z0-9]', '', 'g') = :key))
    LIMIT 2
    """
)


def link_to_attack(session: Session, node_id: int, ent_type: str, name: str) -> int | None:
    """Link a source's actor / malware name (OTX's `APT28`, `Gh0stRAT`) to the ATT&CK group /
    software it names: `named --alias-of--> G0007`. Returns the ATT&CK node, or None.

    Two nodes, one edge - never a merge: they have different identities, and the link is an
    inference (`is_inferred`, confidence 80), so it must stay visible and removable. Linked only
    on an exact `name_match_key` match with EXACTLY ONE ATT&CK object; an ambiguous name is left
    unlinked rather than guessed."""
    target = _LINKABLE.get(ent_type)
    key = name_match_key(name)
    if target is None or not key:
        return None
    rows = session.execute(_MATCH, {"target": target, "key": key}).scalars().all()
    if len(rows) != 1 or rows[0] == node_id:
        return None
    upsert_relationship(session, source_node_id=node_id, target_node_id=rows[0], rel_type=RelType.ALIAS_OF,
                        confidence=80, is_inferred=True,
                        description="Same name as the ATT&CK object (exact match, case and punctuation ignored).")
    return int(rows[0])


def link_named_entities(session: Session) -> int:
    """Link every stored actor / malware name to ATT&CK (run after a seed: names that arrived before
    the reference data). Returns how many links exist afterwards."""
    for node_id, ent_type, name in session.execute(text(
            "SELECT node_id, ent_type, name FROM entities WHERE ent_type IN ('threat_actor', 'malware_family')")).all():
        link_to_attack(session, node_id, ent_type, name)
    return int(session.execute(text("SELECT count(*) FROM relationships WHERE rel_type = 'alias-of'")).scalar() or 0)


def resolve_attack_id(session: Session, indicator: Indicator) -> tuple[Indicator, str | None]:
    """An ATT&CK id -> the current one. `(indicator, None)` when it is current or unknown;
    `(replacement, note)` when the loaded reference data says it was revoked (T1562 -> T1685)."""
    if indicator.type not in _ATTACK_TYPES:
        return indicator, None
    row = session.execute(text(
        "SELECT e.external_id FROM entities e WHERE e.ent_type = :t AND :id = ANY(e.aliases) "
        "AND e.external_id IS NOT NULL AND e.external_id <> :id ORDER BY e.node_id LIMIT 1"),
        {"t": indicator.type.value, "id": indicator.value}).scalar()
    if row is None:
        return indicator, None
    exists = session.execute(text("SELECT 1 FROM entities WHERE ent_type = :t AND external_id = :id"),
                             {"t": indicator.type.value, "id": indicator.value}).first()
    if exists:            # still a current object of its own: never redirect it
        return indicator, None
    replacement = detect(row)
    return replacement, f"{indicator.value} was revoked in ATT&CK; it is now {replacement.value}."


def attack_status(session: Session) -> dict[str, Any]:
    """What reference data is loaded: counts per kind and the version(s) present."""
    rows = session.execute(text(
        "SELECT ent_type, attributes ->> 'attack_version' AS v, count(*) AS n FROM entities "
        "WHERE ent_type LIKE 'attack\\_%' GROUP BY 1, 2 ORDER BY 1, 2")).all()
    counts: dict[str, int] = {}
    versions: dict[str, int] = {}
    stubs = 0
    for ent_type, version, n in rows:
        counts[ent_type] = counts.get(ent_type, 0) + n
        if version:
            versions[version] = versions.get(version, 0) + n
        else:
            stubs += n
    return {"counts": counts, "versions": versions, "not_in_reference_data": stubs}
