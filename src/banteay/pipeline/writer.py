"""Persisting what the sources returned.

Runs on the CALLING thread, after the fan-out has joined (ADR 0002): adapters returned
plain data, and this is the only place that turns it into rows. Everything goes through the
repository, so identity (ADR 0001), append-only history (ADR 0005), fact merging with
provenance, and edge attribution (ADR 0009) all apply unchanged.

For each source answer, in order:
  1. record the observation - a non-answer never displaces a good answer (ADR 0005);
  2. merge the typed facts into the fact table, attributed to the source;
  3. write the edges the source asserted (creating the target nodes it named);
  4. write the named entities it attributed to the indicator;
  5. log one structured event, so a failure is visible even when it stored nothing.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..db.models import Job, Source
from ..indicators import EntityType, Indicator, Kind, detect, kind_of
from ..repository import (
    log_event,
    merge_facts,
    record_observation,
    upsert_entity,
    upsert_observable,
    upsert_relationship,
)
from ..repository.graph import upsert_indicator
from ..validation.contracts import EntityMention, Observation, Relation
from .attack import link_to_attack, resolve_attack_id
from .quota import note_reported_remaining

#: How each status is logged. Only `error` counts towards `jobs.errors_count`.
_LEVEL = {"ok": "info", "not_found": "info", "unsupported": "info", "no_key": "info",
          "rate_limited": "warning", "error": "error"}


@dataclass(slots=True)
class WriteStats:
    answers: int = 0
    failures: int = 0
    nodes_created: int = 0
    relationships_created: int = 0
    entities_created: int = 0

    def add_node(self, created: bool) -> None:
        self.nodes_created += int(created)


def upsert_target(session: Session, target: Indicator, stats: WriteStats) -> int:
    """The node a relation names. Provenance `vendor-report`, verdict left `unknown`: a file
    VirusTotal lists as communicating with a domain has not been *analysed* by us, and must
    never render as cleared."""
    if kind_of(target.type) is Kind.ENTITY:
        # A sandbox or pulse may still use a revoked ATT&CK id (T1562): land on the current object
        # (T1685) instead of creating an empty stub beside it.
        target, _ = resolve_attack_id(session, target)
        node_id, created = upsert_indicator(session, target, provenance="vendor-report")
    else:
        node_id, created = upsert_observable(session, target, provenance="vendor-report")
    stats.add_node(created)
    return node_id


def write_relations(session: Session, subject_node: int, source: Source, relations: list[Relation],
                    stats: WriteStats) -> None:
    for relation in relations:
        target = detect(relation.target_value)   # identity is layer 0's decision, not the adapter's
        target_node = upsert_target(session, target, stats)
        if relation.target_facts:
            merge_facts(session, node_id=target_node, ioc_type=target.type.value, source=source,
                        facts=relation.target_facts)
        a, b = (subject_node, target_node) if relation.direction == "out" else (target_node, subject_node)
        created = upsert_relationship(
            session, source_node_id=a, target_node_id=b, rel_type=relation.rel_type,
            confidence=relation.confidence, source_id=source.id, attributes=relation.attributes)
        stats.relationships_created += int(created)


def write_entities(session: Session, subject_node: int, source: Source, mentions: list[EntityMention],
                   stats: WriteStats) -> None:
    for mention in mentions:
        entity_node, created = upsert_entity(
            session, ent_type=EntityType(mention.kind.value), name=mention.name,
            confidence=mention.confidence, provenance="vendor-report")
        stats.entities_created += int(created)
        stats.add_node(created)
        link_to_attack(session, entity_node, mention.kind.value, mention.name)
        made = upsert_relationship(
            session, source_node_id=subject_node, target_node_id=entity_node, rel_type=mention.rel_type,
            confidence=mention.confidence, source_id=source.id, attributes=mention.attributes)
        stats.relationships_created += int(made)


def persist_answer(session: Session, job: Job, indicator: Indicator, node_id: int, source: Source,
                   observation: Observation, stats: WriteStats) -> None:
    """Write one source's observation and everything it carried."""
    row = record_observation(
        session, node_id=node_id, source=source, status=observation.status, verdict=observation.verdict,
        score=observation.score, summary=observation.summary, evidence=observation.evidence,
        raw=observation.raw, evidence_url=observation.evidence_url, job_id=job.id,
        is_live=observation.is_live, latency_ms=observation.latency_ms, http_status=observation.http_status)

    if observation.status == "ok":
        stats.answers += 1
        if observation.facts:
            merge_facts(session, node_id=node_id, ioc_type=indicator.type.value, source=source,
                        facts=observation.facts)
        write_relations(session, node_id, source, list(observation.relations), stats)
        write_entities(session, node_id, source, list(observation.entities), stats)
        if observation.tlp != "clear":   # a restricted answer restricts the indicator; never lowered (ADR 0031)
            upsert_observable(session, indicator, tlp=observation.tlp)
        rate = (observation.evidence.get("volatile") or {}).get("rate_limit") or {}
        # A provider that reports its own remaining quota (AbuseIPDB) raises our local count.
        with contextlib.suppress(KeyError, TypeError, ValueError):
            note_reported_remaining(session, source, limit=int(rate["limit"]), remaining=int(rate["remaining"]))
    elif observation.status == "not_found":
        stats.answers += 1
    else:
        stats.failures += 1

    kept = " (last good answer kept)" if row is not None and row.status in ("ok", "not_found") \
        and observation.status not in ("ok", "not_found") else ""
    log_event(session, job, level=_LEVEL.get(observation.status, "info"), source=source.slug,
              message=f"{source.name}: {observation.status} - {observation.summary[:300]}{kept}",
              detail={"status": observation.status, "http_status": observation.http_status,
                      "latency_ms": observation.latency_ms, "live": observation.is_live})
