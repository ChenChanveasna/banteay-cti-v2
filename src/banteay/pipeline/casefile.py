"""The case file: everything the platform knows about one indicator, from the database only.

It is what the API returns and what the AI summary will be given, so it is built once,
here, from stored rows. Building it never touches the network: "serve from the database"
and "just fetched" produce the same structure, differing only in `served_from`.

Contents: the identity, the aggregate verdict with its reasons, one line per source (what
it said, when it was last checked, whether that is stale), the merged typed facts with
provenance, the graph edges (with every source that asserted each), the named entities
attributed to it, the warninglists it is on (ADR 0024), what the team's analysts said (their verdict,
notes and tags, ADR 0025 - shown beside the sources' aggregate, never mixed into it), the "last
analysis date" and the Refresh state.

"Last analysis date" is `last_analysed_at`: when we last PULLED an answer (the newest
`checked_at` among current answers) - not when the source analysed it, and not moved by a
failed refresh (docs/adr/0005 addendum).
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import secret, settings
from ..db.jsonsafe import json_safe
from ..indicators import EntityType, Indicator, IocType, Kind, detect
from ..indicators.normalise import url_host
from ..repository import source_map
from ..repository.annotations import annotations_for
from ..repository.facts import get_facts
from ..repository.graph import node_id_for
from ..repository.observations import answered_observations, last_analysed_at
from ..repository.reads import (
    edges_of,
    last_asked,
    latest_lookup_job,
    observable_row,
    report_count,
    report_publishers,
    reports_for_node,
)
from .aggregate import CONTEXT_ONLY, Aggregate, Opinion, aggregate, benign_context_from
from .hunt import hunts_for_node
from .registry import default_adapters
from .warninglists import is_counterweight, listings

UTC = dt.UTC
_ENTITY_TYPES = frozenset(t.value for t in EntityType)


@dataclass(frozen=True, slots=True)
class RefreshState:
    """Whether the Refresh button may be pressed, decided by the SERVER.

    `sources`: the ones a Refresh would ask. `cooling`: those still in their cooldown, with the seconds
    left. A Refresh skips them and asks the rest; it is refused only when every one is cooling (ADR 0039)."""

    available: bool
    retry_after_seconds: int
    cooldown_seconds: int
    last_attempt_at: dt.datetime | None
    cooling: dict[str, int] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"available": self.available, "retry_after_seconds": self.retry_after_seconds,
                "cooldown_seconds": self.cooldown_seconds, "cooling": self.cooling, "sources": self.sources,
                "last_attempt_at": self.last_attempt_at.isoformat() if self.last_attempt_at else None}


def refresh_state(session: Session, lookup_key: str, *, sources: Collection[str], now: dt.datetime | None = None,
                  cooldown_seconds: int | None = None) -> RefreshState:
    """Each source cools down on its own, from the last time it was really sent a request for this
    indicator. `sources` are the ones a Refresh would ask; it is available while one of them is not
    cooling, and always when there are none (an ATT&CK id, an internal address: nothing to cool)."""
    now = now or dt.datetime.now(UTC)
    cooldown = settings.refresh_cooldown_seconds if cooldown_seconds is None else cooldown_seconds
    asked = last_asked(session, lookup_key)
    cooling = {}
    for slug in sources:
        wait = int((asked[slug] + dt.timedelta(seconds=cooldown) - now).total_seconds()) if slug in asked else 0
        if cooldown > 0 and wait > 0:
            cooling[slug] = wait
    available = not sources or any(slug not in cooling for slug in sources)
    last = max((asked[s] for s in sources if s in asked), default=None)
    return RefreshState(available, 0 if available else min(cooling.values()), cooldown, last, cooling, list(sources))


def refresh_sources(session: Session, indicator: Indicator, *, adapters: Sequence[Any] | None = None,
                    key_for: Callable[[str], str] = secret) -> list[str]:
    """The sources a Refresh of `indicator` would send a request to, before cooldown and quota: the ones
    that cover it, are switched on, and would not answer on their own (no key, internal value)."""
    enabled = {slug: row.is_enabled for slug, row in source_map(session).items()}
    if indicator.type is IocType.CVE:
        return ["nvd"] if enabled.get("nvd", True) else []
    if indicator.kind is Kind.ENTITY or indicator.type is IocType.KEYWORD:
        return []
    return [a.spec.slug for a in (adapters if adapters is not None else default_adapters())
            if a.supports(indicator) and enabled.get(a.spec.slug, True)
            and a.will_request(indicator, api_key=key_for(a.spec.api_key_env) if a.spec.api_key_env else None)]


def sample_details(evidence: dict[str, Any]) -> dict[str, Any]:
    """MalwareBazaar's stored evidence as the lookup page's "Sample details" shows it: each vendor's own
    verdict and family, tags, ClamAV, origin (its summary sentence names at most six vendors and none of
    their families; the YARA rules are already a fact).

    Re-checked on the way out, not only in the adapter: a vendor link is rendered as a link, so only a web
    address is kept (never `javascript:` or `data:`), and every field has the type the page expects, so an
    older or misshapen row cannot break the page."""
    def text(v: Any) -> str | None:
        return v[:120] if isinstance(v, str) and v else None

    def texts(v: Any) -> list[str]:
        return [t[:128] for t in v if isinstance(t, str)][:30] if isinstance(v, list) else []

    def link(v: Any) -> str | None:
        return text(v) if isinstance(v, str) and v.lower().startswith(("https://", "http://")) else None

    vendors = evidence.get("vendors") if isinstance(evidence.get("vendors"), dict) else {}
    return {
        **{k: text(evidence.get(k)) for k in ("signature", "origin_country", "delivery_method", "reporter", "imphash", "tlsh")},
        "tags": texts(evidence.get("tags")), "clamav": texts(evidence.get("clamav")),
        "vendors": {str(name)[:40]: {"verdict": text(v.get("verdict")), "family": text(v.get("family")), "link": link(v.get("link"))}
                    for name, v in list(vendors.items())[:16] if isinstance(v, dict)},
    }


@dataclass(slots=True)
class CaseFile:
    indicator: dict[str, Any]
    node_id: int
    served_from: str                     # "database" | "live"
    aggregate: Aggregate
    sources: list[dict[str, Any]]
    facts: dict[str, Any] | None
    edges: list[dict[str, Any]]
    entities: list[dict[str, Any]]
    reports: list[dict[str, Any]]
    report_count: int
    last_analysed_at: dt.datetime | None
    data_age_seconds: int | None
    stale: bool
    refresh: RefreshState
    last_job: dict[str, Any] | None
    generated_at: dt.datetime = field(default_factory=lambda: dt.datetime.now(UTC))
    #: For an entity node (ATT&CK object, CVE, actor): its name, aliases, description, attributes.
    entity: dict[str, Any] | None = None
    #: For a URL: its host's stored verdict, shown beside the URL's own (never counted in it).
    host: dict[str, Any] | None = None
    #: Warninglist matches (MISP, local): known infrastructure, scanners, hosting context.
    warninglists: list[dict[str, Any]] = field(default_factory=list)
    #: The team's own word: current analyst `verdict` (or None), its `history`, `notes`, `tags`.
    analyst: dict[str, Any] = field(default_factory=dict)
    #: Retro-hunts that found this indicator in one of our own logs (ADR 0033), newest first.
    hunts: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        """A JSON-safe dict (datetimes -> ISO strings): what an API would return."""
        return json_safe({
            "indicator": self.indicator, "node_id": self.node_id, "served_from": self.served_from,
            "aggregate": self.aggregate.as_dict(), "sources": self.sources, "facts": self.facts,
            "edges": self.edges, "entities": self.entities, "reports": self.reports,
            "report_count": self.report_count,
            "last_analysed_at": self.last_analysed_at, "data_age_seconds": self.data_age_seconds,
            "stale": self.stale, "refresh": self.refresh.as_dict(), "last_job": self.last_job,
            "generated_at": self.generated_at, "entity": self.entity, "host": self.host,
            "warninglists": self.warninglists, "analyst": self.analyst, "hunts": self.hunts,
        })


def _opinions(session: Session, node_id: int, by_id: dict[int, Any],
              now: dt.datetime) -> tuple[list[Opinion], list[dict[str, Any]]]:
    """Each source's current answer for a node: as an `Opinion` for the aggregate, and as a line."""
    answers = sorted(answered_observations(session, node_id=node_id), key=lambda o: by_id[o.source_id].slug)
    lines: list[dict[str, Any]] = []
    opinions: list[Opinion] = []
    for obs in answers:
        src = by_id[obs.source_id]
        opinions.append(Opinion(
            source=src.slug, name=src.name, grade=src.reliability_grade, weight=float(src.weight),
            status=obs.status, verdict=obs.verdict, score=obs.score, summary=obs.summary,
            benign_context=benign_context_from(src.slug, obs.evidence), checked_at=obs.checked_at))
        lines.append({
            "source": src.slug, "name": src.name, "grade": src.reliability_grade, "status": obs.status,
            "verdict": obs.verdict, "score": obs.score, "summary": obs.summary,
            "checked_at": obs.checked_at, "fetched_at": obs.fetched_at, "expires_at": obs.expires_at,
            "stale": obs.expires_at < now, "evidence_url": obs.evidence_url,
            # switched off by an admin: this stored answer stays, but the source is no longer asked
            "enabled": src.is_enabled,
            # describes the indicator but never judges it (ADR 0032): shown, never in the aggregate
            "context_only": src.slug in CONTEXT_ONLY,
        })
        if src.slug == "malwarebazaar" and obs.status == "ok":
            lines[-1]["sample"] = sample_details(obs.evidence or {})
    return opinions, lines


def _host_context(session: Session, indicator: Indicator, by_id: dict[int, Any],
                  now: dt.datetime) -> dict[str, Any] | None:
    """For a URL: what is already stored about its host, from the database only.

    A new URL on a known-malicious domain is otherwise shown as a bare "unknown". The host's verdict
    is shown BESIDE the URL's, never counted in it: a malicious host can serve clean pages (a
    compromised popular site), and a clean host can serve a phishing path."""
    if indicator.type is not IocType.URL:
        return None
    host = url_host(indicator.value)
    host_ind = detect(host) if host else None
    host_id = node_id_for(session, host_ind) if host_ind is not None else None
    if host_ind is None or host_id is None:
        return None
    opinions, _ = _opinions(session, host_id, by_id, now)
    if not opinions:
        return None
    agg = aggregate(opinions, report_publishers(session, host_id), now=now, ioc_type=host_ind.type.value)
    return {"value": host_ind.value, "type": host_ind.type.value, "lookup_key": host_ind.lookup_key,
            "verdict": agg.verdict, "score": agg.score, "confidence": agg.confidence}


def build_casefile(
    session: Session, indicator: Indicator, *, served_from: str = "database",
    now: dt.datetime | None = None, cooldown_seconds: int | None = None, max_edges: int = 100,
    adapters: Sequence[Any] | None = None, key_for: Callable[[str], str] = secret,
) -> CaseFile | None:
    """The case file for `indicator`, or None if the platform has never seen it. `adapters` and `key_for`
    only decide which sources a Refresh would ask (the Refresh state); the lookup passes its own."""
    now = now or dt.datetime.now(UTC)
    node_id = node_id_for(session, indicator)
    if node_id is None:
        return None

    by_id = {s.id: s for s in source_map(session).values()}
    opinions, lines = _opinions(session, node_id, by_id, now)

    latest = last_analysed_at(session, node_id=node_id)
    edges = edges_of(session, node_id, limit=max_edges)
    entities = [
        {"type": e["other_type"], "name": e["other_name"], "node_id": e["other_id"], "rel_type": e["rel_type"],
         "confidence": e["confidence"], "sources": list(e["sources"]), "attributes": e["attributes"]}
        for e in edges if e["other_type"] in _ENTITY_TYPES
    ]
    observable = observable_row(session, node_id)
    entity_row = session.execute(text(
        "SELECT ent_type, name, aliases, description, external_id, external_url, attributes "
        "FROM entities WHERE node_id = :n"), {"n": node_id}).mappings().first()
    job = latest_lookup_job(session, indicator.lookup_key)
    listed = listings(indicator)
    return CaseFile(
        indicator={"raw": indicator.raw, "type": indicator.type.value, "value": indicator.value,
                   "display": indicator.display or indicator.value, "lookup_key": indicator.lookup_key,
                   "sendable": indicator.is_sendable, "block_reason": indicator.outbound_block_reason,
                   "notes": list(indicator.notes), "first_seen": (observable or {}).get("first_seen"),
                   "tlp": (observable or {}).get("tlp")},   # None for an entity (ADR 0031)
        node_id=node_id, served_from=served_from,
        aggregate=aggregate(opinions, report_publishers(session, node_id), [x for x in listed if is_counterweight(x)],
                            now=now, ioc_type=indicator.type.value),
        sources=lines, warninglists=listed, analyst=annotations_for(session, node_id),
        hunts=hunts_for_node(session, node_id),
        facts=get_facts(session, node_id=node_id, ioc_type=indicator.type.value), edges=edges, entities=entities,
        reports=reports_for_node(session, node_id, limit=10), report_count=report_count(session, node_id),
        last_analysed_at=latest,
        entity=None if entity_row is None else {**dict(entity_row), "aliases": list(entity_row["aliases"] or [])},
        # Clamped: `now` is captured when a lookup STARTS and observations are stamped a moment
        # later, so a just-fetched answer would otherwise read as -2 seconds old.
        data_age_seconds=max(0, int((now - latest).total_seconds())) if latest else None,
        stale=any(line["stale"] for line in lines),
        refresh=refresh_state(session, indicator.lookup_key, now=now, cooldown_seconds=cooldown_seconds,
                              sources=refresh_sources(session, indicator, adapters=adapters, key_for=key_for)),
        last_job=None if job is None else {
            "id": job["id"], "status": job["status"], "started_at": job["started_at"],
            "duration_ms": job["duration_ms"], "errors": job["errors_count"],
            "events": [{"level": e.get("level"), "source": e.get("source"), "message": e.get("message"),
                        # the answer's status: `no_key` answers are never stored as observations,
                        # so this is the only record that a source was not asked (and why)
                        "status": (e.get("detail") or {}).get("status")}
                       for e in (job["events"] or [])][-30:]},
        generated_at=now,
        host=_host_context(session, indicator, by_id, now),
    )
