"""Feed runs: collect from a bulk source, persist what it says, and keep it honest.

`run_feed` is the feed counterpart of `lookup`: one job (`kind='feed'`), lazily-paged collection
with a quota reservation BEFORE each request, and every write on the calling thread. Adapters
return plain data (ADR 0002); this is the only place it becomes rows.

Two kinds of item, two writers:

* **vulnerability** (CISA KEV, NVD) -> an entity node (`cve`), its typed `cve_facts` merged across
  sources with provenance, and a sighting. The entity's name, description and severity are then
  DERIVED from the merged facts, so the result does not depend on whether KEV or NVD ran last.
  A source that only SCORES CVEs (EPSS, `config["scores_known_cves"]`) is handed the CVEs already
  in the graph and writes facts onto those nodes only: no new node, no sighting, no severity change.
* **report** (RSS) -> `intel_reports`, plus a node for every indicator found in its text, linked
  through `report_nodes`. That link is what lets a case file (and later the AI summary) retrieve
  "reports mentioning this indicator" by an exact join. An UNCHANGED report is left untouched and
  not re-extracted, so re-running a feed rewrites nothing.
"""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..config import secret
from ..db.models import Node, Source
from ..indicators import EntityType, IocType, Kind, detect, extract_iocs, kind_of
from ..repository import (
    finish_job,
    link_report_node,
    log_event,
    merge_facts,
    record_fetch,
    record_sighting,
    start_job,
    upsert_entity,
    upsert_observable,
    upsert_report,
)
from ..repository.facts import get_facts
from ..repository.graph import lock_graph_writes, node_id_for, upsert_indicator
from ..sources import FeedAdapter, SourceSpec
from ..sources.catalogue import register_sources
from ..validation.contracts import FeedBatch, FeedItem
from .quota import reserve
from .ransomware import link_posting

UTC = dt.UTC
KeyFor = Callable[[str], str]
#: A report can mention hundreds of values. Extraction lists URLs first, so one cap of 100 for the
#: whole report kept a Talos post's 70 URLs and lost most of its 63 SHA-256s (2026-10-20); Patch
#: Tuesday posts name ~190 CVEs. Each type gets its own cap; the overall one still stops one bad
#: feed item from creating thousands of nodes.
MAX_INDICATORS_PER_TYPE = 250
MAX_INDICATORS_PER_REPORT = 1000


@dataclass(slots=True)
class FeedStats:
    requests: int = 0
    items: int = 0
    vulnerabilities: int = 0
    reports_created: int = 0
    reports_changed: int = 0
    reports_unchanged: int = 0
    nodes_created: int = 0
    report_links: int = 0
    report_links_removed: int = 0
    errors: int = 0
    warnings: int = 0
    messages: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class FeedRunResult:
    status: str                      # completed | completed_with_errors | failed | unsupported
    job_id: int | None
    source: str
    stats: FeedStats

    @property
    def ok(self) -> bool:
        return self.status == "completed"


def ensure_source(session: Session, spec: SourceSpec) -> Source:
    """The `sources` row for `spec`, registered in an AUTONOMOUS transaction if missing (the same
    reason as `ensure_sources`: quota reservations open their own transaction and must see it)."""
    from ..repository import source_by_slug

    have = source_by_slug(session, spec.slug)
    if have is not None:
        if any(have.config.get(k) != v for k, v in spec.config.items()):
            # The row was registered by an older build: the code's settings win (as in
            # register_sources, whose `config || spec.config` keeps hand-added keys).
            have.config = {**have.config, **spec.config}
        return have
    with Session(bind=session.get_bind(), expire_on_commit=False) as own:
        register_sources(own, (spec,))
        own.commit()
    found = source_by_slug(session, spec.slug)
    assert found is not None
    return found


# ------------------------------------------------------------------ severity
def cve_severity(facts: dict[str, Any] | None) -> int:
    """A 0-100 severity for a CVE entity, from its merged facts.

    CVSS v3.1 base score x 10 (v2 if there is no v3.1); 50 when there is no score at all. A
    vulnerability in CISA's KEV catalogue is being exploited, whatever its score says, so it
    floors at 80, and one known to be used by ransomware campaigns at 90."""
    f = facts or {}
    score = f.get("cvss_v31_score") if f.get("cvss_v31_score") is not None else f.get("cvss_v2_score")
    severity = round(float(score) * 10) if score is not None else 50
    if f.get("in_kev"):
        severity = max(severity, 80)
    if f.get("kev_ransomware_use") == "Known":
        severity = max(severity, 90)
    return max(0, min(100, severity))


# -------------------------------------------------------------- item writers
def write_vulnerability(session: Session, source: Source, item: FeedItem, stats: FeedStats) -> int:
    """One CVE, from KEV or NVD. Returns its node id."""
    cve_id = str(item.payload["cve_id"])
    facts = dict(item.payload.get("facts") or {})
    title = item.title.strip()
    named = title if title and title.upper() != cve_id.upper() else None
    node_id, created = upsert_entity(session, ent_type=EntityType.CVE, name=named or cve_id, external_id=cve_id,
                                     external_url=item.url, provenance="public-advisory",
                                     first_seen=item.published_at)
    stats.nodes_created += int(created)
    merge_facts(session, node_id=node_id, ioc_type="cve", source=source, facts=facts)

    # Derive the entity's presentation from the MERGED facts, not from this source alone: KEV's short
    # description must not overwrite NVD's full one (or the reverse) just because it ran last.
    merged = get_facts(session, node_id=node_id, ioc_type="cve") or {}
    existing_name = session.scalar(select(Node.display_name).where(Node.id == node_id))
    keep_name = named or (existing_name if existing_name and existing_name.upper() != cve_id.upper() else cve_id)
    upsert_entity(
        session, ent_type=EntityType.CVE, name=keep_name, external_id=cve_id, external_url=item.url,
        description=merged.get("description") or item.summary, severity=cve_severity(merged),
        provenance="public-advisory",
        attributes={"kev": bool(merged.get("in_kev")), "cvss_v31": merged.get("cvss_v31_score")})
    record_sighting(session, node_id=node_id, source_id=source.id, reference_url=item.url)
    stats.vulnerabilities += 1
    return node_id


def write_report(session: Session, source: Source, job_id: int | None, item: FeedItem, stats: FeedStats,
                 *, extract: bool = True, reextract: bool = False) -> int:
    """One report and the indicators it mentions. Returns the report id.

    A changed report (or any report, with `reextract`) is extracted again and its links REPLACED, so
    a fix to extraction also removes what the old code linked wrongly."""
    report_id, created, changed = upsert_report(
        session, url=item.url, title=item.title, source_id=source.id, job_id=job_id,
        publisher=str(item.payload.get("publisher") or ""), published_at=item.published_at,
        summary=item.summary, excerpt=item.body,
        attributes={"guid": item.payload.get("guid"), "categories": item.payload.get("categories", [])})
    if created:
        stats.reports_created += 1
    elif changed:
        stats.reports_changed += 1
    else:
        stats.reports_unchanged += 1
        if not reextract:
            return report_id                   # nothing changed: nothing to re-extract
    if not extract:
        return report_id

    from .attack import resolve_attack_id  # attack.py imports this module

    text_ = "\n".join(part for part in (item.title, item.summary, item.body) if part)
    # The publisher's own site is navigation, not intelligence; a leak-site tracker names victims,
    # which are linked as such (role 'victim', no sighting: the source did not see an indicator).
    own_hosts = frozenset(str(h) for h in source.config.get("own_hosts") or ())
    victims = bool(source.config.get("names_victims"))
    seen: set[int] = set()
    per_type: Counter[IocType] = Counter()
    for indicator in extract_iocs(text_, own_hosts=own_hosts):
        if kind_of(indicator.type) is Kind.OBSERVABLE and not indicator.is_sendable:
            continue                           # an internal name in a public report is noise, not intelligence
        per_type[indicator.type] += 1
        if per_type[indicator.type] > MAX_INDICATORS_PER_TYPE or len(seen) >= MAX_INDICATORS_PER_REPORT:
            continue
        if kind_of(indicator.type) is Kind.ENTITY:
            # a post citing a revoked ATT&CK id (T1656, now T1684.001) links the current object,
            # not a nameless stub that `make check` then warns about
            indicator, _ = resolve_attack_id(session, indicator)
            node_id, made = upsert_indicator(session, indicator, provenance="open-feed")
        else:
            node_id, made = upsert_observable(session, indicator, provenance="open-feed")
        stats.nodes_created += int(made)
        if node_id in seen:
            continue
        seen.add(node_id)
        if victims:
            stats.report_links += int(link_report_node(session, report_id=report_id, node_id=node_id, role="victim",
                                                       context="victim named in a ransomware leak-site listing",
                                                       confidence=50))
            continue
        stats.report_links += int(link_report_node(session, report_id=report_id, node_id=node_id,
                                                   context=f"{indicator.type.value} mentioned in the report", confidence=50))
        record_sighting(session, node_id=node_id, source_id=source.id, reference_url=item.url)
    if victims:   # the group that posted the listing (ADR 0037); everything linked so far is a victim
        group = link_posting(session, report_id=report_id, source_id=source.id, slug=source.slug, title=item.title,
                             published_at=item.published_at, victims=sorted(seen))
        if group is not None:
            seen.add(group)
    removed = session.execute(
        text("DELETE FROM report_nodes WHERE report_id = :r AND NOT (node_id = ANY(:keep)) RETURNING node_id"),
        {"r": report_id, "keep": sorted(seen)}).all()
    stats.report_links_removed += len(removed)
    return report_id


def known_cve_ids(session: Session) -> list[str]:
    """Every CVE in the graph, least recently scored first, so a run cut short by its request cap
    (or by quota) is continued by the next one instead of re-scoring the same CVEs."""
    return list(session.scalars(text(
        "SELECT e.external_id FROM entities e LEFT JOIN cve_facts c ON c.node_id = e.node_id "
        "WHERE e.ent_type = 'cve' AND e.external_id IS NOT NULL "
        "ORDER BY c.epss_date ASC NULLS FIRST, e.node_id")))


def write_score(session: Session, source: Source, item: FeedItem, stats: FeedStats) -> int | None:
    """EPSS facts onto a CVE that is already in the graph. Returns its node id, or None (not known:
    a scoring source never creates a CVE, otherwise EPSS's 300,000 would all become nodes)."""
    node_id = node_id_for(session, detect(str(item.payload["cve_id"])))
    if node_id is None:
        return None
    merge_facts(session, node_id=node_id, ioc_type="cve", source=source, facts=dict(item.payload.get("facts") or {}))
    stats.vulnerabilities += 1
    return node_id


def _write_batch(session: Session, source: Source, job_id: int, batch: FeedBatch, stats: FeedStats,
                 *, reextract: bool = False) -> None:
    if batch.body is not None:
        record_fetch(session, source_id=source.id, job_id=job_id, url=batch.url, http_status=batch.http_status,
                     content_type=batch.content_type, body=batch.body, byte_size=batch.body_bytes,
                     truncated=batch.body_truncated)
    for item in batch.items:
        stats.items += 1
        if item.kind == "vulnerability" and source.config.get("scores_known_cves"):
            write_score(session, source, item, stats)
        elif item.kind == "vulnerability":
            write_vulnerability(session, source, item, stats)
        elif item.kind == "report":
            write_report(session, source, job_id, item, stats, reextract=reextract)


# ------------------------------------------------------------------ run_feed
def run_feed(
    session: Session,
    adapter: FeedAdapter,
    *,
    limit: int | None = None,
    key_for: KeyFor = secret,
    now: dt.datetime | None = None,
    max_requests: int = 50,
    trigger: str = "manual",
    reextract: bool = False,
) -> FeedRunResult:
    """Collect from `adapter` and persist. The caller owns the transaction (commit after).

    Quota is reserved before EVERY request the adapter makes (it yields lazily, so a paged source
    asks permission page by page). A refusal stops the run cleanly: what was collected so far is
    kept, and the job says why it stopped."""
    now = now or dt.datetime.now(UTC)
    spec = adapter.spec
    source = ensure_source(session, spec)
    job = start_job(session, kind="feed", trigger=trigger, source_id=source.id,
                    parameters={"limit": limit, "source": spec.slug}, started_at=now)
    stats = FeedStats()
    key = key_for(spec.api_key_env) if spec.api_key_env else None

    if not adapter.will_request(api_key=key):
        log_event(session, job, level="info", source=spec.slug, message=f"{spec.name}: nothing to request.")
        finish_job(session, job, status="completed")
        return FeedRunResult("unsupported", job.id, spec.slug, stats)

    # Fetch every page FIRST, then write. The writes take the graph write lock (a feed report naming
    # 154.23.182.117 then facaai3.com deadlocked against a lookup of facaai3.com, which writes them
    # in the other order - 15 of 15 attempts), and that lock lasts until the caller commits. Taking it
    # at the first write would hold every analyst's lookup behind the rest of the feed's network time.
    # A scoring source (EPSS) is told which CVEs to score: the ones the graph already holds.
    extra = {"cve_ids": known_cve_ids(session)} if spec.config.get("scores_known_cves") else {}
    batches = adapter.collect(limit=limit, api_key=key, **extra)
    collected: list[FeedBatch] = []
    while stats.requests < max_requests:
        decision = reserve(session, source, now=now)
        if not decision.allowed:
            stats.warnings += 1
            stats.messages.append(decision.reason)
            log_event(session, job, level="warning", source=spec.slug, message=f"{spec.name}: {decision.reason}",
                      detail={"status": "rate_limited", "live": False})   # our budget, not the source
            break
        batch = next(batches, None)            # the adapter makes its HTTP request HERE
        if batch is None:
            break
        stats.requests += 1
        level = {"ok": "info", "not_found": "info", "rate_limited": "warning"}.get(batch.status, "error")
        log_event(session, job, level=level, source=spec.slug, message=f"{spec.name}: {batch.status} - {batch.summary[:300]}",
                  detail={"status": batch.status, "http_status": batch.http_status, "latency_ms": batch.latency_ms,
                          "items": len(batch.items), "total": batch.total, "url": batch.url})
        if batch.status != "ok":
            stats.errors += int(level == "error")
            stats.warnings += int(level == "warning")
            stats.messages.append(batch.summary)
            break
        collected.append(batch)
        if batch.next_cursor is None:
            break

    if collected:
        lock_graph_writes(session)
    for batch in collected:
        _write_batch(session, source, job.id, batch, stats, reextract=reextract)

    job.items_fetched = stats.items
    job.nodes_created = stats.nodes_created
    job.reports_created = stats.reports_created
    job.parameters = {**job.parameters, "requests": stats.requests, "live": stats.requests > 0}
    status = "completed" if not (stats.errors or stats.warnings) else "completed_with_errors"
    if stats.errors and not stats.items:
        status = "failed"
    finish_job(session, job, status=status)          # the job row and the result say the same thing
    return FeedRunResult(status, job.id, spec.slug, stats)


# ------------------------------------------------------------------ CVE on demand
@dataclass(frozen=True, slots=True)
class CveSync:
    status: str                      # fetched | not_found | error | rate_limited
    message: str
    node_id: int | None = None
    job_id: int | None = None
    retry_after_seconds: int = 0


def sync_cve(session: Session, cve_id: str, *, adapter: Any, key_for: KeyFor = secret,
             now: dt.datetime | None = None, epss_adapter: Any = None) -> CveSync:
    """Fetch ONE CVE from NVD (a graph miss, or a Refresh) and write it.

    Recorded as a `lookup` job that `asked` NVD, so the Refresh cooldown that protects an indicator
    protects a CVE the same way. With `epss_adapter`, its EPSS score is fetched in the same job, so a
    CVE looked up for the first time shows its likelihood at once instead of after the daily run.
    EPSS is best-effort: switched off, out of quota or failing, it is noted in the job and the NVD
    answer is written regardless."""
    now = now or dt.datetime.now(UTC)
    indicator = detect(cve_id)
    spec = adapter.spec
    source = ensure_source(session, spec)
    decision = reserve(session, source, now=now)
    if not decision.allowed:
        return CveSync("rate_limited", decision.reason, retry_after_seconds=decision.retry_after_seconds)
    key = key_for(spec.api_key_env) if spec.api_key_env else None
    job = start_job(session, kind="lookup", trigger="manual", query=indicator.lookup_key,
                    parameters={"refresh": False, "live": True, "source": spec.slug, "asked": [spec.slug]},
                    started_at=now)
    batch: FeedBatch = adapter.fetch_cve(cve_id, api_key=key)
    stats = FeedStats(requests=1)
    level = {"ok": "info", "not_found": "info", "rate_limited": "warning"}.get(batch.status, "error")
    log_event(session, job, level=level, source=spec.slug, message=f"{spec.name}: {batch.status} - {batch.summary[:300]}",
              detail={"status": batch.status, "http_status": batch.http_status, "latency_ms": batch.latency_ms})
    scores = _fetch_score(session, job, indicator.value, epss_adapter, now) if batch.status == "ok" and epss_adapter else None
    if batch.status == "ok":
        lock_graph_writes(session)             # after the requests, never across them
        if batch.body is not None:
            record_fetch(session, source_id=source.id, job_id=job.id, url=batch.url, http_status=batch.http_status,
                         content_type=batch.content_type, body=batch.body, byte_size=batch.body_bytes, truncated=batch.body_truncated)
        for item in batch.items:
            write_vulnerability(session, source, item, stats)
        if scores is not None:
            score_source, score_batch = scores
            _write_batch(session, score_source, job.id, score_batch, FeedStats())
    job.items_fetched, job.nodes_created = len(batch.items), stats.nodes_created
    finish_job(session, job)
    if batch.status == "ok":
        return CveSync("fetched", batch.summary, node_id_for(session, indicator), job.id)
    return CveSync("not_found" if batch.status == "not_found" else batch.status, batch.summary, None, job.id)


def _fetch_score(session: Session, job: Any, cve_id: str, adapter: Any,
                 now: dt.datetime) -> tuple[Source, FeedBatch] | None:
    """One EPSS request for one CVE, inside an NVD fetch. None when it was not made or did not answer;
    the reason is logged on the job either way."""
    spec = adapter.spec
    source = ensure_source(session, spec)
    if not source.is_enabled:
        log_event(session, job, level="info", source=spec.slug, message=f"{spec.name}: switched off; not asked.")
        return None
    decision = reserve(session, source, now=now)
    if not decision.allowed:
        log_event(session, job, level="warning", source=spec.slug, message=f"{spec.name}: {decision.reason}",
                  detail={"status": "rate_limited", "live": False})   # our budget, not the source
        return None
    batch: FeedBatch = adapter.fetch_scores([cve_id])
    level = {"ok": "info", "rate_limited": "warning"}.get(batch.status, "error")
    log_event(session, job, level=level, source=spec.slug, message=f"{spec.name}: {batch.status} - {batch.summary[:300]}",
              detail={"status": batch.status, "http_status": batch.http_status, "latency_ms": batch.latency_ms})
    return (source, batch) if batch.status == "ok" else None
