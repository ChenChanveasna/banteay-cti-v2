"""One lookup, end to end: serve from the database, or fetch, persist, aggregate and serve.

The flow decided with the user (docs/00-BUILD-ORDER.md, CLAUDE.md "Lookup flow"):

  1. `detect()` the query. Free text is not an indicator (name search is a later feature);
     a CVE / ATT&CK id is served from the graph if it is there.
  2. **DB first.** An indicator with at least one *answered* observation is served from the
     database, whatever its age. No API call. `expires_at` only drives a "stale" hint.
  3. Otherwise - or on Refresh - fetch. Refresh is **cooled down server-side, per source**, measured
     from the last request really sent to that source (ADR 0039): sources still cooling are left
     out, and a Refresh is refused only when every source it would ask is cooling. A Refresh also
     re-fetches the first page of each relationship group an analyst expanded before.
  4. Fetch = plan on the calling thread (keys, quota, will-a-request-be-made), fan out on a
     thread pool with plain data only (ADR 0002), then persist on the calling thread.
  5. Aggregate, record the verdict on the observable, return the case file.

Threading rule (ADR 0002), enforced structurally: `_fan_out` receives an indicator and
`(adapter, key)` pairs - no Session, no Source row, nothing that touches the database - and
every database write happens before or after it, in this thread.

Failure rules: an adapter that raises (it must not) becomes an `error` observation; a source
that does not finish within the wall-clock limit becomes an `error` observation; a failed
source can never displace a good answer (record_observation); quota refusals are
`rate_limited` non-answers that name the wait, and no request is sent.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Collection, Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import secret, settings
from ..db.models import Source
from ..indicators import Indicator, IocType, Kind, detect, domain_reading
from ..repository import (
    add_job_target,
    finish_job,
    log_event,
    source_map,
    start_job,
    upsert_observable,
)
from ..repository.browse import list_reports
from ..repository.expansions import expansion_rows, record_expansion, stored_cursor
from ..repository.facts import get_facts
from ..repository.graph import lock_graph_writes, node_id_for
from ..repository.observations import answered_observations
from ..repository.search import search_entities
from ..sources import SourceAdapter, non_answer
from ..sources.catalogue import SPECS, register_sources
from ..validation.contracts import Observation, RelationPage
from .aggregate import CONTEXT_ONLY
from .attack import attack_status, resolve_attack_id
from .casefile import CaseFile, RefreshState, build_casefile, refresh_sources, refresh_state
from .feeds import sync_cve
from .quota import QuotaDecision, refund, reserve
from .registry import default_adapters
from .writer import WriteStats, persist_answer, write_relations

UTC = dt.UTC
KeyFor = Callable[[str], str]


@dataclass(frozen=True, slots=True)
class LookupResult:
    """What happened, and the case file to show.

    status: `served`      - answered from the database, no API call
            `fetched`     - sources were queried and the answer persisted
            `cooldown`    - a Refresh was refused: every source it would ask is still cooling;
                            `casefile` is the existing answer
            `unsupported` - no configured source answers for this kind of value
            `not_found`   - a CVE / ATT&CK id the graph has not loaded yet
            `keyword`     - free text: `matches` holds the entities whose name, alias or text matched;
                            when exactly one entity matches by id, name or alias, `casefile` is its
    """

    status: str
    casefile: CaseFile | None
    job_id: int | None = None
    message: str = ""
    retry_after_seconds: int = 0
    plan: dict[str, str] = field(default_factory=dict)   # source slug -> what happened
    matches: list[dict[str, Any]] = field(default_factory=list)   # name search results (status `keyword`)
    #: Free text: the newest feed reports whose title or summary contain the words, and how many in all.
    reports: list[dict[str, Any]] = field(default_factory=list)
    report_total: int = 0


@dataclass(frozen=True, slots=True)
class ExpandResult:
    page: RelationPage
    job_id: int | None
    nodes_created: int = 0
    relationships_created: int = 0


def ensure_sources(session: Session) -> dict[str, Source]:
    """The `sources` rows, creating any the code knows but the table lacks.

    Registered in an AUTONOMOUS transaction, on purpose. Quota reservation also runs in its
    own transaction (the requests are really spent whatever happens to the lookup) and its
    rows reference `sources`; a source row that is still uncommitted in the caller's
    transaction is invisible to it, so the very first lookup after a fresh deploy failed with
    a foreign-key violation. The rolled-back test fixture shares one connection and hid this;
    a test with two real connections found it.
    """
    have = source_map(session)
    missing = tuple(spec for spec in SPECS if spec.slug not in have)
    if not missing:
        return have
    with Session(bind=session.get_bind(), expire_on_commit=False) as own:
        register_sources(own, missing)
        own.commit()
    return source_map(session)


# ----------------------------------------------------------------------- fan-out
class SourceSelectionError(ValueError):
    """`only=` named a source that does not exist, is switched off, or covers nothing asked."""


def _background_jobs(session: Session, job_ids: list[int]) -> set[int]:
    """Which of these jobs were run by the pipeline for a purpose of its own (`parameters.purpose`), not by a person."""
    if not job_ids:
        return set()
    return set(session.execute(text("SELECT id FROM jobs WHERE id = ANY(:ids) AND parameters->>'purpose' IS NOT NULL"),
                               {"ids": job_ids}).scalars())


def _served(session: Session, node_id: int | None, usable: Sequence[SourceAdapter], sources: dict[str, Source]) -> bool:
    """DB first: does this node have an answer worth serving instead of asking again?

    A context-only source (ADR 0032, 0034) never judges, so its answer alone is not enough while a
    source that does judge could still be asked: otherwise a lookup where VirusTotal and OTX failed
    but RDAP answered would be served, verdict-less, until someone pressed Refresh."""
    answers = answered_observations(session, node_id=node_id) if node_id is not None else []
    # An answer the pipeline fetched on its own for one narrow purpose (the country of an address a domain resolves to,
    # ADR 0057) is not "this indicator was looked up": counting it would serve a one-source verdict to the person who
    # then searches the address, and never ask VirusTotal or AbuseIPDB until they pressed Refresh.
    background = _background_jobs(session, [o.job_id for o in answers if o.job_id is not None])
    answers = [o for o in answers if o.job_id not in background]
    if not any(a.spec.slug not in CONTEXT_ONLY for a in usable):
        return bool(answers)
    context_ids = {sources[slug].id for slug in CONTEXT_ONLY if slug in sources}
    return any(o.source_id not in context_ids for o in answers)


def _select(adapters: Sequence[SourceAdapter], indicator: Indicator, sources: dict[str, Source],
            only: Collection[str] | None) -> tuple[list[SourceAdapter], dict[str, str]]:
    """The adapters this request may use, and why each other supporting source is left out.

    An admin switch (`sources.is_enabled`) removes a source from every request; `only` narrows one
    search to the named sources (ADR 0020). Left-out sources are returned as `{slug: reason}` with
    reason `disabled` or `excluded`, so the job can record that they were not asked."""
    supporting = [a for a in adapters if a.supports(indicator)]
    if only is not None:
        unknown = sorted(set(only) - {a.spec.slug for a in adapters})
        if unknown:
            raise SourceSelectionError(f"No such source: {', '.join(unknown)}.")
        off = sorted(slug for slug in only if slug in sources and not sources[slug].is_enabled)
        if off:
            raise SourceSelectionError(f"Switched off by an admin: {', '.join(off)}.")
        if not any(a.spec.slug in only for a in supporting):
            raise SourceSelectionError(f"None of {', '.join(sorted(only))} covers {indicator.type.value} indicators.")
    use, left_out = [], {}
    for a in supporting:
        row = sources.get(a.spec.slug)
        if row is not None and not row.is_enabled:
            left_out[a.spec.slug] = "disabled"
        elif only is not None and a.spec.slug not in only:
            left_out[a.spec.slug] = "excluded"
        else:
            use.append(a)
    return use, left_out


GroupTask = tuple[SourceAdapter, str | None, str]   # adapter, key, relationship group


def _fan_out(indicator: Indicator, tasks: list[tuple[SourceAdapter, str | None]], timeout: float,
             groups: Sequence[GroupTask] = ()) -> tuple[dict[str, Observation], dict[tuple[str, str], RelationPage]]:
    """Run `adapter.fetch` for each task, and `fetch_relations` for each group a Refresh re-fetches,
    concurrently. PLAIN DATA ONLY in and out: no Session, no ORM object (ADR 0002). Never raises."""
    if not tasks and not groups:
        return {}, {}
    pool = ThreadPoolExecutor(max_workers=len(tasks) + len(groups), thread_name_prefix="lookup")
    futures: dict[Any, tuple[SourceAdapter, str | None]] = {
        pool.submit(adapter.fetch, indicator, api_key=key): (adapter, None) for adapter, key in tasks}
    futures.update({pool.submit(adapter.fetch_relations, indicator, group, api_key=key): (adapter, group)  # type: ignore[attr-defined]
                    for adapter, key, group in groups})
    done, _ = wait(futures, timeout=timeout)
    answers: dict[str, Observation] = {}
    pages: dict[tuple[str, str], RelationPage] = {}
    for future, (adapter, group) in futures.items():
        spec, what = adapter.spec, adapter.spec.name + (f" {group}" if group else "")
        if future not in done:
            failure, latency = f"{what} did not finish within {timeout:g}s.", int(timeout * 1000)
        else:
            try:
                result = future.result()
            except Exception as exc:
                failure, latency = f"{what} raised {type(exc).__name__}: {str(exc)[:200]}", 0
            else:
                if group is None:
                    answers[spec.slug] = result
                else:
                    pages[(spec.slug, group)] = result
                continue
        if group is None:
            answers[spec.slug] = non_answer(spec, "error", failure, is_live=True, latency_ms=latency)
        else:
            pages[(spec.slug, group)] = RelationPage(source=spec.slug, group=group, status="error", summary=failure,
                                                     is_live=True, latency_ms=latency)
    pool.shutdown(wait=False, cancel_futures=True)
    return answers, pages


def _plan(session: Session, indicator: Indicator, adapters: Sequence[SourceAdapter],
          sources: dict[str, Source], key_for: KeyFor, now: dt.datetime,
          ) -> tuple[list[tuple[SourceAdapter, str | None]], dict[str, Observation], dict[str, str]]:
    """Decide, on the calling thread, what each adapter will do.

    Returns the tasks that will really send a request (quota already reserved), the
    non-answers that need no request (unsupported value, no key, quota refused), and a
    per-source note."""
    tasks: list[tuple[SourceAdapter, str | None]] = []
    immediate: dict[str, Observation] = {}
    notes: dict[str, str] = {}
    for adapter in adapters:
        spec = adapter.spec
        if not adapter.supports(indicator):
            continue
        key = key_for(spec.api_key_env) if spec.api_key_env else None
        if not adapter.will_request(indicator, api_key=key):
            immediate[spec.slug] = adapter.fetch(indicator, api_key=key)   # no I/O: precheck answers
            notes[spec.slug] = immediate[spec.slug].status
            continue
        decision: QuotaDecision = reserve(session, sources[spec.slug], now=now)
        if not decision.allowed:
            immediate[spec.slug] = non_answer(spec, "rate_limited", decision.reason)
            notes[spec.slug] = "quota"
            continue
        tasks.append((adapter, key))
        notes[spec.slug] = "requested"
    return tasks, immediate, notes


def planned_requests(
    session: Session,
    indicator: Indicator,
    *,
    refresh: bool = False,
    adapters: Sequence[SourceAdapter] | None = None,
    key_for: KeyFor = secret,
    now: dt.datetime | None = None,
    cooldown_seconds: int | None = None,
    only: Collection[str] | None = None,
) -> list[str]:
    """The sources `lookup()` WOULD send a request to for `indicator` right now, by slug.
    Sends nothing and reserves nothing.

    A batch asks this first, so a target whose sources are out of quota is held back instead of
    being looked up with half its sources refused (and then locked behind the Refresh cooldown).
    It walks the same decisions as `lookup()` in the same order: free text, CVE, ATT&CK id, no
    supporting source, served from the database, cooled down, then `will_request`. The two must
    agree; `test_planned_requests_agrees_with_what_lookup_then_does` holds them together."""
    now = now or dt.datetime.now(UTC)
    if indicator.type is IocType.KEYWORD:
        return []
    node_id = node_id_for(session, indicator)

    def not_cooling(slugs: list[str]) -> list[str]:
        if node_id is None:
            return slugs
        state = refresh_state(session, indicator.lookup_key, sources=slugs, now=now, cooldown_seconds=cooldown_seconds)
        return [slug for slug in slugs if slug not in state.cooling]

    sources = ensure_sources(session)
    if indicator.type is IocType.CVE:
        has_facts = _has_nvd_facts(session, node_id)
        nvd_on = "nvd" not in sources or sources["nvd"].is_enabled
        return [] if (has_facts and not refresh) or not nvd_on else not_cooling(["nvd"])
    if indicator.kind is Kind.ENTITY:
        return []
    supporting, _ = _select(adapters if adapters is not None else default_adapters(), indicator, sources, only)
    if not supporting:
        return []
    if _served(session, node_id, supporting, sources) and not refresh:
        return []
    return not_cooling(refresh_sources(session, indicator, adapters=supporting, key_for=key_for))


# ------------------------------------------------------------------------ lookup
def resolve_query(session: Session, query: str) -> Indicator:
    """`detect(query)`, except a bare name that is also a file name (`paste.sh`) takes the domain
    reading when only that one is stored: the search box and a UI link (the API drops the type
    prefix) both send the bare value."""
    indicator = detect(query)
    domain = domain_reading(indicator)
    if domain is not None and node_id_for(session, indicator) is None and node_id_for(session, domain) is not None:
        return domain
    return indicator


def lookup(
    session: Session,
    query: str,
    *,
    refresh: bool = False,
    adapters: Sequence[SourceAdapter] | None = None,
    key_for: KeyFor = secret,
    now: dt.datetime | None = None,
    cooldown_seconds: int | None = None,
    timeout_seconds: float | None = None,
    max_edges: int = 100,
    nvd_adapter: Any = None,
    only: Collection[str] | None = None,
    epss_adapter: Any = None,
    purpose: str | None = None,
) -> LookupResult:
    """Look an indicator up. The caller owns the transaction (commit after).

    `nvd_adapter` / `epss_adapter`: the CVE sources (default: the real ones). A caller that injects
    its own NVD adapter (tests) and no EPSS adapter gets no EPSS request, so it never reaches the
    real network by accident.

    `only`: ask just these sources (slugs) if a request is made; raises `SourceSelectionError` for a
    name that does not exist, is switched off, or covers nothing of this type. Switched-off sources
    are never asked, with or without `only`.

    `purpose`: set by the pipeline for a lookup nobody typed (`geolocation`, ADR 0057). It is written on the job, and
    the answers of such a job do not make the indicator count as "served", so the person's own search still asks
    every source (see `_served`)."""
    now = now or dt.datetime.now(UTC)
    indicator = resolve_query(session, query)
    common: dict[str, Any] = {"now": now, "cooldown_seconds": cooldown_seconds, "max_edges": max_edges,
                              "adapters": adapters, "key_for": key_for}

    if indicator.type is IocType.KEYWORD:
        return _search(session, query, common)

    node_id = node_id_for(session, indicator)
    if node_id is None and indicator.kind is Kind.ENTITY:
        replacement, note = resolve_attack_id(session, indicator)
        if note:   # a revoked ATT&CK id (T1562): serve the current object, and say so
            case = build_casefile(session, replacement, **common)
            return LookupResult("served", case, message=f"{note} Served from the graph.")

    if indicator.type is IocType.CVE:
        return _lookup_cve(session, indicator, node_id, refresh=refresh, nvd_adapter=nvd_adapter,
                           epss_adapter=epss_adapter, key_for=key_for, now=now, common=common)

    if indicator.kind is Kind.ENTITY:  # ATT&CK id: no reputation source; served from the graph
        case = build_casefile(session, indicator, **common) if node_id else None
        if case is None:
            loaded = bool(attack_status(session)["versions"])
            return LookupResult("not_found", None, message=(
                f"{indicator.value} is not in the loaded ATT&CK reference data." if loaded else
                f"{indicator.value} is not in the graph yet. Load the ATT&CK reference data: banteay attack seed"))
        return LookupResult("served", case, message="Served from the graph (no reputation source covers this type).")

    adapters = list(adapters if adapters is not None else default_adapters())
    if not any(a.supports(indicator) for a in adapters):
        case = build_casefile(session, indicator, **common) if node_id else None
        return LookupResult("unsupported", case, message=(
            f"No configured source answers for {indicator.type.value} indicators."))
    sources = ensure_sources(session)
    usable, left_out = _select(adapters, indicator, sources, only)
    if not usable:
        case = build_casefile(session, indicator, **common) if node_id else None
        return LookupResult("unsupported", case, message=(
            f"Every source that covers {indicator.type.value} indicators is switched off by an admin."))

    if _served(session, node_id, usable, sources) and not refresh:
        return LookupResult("served", build_casefile(session, indicator, **common),
                            message="Served from the database; no source was queried.")

    # About to spend requests. A known indicator is subject to the cooldown - whether this is a
    # Refresh, or a retry after an attempt that stored no answer (it would hammer a failing source).
    # Each source cools down on its own (ADR 0039): the ones still cooling are left out of this request.
    cooling: dict[str, int] = {}
    if node_id is not None:
        state: RefreshState = refresh_state(session, indicator.lookup_key, now=now, cooldown_seconds=cooldown_seconds,
                                            sources=refresh_sources(session, indicator, adapters=usable, key_for=key_for))
        if not state.available:
            return LookupResult(
                "cooldown", build_casefile(session, indicator, **common),
                message=(f"Sources were queried {int((now - state.last_attempt_at).total_seconds())}s ago "  # type: ignore[operator]
                         f"(cooldown {state.cooldown_seconds}s). Try again in {state.retry_after_seconds}s."),
                retry_after_seconds=state.retry_after_seconds)
        cooling = state.cooling
        left_out.update(dict.fromkeys(cooling, "cooldown"))
        usable = [a for a in usable if a.spec.slug not in cooling]

    job = start_job(session, kind="lookup", trigger="manual", query=indicator.lookup_key,
                    parameters={"refresh": refresh, "live": False, **({"only": sorted(only)} if only is not None else {}),
                                **({"purpose": purpose} if purpose else {})},
                    started_at=now)
    target = add_job_target(session, job, raw_input=query, ioc_type=indicator.type.value)
    for slug, why in sorted(left_out.items()):
        # Recorded so the case file and the assessment can say who was not asked, and why.
        reason = {"disabled": "switched off by an admin.", "excluded": "left out of this search.",
                  "cooldown": f"asked recently; it can be asked again in {cooling.get(slug, 0)}s."}[why]
        log_event(session, job, level="info", source=slug, detail={"status": why},
                  message=f"{sources[slug].name}: not asked - {reason}")

    tasks, immediate, plan = _plan(session, indicator, usable, sources, key_for, now)
    plan.update(dict.fromkeys(cooling, "cooldown"))
    # A Refresh also re-fetches the first page of each group an analyst expanded before (ADR 0039), for
    # the sources it asks. Reserved after the sources' own requests, so a group never takes their quota.
    groups: list[GroupTask] = []
    refused: dict[str, str] = {}
    if refresh and node_id is not None:
        expanded = {(r["source"], r["group"]) for r in expansion_rows(session, node_id) if r["last_success_at"]}
        for adapter, key in tasks:
            for group in adapter.relation_groups(indicator) if hasattr(adapter, "relation_groups") else ():
                if (adapter.spec.slug, group) in expanded:
                    decision = reserve(session, sources[adapter.spec.slug], now=now)
                    if decision.allowed:
                        groups.append((adapter, key, group))
                    else:
                        refused[f"{adapter.spec.slug}/{group}"] = decision.reason
    fetched, pages = _fan_out(indicator, tasks, timeout_seconds if timeout_seconds is not None else settings.lookup_timeout_seconds,
                              groups)
    observations = {**immediate, **fetched}

    # ---- persist, on this thread (one writer at a time: see lock_graph_writes)
    lock_graph_writes(session)
    stats = WriteStats()
    node_id, created = upsert_observable(session, indicator, provenance="user-submitted")
    stats.add_node(created)
    target.node_id, target.status = node_id, "done"
    for slug in sorted(observations):
        persist_answer(session, job, indicator, node_id, sources[slug], observations[slug], stats)
    for (slug, group), page in sorted(pages.items()):
        row = sources[slug]
        if not page.is_live:
            refund(session, row, now=now)   # the adapter answered on its own: nothing was sent
        if page.status == "ok":
            write_relations(session, node_id, row, list(page.relations), stats)
        # A first page: the counts start over ("10 of 66"); edges from pages loaded earlier stay in the graph.
        record_expansion(session, node_id=node_id, source_id=row.id, group=group, status=page.status,
                         total=page.total, fetched=len(page.relations), next_cursor=page.next_cursor,
                         summary=page.summary, cursor_used=None, now=now)
        log_event(session, job, level="error" if page.status == "error" else "info", source=slug,
                  message=f"{row.name} {group}: {page.status} - {page.summary[:300]}",
                  detail={"group": group, "total": page.total, "status": page.status, "live": page.is_live,
                          "latency_ms": page.latency_ms, "http_status": page.http_status})
    for name, reason in sorted(refused.items()):
        slug, group = name.split("/", 1)
        log_event(session, job, level="warning", source=slug, message=f"{sources[slug].name} {group}: not re-fetched - {reason}",
                  detail={"group": group, "status": "rate_limited", "live": False})

    live = any(o.is_live for o in observations.values())
    job.items_fetched, job.nodes_created = stats.answers, stats.nodes_created
    job.relationships_created = stats.relationships_created
    job.parameters = {**job.parameters, "live": live, "sources": {s: o.status for s, o in sorted(observations.items())},
                      # what the per-source cooldown counts from (repository.reads.last_asked)
                      "asked": sorted(adapter.spec.slug for adapter, _ in tasks),
                      **({"groups": {**{f"{s}/{g}": p.status for (s, g), p in sorted(pages.items())},
                                     **dict.fromkeys(refused, "rate_limited")}} if pages or refused else {})}
    finish_job(session, job)

    case = build_casefile(session, indicator, served_from="live", **common)
    assert case is not None
    agg = case.aggregate
    if agg.score is not None:   # record the verdict on the observable; never overwrite it with "unknown"
        upsert_observable(session, indicator, verdict=agg.verdict, threat_score=agg.score,
                          confidence=agg.confidence, assessed_at=now)
    if plan and all(what == "unsupported" for what in plan.values()):
        # e.g. 10.0.0.1: recorded, but every source declined before sending anything (ADR 0004).
        # "fetched" would tell the analyst it was checked when nothing was asked.
        return LookupResult("unsupported", case, job_id=job.id, plan=plan, message=(
            f"Not sent to any source: {indicator.outbound_block_reason or 'no source covers it'}"))
    return LookupResult("fetched", case, job_id=job.id,
                        message=f"Queried {len(tasks)} source{'s' if len(tasks) != 1 else ''}.", plan=plan)


#: How many matching reports a free-text lookup returns (the Reports page has the rest).
REPORTS_PER_SEARCH = 5


def _search(session: Session, query: str, common: dict[str, Any]) -> LookupResult:
    """Free text: search entity names, aliases and descriptions (repository/search.py)."""
    matches = search_entities(session, query)
    # Reports too: a ransomware group with no ATT&CK id ("LockBit") is named in tracker and news
    # titles, and searching only entities hid all of them. A name that IS one ransomware group gets
    # that group's postings (ADR 0037): words miss `Thegentlemen` when the search was "the gentlemen".
    groups = [m for m in matches if m["match"] in ("name", "alias") and m["lookup_key"].startswith("ransomware_group:")]
    reports = (list_reports(session, node_id=groups[0]["node_id"], limit=REPORTS_PER_SEARCH) if len(groups) == 1
               else list_reports(session, q=query, limit=REPORTS_PER_SEARCH))
    found: dict[str, Any] = {"reports": reports.items, "report_total": reports.total}
    in_reports = (f" {reports.total} report{'s' if reports.total != 1 else ''} mention it."
                  if reports.total else "")
    if not matches:
        loaded = bool(attack_status(session)["versions"])
        return LookupResult("keyword", None, **found, message=(
            f"Nothing named {query.strip()[:80]!r} is in the graph." if loaded else
            f"{query.strip()[:80]!r} is free text and nothing matches it. The ATT&CK reference data "
            f"(groups, software, techniques) is not loaded: banteay attack seed") + in_reports)
    exact = {m["node_id"]: m for m in matches if m["match"] in ("id", "name", "alias")}
    case = None
    if len(exact) == 1:
        only = _catalogue_indicator(next(iter(exact.values())))
        case = build_casefile(session, only, **common) if only is not None else None
    kinds = "exact" if exact else ("similar" if matches[0]["match"] == "similar" else "text")
    return LookupResult("keyword", case, matches=matches, **found, message=(
        f"{len(matches)} {kinds} match{'es' if len(matches) != 1 else ''} for {query.strip()[:80]!r}."
        + (" Showing the only exact match." if case is not None else "") + in_reports))


def _catalogue_indicator(match: dict[str, Any]) -> Indicator | None:
    """The layer-0 indicator of a matched ATT&CK / CVE entity, whose case file can be built by
    identity. A named entity (threat actor, malware family from OTX) has no layer-0 form: None."""
    ind = detect(match["external_id"]) if match.get("external_id") else None
    return ind if ind is not None and ind.lookup_key == match["lookup_key"] else None


def _has_nvd_facts(session: Session, node_id: int | None) -> bool:
    """Whether NVD itself has filled this CVE's facts. A row written only by the KEV feed (vendor,
    due date, no CVSS) is not enough: without this, every KEV CVE was served from the database and
    NVD was never asked for its score."""
    facts = get_facts(session, node_id=node_id, ioc_type="cve") if node_id is not None else None
    return facts is not None and any(
        isinstance(p, dict) and p.get("source") == "nvd" for p in (facts.get("field_sources") or {}).values())


def _lookup_cve(session: Session, indicator: Indicator, node_id: int | None, *, refresh: bool, nvd_adapter: Any,
                epss_adapter: Any, key_for: KeyFor, now: dt.datetime, common: dict[str, Any]) -> LookupResult:
    """A CVE: served from the graph if NVD has filled its facts, otherwise fetched from NVD once.

    A CVE node that exists only because a report mentioned it, or that only the KEV feed has filled, is fetched too. The
    same Refresh cooldown that protects an indicator protects a CVE (the NVD keyless limit is 5
    requests per 30 s)."""
    has_facts = _has_nvd_facts(session, node_id)
    if has_facts and not refresh:
        return LookupResult("served", build_casefile(session, indicator, **common),
                            message="Served from the database; NVD was not queried.")
    if node_id is not None:
        state = refresh_state(session, indicator.lookup_key, now=now, cooldown_seconds=common["cooldown_seconds"],
                              sources=["nvd"])
        if not state.available:
            return LookupResult("cooldown", build_casefile(session, indicator, **common) if node_id else None,
                                message=f"NVD was queried recently. Try again in {state.retry_after_seconds}s.",
                                retry_after_seconds=state.retry_after_seconds)
    nvd_row = ensure_sources(session).get("nvd")
    if nvd_row is not None and not nvd_row.is_enabled:
        return LookupResult("unsupported", build_casefile(session, indicator, **common) if node_id else None,
                            message="NVD is switched off by an admin, so the CVE was not fetched.")
    from ..sources import EpssAdapter, NVDAdapter

    if epss_adapter is None and nvd_adapter is None:
        epss_adapter = EpssAdapter()
    sync = sync_cve(session, indicator.value, adapter=nvd_adapter or NVDAdapter(), key_for=key_for, now=now,
                    epss_adapter=epss_adapter)
    case = build_casefile(session, indicator, served_from="live", **common) if node_id_for(session, indicator) else None
    if sync.status == "fetched":
        return LookupResult("fetched", case, job_id=sync.job_id, message="Queried NVD.", plan={"nvd": "requested"})
    status = {"not_found": "not_found", "rate_limited": "rate_limited"}.get(sync.status, "error")
    return LookupResult(status, case, job_id=sync.job_id, message=sync.message, retry_after_seconds=sync.retry_after_seconds)


# ------------------------------------------------------------------------ expand
def expand(
    session: Session,
    query: str,
    *,
    source: str,
    group: str,
    cursor: str | None = None,
    more: bool = False,
    limit: int = 10,
    adapters: Sequence[SourceAdapter] | None = None,
    key_for: KeyFor = secret,
    now: dt.datetime | None = None,
) -> ExpandResult:
    """Tier 2: one page of one relationship group, fetched when an analyst expands it.

    Costs one request against the source's budget, reserved first and refunded if the adapter
    turns out not to have sent one. The edges (and the nodes they name) are written through
    the same path as tier 1. Not subject to the Refresh cooldown: it is a different action.

    `more=True` is "load more": it continues from the cursor stored by the previous page
    (`relation_expansions`), so a client never handles cursors; when nothing is left it sends
    nothing. Every attempt's outcome is recorded there (see repository/expansions.py)."""
    now = now or dt.datetime.now(UTC)
    indicator = resolve_query(session, query)
    node_id = node_id_for(session, indicator)
    adapters = list(adapters if adapters is not None else default_adapters())
    adapter = next((a for a in adapters if a.spec.slug == source), None)
    page_for = lambda status, summary: RelationPage(source=source[:64] or "?", group=group[:64] or "?",  # noqa: E731
                                                    status=status, summary=summary)
    if node_id is None:
        return ExpandResult(page_for("unsupported", "Look the indicator up first; there is nothing to expand from."), None)
    if adapter is None or not hasattr(adapter, "fetch_relations"):
        return ExpandResult(page_for("unsupported", f"{source[:64]!r} has no expandable relationship groups."), None)
    groups = adapter.relation_groups(indicator) if hasattr(adapter, "relation_groups") else ()
    if group not in groups:
        return ExpandResult(page_for("unsupported", (
            f"{adapter.spec.name} has no {group[:64]!r} group for {indicator.type.value} indicators"
            + (f"; it has: {', '.join(groups)}." if groups else "."))), None)
    if not indicator.is_sendable:
        return ExpandResult(page_for("unsupported", (
            f"{indicator.value} is not sent to third parties ({indicator.outbound_block_reason or 'not sendable'}).")), None)

    sources = ensure_sources(session)
    source_row = sources[source]
    if not source_row.is_enabled:
        return ExpandResult(page_for("unsupported", f"{adapter.spec.name} is switched off by an admin."), None)
    if more:
        fetched_before, cursor = stored_cursor(session, node_id=node_id, source_id=source_row.id, group=group)
        if not fetched_before:
            return ExpandResult(page_for("unsupported", f"Nothing to continue: {group} was never fetched. Expand it first."), None)
        if cursor is None:
            return ExpandResult(page_for("ok", f"Everything in {group} from {adapter.spec.name} is already loaded."), None)

    spec = adapter.spec
    key = key_for(spec.api_key_env) if spec.api_key_env else None
    reserved = False
    if adapter.will_request(indicator, api_key=key):
        decision = reserve(session, source_row, now=now)
        if not decision.allowed:
            record_expansion(session, node_id=node_id, source_id=source_row.id, group=group, status="rate_limited",
                             total=None, fetched=0, next_cursor=None, summary=decision.reason, cursor_used=cursor, now=now)
            return ExpandResult(page_for("rate_limited", decision.reason), None)
        reserved = True

    page: RelationPage = adapter.fetch_relations(indicator, group, api_key=key, cursor=cursor, limit=limit)
    if reserved and not page.is_live:
        refund(session, source_row, now=now)   # e.g. OTX passive DNS without a key: nothing was sent

    job = start_job(session, kind="lookup", trigger="manual", query=indicator.lookup_key,
                    parameters={"expand": group, "source": source, "cursor": cursor}, started_at=now)
    stats = WriteStats()
    if page.status == "ok":
        lock_graph_writes(session)
        write_relations(session, node_id, source_row, list(page.relations), stats)
    record_expansion(session, node_id=node_id, source_id=source_row.id, group=group, status=page.status,
                     total=page.total, fetched=len(page.relations), next_cursor=page.next_cursor,
                     summary=page.summary, cursor_used=cursor, now=now)
    log_event(session, job, level="error" if page.status == "error" else "info", source=source,
              message=f"{spec.name} {group}: {page.status} - {page.summary[:300]}",
              detail={"group": group, "total": page.total, "next_cursor": page.next_cursor,
                      # what source health reads (pipeline/health.py), like a lookup's events
                      "status": page.status, "live": page.is_live, "latency_ms": page.latency_ms,
                      "http_status": page.http_status})
    job.nodes_created, job.relationships_created = stats.nodes_created, stats.relationships_created
    finish_job(session, job)
    return ExpandResult(page, job.id, stats.nodes_created, stats.relationships_created)


def expansions_for(session: Session, indicator: Indicator, *,
                   adapters: Sequence[SourceAdapter] | None = None) -> list[dict[str, Any]]:
    """Every relationship group that can be expanded for this indicator, merged with where each
    stands: never fetched, "10 of 66" with more to load, complete, or last attempt failed.
    Database only. A value that is never sent to third parties (ADR 0004) has no groups."""
    node_id = node_id_for(session, indicator)
    if node_id is None or not indicator.is_sendable:
        return []
    stored = {(r["source"], r["group"]): r for r in expansion_rows(session, node_id)}
    out = []
    for adapter in adapters if adapters is not None else default_adapters():
        for group in adapter.relation_groups(indicator) if hasattr(adapter, "relation_groups") else ():
            row = stored.get((adapter.spec.slug, group))
            out.append({
                "source": adapter.spec.slug, "source_name": adapter.spec.name, "group": group,
                "fetched": row["fetched"] if row else 0, "total": row["total"] if row else None,
                "has_more": bool(row and row["next_cursor"]), "ever_fetched": bool(row and row["last_success_at"]),
                "last_status": row["last_status"] if row else None, "last_summary": row["last_summary"] if row else "",
                "last_success_at": row["last_success_at"] if row else None,
            })
    return out
