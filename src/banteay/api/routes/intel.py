"""Look up, draw the graph, expand it; see the sources and their quota.

Status codes follow one rule (ADR 0017): an HTTP error means the REQUEST could not be handled
(not logged in, not allowed, malformed, cooled down). What the request found - "served",
"fetched", "not_found", "keyword", "unsupported", "ambiguous" - is a `status` field in a 200 body,
because it is an answer, not a failure. The one exception is a Refresh refused by the cooldown:
429 with `Retry-After`, and the body still carries the existing case file to show.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ...config import settings
from ...db.jsonsafe import json_safe
from ...indicators.types import EntityType, IocType
from ...pipeline import (
    SourceSelectionError,
    attack_status,
    ensure_sources,
    expand,
    lookup,
    planned_requests,
    usage,
)
from ...pipeline.analysis import assessment_for
from ...pipeline.geolocate import geolocate_resolved
from ...pipeline.graph import graph_for
from ...pipeline.llm import summarise
from ...pipeline.lookup import resolve_query
from ...pipeline.passages import passages_for
from ...repository.neighbourhood import GraphQueryError
from ...repository.users import record_search, search_history
from ..deps import ApiContext, ApiError, SafeStr, audit, get_ctx, require, unmark_synthetic
from ..security import CurrentUser

log = logging.getLogger(__name__)
router = APIRouter(tags=["intel"])

#: The longest query accepted. Long phishing URLs exist (the key is hashed past 2000 bytes,
#: ADR 0006), but nothing an analyst types is longer than this.
MAX_QUERY = 4096


#: Node types, so a node's `lookup_key` from the graph ("domain:facaai3.com", "attack_group:G0016")
#: can be sent back as `q` to open that node: the "<type>:" prefix is dropped.
NODE_TYPES = {t.value for t in IocType} | {t.value for t in EntityType}


def clean_query(q: str) -> str:
    q = (q or "").strip()
    prefix, sep, rest = q.partition(":")
    if sep and prefix in NODE_TYPES and rest.strip():
        q = rest.strip()
    if not q:
        raise ApiError(422, "empty_query", "Type an indicator (IP, domain, URL, hash, CVE) or a name.")
    if len(q) > MAX_QUERY or "\x00" in q:
        raise ApiError(422, "bad_query", f"The query must be at most {MAX_QUERY} characters, without NUL bytes.")
    return q


@router.get("/lookup", summary="Everything known about an indicator or name; queries the sources if new")
def lookup_route(request: Request, q: str = Query(..., max_length=MAX_QUERY + 64), refresh: bool = False,
                 sources: list[str] | None = Query(None, max_length=64,
                                                  description="Ask only these sources (slugs), if a request is made"),
                 user: CurrentUser = Depends(require("intel:read")),
                 ctx: ApiContext = Depends(get_ctx)) -> Any:
    q = clean_query(q)
    only = frozenset(sources) if sources else None
    may_fetch = user.can("lookup:fetch")
    if refresh and not may_fetch:
        raise ApiError(403, "forbidden", f"The {user.role} role cannot refresh from the sources (needs lookup:fetch).")
    adapters = ctx.adapters()
    with ctx.session_scope() as session:
        if not may_fetch:
            # A viewer sees what is stored; it never spends quota. Ask what a lookup WOULD send first.
            try:
                would_send = planned_requests(session, resolve_query(session, q), adapters=adapters,
                                              key_for=ctx.key_for, now=ctx.clock(), only=only)
            except SourceSelectionError as exc:
                raise ApiError(422, "bad_sources", str(exc)) from None
            if would_send:
                raise ApiError(403, "fetch_not_allowed",
                               "This is not in the database yet, and the viewer role cannot query the sources. "
                               "Ask an analyst to look it up.", sources=would_send)
        try:
            result = lookup(session, q, refresh=refresh, adapters=adapters, key_for=ctx.key_for, now=ctx.clock(),
                            nvd_adapter=ctx.nvd_adapter, only=only)
        except SourceSelectionError as exc:
            raise ApiError(422, "bad_sources", str(exc)) from None
        # Audit what spent quota: at least one source was really sent a request. A private address
        # is "fetched" with nothing sent (ADR 0004) - that is not a source query.
        if "requested" in result.plan.values():
            audit(ctx, request, user, "lookup.refresh" if refresh else "lookup.fetch", session=session,
                  target=q[:512], detail={"job_id": result.job_id, "plan": result.plan})
        case = result.casefile
        geo: list[Any] = []
        if (may_fetch and case is not None and case.node_id and case.indicator.get("type") == "domain"
                and result.status in ("fetched", "served")):
            # A domain's addresses get their country now (ADR 0057), so the graph shows flags without a search per IP.
            geo = geolocate_resolved(session, case.node_id, adapters=adapters, key_for=ctx.key_for, now=ctx.clock(),
                                     limit=settings.geolocate_resolved_limit)
            if any(g.requested for g in geo):
                audit(ctx, request, user, "lookup.geolocate", session=session, target=q[:512],
                      detail={"ips": [g.value for g in geo if g.requested], "sources": sorted({s for g in geo for s in g.sources})})
        record_search(session, user_id=user.id, query=q, status=result.status,
                      lookup_key=case.indicator.get("lookup_key") if case else None,
                      verdict=case.aggregate.verdict if case else None)
        body = json_safe({
            "status": result.status, "message": result.message, "job_id": result.job_id,
            "retry_after_seconds": result.retry_after_seconds, "plan": result.plan, "matches": result.matches,
            "reports": result.reports, "report_total": result.report_total,
            "geolocation": [{"value": g.value, "country": g.country, "requested": g.requested} for g in geo],
            "casefile": result.casefile.as_dict() if result.casefile else None})
    if result.status == "cooldown":
        return JSONResponse(body, status_code=429, headers={"Retry-After": str(max(1, result.retry_after_seconds))})
    return body


@router.get("/analysis", summary="A written threat assessment of what is stored (database only, no model)")
def analysis_route(q: str = Query(..., max_length=MAX_QUERY + 64),
                   user: CurrentUser = Depends(require("intel:read")),
                   ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """Rule-based (ADR 0019): the same case file gives the same assessment. Never queries a source, so
    a viewer may ask. `q` is an indicator, CVE or ATT&CK id (a case file's `indicator.lookup_key` works)."""
    with ctx.session_scope() as session:
        result = assessment_for(session, clean_query(q), now=ctx.clock())
    if result.status == "not_found":
        raise ApiError(404, "not_found", result.message)
    if result.status == "unsupported":
        raise ApiError(422, "unsupported_query", result.message)
    assert result.assessment is not None
    if result.problems:
        # Invariant 12: output that cites what the case file does not contain is never shown.
        log.error("assessment of %r failed validation: %s", q[:200], "; ".join(result.problems))
        raise ApiError(500, "assessment_invalid", "The assessment failed its own evidence check and was not shown.")
    return json_safe(result.assessment.as_dict())


class SummaryRequest(BaseModel):
    q: SafeStr = Field(..., max_length=MAX_QUERY + 64)


@router.post("/analysis/llm", summary="An LLM-written assessment of what is stored, checked against the case file")
def llm_analysis_route(body: SummaryRequest, request: Request,
                       user: CurrentUser = Depends(require("lookup:fetch")),
                       ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """ADR 0036. Analysts and admins only: it spends money and sends the (redacted) case file to a third
    party. Always answers with an assessment: the model's if it passed the checks, else the rules'
    (`status` says which and why). The model is called after the database session is closed."""
    with ctx.session_scope() as session:
        result = assessment_for(session, clean_query(body.q), now=ctx.clock())
        # ADR 0044: report and reference text about the names in the case file, found in the database
        passages = json_safe(passages_for(session, result.case)) if result.case is not None else []
    if result.status == "not_found":
        raise ApiError(404, "not_found", result.message)
    if result.status == "unsupported":
        raise ApiError(422, "unsupported_query", result.message)
    assert result.assessment is not None and result.case is not None
    if result.problems:
        raise ApiError(500, "assessment_invalid", "The assessment failed its own evidence check and was not shown.")
    out = summarise(result.case, passages)
    audit(ctx, request, user, "analysis.llm", target=result.assessment.subject[:200],
          outcome="ok" if out.status == "ok" else "failed",
          detail={"status": out.status, "model": out.model, "dropped": len(out.dropped), "passages": len(passages)})
    # the passages are returned whatever the status: with no key they are the offline part of this feature
    return json_safe({**out.as_dict(), "assessment": (out.assessment or result.assessment).as_dict(),
                      "passages": passages})


@router.get("/graph", summary="The relationship graph around an indicator or name (database only)")
def graph_route(q: str = Query(..., max_length=MAX_QUERY + 64),
                depth: int | None = Query(None, ge=0, le=3),
                max_nodes: int | None = Query(None, ge=1, le=500),
                per_node: int | None = Query(None, ge=1, le=200),
                rel: list[str] | None = Query(None), type: list[str] | None = Query(None),
                source: list[str] | None = Query(None),
                min_confidence: int | None = Query(None, ge=0, le=100),
                user: CurrentUser = Depends(require("intel:read")),
                ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    q = clean_query(q)
    limits = {k: v for k, v in {"depth": depth, "max_nodes": max_nodes, "per_node": per_node, "rel_types": rel,
                                "node_types": type, "sources": source, "min_confidence": min_confidence}.items()
              if v is not None}
    with ctx.session_scope() as session:
        try:
            out = graph_for(session, q, adapters=ctx.adapters(), **limits).as_dict()
        except GraphQueryError as exc:
            raise ApiError(422, "bad_graph_query", str(exc)) from None
    if out.get("graph"):
        unmark_synthetic(out["graph"]["nodes"])
    return out


class ExpandIn(BaseModel):
    q: SafeStr = Field(min_length=1, max_length=MAX_QUERY)
    source: SafeStr = Field(min_length=1, max_length=64)
    group: SafeStr = Field(min_length=1, max_length=64)
    more: bool = False
    limit: int = Field(10, ge=1, le=40)


@router.post("/expand", summary="Fetch one page of a relationship group (spends one request)")
def expand_route(body: ExpandIn, request: Request, user: CurrentUser = Depends(require("graph:expand")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    q = clean_query(body.q)
    with ctx.session_scope() as session:
        r = expand(session, q, source=body.source, group=body.group, more=body.more, limit=body.limit,
                   adapters=ctx.adapters(), key_for=ctx.key_for, now=ctx.clock())
        page = r.page
        if r.job_id is not None:
            audit(ctx, request, user, "graph.expand", session=session, target=q[:512],
                  detail={"source": body.source, "group": body.group, "status": page.status, "job_id": r.job_id})
        return json_safe({
            "status": page.status, "summary": page.summary, "source": page.source, "group": page.group,
            "total": page.total, "has_more": bool(page.next_cursor), "returned": len(page.relations),
            "nodes_created": r.nodes_created, "relationships_created": r.relationships_created, "job_id": r.job_id})


@router.get("/sources", summary="The sources, their reliability grade, key state and request budget")
def sources_route(user: CurrentUser = Depends(require("intel:read")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        out = []
        for slug, s in sorted(ensure_sources(session).items()):
            out.append({
                "slug": slug, "name": s.name, "category": s.category, "grade": s.reliability_grade,
                "weight": float(s.weight), "enabled": s.is_enabled, "requires_api_key": s.requires_api_key,
                # whether a key is configured - never the key, never its length
                "key_configured": bool(s.api_key_env and ctx.key_for(s.api_key_env)),
                "quota": usage(session, s, now=ctx.clock())})
        return {"sources": out}


@router.get("/sources/health", summary="Is each source answering? Failures, timeouts and speed from the job log")
def source_health_route(days: int = Query(7, ge=1, le=90), user: CurrentUser = Depends(require("intel:read")),
                        ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """Read-only, from the events every request already leaves on its job (pipeline/health.py)."""
    from ...pipeline.health import source_health

    with ctx.session_scope() as session:
        rows = source_health(session, days=days, now=ctx.clock(), key_for=ctx.key_for,
                             adapters=ctx.adapters, feed_adapters=ctx.feed_adapters)
        return json_safe({"days": days, "generated_at": ctx.clock(), "sources": [h.as_dict() for h in rows]})


class SourcePatchIn(BaseModel):
    enabled: bool


@router.patch("/sources/{slug}", summary="Switch a source on or off for every request (admin)")
def patch_source_route(slug: str, body: SourcePatchIn, request: Request,
                       user: CurrentUser = Depends(require("source:admin")),
                       ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """Off: no lookup, Refresh, expansion, batch or scheduled run asks it; its stored answers stay
    and the case file marks them `enabled: false` (ADR 0020)."""
    with ctx.session_scope() as session:
        source = ensure_sources(session).get(slug)
        if source is None:
            raise ApiError(404, "not_found", f"There is no source {slug[:64]!r}.")
        before, source.is_enabled = source.is_enabled, body.enabled
        audit(ctx, request, user, "source.update", session=session, target=slug, outcome="ok",
              detail={"enabled": {"from": before, "to": body.enabled}})
    return {"slug": slug, "enabled": body.enabled}


@router.get("/attack/status", summary="Which ATT&CK version is loaded")
def attack_route(user: CurrentUser = Depends(require("intel:read")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    from ...sources.attack import ATTRIBUTION as ATTACK_ATTRIBUTION

    with ctx.session_scope() as session:
        return json_safe({**attack_status(session), "attribution": ATTACK_ATTRIBUTION})


@router.get("/history", summary="Your own recent searches, newest first")
def history_route(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1_000_000),
                  user: CurrentUser = Depends(require("intel:read")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        rows = search_history(session, user.id, limit=limit, offset=offset)
        return json_safe({"items": [{"query": h.query, "lookup_key": h.lookup_key, "status": h.status,
                                     "verdict": h.verdict, "at": h.at} for h in rows]})
