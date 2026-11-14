"""Export of a case file: GET /export/stix?q=<indicator> (STIX 2.1, ADR 0029) and
GET /export/markdown?q=<indicator> (a Markdown report, ADR 0040); and of a free-text search:
POST /export/search/markdown and /export/search/stix (ADR 0059), built from what the search page showed.

Anyone logged in may export (`intel:read`): the file holds only what the case file already shows,
from the database, and spends no quota. Internal values and TLP:AMBER/RED data are never in it.
Every export is audited, because a file can leave the building.
"""

from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response

from ...indicators import IocType, detect
from ...pipeline.lookup import resolve_query
from ...pipeline.markdown import export_markdown
from ...pipeline.search_export import NothingToExport, SearchExportIn, render
from ...pipeline.stix import ExportRefused, export_stix
from ..deps import ApiContext, ApiError, audit, get_ctx, require
from ..security import CurrentUser
from .intel import MAX_QUERY, clean_query

router = APIRouter(prefix="/export", tags=["export"])
STATUS = {"not_found": 404, "restricted_tlp": 403, "internal_value": 422, "unsupported_type": 422}


@router.get("/stix", summary="Download an indicator's case file as a STIX 2.1 bundle (database only)")
def stix_route(request: Request, q: str = Query(..., max_length=MAX_QUERY + 64),
               user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> Response:
    return export(request, "stix", q, user, ctx)


@router.get("/markdown", summary="Download an indicator's case file as a Markdown report (database only)")
def markdown_route(request: Request, q: str = Query(..., max_length=MAX_QUERY + 64),
                   user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> Response:
    return export(request, "markdown", q, user, ctx)


def export(request: Request, fmt: Literal["stix", "markdown"], q: str, user: CurrentUser, ctx: ApiContext) -> Response:
    """Both formats: the same refusals, the same audit entry (`export.stix` / `export.markdown`)."""
    query = clean_query(q)
    if detect(query).type is IocType.KEYWORD:
        raise ApiError(422, "not_an_indicator",
                       "Free text cannot be exported. Open an indicator, CVE or ATT&CK id, then export it.")
    refused: ExportRefused | None = None
    with ctx.session_scope() as session:
        indicator = resolve_query(session, query)
        try:
            if fmt == "stix":
                stix = export_stix(session, indicator, now=ctx.clock())
                body, media, filename, withheld = (json.dumps(stix.bundle, indent=2), "application/stix+json;version=2.1",
                                                   stix.filename, stix.withheld)
                detail = {"objects": len(stix.bundle["objects"])}
            else:
                md = export_markdown(session, indicator, now=ctx.clock())
                body, media, filename, withheld = md.text, "text/markdown; charset=utf-8", md.filename, md.withheld
                detail = {"lines": len(md.text.splitlines())}
        except ExportRefused as exc:
            refused = exc
        else:
            audit(ctx, request, user, f"export.{fmt}", session=session, target=indicator.lookup_key[:200],
                  detail={**detail, "withheld": withheld})
    if refused is not None:     # audited outside the request's transaction, so the entry is kept
        audit(ctx, request, user, f"export.{fmt}", outcome="failed", target=indicator.lookup_key[:200],
              detail={"reason": refused.code})
        raise ApiError(STATUS.get(refused.code, 422), refused.code, str(refused))
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="{filename}"',
                                                     "X-Banteay-Withheld": str(withheld)})


@router.post("/search/{fmt}", summary="Download a free-text search (summary and numbered references) as Markdown or STIX")
def search_export_route(fmt: Literal["markdown", "stix"], body: SearchExportIn, request: Request,
                        user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> Response:
    """ADR 0059. The page sends what it shows (summary paragraphs, the AI reading if one was asked for, the numbered references);
    this renders and sanitises it and adds nothing. An internal value is refused as in the case-file exports, and every export is
    audited (`export.search_markdown` / `export.search_stix`), because a file can leave the building."""
    q = clean_query(body.q)
    found = detect(q)
    if found.type is not IocType.KEYWORD and found.outbound_block_reason is not None:
        audit(ctx, request, user, f"export.search_{fmt}", outcome="failed", target=q[:200], detail={"reason": "internal_value"})
        raise ApiError(422, "internal_value", "Not exported: an internal or non-public value never leaves the building (ADR 0004).")
    try:
        out = render(fmt, body, now=ctx.clock(), user=user.username)
    except NothingToExport as exc:
        audit(ctx, request, user, f"export.search_{fmt}", outcome="failed", target=q[:200], detail={"reason": "nothing_to_export"})
        raise ApiError(422, "nothing_to_export", str(exc)) from exc
    audit(ctx, request, user, f"export.search_{fmt}", target=q[:200],
          detail={"references": out.parts, "ai": body.ai is not None, "chars": len(out.body)})
    return Response(out.body, media_type=out.media_type, headers={"Content-Disposition": f'attachment; filename="{out.filename}"'})
