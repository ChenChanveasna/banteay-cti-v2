"""News headlines and stored related findings for a search (ADR 0052).

  * `POST /news/search` asks the news search (analysts and admins: it sends the query's text to a third party, like
    a source lookup). A headline is a publisher's claim: nothing here is written to the database.
  * `GET /news` reads only what is held in memory for the query, for anyone with `intel:read`: nothing is sent.
  * `GET /related` is the stored-data half: for a sub-domain, reports and dark-web links already in the database
    that are about its parent organisation. It sends nothing.

As everywhere (ADR 0017), an answer about the query is a `status` in a 200 body.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from ...db.jsonsafe import json_safe
from ...pipeline import news as pn
from ...pipeline.related import related_for
from ..deps import ApiContext, SafeStr, audit, get_ctx, require
from ..security import CurrentUser
from .intel import MAX_QUERY, clean_query

router = APIRouter(tags=["news"])


@router.get("/news", summary="Headlines held in memory for a query (nothing is sent)")
def held_route(q: str = Query(..., max_length=MAX_QUERY + 64), user: CurrentUser = Depends(require("intel:read")),
               ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    q = clean_query(q)
    with ctx.session_scope() as session:
        indicator, refusal = pn.gate(session, q)
    if refusal is not None:
        return json_safe(refusal.as_dict())
    assert indicator is not None
    held = pn.cached(indicator, now=ctx.clock())
    return json_safe((held or pn.NewsOutcome("none", "No news search has been made for this yet.")).as_dict())


class NewsIn(BaseModel):
    q: SafeStr = Field(..., max_length=MAX_QUERY + 64)
    refresh: bool = False


@router.post("/news/search", summary="Headlines that mention the query: held answer if fresh, else ask the news search")
def search_route(body: NewsIn, request: Request, user: CurrentUser = Depends(require("lookup:fetch")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    q = clean_query(body.q)
    with ctx.session_scope() as session:
        indicator, refusal = pn.gate(session, q)
    if refusal is not None:
        return json_safe(refusal.as_dict())
    assert indicator is not None
    out = pn.ask(indicator, refresh=body.refresh, now=ctx.clock(), searcher=ctx.news_searcher)   # the session is closed
    if out.status in ("fetched", "error"):   # something was sent to a third party (or tried): audited; a held answer is not
        audit(ctx, request, user, "news.search", target=q[:200], outcome="ok" if out.status == "fetched" else "failed",
              detail={"status": out.status, "items": len(out.items), "searched": out.searched[:200]})
    return json_safe(out.as_dict())


@router.get("/related", summary="Stored reports and dark-web links about the parent organisation of a sub-domain")
def related_route(q: str = Query(..., max_length=MAX_QUERY + 64), links: bool = True,
                  user: CurrentUser = Depends(require("intel:read")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`links=false`: the person has the Tor switch off, so no stored dark-web link is read for them (ADR 0045)."""
    q = clean_query(q)
    with ctx.session_scope() as session:
        return json_safe(related_for(session, q, links=links))
