"""Dark-web search through Tor (ADR 0045).

Two switches, deliberately separate:
  * the admin's master switch - `sources.is_enabled` for `darkweb`, flipped in Administration -> Sources
    (`PATCH /sources/darkweb`). Off: nothing here sends or shows anything.
  * each person's own choice to include it in their searches, kept in their browser. The UI only calls
    these routes when that person has it on, so someone who has it off never sends a query to Tor and
    never reads a stored link (a call without the choice would simply not be made).

Reading what is stored needs `intel:read`; asking Tor (spends a request, sends the text to twelve
third-party engines) needs `lookup:fetch`, like a source lookup. As everywhere (ADR 0017), an answer
about the query is a `status` in a 200 body; an HTTP error means the request could not be handled.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from ...db.jsonsafe import json_safe
from ...pipeline.darkweb import engine_health, is_enabled, search_darkweb, stored_view
from ...sources.darkweb import ENGINES, INACTIVE, tor_status
from ..deps import ApiContext, SafeStr, audit, get_ctx, require
from ..security import CurrentUser
from .intel import MAX_QUERY, clean_query

router = APIRouter(prefix="/darkweb", tags=["darkweb"])


@router.get("/status", summary="Is the dark-web search switched on, and is Tor reachable?")
def status_route(deep: bool = False, user: CurrentUser = Depends(require("intel:read")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`enabled` is the admin's master switch. Tor is only probed when it is on. `deep` really fetches
    check.torproject.org through the proxy (several seconds), so only an admin may ask for it; for anyone
    else, and by default, it is one TCP connection."""
    from ...config import settings

    with ctx.session_scope() as session:
        enabled = is_enabled(session)
    tor = tor_status(deep=deep and user.can("source:admin"), timeout=2.0) if enabled else None
    return {"enabled": enabled, "engines": len(ENGINES) - len(INACTIVE), "cache_seconds": settings.darkweb_cache_seconds,
            "cooldown_seconds": settings.darkweb_cooldown_seconds,
            "tor": None if tor is None else {"configured": tor.configured, "reachable": tor.reachable,
                                             "is_tor": tor.is_tor, "detail": tor.detail}}


@router.get("/engines", summary="Each dark-web engine over recent searches: answers, failures, links, ads, speed")
def engines_route(days: int = Query(7, ge=1, le=90), user: CurrentUser = Depends(require("intel:read")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """From the stored searches' engine reports (ADR 0049): nothing is sent to Tor."""
    with ctx.session_scope() as session:
        return json_safe({"days": days, "engines": engine_health(session, days=days, now=ctx.clock())})


@router.get("", summary="The stored dark-web links for a query (database only: nothing is sent to Tor)")
def stored_route(q: str = Query(..., max_length=MAX_QUERY + 64), user: CurrentUser = Depends(require("intel:read")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    q = clean_query(q)
    with ctx.session_scope() as session:
        return json_safe(stored_view(session, q, now=ctx.clock()).as_dict())


class SearchIn(BaseModel):
    q: SafeStr = Field(..., max_length=MAX_QUERY + 64)
    refresh: bool = False


@router.post("/search", summary="Serve the stored search if it is fresh; otherwise ask Tor (analysts and admins)")
def search_route(body: SearchIn, request: Request, user: CurrentUser = Depends(require("lookup:fetch")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """Takes up to about a minute when Tor is asked. A fresh stored search is served without asking."""
    q = clean_query(body.q)
    with ctx.session_scope() as session:
        outcome = search_darkweb(session, q, user_id=user.id, refresh=body.refresh, now=ctx.clock(),
                                 searcher=ctx.darkweb_searcher)
        if outcome.status in ("fetched", "unreachable") and outcome.message != "":
            # Something was sent to third parties (or tried): that is audited, a stored answer is not.
            audit(ctx, request, user, "darkweb.search", session=session, target=q[:200],
                  outcome="ok" if outcome.status == "fetched" else "failed",
                  detail={"refresh": body.refresh, "status": outcome.status,
                          "hits": (outcome.search or {}).get("hit_count")})
        return json_safe(outcome.as_dict())
