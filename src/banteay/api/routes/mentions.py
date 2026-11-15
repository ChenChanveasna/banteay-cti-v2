"""Open-web mentions: GitHub, Telegram, telegra.ph, X, Facebook, Hudson Rock (ADR 0058).

  * `POST /mentions/search` asks the places (analysts and admins: it sends the query's text to third parties, like a source
    lookup). A post is someone's claim: nothing here is written to the database.
  * `GET /mentions` reads only what is held in memory for the query, for anyone with `intel:read`: nothing is sent.

As everywhere (ADR 0017), an answer about the query is a `status` in a 200 body.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from ...db.jsonsafe import json_safe
from ...pipeline import mentions as pm
from ...pipeline.lookup import ensure_sources
from ...sources import mentions as source
from ..deps import ApiContext, ApiError, SafeStr, audit, get_ctx, require
from ..security import CurrentUser
from .intel import MAX_QUERY, clean_query

router = APIRouter(tags=["mentions"])


@router.get("/mentions", summary="Open-web mentions held in memory for a query (nothing is sent)")
def held_route(q: str = Query(..., max_length=MAX_QUERY + 64), user: CurrentUser = Depends(require("intel:read")),
               ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    q = clean_query(q)
    with ctx.session_scope() as session:
        indicator, refusal = pm.gate(session, q)
    if refusal is not None:
        return json_safe(refusal.as_dict())
    assert indicator is not None
    held = pm.cached(indicator, now=ctx.clock())
    return json_safe((held or pm.MentionsOutcome("none", "The open-web search has not been run for this yet.")).as_dict())


class MentionsIn(BaseModel):
    q: SafeStr = Field(..., max_length=MAX_QUERY + 64)
    refresh: bool = False


@router.post("/mentions/search", summary="Mentions on GitHub, Telegram, X, Facebook and more: held answer if fresh, else ask")
def search_route(body: MentionsIn, request: Request, user: CurrentUser = Depends(require("lookup:fetch")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    q = clean_query(body.q)
    with ctx.session_scope() as session:
        indicator, refusal = pm.gate(session, q)
        searxng_on, places_off = pm.searxng_state(session)
    if refusal is not None:
        return json_safe(refusal.as_dict())
    assert indicator is not None
    out = pm.ask(indicator, refresh=body.refresh, now=ctx.clock(), searcher=ctx.mentions_searcher,   # the session is closed
                 searxng=searxng_on, disabled_places=places_off)
    if out.status in ("fetched", "error"):   # something was sent to third parties (or tried): audited; a held answer is not
        audit(ctx, request, user, "mentions.search", target=q[:200], outcome="ok" if out.status == "fetched" else "failed",
              detail={"status": out.status, "items": len(out.items), "searched": out.searched[:200],
                      "places": {p["name"]: p["status"] for p in out.providers}})
    return json_safe(out.as_dict())


# ------------------------------------------------------------------ SearXNG as a source: what is under it, and switches
def _searxng_tree(ctx: ApiContext) -> dict[str, Any]:
    from ...config import secret

    with ctx.session_scope() as session:
        on, places_off = pm.searxng_state(session)
    engines, error = source.searxng_engines()
    return {"enabled": on, "configured": bool(source.searxng_url()), "error": error,
            # Brave is asked instead of SearXNG while a key is set (ADR 0058): the tree says so rather than imply otherwise.
            "brave_instead": bool(secret("BRAVE_API_KEY")),
            "places": [{"name": label, "operator": operator, "hosts": list(hosts), "enabled": label not in places_off}
                       for label, operator, hosts in source.WEB_GROUPS],
            "engines": engines}


@router.get("/mentions/searxng", summary="What sits under SearXNG: the places it is asked about, the engines it asks, switches")
def searxng_route(user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """Read-only; nothing is searched. The engines are read from the running SearXNG's own `/config`."""
    return json_safe(_searxng_tree(ctx))


class PlaceIn(BaseModel):
    enabled: bool


@router.patch("/mentions/searxng/places/{place}", summary="Switch one place under SearXNG on or off (admin)")
def place_route(place: str, body: PlaceIn, request: Request, user: CurrentUser = Depends(require("source:admin")),
                ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """The place is asked or not by the open-web search, whether SearXNG or Brave answers for it. Held results are dropped so a
    place switched off does not keep appearing from memory."""
    names = {label for label, _, _ in source.WEB_GROUPS}
    if place not in names:
        raise ApiError(404, "not_found", f"There is no place {place[:64]!r} under SearXNG.")
    with ctx.session_scope() as session:
        row = ensure_sources(session).get(source.SLUG_SEARXNG)
        if row is None:
            raise ApiError(404, "not_found", "The SearXNG source is not registered.")
        off = {str(x) for x in (row.config or {}).get("disabled_places") or []}
        before = place not in off
        off.discard(place) if body.enabled else off.add(place)
        row.config = {**(row.config or {}), "disabled_places": sorted(off)}   # a new dict: JSONB changes are tracked on assignment
        audit(ctx, request, user, "source.update", session=session, target=f"{source.SLUG_SEARXNG}:{place}", outcome="ok",
              detail={"enabled": {"from": before, "to": body.enabled}})
    pm.clear_cache()
    return {"place": place, "enabled": body.enabled}
