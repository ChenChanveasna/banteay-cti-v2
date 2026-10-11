"""Telegram alerts, admin side (ADR 0028): is it configured, which group is the team chat, test it.

All of it needs `alert:admin` (admins only): the team chat decides where data leaves Banteay to.
The bot token is never returned, only whether it is set and usable.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request

from ...alerts import token_problem
from ...db.jsonsafe import json_safe
from ...pipeline.alerts import TOKEN_KEY, alerts_status, discover_chats, send_test
from ...repository.alert_chats import AlertChatError, use_chat
from ..deps import ApiContext, ApiError, audit, get_ctx, require
from ..security import CurrentUser

router = APIRouter(prefix="/admin/alerts", tags=["admin"])


@router.get("", summary="Telegram alerts: configured or not, the team chat, other groups the bot is in")
def status_route(user: CurrentUser = Depends(require("alert:admin")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        return json_safe(alerts_status(session, key_for=ctx.key_for))


@router.post("/discover", summary="Read the bot's updates now and record the groups it joined or left")
def discover_route(user: CurrentUser = Depends(require("alert:admin")),
                   ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        found = discover_chats(session, client=ctx.telegram_client, key_for=ctx.key_for, now=ctx.clock())
        if found.error:
            if token_problem(ctx.key_for(TOKEN_KEY)):
                raise ApiError(409, "not_configured", found.error)
            raise ApiError(502, "telegram_error", found.error)
        return json_safe({**alerts_status(session, key_for=ctx.key_for), "changes": found.changes})


@router.post("/chats/{chat_id}/use", summary="Make this group the team chat (the current one becomes a candidate)")
def use_route(chat_id: int, request: Request, user: CurrentUser = Depends(require("alert:admin")),
              ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        try:
            chat = use_chat(session, chat_id, now=ctx.clock())
        except AlertChatError as exc:
            raise ApiError(404, "not_found", str(exc)) from None
        audit(ctx, request, user, "alert.use_chat", session=session, target=chat.title or str(chat_id),
              detail={"chat_id": chat_id})
        return json_safe(alerts_status(session, key_for=ctx.key_for))


@router.post("/test", summary="Send a short test message to the team chat")
def test_route(request: Request, user: CurrentUser = Depends(require("alert:admin")),
               ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        result = send_test(session, client=ctx.telegram_client, key_for=ctx.key_for, now=ctx.clock())
        audit(ctx, request, user, "alert.test", session=session, outcome="ok" if result["status"] == "sent" else "failed",
              target=(result.get("chat") or {}).get("title", ""), detail={"reason": result.get("reason", "")[:300]})
        return json_safe(result)
