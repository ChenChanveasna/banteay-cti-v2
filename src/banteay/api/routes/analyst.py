"""The team's own word on a node: verdict, notes, tags (ADR 0025).

Anyone may read them; they come back inside every case file (`casefile.analyst`). Writing needs
`annotation:write` (analysts and admins). A note can be deleted by its author or by an admin. Every
write is audited with the node's lookup key, so the audit log alone says who changed what.

Nodes are addressed by id (`casefile.node_id`): a verdict is about one stored thing, never about
whatever a free-text query happens to resolve to.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import text

from ...db.jsonsafe import json_safe
from ...repository.annotations import (
    MAX_NOTE,
    MAX_REASON,
    AnnotationError,
    add_note,
    add_tag,
    all_tags,
    annotations_for,
    current_verdict,
    delete_note,
    get_note,
    list_activity,
    list_decisions,
    normalise_tag,
    remove_tag,
    set_verdict,
)
from ..deps import ApiContext, ApiError, SafeStr, audit, get_ctx, require
from ..security import CurrentUser

router = APIRouter(tags=["annotations"])


class VerdictIn(BaseModel):
    verdict: Literal["malicious", "suspicious", "benign"] | None = Field(
        ..., description="null withdraws the current analyst verdict")
    reason: SafeStr = Field(min_length=1, max_length=MAX_REASON)


class NoteIn(BaseModel):
    body: SafeStr = Field(min_length=1, max_length=MAX_NOTE)


def _lookup_key(session: Any, node_id: int) -> str:
    key = session.execute(text("SELECT lookup_key FROM nodes WHERE id = :n"), {"n": node_id}).scalar()
    if key is None:
        raise ApiError(404, "not_found", f"There is no node {node_id}.")
    return str(key)


@router.post("/nodes/{node_id}/verdict", status_code=201, summary="Give an indicator the team's verdict (or withdraw it)")
def verdict_route(node_id: int, body: VerdictIn, request: Request,
                  user: CurrentUser = Depends(require("annotation:write")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        key = _lookup_key(session, node_id)
        before = current_verdict(session, node_id)
        try:
            row = set_verdict(session, node_id, verdict=body.verdict, reason=body.reason, user_id=user.id,
                              username=user.username, now=ctx.clock())
        except AnnotationError as exc:
            raise ApiError(422, "bad_verdict", str(exc)) from None
        audit(ctx, request, user, "analyst.verdict" if body.verdict else "analyst.verdict_withdraw", session=session,
              target=key, detail={"verdict_id": row.id, "verdict": body.verdict,
                                  "previous": before["verdict"] if before else None, "reason": row.reason[:200]})
        return json_safe(annotations_for(session, node_id))


@router.post("/nodes/{node_id}/notes", status_code=201, summary="Add a note for colleagues")
def note_route(node_id: int, body: NoteIn, request: Request, user: CurrentUser = Depends(require("annotation:write")),
               ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        key = _lookup_key(session, node_id)
        try:
            note = add_note(session, node_id, body=body.body, user_id=user.id, username=user.username, now=ctx.clock())
        except AnnotationError as exc:
            raise ApiError(422, "bad_note", str(exc)) from None
        audit(ctx, request, user, "analyst.note_add", session=session, target=key,
              detail={"note_id": note.id, "body": note.body[:200]})
        return json_safe(annotations_for(session, node_id))


@router.delete("/notes/{note_id}", status_code=204, summary="Delete a note (its author or an admin)")
def delete_note_route(note_id: int, request: Request, user: CurrentUser = Depends(require("annotation:write")),
                      ctx: ApiContext = Depends(get_ctx)) -> Response:
    with ctx.session_scope() as session:
        note = get_note(session, note_id)
        if note is None:
            raise ApiError(404, "not_found", f"There is no note {note_id}.")
        key = _lookup_key(session, note.node_id)
        if note.user_id != user.id and user.role != "admin":
            audit(ctx, request, user, "access.denied", target=key, outcome="denied",
                  detail={"note_id": note_id, "reason": "not the author"})
            raise ApiError(403, "forbidden", "Only the note's author or an admin can delete it.")
        audit(ctx, request, user, "analyst.note_delete", session=session, target=key,
              detail={"note_id": note_id, "author": note.username, "body": note.body[:200]})
        delete_note(session, note)
    return Response(status_code=204)


@router.put("/nodes/{node_id}/tags/{tag}", summary="Tag a node (adding it twice is harmless)")
def add_tag_route(node_id: int, tag: str, request: Request, user: CurrentUser = Depends(require("annotation:write")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        key = _lookup_key(session, node_id)
        try:
            tag, created = add_tag(session, node_id, tag, user_id=user.id, username=user.username)
        except AnnotationError as exc:
            raise ApiError(422, "bad_tag", str(exc)) from None
        if created:
            audit(ctx, request, user, "analyst.tag_add", session=session, target=key, detail={"tag": tag})
        return json_safe(annotations_for(session, node_id))


@router.delete("/nodes/{node_id}/tags/{tag}", summary="Remove a tag from a node")
def remove_tag_route(node_id: int, tag: str, request: Request, user: CurrentUser = Depends(require("annotation:write")),
                     ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        key = _lookup_key(session, node_id)
        try:
            tag = normalise_tag(tag)
            removed = remove_tag(session, node_id, tag)
        except AnnotationError as exc:
            raise ApiError(422, "bad_tag", str(exc)) from None
        if not removed:
            raise ApiError(404, "not_found", f"{key} has no tag {tag!r}.")
        audit(ctx, request, user, "analyst.tag_remove", session=session, target=key, detail={"tag": tag})
        return json_safe(annotations_for(session, node_id))


@router.get("/tags", summary="Every tag in use, with how many nodes carry it")
def tags_route(user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        return {"tags": all_tags(session)}


@router.get("/analyst/decisions", summary="Every indicator the team has decided, newest first")
def decisions_route(verdict: Literal["malicious", "suspicious", "benign"] | None = None, disagreeing: bool = False,
                    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1_000_000),
                    user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`disagreeing=true`: only where the analyst and the sources differ (false positives, confirmed
    threats the sources missed)."""
    with ctx.session_scope() as session:
        items, total = list_decisions(session, verdict=verdict, disagreeing=disagreeing, limit=limit, offset=offset)
    return json_safe({"items": items, "total": total, "limit": limit, "offset": offset})


@router.get("/analyst/activity", summary="Every verdict change and note, newest first")
def activity_route(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0, le=1_000_000),
                   user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        items, total = list_activity(session, limit=limit, offset=offset)
    return json_safe({"items": items, "total": total, "limit": limit, "offset": offset})
