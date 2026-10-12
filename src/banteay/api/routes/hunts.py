"""Retro-hunt: paste a log, see which of its indicators the database already knows (ADR 0033).

Database only, so a hunt answers at once (no background job, no quota) and nothing from the log
is sent to any source. Running one needs `batch:write` (analysts and admins: it is triage work
and it writes a job); reading past hunts needs `intel:read`.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from ...pipeline import HuntInputError, hunt, hunt_report, list_hunts
from ...pipeline.hunt import MAX_INPUT_BYTES
from ..deps import ApiContext, ApiError, SafeStr, audit, get_ctx, require
from ..security import CurrentUser

router = APIRouter(prefix="/hunts", tags=["hunts"])


class HuntIn(BaseModel):
    text: SafeStr = Field(min_length=1, max_length=MAX_INPUT_BYTES, description="the log, as pasted")
    label: SafeStr | None = Field(None, max_length=200)


@router.get("", summary="Recent retro-hunts with their counts")
def list_route(limit: int = Query(20, ge=1, le=200), user: CurrentUser = Depends(require("intel:read")),
               ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        return {"hunts": list_hunts(session, limit=limit)}


@router.post("", summary="Match the indicators in a log against the database (sends nothing out)")
def create_route(body: HuntIn, request: Request, user: CurrentUser = Depends(require("batch:write")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        try:
            result = hunt(session, body.text, label=(body.label or "").strip() or None, trigger="api", now=ctx.clock())
        except HuntInputError as exc:
            raise ApiError(422, "bad_hunt", str(exc)) from None
        audit(ctx, request, user, "hunt.run", session=session, target=f"hunt {result['id']}",
              detail={"lines": result["lines"], "known": result["known"], "flagged": result["flagged"]})
    return result


@router.get("/{job_id}", summary="A recorded hunt, with the verdicts as they were when it ran")
def report_route(job_id: int, user: CurrentUser = Depends(require("intel:read")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        report = hunt_report(session, job_id)
    if report is None:
        raise ApiError(404, "not_found", f"There is no hunt {job_id}.")
    return report
