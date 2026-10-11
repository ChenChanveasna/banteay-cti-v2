"""Scheduled searches (ADR 0022): save a query, run it every N hours, see what is new each time.

Anyone may read them (`intel:read`); creating, changing, running and deleting needs
`schedule:write` (analysts and admins), because a run of an indicator watch asks the sources again
and spends quota. Switching a schedule's Telegram alerts (`notify`) on or off also needs
`alert:admin` (admins only, ADR 0028): it decides what data is sent to a third party. Runs happen on the scheduler thread in `banteay serve`; "Run now" runs one in the
request (a new indicator can take up to the lookup timeout, 45 s).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from ...db.jsonsafe import json_safe
from ...db.models import Job, ScheduledSearch
from ...pipeline import run_schedule
from ...repository.schedules import (
    ScheduleError,
    create_schedule,
    delete_schedule,
    get_schedule,
    list_schedules,
    run_hits,
    schedule_runs,
    update_schedule,
)
from ..deps import ApiContext, ApiError, SafeStr, audit, get_ctx, require
from ..security import CurrentUser
from .intel import MAX_QUERY, clean_query

router = APIRouter(prefix="/schedules", tags=["schedules"])


class ScheduleIn(BaseModel):
    name: SafeStr = Field(min_length=1, max_length=200)
    query: SafeStr = Field(min_length=1, max_length=MAX_QUERY)
    every_hours: int = Field(24, ge=1, le=720, description="1 hour to 30 days")
    refresh: bool = Field(True, description="ask the sources again each run (indicator watches; spends quota)")
    run_now: bool = Field(False, description="run once straight away (the baseline)")
    notify: bool = Field(False, description="send Telegram alerts for this schedule (admins only)")


class SchedulePatch(BaseModel):
    name: SafeStr | None = Field(None, min_length=1, max_length=200)
    every_hours: int | None = Field(None, ge=1, le=720)
    refresh: bool | None = None
    is_active: bool | None = None
    notify: bool | None = Field(None, description="Telegram alerts on/off (admins only)")


def _need_alert_admin(ctx: ApiContext, request: Request, user: CurrentUser, schedule: str) -> None:
    """Only an admin may switch alerts: it decides what leaves for Telegram. Refusals are audited."""
    if "alert:admin" not in user.permissions:
        audit(ctx, request, user, "schedule.notify", target=schedule, outcome="denied")
        raise ApiError(403, "forbidden", "Only an admin can switch Telegram alerts on or off.")


def _view(s: ScheduledSearch) -> dict[str, Any]:
    return {"id": s.id, "name": s.name, "query": s.query, "every_hours": s.every_seconds // 3600, "refresh": s.refresh,
            "is_active": s.is_active, "notify": s.notify, "created_at": s.created_at, "next_run_at": s.next_run_at}


def _alert_view(alert: Any) -> dict[str, Any] | None:
    """The Telegram alert result for a run (ADR 0028), without the chat id: readers see whether it
    went, not where."""
    return {k: alert.get(k) for k in ("status", "reason", "at")} if isinstance(alert, dict) else None


def _run_view(job: Job) -> dict[str, Any]:
    return {"job_id": job.id, "status": job.status, "summary": job.parameters.get("summary")}


def _or_404(session: Any, schedule_id: int) -> ScheduledSearch:
    s = get_schedule(session, schedule_id)
    if s is None:
        raise ApiError(404, "not_found", f"There is no scheduled search {schedule_id}.")
    return s


def _run(ctx: ApiContext, session: Any, s: ScheduledSearch) -> Job:
    return run_schedule(session, s, trigger="manual", adapters=ctx.adapters(), key_for=ctx.key_for, now=ctx.clock(),
                        nvd_adapter=ctx.nvd_adapter)


@router.get("", summary="Every scheduled search with its last run")
def list_route(user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        rows = list_schedules(session)
    return json_safe({"schedules": [{**r, "every_hours": r.pop("every_seconds") // 3600} for r in rows]})


@router.post("", status_code=201, summary="Save a query to run on an interval")
def create_route(body: ScheduleIn, request: Request, user: CurrentUser = Depends(require("schedule:write")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    query = clean_query(body.query)
    if body.notify:
        _need_alert_admin(ctx, request, user, body.name)
    with ctx.session_scope() as session:
        try:
            s = create_schedule(session, name=body.name, query=query, every_seconds=body.every_hours * 3600,
                                refresh=body.refresh, created_by=user.id, now=ctx.clock(), notify=body.notify)
        except ScheduleError as exc:
            raise ApiError(422, "bad_schedule", str(exc)) from None
        audit(ctx, request, user, "schedule.create", session=session, target=s.name,
              detail={"schedule_id": s.id, "query": query[:200], "every_hours": body.every_hours, "refresh": body.refresh,
                      "notify": body.notify})
        out = _view(s)
        if body.run_now:
            out["run"] = _run_view(_run(ctx, session, s))
            out["next_run_at"] = s.next_run_at
    return json_safe(out)


# Declared before "/{schedule_id}" so the literal path is matched first (v1 lost a day to that order).
@router.get("/runs/{job_id}", summary="One run: what it found, what is new, the assessment")
def run_route(job_id: int, user: CurrentUser = Depends(require("intel:read")),
              ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        job = session.get(Job, job_id)
        if job is None or job.kind != "scheduled":
            raise ApiError(404, "not_found", f"There is no scheduled run {job_id}.")
        s = get_schedule(session, int(job.parameters.get("schedule_id", 0)))
        return json_safe({
            "job_id": job.id, "status": job.status, "trigger": job.trigger, "started_at": job.started_at,
            "finished_at": job.finished_at, "duration_ms": job.duration_ms, "events": job.events,
            "summary": job.parameters.get("summary"), "alert": _alert_view(job.parameters.get("alert")),
            "schedule": _view(s) if s else None,
            "hits": [{"kind": h.kind, "ref_id": h.ref_id, "label": h.label, "detail": h.detail, "is_new": h.is_new}
                     for h in run_hits(session, job.id)]})


@router.get("/{schedule_id}", summary="One scheduled search and its runs, newest first")
def get_route(schedule_id: int, limit: int = Query(50, ge=1, le=200),
              user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        s = _or_404(session, schedule_id)
        runs = [{**r, "alert": _alert_view(r.get("alert"))} for r in schedule_runs(session, s.id, limit=limit)]
        return json_safe({**_view(s), "runs": runs})


@router.patch("/{schedule_id}", summary="Rename, retime, pause or resume a scheduled search")
def patch_route(schedule_id: int, body: SchedulePatch, request: Request,
                user: CurrentUser = Depends(require("schedule:write")), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    if body.notify is not None:        # before the transaction, so the refusal's audit entry is kept
        _need_alert_admin(ctx, request, user, f"schedule {schedule_id}")
    with ctx.session_scope() as session:
        s = _or_404(session, schedule_id)
        try:
            changed = update_schedule(session, s, name=body.name, refresh=body.refresh, is_active=body.is_active,
                                      notify=body.notify,
                                      every_seconds=body.every_hours * 3600 if body.every_hours else None, now=ctx.clock())
        except ScheduleError as exc:
            raise ApiError(422, "bad_schedule", str(exc)) from None
        if changed:
            audit(ctx, request, user, "schedule.update", session=session, target=s.name,
                  detail={"schedule_id": s.id, "changed": {k: getattr(s, k) for k in changed}})
        return json_safe(_view(s))


@router.delete("/{schedule_id}", status_code=204, summary="Delete a scheduled search and its runs")
def delete_route(schedule_id: int, request: Request, user: CurrentUser = Depends(require("schedule:write")),
                 ctx: ApiContext = Depends(get_ctx)) -> None:
    with ctx.session_scope() as session:
        s = _or_404(session, schedule_id)
        name = s.name
        delete_schedule(session, s)
        audit(ctx, request, user, "schedule.delete", session=session, target=name, detail={"schedule_id": schedule_id})


@router.post("/{schedule_id}/run", summary="Run a scheduled search now (may ask the sources)")
def run_now_route(schedule_id: int, request: Request, user: CurrentUser = Depends(require("schedule:write")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        s = _or_404(session, schedule_id)
        job = _run(ctx, session, s)
        audit(ctx, request, user, "schedule.run", session=session, target=s.name,
              detail={"schedule_id": s.id, "job_id": job.id, "status": job.status})
        return json_safe(_run_view(job))
