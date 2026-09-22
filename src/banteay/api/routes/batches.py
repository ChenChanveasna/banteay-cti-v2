"""Bulk triage: paste many indicators, get one job that is looked up in the background.

A batch can take a long time (VirusTotal's free tier is 4 requests a minute), so creating one
returns at once (202) and the lookups run on a background thread; the UI polls
`GET /batches/{id}`. The batch is resumable by design (ADR 0014): if the server stops, or a source
runs out of quota for longer than the batch is willing to wait, `POST /batches/{id}/resume`
continues exactly where it stopped.
"""

from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from ...pipeline import (
    BatchInputError,
    batch_report,
    cancel_batch,
    create_batch,
    list_batches,
    parse_batch_input,
)
from ...pipeline.batch import FINISHED
from ..deps import ApiContext, ApiError, SafeStr, audit, get_ctx, require
from ..security import CurrentUser

router = APIRouter(prefix="/batches", tags=["batches"])

#: The largest paste accepted, in characters (the line count is capped by BANTEAY_BATCH_MAX_TARGETS).
MAX_BATCH_TEXT = 1_000_000
_CSV_COLUMNS = ["line", "raw_input", "status", "ioc_type", "lookup_key", "verdict", "score", "confidence", "note"]


class BatchIn(BaseModel):
    text: SafeStr = Field(min_length=1, max_length=MAX_BATCH_TEXT, description="one indicator per line")
    refresh: bool = False
    label: SafeStr | None = Field(None, max_length=200)


def _report(session: Any, job_id: int) -> Any:
    try:
        return batch_report(session, job_id)
    except ValueError:
        raise ApiError(404, "not_found", f"There is no batch {job_id}.") from None


@router.get("", summary="Recent batches with their progress")
def list_route(limit: int = Query(20, ge=1, le=200), user: CurrentUser = Depends(require("intel:read")),
               ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    from ...db.jsonsafe import json_safe

    with ctx.session_scope() as session:
        return {"batches": json_safe(list_batches(session, limit=limit))}


@router.post("", status_code=202, summary="Store a batch and start looking it up in the background")
def create_route(body: BatchIn, request: Request, user: CurrentUser = Depends(require("batch:write")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        try:
            created = create_batch(session, parse_batch_input(body.text), refresh=body.refresh,
                                   label=(body.label or "").strip() or None, now=ctx.clock())
        except BatchInputError as exc:
            raise ApiError(422, "bad_batch", str(exc)) from None
        audit(ctx, request, user, "batch.create", session=session, target=f"batch {created.job_id}",
              detail={"total": created.total, "pending": created.pending, "refresh": body.refresh})
    # committed: the background worker's own session can now see the batch
    ctx.start_batch(ctx, created.job_id)
    return {"id": created.job_id, "total": created.total, "pending": created.pending,
            "duplicates": created.duplicates, "invalid": created.invalid, "status": "queued"}


@router.get("/{job_id}", summary="Every line of a batch, where it stands and its verdict (JSON or CSV)")
def report_route(job_id: int, format: str = Query("json", pattern="^(json|csv)$"),
                 user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> Any:
    with ctx.session_scope() as session:
        report = _report(session, job_id)
    if format == "json":
        return report.as_dict()
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(_CSV_COLUMNS)
    for r in report.rows:
        cells = ["" if r[c] is None else r[c] for c in _CSV_COLUMNS]
        # A cell starting with = + - @ is a formula to a spreadsheet: indicators and notes are
        # untrusted text, so prefix a quote (CSV injection).
        writer.writerow(["'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" and v else v for v in cells])
    return Response(out.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="banteay-batch-{job_id}.csv"'})


@router.post("/{job_id}/resume", status_code=202, summary="Continue a paused, stopped or interrupted batch")
def resume_route(job_id: int, request: Request, user: CurrentUser = Depends(require("batch:write")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        report = _report(session, job_id)
        if report.job["status"] in FINISHED:
            raise ApiError(409, "batch_finished", f"Batch {job_id} is already {report.job['status']}.")
        audit(ctx, request, user, "batch.resume", session=session, target=f"batch {job_id}")
    ctx.start_batch(ctx, job_id)
    return {"id": job_id, "status": "resuming"}


@router.post("/{job_id}/cancel", summary="Stop a batch; lines already looked up are kept")
def cancel_route(job_id: int, request: Request, user: CurrentUser = Depends(require("batch:write")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        _report(session, job_id)
        cancelled = cancel_batch(session, job_id)
        audit(ctx, request, user, "batch.cancel", session=session, target=f"batch {job_id}",
              detail={"cancelled": cancelled})
    return {"id": job_id, "cancelled": cancelled}
