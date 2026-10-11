"""STIX 2.1 export of a case file (ADR 0029): GET /export/stix?q=<indicator>.

Anyone logged in may export (`intel:read`): the file holds only what the case file already shows,
from the database, and spends no quota. Internal values and TLP:AMBER/RED data are never in it.
Every export is audited, because a file can leave the building.
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response

from ...indicators import IocType, detect
from ...pipeline.stix import ExportRefused, export_stix
from ..deps import ApiContext, ApiError, audit, get_ctx, require
from ..security import CurrentUser
from .intel import MAX_QUERY, clean_query

router = APIRouter(prefix="/export", tags=["export"])
STATUS = {"not_found": 404, "restricted_tlp": 403, "internal_value": 422, "unsupported_type": 422}


@router.get("/stix", summary="Download an indicator's case file as a STIX 2.1 bundle (database only)")
def stix_route(request: Request, q: str = Query(..., max_length=MAX_QUERY + 64),
               user: CurrentUser = Depends(require("intel:read")), ctx: ApiContext = Depends(get_ctx)) -> Response:
    indicator = detect(clean_query(q))
    if indicator.type is IocType.KEYWORD:
        raise ApiError(422, "not_an_indicator",
                       "Free text cannot be exported. Open an indicator, CVE or ATT&CK id, then export it.")
    refused: ExportRefused | None = None
    with ctx.session_scope() as session:
        try:
            out = export_stix(session, indicator, now=ctx.clock())
        except ExportRefused as exc:
            refused = exc
        else:
            audit(ctx, request, user, "export.stix", session=session, target=indicator.lookup_key[:200],
                  detail={"objects": len(out.bundle["objects"]), "withheld": out.withheld})
    if refused is not None:     # audited outside the request's transaction, so the entry is kept
        audit(ctx, request, user, "export.stix", outcome="failed", target=indicator.lookup_key[:200],
              detail={"reason": refused.code})
        raise ApiError(STATUS.get(refused.code, 422), refused.code, str(refused))
    return Response(json.dumps(out.bundle, indent=2), media_type="application/stix+json;version=2.1",
                    headers={"Content-Disposition": f'attachment; filename="{out.filename}"',
                             "X-Banteay-Withheld": str(out.withheld)})
