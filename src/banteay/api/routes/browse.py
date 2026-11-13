"""Browse what is stored: feed reports, CVEs (KEV + NVD), indicators, named entities.

Read-only and database-only (`intel:read`, so a viewer may browse; nothing here spends quota).
The queries are in `repository.browse`; this module only turns query parameters into its filters.
Each list returns `{"items": [...], "total": N, "limit": L, "offset": O}`.
"""

from __future__ import annotations

import datetime as dt
from enum import StrEnum
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query

from ...indicators.types import EntityType, IocType
from ...repository.browse import (
    BrowseError,
    Page,
    attack_matrix,
    dashboard_counts,
    list_cves,
    list_entities,
    list_observables,
    list_reports,
    report_detail,
)
from ...sources.attack import ATTRIBUTION as ATTACK_ATTRIBUTION
from ..deps import ApiContext, ApiError, get_ctx, require, unmark_synthetic
from ..security import CurrentUser

router = APIRouter(tags=["browse"])

# Enums (not plain strings) so /api/docs shows a dropdown of the values that exist.
ObsType = StrEnum("ObsType", {t.name: t.value for t in IocType if t is not IocType.KEYWORD})  # type: ignore[misc]
EntType = StrEnum("EntType", {t.name: t.value for t in EntityType})  # type: ignore[misc]
Verdict = Literal["malicious", "suspicious", "benign", "unknown"]
Limit = Query(50, ge=1, le=200)
Offset = Query(0, ge=0, le=1_000_000)
Term = Query(None, max_length=200)


def _page(fn: Any, ctx: ApiContext, **filters: Any) -> dict[str, Any]:
    with ctx.session_scope() as session:
        try:
            page: Page = fn(session, **filters)
        except BrowseError as exc:
            raise ApiError(422, "bad_filter", str(exc)) from None
    out = page.as_dict()
    unmark_synthetic(out["items"])
    # ATT&CK data on screen must carry MITRE's attribution (NOTICE.md)
    if any(str(i.get("type", "")).startswith("attack_") for i in page.items):
        out["attribution"] = ATTACK_ATTRIBUTION
    return out


@router.get("/reports", summary="Feed reports (RSS posts, advisories), newest first")
def reports_route(q: str | None = Term, source: str | None = Query(None, max_length=64),
                  since: dt.datetime | None = None, until: dt.datetime | None = None,
                  has_indicators: bool | None = None,
                  sort: Literal["newest", "oldest", "ingested"] = "newest",
                  limit: int = Limit, offset: int = Offset,
                  user: CurrentUser = Depends(require("intel:read")),
                  ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`q` searches the title and summary by words (`lockbit healthcare`, `"new victim"`, `-test`).
    `source` is a feed slug (see GET /feeds)."""
    return _page(list_reports, ctx, q=q, source=source, since=since, until=until,
                 has_indicators=has_indicators, sort=sort, limit=limit, offset=offset)


@router.get("/reports/{report_id}", summary="One report and every indicator it mentions")
def report_route(report_id: int, user: CurrentUser = Depends(require("intel:read")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    from ...db.jsonsafe import json_safe

    with ctx.session_scope() as session:
        report = report_detail(session, report_id)
    if report is None:
        raise ApiError(404, "not_found", f"There is no report {report_id}.")
    out = json_safe(report)
    if any(str(m.get("type", "")).startswith("attack_") for m in report["mentions"]):
        out["attribution"] = ATTACK_ATTRIBUTION
    return out


@router.get("/cves", summary="Vulnerabilities from CISA KEV, NVD and EPSS, with patch-priority filters")
def cves_route(q: str | None = Term, kev: bool | None = None, ransomware: bool | None = None,
               min_cvss: float | None = Query(None, ge=0, le=10),
               due_before: dt.date | None = None, added_since: dt.date | None = None,
               min_epss: float | None = Query(None, ge=0, le=1),
               sort: Literal["added", "due", "cvss", "epss", "newest"] = "added",
               limit: int = Limit, offset: int = Offset,
               user: CurrentUser = Depends(require("intel:read")),
               ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`q` matches a CVE id, vendor, product or name at the start of a word (`fortinet`,
    `CVE-2021-44228`), or words of the description. `ransomware=true`: CISA says it is used in
    ransomware campaigns. `due_before`: CISA's deadline for US federal agencies to patch.
    `min_epss` (0-1) / `sort=epss`: FIRST's probability of exploitation in the next 30 days."""
    return _page(list_cves, ctx, q=q, kev=kev, ransomware=ransomware, min_cvss=min_cvss,
                 due_before=due_before, added_since=added_since, min_epss=min_epss, sort=sort,
                 limit=limit, offset=offset)


@router.get("/observables", summary="Indicators in the database (IPs, domains, URLs, hashes...)")
def observables_route(q: str | None = Term, type: ObsType | None = None, verdict: Verdict | None = None,
                      min_score: int | None = Query(None, ge=0, le=100), include_synthetic: bool = True,
                      sort: Literal["last_seen", "score", "first_seen", "value"] = "last_seen",
                      analyst_verdict: Literal["malicious", "suspicious", "benign", "none"] | None = None,
                      tag: str | None = Query(None, max_length=50),
                      limit: int = Limit, offset: int = Offset,
                      user: CurrentUser = Depends(require("intel:read")),
                      ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`q` is any part of the value (`154.23`, `.cn`). The verdict is the latest aggregate; an
    indicator that was never scored is `unknown`, never "clean". `analyst_verdict` filters on the team's
    own verdict (`none`: not decided yet); `tag` on a team tag."""
    return _page(list_observables, ctx, q=q, obs_type=type.value if type else None, verdict=verdict,
                 min_score=min_score, include_synthetic=include_synthetic, sort=sort,
                 analyst_verdict=analyst_verdict, tag=tag.strip().lower() if tag else None, limit=limit, offset=offset)


@router.get("/entities", summary="Named things: threat actors, malware, ATT&CK groups/software/techniques, CVEs")
def entities_route(q: str | None = Term, type: EntType | None = None,
                   sort: Literal["name", "last_seen", "external_id"] = "name",
                   limit: int = Limit, offset: int = Offset,
                   user: CurrentUser = Depends(require("intel:read")),
                   ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`q` matches a name, an alias or a catalogue id at the start of a word (`apt2` finds APT28 and
    APT29; `conti` does not find a name that merely contains it)."""
    return _page(list_entities, ctx, q=q, ent_type=type.value if type else None, sort=sort,
                 limit=limit, offset=offset)


@router.get("/dashboard", summary="Headline numbers and what is new, for the landing page")
def dashboard_route(user: CurrentUser = Depends(require("intel:read")),
                    ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """Everything the landing page needs in one call. Database only."""
    from ...db.jsonsafe import json_safe
    from ...repository.users import search_history

    with ctx.session_scope() as session:
        return json_safe({
            "counts": dashboard_counts(session, now=ctx.clock()),
            "latest_reports": list_reports(session, limit=5).items,
            "latest_malicious": list_observables(session, verdict="malicious", limit=5).items,
            "kev_recently_added": list_cves(session, kev=True, sort="added", limit=5).items,
            "my_recent_searches": [{"query": h.query, "lookup_key": h.lookup_key, "status": h.status,
                                    "verdict": h.verdict, "at": h.at}
                                   for h in search_history(session, user.id, limit=5)],
        })


@router.get("/attack/matrix", summary="The ATT&CK matrix: tactics, their techniques, and what we have seen")
def matrix_route(user: CurrentUser = Depends(require("intel:read")),
                 ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """Tactics in matrix order. Each technique: `seen` = our indicators and source-named actors/malware
    linked to it (the heatmap); `used_by` = ATT&CK groups/software that use it (reference data)."""
    from ...db.jsonsafe import json_safe

    with ctx.session_scope() as session:
        tactics = attack_matrix(session)
    return json_safe({"tactics": tactics, "attribution": ATTACK_ATTRIBUTION})
