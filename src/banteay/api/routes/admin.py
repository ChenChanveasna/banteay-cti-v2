"""Admin: accounts, the audit log, and the bulk feeds.

This is where accounts come from - there is no public sign-up (ADR 0017). An admin creates an
account with a temporary password; its owner must replace it at first login. A password is shown
once, in the response that created it, and is never stored or logged in clear.
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from ...db.jsonsafe import json_safe
from ...pipeline import ensure_source, feed_schedule, run_feed
from ...repository.users import (
    UserError,
    audit_entries,
    create_user,
    delete_user,
    get_user,
    list_users,
    set_password,
    update_user,
)
from ..deps import ApiContext, ApiError, SafeStr, audit, get_ctx, require
from ..security import CurrentUser, hash_password, password_problems
from .auth import user_view

router = APIRouter(tags=["admin"])


def temporary_password() -> str:
    """16 random characters, always with a letter and a digit so it passes the policy."""
    while True:
        candidate = secrets.token_urlsafe(12)
        if not password_problems(candidate):
            return candidate


class UserIn(BaseModel):
    username: SafeStr = Field(min_length=3, max_length=32)
    role: SafeStr = Field(pattern="^(admin|analyst|viewer)$")
    display_name: SafeStr = Field("", max_length=100)
    email: SafeStr | None = Field(None, max_length=254)
    password: SafeStr | None = Field(None, max_length=256, description="omit to generate a temporary one")


class UserPatch(BaseModel):
    role: SafeStr | None = Field(None, pattern="^(admin|analyst|viewer)$")
    is_active: bool | None = None
    display_name: SafeStr | None = Field(None, max_length=100)
    email: SafeStr | None = Field(None, max_length=254, description='"" removes the address')


def _user_or_404(session: Any, user_id: int) -> Any:
    user = get_user(session, user_id)
    if user is None:
        raise ApiError(404, "not_found", f"There is no account {user_id}.")
    return user


@router.get("/admin/users", summary="Every account")
def users_route(user: CurrentUser = Depends(require("user:admin")),
                ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        return json_safe({"users": [user_view(u) for u in list_users(session)]})


@router.post("/admin/users", status_code=201, summary="Create an account (the owner must change the password)")
def create_user_route(body: UserIn, request: Request, user: CurrentUser = Depends(require("user:admin")),
                      ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    password = body.password or temporary_password()
    problems = password_problems(password, username=body.username)
    if problems:
        raise ApiError(422, "weak_password", "Choose another password: " + "; ".join(problems) + ".",
                       problems=problems)
    with ctx.session_scope() as session:
        try:
            created = create_user(session, username=body.username, role=body.role, display_name=body.display_name,
                                  email=body.email, password_hash=hash_password(password))
        except UserError as exc:
            raise ApiError(409 if exc.conflict else 422, "bad_user", str(exc)) from None
        audit(ctx, request, user, "user.create", session=session, target=created.username,
              detail={"user_id": created.id, "role": created.role})
        out = user_view(created)
    # shown once, so the admin can hand it over; the owner must replace it at first login
    return json_safe({**out, "temporary_password": password})


@router.patch("/admin/users/{user_id}", summary="Change an account's role, name or email, or disable it")
def update_user_route(user_id: int, body: UserPatch, request: Request,
                      user: CurrentUser = Depends(require("user:admin")),
                      ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    if user_id == user.id and (body.is_active is False or (body.role not in (None, "admin"))):
        raise ApiError(409, "self_lockout", "You cannot disable or demote your own account; ask another admin.")
    with ctx.session_scope() as session:
        target = _user_or_404(session, user_id)
        try:
            changed = update_user(session, target, role=body.role, is_active=body.is_active,
                                  display_name=body.display_name, email=body.email)
        except UserError as exc:
            raise ApiError(409 if exc.conflict else 422, "bad_user", str(exc)) from None
        if changed:
            audit(ctx, request, user, "user.update", session=session, target=target.username,
                  detail={"user_id": target.id, "changed": {k: getattr(target, k) for k in changed}})
        return json_safe(user_view(target))


@router.post("/admin/users/{user_id}/reset-password",
             summary="Give an account a new temporary password (its sessions end)")
def reset_password_route(user_id: int, request: Request, user: CurrentUser = Depends(require("user:admin")),
                         ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    password = temporary_password()
    with ctx.session_scope() as session:
        target = _user_or_404(session, user_id)
        set_password(session, target, hash_password(password), must_change=True, now=ctx.clock())
        audit(ctx, request, user, "user.reset_password", session=session, target=target.username,
              detail={"user_id": target.id})
        return {"id": target.id, "username": target.username, "temporary_password": password}


@router.delete("/admin/users/{user_id}", status_code=204, summary="Delete an account (its audit entries stay)")
def delete_user_route(user_id: int, request: Request, user: CurrentUser = Depends(require("user:admin")),
                      ctx: ApiContext = Depends(get_ctx)) -> None:
    if user_id == user.id:
        raise ApiError(409, "self_lockout", "You cannot delete your own account; ask another admin.")
    with ctx.session_scope() as session:
        target = _user_or_404(session, user_id)
        name = target.username
        try:
            delete_user(session, target)
        except UserError as exc:
            raise ApiError(409 if exc.conflict else 422, "bad_user", str(exc)) from None
        audit(ctx, request, user, "user.delete", session=session, target=name, detail={"user_id": user_id})


@router.get("/admin/audit", summary="The audit log, newest first")
def audit_route(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=1_000_000),
                user_id: int | None = None, action: str | None = Query(None, max_length=64),
                user: CurrentUser = Depends(require("audit:read")),
                ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        rows = audit_entries(session, limit=limit, offset=offset, user_id=user_id, action=action)
        return json_safe({"entries": [
            {"id": e.id, "at": e.at, "user_id": e.user_id, "username": e.username, "action": e.action,
             "target": e.target, "outcome": e.outcome, "client_ip": str(e.client_ip) if e.client_ip else None,
             "detail": e.detail} for e in rows]})


# -------------------------------------------------------------------- feeds
class FeedRunIn(BaseModel):
    limit: int | None = Field(None, ge=1, le=5000)


class FeedPatchIn(BaseModel):
    enabled: bool


@router.get("/feeds", summary="The bulk feeds, and when each last ran and is next collected")
def feeds_route(user: CurrentUser = Depends(require("intel:read")),
                ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    """`every_seconds` 0 means the feed is collected only when an admin runs it (NVD)."""
    adapters = ctx.feed_adapters()
    with ctx.session_scope() as session:
        schedule = {f.slug: f for f in feed_schedule(session, adapters, now=ctx.clock())}
    return json_safe({"feeds": [
        {"slug": slug, "name": a.spec.name, "category": a.spec.category, "description": a.spec.description,
         "enabled": schedule[slug].enabled, "every_seconds": schedule[slug].every_seconds,
         "last_run": {"started_at": schedule[slug].last_started_at, "status": schedule[slug].last_status,
                      "trigger": schedule[slug].last_trigger} if schedule[slug].last_started_at else None,
         "next_due_at": schedule[slug].next_due_at, "due": schedule[slug].due}
        for slug, a in sorted(adapters.items())]})


@router.patch("/feeds/{slug}", summary="Switch a feed's scheduled collection on or off (admin)")
def patch_feed_route(slug: str, body: FeedPatchIn, request: Request,
                     user: CurrentUser = Depends(require("feed:run")),
                     ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    adapter = ctx.feed_adapters().get(slug)
    if adapter is None:
        raise ApiError(404, "not_found", f"There is no feed {slug[:64]!r}.")
    with ctx.session_scope() as session:
        source = ensure_source(session, adapter.spec)
        before, source.is_enabled = source.is_enabled, body.enabled
        audit(ctx, request, user, "feed.update", session=session, target=slug, outcome="ok",
              detail={"enabled": {"from": before, "to": body.enabled}})
    return {"slug": slug, "enabled": body.enabled}


@router.post("/feeds/{slug}/run", summary="Collect a feed now (admin; spends that feed's requests)")
def run_feed_route(slug: str, request: Request, body: FeedRunIn | None = None,
                   user: CurrentUser = Depends(require("feed:run")),
                   ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    adapter = ctx.feed_adapters().get(slug)
    if adapter is None:
        raise ApiError(404, "not_found", f"There is no feed {slug[:64]!r}.")
    limit = body.limit if body else None
    if slug == "nvd" and limit is None:
        limit = 50   # same guard as the CLI: the default window can be thousands of CVEs
    with ctx.session_scope() as session:
        result = run_feed(session, adapter, limit=limit, key_for=ctx.key_for, now=ctx.clock())
        st = result.stats
        audit(ctx, request, user, "feed.run", session=session, target=slug,
              outcome="ok" if result.status in ("completed", "unsupported") else "failed",
              detail={"status": result.status, "job_id": result.job_id, "items": st.items})
        return json_safe({"status": result.status, "job_id": result.job_id, "source": result.source,
                          "stats": {k: getattr(st, k) for k in st.__dataclass_fields__}})
