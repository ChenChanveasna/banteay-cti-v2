"""Log in, see who you are, change your password. There is no sign-up: accounts are made by an
admin (`/admin/users`) or, for the first admin, by `banteay user create` (ADR 0017)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from ...db.models import User
from ...repository.users import (
    get_user,
    record_login_failure,
    record_login_success,
    set_password,
    user_by_username,
)
from ..deps import ApiContext, ApiError, SafeStr, audit, authenticated, get_ctx
from ..security import (
    CurrentUser,
    burn_verify,
    hash_password,
    password_problems,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])

#: One message for every failed login, so the answer does not reveal whether an account exists,
#: is disabled or is locked.
_LOGIN_FAILED = ("Wrong username or password. After {n} wrong passwords in a row an account is locked "
                 "for {m} minutes.")


class LoginIn(BaseModel):
    username: SafeStr = Field(min_length=1, max_length=64)
    password: SafeStr = Field(min_length=1, max_length=256)


class PasswordIn(BaseModel):
    current_password: SafeStr = Field(min_length=1, max_length=256)
    new_password: SafeStr = Field(min_length=1, max_length=256)


def user_view(user: User) -> dict[str, Any]:
    from ..security import PERMISSIONS

    return {"id": user.id, "username": user.username, "display_name": user.display_name, "email": user.email,
            "role": user.role, "permissions": sorted(PERMISSIONS.get(user.role, ())),
            "is_active": user.is_active, "must_change_password": user.must_change_password,
            "created_at": user.created_at, "last_login_at": user.last_login_at,
            "locked_until": user.locked_until}


def _token(ctx: ApiContext, user: User) -> dict[str, Any]:
    # Wall-clock time, not ctx.clock: PyJWT checks `iat`/`exp` against the real clock, so a token
    # stamped with any other time is rejected (or lives too long).
    token, expires_in = ctx.signer.issue(user.id, user.token_version)
    return {"access_token": token, "token_type": "bearer", "expires_in": expires_in, "user": user_view(user)}


@router.post("/login", summary="Exchange a username and password for an access token")
def login(body: LoginIn, request: Request, ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    from ...config import settings

    now = ctx.clock()
    failed = ApiError(401, "invalid_credentials", _LOGIN_FAILED.format(
        n=settings.login_max_failures, m=settings.login_lock_seconds // 60))
    with ctx.session_scope() as session:
        user = user_by_username(session, body.username)
        if user is None:
            burn_verify(body.password)
            reason = "no such user"
        elif user.locked_until is not None and user.locked_until > now:
            burn_verify(body.password)   # a locked account gets no verdict on the password at all
            reason = "locked"
        elif not verify_password(body.password, user.password_hash):
            locked = record_login_failure(session, user, now=now, max_failures=settings.login_max_failures,
                                          lock_seconds=settings.login_lock_seconds)
            reason = "wrong password, account now locked" if locked else "wrong password"
        elif not user.is_active:
            reason = "account disabled"
        else:
            record_login_success(session, user, now=now)
            audit(ctx, request, None, "auth.login", target=user.username, session=session,
                  detail={"user_id": user.id})
            return _token(ctx, user)
        audit(ctx, request, None, "auth.login", target=body.username[:64], outcome="failed",
              detail={"reason": reason}, session=session)
    raise failed   # after the scope: the failure count and the audit entry are committed


@router.get("/me", summary="The account this token belongs to")
def me(user: CurrentUser = Depends(authenticated), ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    with ctx.session_scope() as session:
        row = get_user(session, user.id)
        assert row is not None   # authenticated() just read it
        return user_view(row)


@router.post("/password", summary="Change your own password (returns a new token; old ones stop working)")
def change_password(body: PasswordIn, request: Request, user: CurrentUser = Depends(authenticated),
                    ctx: ApiContext = Depends(get_ctx)) -> dict[str, Any]:
    problems = password_problems(body.new_password, username=user.username)
    if body.new_password == body.current_password:
        problems.append("it must differ from the current password")
    with ctx.session_scope() as session:
        row = get_user(session, user.id)
        assert row is not None
        if not verify_password(body.current_password, row.password_hash):
            audit(ctx, request, user, "auth.password_change", outcome="failed",
                  detail={"reason": "wrong current password"}, session=session)
            wrong = True
        else:
            wrong = False
            if not problems:
                set_password(session, row, hash_password(body.new_password), must_change=False, now=ctx.clock())
                audit(ctx, request, user, "auth.password_change", session=session)
                return _token(ctx, row)
    if wrong:
        raise ApiError(403, "invalid_credentials", "The current password is wrong.")
    raise ApiError(422, "weak_password", "Choose another password: " + "; ".join(problems) + ".",
                   problems=problems)
