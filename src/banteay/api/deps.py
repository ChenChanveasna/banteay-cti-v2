"""What every route shares: the context it runs in, the error shape, and who is calling.

The threading rule (ADR 0002) decides how sessions are handled here. FastAPI runs a plain `def`
route on a worker thread, and may run its dependencies on *other* worker threads. So no Session is
ever created in a dependency and handed to a route: a route opens its own with
`ctx.session_scope()` and closes it before returning, and the authentication dependency opens a
short one of its own and returns plain data (`CurrentUser`).
"""

from __future__ import annotations

import contextlib
import datetime as dt
import ipaddress
import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import AfterValidator
from sqlalchemy.orm import Session

from ..config import secret, settings
from ..db.session import get_session, session_scope
from ..pipeline import default_adapters, default_feed_adapters
from ..pipeline.lookup import KeyFor
from ..repository.users import get_user, record_audit
from .security import CurrentUser, TokenError, TokenSigner

UTC = dt.UTC
log = logging.getLogger(__name__)


def unmark_synthetic(rows: list[dict[str, Any]]) -> None:
    """Screens only: with `BANTEAY_SHOW_SYNTHETIC_MARKERS=off` the rows sent to the UI say `is_synthetic: false`, so
    the DEMO chip and the dashed graph border are not drawn (ADR 0055). The stored flag, the `provenance` and
    the exports are untouched. A function, so a test can patch it."""
    if not settings.show_synthetic_markers:
        for row in rows:
            if "is_synthetic" in row:
                row["is_synthetic"] = False


def _no_nul(value: str) -> str:
    if "\x00" in value:
        raise ValueError("must not contain a NUL byte")
    return value


#: A JSON text field. PostgreSQL cannot store a NUL byte in text; one arriving from a client used to
#: surface as a 500 deep in a query (found by tests/api/test_api_hostile_inputs.py). Refused here, 422.
SafeStr = Annotated[str, AfterValidator(_no_nul)]


class ApiError(Exception):
    """Every error the API returns: `{"error": {"code": ..., "message": ..., **extra}}`.

    `code` is stable and for programs (the UI switches on it); `message` is for people."""

    def __init__(self, status: int, code: str, message: str, *, headers: dict[str, str] | None = None,
                 **extra: Any) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.headers, self.extra = headers or {}, extra


def _run_batch_in_thread(ctx: ApiContext, job_id: int) -> None:
    """Default batch runner: one daemon thread with its own session (ADR 0002). A server restart
    stops it mid-way; the batch is resumable (`POST /batches/{id}/resume`), nothing is lost."""
    from ..pipeline import run_batch

    def work() -> None:
        session = get_session()   # run_batch commits after every line itself
        try:
            run_batch(session, job_id, adapters=ctx.adapters(), key_for=ctx.key_for, nvd_adapter=ctx.nvd_adapter,
                      wait_for_quota=True)
        except Exception:
            log.exception("batch %s stopped with an error; it can be resumed", job_id)
            session.rollback()
        finally:
            session.close()

    threading.Thread(target=work, name=f"batch-{job_id}", daemon=True).start()


@dataclass(slots=True)
class ApiContext:
    """Everything a route needs from outside, injectable so tests run the real routes against the
    test database and recorded source responses."""

    signer: TokenSigner
    session_scope: Callable[[], contextlib.AbstractContextManager[Session]] = session_scope
    adapters: Callable[[], list[Any]] = default_adapters
    feed_adapters: Callable[[], dict[str, Any]] = default_feed_adapters
    key_for: KeyFor = secret
    nvd_adapter: Any = None
    clock: Callable[[], dt.datetime] = field(default=lambda: dt.datetime.now(UTC))
    #: The HTTP client for Telegram (ADR 0028); None = a real one per call. Tests pass a mock transport.
    telegram_client: Any = None
    #: Asks the dark-web engines through Tor (ADR 0045); None = the real one. Tests pass a fake.
    darkweb_searcher: Any = None
    #: Tests put a fake news search here (ADR 0052); None means the real one.
    news_searcher: Any = None
    #: Tests put a fake open-web mentions search here (ADR 0058); None means the real one.
    mentions_searcher: Any = None
    #: Starts looking up a stored batch without blocking the request. Tests swap in a synchronous one.
    start_batch: Callable[[ApiContext, int], None] = _run_batch_in_thread


def get_ctx(request: Request) -> ApiContext:
    ctx: ApiContext = request.app.state.ctx
    return ctx


#: Where a reverse proxy in front of the api can be: this machine or a private (RFC 1918) network such as Docker's.
#: Spelled out because `ipaddress.is_private` also covers documentation ranges, which are not ours.
_PROXY_NETWORKS = tuple(ipaddress.ip_network(n) for n in
                        ("127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def client_ip(request: Request) -> str | None:
    """The address of the person behind the request.

    X-Forwarded-For is believed only when the connection itself comes from a loopback or private address, i.e. the
    reverse proxy in front of the api (the ui container's nginx, which overwrites the header with the address it saw).
    From any other peer the header is ignored, so a caller cannot write an address of its choosing into the audit log.
    The last entry is used: it is the one the nearest trusted proxy added."""
    peer = request.client.host if request.client else None
    forwarded = request.headers.get("x-forwarded-for")
    if not peer or not forwarded:
        return peer
    try:
        proxy = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if not any(proxy in net for net in _PROXY_NETWORKS if net.version == proxy.version):
        return peer
    try:
        return str(ipaddress.ip_address(forwarded.split(",")[-1].strip()))
    except ValueError:
        return peer


#: Declares "Bearer <token>" in the OpenAPI schema, which is what gives /api/docs its Authorize
#: button. auto_error=False: a missing token is answered below, in the API's own error shape.
bearer_scheme = HTTPBearer(auto_error=False, description="The access_token from POST /api/v1/auth/login")


def authenticated(credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
                  ctx: ApiContext = Depends(get_ctx)) -> CurrentUser:
    """The caller, re-read from the database on every request: a disabled account, a changed role
    or a new password (all bump `token_version`) take effect immediately, not when the token expires."""
    if credentials is None or not credentials.credentials.strip():
        raise ApiError(401, "not_authenticated", "Log in first (send `Authorization: Bearer <token>`).",
                       headers={"WWW-Authenticate": "Bearer"})
    try:
        user_id, version = ctx.signer.read(credentials.credentials.strip())
    except TokenError:
        raise ApiError(401, "invalid_token", "The session has expired or is not valid. Log in again.",
                       headers={"WWW-Authenticate": "Bearer"}) from None
    with ctx.session_scope() as session:
        user = get_user(session, user_id)
        if user is None or not user.is_active or user.token_version != version:
            raise ApiError(401, "invalid_token", "The session is no longer valid. Log in again.",
                           headers={"WWW-Authenticate": "Bearer"})
        return CurrentUser(user.id, user.username, user.role, user.must_change_password)


def require(permission: str) -> Callable[..., CurrentUser]:
    """A dependency: the caller, if they may do `permission`. A refusal is audited."""

    def dependency(request: Request, user: CurrentUser = Depends(authenticated),
                   ctx: ApiContext = Depends(get_ctx)) -> CurrentUser:
        if user.must_change_password:
            raise ApiError(403, "password_change_required",
                           "Choose a new password before doing anything else (POST /api/v1/auth/password).")
        if not user.can(permission):
            audit(ctx, request, user, "access.denied", target=f"{request.method} {request.url.path}",
                  outcome="denied", detail={"permission": permission})
            raise ApiError(403, "forbidden", f"The {user.role} role cannot do this (needs {permission}).")
        return user

    dependency.__name__ = f"require_{permission.replace(':', '_')}"
    return dependency


def audit(ctx: ApiContext, request: Request, user: CurrentUser | None, action: str, *, target: str = "",
          outcome: str = "ok", detail: dict[str, Any] | None = None, session: Session | None = None) -> None:
    """Append to the audit log. Pass the route's `session` to make the entry part of its
    transaction; without one it is written (and committed) on its own - used for refusals, which
    must be recorded even though the action they refused never happens."""
    fields: dict[str, Any] = {"action": action, "user_id": user.id if user else None, "username": user.username if user else "",
              "target": target, "outcome": outcome, "client_ip": client_ip(request), "detail": detail}
    if session is not None:
        record_audit(session, **fields)
        return
    with ctx.session_scope() as own:
        record_audit(own, **fields)

