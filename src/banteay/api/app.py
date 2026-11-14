"""The HTTP API (Step 5): FastAPI over the pipeline and the repository. ADR 0017.

    banteay serve                          # http://127.0.0.1:8000/api/v1, docs at /api/docs

Nothing here decides anything about threat intelligence: a route checks who is calling, turns the
request into a pipeline call, and turns the result into JSON. If a rule about lookups, quota or the
graph seems to be missing here, it belongs in the layer below.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import unquote

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import __version__
from ..config import settings
from .deps import ApiContext, ApiError
from .routes import (
    admin,
    alerts,
    analyst,
    auth,
    batches,
    browse,
    darkweb,
    export,
    intel,
    mentions,
    news,
    schedules,
)
from .security import TokenSigner

log = logging.getLogger(__name__)
PREFIX = "/api/v1"


def _error(status: int, code: str, message: str, headers: dict[str, str] | None = None,
           **extra: Any) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, **extra}}, status_code=status,
                        headers=headers)


def create_app(ctx: ApiContext | None = None) -> FastAPI:
    ctx = ctx or ApiContext(signer=TokenSigner.from_settings(settings.secret_key, settings.access_token_minutes))
    app = FastAPI(title="Banteay CTI", version=__version__, docs_url="/api/docs", redoc_url=None,
                  openapi_url="/api/openapi.json",
                  description="On-demand CTI aggregator. Every route except /health and /auth/login needs a "
                              "bearer token from /auth/login.")
    app.state.ctx = ctx
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.cors_origins), allow_credentials=False,
                       allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type"], expose_headers=["Retry-After"])

    @app.middleware("http")
    async def reject_nul_in_url(request: Request, call_next: Any) -> Any:
        # PostgreSQL cannot store a NUL byte; one in a query parameter used to become a 500.
        if "\x00" in unquote(str(request.url)):
            return _error(422, "invalid_request", "The URL must not contain a NUL byte (%00).")
        return await call_next(request)

    @app.exception_handler(ApiError)
    def api_error(request: Request, exc: ApiError) -> JSONResponse:
        return _error(exc.status, exc.code, exc.message, exc.headers, **exc.extra)

    @app.exception_handler(RequestValidationError)
    def invalid(request: Request, exc: RequestValidationError) -> JSONResponse:
        problems = [{"where": ".".join(str(p) for p in e.get("loc", ())), "problem": e.get("msg", "")}
                    for e in exc.errors()]
        return _error(422, "invalid_request", "The request is not valid: " +
                      "; ".join(f"{p['where']}: {p['problem']}" for p in problems[:5]), problems=problems)

    @app.exception_handler(StarletteHTTPException)
    def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return _error(exc.status_code, code, str(exc.detail), getattr(exc, "headers", None))

    @app.exception_handler(Exception)
    def crashed(request: Request, exc: Exception) -> JSONResponse:
        # Never send a traceback or a database message to the client; it is in the server log.
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        return _error(500, "internal_error", "Something went wrong on the server. It has been logged.")

    @app.get(f"{PREFIX}/health", tags=["health"], summary="Is the API up, and can it reach the database?")
    def health() -> JSONResponse:
        try:
            with ctx.session_scope() as session:
                session.execute(text("SELECT 1"))
            database = "ok"
        except Exception:
            database = "unreachable"
        return JSONResponse({"status": "ok" if database == "ok" else "degraded", "database": database,
                             "version": __version__}, status_code=200 if database == "ok" else 503)

    for module in (auth, intel, browse, batches, schedules, analyst, admin, alerts, export, darkweb, news, mentions):
        app.include_router(module.router, prefix=PREFIX)
    return app
