"""Helpers for the API tests: the real app, the real routes, the test database, recorded responses.

`api` is a TestClient over `create_app()` with an `ApiContext` whose session scope is a SAVEPOINT
inside the test's rolled-back transaction, whose adapters talk to the recorded responses
(`FakeNetwork`), and whose batch runner is synchronous. So a test drives HTTP and sees exactly what
the pipeline did - with no network, no real quota, and nothing left behind.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from fastapi.testclient import TestClient
from pipeline_helpers import FakeNetwork
from sqlalchemy.orm import Session

from banteay.api.deps import ApiContext
from banteay.api.security import hash_password
from banteay.repository.users import create_user

KEY = "test-signing-key-" + "x" * 32
PASSWORD = "correct-horse-42"


class Clock:
    def __init__(self) -> None:
        # early in a minute (quota windows are predictable), and never ahead of the real clock
        self.now = (dt.datetime.now(dt.UTC) - dt.timedelta(minutes=1)).replace(second=5, microsecond=0)

    def __call__(self) -> dt.datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += dt.timedelta(seconds=seconds)


class Api:
    """A logged-in-as-anyone test client: `api.as_("alice").get(...)`."""

    def __init__(self, client: TestClient, db: Session, net: FakeNetwork, clock: Clock, ctx: ApiContext) -> None:
        self.client, self.db, self.net, self.clock, self.ctx = client, db, net, clock, ctx
        self.tokens: dict[str, str] = {}

    def user(self, username: str, role: str = "analyst", *, must_change: bool = False,
             password: str = PASSWORD) -> str:
        """Create an account and log it in; returns its token."""
        create_user(self.db, username=username, role=role, password_hash=hash_password(password),
                    must_change_password=must_change)
        return self.login(username, password)

    def login(self, username: str, password: str = PASSWORD) -> str:
        r = self.client.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert r.status_code == 200, r.text
        self.tokens[username] = r.json()["access_token"]
        return self.tokens[username]

    def as_(self, who: str | None) -> _As:
        return _As(self.client, self.tokens.get(who or "", ""))


class _As:
    def __init__(self, client: TestClient, token: str) -> None:
        self.client, self.headers = client, ({"Authorization": f"Bearer {token}"} if token else {})

    def __getattr__(self, method: str) -> Any:
        call = getattr(self.client, method)
        return lambda url, **kw: call(url, headers={**self.headers, **kw.pop("headers", {})}, **kw)
