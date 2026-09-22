"""The `api` fixture - see api_helpers.py for what it wires together."""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pipeline"))

from api_helpers import KEY, Api, Clock
from pipeline_helpers import ALL_KEYS, FakeNetwork

from banteay.api import create_app, security
from banteay.api.deps import ApiContext
from banteay.api.security import TokenSigner
from banteay.pipeline import default_adapters, default_feed_adapters, run_batch
from banteay.sources import NVDAdapter


@pytest.fixture
def api(db: Session, monkeypatch: pytest.MonkeyPatch) -> Iterator[Api]:
    monkeypatch.setattr(security, "BCRYPT_ROUNDS", 4)   # speed only; the algorithm is unchanged
    net, clock = FakeNetwork(), Clock()

    @contextlib.contextmanager
    def scope() -> Iterator[Session]:
        with db.begin_nested():   # a failing route rolls back its own work, not the test's setup
            yield db

    def run_now(ctx: ApiContext, job_id: int) -> None:
        run_batch(db, job_id, adapters=ctx.adapters(), key_for=ctx.key_for, clock=clock, nvd_adapter=ctx.nvd_adapter)

    ctx = ApiContext(signer=TokenSigner(KEY, 60), session_scope=scope,
                     adapters=lambda: default_adapters(net.client),
                     feed_adapters=lambda: default_feed_adapters(net.client), key_for=ALL_KEYS, clock=clock,
                     nvd_adapter=NVDAdapter(net.client),
                     start_batch=run_now)
    with TestClient(create_app(ctx), raise_server_exceptions=False) as client:
        yield Api(client, db, net, clock, ctx)
