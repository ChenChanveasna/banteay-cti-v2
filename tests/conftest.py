"""Shared fixtures.

Database strategy
-----------------
The test database is created once per session from the real migrations - not
from `metadata.create_all()`. That matters: `create_all` would build the
schema from `models.py`, so the tests would validate the ORM against itself
and never notice that a migration was wrong. Testing against the migrations
means a constraint, an index or a generated column that exists only in
Python fails here.

Each test then runs inside a transaction that is rolled back afterwards, so
tests are isolated and the suite stays fast (no re-seeding between tests).
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from banteay.config import settings
from banteay.db.migrate import migrate
from banteay.db.models import Source


def _admin_dsn(dsn: str) -> tuple[str, str]:
    """Split a DSN into (server DSN pointing at `postgres`, database name)."""
    base, _, database = dsn.rpartition("/")
    return f"{base}/postgres", database


@pytest.fixture(autouse=True)
def _no_real_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """A test that is not marked `network` must never reach the real internet.

    `lookup("CVE-...")` now fetches from NVD on a graph miss; a test that forgot to inject a fake
    adapter would silently spend real quota and depend on the network. `MockTransport` clients are
    unaffected (they never reach `HTTPTransport`); only a genuine request trips this."""
    if request.node.get_closest_marker("network"):
        return
    import httpx

    def refuse(self: object, req: httpx.Request) -> httpx.Response:
        raise RuntimeError(f"a test tried to reach the real network: {req.method} {req.url} "
                           f"(inject a fake client, or mark the test @pytest.mark.network)")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)


@pytest.fixture(scope="session")
def engine() -> Iterator[Engine]:
    """A migrated, empty test database. Dropped and rebuilt every session."""
    dsn = settings.test_dsn
    admin_dsn, database = _admin_dsn(dsn)

    if database == _admin_dsn(settings.dsn)[1]:
        pytest.fail(
            f"BANTEAY_TEST_DSN points at the application database ({database}). "
            f"Refusing to run - the suite drops its database."
        )

    admin = create_engine(admin_dsn, isolation_level="AUTOCOMMIT", future=True)
    try:
        with admin.connect() as conn:
            conn.execute(
                text(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = :db AND pid <> pg_backend_pid()"
                ),
                {"db": database},
            )
            conn.exec_driver_sql(f'DROP DATABASE IF EXISTS "{database}"')
            conn.exec_driver_sql(f'CREATE DATABASE "{database}"')
    except Exception as exc:
        pytest.skip(f"no PostgreSQL available for db tests ({type(exc).__name__}: {exc})")
    finally:
        admin.dispose()

    test_engine = create_engine(dsn, future=True)
    migrate(test_engine, verbose=False)
    yield test_engine
    test_engine.dispose()


@pytest.fixture
def db(engine: Engine) -> Iterator[Session]:
    """A Session wrapped in a transaction that is always rolled back.

    The nested `begin_nested()` means application code may call
    `session.commit()` normally - it commits the SAVEPOINT, not the outer
    transaction, so nothing survives the test.
    """
    connection = engine.connect()
    transaction = connection.begin()
    session = sessionmaker(bind=connection, expire_on_commit=False, future=True)()
    session.begin_nested()

    try:
        yield session
    finally:
        session.close()
        transaction.rollback()
        connection.close()


@pytest.fixture
def source(db: Session) -> Source:
    """A grade-A reputation source to attribute observations to."""
    from banteay.repository import upsert_source

    return upsert_source(
        db,
        slug="virustotal",
        name="VirusTotal",
        category="reputation",
        requires_api_key=True,
        api_key_env="VIRUSTOTAL_API_KEY",
        reliability_grade="A",
        weight=1.5,
        rate_limit_per_min=4,
        rate_limit_per_day=500,
        cache_ttl_seconds=3600,
    )


@pytest.fixture
def second_source(db: Session) -> Source:
    """A lower-graded source, for testing merge precedence and disagreement."""
    from banteay.repository import upsert_source

    return upsert_source(
        db,
        slug="abuseipdb",
        name="AbuseIPDB",
        category="reputation",
        reliability_grade="B",
        weight=1.2,
        cache_ttl_seconds=3600,
    )


def pytest_configure(config: pytest.Config) -> None:
    # Tests must never make a real outbound request by accident. Anything
    # marked `network` opts in explicitly and is excluded from the default run.
    os.environ.setdefault("BANTEAY_OFFLINE", "1")
