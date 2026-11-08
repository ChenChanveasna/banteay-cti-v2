"""`ensure_schema`: what a container start does to a database it finds (ADR 0053).

Each test gets its own throw-away database, so the shared test schema is never touched.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from banteay.config import settings
from banteay.db.migrate import SchemaMismatch, discover, ensure_schema

pytestmark = [pytest.mark.db, pytest.mark.integrity]


@pytest.fixture
def scratch(engine: Engine) -> Iterator[Engine]:  # `engine` first: skips the test when there is no PostgreSQL
    base, _, _ = settings.test_dsn.rpartition("/")
    name = f"banteay_ensure_{uuid.uuid4().hex[:8]}"
    admin = create_engine(f"{base}/postgres", isolation_level="AUTOCOMMIT", future=True)
    with admin.connect() as conn:
        conn.exec_driver_sql(f'CREATE DATABASE "{name}"')
    eng = create_engine(f"{base}/{name}", future=True)
    try:
        yield eng
    finally:
        eng.dispose()
        with admin.connect() as conn:
            conn.exec_driver_sql(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        admin.dispose()


def _sql(eng: Engine, statement: str) -> None:
    with eng.begin() as conn:
        conn.exec_driver_sql(statement)


def _scalar(eng: Engine, statement: str):
    with eng.connect() as conn:
        return conn.execute(text(statement)).scalar()


def test_empty_database_gets_every_migration(scratch: Engine) -> None:
    done = ensure_schema(scratch, verbose=False)
    assert done == [p.stem for p in discover()]


def test_matching_database_is_left_alone(scratch: Engine) -> None:
    ensure_schema(scratch, verbose=False)
    _sql(scratch, "CREATE TABLE keepme (x int); INSERT INTO keepme VALUES (42)")
    assert ensure_schema(scratch, verbose=False) == []
    assert ensure_schema(scratch, on_mismatch="reset", verbose=False) == []  # reset never fires on a match
    assert _scalar(scratch, "SELECT x FROM keepme") == 42


def test_missing_table_fails_and_changes_nothing(scratch: Engine) -> None:
    ensure_schema(scratch, verbose=False)
    _sql(scratch, "CREATE TABLE keepme (x int); INSERT INTO keepme VALUES (42)")
    _sql(scratch, "DROP TABLE alert_chats CASCADE")
    with pytest.raises(SchemaMismatch) as caught:
        ensure_schema(scratch, verbose=False)
    assert any("alert_chats" in p for p in caught.value.problems)
    assert _scalar(scratch, "SELECT x FROM keepme") == 42


def test_missing_table_is_rebuilt_in_reset_mode(scratch: Engine) -> None:
    ensure_schema(scratch, verbose=False)
    _sql(scratch, "CREATE TABLE keepme (x int)")
    _sql(scratch, "DROP TABLE alert_chats CASCADE")
    done = ensure_schema(scratch, on_mismatch="reset", verbose=False)
    assert done == [p.stem for p in discover()]
    assert _scalar(scratch, "SELECT to_regclass('alert_chats') IS NOT NULL") is True
    assert _scalar(scratch, "SELECT to_regclass('keepme') IS NULL") is True


def test_tables_without_a_migration_record_are_a_mismatch(scratch: Engine) -> None:
    _sql(scratch, "CREATE TABLE nodes (id int)")  # a database someone built by hand
    with pytest.raises(SchemaMismatch):
        ensure_schema(scratch, verbose=False)
    assert ensure_schema(scratch, on_mismatch="reset", verbose=False) == [p.stem for p in discover()]


def test_edited_or_unknown_migration_is_a_mismatch(scratch: Engine) -> None:
    ensure_schema(scratch, verbose=False)
    _sql(scratch, "UPDATE schema_migrations SET checksum = 'edited' WHERE version = '001_core'")
    with pytest.raises(SchemaMismatch, match="001_core"):
        ensure_schema(scratch, verbose=False)
    _sql(scratch, "UPDATE schema_migrations SET checksum = 'x'; INSERT INTO schema_migrations (version, checksum) "
                  "VALUES ('999_from_the_future', 'x')")
    with pytest.raises(SchemaMismatch, match="999_from_the_future"):
        ensure_schema(scratch, verbose=False)


def test_unknown_mode_is_refused(scratch: Engine) -> None:
    with pytest.raises(ValueError):
        ensure_schema(scratch, on_mismatch="drop", verbose=False)
