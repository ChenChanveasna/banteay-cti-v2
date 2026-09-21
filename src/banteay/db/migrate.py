"""Migration runner.

Plain numbered .sql files applied in order and recorded in a table. No
Alembic: the schema *is* the specification here and it is reviewed as SQL,
so a Python DSL in between would only obscure it.

    python -m banteay.db.migrate              # apply to BANTEAY_DSN
    python -m banteay.db.migrate --dsn ...    # apply elsewhere
    python -m banteay.db.migrate --status     # show what is applied

Two rules that exist because breaking either one cost real debugging time:

1. **`exec_driver_sql`, never `text()`.** SQLAlchemy's `text()` treats
   `:name` as a bind parameter. Migration files contain JSON literals such
   as `'{"ttl":21600}'::jsonb` and PostgreSQL casts like `::bigint`, and
   `text()` mangles both. `exec_driver_sql` passes the string straight to
   the driver.

2. **One transaction per file.** A half-applied migration is the worst
   possible state to debug. Either the whole file lands and is recorded, or
   nothing is.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine

from ..config import REPO_ROOT, settings

MIGRATIONS_DIR = REPO_ROOT / "db" / "migrations"

_BOOTSTRAP = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT PRIMARY KEY,
    checksum    TEXT NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms INTEGER NOT NULL DEFAULT 0
);
"""


def discover() -> list[Path]:
    """Every migration file, in lexical order - which is why they are
    zero-padded (`001_`, `002_`): `10_x.sql` must not sort before `2_x.sql`."""
    return sorted(MIGRATIONS_DIR.glob("*.sql"))


def _checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def applied(engine: Engine) -> dict[str, str]:
    with engine.begin() as conn:
        conn.exec_driver_sql(_BOOTSTRAP)
        rows = conn.exec_driver_sql(
            "SELECT version, checksum FROM schema_migrations ORDER BY version"
        ).fetchall()
    return {row[0]: row[1] for row in rows}


def migrate(engine: Engine, *, verbose: bool = True) -> list[str]:
    """Apply every pending migration. Returns the versions applied."""
    import time

    done = applied(engine)
    newly_applied: list[str] = []

    for path in discover():
        version = path.stem
        checksum = _checksum(path)

        if version in done:
            if done[version] != checksum:
                # An already-applied file was edited. That silently
                # desynchronises every other environment, so it is an error
                # rather than a warning.
                raise RuntimeError(
                    f"migration {version} has changed since it was applied "
                    f"(recorded {done[version]}, file is {checksum}). "
                    f"Write a new migration instead of editing an applied one."
                )
            continue

        sql = path.read_text(encoding="utf-8")
        started = time.perf_counter()
        with engine.begin() as conn:
            conn.exec_driver_sql(sql)
            conn.exec_driver_sql(
                "INSERT INTO schema_migrations (version, checksum, duration_ms) "
                "VALUES (%s, %s, %s)",
                (version, checksum, int((time.perf_counter() - started) * 1000)),
            )
        newly_applied.append(version)
        if verbose:
            print(f"  applied {version} ({int((time.perf_counter() - started) * 1000)} ms)")

    if verbose and not newly_applied:
        print("  nothing to apply - schema is up to date")
    return newly_applied


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply SQL migrations.")
    parser.add_argument("--dsn", default=settings.dsn)
    parser.add_argument("--status", action="store_true", help="list state and exit")
    args = parser.parse_args(argv)

    engine = create_engine(args.dsn, future=True)
    target = args.dsn.rsplit("/", 1)[-1]

    if args.status:
        done = applied(engine)
        print(f"database: {target}")
        for path in discover():
            mark = "applied" if path.stem in done else "PENDING"
            print(f"  [{mark:>7}] {path.stem}")
        return 0

    print(f"migrating {target}")
    try:
        migrate(engine)
    except Exception as exc:
        print(f"migration failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
