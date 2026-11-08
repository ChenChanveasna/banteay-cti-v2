"""Migration runner.

Plain numbered .sql files applied in order and recorded in a table. No
Alembic: the schema *is* the specification here and it is reviewed as SQL,
so a Python DSL in between would only obscure it.

    python -m banteay.db.migrate              # apply to BANTEAY_DSN
    python -m banteay.db.migrate --dsn ...    # apply elsewhere
    python -m banteay.db.migrate --status     # show what is applied
    python -m banteay.db.migrate --ensure     # container start: build / bring up to date / refuse or reset on drift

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


class SchemaMismatch(RuntimeError):
    """The database exists but is not the schema this code expects (ADR 0053)."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("; ".join(problems))


#: Arbitrary constant: two containers starting together take turns instead of racing on the same schema.
_LOCK_KEY = 0x62616E74  # "bant"


def _bookkeeping_problems(engine: Engine) -> list[str]:
    """Applied migrations that disagree with the files. An empty `schema_migrations` is a fresh database: no problem."""
    done = applied(engine)
    files = {path.stem: _checksum(path) for path in discover()}
    problems = []
    for version, checksum in done.items():
        if version not in files:
            problems.append(f"database has migration {version}, which this code does not have")
        elif files[version] != checksum:
            problems.append(f"migration {version} was edited after it was applied")
    return problems


def _structure_problems(engine: Engine) -> list[str]:
    """Tables and columns that `models.py` mirrors but the database lacks. Extra tables are not a problem."""
    from sqlalchemy import inspect

    from .models import Base

    inspector = inspect(engine)
    have = set(inspector.get_table_names())
    problems = []
    for name, table in sorted(Base.metadata.tables.items()):
        if name not in have:
            problems.append(f"table {name} is missing")
            continue
        missing = {c.name for c in table.columns} - {c["name"] for c in inspector.get_columns(name)}
        if missing:
            problems.append(f"table {name} lacks column(s) {', '.join(sorted(missing))}")
    return problems


def reset(engine: Engine) -> None:
    """Drop everything in the database and leave it empty. Destroys all data."""
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.exec_driver_sql("DROP SCHEMA public CASCADE")
        conn.exec_driver_sql("CREATE SCHEMA public")


def ensure_schema(engine: Engine, *, on_mismatch: str = "fail", verbose: bool = True) -> list[str]:
    """Bring the database to the current schema, whatever state it is in. Returns the versions applied.

    * empty database          -> apply every migration;
    * matching database       -> apply only what is pending (nothing, usually); no existing table is touched;
    * database that differs   -> `fail`: raise SchemaMismatch listing why, change nothing;
                                 `reset`: drop everything, rebuild from the migrations, verify.
    """
    if on_mismatch not in ("fail", "reset"):
        raise ValueError(f"BANTEAY_DB_ON_MISMATCH must be 'fail' or 'reset', not {on_mismatch!r}")

    def attempt() -> tuple[list[str], list[str]]:
        problems = _bookkeeping_problems(engine)
        if problems:
            return [], problems
        try:
            done = migrate(engine, verbose=verbose)
        except Exception as exc:  # e.g. "relation already exists": tables with no migration record
            return [], [f"migrations cannot be applied: {type(exc).__name__}: {str(exc).splitlines()[0]}"]
        return done, _structure_problems(engine)

    lock = engine.connect()
    try:
        lock.exec_driver_sql("SELECT pg_advisory_lock(%s)", (_LOCK_KEY,))
        lock.commit()
        done, problems = attempt()
        if problems and on_mismatch == "reset":
            if verbose:
                print("schema does not match this code; BANTEAY_DB_ON_MISMATCH=reset, dropping and rebuilding:")
                for problem in problems:
                    print(f"  - {problem}")
            reset(engine)
            done, problems = attempt()
        if problems:
            raise SchemaMismatch(problems)
        return done
    finally:
        try:
            lock.exec_driver_sql("SELECT pg_advisory_unlock(%s)", (_LOCK_KEY,))
        finally:
            lock.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply SQL migrations.")
    parser.add_argument("--dsn", default=settings.dsn)
    parser.add_argument("--status", action="store_true", help="list state and exit")
    parser.add_argument("--ensure", action="store_true",
                        help="build, update, or (BANTEAY_DB_ON_MISMATCH) refuse / reset a schema that differs")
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
        if args.ensure:
            ensure_schema(engine, on_mismatch=settings.db_on_mismatch)
        else:
            migrate(engine)
    except SchemaMismatch as exc:
        print("the database does not match this code, and BANTEAY_DB_ON_MISMATCH=fail leaves it untouched:",
              file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        print("Set BANTEAY_DB_ON_MISMATCH=reset to drop everything and rebuild it (destroys all data).",
              file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"migration failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
