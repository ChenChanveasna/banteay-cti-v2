"""Engine and session management.

One rule, and it is the one that causes silent data corruption when broken:

    A Session belongs to exactly one thread.

Layer 4 fans out across a thread pool to query several sources at once.
Workers receive plain data - a resolved API key string, an indicator value -
and never the Session. Everything that touches the database happens on the
calling thread, before the fan-out or after it joins.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from ..config import settings

_engine: Engine | None = None
_factory: sessionmaker[Session] | None = None


def make_engine(dsn: str | None = None, *, echo: bool | None = None) -> Engine:
    return create_engine(
        dsn or settings.dsn,
        echo=settings.sql_echo if echo is None else echo,
        future=True,
        pool_pre_ping=True,   # a dropped connection must not surface as a 500
        pool_size=5,
        max_overflow=10,
    )


def _get_factory() -> sessionmaker[Session]:
    global _engine, _factory
    if _factory is None:
        _engine = make_engine()
        _factory = sessionmaker(bind=_engine, expire_on_commit=False, future=True)
    return _factory


def get_session() -> Session:
    """A new Session. The caller owns its lifetime - prefer session_scope."""
    return _get_factory()()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Commit on success, roll back on any exception, always close."""
    session = get_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
