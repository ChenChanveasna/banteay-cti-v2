"""Source catalogue reads and writes."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..db.models import Source


class UnknownSourceError(LookupError):
    """Raised instead of returning None: a missing source is a configuration
    error that must stop the job, not a condition to paper over."""


def source_by_slug(session: Session, slug: str) -> Source | None:
    return session.scalar(select(Source).where(Source.slug == slug))


def get_source(session: Session, slug: str) -> Source:
    source = source_by_slug(session, slug)
    if source is None:
        raise UnknownSourceError(f"no source registered with slug {slug!r}")
    return source


def source_map(session: Session, *, enabled_only: bool = False) -> dict[str, Source]:
    statement = select(Source)
    if enabled_only:
        statement = statement.where(Source.is_enabled.is_(True))
    return {s.slug: s for s in session.scalars(statement).all()}


def upsert_source(session: Session, *, slug: str, name: str, category: str,
                  **fields: Any) -> Source:
    """Register or update a source. Used by the catalogue seed and the admin API.

    `config` is merged rather than replaced so a hand-edited endpoint
    override survives a redeploy that re-seeds the catalogue. `is_enabled`
    is only the starting state of a NEW row: an admin's switch is never
    overwritten by a re-seed.
    """
    values: dict[str, Any] = {"slug": slug, "name": name, "category": category, **fields}
    update = {k: v for k, v in values.items() if k not in ("slug", "config", "is_enabled")}
    if "config" in values:
        update["config"] = Source.__table__.c.config.op("||")(values["config"])

    session.execute(
        pg_insert(Source.__table__)
        .values(**values)
        .on_conflict_do_update(index_elements=[Source.__table__.c.slug], set_=update)
    )
    session.flush()
    return get_source(session, slug)
