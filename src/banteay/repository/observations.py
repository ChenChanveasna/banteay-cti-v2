"""Append-only source observations - FIX 1 of the three schema changes.

The rule
--------
A row in `source_observations` is a *statement made by a source at a point in
time*. It is a historical fact. Facts do not change, so no code updates one
in place. A newer answer is a new row; the older row keeps its findings and
loses only its `is_current` flag.

What that buys
--------------
  * "VirusTotal went 3/72 -> 48/72 over six weeks" becomes a query, not a
    thing the system silently forgot.
  * "What was this verdict based on, at the moment the analyst acted on it?"
    is answerable during an incident review.
  * A scheduled watch can diff against the previous answer instead of
    against nothing.

What it costs, and the mitigation
---------------------------------
Naively, a 6-hourly refresh of a stable indicator writes ~1,460 identical
rows a year. So an answer whose `content_hash` matches the current row is
not stored again: `checked_at` and `expires_at` on the existing row move
forward instead. The history then records *changes*, which is what anyone
actually wants to read.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from typing import Any

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from ..config import settings
from ..db.jsonsafe import clean_text, json_safe
from ..db.models import Source, SourceObservation

UTC = dt.UTC

#: A `no_key` answer says something about our configuration, not about the
#: indicator. Storing it means that adding an API key has no visible effect
#: until the stale row expires - reproduced in the previous build: a real
#: key added through the admin UI kept serving "no API key configured" for
#: up to six hours.
NEVER_PERSISTED = frozenset({"no_key"})

#: The source actually answered. Anything else is a *non-answer*: it says
#: something about our request (failed, throttled, out of scope), not about the
#: indicator.
ANSWER_STATUSES = frozenset({"ok", "not_found"})


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def content_hash(status: str, verdict: str, score: int | None, evidence: dict[str, Any]) -> str:
    """Fingerprint of the *meaning* of an answer.

    Volatile fields are deliberately excluded. If `fetched_at`, a request id
    or a latency figure were part of the hash, every refresh would look like
    a change and the deduplication above would never fire.
    """
    payload = {
        "status": status,
        "verdict": verdict,
        "score": score,
        "evidence": _stable(evidence),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:32]


#: Keys that change on every call without the answer having changed.
_VOLATILE_KEYS = frozenset(
    {
        "fetched_at", "last_analysis_date", "latency_ms", "request_id", "scan_id",
        "response_time",
        # Adapters put fields that drift constantly without the *answer* changing
        # (VirusTotal's times_submitted, community votes, modification dates)
        # under one explicit `volatile` key: stored, but not part of the hash, so
        # they cannot append a history row on every refresh.
        "volatile",
    }
)


def _stable(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _stable(v) for k, v in sorted(value.items()) if k not in _VOLATILE_KEYS}
    if isinstance(value, list):
        return [_stable(v) for v in value]
    return value


_GONE = object()


def _size(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), default=str).encode("utf-8"))


def _shrink(value: Any) -> Any:
    """One step smaller: halve the biggest list, cut the biggest string, or
    drop what cannot shrink. Returns `_GONE` when nothing is left."""
    if isinstance(value, list):
        if len(value) > 1:
            return value[: len(value) // 2]
        if len(value) == 1:
            inner = _shrink(value[0])
            return _GONE if inner is _GONE else [inner]
        return _GONE
    if isinstance(value, dict):
        if not value:
            return _GONE
        key = max(value, key=lambda k: _size(value[k]))
        smaller = _shrink(value[key])
        shrunk = dict(value)
        if smaller is _GONE:
            del shrunk[key]
        else:
            shrunk[key] = smaller
        return shrunk or _GONE
    if isinstance(value, str) and len(value) > 64:
        return value[: len(value) // 2]
    return _GONE


def bound_raw(raw: dict[str, Any] | None, max_bytes: int | None = None) -> dict[str, Any] | None:
    """Keep a stored raw payload under `BANTEAY_MAX_RAW_BYTES`.

    The docs promised a cap ("enough to re-run a parser against, not a web
    archive") and nothing enforced it: a 1 MB payload was stored whole, and one
    VirusTotal `communicating_files` page is ~247 KB. Oversized payloads are cut
    down by repeatedly shrinking the largest part, and marked so nobody mistakes
    a partial payload for the full response.
    """
    if raw is None:
        return None
    limit = max_bytes if max_bytes is not None else settings.max_raw_bytes
    original = _size(raw)
    if original <= limit:
        return raw
    reserve = 200  # room for the marker itself
    current: Any = raw
    while current is not _GONE and _size(current) > limit - reserve:
        current = _shrink(current)
    kept = {} if current is _GONE else current
    kept["_truncated"] = {"original_bytes": original, "cap_bytes": limit}
    return kept


def _lock_pair(session: Session, node_id: int, source_id: int) -> None:
    """Serialise writers of one (node, source) for the rest of the transaction.

    Two users refreshing the same indicator at once both read "no current row"
    and both inserted one; the partial unique index then made 5 of 6 writers
    crash (measured). The database was never corrupted, but the caller got a
    500. The advisory lock makes the second writer wait, then see the first's
    committed row and take the normal "unchanged" or "supersede" path.
    """
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"observation:{node_id}:{source_id}"},
    )


def answered_observations(session: Session, *, node_id: int) -> list[SourceObservation]:
    """Every source's current *answer* for a node, whatever its age.

    This is the read path for "serve from the database regardless of age".
    `current_observation()` defaults to `fresh_only=True` and would hide old
    answers; this deliberately does not. Non-answers (`error`, `rate_limited`,
    `unsupported`) are excluded: a node whose only rows are failures has nothing
    to serve and must be fetched.
    """
    return list(
        session.scalars(
            select(SourceObservation).where(
                SourceObservation.node_id == node_id,
                SourceObservation.is_current.is_(True),
                SourceObservation.status.in_(ANSWER_STATUSES),
            )
        )
    )


def last_analysed_at(session: Session, *, node_id: int) -> dt.datetime | None:
    """"Last analysis date": when we last *pulled* an answer for this node.

    `checked_at` of the newest current answer - not `fetched_at`, which stays at
    the first pull when an unchanged answer is re-confirmed, and not any
    non-answer row, so a failed Refresh never advances it.
    """
    return session.scalar(
        select(func.max(SourceObservation.checked_at)).where(
            SourceObservation.node_id == node_id,
            SourceObservation.is_current.is_(True),
            SourceObservation.status.in_(ANSWER_STATUSES),
        )
    )


def record_observation(
    session: Session,
    *,
    node_id: int,
    source: Source,
    status: str,
    verdict: str = "unknown",
    score: int | None = None,
    summary: str = "",
    evidence: dict[str, Any] | None = None,
    raw: dict[str, Any] | None = None,
    evidence_url: str | None = None,
    job_id: int | None = None,
    is_live: bool = False,
    latency_ms: int | None = None,
    http_status: int | None = None,
    ttl_seconds: int | None = None,
) -> SourceObservation | None:
    """Record what a source just said. Returns the current row, or None when
    the answer was deliberately not persisted.

    Four outcomes:
      0. A non-answer arrives while an answer is current -> nothing changes; the
         existing row is returned (see the comment where it is handled).
      1. `status` is in NEVER_PERSISTED  -> nothing is written at all.
      2. The answer is identical to the current row -> that row's
         `checked_at`/`expires_at` move forward; no new row.
      3. The answer differs (or is the first) -> the current row is
         superseded and a new current row is inserted.
    """
    if status in NEVER_PERSISTED:
        return None

    # The contracts already repair untrusted data at the boundary, but this is
    # the one place that writes, so it repairs too: a NUL byte, a NaN or a
    # datetime in an answer must never cost the analyst the whole observation.
    evidence = json_safe(evidence or {})
    raw = bound_raw(json_safe(raw) if raw is not None else None)
    summary = clean_text(summary)
    digest = content_hash(status, verdict, score, evidence)
    ttl = ttl_seconds if ttl_seconds is not None else source.cache_ttl_seconds
    expires = _now() + dt.timedelta(seconds=ttl)

    _lock_pair(session, node_id, source.id)
    current = session.scalar(
        select(SourceObservation).where(
            SourceObservation.node_id == node_id,
            SourceObservation.source_id == source.id,
            SourceObservation.is_current.is_(True),
        )
    )

    # --- 0. a failed refresh must not destroy the last good answer -------
    # `error`, `rate_limited` and `unsupported` used to supersede the current
    # row, so a Refresh that hit a quota or a timeout replaced a good verdict
    # with an error row and the page lost its data. Now the answer stands, its
    # `checked_at` does NOT move (a failure is not a pull), and the caller
    # records the failure in the job log. Returns the row that is still current.
    if status not in ANSWER_STATUSES and current is not None and current.status in ANSWER_STATUSES:
        return current

    # --- 2. unchanged: refresh the clock, keep one row -------------------
    if current is not None and current.content_hash == digest:
        current.checked_at = _now()
        current.expires_at = expires
        if raw is not None:
            # Keep the freshest raw payload for the unchanged answer; it is
            # what a future re-parse will run against.
            current.raw = raw
        session.flush()
        return current

    # --- 3. changed: supersede, then append ------------------------------
    if current is not None:
        session.execute(
            update(SourceObservation)
            .where(SourceObservation.id == current.id)
            .values(is_current=False)
        )
        # Flush before inserting the replacement: the partial unique index
        # uq_observation_current permits only one current row per
        # (node, source), so the old flag must land first.
        session.flush()

    observation = SourceObservation(
        node_id=node_id,
        source_id=source.id,
        job_id=job_id,
        status=status,
        verdict=verdict,
        score=score,
        summary=summary[:2000],
        evidence=evidence,
        raw=raw,
        evidence_url=evidence_url,
        content_hash=digest,
        is_live=is_live,
        latency_ms=latency_ms,
        http_status=http_status,
        fetched_at=_now(),
        checked_at=_now(),
        expires_at=expires,
        is_current=True,
    )
    session.add(observation)
    session.flush()
    return observation


def current_observation(
    session: Session, *, node_id: int, source_id: int, fresh_only: bool = True
) -> SourceObservation | None:
    """The source's current answer, or None when there is none / it expired."""
    statement = select(SourceObservation).where(
        SourceObservation.node_id == node_id,
        SourceObservation.source_id == source_id,
        SourceObservation.is_current.is_(True),
    )
    if fresh_only:
        statement = statement.where(SourceObservation.expires_at > _now())
    return session.scalar(statement)


def observation_history(
    session: Session, *, node_id: int, source_id: int | None = None, limit: int = 50
) -> list[SourceObservation]:
    """Everything a source has ever said about this node, newest first.

    This function is the whole point of the append-only design: it is not
    expressible at all against a schema that overwrites.
    """
    statement = (
        select(SourceObservation)
        .where(SourceObservation.node_id == node_id)
        .order_by(SourceObservation.fetched_at.desc())
        .limit(limit)
    )
    if source_id is not None:
        statement = statement.where(SourceObservation.source_id == source_id)
    return list(session.scalars(statement).all())


def score_timeline(
    session: Session, *, node_id: int, source_id: int
) -> list[tuple[dt.datetime, int | None, str]]:
    """`(when, score, verdict)` for every distinct answer, oldest first.

    What a "detection over time" chart is drawn from.
    """
    rows = session.execute(
        select(
            SourceObservation.fetched_at,
            SourceObservation.score,
            SourceObservation.verdict,
        )
        .where(
            SourceObservation.node_id == node_id,
            SourceObservation.source_id == source_id,
        )
        .order_by(SourceObservation.fetched_at.asc())
    ).all()
    return [(row[0], row[1], row[2]) for row in rows]
