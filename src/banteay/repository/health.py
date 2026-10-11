"""What every source was asked, and how it answered, read back from the job log (source health).

Nothing new is stored for this: every request already leaves a structured event on its job
(`jobs.events`: source, status, live, latency_ms, http_status, message) - lookups, Refresh, batches
(each target is a lookup), expansions and feed runs alike. This only reads them back.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session


def source_events(session: Session, *, since: dt.datetime) -> list[dict[str, Any]]:
    """Every event that names a source, from jobs started since `since`, oldest first."""
    rows = session.execute(text(
        """
        SELECT e ->> 'source' AS source, (e ->> 'at')::timestamptz AS at, e ->> 'level' AS level,
               e ->> 'message' AS message, COALESCE(e -> 'detail', '{}'::jsonb) AS detail, j.kind, j.id AS job_id
        FROM jobs j CROSS JOIN LATERAL jsonb_array_elements(j.events) e
        WHERE j.started_at >= :since AND e ? 'source' AND jsonb_typeof(e) = 'object'
        ORDER BY (e ->> 'at')::timestamptz, j.id
        """), {"since": since}).mappings().all()
    return [dict(r) for r in rows]
