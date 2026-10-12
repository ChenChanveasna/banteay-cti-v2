"""Retro-hunt: which indicators in this log does the database already know? (ADR 0033)

An analyst pastes a firewall, proxy or DNS log. Every line goes through the ordinary extractor
(`extract_iocs`, the one used for reports), the indicators found are matched against `nodes` by
their `lookup_key`, and the answer is the list of matches with the lines they were on. It answers
"was anything bad in here?" for threats learned about AFTER the log was written.

Database only, on purpose: nothing from the log is sent to any source, so a hunt costs no quota,
is instant, and an internal log never leaves the building (ADR 0004). An indicator the database
does not know is reported as unknown, never as clean; the analyst can send those to a batch. An
internal one (`dc01.corp.local`) is still matched, since an analyst may have flagged it, but when
unknown it is only counted: it could never be looked up.

Which verdict counts: the team's analyst verdict when there is one (ADR 0025: a false positive
marked `benign` stops being a hit), otherwise the stored aggregate. Both are returned.

The hunt is recorded as one job (`kind='hunt'`, migration 014). Its full result is kept in
`jobs.parameters['result']`, the verdicts as they were at hunt time, and each matched indicator
gets a `job_targets` row (status `match`, `node_id` set) so an indicator's case file can say
"seen in our logs". Lines themselves are not stored, only a short example per match.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db.jsonsafe import clean_text, json_safe
from ..indicators import extract_iocs
from ..repository import add_job_targets, finish_job, log_event, start_job

#: The largest log accepted. Extraction runs ~2-3 s per MB of ordinary log lines [measured].
MAX_INPUT_BYTES = 2 * 1024 * 1024
#: A longer line is cut to this before extraction (bounds the worst-case regex cost per line).
MAX_LINE_CHARS = 8192
#: Per match: how many line numbers and how much of the first line are kept.
MAX_LINE_NUMBERS = 20
MAX_EXAMPLE_CHARS = 300
#: How many matches and unknown values are kept in the stored result (flagged matches sort first).
MAX_STORED_HITS = 1000
MAX_UNKNOWN = 500

FLAGGED = ("malicious", "suspicious")
_SEVERITY = {"malicious": 0, "suspicious": 1}


class HuntInputError(ValueError):
    """The input cannot be hunted (too big, empty)."""


_MATCH = text(
    """
    SELECT n.id AS node_id, n.lookup_key, n.display_name, n.kind,
           o.verdict, o.threat_score, o.confidence, o.assessed_at,
           av.verdict AS analyst_verdict, av.reason AS analyst_reason
    FROM nodes n
    LEFT JOIN observables o ON o.node_id = n.id
    LEFT JOIN LATERAL (
        SELECT verdict, reason FROM analyst_verdicts a
        WHERE a.node_id = n.id ORDER BY a.created_at DESC, a.id DESC LIMIT 1
    ) av ON true
    WHERE n.lookup_key = ANY(:keys)
    """
)


def hunt(session: Session, log_text: str, *, label: str | None = None, trigger: str = "manual",
         now: dt.datetime | None = None) -> dict[str, Any]:
    """Match every indicator in `log_text` against the database and record the hunt as a job.
    Returns the result (JSON-safe). Sends nothing anywhere. Caller commits."""
    if len(log_text.encode("utf-8", "surrogatepass")) > MAX_INPUT_BYTES:
        raise HuntInputError(f"the log is larger than {MAX_INPUT_BYTES // (1024 * 1024)} MB; split it into parts")
    if not log_text.strip():
        raise HuntInputError("the log is empty")

    # 1. Extract, line by line, so every indicator knows which lines it was on.
    found: dict[str, dict[str, Any]] = {}
    lines = cut = 0
    for number, line in enumerate(log_text.splitlines(), start=1):
        if not line.strip():
            continue
        lines += 1
        if len(line) > MAX_LINE_CHARS:
            cut += 1
            line = line[:MAX_LINE_CHARS]
        for indicator in extract_iocs(line):
            entry = found.setdefault(indicator.lookup_key, {
                "lookup_key": indicator.lookup_key, "value": indicator.value, "ioc_type": indicator.type.value,
                "sendable": indicator.is_sendable, "line_count": 0, "lines": [],
                "example": clean_text(line.strip())[:MAX_EXAMPLE_CHARS]})
            entry["line_count"] += 1
            if len(entry["lines"]) < MAX_LINE_NUMBERS:
                entry["lines"].append(number)

    # 2. Match against the database in one query.
    rows = {r["lookup_key"]: r for r in session.execute(_MATCH, {"keys": list(found)}).mappings()} if found else {}
    hits, unknown, internal = [], [], 0
    for key, entry in found.items():
        row = rows.get(key)
        if row is None:
            if entry["sendable"]:
                unknown.append(entry["value"])
            else:
                internal += 1
            continue
        scored = row["verdict"] not in (None, "unknown") and row["assessed_at"] is not None
        verdict = row["analyst_verdict"] or row["verdict"]
        hits.append(entry | {
            "node_id": row["node_id"], "name": row["display_name"], "kind": row["kind"],
            "verdict": row["verdict"], "score": row["threat_score"] if scored else None,
            "confidence": row["confidence"] if scored else None, "assessed_at": row["assessed_at"],
            "analyst_verdict": row["analyst_verdict"], "analyst_reason": row["analyst_reason"],
            "flagged": verdict in FLAGGED})
    hits.sort(key=lambda h: (not h["flagged"], _SEVERITY.get(h["analyst_verdict"] or h["verdict"], 2),
                             -(h["score"] or 0), h["lines"][0]))

    flagged = sum(h["flagged"] for h in hits)
    result = {
        "lines": lines, "lines_cut": cut, "indicators": len(found), "known": len(hits), "flagged": flagged,
        "unknown_count": len(unknown), "internal_unknown": internal, "hits": hits[:MAX_STORED_HITS], "hits_total": len(hits),
        "unknown": unknown[:MAX_UNKNOWN]}

    # 3. Record it: one job, one target per matched indicator.
    job = start_job(session, kind="hunt", trigger=trigger, query=clean_text(label)[:200] if label else None,
                    parameters={"result": json_safe(result)}, started_at=now)
    add_job_targets(session, job, [
        {"raw_input": h["lookup_key"], "node_id": h["node_id"], "ioc_type": h["ioc_type"], "status": "match",
         "note": f"{h['line_count']} line(s), first on line {h['lines'][0]}"} for h in hits])
    job.items_fetched = len(hits)
    log_event(session, job, level="info", message=(
        f"hunt: {lines} lines, {len(found)} indicators, {len(hits)} known, {flagged} flagged, "
        f"{len(unknown)} unknown, {internal} internal" + (f", {cut} long lines cut to {MAX_LINE_CHARS} characters" if cut else "")))
    finish_job(session, job)
    session.flush()
    return json_safe({"id": job.id, "label": job.query, "started_at": job.started_at, **result})


def hunt_report(session: Session, job_id: int) -> dict[str, Any] | None:
    """A recorded hunt as it was returned (verdicts at hunt time), or None if there is none."""
    row = session.execute(text(
        "SELECT id, query, started_at, parameters FROM jobs WHERE id = :id AND kind = 'hunt'"),
        {"id": job_id}).mappings().first()
    if row is None:
        return None
    return json_safe({"id": row["id"], "label": row["query"], "started_at": row["started_at"],
                      **row["parameters"].get("result", {})})


def list_hunts(session: Session, *, limit: int = 20) -> list[dict[str, Any]]:
    """The most recent hunts with their counts, newest first."""
    return json_safe([dict(r) for r in session.execute(text(
        """
        SELECT id, query AS label, started_at,
               (parameters->'result'->>'lines')::int AS lines,
               (parameters->'result'->>'indicators')::int AS indicators,
               (parameters->'result'->>'known')::int AS known,
               (parameters->'result'->>'flagged')::int AS flagged
        FROM jobs WHERE kind = 'hunt' ORDER BY started_at DESC, id DESC LIMIT :limit
        """), {"limit": limit}).mappings()])


def hunts_for_node(session: Session, node_id: int, *, limit: int = 5) -> list[dict[str, Any]]:
    """The latest hunts that found this indicator in a log ("seen in our logs", for the case file)."""
    return [dict(r) for r in session.execute(text(
        """
        SELECT j.id, j.query AS label, j.started_at, t.note
        FROM job_targets t JOIN jobs j ON j.id = t.job_id
        WHERE t.node_id = :node AND j.kind = 'hunt'
        ORDER BY j.started_at DESC, j.id DESC LIMIT :limit
        """), {"node": node_id, "limit": limit}).mappings()]
