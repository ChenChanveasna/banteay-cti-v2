"""What the team's analysts say about a node: a verdict with a reason, notes, tags (migration 010,
ADR 0025). The three tables are written here and nowhere else.

Nothing here touches a source's answer. The analyst verdict is stored beside the sources' aggregate
and is append-only: the current verdict is the newest row, and withdrawing one appends a row with no
verdict, so "who decided what, when, and why" is never lost.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..db.jsonsafe import clean_text
from ..db.models import AnalystNote, AnalystVerdict, NodeTag

VERDICTS = ("malicious", "suspicious", "benign")
MAX_REASON = 2000
MAX_NOTE = 5000
_TAG = re.compile(r"^[a-z0-9][a-z0-9:._-]{0,49}$")


class AnnotationError(ValueError):
    """A write that cannot be stored as asked; the message is for the person asking."""


def _text(value: str, what: str, limit: int) -> str:
    value = clean_text(value or "").strip()
    if not 1 <= len(value) <= limit:
        raise AnnotationError(f"The {what} must be 1 to {limit} characters.")
    return value


def _node(session: Session, node_id: int) -> dict[str, Any]:
    row = session.execute(text(
        "SELECT n.id, n.lookup_key, o.node_id IS NOT NULL AS is_observable "
        "FROM nodes n LEFT JOIN observables o ON o.node_id = n.id WHERE n.id = :n"), {"n": node_id}).mappings().first()
    if row is None:
        raise AnnotationError(f"There is no node {node_id}.")
    return dict(row)


def normalise_tag(tag: str) -> str:
    """`Phishing Campaign Sept` -> `phishing-campaign-sept`. Raises AnnotationError if it cannot be a tag."""
    value = re.sub(r"\s+", "-", clean_text(tag or "").strip().lower())
    if not _TAG.match(value):
        raise AnnotationError("A tag is 1 to 50 characters: letters, digits and : . _ - (it starts with a letter or digit).")
    return value


# ------------------------------------------------------------------ verdicts
def set_verdict(session: Session, node_id: int, *, verdict: str | None, reason: str, user_id: int | None = None,
                username: str = "", now: dt.datetime | None = None) -> AnalystVerdict:
    """Append a verdict (or, with `verdict=None`, withdraw the current one). Only an indicator
    (observable) can have one: a CVE or an ATT&CK technique is not malicious or benign."""
    if verdict is not None and verdict not in VERDICTS:
        raise AnnotationError(f"The verdict must be one of {', '.join(VERDICTS)}, or empty to withdraw it.")
    reason = _text(reason, "reason", MAX_REASON)
    node = _node(session, node_id)
    if not node["is_observable"]:
        raise AnnotationError("Only an indicator (IP, domain, URL, hash...) can be given a verdict.")
    if verdict is None and current_verdict(session, node_id) is None:
        raise AnnotationError("There is no analyst verdict to withdraw.")
    row = AnalystVerdict(node_id=node_id, verdict=verdict, reason=reason, user_id=user_id,
                         username=clean_text(username)[:64])
    if now is not None:
        row.created_at = now
    session.add(row)
    session.flush()
    return row


def verdict_history(session: Session, node_id: int, *, limit: int = 20) -> list[dict[str, Any]]:
    """Newest first, withdrawals included."""
    rows = session.scalars(select(AnalystVerdict).where(AnalystVerdict.node_id == node_id)
                           .order_by(AnalystVerdict.created_at.desc(), AnalystVerdict.id.desc()).limit(limit))
    return [{"id": r.id, "verdict": r.verdict, "reason": r.reason, "username": r.username, "created_at": r.created_at}
            for r in rows]


def current_verdict(session: Session, node_id: int) -> dict[str, Any] | None:
    """The newest verdict row, or None if there is none or the newest one withdrew it."""
    newest = verdict_history(session, node_id, limit=1)
    return newest[0] if newest and newest[0]["verdict"] is not None else None


# ------------------------------------------------------------------ notes
def add_note(session: Session, node_id: int, *, body: str, user_id: int | None = None, username: str = "",
             now: dt.datetime | None = None) -> AnalystNote:
    body = _text(body, "note", MAX_NOTE)
    _node(session, node_id)
    row = AnalystNote(node_id=node_id, body=body, user_id=user_id, username=clean_text(username)[:64])
    if now is not None:
        row.created_at = now
    session.add(row)
    session.flush()
    return row


def get_note(session: Session, note_id: int) -> AnalystNote | None:
    return session.get(AnalystNote, note_id)


def delete_note(session: Session, note: AnalystNote) -> None:
    session.delete(note)
    session.flush()


# ------------------------------------------------------------------ tags
def add_tag(session: Session, node_id: int, tag: str, *, user_id: int | None = None, username: str = "") -> tuple[str, bool]:
    """Returns (the normalised tag, whether it was new on this node). Adding it twice is harmless."""
    tag = normalise_tag(tag)
    _node(session, node_id)
    created = session.execute(text(
        "INSERT INTO node_tags (node_id, tag, user_id, username) VALUES (:n, :t, :u, :name) "
        "ON CONFLICT (node_id, tag) DO NOTHING RETURNING tag"),
        {"n": node_id, "t": tag, "u": user_id, "name": clean_text(username)[:64]}).scalar() is not None
    return tag, created


def remove_tag(session: Session, node_id: int, tag: str) -> bool:
    """Whether the tag was there (and is now gone)."""
    row = session.get(NodeTag, (node_id, normalise_tag(tag)))
    if row is None:
        return False
    session.delete(row)
    session.flush()
    return True


def all_tags(session: Session) -> list[dict[str, Any]]:
    """Every tag in use with how many nodes carry it, most used first."""
    rows = session.execute(text("SELECT tag, count(*) AS count FROM node_tags GROUP BY tag ORDER BY count(*) DESC, tag"))
    return [dict(r._mapping) for r in rows]


# ------------------------------------------------------------------ for the case file
def annotations_for(session: Session, node_id: int) -> dict[str, Any]:
    """Everything analysts have said about a node: current verdict, its history, notes, tags."""
    history = verdict_history(session, node_id)
    notes = session.scalars(select(AnalystNote).where(AnalystNote.node_id == node_id)
                            .order_by(AnalystNote.created_at.desc(), AnalystNote.id.desc()).limit(100))
    tags = session.scalars(select(NodeTag).where(NodeTag.node_id == node_id).order_by(NodeTag.tag))
    return {
        "verdict": history[0] if history and history[0]["verdict"] is not None else None,
        "history": history,
        "notes": [{"id": n.id, "body": n.body, "username": n.username, "created_at": n.created_at} for n in notes],
        "tags": [{"tag": t.tag, "username": t.username, "created_at": t.created_at} for t in tags],
    }


# ------------------------------------------------------------------ the Analyst page
def list_decisions(session: Session, *, verdict: str | None = None, disagreeing: bool = False,
                   limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    """Every indicator with a CURRENT analyst verdict, most recently decided first, beside the sources'
    own verdict. `disagreeing`: only where the two differ (a benign verdict on a flagged indicator is a
    false positive). Returns (rows, total)."""
    where = ["cur.verdict IS NOT NULL"]
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    if verdict:
        where.append("cur.verdict = :verdict")
        params["verdict"] = verdict
    if disagreeing:
        where.append("cur.verdict <> o.verdict::text")
    body = f"""
        FROM (SELECT DISTINCT ON (node_id) id, node_id, verdict, reason, username, created_at
              FROM analyst_verdicts ORDER BY node_id, created_at DESC, id DESC) cur
        JOIN nodes n ON n.id = cur.node_id JOIN observables o ON o.node_id = n.id
        WHERE {" AND ".join(where)}"""
    rows = session.execute(text(f"""
        SELECT cur.id, n.id AS node_id, n.lookup_key, o.obs_type AS type, o.value,
               o.verdict::text AS source_verdict, o.threat_score AS score,
               cur.verdict, cur.reason, cur.username, cur.created_at {body}
        ORDER BY cur.created_at DESC, cur.id DESC LIMIT :limit OFFSET :offset"""), params).mappings()
    return [dict(r) for r in rows], int(session.execute(text(f"SELECT count(*) {body}"), params).scalar() or 0)


def list_activity(session: Session, *, limit: int = 50, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
    """Every verdict change and note, newest first: what the team has been doing. Returns (rows, total).
    A deleted note is gone from here; the audit log keeps it."""
    params: dict[str, Any] = {"limit": limit, "offset": offset}
    events = """
        SELECT 'verdict' AS kind, v.id, v.node_id, v.verdict, v.reason AS text, v.username, v.created_at
          FROM analyst_verdicts v
        UNION ALL
        SELECT 'note', a.id, a.node_id, NULL, a.body, a.username, a.created_at FROM analyst_notes a"""
    rows = [dict(r) for r in session.execute(text(f"""
        SELECT e.kind, e.id, e.node_id, n.lookup_key, e.verdict, e.text, e.username, e.created_at
        FROM ({events}) e JOIN nodes n ON n.id = e.node_id
        ORDER BY e.created_at DESC, e.kind, e.id DESC LIMIT :limit OFFSET :offset"""), params).mappings()]
    total = session.execute(text(f"SELECT count(*) FROM ({events}) e")).scalar() or 0
    return rows, int(total)
