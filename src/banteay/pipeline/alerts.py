"""Telegram alerts for scheduled searches: the database side (ADR 0028).

    discover_chats()   read the bot's updates, record the groups it joined or left (no chat id typed)
    alert_after_run()  after a scheduled run is COMMITTED: decide, build, send, record the result
    send_test()        "is it working?" - a short message to the team chat
    alerts_status()    configured or not, which chat, which candidates

What leaves Banteay (Telegram is a third party, so ADR 0004 applies to messages too):
* only values that may be sent anywhere: a private address or internal hostname is withheld
  (counted, never shown), whatever its verdict;
* nothing marked TLP:AMBER, AMBER+STRICT or RED (an observable or a report) - counted, never shown;
* synthetic demo data keeps its [DEMO] label;
* every value is defanged and escaped (`alerts/messages.show`);
* a failed run sends no error text, only "failed, see Banteay".

The send happens after the run's own commit and outside the graph write lock: a slow or failed
Telegram call can never undo or hold up a run. The result goes on the run's job
(`parameters.alert = {status: sent|failed|skipped, reason, at, chat_id, message_id}`) and as a job
event, so the UI can say "alert sent" or "alert failed: ...". Nothing here raises for a Telegram
problem; the caller still wraps it, for database errors.
"""

from __future__ import annotations

import datetime as dt
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..alerts import messages, rules, telegram
from ..config import secret, settings
from ..db.models import Job, ScheduledSearch
from ..indicators import detect
from ..repository import log_event
from ..repository.alert_chats import (
    active_chat,
    chat_gone,
    chat_moved,
    list_chats,
    record_chat_event,
)
from ..repository.schedules import run_hits
from .feeds import KeyFor

log = logging.getLogger(__name__)
UTC = dt.UTC

TOKEN_KEY = "TELEGRAM_BOT_TOKEN"
RESTRICTED_TLP = frozenset({"amber", "amber+strict", "red"})
WITHHELD_QUERY = "(internal value withheld)"

#: getUpdates offset per bot, in memory. Telegram forgets confirmed updates on its side, so a restart
#: only means the next call reads what has not been confirmed yet; recording a chat twice is harmless.
_offsets: dict[str, int] = {}
_usernames: dict[str, str] = {}          # bot id -> @username (getMe), asked once per process
_offsets_lock = threading.Lock()


@dataclass(slots=True)
class DiscoverResult:
    changes: list[str] = field(default_factory=list)
    error: str = ""


def _now() -> dt.datetime:
    return dt.datetime.now(UTC)


def _chat_view(c: Any) -> dict[str, Any]:
    return {"chat_id": c.chat_id, "title": c.title, "type": c.chat_type, "state": c.state,
            "first_seen": c.first_seen, "last_seen": c.last_seen}


def alerts_status(session: Session, *, key_for: KeyFor = secret) -> dict[str, Any]:
    problem = telegram.token_problem(key_for(TOKEN_KEY))
    chats = list_chats(session)
    active = next((c for c in chats if c.state == "active"), None)
    return {"configured": problem is None, "problem": problem, "public_url": settings.public_url or None,
            "chat": _chat_view(active) if active else None,
            "chats": [_chat_view(c) for c in chats]}


def discover_chats(session: Session, *, client: httpx.Client | None = None, key_for: KeyFor = secret,
                   now: dt.datetime | None = None) -> DiscoverResult:
    """One getUpdates call; every group event is recorded. The caller commits."""
    token = key_for(TOKEN_KEY)
    problem = telegram.token_problem(token)
    if problem:
        return DiscoverResult(error=problem)
    bot = token.split(":", 1)[0]
    with _offsets_lock:
        offset = _offsets.get(bot)
    updates, error = telegram.get_updates(client, token, offset)
    if error:
        return DiscoverResult(error=error)
    now = now or _now()
    result = DiscoverResult()
    for ev in telegram.chat_events(updates):
        # each event on its own savepoint: one that cannot be stored is skipped and logged, and the
        # offset still moves past it, so it is never retried for ever (fuzz finding: poison update)
        try:
            with session.begin_nested():
                change = record_chat_event(session, ev.chat_id, chat_type=ev.chat_type, title=ev.title,
                                           present=ev.present, migrate_to=ev.migrate_to, now=now)
        except Exception as exc:
            log.warning("telegram update %s skipped: %s", ev.update_id, type(exc).__name__)
            continue
        if change:
            result.changes.append(change)
    ids = [i for i in (telegram._int(u.get("update_id")) for u in updates) if i is not None]
    if ids:
        with _offsets_lock:
            _offsets[bot] = max(ids) + 1
    return result


# ------------------------------------------------------------------ one run
def _run_link(job_id: int) -> str | None:
    base = settings.public_url
    return f"{base}/schedules/runs/{job_id}" if base else None


def _sendable(value: str) -> bool:
    """May this value appear in a message? Same predicate as for the reputation sources (ADR 0004)."""
    return detect(value).outbound_block_reason is None


def _flags(session: Session, hits: list[dict[str, Any]]) -> tuple[dict[int, tuple[str, bool]], dict[int, str]]:
    """{node_id: (tlp, is_synthetic)}, {report_id: tlp} for the hits that may be listed."""
    node_ids = [h["ref_id"] for h in hits if h["kind"] == "node"]
    report_ids = [h["ref_id"] for h in hits if h["kind"] == "report"]
    nodes = {r[0]: (r[1] or "clear", bool(r[2])) for r in session.execute(text(
        "SELECT n.id, o.tlp::text, COALESCE(o.is_synthetic, e.is_synthetic, false) FROM nodes n "
        "LEFT JOIN observables o ON o.node_id = n.id LEFT JOIN entities e ON e.node_id = n.id "
        "WHERE n.id = ANY(:ids)"), {"ids": node_ids})} if node_ids else {}
    reports = {r[0]: r[1] for r in session.execute(text(
        "SELECT id, tlp::text FROM intel_reports WHERE id = ANY(:ids)"), {"ids": report_ids})} if report_ids else {}
    return nodes, reports


def build_findings(session: Session, summary: dict[str, Any], hits: list[dict[str, Any]]) -> tuple[list[messages.Finding], int]:
    """(what may be listed, how many were withheld). Order: the verdict change, new bad indicators,
    new reports - the same things `rules.decide` alerts on."""
    nodes, reports = _flags(session, hits)
    findings: list[messages.Finding] = []
    withheld = 0

    def node_ok(h: dict[str, Any]) -> bool:
        tlp, _ = nodes.get(h["ref_id"], ("clear", False))
        return tlp not in RESTRICTED_TLP and _sendable(h["label"])

    before, now = summary.get("verdict_before"), summary.get("verdict_now")
    subject = next((h for h in hits if (h.get("detail") or {}).get("role") == "subject"), None)
    if subject is not None and rules.ALERT_ON_WORSE_VERDICT and rules.worse_verdict(before, now):
        if node_ok(subject):
            findings.append(messages.verdict_finding(str(before), str(now), subject["label"],
                                                     demo=nodes.get(subject["ref_id"], ("", False))[1]))
        else:
            withheld += 1
    for h in hits:
        d = h.get("detail") or {}
        if not h.get("is_new"):
            continue
        if h["kind"] == "node" and d.get("verdict") in rules.ALERT_VERDICTS:
            if node_ok(h):
                findings.append(messages.indicator_finding(d["verdict"], str(d.get("type") or ""), h["label"],
                                                           demo=nodes.get(h["ref_id"], ("", False))[1]))
            else:
                withheld += 1
        elif h["kind"] == "report" and rules.ALERT_ON_NEW_REPORTS:
            # TLP, and a title that is itself an internal value (fuzz finding F6)
            if reports.get(h["ref_id"], "clear") in RESTRICTED_TLP or not _sendable(h["label"]):
                withheld += 1
            else:
                findings.append(messages.report_finding(h["label"], d.get("source")))
    return findings, withheld


def _failure_alert_sent_recently(session: Session, schedule_id: int, job_id: int, now: dt.datetime) -> bool:
    return session.execute(text(
        """
        SELECT 1 FROM jobs WHERE kind = 'scheduled' AND (parameters ->> 'schedule_id')::bigint = :s AND id <> :j
          AND status = 'failed' AND parameters -> 'alert' ->> 'status' = 'sent' AND started_at > :since LIMIT 1
        """), {"s": schedule_id, "j": job_id,
               "since": now - dt.timedelta(hours=rules.FAILURE_ALERT_EVERY_HOURS)}).first() is not None


def _record(session: Session, job: Job, status: str, reason: str, now: dt.datetime, **extra: Any) -> dict[str, Any]:
    alert = {"status": status, "reason": reason[:300], "at": now.isoformat(), **extra}
    job.parameters = {**job.parameters, "alert": alert}
    level = {"sent": "info", "skipped": "info"}.get(status, "warning")
    log_event(session, job, level=level, message=f"Telegram alert {status}: {reason[:300]}")
    session.flush()
    return alert


def alert_after_run(session: Session, schedule: ScheduledSearch, job: Job, *, client: httpx.Client | None = None,
                    key_for: KeyFor = secret, now: dt.datetime | None = None,
                    sleep: Callable[[float], None] = time.sleep) -> dict[str, Any] | None:
    """Call after the run is committed. None when the schedule does not notify; otherwise what was
    recorded on the job. The caller commits."""
    if not schedule.notify:
        return None
    now = now or _now()
    summary = (job.parameters or {}).get("summary") or {}
    hits = [{"kind": h.kind, "ref_id": h.ref_id, "label": h.label, "detail": h.detail or {}, "is_new": h.is_new}
            for h in run_hits(session, job.id)]
    decision = rules.decide(job.status, summary, hits)
    if decision.kind == "failure" and _failure_alert_sent_recently(session, schedule.id, job.id, now):
        return _record(session, job, "skipped", f"a failure alert was already sent in the last "
                                                f"{rules.FAILURE_ALERT_EVERY_HOURS} h", now)
    if not decision.send:
        return _record(session, job, "skipped", decision.reasons[0], now)
    token = key_for(TOKEN_KEY)
    problem = telegram.token_problem(token)
    if problem:
        return _record(session, job, "skipped", problem, now)
    chat = active_chat(session)
    if chat is None:
        return _record(session, job, "skipped", "no team chat yet: add the bot to the team's Telegram group", now)

    query = schedule.query if _sendable(schedule.query) else WITHHELD_QUERY
    if decision.kind == "failure":
        body = messages.failure_alert(schedule_name=schedule.name, query=query, link=_run_link(job.id))
    else:
        findings, withheld = build_findings(session, summary, hits)
        body = messages.run_alert(schedule_name=schedule.name, query=query,
                                  summary=str((summary.get("assessment") or {}).get("summary") or ""),
                                  reasons=decision.reasons, findings=findings, withheld=withheld,
                                  link=_run_link(job.id))
    chat_id = chat.chat_id
    sent = telegram.send_message(client, token, chat_id, body, sleep=sleep)
    if sent.migrate_to_chat_id is not None:
        moved = chat_moved(session, chat_id, sent.migrate_to_chat_id, now=now)
        if moved is not None and moved.state == "active":
            chat_id = moved.chat_id
            sent = telegram.send_message(client, token, chat_id, body, sleep=sleep)
    elif sent.chat_gone:
        chat_gone(session, chat_id, now=now)
    reason = "; ".join(decision.reasons) if sent.status == "sent" else sent.reason
    return _record(session, job, sent.status, reason, now, chat_id=chat_id, message_id=sent.message_id)


def _bot_username(client: httpx.Client | None, token: str) -> str:
    """The bot's @username, asked once per process (getMe) and then remembered."""
    bot = token.split(":", 1)[0]
    with _offsets_lock:
        if bot in _usernames:
            return _usernames[bot]
    me, error = telegram.get_me(client, token)
    name = str(me.get("username") or "")
    if not error and name:
        with _offsets_lock:
            _usernames[bot] = name
    return name


def send_test(session: Session, *, client: httpx.Client | None = None, key_for: KeyFor = secret,
              now: dt.datetime | None = None) -> dict[str, Any]:
    """Send "connected" to the team chat. The caller commits (discovery writes).

    Speed [measured 2026-10-11, ~215 ms round trip to Telegram]: each new HTTPS connection costs
    ~0.6 s, and Telegram delays every other getUpdates by ~3 s when they come seconds apart (the
    scheduler polls each minute). So: discovery only when there is no team chat yet (the scheduler
    and "Check for groups" find new groups), the bot's name is remembered, and one connection
    serves every call. 2.3 s (up to ~5.3 s) became one sendMessage."""
    token = key_for(TOKEN_KEY)
    problem = telegram.token_problem(token)
    if problem:
        return {"status": "failed", "reason": problem, "changes": []}
    own = client is None
    active = client or httpx.Client(timeout=telegram.TIMEOUT_SECONDS)
    try:
        changes: list[str] = []
        chat = active_chat(session)
        if chat is None:
            found = discover_chats(session, client=active, key_for=key_for, now=now)
            if found.error:
                return {"status": "failed", "reason": found.error, "changes": found.changes}
            changes, chat = found.changes, active_chat(session)
        if chat is None:
            return {"status": "failed", "changes": changes,
                    "reason": "No team chat yet. Add the bot to the group (or, if it is already there, send "
                              "/start@<bot username> in the group), then try again."}
        text_ = messages.connected_alert(chat_title=chat.title, bot_username=_bot_username(active, token))
        sent = telegram.send_message(active, token, chat.chat_id, text_)
    finally:
        if own:
            active.close()
    if sent.chat_gone:
        chat_gone(session, chat.chat_id, now=now or _now())
    return {"status": sent.status, "reason": sent.reason, "chat": _chat_view(chat), "changes": changes}
