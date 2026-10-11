"""Scheduled searches: run a saved query again on an interval and say what is NEW (ADR 0022).

v1 had this ("Schedule Run"); v2 builds it on the one job model. A run is a `jobs` row of kind
'scheduled'; what it found is `scheduled_run_hits`; the diff is against the previous COMPLETED run.

What one run does:

* **An indicator, CVE or ATT&CK id** goes through the ordinary `lookup()` - so database-first, the
  private-address guard, source switches, quota and the Refresh cooldown all apply unchanged. With
  `refresh` on, an indicator already stored is looked up again at the sources (that is the point of
  watching it; it spends one request per source per run, which is why the interval is at least an
  hour). Hits: the indicator itself, everything it links to, and the reports that mention it.
* **A name** ("LockBit", "APT28") is a name search plus the intel reports whose text matches. It
  spends no quota: reports come from the feeds, which the feed scheduler already collects. (v1's
  keyword watches never saw anything new; this is the case they were for.)
* **The diff**: a hit is new when the previous completed run did not have it; a first run has
  nothing new by definition (it is the baseline). For an indicator, a change of its verdict is
  reported too.
* **The assessment** is rule-based and short, like ADR 0019: what changed, and what to do about it.
  It only states what the hits show.

Due schedules run on the scheduler thread in `banteay serve`, one after another, each committed on
its own, under their own advisory lock (two servers never run the same schedule twice). A run that
crashes is recorded as a failed job and the schedule still moves on to its next time, so a broken
query is retried once per interval, never once per tick.
"""

from __future__ import annotations

import datetime as dt
import logging
from collections.abc import Callable, Sequence
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import secret
from ..db.models import Job, ScheduledSearch
from ..indicators import IocType, detect
from ..repository import finish_job, log_event, start_job
from ..repository.browse import list_reports
from ..repository.reads import reports_for_node
from ..repository.schedules import due_schedules, previous_run, run_hits, save_hits
from .alerts import alert_after_run
from .feeds import KeyFor
from .lookup import lookup

log = logging.getLogger(__name__)
UTC = dt.UTC

#: Advisory-lock key for "scheduled searches are being run" (not the feed tick's …5902, nor the
#: graph write lock's …5901: a run holds this one while lookup() takes the graph lock).
SEARCH_LOCK = 0x42414E5445415903
MAX_REPORTS = 200         # reports per run; a name like "ransomware" matches hundreds
VERDICT_RANK = {"malicious": 3, "suspicious": 2, "unknown": 1, "benign": 0}


def _collect(session: Session, query: str, *, refresh: bool, adapters: Any, key_for: KeyFor,
             now: dt.datetime, nvd_adapter: Any) -> tuple[list[dict[str, Any]], str]:
    """Run the query; return (hits, the lookup's message). Every hit is new=False here."""
    is_name = detect(query).type is IocType.KEYWORD
    result = lookup(session, query, refresh=refresh and not is_name, adapters=adapters, key_for=key_for, now=now,
                    nvd_adapter=nvd_adapter)
    hits: dict[tuple[str, int], dict[str, Any]] = {}

    def node(node_id: int, label: str, **detail: Any) -> None:
        hits.setdefault(("node", node_id), {"kind": "node", "ref_id": node_id, "label": label,
                                            "detail": {k: v for k, v in detail.items() if v is not None}})

    case = result.casefile
    if case is not None:
        ind = case.indicator
        node(case.node_id, case.entity["name"] if case.entity else ind["display"], role="subject", type=ind["type"],
             lookup_key=ind["lookup_key"], verdict=case.aggregate.verdict, score=case.aggregate.score)
        for e in case.edges:
            node(e["other_id"], e["other_name"], type=e["other_type"], lookup_key=e["other_key"], rel_type=e["rel_type"])
    for m in result.matches:
        node(m["node_id"], m["name"], type=m["ent_type"], lookup_key=m["lookup_key"])
    # the verdict each linked indicator has now, so "new malicious indicator" can be said
    ids = [ref for kind, ref in hits if kind == "node"]
    for node_id, verdict, score in session.execute(text(
            "SELECT node_id, verdict::text, threat_score FROM observables WHERE node_id = ANY(:ids)"), {"ids": ids}):
        d = hits[("node", node_id)]["detail"]
        d.setdefault("verdict", verdict)
        d.setdefault("score", score)

    reports = reports_for_node(session, case.node_id, limit=MAX_REPORTS) if case is not None else []
    if is_name:
        reports += list_reports(session, q=query, limit=MAX_REPORTS).items
    for r in reports:
        hits.setdefault(("report", r["id"]), {"kind": "report", "ref_id": r["id"], "label": r["title"], "detail": {
            "url": r["url"], "source": r.get("source_name"), "published_at": str(r["published_at"] or "") or None}})
    return list(hits.values()), result.message


def assess(hits: list[dict[str, Any]], removed: list[dict[str, Any]], *, first_run: bool,
           verdict_before: str | None) -> dict[str, Any]:
    """What changed and what to do, in words - from the hits only (nothing is inferred)."""
    new = [h for h in hits if h["is_new"]]
    new_reports = [h for h in new if h["kind"] == "report"]
    new_nodes = [h for h in new if h["kind"] == "node"]
    bad = [h for h in new_nodes if h["detail"].get("verdict") in ("malicious", "suspicious")]
    subject = next((h for h in hits if h["detail"].get("role") == "subject"), None)
    verdict_now = subject["detail"].get("verdict") if subject else None
    changed = (not first_run and verdict_before is not None and verdict_now is not None
               and verdict_before != verdict_now)
    findings, recommendations = [], []

    if first_run:
        summary = (f"First run: {len(hits)} result{'s' if len(hits) != 1 else ''} recorded as the baseline. "
                   "Later runs will show what is new.")
        recommendations.append({"action": "Nothing to compare yet.", "why": "The next run will be diffed against this one."})
    elif not new and not removed and not changed:
        summary = f"Nothing changed since the previous run ({len(hits)} results)."
        recommendations.append({"action": "No action needed.", "why": "The results are the same as last time."})
    else:
        summary = (f"{len(new)} new since the previous run ({len(new_reports)} report{'s' if len(new_reports) != 1 else ''}, "
                   f"{len(new_nodes)} indicator{'s' if len(new_nodes) != 1 else ''} or entit{'ies' if len(new_nodes) != 1 else 'y'})"
                   f"; {len(removed)} no longer returned.")
    if changed:
        findings.append(f"The verdict changed from {verdict_before} to {verdict_now}.")
        worse = VERDICT_RANK.get(verdict_now or "", 1) > VERDICT_RANK.get(verdict_before or "", 1)
        recommendations.append({"action": "Re-assess the indicator." if worse else "Check why the verdict eased.",
                                "why": f"It went from {verdict_before} to {verdict_now}."})
    for h in bad[:5]:
        findings.append(f"New {h['detail']['verdict']} {h['detail'].get('type', 'node')}: {h['label']}.")
    if bad:
        recommendations.append({"action": "Review the new malicious or suspicious indicators.",
                                "why": f"{len(bad)} appeared since the last run."})
    for h in new_reports[:5]:
        findings.append(f"New report: {h['label']} ({h['detail'].get('source') or 'feed'}).")
    if new_reports:
        recommendations.append({"action": "Read the new reports.", "why": f"{len(new_reports)} mention this since the last run."})
    for h in removed[:5]:
        findings.append(f"No longer returned: {h['label']}.")
    return {"engine": "rules", "summary": summary, "findings": findings, "recommendations": recommendations}


def run_schedule(session: Session, schedule: ScheduledSearch, *, trigger: str = "schedule",
                 adapters: Sequence[Any] | None = None, key_for: KeyFor = secret, now: dt.datetime | None = None,
                 nvd_adapter: Any = None) -> Job:
    """One run: look, diff against the previous completed run, assess, and move the schedule on.
    The caller commits."""
    now = now or dt.datetime.now(UTC)
    job = start_job(session, kind="scheduled", trigger=trigger, query=schedule.query,
                    parameters={"schedule_id": schedule.id, "refresh": schedule.refresh}, started_at=now)
    schedule.next_run_at = now + dt.timedelta(seconds=schedule.every_seconds)
    try:
        hits, message = _collect(session, schedule.query, refresh=schedule.refresh, adapters=adapters,
                                 key_for=key_for, now=now, nvd_adapter=nvd_adapter)
    except Exception as exc:
        log.exception("scheduled search %s failed", schedule.id)
        log_event(session, job, level="error", message=f"The run failed ({type(exc).__name__}): {str(exc)[:300]}")
        finish_job(session, job, status="failed")
        return job

    before_id = previous_run(session, schedule.id, before_job_id=job.id)
    before = {(h.kind, h.ref_id): h for h in run_hits(session, before_id)} if before_id else {}
    for h in hits:
        h["is_new"] = before_id is not None and (h["kind"], h["ref_id"]) not in before
    seen = {(h["kind"], h["ref_id"]) for h in hits}
    removed = [{"kind": h.kind, "ref_id": h.ref_id, "label": h.label, "detail": h.detail}
               for key, h in before.items() if key not in seen]
    verdict_before = next((h.detail.get("verdict") for h in before.values() if h.detail.get("role") == "subject"), None)
    save_hits(session, job.id, hits)

    assessment = assess(hits, removed, first_run=before_id is None, verdict_before=verdict_before)
    job.parameters = {**job.parameters, "summary": {
        "results": len(hits), "new": sum(h["is_new"] for h in hits), "removed": len(removed),
        "first_run": before_id is None, "previous_job_id": before_id, "removed_items": removed[:50],
        "verdict_before": verdict_before,
        "verdict_now": next((h["detail"].get("verdict") for h in hits if h["detail"].get("role") == "subject"), None),
        "assessment": assessment}}
    log_event(session, job, level="info", message=message)
    finish_job(session, job)
    return job


def run_due_schedules(session: Session, *, adapters: Sequence[Any] | None = None, key_for: KeyFor = secret,
                      clock: Callable[[], dt.datetime] = lambda: dt.datetime.now(UTC),
                      nvd_adapter: Any = None, alert_client: Any = None) -> list[Job] | None:
    """One tick: run every due schedule, committing after each, then its Telegram alert (ADR 0028),
    committed on its own. None: another process holds the lock."""
    engine = session.get_bind().engine
    with engine.connect() as lock_conn:
        if not lock_conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": SEARCH_LOCK}):
            return None
        try:
            lock_conn.commit()
            ran = []
            for schedule in due_schedules(session, now=clock()):
                try:
                    job = run_schedule(session, schedule, adapters=adapters, key_for=key_for, now=clock(),
                                       nvd_adapter=nvd_adapter)
                    session.commit()
                    ran.append(job)
                except Exception:
                    # something outside the run's own error handling (the database): roll back, then
                    # still move the schedule on so it is not retried every tick
                    session.rollback()
                    log.exception("scheduled search %s crashed", schedule.id)
                    schedule.next_run_at = clock() + dt.timedelta(seconds=schedule.every_seconds)
                    session.commit()
                    continue
                try:      # after the run's commit: a Telegram problem can never undo the run
                    alert_after_run(session, schedule, job, client=alert_client, key_for=key_for, now=clock())
                    session.commit()
                except Exception:
                    session.rollback()
                    log.exception("telegram alert for scheduled search %s failed", schedule.id)
            return ran
        finally:
            lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": SEARCH_LOCK})
            lock_conn.commit()
