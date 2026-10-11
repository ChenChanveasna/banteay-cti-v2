"""Hostile and random input for Telegram alerts, through the real database and API (ADR 0028).

Properties:
* whatever updates Telegram (or something pretending to be it) returns, discovery never raises and
  always moves its offset past them, so one bad update cannot block discovery for ever;
* whatever a run's hits say (hostile labels, internal addresses, any verdict), an alert never
  raises, never shows an internal address, and fits Telegram's limit as Telegram counts it;
"""

from __future__ import annotations

import datetime as dt

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pipeline_helpers import ALL_KEYS
from sqlalchemy.orm import Session
from telegram_fake import FakeTelegram
from telegram_fake import key_for as telegram_key

from banteay.db.models import Job
from banteay.pipeline import alerts as alerts_mod
from banteay.pipeline.alerts import alert_after_run, discover_chats
from banteay.repository import start_job
from banteay.repository.schedules import create_schedule, save_hits

pytestmark = [pytest.mark.db, pytest.mark.fuzz]
T0 = dt.datetime.now(dt.UTC).replace(microsecond=0)
DB_FUZZ = settings(max_examples=60, deadline=None,
                   suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow])
title = st.text(alphabet=st.characters(codec="utf-8") | st.sampled_from(["\x00", "\u202e", "😈", "<", ">"]), max_size=300)
chat_id = st.one_of(st.integers(min_value=-(2**70), max_value=2**70), st.sampled_from([-(2**63), 2**63 - 1, 2**63, 0]))
update = st.one_of(
    st.builds(lambda u, c, t, ty, s: {"update_id": u, "my_chat_member": {"chat": {"id": c, "title": t, "type": ty},
                                                                         "new_chat_member": {"status": s}}},
              chat_id, chat_id, title, st.sampled_from(["group", "supergroup"]), st.sampled_from(["member", "kicked"])),
    st.builds(lambda u, c, t, m: {"update_id": u, "message": {"chat": {"id": c, "title": t, "type": "group"},
                                                              **({"migrate_to_chat_id": m} if m is not None else {})}},
              chat_id, chat_id, title, st.none() | chat_id))


def keys(env: str) -> str:
    return telegram_key(env) or ALL_KEYS(env)


@DB_FUZZ
@given(st.lists(update, max_size=6))
def test_no_update_can_poison_discovery(db: Session, updates):
    tg = FakeTelegram()
    tg.updates = updates
    alerts_mod._offsets.clear()
    with db.begin_nested():
        found = discover_chats(db, client=tg.client, key_for=keys, now=T0)
        db.flush()
        db.rollback()
    assert not found.error
    good_ids = [u["update_id"] for u in updates if -(2**63) <= u["update_id"] < 2**63]
    if good_ids:
        assert next(iter(alerts_mod._offsets.values())) == max(good_ids) + 1, "the offset moves past every update"


# no NUL: labels are read from PostgreSQL, which cannot hold one (the poison-update test covers NUL)
hostile_label = st.one_of(
    st.text(alphabet=st.characters(codec="utf-8", exclude_characters="\x00")
            | st.sampled_from(["\u202e", "\U0001f608", "<", "&", "."]), min_size=1, max_size=300),
    st.sampled_from(["10.0.0.5", "192.168.1.10", "dc01.corp.local", "http://10.1.1.1/admin", "169.254.169.254",
                     "fileserver", "http://evil.com/x", "evil.com", "fe80::1"]))
hit = st.builds(lambda kind, label, new, verdict, i: {"kind": kind, "ref_id": i, "label": label, "is_new": new,
                                                       "detail": {"verdict": verdict, "type": "domain"}},
                st.sampled_from(["node", "report"]), hostile_label, st.booleans(),
                st.sampled_from(["malicious", "suspicious", "benign", None]), st.integers(1, 10**9))
INTERNAL = ("10.0.0.5", "10[.]0[.]0[.]5", "192[.]168", "corp[.]local", "10[.]1[.]1[.]1", "169[.]254", "fe80")


@DB_FUZZ
@given(st.lists(hit, max_size=25, unique_by=lambda h: (h["kind"], h["ref_id"])), st.booleans())
def test_any_run_gives_a_safe_message_or_none(db: Session, hits, worse):
    tg = FakeTelegram()
    with db.begin_nested():
        tg.bot_added(-1001, "SOC")
        alerts_mod._offsets.clear()
        discover_chats(db, client=tg.client, key_for=keys, now=T0)
        s = create_schedule(db, name="fuzz", query="10.0.0.5", every_seconds=3600, now=T0, notify=True)
        job = start_job(db, kind="scheduled", trigger="schedule", query=s.query, parameters={
            "schedule_id": s.id, "summary": {"first_run": False, "verdict_before": "benign" if worse else None,
                                             "verdict_now": "malicious", "assessment": {"summary": "x"}}})
        job.status = "completed"
        save_hits(db, job.id, hits)
        alert = alert_after_run(db, s, db.get(Job, job.id), client=tg.client, key_for=keys, now=T0)
        db.rollback()
    assert alert is not None and alert["status"] in ("sent", "skipped")
    for m in tg.sent:
        assert len(m["text"].encode("utf-16-le")) // 2 <= 4096
        assert not any(bad in m["text"] for bad in INTERNAL), m["text"]
