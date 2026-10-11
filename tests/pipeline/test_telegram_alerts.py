"""Telegram alerts from scheduled searches, end to end against the test database (ADR 0028).

The decisions under test:
* the team chat is found from the bot's updates (no chat id typed); the FIRST group wins and any
  later group is only a candidate until an admin chooses it (nobody can redirect alerts by adding
  the bot to their own group); leaving, re-joining and a supergroup upgrade are followed;
* a run alerts only when its schedule has `notify` on and the rules say so; the result is recorded
  on the run's job either way (sent / failed / skipped, with the reason);
* what may not leave Banteay never does: an internal address or a TLP:AMBER/RED report is counted,
  not shown; values are defanged;
* a failed run sends at most one failure message a day; a Telegram problem never undoes a run.
"""

from __future__ import annotations

import dataclasses
import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session
from telegram_fake import TOKEN, FakeTelegram
from telegram_fake import key_for as telegram_key

from banteay.db.models import AlertChat
from banteay.indicators import RelType, detect
from banteay.pipeline import alerts as alerts_mod
from banteay.pipeline import default_adapters, run_due_schedules, run_schedule
from banteay.pipeline.alerts import alert_after_run, discover_chats, send_test
from banteay.repository import upsert_relationship
from banteay.repository.alert_chats import AlertChatError, active_chat, use_chat
from banteay.repository.graph import upsert_indicator
from banteay.repository.schedules import create_schedule

pytestmark = [pytest.mark.db, pytest.mark.integrity]
T0 = dt.datetime.now(dt.UTC).replace(second=5, microsecond=0) - dt.timedelta(days=1)
HOUR = 3600
TEAM, OTHER = -1001111, -1002222


def keys(env: str) -> str:
    return telegram_key(env) or ALL_KEYS(env)


def state(db: Session) -> dict[int, str]:
    return {c.chat_id: c.state for c in db.query(AlertChat)}


def discover(db: Session, tg: FakeTelegram):
    found = discover_chats(db, client=tg.client, key_for=keys, now=T0)
    assert not found.error, found.error
    return found


# ------------------------------------------------------------------ the team chat
def test_the_first_group_becomes_the_team_chat_and_a_later_one_waits_for_an_admin(db: Session):
    tg = FakeTelegram()
    tg.bot_added(TEAM, "SOC team")
    found = discover(db, tg)
    assert state(db) == {TEAM: "active"} and found.changes == ["joined SOC team (active)"]

    tg.bot_added(OTHER, "Somebody else")
    discover(db, tg)
    assert state(db) == {TEAM: "active", OTHER: "candidate"}, "a new group never takes over by itself"

    use_chat(db, OTHER, now=T0)
    assert state(db) == {TEAM: "candidate", OTHER: "active"}


def test_updates_are_confirmed_so_each_is_read_once(db: Session):
    tg = FakeTelegram()
    tg.bot_added(TEAM, "SOC team")
    discover(db, tg)
    seen = tg.updates[0]["update_id"]
    assert discover(db, tg).changes == []
    assert tg.calls[-1][1]["offset"] == seen + 1 and tg.updates == [], "confirmed: Telegram forgets it"


def test_leaving_rejoining_and_a_supergroup_upgrade_are_followed(db: Session):
    tg = FakeTelegram()
    tg.bot_added(-55, "Old group", chat_type="group")
    discover(db, tg)
    tg.message(-55, "Old group", chat_type="group", migrate_to_chat_id=TEAM)
    discover(db, tg)
    assert state(db) == {-55: "left", TEAM: "active"}

    tg.bot_removed(TEAM, "SOC team")
    tg.bot_added(OTHER, "Somebody else")
    discover(db, tg)
    assert state(db)[TEAM] == "left" and state(db)[OTHER] == "active"

    tg.bot_added(TEAM, "SOC team")
    discover(db, tg)
    assert state(db)[TEAM] == "candidate", "the team chat came back, but the other one now holds the slot"


def test_a_message_in_the_group_is_enough_to_find_it(db: Session):
    tg = FakeTelegram()
    tg.message(TEAM, "SOC team")          # e.g. /start@bot, after the 24-hour "added" update expired
    discover(db, tg)
    assert active_chat(db).chat_id == TEAM


def test_choosing_a_chat_the_bot_is_not_in_is_refused(db: Session):
    with pytest.raises(AlertChatError):
        use_chat(db, 12345, now=T0)
    tg = FakeTelegram()
    tg.bot_added(TEAM, "SOC")
    tg.bot_removed(TEAM, "SOC")
    discover(db, tg)
    with pytest.raises(AlertChatError):
        use_chat(db, TEAM, now=T0)


def test_without_a_token_nothing_is_asked(db: Session):
    tg = FakeTelegram()
    found = discover_chats(db, client=tg.client, key_for=ALL_KEYS, now=T0)
    assert "not configured" in found.error and tg.calls == []


def test_the_test_message_goes_to_the_team_chat(db: Session):
    tg = FakeTelegram()
    assert "No team chat yet" in send_test(db, client=tg.client, key_for=keys, now=T0)["reason"]
    tg.bot_added(TEAM, "SOC team")
    result = send_test(db, client=tg.client, key_for=keys, now=T0)
    assert result["status"] == "sent" and tg.sent[0]["chat_id"] == TEAM
    assert "@banteay_test_bot" in tg.sent[0]["text"] and "SOC team" in tg.sent[0]["text"]


# ------------------------------------------------------------------ a run's alert
def run(db: Session, schedule, at: dt.datetime):
    job = run_schedule(db, schedule, adapters=default_adapters(FakeNetwork().client), key_for=ALL_KEYS, now=at)
    db.flush()
    return job


def team(db: Session) -> FakeTelegram:
    tg = FakeTelegram()
    tg.bot_added(TEAM, "SOC team")
    discover(db, tg)
    return tg


def bad_neighbour(db: Session, value: str, domain_node: int, verdict: str = "malicious") -> int:
    node_id = upsert_indicator(db, detect(value), provenance="vendor-report")[0]
    upsert_relationship(db, source_node_id=node_id, target_node_id=domain_node, rel_type=RelType.COMMUNICATES_WITH,
                        confidence=80)
    db.execute(text("UPDATE observables SET verdict = :v, threat_score = 90 WHERE node_id = :n"),
               {"v": verdict, "n": node_id})
    return node_id


def watched(db: Session, *, notify: bool = True):
    s = create_schedule(db, name="facaai3 watch", query="facaai3.com", every_seconds=HOUR, now=T0, notify=notify)
    baseline = run(db, s, T0)
    domain = db.execute(text("SELECT id FROM nodes WHERE lookup_key = 'domain:facaai3.com'")).scalar()
    return s, baseline, domain


def test_a_new_malicious_indicator_sends_one_defanged_message(db: Session, monkeypatch):
    monkeypatch.setattr(alerts_mod, "settings", dataclasses.replace(alerts_mod.settings,
                                                                    public_url="https://banteay.example.org"))
    tg = team(db)
    s, baseline, domain = watched(db)
    assert alert_after_run(db, s, baseline, client=tg.client, key_for=keys, now=T0)["status"] == "skipped"
    assert baseline.parameters["alert"]["reason"] == "first run: it is the baseline" and tg.sent == []

    bad_neighbour(db, "http://evil-c2.example.com/gate.php", domain)
    job = run(db, s, T0 + dt.timedelta(hours=1))
    alert = alert_after_run(db, s, job, client=tg.client, key_for=keys, now=T0 + dt.timedelta(hours=1))
    assert alert["status"] == "sent" and alert["chat_id"] == TEAM and alert["message_id"] == 1
    body = tg.sent[0]["text"]
    assert "hxxp://evil-c2[.]example[.]com/gate[.]php" in body and "facaai3[.]com" in body
    assert "evil-c2.example.com" not in body and "New malicious URL" in body
    assert f'href="https://banteay.example.org/schedules/runs/{job.id}"' in body
    assert job.parameters["alert"]["status"] == "sent"
    assert job.events[-1]["message"].startswith("Telegram alert sent")


def test_nothing_is_sent_when_the_schedule_does_not_notify(db: Session):
    tg = team(db)
    s, _, domain = watched(db, notify=False)
    bad_neighbour(db, "http://evil-c2.example.com/x", domain)
    job = run(db, s, T0 + dt.timedelta(hours=1))
    assert alert_after_run(db, s, job, client=tg.client, key_for=keys) is None
    assert "alert" not in job.parameters and tg.sent == []


def test_an_internal_address_is_counted_never_shown(db: Session):
    tg = team(db)
    s, _, domain = watched(db)
    bad_neighbour(db, "10.20.30.40", domain)
    bad_neighbour(db, "dc01.corp.local", domain)
    job = run(db, s, T0 + dt.timedelta(hours=1))
    alert_after_run(db, s, job, client=tg.client, key_for=keys)
    body = tg.sent[0]["text"]
    assert "10[.]20" not in body and "10.20" not in body and "corp" not in body
    assert "2 items not shown" in body


def test_a_tlp_amber_report_is_counted_never_shown(db: Session, source):
    tg = team(db)
    s, _, domain = watched(db)
    for title, tlp in (("Open report on facaai3", "clear"), ("Partner-only report on facaai3", "amber")):
        rid = db.execute(text("INSERT INTO intel_reports (source_id, url, title, summary, tlp) "
                              "VALUES (:s, :u, :t, :t, CAST(:tlp AS tlp_t)) RETURNING id"),
                         {"s": source.id, "u": f"https://example.org/{tlp}", "t": title, "tlp": tlp}).scalar()
        db.execute(text("INSERT INTO report_nodes (report_id, node_id) VALUES (:r, :n)"), {"r": rid, "n": domain})
    job = run(db, s, T0 + dt.timedelta(hours=1))
    alert_after_run(db, s, job, client=tg.client, key_for=keys)
    body = tg.sent[0]["text"]
    assert "Open report on facaai3" in body and "Partner-only" not in body and "1 item not shown" in body


def test_without_a_token_or_a_chat_the_alert_is_skipped_with_the_reason(db: Session):
    s, _, domain = watched(db)
    bad_neighbour(db, "http://evil-c2.example.com/x", domain)
    job = run(db, s, T0 + dt.timedelta(hours=1))
    assert "not configured" in alert_after_run(db, s, job, key_for=ALL_KEYS)["reason"]
    assert "no team chat" in alert_after_run(db, s, job, client=FakeTelegram().client, key_for=keys)["reason"]


def test_a_removed_bot_marks_the_chat_left(db: Session):
    tg = team(db)
    s, _, domain = watched(db)
    bad_neighbour(db, "http://evil-c2.example.com/x", domain)
    job = run(db, s, T0 + dt.timedelta(hours=1))
    tg.answer_next_send(403, {"ok": False, "error_code": 403, "description": "Forbidden: bot was kicked from the group"})
    alert = alert_after_run(db, s, job, client=tg.client, key_for=keys)
    assert alert["status"] == "failed" and "kicked" in alert["reason"] and state(db)[TEAM] == "left"
    assert job.events[-1]["level"] == "warning"


def test_a_supergroup_upgrade_during_a_send_is_followed_and_resent(db: Session):
    tg = team(db)
    s, _, domain = watched(db)
    bad_neighbour(db, "http://evil-c2.example.com/x", domain)
    job = run(db, s, T0 + dt.timedelta(hours=1))
    tg.answer_next_send(400, {"ok": False, "error_code": 400, "description": "Bad Request: group chat was upgraded",
                              "parameters": {"migrate_to_chat_id": OTHER}})
    alert = alert_after_run(db, s, job, client=tg.client, key_for=keys)
    assert alert["status"] == "sent" and alert["chat_id"] == OTHER and tg.sent[0]["chat_id"] == OTHER
    assert state(db) == {TEAM: "left", OTHER: "active"}


def test_a_failed_run_sends_one_failure_message_a_day(db: Session, monkeypatch):
    from banteay.pipeline import scheduled

    tg = team(db)
    s = create_schedule(db, name="w", query="facaai3.com", every_seconds=HOUR, now=T0, notify=True)
    monkeypatch.setattr(scheduled, "lookup", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("password=hunter2")))
    sent = []
    for hours in (0, 1, 2, 25):
        job = run(db, s, T0 + dt.timedelta(hours=hours))
        sent.append(alert_after_run(db, s, job, client=tg.client, key_for=keys, now=T0 + dt.timedelta(hours=hours))["status"])
        db.flush()
    assert sent == ["sent", "skipped", "skipped", "sent"]
    assert all("hunter2" not in m["text"] and "failed" in m["text"] for m in tg.sent)


def test_the_tick_sends_after_the_run_and_a_telegram_crash_never_undoes_it(db: Session, monkeypatch):
    tg = team(db)
    s, _, domain = watched(db)
    s.next_run_at = T0
    bad_neighbour(db, "http://evil-c2.example.com/x", domain)
    monkeypatch.setattr(db, "commit", db.flush)
    ran = run_due_schedules(db, clock=lambda: T0 + dt.timedelta(hours=1), adapters=default_adapters(FakeNetwork().client),
                            key_for=keys, alert_client=tg.client)
    assert ran[0].parameters["alert"]["status"] == "sent" and len(tg.sent) == 1

    def boom(*a, **k):
        raise RuntimeError("telegram module bug")

    from banteay.pipeline import scheduled

    monkeypatch.setattr(scheduled, "alert_after_run", boom)
    monkeypatch.setattr(db, "rollback", lambda: None)
    s.next_run_at = T0
    ran = run_due_schedules(db, clock=lambda: T0 + dt.timedelta(hours=2), adapters=default_adapters(FakeNetwork().client),
                            key_for=keys, alert_client=tg.client)
    assert ran and ran[0].status == "completed"


def test_the_token_is_not_stored_anywhere(db: Session):
    tg = team(db)
    s, _, domain = watched(db)
    bad_neighbour(db, "http://evil-c2.example.com/x", domain)
    job = run(db, s, T0 + dt.timedelta(hours=1))
    tg.answer_next_send(400, {"ok": False, "error_code": 400, "description": f"echo {TOKEN}"})
    alert_after_run(db, s, job, client=tg.client, key_for=keys)
    db.flush()
    dump = db.execute(text("SELECT parameters::text || events::text FROM jobs WHERE id = :j"), {"j": job.id}).scalar()
    assert TOKEN not in dump and "<token>" in dump


def test_the_test_message_is_one_request_once_the_team_chat_is_known(db: Session):
    """Measured: getUpdates seconds after another one is delayed ~3 s by Telegram, and every new
    connection costs ~0.6 s. So with a team chat known: no getUpdates, getMe once per process."""
    tg = team(db)
    alerts_mod._usernames.clear()
    tg.calls.clear()
    for _ in range(2):
        assert send_test(db, client=tg.client, key_for=keys, now=T0)["status"] == "sent"
    assert [m for m, _, _ in tg.calls] == ["getMe", "sendMessage", "sendMessage"]
