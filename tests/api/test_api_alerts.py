"""Telegram alerts over HTTP (ADR 0028).

The decisions under test: only an admin may switch a schedule's alerts on or off (it decides what is
sent to a third party), and a refusal is audited; an analyst can still create and change schedules
without touching `notify`; the admin routes show the team chat, find it from the bot's updates, let
an admin choose another, and send a test; the token is never in a response.
"""

from __future__ import annotations

import pytest
from api_helpers import Api
from sqlalchemy import select
from telegram_fake import TOKEN, FakeTelegram
from telegram_fake import key_for as telegram_key

from banteay.db.models import AuditLog

pytestmark = [pytest.mark.db]
SCHEDULES, ALERTS = "/api/v1/schedules", "/api/v1/admin/alerts"


@pytest.fixture
def tg(api: Api) -> FakeTelegram:
    fake = FakeTelegram()
    keys = api.ctx.key_for
    api.ctx.telegram_client = fake.client
    api.ctx.key_for = lambda env: telegram_key(env) or keys(env)
    return fake


def test_only_an_admin_switches_alerts(api: Api):
    api.user("ana", "analyst")
    api.user("root", "admin")
    refused = api.as_("ana").post(SCHEDULES, json={"name": "w", "query": "facaai3.com", "notify": True})
    assert refused.status_code == 403 and "admin" in refused.json()["error"]["message"]

    made = api.as_("ana").post(SCHEDULES, json={"name": "w", "query": "facaai3.com"})
    assert made.status_code == 201 and made.json()["notify"] is False
    sid = made.json()["id"]
    assert api.as_("ana").patch(f"{SCHEDULES}/{sid}", json={"notify": True}).status_code == 403
    assert api.as_("ana").patch(f"{SCHEDULES}/{sid}", json={"notify": False}).status_code == 403
    assert api.as_("ana").patch(f"{SCHEDULES}/{sid}", json={"every_hours": 2}).status_code == 200, \
        "an analyst still changes everything else"

    on = api.as_("root").patch(f"{SCHEDULES}/{sid}", json={"notify": True})
    assert on.status_code == 200 and on.json()["notify"] is True
    assert api.as_("ana").get(SCHEDULES).json()["schedules"][0]["notify"] is True
    denied = api.db.scalars(select(AuditLog).where(AuditLog.action == "schedule.notify")).all()
    assert len(denied) == 3 and {d.outcome for d in denied} == {"denied"}


def test_the_admin_routes_are_admin_only(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    for who in ("ana", "vic", None):
        assert api.as_(who).get(ALERTS).status_code in (401, 403)
        assert api.as_(who).post(f"{ALERTS}/test").status_code in (401, 403)


def test_without_a_token_it_says_so(api: Api):
    api.user("root", "admin")
    status = api.as_("root").get(ALERTS).json()
    assert status["configured"] is False and "not configured" in status["problem"] and status["chat"] is None
    r = api.as_("root").post(f"{ALERTS}/discover")
    assert r.status_code == 409 and r.json()["error"]["code"] == "not_configured"


def test_find_choose_and_test_the_team_chat(api: Api, tg: FakeTelegram):
    api.user("root", "admin")
    tg.bot_added(-1001, "SOC team")
    tg.bot_added(-1002, "Somebody else")
    found = api.as_("root").post(f"{ALERTS}/discover")
    assert found.status_code == 200, found.text
    body = found.json()
    assert body["configured"] and body["chat"]["chat_id"] == -1001
    assert [(c["chat_id"], c["state"]) for c in body["chats"]] == [(-1001, "active"), (-1002, "candidate")]

    chosen = api.as_("root").post(f"{ALERTS}/chats/-1002/use")
    assert chosen.status_code == 200 and chosen.json()["chat"]["title"] == "Somebody else"
    assert api.as_("root").post(f"{ALERTS}/chats/999/use").status_code == 404

    sent = api.as_("root").post(f"{ALERTS}/test")
    assert sent.status_code == 200 and sent.json()["status"] == "sent" and tg.sent[0]["chat_id"] == -1002
    actions = {a.action for a in api.db.scalars(select(AuditLog))}
    assert {"alert.use_chat", "alert.test"} <= actions
    for r in (found, chosen, sent, api.as_("root").get(ALERTS)):
        assert TOKEN not in r.text


def test_a_run_shows_its_alert_result_without_the_chat_id(api: Api):
    from banteay.db.models import Job
    from banteay.pipeline.alerts import alert_after_run
    from banteay.repository.schedules import get_schedule

    api.user("root", "admin")
    api.user("vic", "viewer")
    made = api.as_("root").post(SCHEDULES, json={"name": "w", "query": "facaai3.com", "notify": True, "run_now": True}).json()
    job_id = made["run"]["job_id"]
    alert_after_run(api.db, get_schedule(api.db, made["id"]), api.db.get(Job, job_id), key_for=lambda env: "")
    run = api.as_("vic").get(f"{SCHEDULES}/runs/{job_id}").json()
    assert run["alert"]["status"] == "skipped" and "baseline" in run["alert"]["reason"] and "chat_id" not in run["alert"]
    listed = api.as_("vic").get(f"{SCHEDULES}/{made['id']}").json()["runs"]
    assert listed[0]["alert"]["status"] == "skipped"


# ---- hostile input (fuzz pass, ADR 0028): any chat id or notify value is a 4xx, never a 500
@pytest.mark.parametrize("cid", ["99999999999999999999999", "-99999999999999999999999", "9223372036854775808", "abc", "1.5"])
def test_any_chat_id_in_the_url_is_a_4xx(api: Api, cid):
    api.user("root", "admin")
    r = api.as_("root").post(f"/api/v1/admin/alerts/chats/{cid}/use")
    assert 400 <= r.status_code < 500, (r.status_code, r.text)


@pytest.mark.parametrize("value", ["yes", 2, [], {}, "on", -1])
def test_any_notify_value_is_a_4xx_or_a_boolean(api: Api, value):
    api.user("root", "admin")
    sid = api.as_("root").post("/api/v1/schedules", json={"name": "w", "query": "facaai3.com"}).json()["id"]
    r = api.as_("root").patch(f"/api/v1/schedules/{sid}", json={"notify": value})
    assert r.status_code < 500 and (r.status_code >= 400 or isinstance(r.json()["notify"], bool))
