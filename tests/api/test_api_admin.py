"""Accounts, the audit log and the feeds, over HTTP.

The decisions under test: accounts are created by an admin only, with a temporary password shown
once and changed at first login; the system can never be left without an active admin; a password
reset ends the account's sessions; an admin cannot lock themself out; and the audit log records who
did what, from which address, without ever holding a password.
"""

from __future__ import annotations

import pytest
from api_helpers import PASSWORD, Api
from sqlalchemy import select

from banteay.db.models import AuditLog, User

pytestmark = [pytest.mark.db]


def test_an_admin_creates_an_account_whose_owner_must_change_the_password(api: Api):
    api.user("root", "admin")
    r = api.as_("root").post("/api/v1/admin/users", json={"username": "Dara", "role": "analyst",
                                                          "display_name": "Dara S.", "email": "dara@example.org"})
    assert r.status_code == 201
    made = r.json()
    assert made["username"] == "dara" and made["must_change_password"] is True
    temp = made["temporary_password"]
    assert len(temp) >= 10
    token = api.login("dara", temp)
    assert api.client.get("/api/v1/sources", headers={"Authorization": f"Bearer {token}"}).status_code == 403
    # the temporary password is never stored or logged in clear
    assert temp not in api.db.scalar(select(User.password_hash).where(User.username == "dara"))
    assert all(temp not in str(e.detail) for e in api.db.scalars(select(AuditLog)))


@pytest.mark.parametrize("body", [
    {"username": "ab", "role": "analyst"},                      # too short
    {"username": "has space", "role": "analyst"},
    {"username": "fine.name", "role": "superuser"},             # not a role
    {"username": "fine.name", "role": "analyst", "password": "short1"},
    {"username": "fine.name", "role": "analyst", "email": "not-an-address"},
])
def test_a_bad_account_is_refused_with_the_reason(api: Api, body):
    api.user("root", "admin")
    r = api.as_("root").post("/api/v1/admin/users", json=body)
    assert r.status_code == 422 and r.json()["error"]["message"]


def test_usernames_and_emails_are_unique_regardless_of_case(api: Api):
    api.user("root", "admin")
    ok = api.as_("root").post("/api/v1/admin/users", json={"username": "dara", "role": "viewer", "email": "D@x.org"})
    assert ok.status_code == 201
    for body in ({"username": "DARA", "role": "viewer"}, {"username": "other", "role": "viewer", "email": "d@X.org"}):
        r = api.as_("root").post("/api/v1/admin/users", json=body)
        assert r.status_code == 409


def test_the_last_active_admin_cannot_be_demoted_disabled_or_deleted(api: Api):
    api.user("root", "admin")
    root_id = api.as_("root").get("/api/v1/auth/me").json()["id"]
    assert api.as_("root").patch(f"/api/v1/admin/users/{root_id}", json={"role": "viewer"}).json()["error"]["code"] == "self_lockout"
    assert api.as_("root").delete(f"/api/v1/admin/users/{root_id}").status_code == 409

    api.user("second", "admin")
    second_id = api.as_("second").get("/api/v1/auth/me").json()["id"]
    assert api.as_("second").patch(f"/api/v1/admin/users/{root_id}", json={"is_active": False}).status_code == 200
    # now `second` is the only active admin: nobody may take that away
    from banteay.repository.users import UserError, get_user, update_user
    with pytest.raises(UserError, match="last active admin"):
        update_user(api.db, get_user(api.db, second_id), role="analyst")


def test_a_role_change_takes_effect_on_the_next_request(api: Api):
    api.user("root", "admin")
    api.user("ana", "analyst")
    ana_id = api.as_("ana").get("/api/v1/auth/me").json()["id"]
    api.as_("root").patch(f"/api/v1/admin/users/{ana_id}", json={"role": "viewer"})
    assert api.as_("ana").get("/api/v1/auth/me").status_code == 401   # old token: issued for another role
    api.login("ana")
    assert api.as_("ana").post("/api/v1/batches", json={"text": "8.8.8.8"}).status_code == 403


def test_a_password_reset_ends_the_sessions_and_forces_a_change(api: Api):
    api.user("root", "admin")
    api.user("ana", "analyst")
    ana_id = api.as_("ana").get("/api/v1/auth/me").json()["id"]
    temp = api.as_("root").post(f"/api/v1/admin/users/{ana_id}/reset-password").json()["temporary_password"]
    assert api.as_("ana").get("/api/v1/auth/me").status_code == 401
    assert api.client.post("/api/v1/auth/login", json={"username": "ana", "password": PASSWORD}).status_code == 401
    api.login("ana", temp)
    assert api.as_("ana").get("/api/v1/auth/me").json()["must_change_password"] is True


def test_deleting_an_account_keeps_its_audit_trail(api: Api):
    api.user("root", "admin")
    api.user("ana", "analyst")
    ana_id = api.as_("ana").get("/api/v1/auth/me").json()["id"]
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    assert api.as_("root").delete(f"/api/v1/admin/users/{ana_id}").status_code == 204
    entries = api.as_("root").get("/api/v1/admin/audit", params={"action": "lookup.fetch"}).json()["entries"]
    assert len(entries) == 1 and entries[0]["username"] == "ana" and entries[0]["user_id"] is None


def test_the_audit_log_ignores_a_forged_forwarded_for_header(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"}, headers={"X-Forwarded-For": "6.6.6.6"})
    ips = [str(ip) for ip in api.db.scalars(select(AuditLog.client_ip).where(AuditLog.action == "lookup.fetch"))]
    assert ips and "6.6.6.6" not in ips


def test_an_admin_runs_a_feed_and_the_run_is_audited(api: Api):
    api.user("root", "admin")
    feeds = {f["slug"] for f in api.as_("root").get("/api/v1/feeds").json()["feeds"]}
    assert {"cisa-kev", "nvd"} <= feeds
    r = api.as_("root").post("/api/v1/feeds/cisa-kev/run")
    assert r.status_code == 200 and r.json()["status"] == "completed"
    assert r.json()["stats"]["vulnerabilities"] > 0
    assert api.as_("root").post("/api/v1/feeds/no-such-feed/run").status_code == 404
    assert api.db.scalar(select(AuditLog.outcome).where(AuditLog.action == "feed.run")) == "ok"


def test_the_feed_list_shows_the_schedule_and_an_admin_can_switch_a_feed_off(api: Api):
    api.user("root", "admin")
    api.user("ana", "analyst")
    api.as_("root").post("/api/v1/feeds/cisa-kev/run")
    feeds = {f["slug"]: f for f in api.as_("ana").get("/api/v1/feeds").json()["feeds"]}
    kev = feeds["cisa-kev"]
    assert kev["every_seconds"] == 6 * 3600 and kev["enabled"] and not kev["due"]
    assert kev["last_run"]["trigger"] == "manual" and kev["next_due_at"] is not None
    assert feeds["nvd"]["every_seconds"] == 0 and not feeds["nvd"]["due"]
    assert feeds["cisco-talos"]["last_run"] is None and feeds["cisco-talos"]["due"]

    assert api.as_("ana").patch("/api/v1/feeds/cisco-talos", json={"enabled": False}).status_code == 403
    r = api.as_("root").patch("/api/v1/feeds/cisco-talos", json={"enabled": False})
    assert r.status_code == 200 and r.json() == {"slug": "cisco-talos", "enabled": False}
    talos = next(f for f in api.as_("ana").get("/api/v1/feeds").json()["feeds"] if f["slug"] == "cisco-talos")
    assert talos["enabled"] is False and talos["due"] is False
    assert api.as_("root").patch("/api/v1/feeds/no-such-feed", json={"enabled": False}).status_code == 404
    assert api.db.scalar(select(AuditLog.detail).where(AuditLog.action == "feed.update")) == {"enabled": {"from": True, "to": False}}
