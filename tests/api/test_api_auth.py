"""Who may call the API, decided on the server (ADR 0017, invariant 13).

The decisions under test: every route but /health and /auth/login needs a token; a failed login
says the same thing whatever the reason (no account enumeration); repeated wrong passwords lock the
account; disabling an account, changing its role or its password ends its sessions at once; an
account given a password by someone else must replace it before doing anything; and roles are
enforced by the server, with each refusal written to the audit log.
"""

from __future__ import annotations

import datetime as dt

import pytest
from api_helpers import KEY, PASSWORD, Api
from sqlalchemy import select

from banteay.api.security import TokenSigner, hash_password, verify_password
from banteay.config import settings
from banteay.db.models import AuditLog, User

pytestmark = [pytest.mark.db]

OPEN = {("GET", "/api/v1/health"), ("POST", "/api/v1/auth/login")}


def audit_rows(api: Api, action: str) -> list[AuditLog]:
    return list(api.db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id)))


def test_health_needs_no_login_and_reports_the_database(api: Api):
    r = api.client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["database"] == "ok"


def test_every_other_route_refuses_a_caller_without_a_token(api: Api):
    paths = api.client.get("/api/openapi.json").json()["paths"]
    checked = 0
    for path, ops in paths.items():
        for method in ops:
            if (method.upper(), path) in OPEN:
                continue
            url = (path.replace("{job_id}", "1").replace("{user_id}", "1").replace("{slug}", "nvd")
                   .replace("{report_id}", "1"))
            r = api.client.request(method.upper(), url, params={"q": "8.8.8.8"}, json={})
            assert r.status_code == 401, (method, path, r.status_code)
            assert r.json()["error"]["code"] == "not_authenticated"
            checked += 1
    assert checked >= 22


def test_a_login_returns_a_token_that_identifies_the_account(api: Api):
    api.user("alice", "analyst")
    r = api.as_("alice").get("/api/v1/auth/me")
    me = r.json()
    assert r.status_code == 200, r.text
    assert me["username"] == "alice" and me["role"] == "analyst"
    assert "lookup:fetch" in me["permissions"] and "user:admin" not in me["permissions"]
    assert "password_hash" not in me


def test_usernames_are_case_insensitive(api: Api):
    api.user("alice")
    assert api.client.post("/api/v1/auth/login", json={"username": "  ALICE ", "password": PASSWORD}).status_code == 200


def test_a_wrong_password_and_an_unknown_user_get_the_same_answer(api: Api):
    api.user("alice")
    wrong = api.client.post("/api/v1/auth/login", json={"username": "alice", "password": "nope-nope-1"})
    nobody = api.client.post("/api/v1/auth/login", json={"username": "mallory", "password": "nope-nope-1"})
    assert wrong.status_code == nobody.status_code == 401
    assert wrong.json() == nobody.json()
    reasons = [e.detail["reason"] for e in audit_rows(api, "auth.login") if e.outcome == "failed"]
    assert reasons == ["wrong password", "no such user"]   # the log knows; the caller does not


def test_repeated_wrong_passwords_lock_the_account_even_against_the_right_one(api: Api):
    api.user("alice")
    for _ in range(settings.login_max_failures):
        api.client.post("/api/v1/auth/login", json={"username": "alice", "password": "guess-guess-1"})
    r = api.client.post("/api/v1/auth/login", json={"username": "alice", "password": PASSWORD})
    assert r.status_code == 401   # locked: the right password is not accepted, and not confirmed
    api.clock.advance(settings.login_lock_seconds + 1)
    assert api.client.post("/api/v1/auth/login", json={"username": "alice", "password": PASSWORD}).status_code == 200


def test_a_disabled_account_cannot_log_in_and_its_token_stops_working_at_once(api: Api):
    api.user("root", "admin")
    api.user("alice", "analyst")
    alice_id = api.as_("alice").get("/api/v1/auth/me").json()["id"]
    assert api.as_("root").patch(f"/api/v1/admin/users/{alice_id}", json={"is_active": False}).status_code == 200
    assert api.as_("alice").get("/api/v1/auth/me").status_code == 401
    r = api.client.post("/api/v1/auth/login", json={"username": "alice", "password": PASSWORD})
    assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_credentials"


def test_a_token_signed_with_another_key_or_expired_is_refused(api: Api):
    api.user("alice")
    user = api.db.scalar(select(User).where(User.username == "alice"))
    forged, _ = TokenSigner("another-key-" + "y" * 32, 60).issue(user.id, user.token_version)
    expired, _ = TokenSigner(KEY, 60).issue(user.id, user.token_version,
                                            now=dt.datetime.now(dt.UTC) - dt.timedelta(hours=2))
    for token in (forged, expired, "not-a-jwt"):
        r = api.client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401 and r.json()["error"]["code"] == "invalid_token"


def test_an_account_given_its_password_must_change_it_before_anything_else(api: Api):
    api.user("bob", "analyst", must_change=True)
    r = api.as_("bob").get("/api/v1/lookup", params={"q": "8.8.8.8"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "password_change_required"
    assert api.as_("bob").get("/api/v1/auth/me").json()["must_change_password"] is True

    weak = api.as_("bob").post("/api/v1/auth/password", json={"current_password": PASSWORD, "new_password": "short"})
    assert weak.status_code == 422 and weak.json()["error"]["code"] == "weak_password"
    changed = api.as_("bob").post("/api/v1/auth/password",
                                  json={"current_password": PASSWORD, "new_password": "a-new-secret-77"})
    assert changed.status_code == 200
    assert api.as_("bob").get("/api/v1/auth/me").status_code == 401     # the old token is revoked
    new = {"Authorization": f"Bearer {changed.json()['access_token']}"}
    assert api.client.get("/api/v1/sources", headers=new).status_code == 200


def test_changing_the_password_needs_the_current_one(api: Api):
    api.user("alice")
    r = api.as_("alice").post("/api/v1/auth/password",
                              json={"current_password": "wrong-one-12", "new_password": "a-new-secret-77"})
    assert r.status_code == 403
    assert verify_password(PASSWORD, api.db.scalar(select(User.password_hash).where(User.username == "alice")))


def test_passwords_are_stored_as_bcrypt_and_long_passwords_count_every_byte():
    stored = hash_password("x" * 80 + "A1", rounds=4)
    assert stored.startswith("$2") and "x" * 10 not in stored
    assert not verify_password("x" * 80 + "B1", stored)   # plain bcrypt would accept this (72-byte cut)


@pytest.mark.parametrize(("role", "method", "url", "body"), [
    ("viewer", "post", "/api/v1/expand", {"q": "facaai3.com", "source": "virustotal", "group": "resolutions"}),
    ("viewer", "post", "/api/v1/batches", {"text": "8.8.8.8"}),
    ("analyst", "get", "/api/v1/admin/users", None),
    ("analyst", "get", "/api/v1/admin/audit", None),
    ("analyst", "post", "/api/v1/feeds/cisa-kev/run", None),
])
def test_each_role_is_refused_what_it_may_not_do_and_the_refusal_is_audited(api: Api, role, method, url, body):
    api.user("someone", role)
    r = getattr(api.as_("someone"), method)(url, **({"json": body} if body is not None else {}))
    assert r.status_code == 403 and r.json()["error"]["code"] == "forbidden"
    denied = audit_rows(api, "access.denied")
    assert len(denied) == 1 and denied[0].outcome == "denied" and url in denied[0].target
    assert not api.net.requests   # nothing was sent anywhere


def test_errors_have_one_shape(api: Api):
    for r in (api.client.get("/api/v1/nowhere"),
              api.client.post("/api/v1/auth/login", json={"username": ""}),
              api.client.get("/api/v1/auth/me")):
        err = r.json()["error"]
        assert set(err) >= {"code", "message"} and err["message"]
