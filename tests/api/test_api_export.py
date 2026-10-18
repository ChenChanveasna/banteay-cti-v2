"""STIX and Markdown export over HTTP (ADR 0029, ADR 0040).

The decisions under test: anyone logged in may export (a viewer too: it is what the case file
already shows, and it spends no quota), nobody anonymous; the answer is a file (STIX media type,
attachment name); refusals say why with the right status; every export, refused or not, is audited;
hostile queries are a 4xx, never a 500.
"""

from __future__ import annotations

import json

import pytest
import stix2
from api_helpers import Api
from sqlalchemy import select

from banteay.db.models import AuditLog
from banteay.indicators import detect
from banteay.repository.graph import upsert_observable

pytestmark = [pytest.mark.db]
URL = "/api/v1/export/stix"


def test_a_viewer_downloads_a_valid_bundle_and_it_is_audited(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    assert api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"}).status_code == 200
    r = api.as_("vic").get(URL, params={"q": "facaai3.com"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/stix+json")
    assert r.headers["content-disposition"] == 'attachment; filename="banteay-facaai3.com.stix.json"'
    stix2.parse(r.text, allow_custom=False)
    assert any(o["type"] == "indicator" for o in json.loads(r.text)["objects"])
    entry = api.db.scalars(select(AuditLog).where(AuditLog.action == "export.stix")).one()
    assert entry.username == "vic" and entry.outcome == "ok" and entry.target == "domain:facaai3.com"


def test_nobody_anonymous(api: Api):
    assert api.as_(None).get(URL, params={"q": "facaai3.com"}).status_code == 401


@pytest.mark.parametrize("q, status, code", [
    ("never-seen.example.org", 404, "not_found"),
    ("10.0.0.5", 422, "internal_value"),
    ("APT29 and friends", 422, "not_an_indicator"),
    ("", 422, "empty_query"),
    ("a\x00b", 422, "invalid_request"),        # stopped by the app's URL guard before the route
])
def test_refusals_say_why(api: Api, q: str, status: int, code: str):
    api.user("vic", "viewer")
    upsert_observable(api.db, detect("10.0.0.5"))
    r = api.as_("vic").get(URL, params={"q": q})
    assert r.status_code == status and r.json()["error"]["code"] == code, r.text


def test_a_refused_export_is_audited_too(api: Api):
    api.user("vic", "viewer")
    upsert_observable(api.db, detect("198.51.100.5"), tlp="red")
    r = api.as_("vic").get(URL, params={"q": "198.51.100.5"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "restricted_tlp"
    entry = api.db.scalars(select(AuditLog).where(AuditLog.action == "export.stix")).one()
    assert entry.outcome == "failed" and entry.detail == {"reason": "restricted_tlp"}


@pytest.mark.parametrize("q", ["x" * 5000, "' OR 1=1 --", "<script>alert(1)</script>", "../../etc/passwd", "%00", "‮"])
def test_hostile_queries_are_never_a_500(api: Api, q: str):
    api.user("vic", "viewer")
    assert 400 <= api.as_("vic").get(URL, params={"q": q}).status_code < 500


# ------------------------------------------------------------- Markdown (ADR 0040)
MD = "/api/v1/export/markdown"


def test_a_viewer_downloads_a_markdown_report_and_it_is_audited(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    assert api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"}).status_code == 200
    r = api.as_("vic").get(MD, params={"q": "facaai3.com"})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/markdown")
    assert r.headers["content-disposition"] == 'attachment; filename="banteay-facaai3.com.md"'
    assert r.text.startswith("# facaai3\\[.\\]com") and "## Sources" in r.text
    entry = api.db.scalars(select(AuditLog).where(AuditLog.action == "export.markdown")).one()
    assert entry.username == "vic" and entry.outcome == "ok" and entry.target == "domain:facaai3.com"


@pytest.mark.parametrize("q, status, code", [
    ("never-seen.example.org", 404, "not_found"),
    ("10.0.0.5", 422, "internal_value"),
    ("198.51.100.5", 403, "restricted_tlp"),
    ("APT29 and friends", 422, "not_an_indicator"),
])
def test_markdown_refuses_what_stix_refuses_and_audits_it(api: Api, q: str, status: int, code: str):
    api.user("vic", "viewer")
    upsert_observable(api.db, detect("10.0.0.5"))
    upsert_observable(api.db, detect("198.51.100.5"), tlp="red")
    r = api.as_("vic").get(MD, params={"q": q})
    assert r.status_code == status and r.json()["error"]["code"] == code, r.text
    if code != "not_an_indicator":
        entry = api.db.scalars(select(AuditLog).where(AuditLog.action == "export.markdown")).one()
        assert entry.outcome == "failed" and entry.detail == {"reason": code}


def test_markdown_needs_a_login(api: Api):
    assert api.as_(None).get(MD, params={"q": "facaai3.com"}).status_code == 401
