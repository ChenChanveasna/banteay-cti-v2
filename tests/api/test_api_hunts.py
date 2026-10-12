"""Retro-hunt over HTTP (ADR 0033).

The decisions under test: an analyst runs a hunt and gets the answer at once (database only, no
request to any source); a viewer can read hunts but not run one (refused on the server, audited);
every hunt is in the audit log; a recorded hunt is read back by id, and an id that is not a hunt is
404; oversized and NUL-carrying input is refused with a reason; the case file lists the hunts that
found the indicator.
"""

from __future__ import annotations

import pytest
from api_helpers import Api
from sqlalchemy import select

from banteay.db.models import AuditLog
from banteay.pipeline.hunt import MAX_INPUT_BYTES

pytestmark = [pytest.mark.db]

LOG = "2026-10-01 ALLOW 10.0.5.22 -> 154.23.182.117:443\nCONNECT facaai3.com:443\nquery never-seen-zz9.com\n"


@pytest.fixture
def team(api: Api) -> Api:
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    r = api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    assert r.status_code == 200, r.text
    return api


def test_an_analyst_hunts_a_log_and_nothing_is_sent(team: Api):
    sent = len(team.net.requests)
    r = team.as_("ana").post("/api/v1/hunts", json={"text": LOG, "label": "fw export"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert len(team.net.requests) == sent
    assert (body["hits"][0]["lookup_key"], body["hits"][0]["flagged"], body["hits"][0]["lines"]) == (
        "domain:facaai3.com", True, [2])
    assert body["unknown"] == ["never-seen-zz9.com"] and body["label"] == "fw export"
    audit = team.db.execute(select(AuditLog.action, AuditLog.target).where(AuditLog.action == "hunt.run")).all()
    assert audit == [("hunt.run", f"hunt {body['id']}")]


def test_a_viewer_reads_hunts_but_cannot_run_one(team: Api):
    hunt_id = team.as_("ana").post("/api/v1/hunts", json={"text": LOG}).json()["id"]
    assert team.as_("vic").post("/api/v1/hunts", json={"text": LOG}).status_code == 403
    assert team.as_(None).post("/api/v1/hunts", json={"text": LOG}).status_code == 401
    listed = team.as_("vic").get("/api/v1/hunts").json()["hunts"]
    assert [h["id"] for h in listed] == [hunt_id] and listed[0]["flagged"] == 1
    again = team.as_("vic").get(f"/api/v1/hunts/{hunt_id}")
    assert again.status_code == 200 and again.json()["hits"][0]["lookup_key"] == "domain:facaai3.com"


def test_an_id_that_is_not_a_hunt_is_404(team: Api):
    lookup_job = team.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"}).json()["casefile"]["last_job"]["id"]
    for bad in (lookup_job, 999_999_999):
        r = team.as_("ana").get(f"/api/v1/hunts/{bad}")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_bad_input_is_refused_with_a_reason(team: Api):
    for body in ({"text": ""}, {"text": "   \n  "}, {"text": "a\x00b facaai3.com"},
                 {"text": "é" * (MAX_INPUT_BYTES // 2 + 1)}, {"text": LOG, "label": "x" * 201}):
        r = team.as_("ana").post("/api/v1/hunts", json=body)
        assert r.status_code == 422, (str(body)[:60], r.status_code)
    assert team.db.scalar(select(AuditLog.id).where(AuditLog.action == "hunt.run")) is None


def test_the_case_file_lists_the_hunts_that_found_it(team: Api):
    hunt_id = team.as_("ana").post("/api/v1/hunts", json={"text": LOG, "label": "proxy"}).json()["id"]
    case = team.as_("vic").get("/api/v1/lookup", params={"q": "facaai3.com"}).json()["casefile"]
    assert [(h["id"], h["label"]) for h in case["hunts"]] == [(hunt_id, "proxy")]
