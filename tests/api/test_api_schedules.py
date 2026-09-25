"""Scheduled searches over HTTP (ADR 0022).

The decisions under test: anyone logged in may read schedules, only analysts and admins may create,
change, run or delete them (a run can spend quota); a first run is the baseline and the next shows
nothing new when nothing changed; "/schedules/runs/{id}" is not swallowed by "/schedules/{id}"; bad
intervals and hostile text are refused before anything is stored; deleting removes the runs too;
every change is audited.
"""

from __future__ import annotations

import pytest
from api_helpers import Api
from sqlalchemy import select

from banteay.db.models import AuditLog

pytestmark = [pytest.mark.db]
URL = "/api/v1/schedules"


def test_the_whole_life_of_a_schedule(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    made = api.as_("ana").post(URL, json={"name": "facaai3 watch", "query": "facaai3.com", "every_hours": 6,
                                          "run_now": True})
    assert made.status_code == 201, made.text
    body = made.json()
    sid, first = body["id"], body["run"]
    assert first["status"] == "completed" and first["summary"]["first_run"] and body["every_hours"] == 6

    listed = api.as_("vic").get(URL).json()["schedules"]
    assert [(s["id"], s["run_count"], s["created_by"]) for s in listed] == [(sid, 1, "ana")]
    assert listed[0]["last_summary"]["first_run"] is True

    run = api.as_("vic").get(f"{URL}/runs/{first['job_id']}")
    assert run.status_code == 200
    labels = {h["label"] for h in run.json()["hits"]}
    assert {"facaai3.com", "154.23.182.117"} <= labels and run.json()["schedule"]["id"] == sid

    again = api.as_("ana").post(f"{URL}/{sid}/run").json()
    assert again["summary"]["new"] == 0 and not again["summary"]["first_run"]
    assert [r["id"] for r in api.as_("vic").get(f"{URL}/{sid}").json()["runs"]] == [again["job_id"], first["job_id"]]

    paused = api.as_("ana").patch(f"{URL}/{sid}", json={"is_active": False, "every_hours": 12}).json()
    assert paused["is_active"] is False and paused["every_hours"] == 12

    assert api.as_("ana").delete(f"{URL}/{sid}").status_code == 204
    assert api.as_("ana").get(f"{URL}/{sid}").status_code == 404
    assert api.as_("ana").get(f"{URL}/runs/{first['job_id']}").status_code == 404, "its runs went with it"
    audited = [a for (a,) in api.db.execute(select(AuditLog.action).where(AuditLog.action.like("schedule.%"))
                                            .order_by(AuditLog.id))]
    assert audited == ["schedule.create", "schedule.run", "schedule.update", "schedule.delete"]


def test_a_viewer_reads_but_cannot_create_run_change_or_delete(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    sid = api.as_("ana").post(URL, json={"name": "n", "query": "lockbit"}).json()["id"]
    assert api.as_("vic").get(URL).status_code == 200
    assert api.as_("vic").post(URL, json={"name": "n", "query": "lockbit"}).status_code == 403
    assert api.as_("vic").post(f"{URL}/{sid}/run").status_code == 403
    assert api.as_("vic").patch(f"{URL}/{sid}", json={"is_active": False}).status_code == 403
    assert api.as_("vic").delete(f"{URL}/{sid}").status_code == 403
    assert api.as_(None).get(URL).status_code == 401


@pytest.mark.parametrize("body", [
    {"name": "n", "query": "x", "every_hours": 0},
    {"name": "n", "query": "x", "every_hours": 721},
    {"name": "", "query": "x"},
    {"name": "n", "query": "   "},
    {"name": "n\x00", "query": "x"},
    {"name": "n", "query": "a\x00b"},
])
def test_bad_input_is_refused_and_nothing_is_stored(api: Api, body):
    api.user("ana", "analyst")
    assert api.as_("ana").post(URL, json=body).status_code == 422
    assert api.as_("ana").get(URL).json()["schedules"] == []


def test_unknown_ids_are_404_not_500(api: Api):
    api.user("ana", "analyst")
    assert api.as_("ana").get(f"{URL}/999999").status_code == 404
    assert api.as_("ana").get(f"{URL}/runs/999999").status_code == 404
    assert api.as_("ana").post(f"{URL}/999999/run").status_code == 404
    assert api.as_("ana").get(f"{URL}/runs/not-a-number").status_code == 422
