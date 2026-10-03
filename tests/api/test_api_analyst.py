"""The team's own verdict, notes and tags over HTTP (ADR 0025).

The decisions under test: an analyst's verdict sits BESIDE the sources' aggregate and never changes
it; the assessment leads with the analyst's decision and its actions follow it; changing your mind
keeps the history; a viewer reads but cannot write (checked on the server, refusal audited); a note
is deleted only by its author or an admin; only an indicator can get a verdict; tags filter the
indicator list; every write is in the audit log.
"""

from __future__ import annotations

import pytest
from api_helpers import Api
from sqlalchemy import func, select

from banteay.db.models import AuditLog, SourceObservation

pytestmark = [pytest.mark.db]


def case(api: Api, q: str, who: str = "ana") -> dict:
    r = api.as_(who).get("/api/v1/lookup", params={"q": q})
    assert r.status_code == 200, r.text
    return r.json()["casefile"]


def actions(api: Api) -> list[str]:
    return [a for (a,) in api.db.execute(select(AuditLog.action).where(AuditLog.action.like("analyst.%"))
                                         .order_by(AuditLog.id))]


@pytest.fixture
def team(api: Api) -> Api:
    api.user("ana", "analyst")
    api.user("bob", "analyst")
    api.user("vic", "viewer")
    api.user("root", "admin")
    return api


def test_a_false_positive_is_recorded_beside_the_sources_never_over_them(team: Api):
    node = case(team, "facaai3.com")["node_id"]
    observations = team.db.scalar(select(func.count()).select_from(SourceObservation))
    r = team.as_("ana").post(f"/api/v1/nodes/{node}/verdict",
                             json={"verdict": "benign", "reason": "Our own test domain, registered by IT."})
    assert r.status_code == 201, r.text
    assert r.json()["verdict"]["verdict"] == "benign" and r.json()["verdict"]["username"] == "ana"

    c = case(team, "facaai3.com", who="vic")                        # a viewer sees it too
    assert c["analyst"]["verdict"]["reason"] == "Our own test domain, registered by IT."
    assert (c["aggregate"]["verdict"], c["aggregate"]["score"]) == ("malicious", 97), "sources untouched"
    assert team.db.scalar(select(func.count()).select_from(SourceObservation)) == observations

    a = team.as_("vic").get("/api/v1/analysis", params={"q": "facaai3.com"})
    assert a.status_code == 200, a.text                               # passed its own evidence check
    body = a.json()
    assert body["summary"].startswith("An analyst (ana) marked it BENIGN (a false positive)")
    assert body["verdict"] == "malicious", "the assessment's verdict stays the sources' aggregate"
    recs = [x["action"] for x in body["recommendations"]]
    assert recs[0] == "No action needed; do not block it." and not any("Block" in x for x in recs)
    assert any(x.startswith("Report the false positive to") for x in recs)


def test_changing_your_mind_keeps_the_history_and_a_withdrawal_clears_it(team: Api):
    node = case(team, "facaai3.com")["node_id"]
    url = f"/api/v1/nodes/{node}/verdict"
    team.as_("ana").post(url, json={"verdict": "benign", "reason": "looked like ours"})
    team.as_("bob").post(url, json={"verdict": "malicious", "reason": "not ours: registrar differs"})
    c = case(team, "facaai3.com")
    assert c["analyst"]["verdict"]["verdict"] == "malicious"
    assert [(h["verdict"], h["username"]) for h in c["analyst"]["history"]] == [("malicious", "bob"), ("benign", "ana")]
    a = team.as_("ana").get("/api/v1/analysis", params={"q": "facaai3.com"}).json()
    assert "MALICIOUS (confirmed)" in a["summary"] and any("Block" in x["action"] for x in a["recommendations"])

    withdrawn = team.as_("ana").post(url, json={"verdict": None, "reason": "handing back to the sources"})
    assert withdrawn.status_code == 201 and withdrawn.json()["verdict"] is None
    assert len(withdrawn.json()["history"]) == 3
    again = team.as_("ana").post(url, json={"verdict": None, "reason": "twice"})
    assert again.status_code == 422 and "no analyst verdict to withdraw" in again.text
    assert actions(team) == ["analyst.verdict", "analyst.verdict", "analyst.verdict_withdraw"]
    detail = team.db.scalars(select(AuditLog.detail).where(AuditLog.action == "analyst.verdict")
                             .order_by(AuditLog.id.desc())).first()
    assert detail["previous"] == "benign" and detail["verdict"] == "malicious"


def test_a_viewer_cannot_write_and_the_refusal_is_audited(team: Api):
    node = case(team, "facaai3.com")["node_id"]
    for method, url, body in (("post", f"/api/v1/nodes/{node}/verdict", {"verdict": "benign", "reason": "x"}),
                              ("post", f"/api/v1/nodes/{node}/notes", {"body": "x"}),
                              ("put", f"/api/v1/nodes/{node}/tags/fp", None)):
        r = getattr(team.as_("vic"), method)(url, **({"json": body} if body else {}))
        assert r.status_code == 403, (url, r.text)
    denied = team.db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.action == "access.denied",
                                                                             AuditLog.username == "vic"))
    assert denied == 3 and actions(team) == []


def test_only_an_indicator_gets_a_verdict(team: Api):
    cve = case(team, "CVE-2021-44228")["node_id"]
    r = team.as_("ana").post(f"/api/v1/nodes/{cve}/verdict", json={"verdict": "malicious", "reason": "bad"})
    assert r.status_code == 422 and "Only an indicator" in r.text
    assert team.as_("ana").post(f"/api/v1/nodes/{cve}/notes", json={"body": "patch by Friday"}).status_code == 201
    assert team.as_("ana").post("/api/v1/nodes/99999999/verdict",
                                json={"verdict": "benign", "reason": "x"}).status_code == 404


@pytest.mark.parametrize("body", [{"verdict": "unknown", "reason": "x"}, {"verdict": "benign", "reason": ""},
                                  {"verdict": "benign", "reason": "   "}, {"verdict": "benign", "reason": "a\x00b"},
                                  {"verdict": "benign", "reason": "x" * 2001}, {"verdict": "benign"}])
def test_bad_verdicts_are_refused_before_anything_is_stored(team: Api, body: dict):
    node = case(team, "facaai3.com")["node_id"]
    assert team.as_("ana").post(f"/api/v1/nodes/{node}/verdict", json=body).status_code == 422
    assert case(team, "facaai3.com")["analyst"]["history"] == []


def test_a_note_is_deleted_by_its_author_or_an_admin_only(team: Api):
    node = case(team, "facaai3.com")["node_id"]
    made = team.as_("ana").post(f"/api/v1/nodes/{node}/notes", json={"body": "Seen in the 2 Oct phishing wave."})
    assert made.status_code == 201
    note = made.json()["notes"][0]
    assert (note["body"], note["username"]) == ("Seen in the 2 Oct phishing wave.", "ana")
    assert team.as_("bob").delete(f"/api/v1/notes/{note['id']}").status_code == 403
    assert team.as_("root").delete(f"/api/v1/notes/{note['id']}").status_code == 204
    second = team.as_("ana").post(f"/api/v1/nodes/{node}/notes", json={"body": "again"}).json()["notes"][0]
    assert team.as_("ana").delete(f"/api/v1/notes/{second['id']}").status_code == 204
    assert team.as_("ana").delete(f"/api/v1/notes/{second['id']}").status_code == 404
    assert case(team, "facaai3.com")["analyst"]["notes"] == []
    assert actions(team) == ["analyst.note_add", "analyst.note_delete", "analyst.note_add", "analyst.note_delete"]


def test_tags_are_normalised_and_filter_the_indicator_list(team: Api):
    domain = case(team, "facaai3.com")["node_id"]
    ip = case(team, "154.23.182.117")["node_id"]
    r = team.as_("ana").put(f"/api/v1/nodes/{domain}/tags/Phishing Campaign Sept")
    assert r.status_code == 200 and [t["tag"] for t in r.json()["tags"]] == ["phishing-campaign-sept"]
    team.as_("ana").put(f"/api/v1/nodes/{domain}/tags/phishing-campaign-sept")      # twice: harmless, audited once
    team.as_("bob").put(f"/api/v1/nodes/{ip}/tags/phishing-campaign-sept")
    team.as_("ana").post(f"/api/v1/nodes/{ip}/verdict", json={"verdict": "malicious", "reason": "C2 for the wave"})
    for bad in ("-x", "a" * 51, "a/b"):
        assert team.as_("ana").put(f"/api/v1/nodes/{domain}/tags/{bad}").status_code in (404, 422), bad

    tags = team.as_("vic").get("/api/v1/tags").json()["tags"]
    assert tags == [{"tag": "phishing-campaign-sept", "count": 2}]
    listed = team.as_("vic").get("/api/v1/observables", params={"tag": "phishing-campaign-sept"}).json()
    assert {i["value"] for i in listed["items"]} == {"facaai3.com", "154.23.182.117"}
    confirmed = team.as_("vic").get("/api/v1/observables", params={"analyst_verdict": "malicious"}).json()["items"]
    assert [(i["value"], i["analyst_verdict"], i["tags"]) for i in confirmed] == [
        ("154.23.182.117", "malicious", ["phishing-campaign-sept"])]
    undecided = team.as_("vic").get("/api/v1/observables", params={"analyst_verdict": "none"}).json()["items"]
    assert "154.23.182.117" not in {i["value"] for i in undecided} and "facaai3.com" in {i["value"] for i in undecided}

    assert team.as_("ana").delete(f"/api/v1/nodes/{domain}/tags/PHISHING-campaign-sept").status_code == 200
    assert team.as_("ana").delete(f"/api/v1/nodes/{domain}/tags/phishing-campaign-sept").status_code == 404
    assert actions(team) == ["analyst.tag_add", "analyst.tag_add", "analyst.verdict", "analyst.tag_remove"]


def test_sources_that_change_after_the_verdict_are_flagged_for_review(team: Api):
    node = case(team, "facaai3.com")["node_id"]
    team.as_("ana").post(f"/api/v1/nodes/{node}/verdict", json={"verdict": "benign", "reason": "ours"})
    team.clock.advance(400)                                          # past the refresh cooldown
    r = team.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com", "refresh": "true"})
    assert r.status_code == 200, r.text
    a = team.as_("ana").get("/api/v1/analysis", params={"q": "facaai3.com"}).json()
    caveats = [f["text"] for f in a["findings"] if f["kind"] == "caveat"]
    assert any("checked again after the analyst's verdict and now say MALICIOUS" in t for t in caveats)


def test_a_filter_that_matches_nothing_is_an_empty_page_not_an_error(team: Api):
    """The empty-page count is taken from the FROM clause; the analyst-verdict LATERAL join has its own
    FROM, which the count once picked up instead (500 on every empty page)."""
    case(team, "facaai3.com")
    for params in ({"tag": "no-such-tag"}, {"analyst_verdict": "malicious"}, {"q": "zzz-nothing"}):
        r = team.as_("vic").get("/api/v1/observables", params=params)
        assert r.status_code == 200 and r.json()["total"] == 0 and r.json()["items"] == [], params


def test_the_decisions_list_shows_current_verdicts_beside_the_sources(team: Api):
    domain = case(team, "facaai3.com")["node_id"]
    ip = case(team, "154.23.182.117")["node_id"]
    team.as_("ana").post(f"/api/v1/nodes/{domain}/verdict", json={"verdict": "benign", "reason": "ours"})
    team.clock.advance(60)
    team.as_("bob").post(f"/api/v1/nodes/{ip}/verdict", json={"verdict": "malicious", "reason": "C2"})
    team.clock.advance(60)
    team.as_("bob").post(f"/api/v1/nodes/{ip}/verdict", json={"verdict": None, "reason": "unsure now"})

    every = team.as_("vic").get("/api/v1/analyst/decisions").json()
    assert every["total"] == 1, "a withdrawn verdict is not a decision"
    assert [(i["value"], i["verdict"], i["source_verdict"], i["username"]) for i in every["items"]] == [
        ("facaai3.com", "benign", "malicious", "ana")]
    team.as_("bob").post(f"/api/v1/nodes/{ip}/verdict", json={"verdict": "malicious", "reason": "confirmed"})
    every = team.as_("vic").get("/api/v1/analyst/decisions").json()["items"]
    assert [i["value"] for i in every] == ["154.23.182.117", "facaai3.com"], "most recently decided first"
    false_positives = team.as_("vic").get("/api/v1/analyst/decisions", params={"disagreeing": "true"}).json()
    assert [i["value"] for i in false_positives["items"]] == ["facaai3.com"]
    past_end = team.as_("vic").get("/api/v1/analyst/decisions", params={"offset": 50}).json()
    assert (past_end["items"], past_end["total"]) == ([], 2)
    assert team.as_("vic").get("/api/v1/analyst/decisions", params={"verdict": "unknown"}).status_code == 422


def test_the_activity_feed_lists_verdict_changes_and_notes_newest_first(team: Api):
    node = case(team, "facaai3.com")["node_id"]
    team.as_("ana").post(f"/api/v1/nodes/{node}/verdict", json={"verdict": "benign", "reason": "ours"})
    team.clock.advance(60)
    team.as_("bob").post(f"/api/v1/nodes/{node}/notes", json={"body": "agree, IT confirmed"})
    team.clock.advance(60)
    team.as_("ana").post(f"/api/v1/nodes/{node}/verdict", json={"verdict": None, "reason": "drill over"})
    feed = team.as_("vic").get("/api/v1/analyst/activity").json()
    assert feed["total"] == 3
    assert [(i["kind"], i["verdict"], i["text"], i["username"]) for i in feed["items"]] == [
        ("verdict", None, "drill over", "ana"), ("note", None, "agree, IT confirmed", "bob"),
        ("verdict", "benign", "ours", "ana")]
    assert all(i["lookup_key"] == "domain:facaai3.com" for i in feed["items"])
    assert team.as_(None).get("/api/v1/analyst/activity").status_code == 401
