"""LLM summary over HTTP (ADR 0036).

The decisions under test: analysts and admins may ask (it spends money and sends data out), viewers
and anonymous callers may not; there is always an assessment in the answer (the model's when it passed
its checks, the rules' otherwise, with `status` saying which); every request is audited.
"""

from __future__ import annotations

import json

import httpx
import pytest
from api_helpers import Api
from sqlalchemy import select

from banteay.api.routes import intel
from banteay.db.models import AuditLog
from banteay.pipeline import llm
from banteay.repository.reports import upsert_report

pytestmark = [pytest.mark.db]
URL = "/api/v1/analysis/llm"


@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """DeepSeek on a mock transport: cites the first source of whatever case file it gets."""
    calls: list[dict] = []

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        case = json.loads(body["messages"][1]["content"].split("<case_file>\n")[1].split("\n</case_file>")[0])
        answer = {"summary": "Written by the model.", "findings": [
            {"kind": "fact", "text": "A source answered.", "evidence": [f"source:{case['sources'][0]['source']}"]}]}
        return httpx.Response(200, json={"model": "deepseek-flash", "choices": [
            {"finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(answer)}}]})

    client = httpx.Client(transport=httpx.MockTransport(handle))
    monkeypatch.setattr(intel, "summarise", lambda case, passages=None: llm.summarise(case, passages, client=client))
    llm._CACHE.clear()
    return calls


def test_an_analyst_gets_the_models_assessment_and_it_is_audited(api: Api, model: list[dict]):
    api.user("ana", "analyst")
    assert api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"}).status_code == 200
    r = api.as_("ana").post(URL, json={"q": "facaai3.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ok" and body["assessment"]["engine"] == "llm" and len(model) == 1
    assert body["assessment"]["summary"] == "Written by the model." and body["assessment"]["recommendations"]
    entry = api.db.scalars(select(AuditLog).where(AuditLog.action == "analysis.llm")).one()
    assert entry.username == "ana" and entry.outcome == "ok" and entry.target == "domain:facaai3.com"


def test_without_a_key_the_rules_assessment_is_returned(api: Api, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    body = api.as_("ana").post(URL, json={"q": "facaai3.com"}).json()
    assert body["status"] == "no_key" and body["assessment"]["engine"] == "rules"


def test_passages_go_to_the_model_and_come_back_with_or_without_a_key(api: Api, model: list[dict],
                                                                      monkeypatch: pytest.MonkeyPatch):
    """ADR 0044: OTX names APT-Q-27 for facaai3.com; a stored report that mentions the actor is a passage."""
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    upsert_report(api.db, url="https://example.org/apt-q-27", title="Silver Fox again", source_id=None,
                  summary="APT-Q-27 targeted ministries.", excerpt="APT-Q-27 targeted ministries.")
    upsert_report(api.db, url="https://example.org/amber", title="Partner note", source_id=None, tlp="amber",
                  summary="APT-Q-27 detail.", excerpt="APT-Q-27 detail.")
    body = api.as_("ana").post(URL, json={"q": "facaai3.com"}).json()
    assert [(p["id"], p["title"], p["matched"]) for p in body["passages"]] == [(1, "Silver Fox again", ["APT-Q-27"])]
    assert "passage:1" in model[0]["messages"][1]["content"] and "Partner note" not in model[0]["messages"][1]["content"]

    monkeypatch.setattr(intel, "summarise", llm.summarise)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    body = api.as_("ana").post(URL, json={"q": "facaai3.com"}).json()
    assert body["status"] == "no_key" and body["passages"][0]["title"] == "Silver Fox again"   # the offline part


def test_viewers_and_anonymous_callers_may_not_ask(api: Api, model: list[dict]):
    api.user("vic", "viewer")
    assert api.as_("vic").post(URL, json={"q": "facaai3.com"}).status_code == 403
    assert api.as_(None).post(URL, json={"q": "facaai3.com"}).status_code == 401
    assert model == []


@pytest.mark.parametrize("q, status", [("never-seen.example.org", 404), ("APT29 and friends", 422), ("", 422)])
def test_refusals_say_why_and_never_reach_the_model(api: Api, model: list[dict], q: str, status: int):
    api.user("ana", "analyst")
    assert api.as_("ana").post(URL, json={"q": q}).status_code == status
    assert model == []
