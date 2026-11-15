"""Dark-web search over HTTP (ADR 0045).

The decisions under test: off until an admin switches the `darkweb` source on (the same switch as
Administration -> Sources); then a viewer can read what is stored but not ask Tor, an analyst can;
asking Tor is audited and a stored answer is not; an unreachable Tor is a 200 with a status and stores
nothing; reading never sends; refused queries say why; the proxy address is never sent to the browser.
"""

from __future__ import annotations

import pytest
from api_helpers import Api
from sqlalchemy import select

from banteay.db.models import AuditLog
from banteay.pipeline import darkweb as pd
from banteay.sources.darkweb import ENGINES, INACTIVE, DarkwebResult, EngineReport, Hit

pytestmark = [pytest.mark.db]

URL = "http://abcdefghij234567abcdefghij234567abcdefghij234567abcdefgh.onion/leak"


class Tor:
    def __init__(self, up: bool = True) -> None:
        self.up, self.asked = up, []

    def __call__(self, indicator):
        self.asked.append(indicator.lookup_key)
        if not self.up:
            return DarkwebResult([], 0, [EngineReport("Ahmia", "error", error="ConnectError")], 50, asked=1)
        return DarkwebResult([Hit(URL, "ShinyHunters leak", "abcdefghij234567abcdefghij234567abcdefghij234567abcdefgh.onion",
                                  True, ("Ahmia",))], 1, [EngineReport("Ahmia", "ok", hits=1)], 900, asked=1)


@pytest.fixture
def team(api: Api) -> Api:
    pd._asked.clear()
    api.user("root", "admin")
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    api.ctx.darkweb_searcher = Tor()
    return api


def switch(api: Api, enabled: bool) -> None:
    r = api.as_("root").patch("/api/v1/sources/darkweb", json={"enabled": enabled})
    assert r.status_code == 200, r.text


def search(api: Api, who: str, q: str = "ShinyHunters", **kw):
    return api.as_(who).post("/api/v1/darkweb/search", json={"q": q, **kw})


def test_it_is_a_source_in_the_admin_list_and_starts_off(team: Api):
    sources = {s["slug"]: s for s in team.as_("ana").get("/api/v1/sources").json()["sources"]}
    assert sources["darkweb"]["enabled"] is False and sources["darkweb"]["category"] == "darkweb"
    status = team.as_("ana").get("/api/v1/darkweb/status").json()
    assert status["enabled"] is False and status["tor"] is None


def test_off_means_nothing_is_sent_or_shown(team: Api):
    r = search(team, "ana")
    assert r.status_code == 200 and r.json()["status"] == "off"
    assert team.ctx.darkweb_searcher.asked == []
    assert team.as_("ana").get("/api/v1/darkweb", params={"q": "ShinyHunters"}).json()["status"] == "off"


def test_only_an_admin_flips_the_master_switch_and_it_shows_in_status(team: Api):
    assert team.as_("ana").patch("/api/v1/sources/darkweb", json={"enabled": True}).status_code == 403
    switch(team, True)
    status = team.as_("vic").get("/api/v1/darkweb/status").json()
    assert status["enabled"] is True and status["engines"] == len(ENGINES) - len(INACTIVE)
    assert set(status["tor"]) == {"configured", "reachable", "is_tor", "detail"}
    assert "socks5" not in str(status)       # the proxy address never reaches the browser


def test_an_analyst_searches_and_the_answer_is_stored_and_served_to_a_reader(team: Api):
    switch(team, True)
    r = search(team, "ana")
    body = r.json()
    assert r.status_code == 200 and body["status"] == "fetched" and body["hits"][0]["url"] == URL
    assert body["search"]["hits_withheld"] == 1 and body["search"]["engines_ok"] == 1
    read = team.as_("vic").get("/api/v1/darkweb", params={"q": "shinyhunters"}).json()
    assert read["status"] == "served" and read["fresh"] and read["hits"][0]["title"] == "ShinyHunters leak"
    assert team.ctx.darkweb_searcher.asked == ["keyword:shinyhunters"]       # reading sent nothing


def test_a_viewer_cannot_ask_tor_and_the_refusal_is_audited(team: Api):
    switch(team, True)
    r = search(team, "vic")
    assert r.status_code == 403 and team.ctx.darkweb_searcher.asked == []
    denied = team.db.scalars(select(AuditLog).where(AuditLog.action == "access.denied")).all()
    assert any("/darkweb/search" in (a.target or "") for a in denied)


def test_nothing_stored_for_a_query_reads_as_none(team: Api):
    switch(team, True)
    assert team.as_("ana").get("/api/v1/darkweb", params={"q": "lockbit"}).json()["status"] == "none"


def test_asking_tor_is_audited_and_serving_a_stored_answer_is_not(team: Api):
    switch(team, True)
    search(team, "ana")
    search(team, "ana")                                           # served from the database
    rows = team.db.scalars(select(AuditLog).where(AuditLog.action == "darkweb.search")).all()
    assert len(rows) == 1 and rows[0].username == "ana" and rows[0].outcome == "ok"
    assert len(team.ctx.darkweb_searcher.asked) == 1


def test_an_unreachable_tor_is_a_200_that_stores_nothing_and_is_audited_as_failed(team: Api):
    switch(team, True)
    team.ctx.darkweb_searcher = Tor(up=False)
    r = search(team, "ana")
    assert r.status_code == 200 and r.json()["status"] == "unreachable" and "Tor" in r.json()["message"]
    assert team.as_("ana").get("/api/v1/darkweb", params={"q": "ShinyHunters"}).json()["status"] == "none"
    row = team.db.scalars(select(AuditLog).where(AuditLog.action == "darkweb.search")).one()
    assert row.outcome == "failed"


def test_search_again_is_cooled_down(team: Api):
    switch(team, True)
    search(team, "ana")
    r = search(team, "ana", refresh=True)
    assert r.status_code == 200 and r.json()["status"] == "cooldown" and r.json()["retry_after_seconds"] > 0
    team.clock.advance(300)
    assert search(team, "ana", refresh=True).json()["status"] == "fetched"


@pytest.mark.parametrize("q", ["8.8.8.8", "intranet.local", "CVE-2024-1234"])
def test_a_query_that_may_not_leave_the_building_says_why(team: Api, q: str):
    switch(team, True)
    body = search(team, "ana", q).json()
    assert body["status"] == "unsupported" and body["message"] and team.ctx.darkweb_searcher.asked == []


def test_bad_input_is_refused_like_every_other_route(team: Api):
    switch(team, True)
    assert search(team, "ana", "   ").status_code == 422
    assert search(team, "ana", "a\u0000b").status_code == 422
    assert team.client.post("/api/v1/darkweb/search", json={"q": "x"}).status_code == 401


def test_switching_off_stops_it_again(team: Api):
    switch(team, True)
    search(team, "ana")
    switch(team, False)
    assert search(team, "ana").json()["status"] == "off"
    assert team.as_("ana").get("/api/v1/darkweb", params={"q": "ShinyHunters"}).json()["status"] == "off"


# --------------------------------------------------------------------- found in review (2026-10-24)
def test_a_query_too_long_to_send_whole_is_refused_before_tor_is_asked(team: Api):
    """It was cut to 200 characters and sent, then the full text broke the table's limit: a 500, nothing
    stored and no audit row although twelve engines had received it."""
    switch(team, True)
    r = search(team, "ana", q="x" * 250)
    assert r.status_code == 200 and r.json()["status"] == "unsupported"
    assert team.ctx.darkweb_searcher.asked == []


def test_the_status_never_shows_the_proxy_address(team: Api, monkeypatch):
    """The scheme was hidden but the detail said "Cannot connect to the Tor proxy at 127.0.0.1:9055"."""
    from banteay.api.routes import darkweb as route

    real = route.tor_status   # the real probe, against a proxy nothing listens on
    monkeypatch.setattr(route, "tor_status", lambda deep=False, timeout=2.0: real("socks5h://127.0.0.1:1", timeout=1))
    switch(team, True)
    body = team.as_("vic").get("/api/v1/darkweb/status").json()
    assert body["tor"]["reachable"] is False
    assert "127.0.0.1" not in str(body)


def test_only_an_admin_can_ask_for_the_deep_tor_check(team: Api, monkeypatch):
    """The deep check is a real request through Tor; anyone else gets the one-connection check."""
    from banteay.api.routes import darkweb as route
    from banteay.sources.darkweb import TorStatus

    deep_asked: list[bool] = []
    monkeypatch.setattr(route, "tor_status", lambda deep=False, timeout=2.0: deep_asked.append(deep)
                        or TorStatus(True, True, None, "ok"))
    switch(team, True)
    for who in ("vic", "ana", "root"):
        assert team.as_(who).get("/api/v1/darkweb/status", params={"deep": "true"}).status_code == 200
    assert deep_asked == [False, False, True]



def test_engine_health_is_readable_by_a_viewer_and_sends_nothing(team: Api):
    switch(team, True)
    search(team, "ana")
    body = team.as_("vic").get("/api/v1/darkweb/engines", params={"days": 7}).json()
    rows = {r["name"]: r for r in body["engines"]}
    assert body["days"] == 7 and rows["Ahmia"]["searches"] == 1 and rows["Ahmia"]["answered"] == 1
    assert rows["Torgol"]["active"] is False
    assert team.ctx.darkweb_searcher.asked == ["keyword:shinyhunters"]     # only the search itself asked Tor
    assert team.as_("vic").get("/api/v1/darkweb/engines", params={"days": 0}).status_code == 422


# ------------------------------------------------------------------ the AI reading of the links (ADR 0051)
@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """DeepSeek on a mock transport; answers about the one stored link."""
    import json

    import httpx

    from banteay.api.routes import darkweb as route
    from banteay.pipeline import darkweb_llm as dl

    calls: list[dict] = []
    answer = {"summary": "A page lists ShinyHunters leak material.", "relevant": ["hit:0"],
              "findings": [{"kind": "fact", "text": "A page titled ShinyHunters leak is listed.", "evidence": ["hit:0"]}]}

    def handle(request: httpx.Request) -> httpx.Response:
        calls.append(json.loads(request.content))
        return httpx.Response(200, json={"model": "deepseek-flash", "choices": [
            {"finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(answer)}}]})

    client = httpx.Client(transport=httpx.MockTransport(handle))
    real = dl.summarise_links
    monkeypatch.setattr(route.darkweb_llm, "summarise_links", lambda q, hits, **kw: real(q, hits, client=client, **kw))
    dl._CACHE.clear()
    return calls


def test_an_analyst_gets_the_reading_of_the_stored_links_and_it_is_audited(team: Api, model: list[dict]):
    switch(team, True)
    search(team, "ana")
    r = team.as_("ana").post("/api/v1/darkweb/summary", json={"q": "ShinyHunters"})
    body = r.json()
    assert r.status_code == 200 and body["status"] == "ok" and body["relevant"] == ["hit:0"] and body["sent"] == 1
    sent = model[0]["messages"][1]["content"]
    assert "ShinyHunters leak" in sent and "onion" not in sent.replace("an .onion site", "")    # the title, never the address
    row = team.db.scalars(select(AuditLog).where(AuditLog.action == "darkweb.llm")).one()
    assert row.username == "ana" and row.outcome == "ok" and row.detail["links_sent"] == 1


def test_a_viewer_cannot_send_links_to_the_model_and_nothing_is_sent(team: Api, model: list[dict]):
    switch(team, True)
    search(team, "ana")
    assert team.as_("vic").post("/api/v1/darkweb/summary", json={"q": "ShinyHunters"}).status_code == 403
    assert model == []


def test_with_the_admin_switch_off_or_nothing_stored_the_model_is_not_asked(team: Api, model: list[dict]):
    r = team.as_("ana").post("/api/v1/darkweb/summary", json={"q": "ShinyHunters"})
    assert r.json()["status"] == "refused" and model == []             # master switch off: no stored link is read
    switch(team, True)
    r = team.as_("ana").post("/api/v1/darkweb/summary", json={"q": "lockbit"})
    assert r.json()["status"] == "refused" and model == []             # nothing stored or held for it
