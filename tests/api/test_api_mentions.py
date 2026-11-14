"""Open-web mentions over HTTP (ADR 0058).

The decisions under test: the search is a source row an admin can switch off; only analysts and admins can ask it (it sends
text to third parties), a viewer can only read what is held; a refused query sends nothing; asking is audited with what each
place answered and a held answer is not; a failure is a 200 that is not remembered; and what the AI reads from it is text
without addresses.
"""

from __future__ import annotations

import datetime as dt

import pytest
from api_helpers import Api
from sqlalchemy import select

from banteay.db.models import AuditLog
from banteay.pipeline import darkweb_llm
from banteay.pipeline import mentions as pm
from banteay.sources.mentions import MentionItem, MentionsResult, ProviderReport

pytestmark = [pytest.mark.db]
UTC = dt.UTC


def result(*, status: str = "ok") -> MentionsResult:
    return MentionsResult(status, "" if status == "ok" else "No place answered: GitHub: error", searched="acme.org", providers=[
        ProviderReport("GitHub", "ok", 1), ProviderReport("Telegram", "not_configured", 0, "No channels listed"),
        ProviderReport("X", "no_key", 0, "No BRAVE_API_KEY is configured.")],
        items=[MentionItem("abc1234567", "GitHub", "issue in acme/web", "Acme breach: is this ours?",
                           "https://github.com/acme/web/issues/7", "seen on a forum", dt.datetime(2026, 11, 2, tzinfo=UTC), "exact")])


class Fake:
    def __init__(self) -> None:
        self.asked: list[str] = []

    def __call__(self, indicator):
        self.asked.append(indicator.lookup_key)
        return result()


@pytest.fixture
def team(api: Api) -> Api:
    pm.clear_cache()
    api.user("root", "admin")
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    api.ctx.mentions_searcher = Fake()
    return api


def post(api: Api, who: str, q: str = "acme.org", **kw):
    return api.as_(who).post("/api/v1/mentions/search", json={"q": q, **kw})


def test_it_is_a_source_row_that_starts_on_and_an_admin_can_switch_off(team: Api):
    sources = {s["slug"]: s for s in team.as_("ana").get("/api/v1/sources").json()["sources"]}
    assert sources["mentions"]["enabled"] is True and sources["mentions"]["weight"] == 0
    assert team.as_("root").patch("/api/v1/sources/mentions", json={"enabled": False}).status_code == 200
    assert post(team, "ana").json()["status"] == "off" and team.ctx.mentions_searcher.asked == []


def test_an_analyst_gets_mentions_with_a_report_per_place_and_it_is_audited_once(team: Api):
    first = post(team, "ana").json()
    assert first["status"] == "fetched" and first["items"][0]["source"] == "GitHub"
    assert {p["name"]: p["status"] for p in first["providers"]} == {"GitHub": "ok", "Telegram": "not_configured", "X": "no_key"}
    assert post(team, "ana").json()["status"] == "served" and len(team.ctx.mentions_searcher.asked) == 1
    row = team.db.scalars(select(AuditLog).where(AuditLog.action == "mentions.search")).one()
    assert row.username == "ana" and row.outcome == "ok" and row.detail["places"]["X"] == "no_key"


def test_a_viewer_cannot_ask_but_can_read_what_is_held(team: Api):
    assert post(team, "vic").status_code == 403 and team.ctx.mentions_searcher.asked == []
    assert team.as_("vic").get("/api/v1/mentions", params={"q": "acme.org"}).json()["status"] == "none"
    post(team, "ana")
    held = team.as_("vic").get("/api/v1/mentions", params={"q": "acme.org"}).json()
    assert held["status"] == "served" and held["items"] and len(team.ctx.mentions_searcher.asked) == 1


@pytest.mark.parametrize("q", ["10.0.0.1", "8.8.8.8", "evil@example.com", "internal.corp", "d41d8cd98f00b204e9800998ecf8427e"])
def test_a_value_that_must_not_leave_is_refused_before_any_request(team: Api, q: str):
    assert post(team, "ana", q).json()["status"] == "unsupported" and team.ctx.mentions_searcher.asked == []


def test_a_search_no_place_answered_is_a_200_audited_as_failed_and_not_remembered(team: Api):
    team.ctx.mentions_searcher = lambda indicator: result(status="error")
    r = post(team, "ana")
    assert r.status_code == 200 and r.json()["status"] == "error" and r.json()["fetched_at"] is None
    assert team.db.scalars(select(AuditLog).where(AuditLog.action == "mentions.search")).one().outcome == "failed"
    assert team.as_("ana").get("/api/v1/mentions", params={"q": "acme.org"}).json()["status"] == "none"


def test_the_ai_reads_held_mentions_as_text_without_addresses():
    items = darkweb_llm.prepare_extra(mentions=[
        {"key": "abc1234567", "source": "GitHub", "place": "issue in acme/web", "title": "Acme breach: is this ours?",
         "snippet": "seen on a forum", "published_at": "2026-11-02T00:00:00+00:00", "url": "https://github.com/acme/web/issues/7"}])
    assert items == [{"id": "mention:abc1234567", "kind": "GitHub mention", "title": "Acme breach: is this ours?",
                      "text": "seen on a forum", "site": "issue in acme/web", "date": "2 November 2026"}]
    assert "github.com" not in str(items)


# ------------------------------------------------------------------ SearXNG as a source: its tree, its switch, a switch per place
@pytest.fixture
def searx_team(team: Api, monkeypatch) -> Api:
    from banteay.sources import mentions as source
    monkeypatch.setattr(source, "searxng_engines", lambda client=None: (
        [{"name": "duckduckgo", "enabled": True, "categories": ["general"]}, {"name": "yahoo", "enabled": False, "categories": ["general"]}], ""))
    return team


def test_searxng_is_its_own_source_row_that_starts_on(team: Api):
    sources = {s["slug"]: s for s in team.as_("ana").get("/api/v1/sources").json()["sources"]}
    assert sources["searxng"]["enabled"] is True and sources["searxng"]["weight"] == 0 and sources["searxng"]["category"] == "news"


def test_the_tree_lists_the_places_and_the_engines_below_searxng(searx_team: Api):
    tree = searx_team.as_("vic").get("/api/v1/mentions/searxng").json()
    assert tree["enabled"] is True and tree["brave_instead"] is False
    assert [(p["name"], p["enabled"]) for p in tree["places"]] == [("Telegram", True), ("telegra.ph", True), ("X", True), ("Facebook", True)]
    assert {"t.me"} <= set(tree["places"][0]["hosts"]) and tree["places"][2]["hosts"] == ["x.com", "twitter.com"]
    assert [(e["name"], e["enabled"]) for e in tree["engines"]] == [("duckduckgo", True), ("yahoo", False)]


def test_only_an_admin_can_switch_a_place_and_it_is_audited(searx_team: Api):
    assert searx_team.as_("ana").patch("/api/v1/mentions/searxng/places/X", json={"enabled": False}).status_code == 403
    assert searx_team.as_("root").patch("/api/v1/mentions/searxng/places/X", json={"enabled": False}).status_code == 200
    tree = searx_team.as_("vic").get("/api/v1/mentions/searxng").json()
    assert {p["name"]: p["enabled"] for p in tree["places"]} == {"Telegram": True, "telegra.ph": True, "X": False, "Facebook": True}
    row = searx_team.db.scalars(select(AuditLog).where(AuditLog.action == "source.update", AuditLog.target == "searxng:X")).one()
    assert row.username == "root" and row.detail["enabled"] == {"from": True, "to": False}
    assert searx_team.as_("root").patch("/api/v1/mentions/searxng/places/X", json={"enabled": True}).status_code == 200
    assert all(p["enabled"] for p in searx_team.as_("vic").get("/api/v1/mentions/searxng").json()["places"])


def test_an_unknown_place_is_a_404(searx_team: Api):
    assert searx_team.as_("root").patch("/api/v1/mentions/searxng/places/MySpace", json={"enabled": False}).status_code == 404


def test_the_switches_reach_the_search_and_a_switch_drops_what_was_held(searx_team: Api):
    seen: list[dict] = []

    team = searx_team
    from banteay.sources import mentions as source
    team.ctx.mentions_searcher = None
    real = source.search
    source.search = lambda indicator, **kw: (seen.append(kw), result())[1]
    try:
        assert post(team, "ana").json()["status"] == "fetched"
        assert seen[-1] == {"searxng": True, "disabled_places": frozenset()}
        team.as_("root").patch("/api/v1/mentions/searxng/places/Facebook", json={"enabled": False})      # drops the held answer
        team.as_("root").patch("/api/v1/sources/searxng", json={"enabled": False})
        assert post(team, "ana").json()["status"] == "fetched"
        assert seen[-1] == {"searxng": False, "disabled_places": frozenset({"Facebook"})}
    finally:
        source.search = real
