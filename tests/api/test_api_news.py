"""News search and related findings over HTTP (ADR 0052).

The decisions under test: the news search is a source row an admin can switch off; only analysts and admins can
ask it (it sends text to a third party), a viewer can only read what is held; a refused query sends nothing;
asking is audited and a held answer is not; a sub-domain finds what is stored about its parent organisation.
"""

from __future__ import annotations

import datetime as dt

import pytest
from api_helpers import Api
from sqlalchemy import select

from banteay.db.models import AuditLog
from banteay.pipeline import news as pn
from banteay.repository.darkweb import record_search
from banteay.sources.news import NewsItem, NewsResult

pytestmark = [pytest.mark.db]
UTC = dt.UTC


class Fake:
    def __init__(self) -> None:
        self.asked: list[str] = []

    def __call__(self, indicator):
        self.asked.append(indicator.lookup_key)
        return NewsResult("ok", searched="the text", items=[NewsItem(
            "abc123", "A hacker claims payroll data on 4,534 DOTr employees", "Astig.ph",
            dt.datetime(2025, 11, 4, tzinfo=UTC), "https://news.google.com/rss/articles/AAA")])


@pytest.fixture
def team(api: Api) -> Api:
    pn.clear_cache()
    api.user("root", "admin")
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    api.ctx.news_searcher = Fake()
    return api


def post(api: Api, who: str, q: str = "caraga.dotr.gov.ph", **kw):
    return api.as_(who).post("/api/v1/news/search", json={"q": q, **kw})


def test_it_is_a_source_row_that_starts_on_and_an_admin_can_switch_off(team: Api):
    sources = {s["slug"]: s for s in team.as_("ana").get("/api/v1/sources").json()["sources"]}
    assert sources["news"]["enabled"] is True and sources["news"]["category"] == "news"
    assert team.as_("root").patch("/api/v1/sources/news", json={"enabled": False}).status_code == 200
    body = post(team, "ana").json()
    assert body["status"] == "off" and team.ctx.news_searcher.asked == []


def test_an_analyst_gets_headlines_and_it_is_audited_once(team: Api):
    first = post(team, "ana").json()
    assert first["status"] == "fetched" and first["items"][0]["publisher"] == "Astig.ph"
    again = post(team, "ana").json()
    assert again["status"] == "served" and len(team.ctx.news_searcher.asked) == 1       # held in memory, not asked again
    rows = team.db.scalars(select(AuditLog).where(AuditLog.action == "news.search")).all()
    assert len(rows) == 1 and rows[0].username == "ana" and rows[0].outcome == "ok"


def test_a_viewer_cannot_ask_but_can_read_what_is_held(team: Api):
    assert post(team, "vic").status_code == 403 and team.ctx.news_searcher.asked == []
    assert team.as_("vic").get("/api/v1/news", params={"q": "caraga.dotr.gov.ph"}).json()["status"] == "none"
    post(team, "ana")
    held = team.as_("vic").get("/api/v1/news", params={"q": "caraga.dotr.gov.ph"}).json()
    assert held["status"] == "served" and held["items"] and len(team.ctx.news_searcher.asked) == 1


@pytest.mark.parametrize("q", ["10.0.0.1", "8.8.8.8", "evil@example.com", "internal.corp"])
def test_a_value_that_must_not_leave_is_refused_before_any_request(team: Api, q: str):
    assert post(team, "ana", q).json()["status"] == "unsupported" and team.ctx.news_searcher.asked == []


def test_a_failed_search_is_a_200_that_is_audited_as_failed_and_not_remembered(team: Api):
    team.ctx.news_searcher = lambda indicator: NewsResult("error", "The news search answered HTTP 503.")
    r = post(team, "ana")
    assert r.status_code == 200 and r.json()["status"] == "error"
    row = team.db.scalars(select(AuditLog).where(AuditLog.action == "news.search")).one()
    assert row.outcome == "failed"
    assert team.as_("ana").get("/api/v1/news", params={"q": "caraga.dotr.gov.ph"}).json()["status"] == "none"


# ------------------------------------------------------------------ related: the parent organisation, stored data only
def store_link(api: Api, query: str, title: str, snippet: str, url: str) -> None:
    now = dt.datetime.now(UTC)
    record_search(api.db, query_text=query, query_key=f"keyword:{query}", query_type="keyword", node_id=None, user_id=None,
                  started_at=now, duration_ms=1, engines_asked=1, engine_report=[{"status": "ok", "name": "Ahmia", "hits": 1}],
                  hits=[{"url": url, "url_key": url, "host": "example.org", "is_onion": False, "title": title,
                         "engines": ["Ahmia"], "snippet": snippet}], withheld=0)
    api.db.commit()


def test_a_sub_domain_shows_what_is_stored_about_its_parent_organisation(team: Api):
    assert team.as_("root").patch("/api/v1/sources/darkweb", json={"enabled": True}).status_code == 200
    store_link(team, "dotr databreach", "A hacker claims payroll data on 4,534 DOTr employees",
               "The privacy commission says no agency has notified it of a breach yet", "https://astig.example/a")
    store_link(team, "dotr.gov.ph", "Hris.Dotr.gov.ph Data Breach", "personnel system", "https://index.example/b")
    store_link(team, "x", "DOTr opens a new terminal", "ribbon cutting in Butuan", "https://astig.example/c")   # no incident wording
    store_link(team, "y", "Dotrix breach", "an unrelated game studio", "https://other.example/d")                # a different word
    own = {"url": "https://portal.dotr.gov.ph/", "url_key": "own", "host": "portal.dotr.gov.ph", "is_onion": False,
           "title": "DOTR-MISS Portal", "engines": ["Ahmia"], "snippet": "official portal"}
    now = dt.datetime.now(UTC)
    record_search(team.db, query_text="z", query_key="keyword:z", query_type="keyword", node_id=None, user_id=None, started_at=now,
                  duration_ms=1, engines_asked=1, engine_report=[{"status": "ok", "name": "Ahmia", "hits": 1}], hits=[own], withheld=0)
    team.db.commit()                                                                                            # the organisation's own page
    body = team.as_("vic").get("/api/v1/related", params={"q": "caraga.dotr.gov.ph"}).json()
    assert body["parent"] == "dotr.gov.ph" and body["darkweb"] is True
    assert {link["title"] for link in body["links"]} == {"A hacker claims payroll data on 4,534 DOTr employees",
                                                        "Hris.Dotr.gov.ph Data Breach"}
    assert all("key" in link and "url" in link for link in body["links"])


def test_related_is_empty_without_a_parent_and_hides_stored_links_when_the_dark_web_is_off(team: Api):
    store_link(team, "dotr databreach", "A hacker claims payroll data on DOTr employees", "breach", "https://astig.example/a")
    assert team.as_("vic").get("/api/v1/related", params={"q": "dotr.gov.ph"}).json()["parent"] is None   # already the parent
    assert team.as_("vic").get("/api/v1/related", params={"q": "philippines breach"}).json()["parent"] is None
    off = team.as_("vic").get("/api/v1/related", params={"q": "caraga.dotr.gov.ph"}).json()
    assert off["parent"] == "dotr.gov.ph" and off["links"] == [] and off["darkweb"] is False       # master switch off (ADR 0045)


def test_a_person_with_the_tor_switch_off_reads_no_stored_link(team: Api):
    team.as_("root").patch("/api/v1/sources/darkweb", json={"enabled": True})
    store_link(team, "dotr databreach", "A hacker claims payroll data on DOTr employees", "breach", "https://astig.example/a")
    on = team.as_("vic").get("/api/v1/related", params={"q": "caraga.dotr.gov.ph"}).json()
    off = team.as_("vic").get("/api/v1/related", params={"q": "caraga.dotr.gov.ph", "links": "false"}).json()
    assert len(on["links"]) == 1 and off["links"] == [] and off["darkweb"] is False and off["parent"] == "dotr.gov.ph"



def test_every_headline_says_whether_it_mentions_the_search(team: Api):
    team.ctx.news_searcher = lambda indicator: NewsResult("ok", searched="the text", items=[
        NewsItem("k1", "Philippine SEC data breach exposes filings", "Rappler", dt.datetime(2026, 11, 12, tzinfo=UTC), "https://n/1"),
        NewsItem("k2", "SEC Transfers Green Equity Label Accreditation to PSE", "Daily Tribune", dt.datetime(2026, 11, 12, tzinfo=UTC), "https://n/2")])
    items = post(team, "ana", "Philippine SEC Databreach").json()["items"]
    assert {i["key"]: i["match"] for i in items} == {"k1": "exact", "k2": "none"}
    domain = post(team, "ana", "caraga.dotr.gov.ph").json()["items"]            # a domain is searched as its organisation: not judged
    assert {i["match"] for i in domain} == {"listed"}
