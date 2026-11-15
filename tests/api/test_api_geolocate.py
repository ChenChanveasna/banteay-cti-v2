"""A domain search geolocates the addresses it resolves to (ADR 0057), so the graph shows flags without a search per IP."""

from __future__ import annotations

import dataclasses

import pytest
from api_helpers import Api
from sqlalchemy import text

from banteay.api.routes import intel
from banteay.config import settings

pytestmark = [pytest.mark.db]

DOMAIN, IP = "facaai3.com", "154.23.182.117"


def country_of(api: Api, ip: str = IP) -> str | None:
    return api.db.execute(text("SELECT f.country FROM ip_facts f JOIN nodes n ON n.id = f.node_id WHERE n.lookup_key = :k"),
                          {"k": f"ipv4:{ip}"}).scalar()


def test_the_resolved_address_gets_its_country_from_one_search(api: Api):
    api.user("ana", "analyst")
    body = api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN}).json()
    assert body["status"] == "fetched"
    assert [(g["value"], bool(g["country"])) for g in body["geolocation"]] == [(IP, True)]
    assert country_of(api) is not None
    graph = api.as_("ana").get("/api/v1/graph", params={"q": DOMAIN}).json()["graph"]
    ip_node = next(n for n in graph["nodes"] if n["label"] == IP)
    assert ip_node["country"] == country_of(api)                   # the graph page now has a flag to draw


def test_it_spends_only_the_cheap_sources_on_the_address(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN})
    asked = [str(r.url.host) for r in api.net.requests if IP in str(r.url)]
    assert "www.virustotal.com" not in asked and "otx.alienvault.com" in asked


def test_a_second_search_sends_nothing_new(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN})
    before = len(api.net.requests)
    again = api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN}).json()
    assert len(api.net.requests) == before and again["geolocation"] == []   # nothing left without a country


def test_a_viewer_never_spends_quota_on_it(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN})     # the domain is now stored; the address has a country
    api.db.execute(text("DELETE FROM ip_facts"))                    # as if it had none
    api.user("vic", "viewer")
    before = len(api.net.requests)
    body = api.as_("vic").get("/api/v1/lookup", params={"q": DOMAIN}).json()
    assert len(api.net.requests) == before and body["geolocation"] == []
    assert country_of(api) is None


def test_the_setting_turns_it_off(api: Api, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(intel, "settings", dataclasses.replace(settings, geolocate_resolved_limit=0))
    api.user("ana", "analyst")
    body = api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN}).json()
    assert body["geolocation"] == [] and country_of(api) is None
    assert not [r for r in api.net.requests if IP in str(r.url)]


def test_it_is_audited_because_it_spends_quota(api: Api):
    api.user("root", "admin")
    api.as_("root").get("/api/v1/lookup", params={"q": DOMAIN})
    rows = api.db.execute(text("SELECT detail FROM audit_log WHERE action = 'lookup.geolocate'")).scalars().all()
    assert len(rows) == 1 and rows[0]["ips"] == [IP] and "otx" in rows[0]["sources"]


def test_a_source_that_fails_does_not_break_the_domain_search(api: Api):
    api.user("ana", "analyst")
    api.net.fail["otx.alienvault.com"] = 500
    api.net.fail["www.virustotal.com"] = 500
    body = api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN})
    assert body.status_code == 200 and body.json()["casefile"] is not None


def test_the_automatic_lookup_does_not_stand_in_for_the_persons_own_search_of_the_address(api: Api):
    """The country came from OTX alone. Searching the address afterwards must still ask the other sources."""
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN})
    before = len(api.net.requests)
    body = api.as_("ana").get("/api/v1/lookup", params={"q": IP}).json()
    assert body["status"] == "fetched" and body["plan"]["virustotal"] == "requested"
    assert len(api.net.requests) > before
    assert {o["source"] for o in body["casefile"]["aggregate"]["opinions"]} >= {"virustotal", "otx"}


def test_background_lookups_are_not_counted_as_the_persons_searches(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": DOMAIN})
    jobs = api.db.execute(text("SELECT parameters->>'purpose' FROM jobs WHERE kind = 'lookup' ORDER BY id")).scalars().all()
    assert jobs == [None, "geolocation"]
    assert api.as_("ana").get("/api/v1/dashboard").json()["counts"]["lookups_24h"] == 1
