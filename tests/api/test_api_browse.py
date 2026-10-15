"""The browse lists over HTTP: reports, CVEs, observables, entities (repository.browse).

The decisions under test: a viewer may browse (it spends nothing); the lists are filled by the real
feed runs and lookups over recorded responses; every list pages the same way and reports the total;
name searches match at the start of a word, not inside one (the v1 "conti" in "elenaconti" bug);
a typed `%` is a literal, not a wildcard; unknown sorts and types are refused; ATT&CK rows carry
MITRE's attribution.
"""

from __future__ import annotations

import pytest
from api_helpers import Api

from banteay.indicators import detect
from banteay.repository import link_report_node, upsert_observable
from banteay.repository.graph import upsert_entity

pytestmark = [pytest.mark.db]


@pytest.fixture
def filled(api: Api) -> Api:
    """KEV + ransomware.live collected, one domain looked up; browsed as a viewer."""
    api.user("root", "admin")
    for feed in ("cisa-kev", "ransomware-live"):
        assert api.as_("root").post(f"/api/v1/feeds/{feed}/run").json()["status"] == "completed"
    api.as_("root").get("/api/v1/lookup", params={"q": "facaai3.com"})
    api.user("vic", "viewer")
    return api


def get(api: Api, url: str, **params) -> dict:
    r = api.as_("vic").get(url, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_reports_are_listed_newest_first_and_searchable_by_word(filled: Api):
    page = get(filled, "/api/v1/reports", limit=5)
    assert page["total"] > 0 and len(page["items"]) <= 5
    dates = [i["published_at"] for i in page["items"] if i["published_at"]]
    assert dates == sorted(dates, reverse=True)
    assert {i["source"] for i in page["items"]} == {"ransomware-live"}

    word = page["items"][0]["title"].split(":")[0].split()[-4]   # a word from a real title
    hits = get(filled, "/api/v1/reports", q=word)
    assert hits["total"] >= 1 and all(word.lower() in i["title"].lower() + i["summary"].lower() for i in hits["items"])
    assert get(filled, "/api/v1/reports", source="no-such-feed")["total"] == 0


def test_a_report_opens_with_the_indicators_it_mentions(filled: Api):
    # the recorded feed page has victim names, not IOCs: link one through the real write path
    report_id = get(filled, "/api/v1/reports", limit=1)["items"][0]["id"]
    node_id, _ = upsert_observable(filled.db, detect("facaai3.com"))
    link_report_node(filled.db, report_id=report_id, node_id=node_id, context="named in the post", confidence=80)

    report = get(filled, f"/api/v1/reports/{report_id}")
    assert [(m["lookup_key"], m["verdict"], m["context"]) for m in report["mentions"] if m["role"] == "mention"] == [
        ("domain:facaai3.com", "malicious", "named in the post")]
    assert [m["lookup_key"].split(":")[0] for m in report["mentions"] if m["role"] == "group"] == ["ransomware_group"]
    assert get(filled, "/api/v1/reports", has_indicators=True)["items"][0]["indicator_count"] == 1
    assert filled.as_("vic").get("/api/v1/reports/99999999").status_code == 404


def test_cves_filter_by_kev_ransomware_and_id_and_sort_by_due_date(filled: Api):
    everything = get(filled, "/api/v1/cves", limit=200)
    assert everything["total"] > 0 and all(i["cve_id"].startswith("CVE-") for i in everything["items"])
    in_kev = get(filled, "/api/v1/cves", kev=True, sort="due", limit=200)
    due = [i["kev_due_date"] for i in in_kev["items"]]
    assert due == sorted(due) and all(i["in_kev"] for i in in_kev["items"])
    ransom = get(filled, "/api/v1/cves", ransomware=True, limit=200)
    assert all(i["ransomware_use"] for i in ransom["items"])
    assert ransom["total"] + get(filled, "/api/v1/cves", ransomware=False)["total"] == everything["total"]
    one = everything["items"][0]["cve_id"]
    assert [i["cve_id"] for i in get(filled, "/api/v1/cves", q=one)["items"]] == [one]


def test_cves_sort_and_filter_by_epss_after_the_epss_feed_runs(filled: Api):
    assert filled.as_("root").post("/api/v1/feeds/epss/run").json()["status"] == "completed"
    ranked = get(filled, "/api/v1/cves", sort="epss", limit=200)["items"]
    scores = [i["epss"] for i in ranked if i["epss"] is not None]
    assert scores and scores == sorted(scores, reverse=True) and ranked[0]["cve_id"] == "CVE-2021-44228"
    assert ranked[0]["epss_percentile"] == 1.0 and ranked[0]["epss_date"] == "2026-10-08"
    assert {i["cve_id"] for i in get(filled, "/api/v1/cves", min_epss=0.5)["items"]} == {"CVE-2021-44228"}
    assert filled.as_("vic").get("/api/v1/cves", params={"min_epss": 2}).status_code == 422


def test_observables_filter_by_verdict_and_a_percent_sign_is_literal(filled: Api):
    malicious = get(filled, "/api/v1/observables", verdict="malicious")
    assert "facaai3.com" in {i["value"] for i in malicious["items"]}
    assert get(filled, "/api/v1/observables", q="facaai3")["items"][0]["value"] == "facaai3.com"
    assert get(filled, "/api/v1/observables", q="%")["total"] == 0
    assert get(filled, "/api/v1/observables", type="domain")["total"] >= 1


def test_entity_names_match_at_the_start_of_a_word_not_inside_one(api: Api):
    api.user("vic", "viewer")
    upsert_entity(api.db, ent_type="threat_actor", name="Conti Team")
    upsert_entity(api.db, ent_type="threat_actor", name="Elenaconti Holdings")
    upsert_entity(api.db, ent_type="threat_actor", name="Wizard Spider", aliases=["Conti operators"])
    names = {i["name"] for i in get(api, "/api/v1/entities", q="conti")["items"]}
    assert names == {"Conti Team", "Wizard Spider"}          # an alias counts; a mid-word match does not
    assert get(api, "/api/v1/entities", q="conti", type="malware_family")["total"] == 0


def test_every_list_pages_the_same_way(filled: Api):
    for url in ("/api/v1/reports", "/api/v1/cves", "/api/v1/observables", "/api/v1/entities"):
        total = get(filled, url, limit=1)["total"]
        first, second = get(filled, url, limit=1, offset=0), get(filled, url, limit=1, offset=1)
        if total >= 2:
            assert first["items"] != second["items"]
        past = get(filled, url, limit=1, offset=total + 10)
        assert past["items"] == [] and past["total"] == total


@pytest.mark.parametrize(("url", "params"), [
    ("/api/v1/cves", {"sort": "drop table"}),
    ("/api/v1/observables", {"type": "not_a_type"}),
    ("/api/v1/observables", {"verdict": "evil"}),
    ("/api/v1/entities", {"limit": 5000}),
    ("/api/v1/cves", {"min_cvss": 11}),
])
def test_an_unknown_filter_value_is_refused(api: Api, url, params):
    api.user("vic", "viewer")
    r = api.as_("vic").get(url, params=params)
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_request"


def test_attack_rows_carry_the_mitre_attribution(api: Api):
    api.user("vic", "viewer")
    upsert_entity(api.db, ent_type="attack_group", name="APT29", external_id="G0016")
    page = get(api, "/api/v1/entities", type="attack_group")
    assert "MITRE" in page["attribution"]
    assert "attribution" not in get(api, "/api/v1/entities", type="threat_actor")
