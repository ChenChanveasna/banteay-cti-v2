"""Lookup, graph, expand and batches over HTTP, against recorded responses.

The decisions under test: an analyst's lookup of something new queries the sources and the second
is served from the database with no request; a viewer only ever sees what is stored and never spends
quota; a Refresh inside the cooldown is 429 with Retry-After *and* the existing case file; what a
query found is a `status` in a 200 body, not an HTTP error; nothing an API key is ever returned; and
batches are accepted at once (202), looked up in the background and exported safely as CSV.
"""

from __future__ import annotations

import csv
import io

import pytest
from api_helpers import Api
from sqlalchemy import select

from banteay.config import settings
from banteay.db.models import AuditLog
from banteay.indicators import detect, domain_reading
from banteay.repository import upsert_observable

pytestmark = [pytest.mark.db]


def actions(api: Api) -> list[str]:
    return [a for (a,) in api.db.execute(select(AuditLog.action).order_by(AuditLog.id))]


def test_an_analyst_lookup_queries_the_sources_once_then_serves_from_the_database(api: Api):
    api.user("ana", "analyst")
    first = api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    assert first.status_code == 200
    body = first.json()
    assert body["status"] == "fetched" and body["casefile"]["aggregate"]["verdict"] == "malicious"
    sent = len(api.net.requests)
    assert sent > 0 and "lookup.fetch" in actions(api)

    again = api.as_("ana").get("/api/v1/lookup", params={"q": "  FACAAI3.com "})
    assert again.json()["status"] == "served"
    assert len(api.net.requests) == sent          # no request the second time
    assert actions(api).count("lookup.fetch") == 1  # serving from the database spends nothing: not audited


def test_a_viewer_sees_what_is_stored_and_never_spends_quota(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    refused = api.as_("vic").get("/api/v1/lookup", params={"q": "facaai3.com"})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "fetch_not_allowed"
    assert not api.net.requests

    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    sent = len(api.net.requests)
    served = api.as_("vic").get("/api/v1/lookup", params={"q": "facaai3.com"})
    assert served.status_code == 200 and served.json()["status"] == "served"
    assert len(api.net.requests) == sent
    assert api.as_("vic").get("/api/v1/lookup", params={"q": "facaai3.com", "refresh": "true"}).status_code == 403


def test_a_viewer_cannot_spend_quota_through_a_name_that_is_also_a_file_name(api: Api):
    # `paste.sh` alone reads as a file name, which no source is asked about; the lookup takes the stored
    # domain reading, which would be fetched, so the viewer's check must look at that reading too
    upsert_observable(api.db, domain_reading(detect("paste.sh")), provenance="open-feed")
    api.user("vic", "viewer")
    refused = api.as_("vic").get("/api/v1/lookup", params={"q": "paste.sh"})
    assert refused.status_code == 403 and refused.json()["error"]["code"] == "fetch_not_allowed"
    assert not api.net.requests


def test_a_viewer_can_search_names_and_read_private_addresses_without_a_source(api: Api):
    api.user("vic", "viewer")
    assert api.as_("vic").get("/api/v1/lookup", params={"q": "some actor name"}).json()["status"] == "keyword"
    private = api.as_("vic").get("/api/v1/lookup", params={"q": "10.0.0.5"})
    assert private.status_code == 200    # nothing would be sent (ADR 0004), so a viewer may ask
    assert not api.net.requests


def test_a_refresh_inside_the_cooldown_is_429_with_the_existing_answer(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com", "refresh": "true"})
    sent = len(api.net.requests)
    api.clock.advance(10)
    r = api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com", "refresh": "true"})
    assert r.status_code == 429
    assert 1 <= int(r.headers["Retry-After"]) <= settings.refresh_cooldown_seconds
    assert r.json()["status"] == "cooldown" and r.json()["casefile"]["aggregate"]["verdict"] == "malicious"
    assert len(api.net.requests) == sent

    api.clock.advance(settings.refresh_cooldown_seconds)
    assert api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com", "refresh": "true"}).json()["status"] == "fetched"
    assert actions(api).count("lookup.refresh") == 2


@pytest.mark.parametrize(("q", "code"), [("", "empty_query"), ("   ", "empty_query"), ("a\x00b", "invalid_request"),
                                         ("x" * 5000, "invalid_request")])
def test_an_empty_or_hostile_query_is_refused_before_anything_runs(api: Api, q, code):
    api.user("ana", "analyst")
    r = api.as_("ana").get("/api/v1/lookup", params={"q": q})
    assert r.status_code == 422 and r.json()["error"]["code"] == code
    assert not api.net.requests


def test_what_a_query_found_is_a_status_not_an_http_error(api: Api):
    api.user("ana", "analyst")
    r = api.as_("ana").get("/api/v1/lookup", params={"q": "T1059.999"})
    assert r.status_code == 200 and r.json()["status"] == "not_found"
    g = api.as_("ana").get("/api/v1/graph", params={"q": "never-looked-up.example"})
    assert g.status_code == 200 and g.json()["status"] == "not_found"


def test_the_graph_is_drawn_from_the_database_and_offers_the_expand_menu(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    sent = len(api.net.requests)
    g = api.as_("ana").get("/api/v1/graph", params={"q": "facaai3.com", "depth": 1}).json()
    assert g["status"] == "ok"
    labels = {n["label"] for n in g["graph"]["nodes"]}
    assert {"facaai3.com", "154.23.182.117"} <= labels
    assert any(m["group"] == "resolutions" for m in g["expansions"])
    assert len(api.net.requests) == sent        # drawing the graph never calls a source
    bad = api.as_("ana").get("/api/v1/graph", params={"q": "facaai3.com", "depth": 9})
    assert bad.status_code == 422


def test_expanding_a_group_spends_one_request_and_is_audited(api: Api):
    api.user("ana", "analyst")
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    sent = len(api.net.requests)
    r = api.as_("ana").post("/api/v1/expand", json={"q": "facaai3.com", "source": "virustotal",
                                                     "group": "communicating_files"})
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["returned"] > 0 and body["total"] >= body["returned"]
    assert len(api.net.requests) == sent + 1
    assert "graph.expand" in actions(api)


def test_the_sources_list_says_whether_a_key_is_set_but_never_shows_it(api: Api):
    api.user("vic", "viewer")
    r = api.as_("vic").get("/api/v1/sources")
    by_slug = {s["slug"]: s for s in r.json()["sources"]}
    assert by_slug["virustotal"]["key_configured"] is True and by_slug["virustotal"]["grade"] == "A"
    assert "k-vt" not in r.text and "k-abuse" not in r.text and "k-otx" not in r.text


def test_a_batch_is_accepted_at_once_looked_up_and_reported(api: Api):
    api.user("ana", "analyst")
    r = api.as_("ana").post("/api/v1/batches", json={"text": "facaai3.com\n8.8.8.8\nfacaai3.com\n# note\n",
                                                     "label": "triage"})
    assert r.status_code == 202
    created = r.json()
    assert created["total"] == 3 and created["duplicates"] == 1
    report = api.as_("ana").get(f"/api/v1/batches/{created['id']}").json()
    assert report["job"]["status"] in ("completed", "completed_with_errors")
    assert [row["status"] for row in report["rows"]] == ["fetched", "fetched", "duplicate"]
    assert any(b["id"] == created["id"] for b in api.as_("ana").get("/api/v1/batches").json()["batches"])
    again = api.as_("ana").post(f"/api/v1/batches/{created['id']}/resume")
    assert again.status_code == 409 and again.json()["error"]["code"] == "batch_finished"


def test_the_batch_csv_neutralises_spreadsheet_formulas(api: Api):
    api.user("ana", "analyst")
    job = api.as_("ana").post("/api/v1/batches", json={"text": "=HYPERLINK(\"http://evil\")\n@SUM(1)\n8.8.8.8"}).json()
    r = api.as_("ana").get(f"/api/v1/batches/{job['id']}", params={"format": "csv"})
    assert r.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(r.text)))
    raw = [row["raw_input"] for row in rows]
    assert raw[0].startswith("'=") and raw[1].startswith("'@") and raw[2] == "8.8.8.8"


def test_an_unknown_or_non_batch_job_is_404(api: Api):
    api.user("ana", "analyst")
    lookup_job = api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"}).json()["job_id"]
    assert lookup_job is not None
    for job_id in (lookup_job, 999_999):
        r = api.as_("ana").get(f"/api/v1/batches/{job_id}")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_a_lookup_that_sends_nothing_is_not_audited_as_a_source_query(api: Api):
    api.user("vic", "viewer")
    api.as_("vic").get("/api/v1/lookup", params={"q": "10.0.0.5"})
    assert not api.net.requests
    assert "lookup.fetch" not in actions(api)


# ================================================================ /analysis (ADR 0019)
def test_the_assessment_is_read_from_the_database_by_any_role_and_spends_nothing(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    assert api.as_("vic").get("/api/v1/analysis", params={"q": "facaai3.com"}).status_code == 404
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    sent = len(api.net.requests)

    r = api.as_("vic").get("/api/v1/analysis", params={"q": "facaai3.com"})
    assert r.status_code == 200 and len(api.net.requests) == sent, "an assessment never queries a source"
    body = r.json()
    assert body["subject"] == "domain:facaai3.com" and body["verdict"] == "malicious" and body["engine"] == "rules"
    assert body["summary"].startswith("Domain facaai3.com is assessed as MALICIOUS")
    assert {f["kind"] for f in body["findings"]} <= {"fact", "judgment", "caveat"}
    assert all(f["evidence"] for f in body["findings"] if f["kind"] == "fact"), "a fact always names its source"
    assert body["recommendations"][0]["action"].startswith("Block the domain")
    same = api.as_("vic").get("/api/v1/analysis", params={"q": "domain:facaai3.com"})
    assert same.status_code == 200 and same.json()["findings"] == body["findings"], "the lookup key works too"


def test_the_assessment_refuses_names_and_anonymous_callers(api: Api):
    api.user("vic", "viewer")
    r = api.as_("vic").get("/api/v1/analysis", params={"q": "some actor name"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "unsupported_query"
    assert api.client.get("/api/v1/analysis", params={"q": "facaai3.com"}).status_code == 401


# ================================================================ source control (ADR 0020)
def test_only_an_admin_switches_a_source_off_and_lookups_then_skip_it(api: Api):
    api.user("root", "admin")
    api.user("ana", "analyst")
    assert api.as_("ana").patch("/api/v1/sources/virustotal", json={"enabled": False}).status_code == 403
    r = api.as_("root").patch("/api/v1/sources/virustotal", json={"enabled": False})
    assert r.status_code == 200 and r.json() == {"slug": "virustotal", "enabled": False}
    assert api.as_("root").patch("/api/v1/sources/nope", json={"enabled": False}).status_code == 404
    listed = {s["slug"]: s for s in api.as_("ana").get("/api/v1/sources").json()["sources"]}
    assert listed["virustotal"]["enabled"] is False
    api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    assert not [q for q in api.net.requests if "virustotal" in q.url.host]
    assert api.db.scalar(select(AuditLog.detail).where(AuditLog.action == "source.update")) == \
        {"enabled": {"from": True, "to": False}}


def test_a_lookup_can_ask_chosen_sources_only(api: Api):
    api.user("ana", "analyst")
    r = api.as_("ana").get("/api/v1/lookup", params=[("q", "154.23.182.117"), ("sources", "virustotal")])
    assert r.status_code == 200 and r.json()["plan"] == {"virustotal": "requested"}
    assert {q.url.host for q in api.net.requests} == {"www.virustotal.com"}
    bad = api.as_("ana").get("/api/v1/lookup", params=[("q", "facaai3.com"), ("sources", "abuseipdb")])
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "bad_sources"
    assert "None of abuseipdb covers domain" in bad.json()["error"]["message"]


# ================================================================ evidence ageing (ADR 0027)
def test_an_aged_answer_reaches_the_api_with_its_decay_and_refresh_restores_it(api: Api):
    """What the UI reads: `aggregate.decay`, and `age_days`/`decay_factor` on each opinion line."""
    import datetime as dt

    from sqlalchemy import text

    api.user("root", "admin")
    api.user("vic", "viewer")
    fresh = api.as_("root").get("/api/v1/lookup", params={"q": "facaai3.com"}).json()["casefile"]["aggregate"]
    assert fresh["decay"]["applied"] is False and all(o["age_days"] == 0 for o in fresh["opinions"])
    d = dt.timedelta(days=300)
    api.db.execute(text("UPDATE source_observations SET checked_at = checked_at - :d, fetched_at = fetched_at - :d, "
                        "expires_at = expires_at - :d"), {"d": d})
    api.db.execute(text("UPDATE jobs SET started_at = started_at - :d, finished_at = finished_at - :d"), {"d": d})
    old = api.as_("vic").get("/api/v1/lookup", params={"q": "facaai3.com"}).json()
    agg = old["casefile"]["aggregate"]
    assert old["status"] == "served" and (agg["verdict"], agg["score"]) == (fresh["verdict"], fresh["score"])
    # whole days, rounded down: the test clock runs a little behind the wall clock, so 299 or 300
    ages = {agg["decay"].pop("newest_age_days"), agg["decay"].pop("oldest_age_days")} | {o["age_days"] for o in agg["opinions"]}
    assert len(ages) == 1 and ages <= {299, 300}
    assert agg["decay"] == {"applied": True, "kind": "domain", "grace_days": 30, "half_life_days": 90, "floor": 0.1,
                            "confidence_before": fresh["confidence"]}
    assert agg["confidence"] < fresh["confidence"]
    analysis = api.as_("vic").get("/api/v1/analysis", params={"q": "facaai3.com"})
    assert analysis.status_code == 200, "the assessment of aged data passes its own evidence check"
    assert analysis.json()["confidence"] == agg["confidence"]
    assert any(" days old" in f["text"] and "Refresh" in f["text"] for f in analysis.json()["findings"])
    again = api.as_("root").get("/api/v1/lookup", params={"q": "facaai3.com", "refresh": True}).json()
    assert again["status"] == "fetched" and again["casefile"]["aggregate"]["confidence"] == fresh["confidence"]
