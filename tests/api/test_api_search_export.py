"""Download of a free-text search over HTTP (ADR 0059): who may, what is audited, what is refused."""

from __future__ import annotations

import json

import pytest
import stix2
from api_helpers import Api
from sqlalchemy import select

from banteay.db.models import AuditLog

pytestmark = [pytest.mark.db]

PAYLOAD = {
    "q": "CADT Databreach",
    "paragraphs": [[{"t": "The open-web search found 1 post that mentions “CADT Databreach” as a whole.", "refs": ["mention:bb22"]}]],
    "coverage": ["News: searched Google News for: cadt databreach."],
    "references": [{"n": 1, "id": "mention:bb22", "kind": "open-web mention", "title": "CADT Allegedly Breached via RCE", "source": "X",
                    "url": "https://x.com/ThreatWire/status/1", "match": "exact"}],
}


@pytest.fixture
def team(api: Api) -> Api:
    api.user("root", "admin")
    api.user("vic", "viewer")
    return api


def post(api: Api, who: str | None, fmt: str, body: dict):
    client = api.as_(who) if who else api.client
    return client.post(f"/api/v1/export/search/{fmt}", json=body)


def test_a_viewer_downloads_the_markdown_and_it_is_audited(team: Api):
    r = post(team, "vic", "markdown", PAYLOAD)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert 'filename="banteay-search-cadt-databreach-' in r.headers["content-disposition"] and r.headers["content-disposition"].endswith('.md"')
    assert "# Search report: CADT Databreach" in r.text and "[1]" in r.text and "CADT Allegedly Breached via RCE" in r.text and "http" not in r.text.replace("hxxp", "")
    row = team.db.scalars(select(AuditLog).where(AuditLog.action == "export.search_markdown")).one()
    assert row.username == "vic" and row.outcome == "ok" and row.target == "CADT Databreach" and row.detail["references"] == 1 and row.detail["ai"] is False


def test_the_stix_download_is_a_valid_bundle_and_audited(team: Api):
    r = post(team, "vic", "stix", PAYLOAD)
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/stix+json")
    bundle = stix2.parse(r.text)
    assert sorted(o["type"] for o in bundle.objects) == ["identity", "marking-definition", "note", "report"]
    assert team.db.scalars(select(AuditLog).where(AuditLog.action == "export.search_stix")).one().outcome == "ok"


def test_an_anonymous_request_is_refused(team: Api):
    assert post(team, None, "markdown", PAYLOAD).status_code == 401


@pytest.mark.parametrize("q", ["10.0.0.1", "internal.corp"])
def test_an_internal_value_is_refused_and_the_refusal_is_audited(team: Api, q: str):
    r = post(team, "vic", "markdown", {**PAYLOAD, "q": q})
    assert r.status_code == 422 and r.json()["error"]["code"] == "internal_value"
    row = team.db.scalars(select(AuditLog).where(AuditLog.action == "export.search_markdown")).one()
    assert row.outcome == "failed" and row.detail["reason"] == "internal_value"


def test_a_stix_download_with_no_references_is_refused_but_markdown_is_not(team: Api):
    empty = {**PAYLOAD, "references": [], "paragraphs": []}
    r = post(team, "vic", "stix", empty)
    assert r.status_code == 422 and r.json()["error"]["code"] == "nothing_to_export"
    assert post(team, "vic", "markdown", empty).status_code == 200


def test_an_oversized_or_malformed_body_is_refused_before_anything_is_built(team: Api):
    too_many = {**PAYLOAD, "references": [{**PAYLOAD["references"][0], "n": i + 1} for i in range(401)]}
    assert post(team, "vic", "markdown", too_many).status_code == 422
    assert post(team, "vic", "markdown", {**PAYLOAD, "q": "x" * 400}).status_code == 422
    assert post(team, "vic", "pdf", PAYLOAD).status_code == 422
    assert json.loads(json.dumps(PAYLOAD))["q"] == "CADT Databreach"
