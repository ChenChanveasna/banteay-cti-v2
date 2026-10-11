"""Source health over HTTP: anyone logged in reads it (it is the job log, summarised), nobody
anonymous; the window is bounded; no API key or its length ever appears."""

from __future__ import annotations

import pytest
from api_helpers import Api

pytestmark = [pytest.mark.db]
URL = "/api/v1/sources/health"


def test_a_viewer_reads_health_after_a_lookup(api: Api):
    api.user("ana", "analyst")
    api.user("vic", "viewer")
    assert api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"}).status_code == 200
    r = api.as_("vic").get(URL, params={"days": 7})
    assert r.status_code == 200, r.text
    rows = {s["slug"]: s for s in r.json()["sources"]}
    assert rows["virustotal"]["status"] == "ok" and rows["virustotal"]["requests"] == 1
    assert rows["virustotal"]["recent"][0]["status"] == "ok" and rows["virustotal"]["timeout_seconds"] > 0
    assert "k-vt" not in r.text and "k-otx" not in r.text, "keys never leave the server"


@pytest.mark.parametrize("days", [0, 91, -1, "x"])
def test_the_window_is_bounded(api: Api, days):
    api.user("vic", "viewer")
    assert api.as_("vic").get(URL, params={"days": days}).status_code == 422


def test_nobody_anonymous(api: Api):
    assert api.as_(None).get(URL).status_code == 401
