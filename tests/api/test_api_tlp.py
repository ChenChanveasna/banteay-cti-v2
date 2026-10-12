"""TLP over HTTP (ADR 0031), end to end: the OTX pulses' TLP reaches the case file the lookup page
shows (the TLP chip), and decides whether "Download as STIX" answers or refuses. Every label set is a
fresh database, so each row is what ONE lookup of `facaai3.com` produces from the real recording
with its first pulse relabelled."""

from __future__ import annotations

import pipeline_helpers
import pytest
from api_helpers import Api

pytestmark = [pytest.mark.db]


@pytest.mark.parametrize("first_pulse, chip, export", [
    ("white", "green", 200),        # the other recorded pulses are GREEN: most restricted wins
    ("green", "green", 200),
    ("amber", "amber", 403),
    ("AMBER+STRICT", "amber+strict", 403),
    ("red", "red", 403),
    ("no-such-level", "amber", 403),  # an unknown label fails closed
    (None, "green", 200),
])
def test_the_pulse_tlp_reaches_the_page_and_the_export(api: Api, monkeypatch, first_pulse, chip, export):
    real = pipeline_helpers.golden

    def relabelled(name):
        data = real(name)
        if name == "otx_domain_facaai3.com.json":
            data["pulse_info"]["pulses"][0]["TLP"] = first_pulse
        return data

    monkeypatch.setattr(pipeline_helpers, "golden", relabelled)
    api.user("vic", "viewer")
    api.user("ana", "analyst")
    r = api.as_("ana").get("/api/v1/lookup", params={"q": "facaai3.com"})
    assert r.status_code == 200, r.text
    assert r.json()["casefile"]["indicator"]["tlp"] == chip

    stix = api.as_("vic").get("/api/v1/export/stix", params={"q": "facaai3.com"})
    assert stix.status_code == export, stix.text
    if export == 403:
        assert stix.json()["error"]["code"] == "restricted_tlp"
