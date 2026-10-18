"""Live checks against the real ThreatFox, URLhaus and MalwareBazaar APIs. Opt-in: `pytest -m network`.
Needs `ABUSECH_API_KEY`; never runs in CI. Uses values that stay listed (gitlab.com's URLhaus page, a
RustyStealer sample in MalwareBazaar) or that are never listed (facaai3.com), so the checks do not rot daily."""

from __future__ import annotations

import pytest

from banteay.config import secret
from banteay.indicators import detect
from banteay.sources import MalwareBazaarAdapter, ThreatFoxAdapter, URLhausAdapter

pytestmark = pytest.mark.network
KEY = secret("ABUSECH_API_KEY")
needs_key = pytest.mark.skipif(not KEY, reason="ABUSECH_API_KEY is not set")
RUSTY = "83da0e8a179cf390198e2576f2c2a0046367e8f5b5bfa02835ba9cdaca50be97"


@needs_key
def test_live_threatfox_answers_and_silence_is_not_found():
    o = ThreatFoxAdapter().fetch(detect("facaai3.com"), api_key=KEY)
    assert o.status in ("ok", "not_found"), o.summary


@needs_key
def test_live_urlhaus_host_page_of_a_shared_platform_has_no_verdict():
    o = URLhausAdapter().fetch(detect("gitlab.com"), api_key=KEY)
    assert o.status == "ok" and o.verdict == "unknown" and o.evidence["url_count"] > 0, o.summary


@needs_key
def test_live_malwarebazaar_knows_a_sample():
    o = MalwareBazaarAdapter().fetch(detect(RUSTY), api_key=KEY)
    assert o.status == "ok" and o.facts["malware_families"] == ["RustyStealer"], o.summary


@needs_key
@pytest.mark.parametrize("adapter, value", [(ThreatFoxAdapter, "facaai3.com"), (URLhausAdapter, "gitlab.com"),
                                            (MalwareBazaarAdapter, RUSTY)])
def test_live_wrong_key_is_a_clean_error(adapter, value):
    o = adapter().fetch(detect(value), api_key="0" * 48)
    assert o.status == "error" and o.http_status == 403 and "unknown_auth_key" in o.summary
