"""Live checks against the real OTX API. Opt-in: `pytest -m network`. OTX needs no key for
these lookups, so the first test runs with none - which is the point."""

from __future__ import annotations

import pytest

from banteay.config import secret
from banteay.indicators import detect
from banteay.sources import OTXAdapter

pytestmark = pytest.mark.network


def test_live_lookup_works_with_no_key_at_all():
    o = OTXAdapter().fetch(detect("facaai3.com"))
    assert o.status == "ok", o.summary
    assert o.is_live and o.http_status == 200 and o.evidence["pulse_count"] >= 1
    assert o.evidence["pulses"], "pulses are the whole point"


def test_live_a_wrong_key_changes_nothing():
    """The measured fact the adapter is built on: a wrong key gets the same answer."""
    keyless, wrong = OTXAdapter().fetch(detect("8.8.8.8")), OTXAdapter().fetch(detect("8.8.8.8"), api_key="0" * 64)
    assert keyless.status == wrong.status == "ok"
    assert keyless.verdict == wrong.verdict == "benign"


@pytest.mark.skipif(not secret("OTX_API_KEY"), reason="OTX_API_KEY is not set")
def test_live_with_the_real_key():
    assert OTXAdapter().fetch(detect("8.8.8.8"), api_key=secret("OTX_API_KEY")).status == "ok"


def test_live_unknown_hash_is_200_with_no_pulses_not_a_404():
    o = OTXAdapter().fetch(detect("891ad66ebd28bae531499b9d90f150f23bc96b82b326f67582d463652316fec6"))
    assert o.status == "ok" and o.verdict == "unknown" and o.evidence["pulse_count"] == 0


def test_live_passive_dns_needs_a_key_and_is_not_even_sent_without_one():
    page = OTXAdapter().fetch_relations(detect("facaai3.com"), "passive_dns")
    assert page.status == "no_key" and not page.is_live


@pytest.mark.skipif(not secret("OTX_API_KEY"), reason="OTX_API_KEY is not set")
def test_live_passive_dns_with_a_key_is_ok_or_a_clean_timeout():
    """OTX's slowest section: it timed out at 40 s twice even with a valid key. Either
    outcome is acceptable; an exception or a malformed page is not."""
    page = OTXAdapter().fetch_relations(detect("facaai3.com"), "passive_dns", api_key=secret("OTX_API_KEY"))
    assert page.status in ("ok", "error", "rate_limited"), page.summary
    if page.status == "ok":
        assert page.relations and page.total
    else:
        assert page.is_live and page.latency_ms is not None


def test_live_url_list_works_anonymously():
    page = OTXAdapter().fetch_relations(detect("facaai3.com"), "url_list")
    assert page.status == "ok" and page.relations and page.total
