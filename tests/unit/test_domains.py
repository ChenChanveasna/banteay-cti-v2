"""`registrable_domain` / `parent_domain` (ADR 0052): the organisation behind a host name."""

from __future__ import annotations

import pytest

from banteay.indicators import organisation_label, parent_domain, registrable_domain

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("host,registrable", [
    ("caraga.dotr.gov.ph", "dotr.gov.ph"), ("hris.dotr.gov.ph", "dotr.gov.ph"), ("dotr.gov.ph", "dotr.gov.ph"),
    ("www.example.com", "example.com"), ("a.b.example.co.uk", "example.co.uk"), ("x.com.au", "x.com.au"),
    ("gov.ph", None), ("co.uk", None), ("localhost", None), ("", None), ("com", None),
])
def test_the_registrable_domain(host: str, registrable: str | None):
    assert registrable_domain(host) == registrable


def test_a_parent_exists_only_for_a_sub_domain():
    assert parent_domain("caraga.dotr.gov.ph") == "dotr.gov.ph"
    assert parent_domain("dotr.gov.ph") is None            # already the organisation's own domain
    assert parent_domain("Caraga.DOTR.gov.ph.") == "dotr.gov.ph"
    assert parent_domain("gov.ph") is None


def test_the_organisation_label():
    assert organisation_label("dotr.gov.ph") == "dotr" and organisation_label("example.com") == "example"
