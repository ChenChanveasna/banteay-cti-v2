"""Hostile and random input for the STIX export (ADR 0029), no database.

Values reach the exporter only after `detect()` has made them canonical, so the property is: for
ANY string, the indicator `detect()` makes of it either has no STIX form, or becomes an observable
the OASIS library accepts plus a detection pattern the OASIS pattern grammar accepts - quotes,
backslashes, unicode and all. A crash here would be a 500 on "Download as STIX".
"""

from __future__ import annotations

import pytest
import stix2
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from stix2patterns.validator import run_validator

from banteay.indicators import detect
from banteay.pipeline.stix import _opinion, entity_sdo, observable

pytestmark = [pytest.mark.unit, pytest.mark.fuzz]

shaped = st.one_of(
    st.text(max_size=200),
    st.builds(lambda a, b: f"http://{a}.example.com/{b}", st.from_regex(r"[a-z0-9-]{1,20}", fullmatch=True), st.text(max_size=80)),
    st.builds(lambda a: f"{a}@example.com", st.text(alphabet="abc'\\._-", min_size=1, max_size=20)),
    st.from_regex(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", fullmatch=True),
    st.from_regex(r"(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?", fullmatch=True),
    st.from_regex(r"AS ?\d{1,10}", fullmatch=True),
    st.builds(lambda a: f"HKLM\\Software\\{a}", st.text(max_size=40)),
    st.builds(lambda a: f"{a}.exe", st.text(alphabet=st.characters(codec="utf-8", exclude_characters="\x00/\\"), min_size=1, max_size=40)),
    st.ip_addresses().map(str),
    st.ip_addresses(v=4).map(lambda ip: f"{ip}/{ip.max_prefixlen - 8}"),
    st.ip_addresses(v=6).map(lambda ip: f"{ip}/64"),
    st.from_regex(r"([a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?\.){1,3}(com|org|kh|xn--p1ai|io)", fullmatch=True),
    st.builds(lambda a: f"Global\\{a}", st.text(alphabet="Mtx_'-1", min_size=1, max_size=20)),
)


@settings(max_examples=3000, deadline=None, suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
@given(shaped)
def test_any_canonical_indicator_exports_or_has_no_form(raw):
    ind = detect(raw)
    built = observable(ind.type.value, ind.value)
    if built is None:
        return
    sco, pattern = built
    assert run_validator(pattern, stix_version="2.1") == [], (ind.type, ind.value, pattern)
    stix2.Indicator(pattern=pattern, pattern_type="stix", valid_from="2026-01-01T00:00:00Z")
    stix2.parse(sco.serialize(), allow_custom=False)


text_or_none = st.none() | st.text(max_size=300)


@settings(max_examples=1500, deadline=None)
@given(st.sampled_from(["cve", "attack_technique", "attack_group", "threat_actor", "attack_software", "malware_family",
                        "attack_tactic"]),
       text_or_none, text_or_none, st.lists(st.text(max_size=30), max_size=5), text_or_none,
       st.none() | st.sampled_from(["https://attack.mitre.org/x", "https://nvd.nist.gov/y"]), st.booleans())
def test_any_named_thing_becomes_a_valid_object_or_none(ent_type, name, description, aliases, external_id, url, demo):
    row = {"ent_type": ent_type, "name": name, "description": description, "aliases": aliases, "external_id": external_id,
           "external_url": url, "is_synthetic": demo, "lookup_key": f"{ent_type}:{name}", "attributes": {}}
    sdo = entity_sdo(row, created_by="identity--5ea6d648-2122-4f60-ae09-9a6b00f2c4e4", markings=[stix2.TLP_WHITE.id])
    if sdo is not None:
        stix2.parse(sdo.serialize(), allow_custom=False)


@pytest.mark.parametrize("analyst, ours, expected", [
    ("malicious", "malicious", "strongly-agree"), ("benign", "malicious", "strongly-disagree"),
    ("suspicious", "malicious", "agree"), ("malicious", "benign", "strongly-disagree"),
    ("benign", "unknown", "neutral"), ("benign", "benign", "strongly-agree"),
])
def test_the_opinion_scale(analyst, ours, expected):
    assert _opinion(analyst, ours) == expected
