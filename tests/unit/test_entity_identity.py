"""Entity identity (layer 0). Found 2026-09-20: `upsert_entity` lowercased its key, so
no CVE or ATT&CK entity was findable by its own indicator (5 of 5 types), and
`ent_type` was free text (one actor -> four node types).
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import (
    CATALOGUE_ENTITY_TYPES,
    EntityType,
    IocType,
    detect,
    entity_lookup_key,
    normalise_entity_name,
    normalise_entity_type,
)

pytestmark = pytest.mark.unit
FUZZ = settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


# ---------------------------------------------------------------- vocabulary
@pytest.mark.parametrize("spelling", [
    "threat_actor", "Threat_Actor", "THREAT_ACTOR", "threat-actor", "  Threat-Actor  ", EntityType.THREAT_ACTOR,
])
def test_every_spelling_of_a_type_is_one_type(spelling):
    assert normalise_entity_type(spelling) is EntityType.THREAT_ACTOR


@pytest.mark.parametrize("bad", ["actor", "threat_actors", "malware", "vulnerability", "", "  ", "cve2", "ip"])
def test_unknown_types_raise_instead_of_becoming_a_new_node_type(bad):
    with pytest.raises(ValueError, match="unknown entity type"):
        normalise_entity_type(bad)


def test_every_entity_type_value_is_snake_case_like_iocs():
    import re
    assert all(re.fullmatch(r"[a-z][a-z0-9]*(_[a-z0-9]+)*", t.value) for t in EntityType)


def test_every_catalogue_type_is_an_ioc_type_layer_0_can_produce():
    """The meta-test: a catalogue entity type with no matching IocType would be unreachable."""
    assert {t.value for t in CATALOGUE_ENTITY_TYPES} <= {t.value for t in IocType}
    for t, sample in [(EntityType.CVE, "CVE-2021-44228"), (EntityType.ATTACK_TECHNIQUE, "T1059.001"),
                      (EntityType.ATTACK_TACTIC, "TA0001"), (EntityType.ATTACK_GROUP, "G0016"),
                      (EntityType.ATTACK_SOFTWARE, "S0154")]:
        assert detect(sample).type.value == t.value


def test_named_types_are_not_catalogue_types():
    assert EntityType.THREAT_ACTOR not in CATALOGUE_ENTITY_TYPES and EntityType.MALWARE_FAMILY not in CATALOGUE_ENTITY_TYPES


# ------------------------------------------------- catalogue: key == the indicator's
@pytest.mark.parametrize("etype, raw", [
    ("cve", "CVE-2021-44228"), ("cve", "cve-2021-44228"), ("attack_technique", "T1059.001"),
    ("attack_technique", "t1059"), ("attack_tactic", "TA0001"), ("attack_group", "G0016"), ("attack_software", "S0154"),
])
def test_a_catalogue_entity_key_is_exactly_the_indicators_key(etype, raw):
    assert entity_lookup_key(etype, name=raw) == detect(raw).lookup_key
    assert entity_lookup_key(etype, name="Some display name", external_id=raw) == detect(raw).lookup_key


def test_the_key_keeps_the_canonical_case_the_old_code_lowercased():
    assert entity_lookup_key("cve", name="Log4Shell", external_id="cve-2021-44228") == "cve:CVE-2021-44228"


@pytest.mark.parametrize("etype, identifier", [
    ("cve", "Log4Shell"), ("cve", "T1059"), ("attack_technique", "CVE-2021-44228"), ("attack_group", "APT29"),
    ("attack_technique", ""),
])
def test_a_catalogue_entity_needs_an_id_of_its_own_kind(etype, identifier):
    with pytest.raises(ValueError):
        entity_lookup_key(etype, name=identifier)


@FUZZ
@given(st.from_regex(r"CVE-(19|20)[0-9]{2}-[0-9]{4,7}", fullmatch=True), st.booleans())
def test_property_any_cve_spelling_gives_the_indicators_key(cve, lower):
    spelled = cve.lower() if lower else cve
    assert entity_lookup_key("cve", name=spelled) == detect(spelled).lookup_key == f"cve:{cve}"


@FUZZ
@given(st.from_regex(r"T[0-9]{4}(\.[0-9]{3})?", fullmatch=True))
def test_property_any_technique_id_gives_the_indicators_key(tid):
    assert entity_lookup_key("attack_technique", name=tid) == detect(tid).lookup_key


# --------------------------------------------------------- named: normalised name
@pytest.mark.parametrize("spelling", ["APT-Q-27", "apt-q-27", "  APT-Q-27  ", "Apt-Q-27", "APT-Q-27\n", "ＡＰＴ-Ｑ-27"])  # noqa: RUF001
def test_one_actor_many_spellings_one_key(spelling):
    assert entity_lookup_key("threat_actor", name=spelling) == "threat_actor:apt-q-27"


def test_internal_whitespace_collapses():
    assert entity_lookup_key("malware_family", name="Trojan:Win32/Ghost   RAT") == entity_lookup_key("malware_family", name="trojan:win32/ghost rat")


def test_different_types_never_share_a_key():
    assert entity_lookup_key("threat_actor", name="Lazarus") != entity_lookup_key("malware_family", name="Lazarus")


@pytest.mark.parametrize("empty", ["", "   ", "\t\n"])
def test_a_named_entity_needs_a_name(empty):
    with pytest.raises(ValueError, match="non-empty name"):
        entity_lookup_key("threat_actor", name=empty)


def test_name_normalisation_is_idempotent():
    for name in ("APT-Q-27", "  Ｌazarus   Group ", "Trojan:Win32/GhostRAT"):  # noqa: RUF001 - full-width on purpose
        once = normalise_entity_name(name)
        assert normalise_entity_name(once) == once


@FUZZ
@given(st.text(max_size=80))
def test_property_normalised_names_are_stable_and_never_raise(name):
    once = normalise_entity_name(name)
    assert normalise_entity_name(once) == once and once == once.strip()
