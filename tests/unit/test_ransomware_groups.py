"""Ransomware group naming (ADR 0037): one entity per group however the two trackers spell it.

Every title below is a real one from ransomware.live or RansomLook (dev database, 2026-09-14 to
2026-10-15). On all 1,331 stored titles the parser read every one and the key gave 87 groups.
"""

from __future__ import annotations

import pytest

from banteay.indicators import EntityType, entity_lookup_key, ransomware_group_key
from banteay.pipeline.attack import link_to_attack
from banteay.sources.rss import tracker_title

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("slug, title, group, victim", [
    ("ransomware-live", "🏴‍☠️ Thegentlemen has just published a new victim : Placer AI", "Thegentlemen", "Placer AI"),
    ("ransomware-live", "🏴‍☠️ Krybit has just published a new victim : www.diakonie-apolda.de", "Krybit",
     "www.diakonie-apolda.de"),
    ("ransomware-live", "🏴‍☠️ Shadowbyt3$ has just published a new victim : X", "Shadowbyt3$", "X"),
    ("ransomlook", "MoneyGram By the gentlemen", "the gentlemen", "MoneyGram"),
    ("ransomlook", "SUUNTO.CN(SUUNTO.COM) By clop", "clop", "SUUNTO.CN(SUUNTO.COM)"),
    ("ransomlook", "Step By Step By storm", "storm", "Step By Step"),   # the LAST " By " splits
])
def test_each_trackers_title_gives_group_and_victim(slug, title, group, victim):
    assert tracker_title(slug, title) == (group, victim)


@pytest.mark.parametrize("slug, title", [
    ("cisco-talos", "MoneyGram By the gentlemen"),          # another feed: never read as a posting
    ("ransomlook", "A title with no group"),
    ("ransomlook", " By storm"),                             # no victim
    ("ransomware-live", "Weekly ransomware roundup"),
])
def test_anything_else_is_not_a_posting(slug, title):
    assert tracker_title(slug, title) is None


@pytest.mark.parametrize("spellings", [
    ["Thegentlemen", "the gentlemen", "The Gentlemen"],
    ["Incransom", "inc ransom"],
    ["Arcusmedia", "arcus media"],
    ["Runsomewares", "run some wares"],
    ["Vexy ransomware", "vexy"],                             # a trailing word "ransomware" is dropped
    ["Lockbit5", "lockbit5", "LockBit 5"],
])
def test_one_group_one_key_however_it_is_written(spellings):
    assert len({ransomware_group_key(s) for s in spellings}) == 1


@pytest.mark.parametrize("a, b", [
    ("Lockbit5", "LockBit 3.0"),        # versions are separate groups, linked by a curated edge
    ("N0n", "Non"),                     # digits are part of the name
    ("Booba project", "booba team"),    # probably one group; unproven, so kept apart
    ("Iah6477", "iah647"),
    ("Incransom", "inc"),               # only a whole trailing word "ransomware" is dropped
])
def test_names_that_must_stay_apart(a, b):
    assert ransomware_group_key(a) != ransomware_group_key(b)


def test_the_key_keeps_short_names_and_drops_symbols():
    assert ransomware_group_key("N0n") == "n0n"          # no minimum length, unlike name_match_key
    assert ransomware_group_key("Shadowbyt3$") == "shadowbyt3"
    assert entity_lookup_key("ransomware_group", name="the gentlemen") == "ransomware_group:thegentlemen"
    with pytest.raises(ValueError):
        entity_lookup_key(EntityType.RANSOMWARE_GROUP, name="$$$")


def test_other_named_entities_keep_their_own_rule():
    assert entity_lookup_key("threat_actor", name="The Gentlemen") == "threat_actor:the gentlemen"


def test_a_tracker_group_is_never_linked_to_attack_by_name():
    """ATT&CK S0220 `Chaos` is unrelated malware; the tracker's `Chaos` is a ransomware crew. Only the
    curated map may link a group to ATT&CK, so the name matcher must refuse the type outright."""
    assert link_to_attack(None, 1, EntityType.RANSOMWARE_GROUP.value, "Chaos") is None  # type: ignore[arg-type]
