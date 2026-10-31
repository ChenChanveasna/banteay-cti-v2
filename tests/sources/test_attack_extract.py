"""The ATT&CK extract: STIX bundle -> extract (build step) and extract -> records (seed step).

No database. The shipped file is checked against the numbers measured on the official v19.2
bundle (sha256 dc1639ca...), which also matched the previous build's extract object for object and
edge for edge; the one difference (three revoked ids the previous build mapped to ids that are
themselves revoked) is pinned below.
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.config import settings as app_settings
from banteay.pipeline.attack import AttackFileError, load_attack_file
from banteay.sources.attack import extract_bundle, parse_catalogue

pytestmark = [pytest.mark.unit]


def ref(ext: str) -> list[dict]:
    return [{"source_name": "mitre-attack", "external_id": ext, "url": f"https://attack.mitre.org/x/{ext}"}]


def bundle(*objects: dict) -> dict:
    return {"type": "bundle", "objects": [{"type": "x-mitre-collection", "id": "x-mitre-collection--1",
                                           "x_mitre_version": "99.1"}, *objects]}


TACTIC = {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Execution", "x_mitre_shortname": "execution",
          "external_references": ref("TA0002")}
TECH = {"type": "attack-pattern", "id": "attack-pattern--1", "name": "Command and Scripting Interpreter",
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"},
                              {"kill_chain_name": "other", "phase_name": "ignored"}],
        "x_mitre_platforms": ["Windows"], "external_references": ref("T1059")}
SUB = {"type": "attack-pattern", "id": "attack-pattern--2", "name": "PowerShell", "x_mitre_is_subtechnique": True,
       "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
       "external_references": ref("T1059.001")}
GROUP = {"type": "intrusion-set", "id": "intrusion-set--1", "name": "APT29", "aliases": ["APT29", "Cozy Bear"],
         "external_references": ref("G0016")}
TOOL = {"type": "tool", "id": "tool--1", "name": "Mimikatz", "x_mitre_aliases": ["Mimikatz"],
        "external_references": ref("S0002")}


def rel(i: int, kind: str, src: str, dst: str, **extra) -> dict:
    return {"type": "relationship", "id": f"relationship--{i}", "relationship_type": kind,
            "source_ref": src, "target_ref": dst, **extra}


# ======================================================== STIX -> extract
def test_only_current_objects_and_their_uses_are_kept():
    revoked = {"type": "attack-pattern", "id": "attack-pattern--9", "name": "Old", "revoked": True,
               "external_references": ref("T1000")}
    deprecated = {"type": "attack-pattern", "id": "attack-pattern--8", "name": "Gone", "x_mitre_deprecated": True,
                  "external_references": ref("T1001")}
    campaign = {"type": "campaign", "id": "campaign--1", "name": "C1", "external_references": ref("C0001")}
    out = extract_bundle(bundle(TACTIC, TECH, SUB, GROUP, TOOL, revoked, deprecated, campaign,
                                rel(1, "uses", "intrusion-set--1", "attack-pattern--2"),
                                rel(2, "uses", "intrusion-set--1", "tool--1"),
                                rel(3, "uses", "tool--1", "attack-pattern--1"),
                                rel(4, "uses", "intrusion-set--1", "attack-pattern--9"),       # to a revoked one
                                rel(5, "uses", "campaign--1", "attack-pattern--1"),            # from a campaign
                                rel(6, "uses", "intrusion-set--1", "attack-pattern--1", revoked=True)))
    assert out["attack_version"] == "99.1"
    assert [t["external_id"] for t in out["techniques"]] == ["T1059", "T1059.001"]
    assert out["techniques"][0]["tactics"] == ["execution"], "other kill chains are not ATT&CK tactics"
    assert out["techniques"][1]["parent"] == "T1059"
    assert out["uses"] == [{"source": "G0016", "target": "S0002", "kind": "software"},
                           {"source": "G0016", "target": "T1059.001", "kind": "technique"},
                           {"source": "S0002", "target": "T1059", "kind": "technique"}]


def test_deprecated_objects_are_listed_by_name_without_edges():
    """T1064 Scripting is deprecated with no replacement, yet VirusTotal's sandboxes still cite it."""
    scripting = {"type": "attack-pattern", "id": "attack-pattern--8", "name": "Scripting", "x_mitre_deprecated": True,
                 "description": "**This technique has been deprecated.**", "external_references": ref("T1064")}
    mitigation = {"type": "course-of-action", "id": "course-of-action--1", "name": "Scripting Mitigation",
                  "x_mitre_deprecated": True, "external_references": ref("T1064")}      # reuses the technique id
    old_group = {"type": "intrusion-set", "id": "intrusion-set--7", "name": "Night Dragon", "x_mitre_deprecated": True,
                 "external_references": ref("G0014")}
    both = {"type": "attack-pattern", "id": "attack-pattern--9", "name": "Old", "x_mitre_deprecated": True,
            "revoked": True, "external_references": ref("T1000")}
    out = extract_bundle(bundle(TECH, GROUP, scripting, mitigation, old_group, both,
                                rel(1, "uses", "intrusion-set--1", "attack-pattern--8")))
    assert [(d["kind"], d["external_id"], d["name"]) for d in out["deprecated"]] == [
        ("group", "G0014", "Night Dragon"), ("technique", "T1064", "Scripting")]
    assert out["uses"] == [], "no edge to a deprecated object"
    assert [t["external_id"] for t in out["techniques"]] == ["T1059"]
    catalogue = parse_catalogue(out)
    assert [o.external_id for o in catalogue.deprecated] == ["G0014", "T1064"]
    assert "T1064" not in {o.external_id for o in catalogue.objects}


def test_revocation_chains_are_followed_to_a_current_object_and_loops_are_dropped():
    """T1073 -> T1574.002 -> T1574.001 in the real bundle: the previous build stopped one step
    early and mapped T1073 to a revoked id."""
    def tech(i, ext, **kw):
        return {"type": "attack-pattern", "id": f"attack-pattern--{i}", "name": ext, "external_references": ref(ext), **kw}
    out = extract_bundle(bundle(
        tech(1, "T1073", revoked=True), tech(2, "T1574.002", revoked=True), tech(3, "T1574.001"),
        tech(4, "T1111", revoked=True), tech(5, "T2222", revoked=True),
        rel(1, "revoked-by", "attack-pattern--1", "attack-pattern--2"),
        rel(2, "revoked-by", "attack-pattern--2", "attack-pattern--3"),
        rel(3, "revoked-by", "attack-pattern--4", "attack-pattern--5"),
        rel(4, "revoked-by", "attack-pattern--5", "attack-pattern--4")))
    assert out["revoked_map"] == {"T1073": "T1574.001", "T1574.002": "T1574.001"}


# ======================================================== the shipped extract
@pytest.fixture(scope="module")
def shipped():
    return load_attack_file()


def test_the_shipped_extract_has_what_the_official_19_2_bundle_has(shipped):
    assert shipped.version == "19.2" and shipped.skipped == {}
    counts = {k: len(shipped.of_kind(k)) for k in ("tactic", "technique", "group", "software")}
    assert counts == {"tactic": 15, "technique": 697, "group": 176, "software": 825}
    assert len(shipped.uses) == 17139 and len(shipped.revoked_map) == 157
    raw = json.loads(gzip.decompress(Path(app_settings.attack_file).read_bytes()))
    assert raw["source"]["sha256"] == "dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4"


def test_facts_that_are_easy_to_get_wrong_about_19_2(shipped):
    by = {o.external_id: o for o in shipped.objects}
    assert len(shipped.of_kind("tactic")) == 15, "Defense Evasion was split in two; the count is 15, not 14"
    assert by["TA0005"].name == "Stealth" and by["TA0112"].name == "Defense Impairment"
    assert shipped.revoked_map["T1562"] == "T1685"
    assert by["T1059.001"].attributes["parent"] == "T1059"
    assert {"Cozy Bear", "CozyDuke"} <= set(by["G0016"].aliases) and "APT29" not in by["G0016"].aliases
    assert by["S0002"].attributes["software_kind"] == "tool" and by["S0575"].attributes["software_kind"] == "malware"
    # the previous build mapped these to ids that are themselves revoked
    assert (shipped.revoked_map["T1073"], shipped.revoked_map["T1150"], shipped.revoked_map["T1162"]) == (
        "T1574.001", "T1647", "T1647")
    assert all(new in by for new in shipped.revoked_map.values())
    dep = {o.external_id: o for o in shipped.deprecated}
    assert len(dep) == 22 and dep["T1064"].name == "Scripting" and dep["G0014"].kind == "group"
    assert "use [Command and Scripting Interpreter]" in dep["T1064"].description
    assert not set(dep) & (set(by) | set(shipped.revoked_map))


@pytest.mark.parametrize("content, needle", [
    (b"", "cannot read"), (b"\x1f\x8b not really gzip", "cannot read"), (b"{not json", "cannot read"),
    (b'{"techniques": []}', "no usable"), (b"[1, 2, 3]", "no usable"),
])
def test_a_broken_extract_is_refused_with_the_reason(tmp_path, content, needle):
    path = tmp_path / "attack.json"
    path.write_bytes(content)
    with pytest.raises(AttackFileError, match=needle):
        load_attack_file(path)
    with pytest.raises(AttackFileError, match="cannot read"):
        load_attack_file(tmp_path / "missing.json.gz")


# ======================================================== extract -> records: hostile input
def test_malformed_entries_are_skipped_and_counted_not_raised():
    catalogue = parse_catalogue({
        "attack_version": "1.0",
        "tactics": [{"external_id": "TA0002", "name": "Execution", "shortname": "execution"},
                    {"external_id": "TA0003", "name": "Bad", "shortname": "Not A Shortname!"}],
        "techniques": [{"external_id": "T1059", "name": "CSI", "tactics": ["execution", "BAD TACTIC"]},
                       {"external_id": "T1059", "name": "duplicate"},
                       {"external_id": "G0016", "name": "a group id in the technique list"},
                       {"external_id": "T1059.002", "name": "parent field lies", "is_subtechnique": True, "parent": "T1999"},
                       {"external_id": "T1999.001", "name": "orphan", "is_subtechnique": True},
                       {"external_id": "T1059.003", "name": "", "is_subtechnique": True},
                       "not an object", None],
        "groups": [{"external_id": "g0016", "name": "APT29", "aliases": ["APT29", "Cozy Bear", 7, ""]}],
        "uses": [{"source": "G0016", "target": "T1059"}, {"source": "T1059", "target": "G0016"},
                 {"source": "G0016", "target": "T9999"}, "junk"],
        "revoked_map": {"T1562": "T1059", "T1059": "T1059", "T1000": "T9999", "G0118": "T1059", 5: 6},
    })
    by = {o.external_id: o for o in catalogue.objects}
    assert set(by) == {"TA0002", "T1059", "T1059.002", "T1999.001", "G0016"}
    assert by["G0016"].aliases == ("Cozy Bear",) and by["T1059"].attributes["tactics"] == ["execution"]
    assert by["T1059.002"].attributes["parent"] == "T1059", "the id decides the parent, not a supplied field"
    assert by["T1999.001"].attributes["parent"] is None and by["T1999.001"].attributes["parent_missing"] == "T1999"
    assert catalogue.uses == [("G0016", "T1059")]
    assert catalogue.revoked_map == {"T1562": "T1059"}, "a revoked id maps only to a current object of its own kind"
    assert sum(catalogue.skipped.values()) >= 10


JSONISH = st.recursive(st.none() | st.booleans() | st.integers() | st.text(max_size=20),
                       lambda inner: st.lists(inner, max_size=5) | st.dictionaries(st.text(max_size=12), inner, max_size=5),
                       max_leaves=30)
KEYS = st.sampled_from(["tactics", "techniques", "groups", "software", "uses", "revoked_map", "attack_version",
                        "deprecated"])


@pytest.mark.fuzz
@settings(max_examples=400, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(st.one_of(JSONISH, st.dictionaries(KEYS, JSONISH, max_size=7),
                 st.dictionaries(KEYS, st.lists(st.dictionaries(
                     st.sampled_from(["external_id", "name", "aliases", "parent", "is_subtechnique", "source",
                                      "target", "shortname", "tactics", "kind", "url", "description"]),
                     st.one_of(st.text(max_size=15), st.sampled_from(["T1059", "T1059.001", "G0016", "S0002", "TA0002",
                                                                      "execution", "https://x"]),
                               st.lists(st.text(max_size=8), max_size=3), st.booleans(), st.none())),
                     max_size=6), max_size=6)))
def test_parsing_any_input_never_raises_and_every_record_is_consistent(data):
    catalogue = parse_catalogue(data)
    ids = {o.external_id for o in catalogue.objects}
    assert len(ids) == len(catalogue.objects)
    assert all(s in ids and t in ids and s != t for s, t in catalogue.uses)
    assert all(new in ids and old not in ids for old, new in catalogue.revoked_map.items())
    assert all(o.name and len(o.description) <= 8000 for o in catalogue.objects)
    dep = [o.external_id for o in catalogue.deprecated]
    assert len(dep) == len(set(dep)) and not set(dep) & (ids | set(catalogue.revoked_map))
    for o in catalogue.objects:
        parent = o.attributes.get("parent")
        assert parent is None or (parent in ids and o.external_id.startswith(parent + "."))


@pytest.mark.parametrize("name, key", [
    ("APT28", "apt28"), ("apt-28", "apt28"), ("APT 28", "apt28"), ("Lazarus Group", "lazarusgroup"),
    ("Trojan:Win32/Gh0stRAT!MTB", "gh0strat"), ("Backdoor:MSIL/Remcos.A", "remcos"), ("HackTool:Win32/Mimikatz", "mimikatz"),
    ("Trojan:Win32/GhostRAT", "ghostrat"), ("gh0st RAT", "gh0strat"),     # deliberately different
    ("Emotet.A", "emoteta"),               # no vendor prefix: nothing is stripped
    ("BR", ""), ("Rex", ""), ("", ""), ("  ", ""), ("ÄPT", ""),          # too short / nothing left
])
def test_the_name_match_key_is_strict(name, key):
    from banteay.indicators import name_match_key

    assert name_match_key(name) == key
