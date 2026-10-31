"""Passages for the AI summary (ADR 0044): which names are searched, which reports come back, which piece
of each is kept.

The pure parts (search terms, the window) run without a database; the search itself runs against the test
database, because what it must get right is SQL: TLP, bare tracker titles, the linked-first order and the
'simple' text configuration.
"""

from __future__ import annotations

import datetime as dt

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sqlalchemy.orm import Session

from banteay.pipeline.passages import (
    MAX_TERMS,
    WINDOW_CHARS,
    best_window,
    name_key,
    passages_for,
    plain,
    query_terms,
)
from banteay.repository import upsert_entity
from banteay.repository.reports import link_report_node, upsert_report


def ent(node_id: int, ent_type: str, name: str, aliases: list[str] | None = None, external_id: str | None = None,
        description: str = "") -> dict:
    return {"node_id": node_id, "ent_type": ent_type, "name": name, "aliases": aliases or [],
            "external_id": external_id, "description": description}


def indicator_case(*entities: dict, facts: dict | None = None, reports: list[dict] | None = None) -> dict:
    return {"node_id": 100, "indicator": {"type": "domain", "value": "facaai3.com"}, "entity": None,
            "entities": [{"node_id": e["node_id"], "type": e["ent_type"], "name": e["name"]} for e in entities],
            "facts": facts, "reports": reports or []}


# ================================================================== search terms (no database)
@pytest.mark.unit
def test_an_indicators_terms_are_the_names_attached_to_it_and_its_label_words():
    actor = ent(1, "threat_actor", "APT-Q-27")
    family = ent(2, "malware_family", "Trojan:Win32/GhostRAT")    # OTX's detection-name spelling
    case = indicator_case(actor, family, facts={"threat_label": "trojan.silverfox/gh0st"})
    assert query_terms(case, [family, actor]) == ["APT-Q-27", "GhostRAT", "silverfox", "gh0st"]


@pytest.mark.unit
def test_an_entitys_terms_are_its_own_names_never_what_it_is_linked_to():
    apt28 = ent(1, "attack_group", "APT28", ["Fancy Bear", "Sofacy"], "G0007")
    mimikatz = ent(2, "attack_software", "Mimikatz", external_id="S0002")
    case = {**indicator_case(mimikatz), "node_id": 1, "entity": {"name": "APT28"}}
    assert query_terms(case, [apt28, mimikatz]) == ["G0007", "APT28", "Fancy Bear", "Sofacy"]


@pytest.mark.unit
def test_generic_short_and_repeated_words_are_not_terms():
    names = [ent(i, "attack_software", n) for i, n in enumerate(["Net", "at", "Trojan", "Cobalt Strike", "cobalt strike"])]
    assert query_terms(indicator_case(*names), names) == ["Cobalt Strike"]
    many = [ent(i, "attack_software", f"Tool{i:02d}") for i in range(30)]
    assert len(query_terms(indicator_case(*many), many)) == MAX_TERMS


# ================================================================== the window (no database)
@pytest.mark.unit
def test_the_window_kept_is_the_one_naming_the_most_terms():
    text = "\n".join(["Intro about something else. " * 30, "Filler paragraph. " * 60,
                      "LockBit affiliates used Cobalt Strike here.", "More filler. " * 60])
    window, found = best_window(text, ["LockBit", "Cobalt Strike", "BlackCat"])
    assert "LockBit affiliates" in window and found == ["LockBit", "Cobalt Strike"]
    assert len(window) <= WINDOW_CHARS


@pytest.mark.unit
def test_a_defanged_indicator_is_found_and_no_match_falls_back_to_the_lead():
    text = "Lead paragraph.\n" + "x " * 700 + "\nThe C2 was facaai3[.]com on port 443."
    window, found = best_window(text, ["facaai3.com"])
    assert "facaai3[.]com" in window and found == ["facaai3.com"]    # matched undefanged, shown as written
    assert best_window(text, ["nothing-here"]) == ("Lead paragraph.", [])
    assert best_window("", ["x"]) == ("", [])


@pytest.mark.unit
def test_a_long_paragraph_is_cut_at_a_sentence_end():
    window, _ = best_window("A sentence that goes on. " * 200, [])
    assert window.endswith(".") and len(window) <= WINDOW_CHARS


@pytest.mark.unit
def test_attack_markup_is_removed():
    assert plain("[gh0st RAT](https://attack.mitre.org/software/S0032) is a RAT.(Citation: Nccgroup Gh0st April 2018)") \
        == "gh0st RAT is a RAT."


# ================================================================== the search (test database)
def report(db: Session, n: int, title: str, body: str = "", tlp: str = "clear") -> int:
    rid, _, _ = upsert_report(db, url=f"https://example.org/{n}", title=title, source_id=None, publisher="Talos",
                              published_at=dt.datetime(2026, 10, n, tzinfo=dt.UTC), summary=body[:500], excerpt=body,
                              tlp=tlp)
    return rid


def apt_q_27(db: Session) -> tuple[dict, dict]:
    node, _ = upsert_entity(db, ent_type="threat_actor", name="APT-Q-27")
    actor = ent(node, "threat_actor", "APT-Q-27")
    return actor, indicator_case(actor)


@pytest.mark.db
def test_linked_reports_come_first_then_reports_that_mention_a_name(db: Session):
    _, case = apt_q_27(db)
    linked = report(db, 1, "IOC list", "Indicators: facaai3[.]com and others.")
    mention = report(db, 2, "Silver Fox again", "APT-Q-27 targeted Cambodian ministries with a new loader.")
    report(db, 3, "Unrelated", "Nothing about that actor.")
    case["reports"] = [{"id": linked}]
    got = passages_for(db, case)
    assert [(p["id"], p["report_id"], p["linked"], p["matched"]) for p in got] == [
        (1, linked, True, ["facaai3.com"]), (2, mention, False, ["APT-Q-27"])]


@pytest.mark.db
def test_restricted_and_bare_title_reports_are_never_passages(db: Session):
    _, case = apt_q_27(db)
    amber = report(db, 1, "Shared in confidence", "APT-Q-27 details.", tlp="amber")
    report(db, 2, "APT-Q-27 posted a victim")                        # a tracker item: a title, no text
    case["reports"] = [{"id": amber}]                                 # even when it names the indicator
    assert passages_for(db, case) == []


@pytest.mark.db
def test_names_are_matched_as_words_not_stems(db: Session):
    """'english' matched "Responder" to "respond" and turned "down_new" into "new" (measured, ADR 0044)."""
    node, _ = upsert_entity(db, ent_type="attack_software", name="Responder", external_id="S0174")
    tool = ent(node, "attack_software", "Responder", external_id="S0174")
    report(db, 1, "Incident response", "How teams respond to new ransomware.")
    hit = report(db, 2, "Poisoning", "The actor ran Responder to capture hashes.")
    assert [p["report_id"] for p in passages_for(db, indicator_case(tool))] == [hit]


@pytest.mark.db
def test_reference_text_comes_first_without_markup_and_never_repeats_the_subject(db: Session):
    group, _ = upsert_entity(db, ent_type="attack_group", name="APT28", external_id="G0007", aliases=["Fancy Bear"],
                             description="[APT28](https://attack.mitre.org/groups/G0007) is a group.(Citation: x)")
    tools = [upsert_entity(db, ent_type="attack_software", name=n, external_id=f"S000{i}", description=f"{n} is a tool.")[0]
             for i, n in enumerate(["Mimikatz", "CHOPSTICK", "XAgent"])]
    report(db, 1, "Fancy Bear returns", "Fancy Bear phished ministries again.")
    entities = [ent(t, "attack_software", "x") for t in tools]
    case = {**indicator_case(*entities), "node_id": group, "entity": {"name": "APT28"}}
    got = passages_for(db, case)
    assert [(p["kind"], p["title"]) for p in got] == [("entity", "S0000"), ("entity", "S0001"),
                                                       ("report", "Fancy Bear returns")]   # found by an alias
    assert got[0]["text"] == "Mimikatz is a tool." and got[0]["publisher"] == "MITRE ATT&CK"

    case = indicator_case(ent(group, "attack_group", "APT28"))           # an indicator attributed to APT28
    assert passages_for(db, case)[0]["text"] == "APT28 is a group."


@pytest.mark.db
def test_the_limit_holds_and_nothing_is_searched_without_terms_or_links(db: Session):
    _, case = apt_q_27(db)
    for n in range(1, 10):
        report(db, n, f"Report {n}", "APT-Q-27 again.")
    assert [p["id"] for p in passages_for(db, case, limit=3)] == [1, 2, 3]
    assert passages_for(db, indicator_case()) == []


@pytest.mark.db
def test_a_report_linked_by_the_feed_writer_is_found(db: Session):
    """End to end over the real link table: the case file's `reports` come from `report_nodes`."""
    actor, case = apt_q_27(db)
    rid = report(db, 1, "Campaign", "The loader beaconed to facaai3[.]com.")
    link_report_node(db, report_id=rid, node_id=actor["node_id"])
    case["reports"] = [{"id": rid}]
    assert passages_for(db, case)[0]["linked"] is True


# ================================================================== spelling variants (ADR 0046)
@pytest.mark.unit
@pytest.mark.parametrize(("a", "b", "same"), [
    ("GhostRAT", "gh0st RAT", True),         # OTX vs ATT&CK: the case stage A missed
    ("Cl0p", "Clop", True),
    ("\uff27\uff48\uff4f\uff53\uff54\uff32\uff21\uff34", "ghostrat", True),   # full-width letters (NFKC)
    ("Cobalt-Strike", "cobalt strike", True),
    ("APT28", "APT29", False),               # a digit that is a number stays a digit
    ("LockBit 3.0", "LockBit", False),
    ("Win32", "Wine", False),
    ("GhostRAT", "MagicRAT", False),         # BGE scored this pair 0.81 (measured); a key never confuses them
])
def test_a_name_key_joins_spellings_and_keeps_digits_that_are_numbers(a: str, b: str, same: bool):
    assert (name_key(a) == name_key(b)) is same and name_key(a)


@pytest.mark.unit
def test_a_name_too_short_or_without_letters_has_no_key():
    assert [name_key(n) for n in ["Net", "a.b", "", "---", "_ _ _"]] == ["", "", "", "", ""]


@pytest.mark.fuzz
@settings(max_examples=2000, derandomize=True, deadline=None)
@given(st.text(max_size=300))
def test_name_key_never_raises_is_stable_and_only_letters_and_digits(value: str):
    key = name_key(value)
    assert key == "" or len(key) >= 4
    assert all(ch.isalnum() for ch in key) and name_key(key) == key


def attack(db: Session, ent_type: str, name: str, external_id: str, aliases: list[str] | None = None, *,
           is_synthetic: bool = False) -> int:
    node, _ = upsert_entity(db, ent_type=ent_type, name=name, external_id=external_id, aliases=aliases or [],
                            description=f"[{name}](https://attack.mitre.org/x/{external_id}) is {external_id}.",
                            is_synthetic=is_synthetic)
    return node


def otx(db: Session, ent_type: str, name: str) -> dict:
    node, _ = upsert_entity(db, ent_type=ent_type, name=name)
    return ent(node, ent_type, name)


@pytest.mark.db
def test_a_name_spelled_another_way_adds_the_attack_entry_and_its_names_to_the_search(db: Session):
    gh0st = attack(db, "attack_software", "gh0st RAT", "S0032", ["Mydoor"])
    family = otx(db, "malware_family", "Trojan:Win32/GhostRAT")      # OTX's spelling, not linked to S0032
    hit = report(db, 1, "Silver Fox", "The loader drops gh0st RAT on Cambodian targets.")
    report(db, 2, "Unrelated", "Nothing here.")
    got = passages_for(db, indicator_case(family))
    assert [(p["kind"], p["title"], p["same_name_as"]) for p in got] == [
        ("entity", "S0032", "GhostRAT"), ("report", "Silver Fox", None)]
    assert got[0]["node_id"] == gh0st and got[0]["text"] == "gh0st RAT is S0032."
    assert got[1]["report_id"] == hit and got[1]["matched"] == ["gh0st RAT"]


@pytest.mark.db
def test_a_label_word_matches_a_name_without_its_class_word(db: Session):
    """VirusTotal's `trojan.silverfox/gh0st` gives the word gh0st; ATT&CK says gh0st RAT."""
    attack(db, "attack_software", "gh0st RAT", "S0032")
    got = passages_for(db, indicator_case(facts={"threat_label": "trojan.silverfox/gh0st"}))
    assert [(p["title"], p["same_name_as"]) for p in got] == [("S0032", "gh0st")]


@pytest.mark.db
def test_actor_names_match_groups_and_malware_names_match_software(db: Session):
    attack(db, "attack_group", "Carbanak", "G0008", ["Anunak"])
    attack(db, "attack_software", "Carbanak", "S0030", ["Anunak"])
    assert [p["title"] for p in passages_for(db, indicator_case(otx(db, "threat_actor", "Anunak")))] == ["G0008"]
    assert [p["title"] for p in passages_for(db, indicator_case(otx(db, "malware_family", "Carbanak")))] == ["S0030"]


@pytest.mark.db
def test_a_name_beats_an_alias_and_an_alias_two_entries_share_matches_neither(db: Session):
    attack(db, "attack_group", "Thrip", "G0076")
    attack(db, "attack_group", "Lotus Blossom", "G0030", ["Thrip"])
    attack(db, "attack_group", "Ember Bear", "G1003", ["UAC-0056"])
    attack(db, "attack_group", "Saint Bear", "G1031", ["UAC-0056"])   # ATT&CK itself is ambiguous here
    assert [p["title"] for p in passages_for(db, indicator_case(otx(db, "threat_actor", "Thrip")))] == ["G0076"]
    assert passages_for(db, indicator_case(otx(db, "threat_actor", "UAC 0056"))) == []


@pytest.mark.db
def test_tracker_names_synthetic_entries_and_linked_entries_are_never_spelling_matches(db: Session):
    attack(db, "attack_software", "Chaos", "S0220")
    crew = otx(db, "ransomware_group", "Chaos")                      # ADR 0037: not S0220
    assert passages_for(db, indicator_case(crew)) == []

    attack(db, "attack_software", "Demo RAT", "S9999", is_synthetic=True)
    assert passages_for(db, indicator_case(otx(db, "malware_family", "DemoRAT"))) == []

    gh0st = attack(db, "attack_software", "gh0st RAT", "S0032")       # linked: ordinary reference text
    got = passages_for(db, indicator_case(ent(gh0st, "attack_software", "gh0st RAT"),
                                          otx(db, "malware_family", "GhostRAT")))
    assert [(p["title"], p["same_name_as"]) for p in got] == [("S0032", None)]


@pytest.mark.db
def test_an_entity_page_is_matched_on_its_own_names_only(db: Session):
    """OTX's actor page "Fancy Bear" gets APT28's text; an ATT&CK page never gets another entry's."""
    apt28 = attack(db, "attack_group", "APT28", "G0007", ["Fancy Bear", "Sofacy"])
    attack(db, "attack_software", "CORESHELL", "S0137", ["Sofacy"])
    bear = otx(db, "threat_actor", "Fancy Bear")
    case = {**indicator_case(), "node_id": bear["node_id"], "entity": {"name": "Fancy Bear"}}
    assert [(p["title"], p["same_name_as"]) for p in passages_for(db, case)] == [("G0007", "Fancy Bear")]

    case = {**indicator_case(), "node_id": apt28, "entity": {"name": "APT28"}}
    assert passages_for(db, case) == []                               # Sofacy is APT28's own alias


@pytest.mark.db
@pytest.mark.fuzz
@pytest.mark.parametrize("name", [
    "'; DROP TABLE entities; --", ".*", "(?:a|aa)+$", '"phrase" OR x', "\\" * 50, "x" * 20_000,
    "\u202eTAR ts0hg", "<script>alert(1)</script>", "Trojan:Win32/" + "a1" * 5000])
def test_hostile_names_never_raise_and_never_match_by_accident(db: Session, name: str):
    attack(db, "attack_software", "gh0st RAT", "S0032")
    family = otx(db, "malware_family", name[:5000])
    assert all(p["same_name_as"] is None for p in passages_for(db, indicator_case(family)))
