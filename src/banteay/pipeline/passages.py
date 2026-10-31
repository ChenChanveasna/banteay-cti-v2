"""Passages for the AI summary: short pieces of stored text about what a case file names (ADR 0044).

The case file already holds every exact fact about an indicator (sources, facts, edges, entities). What
it cannot hold is the *prose* around them: what a Talos post says about the actor OTX named, or what a
CISA advisory says about the malware family VirusTotal saw. This module finds that prose, from the
database only, by keyword search (ADR 0044) and by spelling-tolerant name match (ADR 0046; vectors were measured and rejected):

1. **Query terms are names from the case file.** For an indicator: the actors, malware families,
   ransomware groups and ATT&CK software attached to it (with aliases), and the family words of a file's
   threat label (`trojan.silverfox/gh0st` -> silverfox, gh0st). For an entity (APT28, a CVE): its own id,
   name and aliases ("Fancy Bear"), never the names of what it is linked to. Generic words ("trojan",
   "win32") and names under four characters are dropped: they match everything.
2. **Reports**: every report linked to the indicator (`report_nodes`: it names it) comes first, then
   reports whose title, lead or body match a term as a phrase (`intel_reports.search_vector`, migration
   016). Only reports with text, only TLP:CLEAR/GREEN. From each, one window of about 1,200 characters:
   the one naming the most terms (or the indicator itself), else the lead.
3. **Reference text**: the ATT&CK / CVE description of up to two entities the case file names.

Each passage says *why* it was picked: `linked` (the report names this indicator) or `matched` (the
names it mentions). A passage that only mentions a name may be about a namesake or another campaign;
the model is told so, and the LLM check (`llm.check`) accepts an indicator in a finding only if the case
file or a passage that finding cites contains it.

4. **Spelling variants** (ADR 0046): OTX writes "GhostRAT", ATT&CK "gh0st RAT"; a word index finds neither
   from the other. `name_key` makes them one key (case, spaces and punctuation dropped, a digit between two
   letters read as the letter). A case-file name whose key matches exactly one ATT&CK entry of the right
   kind (actor names to groups, malware names to software) adds that entry's reference text, marked
   `same_name_as`, and its names to the report search. Ransomware tracker names are never matched (ADR
   0037: `Chaos` the crew is not S0220). Vector search was measured for this and rejected: BGE-small put
   gh0st RAT at rank 1,161 for "GhostRAT" and returned Saint Bear for "Fancy Bear".
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from sqlalchemy.orm import Session

from ..repository.reads import attack_names, entity_rows, report_text_candidates

MAX_PASSAGES = 6
MAX_ENTITY_PASSAGES = 2
MAX_TERMS = 12
WINDOW_CHARS = 1200
#: Entity types whose names make good search terms, best first. Techniques and tactics are left out:
#: their names ("Phishing", "Execution") are ordinary words found in every report.
TERM_TYPES = ("threat_actor", "attack_group", "ransomware_group", "malware_family", "attack_software")
#: Entity types whose description is worth a passage (reference text, not search terms).
TEXT_TYPES = ("attack_group", "threat_actor", "ransomware_group", "malware_family", "attack_software", "cve")
#: Words in malware labels that name a class, not a family ("trojan.silverfox/gh0st" -> silverfox, gh0st).
GENERIC = frozenset({
    "adware", "agent", "android", "backdoor", "bot", "coinminer", "downloader", "dropper", "exploit", "generic",
    "hacktool", "heur", "injector", "linux", "macos", "malicious", "malware", "miner", "msil", "password",
    "phishing", "ransom", "ransomware", "rat", "riskware", "script", "spyware", "stealer", "suspicious", "tool",
    "trojan", "unknown", "virus", "win32", "win64", "windows", "worm"})
MIN_TERM_CHARS = 4
#: The ATT&CK type a case-file name may be matched to by spelling: an actor's name to a group, a malware
#: name to software. Not `ransomware_group`: tracker names are never matched by name (ADR 0037).
SPELLING_TYPES = {"threat_actor": "attack_group", "attack_group": "attack_group",
                  "malware_family": "attack_software", "attack_software": "attack_software"}
#: Digits written for letters ("gh0st", "Cl0p"). Read as letters only between two letters, so "APT28",
#: "Win32" and "LockBit 3.0" keep theirs.
LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"}


def passages_for(session: Session, case: dict[str, Any], *, limit: int = MAX_PASSAGES) -> list[dict[str, Any]]:
    """Up to `limit` passages for `case` (`CaseFile.as_dict()`), numbered from 1: entity reference text
    first (at most `MAX_ENTITY_PASSAGES`), then reports. Database only; never sends anything."""
    ids = [e["node_id"] for e in case.get("entities", [])]
    if case.get("entity"):
        ids.insert(0, case["node_id"])
    entities = entity_rows(session, list(dict.fromkeys(ids)))
    variants = spelling_matches(session, case, entities)
    terms = _clean(query_terms(case, entities) + [n for v in variants for n in (v["name"], *v["aliases"][:5])])
    needles = [*terms, *_spellings(case)]

    out: list[dict[str, Any]] = []
    subject = case["node_id"] if case.get("entity") else None   # its own description is in the case file
    ranked = sorted(entities, key=lambda e: TEXT_TYPES.index(e["ent_type"]) if e["ent_type"] in TEXT_TYPES else 99)
    for e in [*ranked, *variants]:   # the case file's own entities first, then the spelling matches
        if len(out) >= min(MAX_ENTITY_PASSAGES, limit):
            break
        if e["ent_type"] in TEXT_TYPES and e["description"] and e["node_id"] != subject:
            out.append({"kind": "entity", "node_id": e["node_id"], "title": e["external_id"] or e["name"],
                        "name": e["name"], "publisher": _publisher(e["ent_type"]), "published_at": None,
                        "url": None, "tlp": "clear", "linked": False, "matched": [],
                        "same_name_as": e.get("same_name_as"), "text": _cut(plain(e["description"]))})

    linked = [r["id"] for r in case.get("reports", [])]
    for r in report_text_candidates(session, terms, linked, limit=limit * 3) if terms or linked else []:
        if len(out) >= limit:
            break
        text, matched = best_window(r["excerpt"] or r["summary"], needles)
        out.append({"kind": "report", "report_id": r["id"], "title": r["title"],
                    "publisher": r["publisher"] or r["source_name"] or "", "published_at": r["published_at"],
                    "url": r["url"], "tlp": r["tlp"], "linked": bool(r["linked"]), "matched": matched,
                    "same_name_as": None, "text": text})
    return [{"id": n, **p} for n, p in enumerate(out, start=1)]


def query_terms(case: dict[str, Any], entities: list[dict[str, Any]]) -> list[str]:
    """The names to search report text for, best first, at most `MAX_TERMS`, without duplicates. For an
    entity (an actor, a CVE) its own id, name and aliases only: what it is called, never what it is linked
    to (APT28's tools found a Storm-2570 report about Mimikatz, measured)."""
    terms: list[str] = []
    if case.get("entity"):
        for e in (e for e in entities if e["node_id"] == case["node_id"]):
            terms += [e["external_id"] or "", e["name"], *e["aliases"][:8]]
        return _clean(terms)
    for kind in TERM_TYPES:
        for e in (e for e in entities if e["ent_type"] == kind):
            if kind == "malware_family":   # a detection name: "Trojan:Win32/GhostRAT" -> GhostRAT
                terms += _label_words(e["name"])
            else:
                terms += [e["name"], *e["aliases"][:5]]
    facts = case.get("facts") or {}
    for label in [facts.get("threat_label") or "", *(facts.get("malware_families") or [])]:
        terms += _label_words(label)
    return _clean(terms)


def spelling_matches(session: Session, case: dict[str, Any], entities: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The ATT&CK entries a name in the case file names by another spelling, each with its description and
    `same_name_as` (the case file's spelling). A name matches an entry's name first, else its aliases or its
    name without a trailing class word ("gh0st RAT" -> gh0st, for VirusTotal's label word); a key two entries
    share (UAC-0056 is an alias of Ember Bear and Saint Bear) matches neither. Entries already in the case
    file are left out: they are linked, not namesakes."""
    names = _typed_names(case, entities)
    if not names:
        return []
    index: dict[tuple[str, str], tuple[set[int], set[int]]] = {}   # (type, key) -> (by name, by alias)
    for r in attack_names(session):
        words = r["name"].split()
        trimmed = " ".join(words[:-1]) if len(words) > 1 and words[-1].lower() in GENERIC else ""
        for value, is_name in ((r["name"], True), (trimmed, False), *((a, False) for a in r["aliases"])):
            if key := name_key(value):
                index.setdefault((r["ent_type"], key), (set(), set()))[0 if is_name else 1].add(r["node_id"])
    known = {e["node_id"] for e in entities} | ({case["node_id"]} if case.get("entity") else set())
    found: dict[int, str] = {}
    for name, etype in names:
        by_name, by_alias = index.get((etype, name_key(name)), (set(), set()))
        hit = by_name or by_alias
        if len(hit) == 1 and not hit & known:
            found.setdefault(next(iter(hit)), name)
    rows = entity_rows(session, list(found))
    return [{**r, "same_name_as": found[r["node_id"]]} for r in rows]


def name_key(name: str) -> str:
    """One key for the spellings of a name: NFKC, case-folded, letters and digits only, a digit between two
    letters read as the letter (`gh0st RAT` = `GhostRAT` = `ghostrat`, `Cl0p` = `Clop`). Digits elsewhere
    stay (`APT28` is not `APT29`, `LockBit 3.0` not `LockBit`). Under `MIN_TERM_CHARS`: no key, too short
    to match safely."""
    key = re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", str(name)).casefold())
    key = re.sub(r"(?<=[a-z])[0134578](?=[a-z])", lambda m: LEET[m.group()], key)
    return key if len(key) >= MIN_TERM_CHARS else ""


def _typed_names(case: dict[str, Any], entities: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """(name, ATT&CK type it may match) for each name the case file uses: for an entity its own names only
    (as in `query_terms`), for an indicator its actors' and malware names and its label words."""
    out: list[tuple[str, str]] = []
    for e in entities:
        if (case.get("entity") and e["node_id"] != case["node_id"]) or e["ent_type"] not in SPELLING_TYPES:
            continue
        names = _label_words(e["name"]) if e["ent_type"] == "malware_family" else [e["name"], *e["aliases"][:8]]
        out += [(n, SPELLING_TYPES[e["ent_type"]]) for n in names]
    if not case.get("entity"):
        facts = case.get("facts") or {}
        for label in [facts.get("threat_label") or "", *(facts.get("malware_families") or [])]:
            out += [(w, "attack_software") for w in _label_words(label)]
    return [(n, t) for n, t in out if n.lower() not in GENERIC and name_key(n)]


def _clean(terms: list[str]) -> list[str]:
    seen: set[str] = set()
    out = []
    for t in (re.sub(r"\s+", " ", str(t)).strip() for t in terms):
        if len(t) >= MIN_TERM_CHARS and t.lower() not in GENERIC and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out[:MAX_TERMS]


def best_window(text: str, needles: list[str]) -> tuple[str, list[str]]:
    """The ~`WINDOW_CHARS` piece of `text` naming the most of `needles` (paragraphs kept whole where they
    fit), and the needles it names. With no needle in the text, the lead."""
    windows: list[str] = []
    for para in (p.strip() for p in text.split("\n")):
        if not para:
            continue
        while len(para) > WINDOW_CHARS:   # one long paragraph: cut at a sentence end where there is one
            cut = para.rfind(". ", 0, WINDOW_CHARS) + 1 or WINDOW_CHARS
            windows.append(para[:cut].strip())
            para = para[cut:].strip()
        if windows and len(windows[-1]) + len(para) + 1 <= WINDOW_CHARS:
            windows[-1] += "\n" + para
        elif para:
            windows.append(para)
    if not windows:
        return "", []
    found = [_found(w, needles) for w in windows]
    best = max(range(len(windows)), key=lambda i: (len(found[i]), -i))
    return windows[best], found[best]


def plain(text: str) -> str:
    """ATT&CK text without its markdown links and "(Citation: ...)" (the UI's `plain()`)."""
    text = re.sub(r"\[([^\]]+)\]\([^)\s]*\)", r"\1", text)
    return re.sub(r"\s*\(Citation:[^)]*\)", "", text).strip()


def _label_words(label: str) -> list[str]:
    return re.split(r"[\s./:!,_()\[\]-]+", str(label))


def _found(window: str, needles: list[str]) -> list[str]:
    hay = _undefang(window.lower())
    return [n for n in needles if re.search(rf"(?<![\w.]){re.escape(n.lower())}(?![\w])", hay)]


def _spellings(case: dict[str, Any]) -> list[str]:
    """The indicator itself, so a linked report's window is the one that names it."""
    ind = case.get("indicator") or {}
    return [ind["value"]] if ind.get("value") and not case.get("entity") else []


def _undefang(text: str) -> str:
    return text.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("hxxp", "http")


def _cut(text: str) -> str:
    return text if len(text) <= WINDOW_CHARS else text[:WINDOW_CHARS].rsplit(" ", 1)[0] + " ..."


def _publisher(ent_type: str) -> str:
    return "NVD" if ent_type == "cve" else "MITRE ATT&CK" if ent_type.startswith("attack_") else "Banteay CTI"
