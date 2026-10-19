"""Passages for the AI summary: short pieces of stored text about what a case file names (ADR 0044).

The case file already holds every exact fact about an indicator (sources, facts, edges, entities). What
it cannot hold is the *prose* around them: what a Talos post says about the actor OTX named, or what a
CISA advisory says about the malware family VirusTotal saw. This module finds that prose, from the
database only, by keyword search (stage A of the RAG design; vector search is stage B, not built):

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
file or a passage that finding cites contains it. Keyword search misses spelling variants ("GhostRAT"
vs "gh0st RAT"); that is what vector search would add.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy.orm import Session

from ..repository.reads import entity_rows, report_text_candidates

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


def passages_for(session: Session, case: dict[str, Any], *, limit: int = MAX_PASSAGES) -> list[dict[str, Any]]:
    """Up to `limit` passages for `case` (`CaseFile.as_dict()`), numbered from 1: entity reference text
    first (at most `MAX_ENTITY_PASSAGES`), then reports. Database only; never sends anything."""
    ids = [e["node_id"] for e in case.get("entities", [])]
    if case.get("entity"):
        ids.insert(0, case["node_id"])
    entities = entity_rows(session, list(dict.fromkeys(ids)))
    terms = query_terms(case, entities)
    needles = [*terms, *_spellings(case)]

    out: list[dict[str, Any]] = []
    subject = case["node_id"] if case.get("entity") else None   # its own description is in the case file
    for e in sorted(entities, key=lambda e: TEXT_TYPES.index(e["ent_type"]) if e["ent_type"] in TEXT_TYPES else 99):
        if len(out) >= min(MAX_ENTITY_PASSAGES, limit):
            break
        if e["ent_type"] in TEXT_TYPES and e["description"] and e["node_id"] != subject:
            out.append({"kind": "entity", "node_id": e["node_id"], "title": e["external_id"] or e["name"],
                        "name": e["name"], "publisher": _publisher(e["ent_type"]), "published_at": None,
                        "url": None, "tlp": "clear", "linked": False, "matched": [],
                        "text": _cut(plain(e["description"]))})

    linked = [r["id"] for r in case.get("reports", [])]
    for r in report_text_candidates(session, terms, linked, limit=limit * 3) if terms or linked else []:
        if len(out) >= limit:
            break
        text, matched = best_window(r["excerpt"] or r["summary"], needles)
        out.append({"kind": "report", "report_id": r["id"], "title": r["title"],
                    "publisher": r["publisher"] or r["source_name"] or "", "published_at": r["published_at"],
                    "url": r["url"], "tlp": r["tlp"], "linked": bool(r["linked"]), "matched": matched, "text": text})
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
