"""MITRE ATT&CK Enterprise: the reference data every technique, group and tool id is checked against.

Not an on-demand source. The knowledge base changes twice a year, so it is shipped with the code as
a small extract (`data/attack/`) and loaded into the graph by `banteay attack seed`. That keeps it
available in zero-key, offline mode (ADR 0003), which the analyst-facing features need: searching
"APT29" or "LockBit", the technique heatmap, and the rule that an LLM's technique ids must exist in
the graph (invariant 12) all read these rows.

Two pure steps, both offline:

  extract_bundle(stix)   the official STIX 2.1 bundle (54 MB) -> the minimal extract (~400 KB gz).
                         Run by scripts/build_attack.py when MITRE publishes a new version.
  parse_catalogue(data)  the extract -> typed records. Anything malformed is skipped and counted,
                         never raised: the file is ours, but it is still input.

What the bundle contains that matters, measured on v19.2 (2026-09-21): 858 attack-patterns of which
697 are current (the rest revoked or deprecated); 15 tactics (Defense Evasion was split into Stealth
TA0005 and Defense Impairment TA0112 - do not "correct" this to 14); 191 intrusion sets (176
current); 828 malware + tool objects (825 current); 17,139 current `uses` relationships between
current objects. Revoked techniques point at their replacement with a `revoked-by` relationship
(`T1562 -> T1685`); that map is kept so an old id in a report or a sandbox still resolves.
Deprecated objects have no replacement (12 techniques, 9 groups, 1 malware in v19.2); sandboxes
still cite them (VirusTotal: T1064 Scripting), so they are kept as a `deprecated` list - id, name and
MITRE's own text ("deprecated, use T1059 where appropriate"), no edges - and never mapped to a guess.

Licence: reproduced with MITRE's permission and attribution, see NOTICE.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..indicators import IocType, detect
from .base import SourceSpec

ATTRIBUTION = ("© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
               "permission of The MITRE Corporation.")

SPEC = SourceSpec(
    slug="mitre-attack",
    name="MITRE ATT&CK",
    category="reference",
    homepage="https://attack.mitre.org",
    description=("The MITRE ATT&CK Enterprise knowledge base: tactics, techniques, threat groups, "
                 "malware and tools, and which group or tool uses which technique."),
    requires_api_key=False,
    api_key_env=None,
    reliability_grade="A",
    weight=1.0,
    rate_limit_per_min=0,        # never fetched at runtime: loaded from the shipped extract
    rate_limit_per_day=None,
    cache_ttl_seconds=180 * 86_400,
    config={"stix_index": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"},
)

#: What a well-formed id of each kind looks like, and the layer-0 type it must detect as.
_KIND_TYPE = {"tactic": IocType.ATTACK_TACTIC, "technique": IocType.ATTACK_TECHNIQUE,
              "group": IocType.ATTACK_GROUP, "software": IocType.ATTACK_SOFTWARE}
_SHORTNAME = re.compile(r"^[a-z][a-z0-9-]{1,63}$")
_DEPRECATED_KIND = {"attack-pattern": "technique", "intrusion-set": "group", "malware": "software", "tool": "software"}
MAX_DESCRIPTION = 8000


# ------------------------------------------------------------------ STIX -> extract
def _attack_ref(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def _current(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def extract_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    """The official Enterprise STIX bundle -> the extract the seeder reads.

    Keeps only current (not revoked, not deprecated) objects, and only `uses` relationships whose
    two ends are both kept. `revoked_map` maps every revoked ATT&CK id to its current replacement,
    following chains (A revoked by B revoked by C gives A -> C). `deprecated` lists the deprecated
    (not revoked) techniques, groups and software, so a source citing one gets a name, not a stub."""
    objects = [o for o in bundle.get("objects") or [] if isinstance(o, dict)]
    by_stix = {o["id"]: o for o in objects if "id" in o}
    version = next((o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), None)

    def eid(stix_id: str) -> str | None:
        obj = by_stix.get(stix_id)
        return _attack_ref(obj)[0] if obj else None

    tactics, techniques, groups, software, deprecated = [], [], [], [], []
    kept: dict[str, tuple[str, str]] = {}      # stix id -> (kind, external id)
    for o in objects:
        ext, url = _attack_ref(o)
        if not ext:
            continue
        kind = o.get("type")
        base = {"external_id": ext, "name": o.get("name", ""), "url": url, "description": o.get("description", "")}
        if not _current(o):
            # a mitigation (course-of-action) reuses technique ids (T1064 "Scripting Mitigation"): not kept
            if o.get("x_mitre_deprecated") and not o.get("revoked") and kind in _DEPRECATED_KIND:
                deprecated.append({**base, "kind": _DEPRECATED_KIND[kind]})
            continue
        if kind == "x-mitre-tactic":
            tactics.append({**base, "shortname": o.get("x_mitre_shortname")})
            kept[o["id"]] = ("tactic", ext)
        elif kind == "attack-pattern":
            phases = [p.get("phase_name") for p in o.get("kill_chain_phases") or []
                      if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack"]
            techniques.append({**base, "tactics": phases, "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
                               "parent": ext.split(".")[0] if o.get("x_mitre_is_subtechnique") else None,
                               "platforms": o.get("x_mitre_platforms") or []})
            kept[o["id"]] = ("technique", ext)
        elif kind == "intrusion-set":
            groups.append({**base, "aliases": o.get("aliases") or []})
            kept[o["id"]] = ("group", ext)
        elif kind in ("malware", "tool"):
            software.append({**base, "kind": kind, "aliases": o.get("x_mitre_aliases") or [],
                             "platforms": o.get("x_mitre_platforms") or []})
            kept[o["id"]] = ("software", ext)

    uses = []
    revoked_by: dict[str, str] = {}
    for o in objects:
        if o.get("type") != "relationship" or not _current(o):
            continue
        src, dst = o.get("source_ref", ""), o.get("target_ref", "")
        if o.get("relationship_type") == "uses" and src in kept and dst in kept:
            (skind, sid), (tkind, tid) = kept[src], kept[dst]
            if skind in ("group", "software") and tkind in ("technique", "software"):
                uses.append({"source": sid, "target": tid, "kind": tkind})
        elif o.get("relationship_type") == "revoked-by":
            old, new = eid(src), eid(dst)
            if old and new and old != new:
                revoked_by[old] = new

    revoked_map: dict[str, str] = {}
    current_ids = {ext for _, ext in kept.values()}
    for old in revoked_by:
        seen, new = {old}, revoked_by[old]
        while new in revoked_by and new not in seen:   # follow chains, never loop
            seen.add(new)
            new = revoked_by[new]
        if new in current_ids and old not in current_ids:
            revoked_map[old] = new

    key = lambda r: r["external_id"]  # noqa: E731
    deprecated = [d for d in deprecated if d["external_id"] not in current_ids and d["external_id"] not in revoked_map]
    return {"attack_version": version, "tactics": sorted(tactics, key=key), "techniques": sorted(techniques, key=key),
            "groups": sorted(groups, key=key), "software": sorted(software, key=key),
            "uses": sorted(uses, key=lambda u: (u["source"], u["target"])), "revoked_map": dict(sorted(revoked_map.items())),
            "deprecated": sorted(deprecated, key=lambda d: (d["kind"], d["external_id"]))}


# ---------------------------------------------------------------- extract -> records
@dataclass(frozen=True, slots=True)
class AttackObject:
    kind: str                     # tactic | technique | group | software
    external_id: str              # canonical, as layer 0 spells it
    name: str
    description: str = ""
    url: str | None = None
    aliases: tuple[str, ...] = ()
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AttackCatalogue:
    version: str | None
    objects: list[AttackObject]
    uses: list[tuple[str, str]]               # (source id, target id), both present in `objects`
    revoked_map: dict[str, str]               # old technique/group/software id -> current id
    skipped: dict[str, int] = field(default_factory=dict)
    deprecated: list[AttackObject] = field(default_factory=list)   # no replacement, no edges

    def of_kind(self, kind: str) -> list[AttackObject]:
        return [o for o in self.objects if o.kind == kind]


def _text(value: Any, cap: int = 500) -> str:
    return value.strip()[:cap] if isinstance(value, str) else ""


def _strings(value: Any, cap: int = 100) -> list[str]:
    if not isinstance(value, list):
        return []
    return [v.strip()[:200] for v in value if isinstance(v, str) and v.strip()][:cap]


def _canonical(kind: str, value: Any) -> str | None:
    """The id as layer 0 spells it, or None if it is not a valid id of that kind."""
    if not isinstance(value, str):
        return None
    indicator = detect(value.strip())
    return indicator.value if indicator.type is _KIND_TYPE[kind] else None


def parse_catalogue(data: Any) -> AttackCatalogue:
    """The extract -> typed records. Never raises: a malformed entry is skipped and counted in
    `skipped`, a `uses` edge whose ends are missing is dropped, a revoked id that is still
    current (or points nowhere) is ignored."""
    data = data if isinstance(data, dict) else {}
    skipped: dict[str, int] = {}
    objects: dict[str, AttackObject] = {}

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    sections = (("tactic", "tactics"), ("technique", "techniques"), ("group", "groups"), ("software", "software"))
    for kind, section in sections:
        entries = data.get(section)
        for entry in entries if isinstance(entries, list) else []:
            if not isinstance(entry, dict):
                skip(f"{kind}: not an object")
                continue
            ext = _canonical(kind, entry.get("external_id") or entry.get("technique_id"))
            name = _text(entry.get("name"), 300)
            if ext is None or not name:
                skip(f"{kind}: bad id or no name")
                continue
            if ext in objects:
                skip(f"{kind}: duplicate id")
                continue
            url = entry.get("url") if isinstance(entry.get("url"), str) and entry["url"].startswith("https://") else None
            attributes: dict[str, Any] = {}
            aliases = [a for a in _strings(entry.get("aliases")) if a != name]
            if kind == "tactic":
                short = entry.get("shortname")
                if not isinstance(short, str) or not _SHORTNAME.match(short):
                    skip("tactic: bad shortname")
                    continue
                attributes["shortname"] = short
            elif kind == "technique":
                attributes["tactics"] = [t for t in _strings(entry.get("tactics"), 20) if _SHORTNAME.match(t)]
                attributes["platforms"] = _strings(entry.get("platforms"), 30)
                # The id says it: T1059.001 is a sub-technique of T1059. A supplied `parent` field
                # that disagrees with the id is ignored rather than trusted.
                attributes["is_subtechnique"] = "." in ext
                attributes["parent"] = ext.split(".")[0] if "." in ext else None
            elif kind == "software":
                attributes["software_kind"] = entry.get("kind") if entry.get("kind") in ("malware", "tool") else "malware"
                attributes["platforms"] = _strings(entry.get("platforms"), 30)
            objects[ext] = AttackObject(kind, ext, name, _text(entry.get("description"), MAX_DESCRIPTION), url,
                                        tuple(sorted(set(aliases))), attributes)

    # a sub-technique whose parent is missing is kept, but not linked
    for ext, obj in list(objects.items()):
        parent = obj.attributes.get("parent")
        if parent and parent not in objects:
            objects[ext] = AttackObject(obj.kind, obj.external_id, obj.name, obj.description, obj.url, obj.aliases,
                                        {**obj.attributes, "parent": None, "parent_missing": parent})
            skip("technique: parent not in the extract")

    uses: set[tuple[str, str]] = set()
    raw_uses = data.get("uses")
    for u in raw_uses if isinstance(raw_uses, list) else []:
        if not isinstance(u, dict):
            skip("uses: not an object")
            continue
        src, dst = objects.get(_canonical_any(u.get("source")) or ""), objects.get(_canonical_any(u.get("target")) or "")
        if src is None or dst is None or src.kind not in ("group", "software") or dst.kind not in ("technique", "software") \
                or src.external_id == dst.external_id:
            skip("uses: an end is missing or the wrong kind")
            continue
        uses.add((src.external_id, dst.external_id))

    revoked: dict[str, str] = {}
    raw_revoked = data.get("revoked_map")
    for old, new in (raw_revoked.items() if isinstance(raw_revoked, dict) else []):
        old_id, new_id = _canonical_any(old), _canonical_any(new)
        if old_id and new_id and old_id not in objects and new_id in objects \
                and detect(old_id).type is detect(new_id).type:
            revoked[old_id] = new_id
        else:
            skip("revoked_map: not a current replacement")

    deprecated: dict[str, AttackObject] = {}
    raw_deprecated = data.get("deprecated")
    for entry in raw_deprecated if isinstance(raw_deprecated, list) else []:
        if not isinstance(entry, dict) or entry.get("kind") not in ("technique", "group", "software"):
            skip("deprecated: not an object of a known kind")
            continue
        kind = str(entry["kind"])
        ext, name = _canonical(kind, entry.get("external_id")), _text(entry.get("name"), 300)
        if ext is None or not name or ext in objects or ext in revoked or ext in deprecated:
            skip("deprecated: bad id, no name, or also current/revoked")
            continue
        url = entry.get("url") if isinstance(entry.get("url"), str) and entry["url"].startswith("https://") else None
        deprecated[ext] = AttackObject(kind, ext, name, _text(entry.get("description"), MAX_DESCRIPTION), url)

    version = data.get("attack_version")
    return AttackCatalogue(version if isinstance(version, str) and len(version) < 20 else None,
                           sorted(objects.values(), key=lambda o: (o.kind, o.external_id)),
                           sorted(uses), dict(sorted(revoked.items())), skipped,
                           sorted(deprecated.values(), key=lambda o: (o.kind, o.external_id)))


def _canonical_any(value: Any) -> str | None:
    """Any ATT&CK id (technique, tactic, group or software), as layer 0 spells it."""
    if not isinstance(value, str):
        return None
    indicator = detect(value.strip())
    return indicator.value if indicator.type in _KIND_TYPE.values() else None
