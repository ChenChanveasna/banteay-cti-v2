"""STIX 2.1 export of one case file (ADR 0029): "Download as STIX" on the lookup page.

STIX 2.1 is the format OpenCTI, MISP and most SIEM/TIP tools import. One export is one bundle:

    the indicator itself      an observable (domain-name, ipv4-addr, url, file …) + an Indicator
                              with a detection pattern, our verdict, score and confidence
    its direct neighbours     observables and named things (threat-actor, intrusion-set, malware,
                              attack-pattern, vulnerability), joined by relationships
    reports that mention it   report objects pointing at the indicator
    the team's verdict        an opinion on the Indicator (ADR 0025)
    who made it               an identity "Banteay CTI" as created_by_ref

What never goes into a file (decided 2026-10-11, same rule as Telegram alerts, ADR 0028):
* internal values (private addresses, internal hostnames: `outbound_block_reason`) - the subject is
  refused, a neighbour is left out and counted in a note;
* anything TLP:AMBER, AMBER+STRICT or RED - same;
* synthetic demo data is exported only with a "synthetic-demo" label and [DEMO] in its description.

Ids are deterministic (UUIDv5 from our lookup keys; observables use the spec's own ids), so
exporting the same indicator twice and importing both gives one object each, not duplicates. The
spec says other objects SHOULD use UUIDv4; that is a recommendation, and the OASIS validator only
warns (ADR 0029 explains the trade-off). No custom properties: the score is in the description.
Every object is built through the `stix2` library, which refuses anything the spec forbids.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any

import stix2
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..indicators import Indicator, detect
from ..sources.attack import ATTRIBUTION as ATTACK_ATTRIBUTION
from .casefile import CaseFile, build_casefile

UTC = dt.UTC
#: Fixed namespace for our deterministic ids. Never change it: every exported id would change.
NAMESPACE = uuid.UUID("5ea6d648-2122-4f60-ae09-9a6b00f2c4e4")
EPOCH = dt.datetime(2026, 1, 1, tzinfo=UTC)          # `created` of the Banteay identity
RESTRICTED_TLP = frozenset({"amber", "amber+strict", "red"})
TLP_MARKING = {"clear": stix2.TLP_WHITE, "green": stix2.TLP_GREEN}

#: Our relationship names -> STIX 2.1 relationship types. Anything not listed is "related-to"
#: (with our name in the description), which every importer accepts.
STIX_REL = {
    "resolves-to": "resolves-to", "communicates-with": "communicates-with", "uses": "uses",
    "indicates": "indicates", "attributed-to": "attributed-to", "targets": "targets", "exploits": "targets",
    # downloads-from is "this file was downloaded from this URL" (URLhaus, ADR 0042); STIX `downloads` means
    # the reverse (malware that fetches something), so it is exported as related-to with our name
    "drops": "drops", "downloads-from": "related-to", "variant-of": "variant-of", "hosted-on": "related-to",
    "subtechnique-of": "subtechnique-of",      # what ATT&CK's own STIX uses; OpenCTI reads it
}
#: Our verdict -> STIX indicator-type-ov.
INDICATOR_TYPES = {"malicious": "malicious-activity", "suspicious": "anomalous-activity", "benign": "benign",
                   "unknown": "unknown"}
_HASH_KEYS = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}


class ExportRefused(ValueError):
    """The indicator cannot be exported; `code` is for programs, the message for people."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(slots=True)
class StixExport:
    bundle: dict[str, Any]
    filename: str
    withheld: int = 0                  # left out: internal value or TLP:AMBER/RED
    unsupported: list[str] = field(default_factory=list)   # node types with no STIX form


def _sdo_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, key)}"


def _quote(value: str) -> str:
    """A STIX pattern string literal: backslash and single quote escaped."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def observable(ioc_type: str, value: str) -> tuple[Any, str] | None:
    """(the STIX observable, its detection pattern), or None for a type STIX has no object for."""
    if ioc_type in ("ipv4", "ipv6", "cidr"):
        cls, name = (stix2.IPv6Address, "ipv6-addr") if ":" in value else (stix2.IPv4Address, "ipv4-addr")
        return cls(value=value), f"[{name}:value = {_quote(value)}]"
    simple = {"domain": (stix2.DomainName, "domain-name"), "url": (stix2.URL, "url"),
              "email": (stix2.EmailAddress, "email-addr")}
    if ioc_type in simple:
        cls, name = simple[ioc_type]
        return cls(value=value), f"[{name}:value = {_quote(value)}]"
    if ioc_type in _HASH_KEYS:
        key = _HASH_KEYS[ioc_type]
        return stix2.File(hashes={key: value}), f"[file:hashes.'{key}' = {_quote(value)}]"
    if ioc_type == "file_name":
        return stix2.File(name=value), f"[file:name = {_quote(value)}]"
    if ioc_type == "asn":
        number = int(re.sub(r"\D", "", value) or 0)
        return stix2.AutonomousSystem(number=number), f"[autonomous-system:number = {number}]"
    if ioc_type == "mutex":
        return stix2.Mutex(name=value), f"[mutex:name = {_quote(value)}]"
    if ioc_type == "registry_key":
        return stix2.WindowsRegistryKey(key=value), f"[windows-registry-key:key = {_quote(value)}]"
    return None                         # keyword, file_path, btc_address: no STIX object


def entity_sdo(row: dict[str, Any], *, created_by: str, markings: list[Any]) -> Any | None:
    """A named thing (ATT&CK object, CVE, actor, malware family) as a STIX domain object."""
    t, name = row["ent_type"], row["name"] or row.get("external_id") or "unnamed"
    demo = bool(row.get("is_synthetic"))
    desc = ("[DEMO] " if demo else "") + (row.get("description") or "")[:4000] or None
    common: dict[str, Any] = {"id": _sdo_id(_ENTITY_STIX.get(t, "x"), row["lookup_key"]), "created_by_ref": created_by,
                              "object_marking_refs": markings, "description": desc,
                              "labels": ["synthetic-demo"] if demo else None}
    aliases = [a for a in (row.get("aliases") or []) if a and a != name] or None
    refs = None
    if row.get("external_id"):
        source = "cve" if t == "cve" else "mitre-attack" if t.startswith("attack_") else "banteay"
        refs = [{k: v for k, v in {"source_name": source, "external_id": row["external_id"],
                                   "url": row.get("external_url") or None}.items() if v}]
    common = {k: v for k, v in common.items() if v is not None}
    if t == "cve":
        return stix2.Vulnerability(name=row.get("external_id") or name, external_references=refs, **common)
    if t == "attack_technique":
        return stix2.AttackPattern(name=name, external_references=refs, **common)
    if t == "attack_group":
        return stix2.IntrusionSet(name=name, aliases=aliases, external_references=refs, **common)
    if t == "threat_actor":
        return stix2.ThreatActor(name=name, aliases=aliases, external_references=refs, **common)
    if t in ("attack_software", "malware_family"):
        if t == "attack_software" and (row.get("attributes") or {}).get("software_kind") == "tool":
            return stix2.Tool(id=common.pop("id").replace("malware--", "tool--"), name=name, aliases=aliases,
                              external_references=refs, **common)
        return stix2.Malware(name=name, is_family=True, aliases=aliases, external_references=refs, **common)
    return None                         # attack_tactic: no STIX 2.1 core object


_ENTITY_STIX = {"cve": "vulnerability", "attack_technique": "attack-pattern", "attack_group": "intrusion-set",
                "threat_actor": "threat-actor", "attack_software": "malware", "malware_family": "malware"}


def node_rows(session: Session, node_ids: list[int]) -> dict[int, dict[str, Any]]:
    """Per node: type, lookup key, canonical value, TLP, synthetic flag, and the entity columns."""
    if not node_ids:
        return {}
    rows = session.execute(text(
        """
        SELECT n.id, n.kind, n.node_type, n.lookup_key, n.display_name,
               o.value, COALESCE(o.tlp::text, 'clear') AS tlp,
               COALESCE(o.is_synthetic, e.is_synthetic, false) AS is_synthetic,
               e.ent_type, e.name, e.aliases, e.description, e.external_id, e.external_url, e.attributes
        FROM nodes n LEFT JOIN observables o ON o.node_id = n.id LEFT JOIN entities e ON e.node_id = n.id
        WHERE n.id = ANY(:ids)
        """), {"ids": node_ids}).mappings().all()
    return {r["id"]: dict(r) for r in rows}


def _sendable(ioc_type: str, value: str) -> bool:
    return detect(value).outbound_block_reason is None


def export_stix(session: Session, indicator: Indicator, *, now: dt.datetime | None = None) -> StixExport:
    """The case file of `indicator` as a STIX 2.1 bundle. Reads the database only."""
    now = (now or dt.datetime.now(UTC)).replace(microsecond=0)
    cf = build_casefile(session, indicator, now=now)
    if cf is None:
        raise ExportRefused("not_found", f"{indicator.value} is not in the database. Look it up first.")
    if indicator.outbound_block_reason:
        raise ExportRefused("internal_value", f"Not exported: {indicator.outbound_block_reason}.")
    rows = node_rows(session, [cf.node_id] + [e["other_id"] for e in cf.edges])
    subject = rows.get(cf.node_id) or {}
    if subject.get("tlp") in RESTRICTED_TLP:
        raise ExportRefused("restricted_tlp", f"Not exported: {indicator.value} is TLP:{subject['tlp'].upper()}.")
    return _build(cf, rows, now=now)


def _build(cf: CaseFile, rows: dict[int, dict[str, Any]], *, now: dt.datetime) -> StixExport:
    me = stix2.Identity(id=_sdo_id("identity", "banteay-cti"), name="Banteay CTI", identity_class="system",
                        description="On-demand CTI aggregator (export of a case file)", created=EPOCH, modified=EPOCH)
    objects: dict[str, Any] = {me.id: me}
    used_markings: set[str] = set()
    withheld, unsupported = 0, []

    def markings(tlp: str) -> list[Any]:
        m = TLP_MARKING.get(tlp, stix2.TLP_WHITE)
        used_markings.add(m.id)
        return [m.id]

    def add(obj: Any) -> str:
        objects.setdefault(obj.id, obj)
        return str(obj.id)

    def node_object(row: dict[str, Any]) -> tuple[str | None, str | None]:
        """(id of the object that stands for this node, pattern if it is an observable)."""
        nonlocal withheld
        if row.get("tlp") in RESTRICTED_TLP:
            withheld += 1
            return None, None
        if row.get("kind") == "entity" or row.get("ent_type"):
            sdo = entity_sdo(row, created_by=me.id, markings=markings(row.get("tlp", "clear")))
            if sdo is None:
                unsupported.append(row["node_type"])
                return None, None
            return add(sdo), None
        value = row.get("value") or row.get("display_name") or ""
        if not _sendable(row["node_type"], value):
            withheld += 1
            return None, None
        built = observable(row["node_type"], value)
        if built is None:
            unsupported.append(row["node_type"])
            return None, None
        return add(built[0]), built[1]

    subject = rows.get(cf.node_id) or {"kind": "observable", "node_type": cf.indicator["type"],
                                        "value": cf.indicator["value"], "lookup_key": cf.indicator["lookup_key"]}
    subject_id, pattern = node_object(subject)
    if subject_id is None:
        raise ExportRefused("unsupported_type", f"A {cf.indicator['type']} has no STIX 2.1 form to export.")
    agg = cf.aggregate
    demo = bool(subject.get("is_synthetic"))
    anchor = subject_id                 # what relationships to named things start from
    indicator_id = None
    if pattern is not None:
        first_seen = _ts(cf.indicator.get("first_seen")) or now
        tags = [t["tag"] for t in (cf.analyst.get("tags") or []) if isinstance(t, dict) and t.get("tag")]
        ind = stix2.Indicator(
            id=_sdo_id("indicator", cf.indicator["lookup_key"]), created_by_ref=me.id,
            created=first_seen, modified=max(now, first_seen),
            name=cf.indicator["display"], pattern=pattern, pattern_type="stix", valid_from=first_seen,
            indicator_types=[INDICATOR_TYPES.get(agg.verdict, "unknown")],
            confidence=max(0, min(100, int(agg.confidence or 0))),
            description=_describe(cf, demo),
            labels=(["synthetic-demo"] if demo else []) + [_label(t) for t in tags] or None,
            external_references=[{"source_name": s["name"], "url": s["evidence_url"]} for s in cf.sources
                                 if str(s.get("evidence_url") or "").startswith(("http://", "https://"))] or None,
            object_marking_refs=markings(subject.get("tlp", "clear")))
        indicator_id = anchor = add(ind)
        add(stix2.Relationship(id=_sdo_id("relationship", f"{cf.indicator['lookup_key']}|based-on"),
                               source_ref=indicator_id, target_ref=subject_id, relationship_type="based-on",
                               created_by_ref=me.id, created=first_seen, modified=max(now, first_seen)))

    for e in cf.edges:
        row = rows.get(e["other_id"])
        if row is None:
            continue
        other_id, _ = node_object(row)
        if other_id is None:
            continue
        ours = e["rel_type"]
        to_entity = other_id.split("--")[0] not in _SCO_TYPES
        # an observable relates to a named thing through its Indicator ("this indicates APT-Q-27")
        src_obj = anchor if to_entity else subject_id
        src, dst = (src_obj, other_id) if e["direction"] == "out" else (other_id, src_obj)
        rel = "indicates" if to_entity and indicator_id and src == indicator_id else STIX_REL.get(ours, "related-to")
        add(stix2.Relationship(
            id=_sdo_id("relationship", f"{src}|{ours}|{dst}"), source_ref=src, target_ref=dst, relationship_type=rel,
            description=None if rel == ours else f"Banteay relationship: {ours}", created_by_ref=me.id,
            confidence=max(0, min(100, int(e.get("confidence") or 0))),
            start_time=_ts(e.get("first_seen")), stop_time=_later(_ts(e.get("first_seen")), _ts(e.get("last_seen"))),
            created=_ts(e.get("first_seen")) or now, modified=now,
            external_references=[{"source_name": s, "description": "asserted this relationship"}
                                 for s in e.get("sources") or []] or None))

    for r in cf.reports:
        if r.get("tlp") in RESTRICTED_TLP or r.get("role") == "victim":
            withheld += r.get("tlp") in RESTRICTED_TLP
            continue
        url = str(r.get("url") or "")
        published = _ts(r.get("published_at")) or now
        add(stix2.Report(
            id=_sdo_id("report", f"report:{r['id']}"), name=(r.get("title") or "untitled")[:500], published=published,
            report_types=["threat-report"], object_refs=[anchor], created_by_ref=me.id, created=published,
            modified=max(now, published), description=(r.get("summary") or "")[:2000] or None,
            external_references=[{"source_name": r.get("source_name") or "report", "url": url}]
            if url.startswith(("http://", "https://")) else None,
            object_marking_refs=markings(r.get("tlp") or "clear")))

    verdict = (cf.analyst.get("verdict") or {}) if isinstance(cf.analyst.get("verdict"), dict) else {}
    if indicator_id and verdict.get("verdict"):
        add(stix2.Opinion(
            id=_sdo_id("opinion", f"{cf.indicator['lookup_key']}|{verdict.get('id', '')}"),
            opinion=_opinion(verdict["verdict"], agg.verdict), object_refs=[indicator_id], created_by_ref=me.id,
            explanation=f"Analyst verdict: {verdict['verdict']}. {verdict.get('reason') or ''}".strip()[:2000],
            created=_ts(verdict.get("created_at")) or now, modified=now))

    if withheld:
        add(stix2.Note(id=_sdo_id("note", f"{cf.indicator['lookup_key']}|withheld"), created_by_ref=me.id,
                       abstract="Items withheld from this export",
                       content=f"{withheld} related item(s) were left out: internal values (private addresses, "
                               "internal hostnames) and TLP:AMBER/RED data are never exported by Banteay CTI.",
                       object_refs=[anchor], created=now, modified=now))
    if any(i.startswith(("attack-pattern--", "intrusion-set--")) or _is_attack(objects[i]) for i in objects):
        add(stix2.Note(id=_sdo_id("note", "mitre-attack-attribution"), created_by_ref=me.id, created=EPOCH,
                       modified=EPOCH, abstract="MITRE ATT&CK attribution", content=ATTACK_ATTRIBUTION,
                       object_refs=[i for i in objects if _is_attack(objects[i])][:100] or [anchor]))

    marks = {stix2.TLP_WHITE.id: stix2.TLP_WHITE, stix2.TLP_GREEN.id: stix2.TLP_GREEN}
    bundle = stix2.Bundle(objects=[marks[m] for m in sorted(used_markings)] + list(objects.values()))
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", cf.indicator["display"])[:80].strip("_") or "indicator"
    return StixExport(bundle=json.loads(bundle.serialize()), filename=f"banteay-{safe}.stix.json",
                      withheld=withheld, unsupported=sorted(set(unsupported)))


_SCO_TYPES = frozenset({"ipv4-addr", "ipv6-addr", "domain-name", "url", "email-addr", "file", "autonomous-system",
                        "mutex", "windows-registry-key"})


def _is_attack(obj: Any) -> bool:
    return any(getattr(r, "source_name", None) == "mitre-attack" for r in (getattr(obj, "external_references", None) or []))


def _describe(cf: CaseFile, demo: bool) -> str:
    agg = cf.aggregate
    lines = [f"Banteay verdict: {agg.verdict}" + (f", score {agg.score}/100" if agg.score is not None else "")
             + f", confidence {agg.confidence}%."]
    lines += [str(r) for r in (agg.rationale or [])][:10]
    return (("[DEMO] synthetic data. " if demo else "") + "\n".join(lines))[:4000]


def _opinion(analyst: str, ours: str) -> str:
    """How the analyst's verdict relates to the exported Indicator's verdict."""
    bad = {"malicious", "suspicious"}
    if analyst == ours:
        return "strongly-agree"
    if ours == "unknown":
        return "neutral"
    if (analyst in bad) == (ours in bad):
        return "agree"
    return "strongly-disagree"


def _label(tag: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", tag.lower()).strip("-")[:100] or "tag"


def _ts(value: Any) -> dt.datetime | None:
    if isinstance(value, dt.datetime):
        return value.astimezone(UTC).replace(microsecond=0)
    if isinstance(value, str) and value:
        try:
            return dt.datetime.fromisoformat(value).astimezone(UTC).replace(microsecond=0)
        except ValueError:
            return None
    return None


def _later(start: dt.datetime | None, stop: dt.datetime | None) -> dt.datetime | None:
    """STIX requires stop_time > start_time."""
    return stop if start is None or (stop is not None and stop > start) else None
