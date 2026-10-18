"""VirusTotal adapter (API v3, free tier).

Written first and completely, per docs/00-BUILD-ORDER.md, so that the shared
`SourceAdapter` contract falls out of what VirusTotal actually needs rather than
from imagination.

Two layers, kept apart on purpose:

  * PURE PARSERS (`parse_*`, `assess`, `*_facts`) take a decoded response and
    return plain data. No network, no clock, no database. They run offline
    against `tests/fixtures/golden/` - real recorded responses - which is the
    whole point of recording them.
  * `VirusTotalAdapter` does the HTTP, times it, maps outcomes to statuses, and
    calls the parsers. It never raises: an unparseable answer becomes an `error`
    observation that still carries the raw payload, so a parser bug found next
    month is reproducible against the bytes that caused it (schema FIX 3).

What the one call already paid for used to be thrown away. The previous build
kept three fields of a ~25 KB IP response. Everything worth having is captured
here: verdict inputs, the typed facts (ASN, registrar, nameservers, file type,
detection ratio, ...), the tier-1 graph edges (a domain's A records and
nameservers) and the full raw payload.

Tier 2 - relationship pages an analyst expands on demand (`communicating_files`,
`resolutions`, ATT&CK techniques from sandbox behaviour) - is `fetch_relations`.
Each is its own request against a 4/minute, 500/day budget, which is why they are
not fetched with the object.
"""

from __future__ import annotations

import base64
import datetime as dt
import math
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from ..indicators import Indicator, IocType, RelType, detect
from ..validation.contracts import (
    Observation,
    Relation,
    RelationPage,
    validate_observation,
)
from .base import Reply, SourceSpec, fetch_json, map_status, non_answer, precheck
from .parsing import as_dict, dig, hostname, to_datetime, to_iso

UTC = dt.UTC
BASE_URL = "https://www.virustotal.com/api/v3"

SPEC = SourceSpec(
    slug="virustotal",
    name="VirusTotal",
    category="reputation",
    homepage="https://www.virustotal.com",
    description=(
        "Multi-engine verdicts plus infrastructure context (ASN, DNS, WHOIS, "
        "certificates) and relationships, for IPs, domains, URLs and file hashes."
    ),
    requires_api_key=True,
    api_key_env="VIRUSTOTAL_API_KEY",
    # Grade A: ~90 independent engines, and the richest structured facts of any
    # source we use. It decides ties on ASN, country and registrar.
    reliability_grade="A",
    weight=1.5,
    rate_limit_per_min=4,      # free tier
    rate_limit_per_day=500,    # free tier
)

#: VirusTotal answers for these. SHA-512 is not indexed; CVEs, ASNs, emails and
#: host artefacts are not its business.
SUPPORTED: frozenset[IocType] = frozenset({
    IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL,
    IocType.MD5, IocType.SHA1, IocType.SHA256,
})
_HASHES = frozenset({IocType.MD5, IocType.SHA1, IocType.SHA256})
#: What a file did when VirusTotal's sandboxes ran it (ADR 0041). Free tier [measured 2026-10-18].
FILE_GROUPS = ("contacted_domains", "contacted_ips", "contacted_urls", "dropped_files")

# ------------------------------------------------------------------ policy
# Every judgement about what VirusTotal's numbers MEAN lives here, in one place,
# so it can be argued with and tuned without hunting through parsers. It is this
# *source's* verdict only: weighing it against AbuseIPDB and OTX is the
# aggregation layer's job (Step 4).
#: Engines that must flag something before we call it malicious. ~90 engines
#: disagree constantly, and single detections are usually false positives.
MALICIOUS_AT = 5
#: A single malicious engine, or this many "suspicious" ones, is worth a warning.
SUSPICIOUS_ENGINES = 3
#: Weighted detections at which the 0-100 score saturates. VT gives a count, not
#: a probability; ~10 independent engines is treated as conclusive.
SATURATION = 10.0
#: "Popular" = a top-1000 rank on at least this many independent ranking lists.
POPULAR_RANK = 1000
POPULAR_LISTS = 2
#: google.com is flagged malicious by 2 of ~90 engines. A popular site with a
#: couple of detections is a false positive, not a threat - but not with more.
POPULAR_OVERRIDE_MAX_MALICIOUS = 3
POPULAR_SCORE_CAP = 10

#: Engines that must agree on a non-word malware-family label before it is kept.
MIN_FAMILY_ENGINES = 3

_STAT_KEYS = ("malicious", "suspicious", "harmless", "undetected")
#: VirusTotal has ~100 engines. A count beyond this is garbage, and unclamped it
#: overflows the score arithmetic (`1e308` did, and escaped as OverflowError).
MAX_ENGINE_COUNT = 10_000


@dataclass(frozen=True, slots=True)
class Assessment:
    verdict: str
    score: int | None
    engines_answered: int
    malicious: int
    suspicious: int
    popular: bool
    popular_override: bool


def assess(stats: dict[str, Any] | None, popularity_ranks: dict[str, Any] | None = None) -> Assessment:
    """This source's verdict and 0-100 score from `last_analysis_stats`.

    Not "malicious/total": with ~90 engines, 14 detections is 15% and would read
    as benign. Counts are compared to thresholds, then saturated into a score.
    """
    stats = stats or {}
    counts = {k: _count(stats.get(k)) for k in _STAT_KEYS}
    answered = sum(counts.values())
    malicious, suspicious = counts["malicious"], counts["suspicious"]
    ranks = [v.get("rank") if isinstance(v, dict) else v for v in (popularity_ranks or {}).values()]
    popular = sum(1 for r in ranks if isinstance(r, int) and 0 < r <= POPULAR_RANK) >= POPULAR_LISTS

    if answered == 0:
        return Assessment("unknown", None, 0, 0, 0, popular, False)

    weighted = malicious + 0.5 * suspicious
    score = min(100, round(100 * weighted / SATURATION))
    if malicious >= MALICIOUS_AT:
        verdict = "malicious"
    elif malicious >= 1 or suspicious >= SUSPICIOUS_ENGINES:
        verdict = "suspicious"
    else:
        verdict = "benign"

    override = False
    if popular and verdict == "suspicious" and malicious <= POPULAR_OVERRIDE_MAX_MALICIOUS:
        verdict, score, override = "benign", min(score, POPULAR_SCORE_CAP), True
    return Assessment(verdict, score, answered, malicious, suspicious, popular, override)


# ---------------------------------------------------------------- helpers
def _count(value: Any) -> int:
    """A non-negative engine count, or 0 for anything that is not a sane number."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0
    if isinstance(value, float) and not math.isfinite(value):
        return 0
    return max(0, min(int(value), MAX_ENGINE_COUNT))


def _clean_stats(stats: Any) -> dict[str, int]:
    if not isinstance(stats, dict):
        return {}
    return {str(k): _count(v) for k, v in stats.items()
            if isinstance(v, int | float) and not isinstance(v, bool)}


def _flagged_engines(results: Any, cap: int = 40) -> list[dict[str, str]]:
    """The engines that objected, by name - "who said so" is the evidence."""
    if not isinstance(results, dict):
        return []
    flagged = [
        {"engine": str(r.get("engine_name") or name), "category": r["category"],
         "result": str(r.get("result") or "")}
        for name, r in results.items()
        if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious")
    ]
    return sorted(flagged, key=lambda f: (f["category"] != "malicious", f["engine"].lower()))[:cap]


def _dns(records: Any, *types: str) -> list[dict[str, Any]]:
    if not isinstance(records, list):
        return []
    return [r for r in records if isinstance(r, dict) and r.get("type") in types]


def _ranks(popularity: Any) -> dict[str, int]:
    if not isinstance(popularity, dict):
        return {}
    return {str(k): int(v["rank"]) for k, v in popularity.items()
            if isinstance(v, dict) and isinstance(v.get("rank"), int)}


_REDACTED = re.compile(r"redact|privacy|proxy|protected|whoisguard|withheld|not disclosed|data protected",
                       re.I)


def _registrant_org(whois: Any) -> str | None:
    """`Registrant Organization:` from a raw WHOIS blob, unless it is a privacy service."""
    if not isinstance(whois, str):
        return None
    match = re.search(r"^Registrant Organi[sz]ation:\s*(.+)$", whois, re.M | re.I)
    if not match:
        return None
    org = match.group(1).strip()
    if not org or _REDACTED.search(org):
        return None
    # VirusTotal replaces redacted names with a short hex digest of them
    # (seen on google.com: `3307059bbb3149c4`). That is not an organisation.
    if re.fullmatch(r"[0-9a-f]{12,64}", org, re.I):
        return None
    return org[:256]


# -------------------------------------------------------------------- facts
def ip_facts(a: dict[str, Any]) -> dict[str, Any]:
    country, continent = a.get("country"), a.get("continent")
    facts: dict[str, Any] = {
        "asn": a.get("asn") if isinstance(a.get("asn"), int) and not isinstance(a.get("asn"), bool) else None,
        "as_owner": a.get("as_owner"),
        "network": a.get("network"),
        "country": country if isinstance(country, str) and len(country) == 2 else None,
        "continent": continent if isinstance(continent, str) and len(continent) == 2 else None,
        "rir": a.get("regional_internet_registry"),
    }
    return {k: v for k, v in facts.items() if v not in (None, "")}


def domain_facts(a: dict[str, Any]) -> dict[str, Any]:
    now = dt.datetime.now(UTC)
    registered = to_datetime(a.get("creation_date"))
    expires = to_datetime(a.get("expiration_date"))
    # The contract rejects an impossible date; one bad date from a source must not
    # cost the whole observation, so drop it rather than pass it on.
    if registered and registered > now:
        registered = None
    if registered and expires and expires < registered:
        expires = None

    records = a.get("last_dns_records")
    cert = as_dict(a.get("last_https_certificate"))
    ranks = _ranks(a.get("popularity_ranks"))
    categories = a.get("categories")
    facts: dict[str, Any] = {
        "registrar": a.get("registrar"),
        "registered_at": registered,
        "expires_at": expires,
        "registrant_org": _registrant_org(a.get("whois")),
        "nameservers": [h for r in _dns(records, "NS") if (h := hostname(r.get("value")))],
        "mx_records": [h for r in _dns(records, "MX") if (h := hostname(r.get("value")))],
        "resolved_ips": [str(r["value"]).strip().lower() for r in _dns(records, "A", "AAAA") if r.get("value")],
        "categories": sorted({str(v) for v in categories.values() if v}) if isinstance(categories, dict) else [],
        "popularity_rank": min(ranks.values()) if ranks else None,
        "cert_subject": dig(cert, "subject", "CN"),
        "cert_issuer": dig(cert, "issuer", "O") or dig(cert, "issuer", "CN"),
        "cert_valid_from": to_datetime(dig(cert, "validity", "not_before")),
    }
    return {k: v for k, v in facts.items() if v not in (None, "", [], {})}


def file_facts(a: dict[str, Any]) -> dict[str, Any]:
    stats = _clean_stats(a.get("last_analysis_stats"))
    answered = sum(stats.get(k, 0) for k in _STAT_KEYS)
    threat = as_dict(a.get("popular_threat_classification"))
    # Vendor labels include one-off noise (`r023c0dfh26`, count 2 of 65 engines).
    # Keep a label if several engines agree, or if it is a plain word.
    families = sorted(
        (x for x in (threat.get("popular_threat_name") or [])
         if isinstance(x, dict) and isinstance(x.get("value"), str) and x["value"]
         and (int(x.get("count") or 0) >= MIN_FAMILY_ENGINES or x["value"].isalpha())),
        key=lambda x: -int(x.get("count") or 0),
    )
    names = [n for n in [a.get("meaningful_name"), *(a.get("names") or [])] if isinstance(n, str) and n]
    yara = a.get("crowdsourced_yara_results")
    signature = as_dict(a.get("signature_info"))
    signers = signature.get("signers")
    facts: dict[str, Any] = {
        "md5": a.get("md5"), "sha1": a.get("sha1"), "sha256": a.get("sha256"),
        "ssdeep": a.get("ssdeep"),
        "size_bytes": a.get("size") if isinstance(a.get("size"), int) else None,
        "file_type": a.get("type_description"),
        "magic": a.get("magic"),
        "names": list(dict.fromkeys(names)),
        "threat_label": threat.get("suggested_threat_label"),
        "malware_families": [str(x["value"]) for x in families[:5]],
        "signer": signers[:256] if isinstance(signers, str) and signers else None,
        # Only ever assert True: an unsigned file and "VT did not parse a signature"
        # are indistinguishable here, and claiming False would be a guess.
        "is_signed": True if signature.get("verified") == "Signed" else None,
        "yara_rules": [str(r["rule_name"]) for r in yara if isinstance(r, dict) and r.get("rule_name")]
        if isinstance(yara, list) else [],
        "detection_ratio": f"{stats.get('malicious', 0)}/{answered}" if 0 < answered <= 9999 else None,
        "first_submitted": to_datetime(a.get("first_submission_date")),
    }
    return {k: v for k, v in facts.items() if v not in (None, "", [], {})}


# ----------------------------------------------------------------- evidence
def _common_evidence(a: dict[str, Any], ranks: dict[str, int]) -> dict[str, Any]:
    return {
        "stats": _clean_stats(a.get("last_analysis_stats")),
        "reputation": a.get("reputation") if isinstance(a.get("reputation"), int) else None,
        "tags": [str(t) for t in (a.get("tags") or [])][:30],
        "flagged_by": _flagged_engines(a.get("last_analysis_results")),
        "popularity_ranks": ranks,
        # Named in observations._VOLATILE_KEYS, so it is stored but cannot make an
        # unchanged answer look like a new one.
        "last_analysis_date": to_iso(a.get("last_analysis_date")),
        "volatile": {
            "total_votes": a.get("total_votes"),
            "times_submitted": a.get("times_submitted"),
            "last_modification_date": to_iso(a.get("last_modification_date")),
            "last_submission_date": to_iso(a.get("last_submission_date")),
        },
    }


def _type_evidence(t: IocType, a: dict[str, Any]) -> dict[str, Any]:
    if t in (IocType.IPV4, IocType.IPV6):
        cert = as_dict(a.get("last_https_certificate"))
        return {
            "jarm": a.get("jarm"),
            "first_seen": to_iso(a.get("first_seen_date")),
            "certificate": {
                "subject_cn": dig(cert, "subject", "CN"),
                "issuer": dig(cert, "issuer", "O") or dig(cert, "issuer", "CN"),
                "not_before": dig(cert, "validity", "not_before"),
                "not_after": dig(cert, "validity", "not_after"),
                "thumbprint_sha256": cert.get("thumbprint_sha256"),
            } if cert else None,
        }
    if t is IocType.DOMAIN:
        return {
            "tld": a.get("tld"),
            "whois_date": to_iso(a.get("whois_date")),
            "first_seen": to_iso(a.get("first_seen_date")),
            "dns_records": [
                {"type": r.get("type"), "value": r.get("value"), "ttl": r.get("ttl")}
                for r in (a.get("last_dns_records") or []) if isinstance(r, dict)
            ][:30],
            "dns_records_date": to_iso(a.get("last_dns_records_date")),
            "categories": a.get("categories") if isinstance(a.get("categories"), dict) else {},
        }
    if t in _HASHES:
        threat = as_dict(a.get("popular_threat_classification"))
        sandboxes = as_dict(a.get("sandbox_verdicts"))
        return {
            "type_tag": a.get("type_tag"),
            "threat_categories": [x.get("value") for x in (threat.get("popular_threat_category") or []) if isinstance(x, dict)][:5],
            "sandbox_verdicts": {k: v.get("category") for k, v in sandboxes.items() if isinstance(v, dict)},
            "sigma": a.get("sigma_analysis_stats"),
            "ids": a.get("crowdsourced_ids_stats"),
            "packers": a.get("packers") if isinstance(a.get("packers"), dict) else {},
            "imphash": dig(a, "pe_info", "imphash"),
            "tlsh": a.get("tlsh"),
            "signature_info": a.get("signature_info") if isinstance(a.get("signature_info"), dict) else {},
            "first_submission": to_iso(a.get("first_submission_date")),
        }
    # URL
    return {
        "url": a.get("url"),
        "final_url": a.get("last_final_url"),
        "title": a.get("title") or None,
        "threat_names": [str(n) for n in (a.get("threat_names") or [])][:10],
        "categories": a.get("categories") if isinstance(a.get("categories"), dict) else {},
        "first_submission": to_iso(a.get("first_submission_date")),
    }


# ---------------------------------------------------------------- summaries
def _summary(t: IocType, a: dict[str, Any], v: Assessment) -> str:
    if v.engines_answered == 0:
        return "VirusTotal has this indicator but no engine has analysed it yet."
    subject = {IocType.DOMAIN: "domain", IocType.URL: "URL"}.get(t, "file" if t in _HASHES else "address")
    text = f"{v.malicious} of {v.engines_answered} engines flagged this {subject} as malicious"
    text += f" ({v.suspicious} suspicious)." if v.suspicious else "."
    if v.popular_override:
        text += " It ranks in the top 1,000 on several popularity lists, so the few detections are treated as false positives."
    if t in (IocType.IPV4, IocType.IPV6):
        owner, asn, country = a.get("as_owner"), a.get("asn"), a.get("country")
        if owner:
            text += f" Owner: {owner}" + (f" (AS{asn}" + (f", {country})" if country else ")") if asn else "") + "."
    elif t is IocType.DOMAIN:
        registered = to_datetime(a.get("creation_date"))
        if a.get("registrar"):
            text += f" Registrar: {a['registrar']}" + (f", registered {registered.date()}." if registered else ".")
    elif t in _HASHES:
        label = dig(a, "popular_threat_classification", "suggested_threat_label")
        kind, size = a.get("type_description"), a.get("size")
        bits = [b for b in (label and f"label {label}", kind, isinstance(size, int) and f"{size / 1e6:.1f} MB") if b]
        if bits:
            text += " " + "; ".join(bits) + "."
    elif a.get("threat_names"):
        text += " Threat names: " + ", ".join(str(n) for n in a["threat_names"][:3]) + "."
    return text[:2000]


_GUI = {"ip": "ip-address", "domain": "domain", "file": "file", "url": "url"}


def _gui_url(indicator: Indicator, object_id: str) -> str:
    kind = ("ip" if indicator.type in (IocType.IPV4, IocType.IPV6)
            else "domain" if indicator.type is IocType.DOMAIN
            else "file" if indicator.type in _HASHES else "url")
    return f"https://www.virustotal.com/gui/{_GUI[kind]}/{quote(object_id, safe='')}"


# ---------------------------------------------------------- tier-1 relations
def object_relations(indicator: Indicator, a: dict[str, Any]) -> list[Relation]:
    """Edges the object response itself asserts.

    Only a domain has any: its A/AAAA records and its nameservers. Everything
    else VirusTotal knows about how things connect needs a separate request
    (`fetch_relations`). A registrar is an entity, not an indicator, so it stays
    a fact (`domain_facts`) rather than an edge.
    """
    if indicator.type is not IocType.DOMAIN:
        return []
    dns_date = to_iso(a.get("last_dns_records_date"))
    out: list[Relation] = []
    for record in _dns(a.get("last_dns_records"), "A", "AAAA")[:20]:
        value = str(record.get("value") or "").strip()
        if value:
            out.append(Relation(
                rel_type=RelType.RESOLVES_TO, target_value=value,
                target_type=IocType.IPV6 if ":" in value else IocType.IPV4, confidence=80,
                attributes={"ttl": record.get("ttl"), "observed": dns_date, "record": record["type"]},
            ))
    for record in _dns(a.get("last_dns_records"), "NS")[:10]:
        if host := hostname(record.get("value")):
            out.append(Relation(
                rel_type=RelType.USES_NAMESERVER, target_value=host, target_type=IocType.DOMAIN,
                confidence=80, attributes={"ttl": record.get("ttl"), "observed": dns_date},
            ))
    return out


# ------------------------------------------------------------ object parser
def parse_object(indicator: Indicator, payload: dict[str, Any], *, latency_ms: int | None = None) -> Observation:
    """A decoded 200 response -> a validated `Observation`. Raises on a malformed
    payload; `VirusTotalAdapter.fetch` turns that into an `error` observation."""
    data = payload["data"]
    a = data["attributes"]
    ranks = _ranks(a.get("popularity_ranks"))
    stats = _clean_stats(a.get("last_analysis_stats"))
    verdict = assess(stats, ranks)

    if indicator.type in (IocType.IPV4, IocType.IPV6):
        facts = ip_facts(a)
    elif indicator.type is IocType.DOMAIN:
        facts = domain_facts(a)
    elif indicator.type in _HASHES:
        facts = file_facts(a)
    else:
        facts = {}  # URLs have no fact table; everything lives in `evidence`

    return validate_observation(SPEC.slug, {
        "status": "ok",
        "verdict": verdict.verdict,
        "score": verdict.score,
        "summary": _summary(indicator.type, a, verdict),
        "facts": facts,
        "evidence": {**_common_evidence(a, ranks), **_type_evidence(indicator.type, a)},
        "raw": payload,
        "relations": [r.model_dump() for r in object_relations(indicator, a)],
        "evidence_url": _gui_url(indicator, str(data.get("id") or indicator.value)),
        "is_live": True,
        "latency_ms": latency_ms if latency_ms is not None else 0,
        "http_status": 200,
    }, indicator.type)


# ------------------------------------------------------- tier-2 relation pages
def _page_meta(payload: dict[str, Any]) -> tuple[int | None, str | None]:
    """`(total, next_cursor)`, each None unless it is something the contract accepts.
    A corrupted `count: -3` or a 100 KB cursor used to fail validation when the
    page result was built, outside the guarded block, and escaped as an exception."""
    meta = as_dict(payload.get("meta"))
    count, cursor = meta.get("count"), meta.get("cursor")
    total = count if isinstance(count, int) and not isinstance(count, bool) and 0 <= count <= 10**9 else None
    return total, cursor if isinstance(cursor, str) and 0 < len(cursor) <= 4096 else None


def parse_resolutions(indicator: Indicator, payload: dict[str, Any]) -> tuple[list[Relation], int | None, str | None]:
    """Domain -> its IPs; IP -> every domain that has resolved to it (co-hosting)."""
    subject_is_ip = indicator.type in (IocType.IPV4, IocType.IPV6)
    relations: list[Relation] = []
    for item in payload.get("data") or []:
        a = as_dict(dig(item, "attributes"))
        target = a.get("host_name") if subject_is_ip else a.get("ip_address")
        target_stats = a.get("host_name_last_analysis_stats" if subject_is_ip else "ip_address_last_analysis_stats")
        if not isinstance(target, str) or not target.strip():
            continue
        relations.append(Relation(
            rel_type=RelType.RESOLVES_TO, target_value=target.strip(),
            # host --resolves-to--> ip. Looking up the IP, the host is the source.
            direction="in" if subject_is_ip else "out", confidence=80,
            attributes={"observed": to_iso(a.get("date")), "resolver": a.get("resolver"),
                        "vt_last_analysis_stats": _clean_stats(target_stats)},
        ))
    total, cursor = _page_meta(payload)
    return relations, total, cursor


def parse_communicating_files(payload: dict[str, Any]) -> tuple[list[Relation], int | None, str | None]:
    """Files that talk to the looked-up domain/IP. The file objects arrive in full
    (~24 KB each), so the useful part - the typed file facts - rides along on the
    relation and the rest is dropped rather than stored 10 times over."""
    relations: list[Relation] = []
    for item in payload.get("data") or []:
        sha256 = item.get("id") if isinstance(item, dict) else None
        a = as_dict(dig(item, "attributes"))
        if not isinstance(sha256, str) or not sha256:
            continue
        stats = _clean_stats(a.get("last_analysis_stats"))
        relations.append(Relation(
            rel_type=RelType.COMMUNICATES_WITH, target_value=sha256, target_type=IocType.SHA256,
            direction="in", confidence=75,
            target_facts=file_facts({**a, "sha256": a.get("sha256") or sha256}),
            attributes={"vt_last_analysis_stats": stats, "first_submitted": to_iso(a.get("first_submission_date")),
                        "sandbox_verdicts": {k: v.get("category") for k, v in (a.get("sandbox_verdicts") or {}).items()
                                             if isinstance(v, dict)}},
        ))
    total, cursor = _page_meta(payload)
    return relations, total, cursor


def parse_mitre_trees(payload: dict[str, Any]) -> tuple[list[Relation], int | None, str | None]:
    """ATT&CK techniques a file's sandbox behaviour maps to (CAPA, CAPE, ...).

    One relation per technique, however many sandboxes agree: which tactics and
    which sandboxes saw it are attributes. Corroboration by a second sandbox is
    worth knowing.
    """
    found: dict[str, dict[str, Any]] = {}
    for sandbox, tree in (payload.get("data") or {}).items():
        for tactic in dig(tree, "tactics", default=[]) or []:
            label = f"{tactic.get('id')} {tactic.get('name')}".strip()
            for technique in tactic.get("techniques") or []:
                tid = technique.get("id")
                if not isinstance(tid, str) or not tid:
                    continue
                entry = found.setdefault(tid, {"name": technique.get("name"), "tactics": set(), "seen_in": set()})
                entry["tactics"].add(label)
                entry["seen_in"].add(str(sandbox))
    relations = [
        Relation(
            rel_type=RelType.USES, target_value=tid, target_type=IocType.ATTACK_TECHNIQUE, direction="out",
            confidence=60 + 10 * min(len(e["seen_in"]) - 1, 2),
            attributes={"name": e["name"], "tactics": sorted(e["tactics"]), "seen_in": sorted(e["seen_in"])},
        )
        for tid, e in sorted(found.items())
    ]
    return relations, len(relations), None


def parse_file_relations(group: str, payload: dict[str, Any]) -> tuple[list[Relation], int | None, str | None]:
    """What a file did in VirusTotal's sandboxes: the domains, IPs and URLs it contacted
    (`file --communicates-with--> host`) and the files it wrote to disk (`file --drops--> file`).

    A sandbox run also contacts the operating system's own services (time.windows.com,
    www.msftncsi.com, CDN addresses): real contacts, not C2. They are kept; each edge carries the
    target's own detection stats, so a C2 (facaai3.com: 14 engines) stands out from that noise.
    A target layer 0 does not accept as an indicator is skipped, so one odd name cannot lose the page."""
    relations: list[Relation] = []
    for item in payload.get("data") or []:
        a = as_dict(dig(item, "attributes"))
        target = a.get("url") if group == "contacted_urls" else item.get("id") if isinstance(item, dict) else None
        if not isinstance(target, str) or not target.strip() or detect(target).type is IocType.KEYWORD:
            continue
        stats = {"vt_last_analysis_stats": _clean_stats(a.get("last_analysis_stats"))}
        if group == "dropped_files":
            relations.append(Relation(
                rel_type=RelType.DROPS, target_value=target, target_type=IocType.SHA256, direction="out",
                confidence=75, attributes={**stats, "first_submitted": to_iso(a.get("first_submission_date"))},
                # a file VirusTotal never analysed comes back as its id alone: no facts to give
                target_facts=file_facts({**a, "sha256": a.get("sha256") or target}) if a else {}))
        else:
            relations.append(Relation(rel_type=RelType.COMMUNICATES_WITH, target_value=target.strip(),
                                      direction="out", confidence=70, attributes=stats))
    total, cursor = _page_meta(payload)
    return relations, total, cursor


# ------------------------------------------------------------------ the adapter
def _url_id(url: str) -> str:
    """VirusTotal identifies a URL by its unpadded url-safe base64."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotalAdapter:
    """Fetch + parse for VirusTotal. One instance is safe to share across threads
    (httpx.Client is), holds no key and no database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._base = base_url.rstrip("/")

    # ---- contract
    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    def fetch(self, indicator: Indicator, *, api_key: str | None) -> Observation:
        """One request for the object. Never raises."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        reply = self._get(self._object_path(indicator), api_key or "")
        if isinstance(reply, Observation):
            return reply
        status, body, latency = reply.status, reply.body, reply.latency_ms
        if status != 200:
            return self._map_status(reply, what=indicator.value)
        try:
            return parse_object(indicator, body, latency_ms=latency)
        except Exception as exc:
            return non_answer(
                SPEC, "error",
                f"VirusTotal answered but the response could not be understood: {type(exc).__name__}: {str(exc)[:300]}",
                http_status=200, latency_ms=latency, is_live=True,
                raw=body if isinstance(body, dict) else None,
            )

    def fetch_relations(
        self, indicator: Indicator, group: str, *, api_key: str | None,
        cursor: str | None = None, limit: int = 10,
    ) -> RelationPage:
        """One page of one relationship group. `group` is `resolutions`, `communicating_files`
        (domain/IP), `mitre` or one of `FILE_GROUPS` (file). Never raises."""
        def page(status: str, summary: str, **kw: Any) -> RelationPage:
            return RelationPage(source=SPEC.slug, group=group, status=status,  # type: ignore[arg-type]
                                summary=summary, **kw)

        path = self._relation_path(indicator, group)
        if path is None:
            return page("unsupported", f"VirusTotal has no '{group}' group for {indicator.type.value} indicators.")
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return page(blocked.status, blocked.summary)

        params: dict[str, Any] = {} if group == "mitre" else {"limit": max(1, min(int(limit), 40))}
        if cursor:
            params["cursor"] = cursor
        reply = self._get(path, api_key or "", params=params)
        if isinstance(reply, Observation):
            return page(reply.status, reply.summary, is_live=reply.is_live,
                        latency_ms=reply.latency_ms, http_status=reply.http_status)
        status, body, latency = reply.status, reply.body, reply.latency_ms
        if status != 200:
            mapped = self._map_status(reply, what=f"{indicator.value} {group}")
            return page(mapped.status, mapped.summary, is_live=True, latency_ms=latency, http_status=status)
        try:
            if group == "resolutions":
                relations, total, next_cursor = parse_resolutions(indicator, body)
            elif group == "communicating_files":
                relations, total, next_cursor = parse_communicating_files(body)
            elif group in FILE_GROUPS:
                relations, total, next_cursor = parse_file_relations(group, body)
            else:
                relations, total, next_cursor = parse_mitre_trees(body)
            shown = f"{len(relations)} of {total}" if total is not None else str(len(relations))
            return page("ok", f"{shown} {group.replace('_', ' ')} for {indicator.value}.",
                        total=total, next_cursor=next_cursor, relations=relations,
                        is_live=True, latency_ms=latency, http_status=200)
        except Exception as exc:
            return page("error", f"VirusTotal {group} could not be understood: {type(exc).__name__}: {str(exc)[:300]}",
                        is_live=True, latency_ms=latency, http_status=200)

    # ---- paths
    def _object_path(self, indicator: Indicator) -> str:
        t, v = indicator.type, indicator.value
        if t in (IocType.IPV4, IocType.IPV6):
            return f"/ip_addresses/{quote(v, safe=':')}"
        if t is IocType.DOMAIN:
            return f"/domains/{quote(v, safe='')}"
        if t in _HASHES:
            return f"/files/{quote(v, safe='')}"
        return f"/urls/{_url_id(v)}"

    def relation_groups(self, indicator: Indicator) -> tuple[str, ...]:
        """The groups `fetch_relations` serves for this kind of indicator (for "expand" menus)."""
        return tuple(g for g in ("resolutions", "communicating_files", "mitre", *FILE_GROUPS)
                     if self._relation_path(indicator, g))

    def _relation_path(self, indicator: Indicator, group: str) -> str | None:
        t, v = indicator.type, indicator.value
        if group == "mitre":
            return f"/files/{quote(v, safe='')}/behaviour_mitre_trees" if t in _HASHES else None
        if group in FILE_GROUPS:
            return f"/files/{quote(v, safe='')}/{group}" if t in _HASHES else None
        if group not in ("resolutions", "communicating_files"):
            return None
        if t is IocType.DOMAIN:
            return f"/domains/{quote(v, safe='')}/{group}"
        if t in (IocType.IPV4, IocType.IPV6):
            return f"/ip_addresses/{quote(v, safe=':')}/{group}"
        return None

    # ---- http
    def _get(self, path: str, api_key: str, *, params: dict[str, Any] | None = None) -> Reply | Observation:
        """One timed GET (shared `fetch_json`): a `Reply`, or a ready-made non-answer."""
        return fetch_json(SPEC, self._client, self._base + path,
                          headers={"x-apikey": api_key, "accept": "application/json"}, params=params)

    def _map_status(self, reply: Reply, *, what: str) -> Observation:
        return map_status(SPEC, reply, what=what, error_of=_error_of)


def _error_of(body: Any) -> tuple[str, str]:
    """VirusTotal nests its error under `error`: `{"error": {"code", "message"}}`."""
    return str(dig(body, "error", "code", default="") or ""), str(dig(body, "error", "message", default="") or "")
