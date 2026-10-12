"""AlienVault OTX adapter (`/api/v1/indicators`).

The third adapter, and the most different: OTX is neither an engine farm (VirusTotal)
nor a complaint database (AbuseIPDB). It is a community library of *pulses* - threat
reports, each a curated (or auto-generated) list of indicators with labels attached.
An indicator "in OTX" means somebody put it in a report. Three measured facts about the
real service decide the design:

  1. **The key is optional.** The same lookup returns byte-identical 200 responses with
     no key, a real key and a wrong key [measured 2026-09-20]. So OTX works in zero-key
     mode (ADR 0003), a bad key is undetectable from the response, and the key is sent
     only when there is one.
  2. **There is no 404.** An unknown hash returns 200 with `pulse_info.count == 0`. Zero
     pulses is silence - `unknown`, like AbuseIPDB - never `not_found`, never `benign`.
  3. **Pulses are mostly labels, not prose.** 3 of 4 pulses on the test domain have no
     description. What they carry is structured: adversary, malware families, TLP,
     targeted countries, ATT&CK ids. Those go to `entities` and `evidence`, not to text.

It also carries the signal GreyNoise's RIOT set was meant to give: a `validation` list
that marks whitelisted addresses, "Known False Positive" and popular domains (Alexa /
Akamai rank). That is this source's benign-infrastructure evidence.
"""

from __future__ import annotations

import re
from typing import Any, ClassVar, Literal
from urllib.parse import quote

import httpx

from ..indicators import Indicator, IocType, RelType
from ..validation.contracts import (
    TLP_ORDER,
    EntityKind,
    EntityMention,
    Observation,
    Relation,
    RelationPage,
    validate_observation,
)
from .base import Reply, SourceSpec, fetch_json, map_status, non_answer, precheck
from .parsing import as_dict, as_list, dig, hostname, non_negative_int, to_iso

BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

SPEC = SourceSpec(
    slug="otx",
    name="AlienVault OTX",
    category="reputation",
    homepage="https://otx.alienvault.com",
    description=(
        "Community threat-intelligence pulses: which reports mention an indicator, and the "
        "adversary, malware families and TLP attached to them; plus passive DNS and URLs."
    ),
    # Optional: lookups work without a key (measured). The key is sent when present.
    requires_api_key=False,
    api_key_env="OTX_API_KEY",
    # Grade C: fairly reliable but uneven. Auto-generated feeds ("Twitter Feed - ...")
    # share the platform with carefully attributed reports, and pulses can list benign
    # infrastructure. Below VirusTotal and AbuseIPDB on every fact they also know.
    reliability_grade="C",
    weight=0.8,
    rate_limit_per_min=60,   # [assumed] no rate-limit headers are returned, keyed or not
    rate_limit_per_day=None,
    # Measured 2026-09-30, `general` keyless: 8.8.8.8 3.3 s, an md5 6.3 s, facaai3.com 24.8 s, a
    # Talos-cited sha256 > 60 s. The 15 s default cut the domain; 40 s stays under the 45 s lookup cap.
    timeout_seconds=40,
)

SUPPORTED: frozenset[IocType] = frozenset({
    IocType.IPV4, IocType.IPV6, IocType.DOMAIN, IocType.URL,
    IocType.MD5, IocType.SHA1, IocType.SHA256,
})
_HASHES = frozenset({IocType.MD5, IocType.SHA1, IocType.SHA256})
_IPS = frozenset({IocType.IPV4, IocType.IPV6})

# ------------------------------------------------------------------ policy
# What OTX's numbers MEAN, in one place. This source's verdict only.
#: Score contribution per pulse (up to `PULSE_CAP` of them) and per *attributed* pulse.
PER_PULSE = 15
PULSE_CAP = 4
PER_ATTRIBUTED = 30
ATTRIBUTED_CAP = 2
#: A pulse that names an adversary or a malware family is a curated attribution: an
#: analyst tied this indicator to a named campaign. One such pulse is enough for
#: `malicious`; unattributed pulses need to be numerous.
ATTRIBUTED_MALICIOUS_AT = 1
PULSES_MALICIOUS_AT = 5
#: `validation` sources that say "this is benign infrastructure", and the score caps.
BENIGN_SOURCES = frozenset({"whitelist", "false_positive", "alexa", "akamai", "majestic", "umbrella",
                            "tranco", "ad_network", "cdn", "dynamic_dns_whitelist"})
BENIGN_SCORE_CAP = 10
#: Whitelisted AND named in an attributed pulse: a compromised popular host is real, so
#: surface the conflict as `suspicious` (capped) rather than hiding it as benign.
CONFLICT_SCORE_CAP = 30

MAX_PULSES_KEPT = 50
MAX_COUNT = 10_000_000
RECORD_CAP = 100
_ASN = re.compile(r"^AS(\d{1,10})\s*(.*)$", re.I)
_PLACEHOLDER = frozenset({"", "-", "n/a", "none", "unknown"})


def _clean_name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return None if text.lower() in _PLACEHOLDER else text[:200]


# ------------------------------------------------------------------- pulses
def compact_pulse(pulse: Any) -> dict[str, Any] | None:
    """One pulse reduced to what an analyst and the graph use. Drops the counters that
    drift constantly (followers, votes, exports) and the author's avatar and profile:
    the handle is public, the rest is not ours to store."""
    p = as_dict(pulse)
    pulse_id = p.get("id")
    if not isinstance(pulse_id, str) or not pulse_id:
        return None
    families = [n for m in as_list(p.get("malware_families"))
                if (n := _clean_name(as_dict(m).get("display_name") or as_dict(m).get("id")))]
    attack = [str(a.get("id") if isinstance(a, dict) else a) for a in as_list(p.get("attack_ids"))
              if (a.get("id") if isinstance(a, dict) else a)]
    author = p.get("author")
    return {
        "id": pulse_id,
        "name": str(p.get("name") or "")[:200],
        "url": f"https://otx.alienvault.com/pulse/{pulse_id}",
        "created": to_iso(p.get("created")),
        "modified": to_iso(p.get("modified")),
        "tlp": str(p.get("TLP") or "").lower() or None,
        "author": (as_dict(author).get("username") if isinstance(author, dict) else author) or None,
        "adversary": _clean_name(p.get("adversary")),
        "malware_families": list(dict.fromkeys(families)),
        "attack_ids": attack[:20],
        "tags": [str(t)[:60] for t in as_list(p.get("tags"))][:15],
        "targeted_countries": [str(c)[:60] for c in as_list(p.get("targeted_countries"))][:15],
        "industries": [str(i)[:60] for i in as_list(p.get("industries"))][:15],
        "references": [str(r)[:300] for r in as_list(p.get("references"))][:3],
        "indicator_count": non_negative_int(p.get("indicator_count"), maximum=MAX_COUNT),
    }


def pulse_tlp(pulses: list[Any]) -> str:
    """The most restricted TLP among the pulses (ADR 0031). `white` is TLP 1.0's name for `clear`;
    a label we do not know reads as `amber`, so a typo can never make partner data public."""
    levels = [0]
    for p in pulses:
        label = str(as_dict(p).get("TLP") or "").strip().lower()
        label = "clear" if label == "white" else label
        if label:
            levels.append(TLP_ORDER.index(label) if label in TLP_ORDER else TLP_ORDER.index("amber"))
    return TLP_ORDER[max(levels)]


def _is_attributed(pulse: dict[str, Any]) -> bool:
    return bool(pulse["adversary"] or pulse["malware_families"])


def benign_context(validation: Any) -> tuple[bool, list[dict[str, str]]]:
    """`(is_benign_infrastructure, compact validation entries)`.

    OTX marks whitelisted IPs, accepted false positives and popular domains in
    `validation`. Any one of the sources in `BENIGN_SOURCES` is the signal."""
    entries = [
        {"source": str(as_dict(v).get("source") or ""), "name": str(as_dict(v).get("name") or "")[:120],
         "message": str(as_dict(v).get("message") or "")[:200]}
        for v in as_list(validation) if isinstance(v, dict)
    ][:20]
    return any(e["source"] in BENIGN_SOURCES for e in entries), entries


def assess(pulses: int, attributed: int, *, benign: bool) -> tuple[str, int | None]:
    """`(verdict, score)`. Silence is `unknown`; benign infrastructure is `benign` unless
    an attributed pulse disagrees, in which case the conflict is surfaced."""
    score = min(100, PER_PULSE * min(pulses, PULSE_CAP) + PER_ATTRIBUTED * min(attributed, ATTRIBUTED_CAP))
    if benign:
        if attributed:
            return "suspicious", min(score, CONFLICT_SCORE_CAP)
        return "benign", min(score, BENIGN_SCORE_CAP)
    if pulses == 0:
        return "unknown", None
    if attributed >= ATTRIBUTED_MALICIOUS_AT or pulses >= PULSES_MALICIOUS_AT:
        return "malicious", score
    return "suspicious", score


# -------------------------------------------------------------------- facts
def ip_facts(d: dict[str, Any]) -> dict[str, Any]:
    match = _ASN.match(str(d.get("asn") or "").strip())
    asn = int(match.group(1)) if match else None
    owner = re.sub(r"\s+", " ", match.group(2)).strip() if match else ""
    country, continent = d.get("country_code"), d.get("continent_code")
    facts: dict[str, Any] = {
        "asn": asn if asn is not None and asn <= 4_294_967_295 else None,
        "as_owner": owner[:256] or None,
        # OTX geolocation comes from a different database than the registries: it put
        # 154.23.182.117 in the US where VirusTotal and AbuseIPDB say HK. Grade C, so
        # it only ever fills a gap.
        "country": country.upper() if isinstance(country, str) and len(country) == 2 else None,
        "continent": continent.upper() if isinstance(continent, str) and len(continent) == 2 else None,
    }
    return {k: v for k, v in facts.items() if v not in (None, "")}


# ---------------------------------------------------------- entity mentions
def entity_mentions(pulses: list[dict[str, Any]]) -> list[EntityMention]:
    """Named actors and malware families, one mention each however many pulses say so
    (which pulses is an attribute). Compared case-insensitively."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for pulse in pulses:
        names = [(EntityKind.THREAT_ACTOR, pulse["adversary"], RelType.ATTRIBUTED_TO)] if pulse["adversary"] else []
        names += [(EntityKind.MALWARE_FAMILY, f, RelType.INDICATES) for f in pulse["malware_families"]]
        for kind, name, rel in names:
            entry = found.setdefault((kind.value, name.lower()), {"kind": kind, "name": name, "rel": rel, "pulses": []})
            entry["pulses"].append(pulse["id"])
    return [
        EntityMention(
            kind=e["kind"], name=e["name"], rel_type=e["rel"],
            # A curated attribution, corroborated by every extra pulse that repeats it.
            confidence=min(90, 60 + 10 * (len(e["pulses"]) - 1)),
            attributes={"pulses": e["pulses"][:10], "pulse_count": len(e["pulses"])},
        )
        for e in found.values()
    ]


# ------------------------------------------------------------------ summary
def _summary(indicator: Indicator, total: int, attributed: list[dict[str, Any]], benign: bool,
             entries: list[dict[str, str]]) -> str:
    if benign:
        # De-duplicated, order kept: google.com is "Whitelisted domain" twice.
        why = "; ".join(dict.fromkeys(e["name"] for e in entries if e["source"] in BENIGN_SOURCES and e["name"]))[:200]
        text = f"OTX marks this as benign infrastructure ({why})."
        if total:
            text += f" It is nonetheless named in {total} pulse{'s' if total != 1 else ''}"
            text += f", {len(attributed)} with a named adversary or malware family." if attributed else "."
        return text
    if total == 0:
        return ("Not in any OTX pulse. OTX only knows about indicators someone has reported, so this is "
                "silence, not proof of safety.")
    text = f"Named in {total} OTX pulse{'s' if total != 1 else ''}"
    if attributed:
        actors = sorted({p["adversary"] for p in attributed if p["adversary"]})
        families = sorted({f for p in attributed for f in p["malware_families"]})
        countries = sorted({c for p in attributed for c in p["targeted_countries"]})
        bits = [b for b in (actors and "adversary " + ", ".join(actors),
                            families and "malware " + ", ".join(families),
                            countries and "targeting " + ", ".join(countries)) if b]
        text += f", {len(attributed)} attributed ({'; '.join(bits)})."
    else:
        text += ", none attributing it to a named adversary or malware family (often auto-generated feeds)."
    return text[:2000]


_GUI = {IocType.IPV4: "ip", IocType.IPV6: "ip", IocType.DOMAIN: "domain", IocType.URL: "url"}


def _gui_url(indicator: Indicator) -> str:
    kind = "file" if indicator.type in _HASHES else _GUI[indicator.type]
    return f"https://otx.alienvault.com/indicator/{kind}/{quote(indicator.value, safe=':')}"


def parse_general(indicator: Indicator, payload: dict[str, Any], *, latency_ms: int | None = None) -> Observation:
    """A decoded 200 `general` response -> a validated `Observation`. Raises on a
    malformed payload; the adapter turns that into an `error` that keeps the raw body."""
    info = payload["pulse_info"]
    if not isinstance(info, dict):
        raise TypeError("pulse_info is not an object")
    pulses = [c for p in as_list(info.get("pulses"))[:MAX_PULSES_KEPT * 4] if (c := compact_pulse(p))]
    declared = non_negative_int(info.get("count"), maximum=MAX_COUNT)
    total = max(declared if declared is not None else 0, len(pulses))
    attributed = [p for p in pulses if _is_attributed(p)]
    benign, entries = benign_context(payload.get("validation"))
    verdict, score = assess(total, len(attributed), benign=benign)

    return validate_observation(SPEC.slug, {
        "status": "ok",
        "verdict": verdict,
        "score": score,
        "summary": _summary(indicator, total, attributed, benign, entries),
        "tlp": pulse_tlp(as_list(info.get("pulses"))),   # every pulse, not only the 50 kept
        "facts": ip_facts(payload) if indicator.type in _IPS else {},
        "evidence": {
            "pulse_count": total,
            "attributed_pulses": len(attributed),
            "benign_infrastructure": benign,
            "validation": entries,
            "false_positive_assessments": [
                {"assessment": as_dict(f).get("assessment"), "reported": to_iso(as_dict(f).get("report_date"))}
                for f in as_list(payload.get("false_positive")) if isinstance(f, dict)][:5],
            "pulses": pulses[:MAX_PULSES_KEPT],
            "otx_reputation": payload.get("reputation") if isinstance(payload.get("reputation"), int) else None,
        },
        "entities": [e.model_dump() for e in entity_mentions(pulses)],
        "raw": payload,
        "evidence_url": _gui_url(indicator),
        "is_live": True,
        "latency_ms": latency_ms if latency_ms is not None else 0,
        "http_status": 200,
    }, indicator.type)


# ------------------------------------------------------- tier-2 relation pages
def parse_passive_dns(indicator: Indicator, payload: dict[str, Any]) -> tuple[list[Relation], int | None, str | None]:
    """DNS history with real first/last-seen dates.

    A record is only an edge of the LOOKED-UP indicator if one end is that indicator;
    OTX also returns records about sibling names, which say nothing about it here.
      * domain subject: `hostname == subject`  A/AAAA -> resolves-to, NS -> uses-nameserver
      * IP subject:     `address  == subject`  A/AAAA -> resolves-to, the host pointing IN
    SOA is skipped (its address is the primary nameserver, which the NS records already give).
    """
    subject = indicator.value.lower()
    is_ip = indicator.type in _IPS
    seen: set[tuple[str, str, str]] = set()
    relations: list[Relation] = []
    direction: Literal["out", "in"]
    for rec in as_list(payload.get("passive_dns")):
        r = as_dict(rec)
        kind, host, address = str(r.get("record_type") or "").upper(), hostname(r.get("hostname")), str(r.get("address") or "").strip().lower()
        if not host or not address:
            continue
        if is_ip:
            if address != subject or kind not in ("A", "AAAA"):
                continue
            key, rel, target, direction = (kind, host, address), RelType.RESOLVES_TO, host, "in"
        else:
            if host != subject or kind not in ("A", "AAAA", "NS"):
                continue
            rel = RelType.USES_NAMESERVER if kind == "NS" else RelType.RESOLVES_TO
            key, target, direction = (kind, host, address), address.rstrip("."), "out"
        if key in seen:
            continue
        seen.add(key)
        relations.append(Relation(
            rel_type=rel, target_value=target, direction=direction, confidence=75,
            attributes={"record_type": kind, "first_seen": to_iso(r.get("first")), "last_seen": to_iso(r.get("last")),
                        "asn": r.get("asn") or None},
        ))
        if len(relations) >= RECORD_CAP:
            break
    return relations, non_negative_int(payload.get("count"), maximum=MAX_COUNT), None


def parse_url_list(payload: dict[str, Any]) -> tuple[list[Relation], int | None, str | None]:
    """URLs OTX has seen on the looked-up host: `url --hosted-on--> subject`."""
    relations: list[Relation] = []
    for item in as_list(payload.get("url_list")):
        i = as_dict(item)
        url = i.get("url")
        if not isinstance(url, str) or not url.strip():
            continue
        relations.append(Relation(
            rel_type=RelType.HOSTED_ON, target_value=url.strip(), target_type=IocType.URL, direction="in", confidence=70,
            attributes={"seen": to_iso(i.get("date")), "http_code": non_negative_int(i.get("httpcode"), maximum=999),
                        "safebrowsing_matches": len(as_list(dig(i, "result", "safebrowsing", "matches")))},
        ))
    total = non_negative_int(payload.get("full_size"), maximum=MAX_COUNT)
    page = non_negative_int(payload.get("page_num"), maximum=100_000)
    next_cursor = str(page + 1) if payload.get("has_next") is True and page is not None else None
    return relations, total, next_cursor


def parse_malware(payload: dict[str, Any]) -> tuple[list[Relation], int | None, str | None]:
    """Samples seen communicating with the host: `file --communicates-with--> subject`."""
    relations: list[Relation] = []
    for item in as_list(payload.get("data")):
        i = as_dict(item)
        digest = i.get("hash")
        if not isinstance(digest, str) or not digest.strip():
            continue
        detections = as_dict(i.get("detections"))
        label = next((str(v) for v in detections.values() if isinstance(v, str) and v.strip()), None)
        target = digest.strip().lower()
        facts = {"threat_label": label[:256]} if label else {}
        if len(target) == 64:
            facts["sha256"] = target
        relations.append(Relation(
            rel_type=RelType.COMMUNICATES_WITH, target_value=target, direction="in", confidence=70,
            target_facts=facts,
            attributes={"seen": to_iso(i.get("date") or i.get("datetime_int")),
                        "detections": {k: v for k, v in detections.items() if isinstance(v, str)}},
        ))
    return relations, non_negative_int(payload.get("count"), maximum=MAX_COUNT), None


def _error_of(body: Any) -> tuple[str, str]:
    """OTX (Django REST) reports `{"detail": "..."}`."""
    return "", str(as_dict(body).get("detail") or as_dict(body).get("error") or "")


# ------------------------------------------------------------------ adapter
class OTXAdapter:
    """Fetch + parse for OTX. Safe to share across threads; holds no key and no database."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._base = base_url.rstrip("/")

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    # ---- paths
    @staticmethod
    def _kind(indicator: Indicator) -> str:
        return {IocType.IPV4: "IPv4", IocType.IPV6: "IPv6", IocType.DOMAIN: "domain", IocType.URL: "url"}.get(
            indicator.type, "file")

    def _path(self, indicator: Indicator, section: str) -> str:
        return f"/{self._kind(indicator)}/{quote(indicator.value, safe=':' if indicator.type in _IPS else '')}/{section}"

    #: group -> (OTX section, subject types it applies to)
    _GROUPS: ClassVar[dict[str, tuple[str, frozenset[IocType]]]] = {
        "passive_dns": ("passive_dns", frozenset({IocType.DOMAIN, IocType.IPV4, IocType.IPV6})),
        "url_list": ("url_list", frozenset({IocType.DOMAIN, IocType.IPV4, IocType.IPV6})),
        "malware": ("malware", frozenset({IocType.DOMAIN, IocType.IPV4, IocType.IPV6})),
    }

    #: Groups OTX will not serve anonymously. Measured: `passive_dns` without a key is
    #: `429 "Anonymous access to this endpoint is limited. Please authenticate."`, and it
    #: is also OTX's slowest section (it timed out twice at 40 s even WITH a key). `general`,
    #: `url_list` and `malware` all answered anonymously.
    _KEY_REQUIRED: ClassVar[frozenset[str]] = frozenset({"passive_dns"})

    # ---- http
    def _get(self, path: str, api_key: str | None, *, params: dict[str, Any] | None = None) -> Reply | Observation:
        headers = {"Accept": "application/json"}
        if (api_key or "").strip():
            headers["X-OTX-API-KEY"] = api_key.strip()  # type: ignore[union-attr]
        return fetch_json(SPEC, self._client, self._base + path, headers=headers, params=params)

    def fetch(self, indicator: Indicator, *, api_key: str | None = None) -> Observation:
        """One request. Never raises. Works without a key."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        reply = self._get(self._path(indicator, "general"), api_key)
        if isinstance(reply, Observation):
            return reply
        if reply.status != 200:
            return map_status(SPEC, reply, what=indicator.value, error_of=_error_of)
        try:
            return parse_general(indicator, reply.body, latency_ms=reply.latency_ms)
        except Exception as exc:
            return non_answer(
                SPEC, "error",
                f"OTX answered but the response could not be understood: {type(exc).__name__}: {str(exc)[:300]}",
                http_status=200, latency_ms=reply.latency_ms, is_live=True,
                raw=reply.body if isinstance(reply.body, dict) else None,
            )

    def relation_groups(self, indicator: Indicator) -> tuple[str, ...]:
        """The groups `fetch_relations` serves for this kind of indicator (for "expand" menus)."""
        return tuple(g for g, (_section, types) in self._GROUPS.items() if indicator.type in types)

    def fetch_relations(self, indicator: Indicator, group: str, *, api_key: str | None = None,
                        cursor: str | None = None, limit: int = 10) -> RelationPage:
        """One page of one relationship group: `passive_dns`, `url_list` or `malware`."""
        def page(status: str, summary: str, **kw: Any) -> RelationPage:
            return RelationPage(source=SPEC.slug, group=group, status=status,  # type: ignore[arg-type]
                                summary=summary, **kw)

        section = self._GROUPS.get(group)
        if section is None or indicator.type not in section[1]:
            return page("unsupported", f"OTX has no '{group}' group for {indicator.type.value} indicators.")
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return page(blocked.status, blocked.summary)
        if group in self._KEY_REQUIRED and not (api_key or "").strip():
            return page("no_key", f"OTX serves '{group}' only to authenticated users and no {SPEC.api_key_env} "
                                  f"is configured, so it was not requested.")

        params: dict[str, Any] = {}
        if group == "url_list":
            page_no = int(cursor) if cursor and cursor.isdigit() else 1
            params = {"limit": max(1, min(int(limit), 50)), "page": max(1, page_no)}
        reply = self._get(self._path(indicator, section[0]), api_key, params=params or None)
        if isinstance(reply, Observation):
            return page(reply.status, reply.summary, is_live=reply.is_live, latency_ms=reply.latency_ms,
                        http_status=reply.http_status)
        if reply.status != 200:
            mapped = map_status(SPEC, reply, what=f"{indicator.value} {group}", error_of=_error_of)
            return page(mapped.status, mapped.summary, is_live=True, latency_ms=reply.latency_ms, http_status=reply.status)
        try:
            if group == "passive_dns":
                relations, total, next_cursor = parse_passive_dns(indicator, reply.body)
            elif group == "url_list":
                relations, total, next_cursor = parse_url_list(reply.body)
            else:
                relations, total, next_cursor = parse_malware(reply.body)
            shown = f"{len(relations)} of {total}" if total is not None else str(len(relations))
            return page("ok", f"{shown} {group.replace('_', ' ')} for {indicator.value}.", total=total,
                        next_cursor=next_cursor, relations=relations, is_live=True, latency_ms=reply.latency_ms,
                        http_status=200)
        except Exception as exc:
            return page("error", f"OTX {group} could not be understood: {type(exc).__name__}: {str(exc)[:300]}",
                        is_live=True, latency_ms=reply.latency_ms, http_status=200)


__all__ = ["SPEC", "SUPPORTED", "OTXAdapter", "assess", "benign_context", "compact_pulse", "entity_mentions",
           "parse_general", "parse_malware", "parse_passive_dns", "parse_url_list"]
