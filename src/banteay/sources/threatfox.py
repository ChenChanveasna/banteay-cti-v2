"""ThreatFox (abuse.ch): confirmed indicators, each tied to a malware family (ADR 0042).

What it is: a community database where researchers submit indicators they have confirmed - a botnet
C2 (`8.212.181.6:80`, Cobalt Strike), a payload-delivery domain, a sample's hash - with the malware
family (Malpedia's name), a threat type, a confidence level and dates. What it adds here: **who a C2
belongs to**. A C2 address often has no AbuseIPDB reports and few VirusTotal detections; ThreatFox
says "Cobalt Strike C2, confidence 100%". It keeps 6 months: an older entry has expired, so silence
means "not listed now", never "clean".

Measured 2026-10-18 (recorded fixtures):

* `search_ioc` with `exact_match` finds a domain, URL or hash entry as given, but an address is
  stored WITH its port (`ip:port`): exact `8.212.181.6` found nothing, `8.212.181.6:80` found it. So
  an address is searched without `exact_match` and only entries whose host is that address are kept
  (a wildcard search could also match `18.212.181.60:443`).
* `search_hash` does not find a hash entry; it finds the indicators *linked to* a sample (the
  ValleyRAT md5 `019a454a…` -> its C2 `47.76.205.190:443`). That is the `related_iocs` group a file
  can expand, not the lookup. It takes MD5 and SHA-256 only (`illegal_hash` for SHA-1).

Verdict: an entry with confidence >= 75 is `malicious`, a lower one `suspicious`, its score the
confidence. A compromised legitimate site (`is_compromised`) keeps that verdict - it serves malware
now - and the summary says so.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..indicators import Indicator, IocType, RelType, detect
from ..validation.contracts import (
    EntityMention,
    Observation,
    Relation,
    RelationPage,
    validate_observation,
)
from .abusech import KEY_ENV, MAX_RECORDS, family, non_ok, post
from .base import SourceSpec, non_answer, precheck
from .parsing import as_dict, as_list, non_negative_int

BASE_URL = "https://threatfox-api.abuse.ch/api/v1/"

SPEC = SourceSpec(
    slug="threatfox",
    name="ThreatFox",
    category="reputation",
    homepage="https://threatfox.abuse.ch",
    description=("abuse.ch's database of confirmed indicators - botnet C2s, payload-delivery sites, "
                 "samples - each tied to a malware family, with confidence and dates."),
    requires_api_key=True,
    api_key_env=KEY_ENV,
    # Grade B: curated submissions that must be confirmed, but by many reporters of uneven care.
    reliability_grade="B",
    weight=1.0,
    rate_limit_per_min=30,     # [assumed] abuse.ch publishes no number, only "fair use"
    rate_limit_per_day=2000,   # [assumed]
)

SUPPORTED: frozenset[IocType] = frozenset({IocType.IPV4, IocType.DOMAIN, IocType.URL,
                                           IocType.MD5, IocType.SHA1, IocType.SHA256})
#: `search_hash` (the `related_iocs` group) accepts these only.
HASH_SEARCH: frozenset[IocType] = frozenset({IocType.MD5, IocType.SHA256})
MALICIOUS_AT = 75
_THREAT = {"botnet_cc": "botnet C2", "payload_delivery": "payload-delivery site", "payload": "malware sample"}


def _host(ioc: str) -> str:
    """`8.212.181.6:80` -> `8.212.181.6`; anything else unchanged."""
    host, sep, port = ioc.rpartition(":")
    return host if sep and port.isdigit() and "/" not in ioc else ioc


def _records(payload: dict[str, Any], indicator: Indicator) -> list[dict[str, Any]]:
    """The entries that are about `indicator`. An address keeps only entries for that exact host."""
    data = [r for r in as_list(payload.get("data")) if isinstance(r, dict) and isinstance(r.get("ioc"), str)]
    if indicator.type is IocType.IPV4:
        data = [r for r in data if _host(r["ioc"].strip()) == indicator.value]
    return data[:MAX_RECORDS]


def _entry(r: dict[str, Any]) -> dict[str, Any]:
    ioc = str(r.get("ioc"))
    port = ioc.rpartition(":")[2] if r.get("ioc_type") == "ip:port" else None
    return {"id": str(r.get("id") or ""), "ioc": ioc[:2048], "ioc_type": r.get("ioc_type"),
            "port": int(port) if port and port.isdigit() and int(port) < 65536 else None,
            "threat_type": r.get("threat_type"), "malware": r.get("malware_printable"),
            "malware_alias": r.get("malware_alias"), "malpedia": r.get("malware_malpedia"),
            "confidence": non_negative_int(r.get("confidence_level"), maximum=100),
            "first_seen": r.get("first_seen"), "reporter": r.get("reporter"),
            "tags": [str(t)[:64] for t in as_list(r.get("tags"))][:20], "reference": r.get("reference"),
            "is_compromised": r.get("is_compromised") is True}


def parse_search(indicator: Indicator, payload: dict[str, Any], *, latency_ms: int | None = None) -> Observation:
    """A decoded `ok` answer to `search_ioc` -> a validated `Observation`. Raises on a malformed
    payload; the adapter turns that into an `error`."""
    records = _records(payload, indicator)
    if not records:      # the wildcard address search matched only other addresses
        return Observation(source=SPEC.slug, status="not_found", summary=f"ThreatFox has no record of {indicator.value}.",
                           raw=payload, is_live=True, latency_ms=latency_ms or 0, http_status=200)
    entries = [_entry(r) for r in records]
    confidence = max((e["confidence"] or 0) for e in entries)
    verdict = "malicious" if confidence >= MALICIOUS_AT else "suspicious"
    first = entries[0]
    what = ", ".join(sorted({f"{e['malware'] or 'unknown malware'} {_THREAT.get(str(e['threat_type']), e['threat_type'])}"
                             + (f" on port {e['port']}" if e["port"] else "") for e in entries}))
    summary = (f"ThreatFox lists it as {what}, confidence {confidence}%, first seen {str(first['first_seen'])[:10]}"
               f" (reported by {first['reporter']}).")
    if any(e["is_compromised"] for e in entries):
        summary += " Marked as a compromised legitimate site: it serves malware now, but its owner is a victim."
    if len(entries) > 1:
        summary = f"{len(entries)} ThreatFox entries. " + summary
    mentions, seen = [], set()
    for e in entries:
        name = family(e["malware"])
        if name and name.lower() not in seen:
            seen.add(name.lower())
            mentions.append(EntityMention(kind="malware_family", name=name, rel_type=RelType.INDICATES,  # type: ignore[arg-type]
                                          confidence=e["confidence"] or 50,
                                          attributes={"malpedia": e["malpedia"], "aliases": e["malware_alias"]}))
    # an address or domain entry lists the samples seen talking to it: sample --communicates-with--> it
    samples = [s for r in records for s in as_list(r.get("malware_samples")) if isinstance(s, dict)]
    relations = [Relation(rel_type=RelType.COMMUNICATES_WITH, target_value=s["sha256_hash"], target_type=IocType.SHA256,
                          direction="in", confidence=70, attributes={"seen": s.get("time_stamp"), "malware": first["malware"]})
                 for s in samples if isinstance(s.get("sha256_hash"), str) and detect(s["sha256_hash"]).type is IocType.SHA256
                 ][:10] if indicator.type not in (IocType.MD5, IocType.SHA1, IocType.SHA256) else []
    return validate_observation(SPEC.slug, {
        "status": "ok", "verdict": verdict, "score": confidence, "summary": summary[:2000],
        "facts": {},
        "evidence": {"entries": entries, "ports": sorted({e["port"] for e in entries if e["port"]}),
                     # move without the answer changing: kept out of the content hash
                     "volatile": {"last_seen": [r.get("last_seen") for r in records],
                                  "sightings": [r.get("sightings") for r in records]}},
        "raw": payload,
        "entities": [m.model_dump() for m in mentions],
        "relations": [r.model_dump() for r in relations],
        "evidence_url": f"https://threatfox.abuse.ch/ioc/{first['id']}/" if first["id"].isdigit() else None,
        "is_live": True, "latency_ms": latency_ms or 0, "http_status": 200,
    }, indicator.type)


def parse_related(payload: dict[str, Any]) -> list[Relation]:
    """`search_hash`: the indicators linked to a sample -> `sample --communicates-with--> host or URL`,
    or `sample --related-to--> other sample`. An `ip:port` becomes its address, the port an attribute."""
    out = []
    for r in as_list(payload.get("data"))[:MAX_RECORDS]:
        if not isinstance(r, dict) or not isinstance(r.get("ioc"), str):
            continue
        entry = _entry(r)
        target = _host(entry["ioc"].strip())
        found = detect(target)
        if found.type is IocType.KEYWORD:
            continue
        rel = RelType.RELATED_TO if found.type in (IocType.MD5, IocType.SHA1, IocType.SHA256) else RelType.COMMUNICATES_WITH
        out.append(Relation(rel_type=rel, target_value=target, direction="out", confidence=entry["confidence"] or 50,
                            attributes={k: entry[k] for k in ("port", "threat_type", "malware", "first_seen", "id")}))
    return out


class ThreatFoxAdapter:
    """Fetch + parse for ThreatFox. Safe to share across threads; holds no key and no database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._url = base_url

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    def fetch(self, indicator: Indicator, *, api_key: str | None) -> Observation:
        """One `search_ioc`. Never raises."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        reply = post(SPEC, self._client, self._url, api_key or "", json_body={
            "query": "search_ioc", "search_term": indicator.value, "exact_match": indicator.type is not IocType.IPV4})
        if isinstance(reply, Observation):
            return reply
        if (refused := non_ok(SPEC, reply, what=indicator.value)) is not None:
            return refused
        try:
            return parse_search(indicator, reply.body, latency_ms=reply.latency_ms)
        except Exception as exc:
            return non_answer(SPEC, "error", f"ThreatFox answered but the response could not be understood: "
                              f"{type(exc).__name__}: {str(exc)[:300]}", http_status=200, latency_ms=reply.latency_ms,
                              is_live=True, raw=reply.body if isinstance(reply.body, dict) else None)

    def relation_groups(self, indicator: Indicator) -> tuple[str, ...]:
        return ("related_iocs",) if indicator.type in HASH_SEARCH else ()

    def fetch_relations(self, indicator: Indicator, group: str, *, api_key: str | None, cursor: str | None = None,
                        limit: int = 10) -> RelationPage:
        """`related_iocs` for a sample: one `search_hash`, everything at once (no paging). Never raises."""
        def page(status: str, summary: str, **kw: Any) -> RelationPage:
            return RelationPage(source=SPEC.slug, group=group[:64] or "?", status=status,  # type: ignore[arg-type]
                                summary=summary, **kw)

        if group not in self.relation_groups(indicator):
            return page("unsupported", f"ThreatFox has no {group[:64]!r} group for {indicator.type.value} indicators.")
        blocked = precheck(SPEC, indicator, api_key, HASH_SEARCH)
        if blocked is not None:
            return page(blocked.status, blocked.summary)
        reply = post(SPEC, self._client, self._url, api_key or "", json_body={"query": "search_hash", "hash": indicator.value})
        if isinstance(reply, Observation):
            return page(reply.status, reply.summary, is_live=reply.is_live, latency_ms=reply.latency_ms)
        live: dict[str, Any] = {"is_live": True, "latency_ms": reply.latency_ms, "http_status": reply.status}
        refused = non_ok(SPEC, reply, what=f"indicators linked to {indicator.value}")
        if refused is not None:
            return page(refused.status, refused.summary, **({"total": 0} if refused.status == "not_found" else {}), **live)
        try:
            relations = parse_related(as_dict(reply.body))
            return page("ok", f"{len(relations)} indicator{'s' if len(relations) != 1 else ''} ThreatFox links to "
                        f"{indicator.value}.", total=len(relations), relations=relations, **live)
        except Exception as exc:
            return page("error", f"ThreatFox related_iocs could not be understood: {type(exc).__name__}: {str(exc)[:300]}",
                        **live)


__all__ = ["SPEC", "SUPPORTED", "ThreatFoxAdapter", "parse_related", "parse_search"]
