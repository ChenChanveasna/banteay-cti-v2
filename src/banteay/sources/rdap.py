"""RDAP adapter: who registered a domain or an IP block, and when (RFC 9083). No key. ADR 0034.

RDAP is WHOIS as JSON, answered by the registry that holds the record: Verisign for `.com`, a regional
internet registry (ARIN, RIPE NCC...) for an address. Which server to ask comes from IANA's bootstrap
files, shipped with the Public Suffix List in `data/rdap/rdap.json.gz` (`scripts/build_rdap.py`), so a
lookup costs one request and needs no key: it works in zero-key mode (ADR 0003).

What it adds, measured on real answers (`tests/fixtures/golden/rdap_*`):

* **domain** - registration and expiry dates, registrar, nameservers, status. The registration date is
  what `analysis._domain_age` needs ("a domain 3 days old..."); before this only VirusTotal supplied
  it, so zero-key mode had no domain age at all. `facaai3.com`: registered 2026-05-22 at NameSilo.
* **IP** - the block it belongs to, its holder and abuse contact, the registry. `154.23.182.117` is in
  `154.23.128.0/17`, held by STARCLOUD GLOBAL PTE. LTD., registered at ARIN; VirusTotal says APNIC.

Like Shodan InternetDB (ADR 0032) it is **context only**: registration data says who and when, never
whether something is malicious, so it never gives a verdict and is left out of the aggregate.

Facts it asserts (grade A: the registry of record): a domain's registrar, registration and expiry dates
and nameservers. NONE for an address: RDAP's block is the allocation (`/17`), not the routed prefix
other sources mean by `network`; its country is the holder's postal address, not where the address is;
and its registry (ARIN) contradicts VirusTotal's `rir` (APNIC) at the same grade, where the newer write
would win and the fact would depend on which answer was stored last. All three stay evidence and in
the summary, where the disagreement is visible. Nameservers also become `uses-nameserver`
edges, like VirusTotal's (the graph merges the two).

Real-world shapes this handles [measured]: a registry 404s a subdomain (`www.google.com`) and PIR 400s
one, so a name is cut to its registrable domain first; AFRINIC 301s an address it transferred to ARIN
and LACNIC 307s to registro.br, a national registry missing from the bootstrap, so redirects are
followed (https, a public host name, at most 2); LACNIC answers 406 without the RDAP media type;
registro.br sends a prefix length as a string; Verisign's 404 has an empty body; and many ccTLDs
(`.kh`, `.cn`, `.de`, `.io`) publish no RDAP server at all - `unsupported`, nothing sent.
"""

from __future__ import annotations

import gzip
import ipaddress
import json
from functools import lru_cache
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import httpx

from ..config import REPO_ROOT
from ..indicators import Indicator, IocType, RelType, detect
from ..validation.contracts import Observation, validate_observation
from .base import Reply, SourceSpec, fetch_json, map_status, non_answer, precheck
from .parsing import as_dict, as_list, hostname, to_datetime

DATA_FILE = REPO_ROOT / "data" / "rdap" / "rdap.json.gz"

SPEC = SourceSpec(
    slug="rdap",
    name="RDAP",
    category="reputation",
    homepage="https://data.iana.org/rdap/",
    description=(
        "Registration data from the registry that holds the record: a domain's registrar, dates, "
        "nameservers and status; an address's block, holder and abuse contact. No key. Context only."
    ),
    requires_api_key=False,
    api_key_env=None,
    reliability_grade="A",      # the registry of record: nobody knows a registration date better
    weight=0.5,                 # unused while it gives no opinion
    rate_limit_per_min=30,      # [assumed] each registry has its own, mostly unpublished, limits
    rate_limit_per_day=None,
    cache_ttl_seconds=604_800,  # registrations change slowly; a week still catches a new "on hold"
    timeout_seconds=15,         # Verisign timed out at 30 s twice, then answered in 1.4 s [measured]
)

SUPPORTED: frozenset[IocType] = frozenset({IocType.DOMAIN, IocType.IPV4, IocType.IPV6})

ACCEPT = "application/rdap+json, application/json"  # LACNIC: 406 for plain JSON
MAX_REDIRECTS = 2
MAX_NAMESERVER_EDGES = 10
EDGE_CONFIDENCE = 90        # the registry's own delegation (VirusTotal's DNS view is 80)
#: The five regional internet registries, by RDAP host. A national registry (registro.br) is not
#: named: which RIR it sits under is not in the answer.
RIR_HOSTS = {"rdap.arin.net": "ARIN", "rdap.db.ripe.net": "RIPE NCC", "rdap.apnic.net": "APNIC",
             "rdap.lacnic.net": "LACNIC", "rdap.afrinic.net": "AFRINIC"}
#: Statuses worth saying in words (EPP status codes as RDAP spells them).
STATUS_WORDS = {
    "client hold": "on hold (removed from DNS by the registrar, often a takedown for abuse)",
    "server hold": "on hold (removed from DNS by the registry, often a takedown for abuse)",
    "pending delete": "being deleted",
    "redemption period": "expired and about to be deleted",
    "inactive": "inactive (no nameservers)",
}


# ------------------------------------------------------------------ bootstrap
@lru_cache(maxsize=1)
def _data() -> dict[str, Any]:
    with gzip.open(DATA_FILE, "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    data["suffixes"] = frozenset(data["suffixes"])
    data["nets"] = [(ipaddress.ip_network(cidr), url) for cidr, url in data["ipv4"] + data["ipv6"]]
    return data


def registrable_domain(name: str) -> str | None:
    """`www.bbc.co.uk` -> `bbc.co.uk`: the public suffix (longest Public Suffix List rule, `*` and `!`
    honoured, a bare TLD by default) plus one label. None when the name IS a public suffix."""
    labels = name.lower().rstrip(".").split(".")
    rules = _data()["suffixes"]
    size = 1
    for i in range(len(labels)):
        candidate, parent = ".".join(labels[i:]), ".".join(labels[i + 1:])
        if "!" + candidate in rules:
            size = len(labels) - i - 1
            break
        if candidate in rules or (parent and "*." + parent in rules):
            size = len(labels) - i
            break
    return ".".join(labels[-size - 1:]) if len(labels) > size else None


def server_url(indicator: Indicator) -> str | None:
    """The RDAP URL to ask, or None when no server is published for it."""
    if indicator.type is IocType.DOMAIN:
        domain = registrable_domain(indicator.value)
        base = domain and _data()["dns"].get(domain.rsplit(".", 1)[-1])
        return f"{base}domain/{domain}" if base else None
    address = ipaddress.ip_address(indicator.value)
    matches = [(net, url) for net, url in _data()["nets"] if net.version == address.version and address in net]
    if not matches:
        return None
    url = max(matches, key=lambda m: m[0].prefixlen)[1]
    return f"{url}ip/{quote(indicator.value, safe=':')}"


def _safe_redirect(current: str, location: str | None) -> str | None:
    """Where a redirect points, if we may follow it: https to a public host NAME. A registry answer
    is untrusted input; this keeps it from steering a request at an internal address (ADR 0004)."""
    if not location:
        return None
    target = urljoin(current, location)
    parts = urlsplit(target)
    host = parts.hostname or ""
    if parts.scheme != "https" or not host:
        return None
    found = detect(host)
    return target if found.type is IocType.DOMAIN and found.is_sendable else None


# ------------------------------------------------------------------ parsing
def _vcard(entity: dict[str, Any]) -> dict[str, str]:
    """The plain text fields of an entity's jCard (`fn`, `org`, `email`, `kind`)."""
    card = as_list(entity.get("vcardArray"))
    fields = as_list(card[1]) if len(card) > 1 else []
    return {f[0]: f[3].strip() for f in fields
            if isinstance(f, list) and len(f) >= 4 and f[0] in ("fn", "org", "email", "kind")
            and isinstance(f[3], str) and f[3].strip()}


def _entities(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Every entity, depth first (a registrar's abuse contact is nested inside it)."""
    out: list[dict[str, Any]] = []
    stack = [e for e in reversed(as_list(payload.get("entities"))) if isinstance(e, dict)]
    while stack and len(out) < 200:
        entity = stack.pop()
        out.append(entity)
        stack.extend(e for e in reversed(as_list(entity.get("entities"))) if isinstance(e, dict))
    return out


def _with_role(entities: list[dict[str, Any]], role: str) -> list[dict[str, Any]]:
    return [e for e in entities if role in as_list(e.get("roles"))]


def _events(payload: dict[str, Any]) -> dict[str, str]:
    """eventAction -> ISO date. "last update of RDAP database" is dropped: it changes on every call,
    and in the evidence it would make each answer look new (content hash, ADR 0005)."""
    out: dict[str, str] = {}
    for event in as_list(payload.get("events")):
        action = str(as_dict(event).get("eventAction") or "").strip().lower()
        when = to_datetime(as_dict(event).get("eventDate"))
        if action and when and action != "last update of rdap database" and action not in out:
            out[action] = when.isoformat()
    return out


def _abuse_email(entities: list[dict[str, Any]]) -> str | None:
    return next((v["email"] for e in _with_role(entities, "abuse") if "email" in (v := _vcard(e))), None)


def _day(iso: str | None) -> str | None:
    return iso[:10] if iso else None


def parse_domain(indicator: Indicator, payload: dict[str, Any], *, served_by: str,
                 latency_ms: int | None = None) -> Observation:
    """A decoded 200 answer for a domain -> a validated `Observation`. Raises on a malformed payload."""
    if as_dict(payload).get("objectClassName") != "domain":
        raise KeyError("not an RDAP domain object")
    entities = _entities(payload)
    registrar = next((e for e in _with_role(entities, "registrar")), None)
    registrar_name = _vcard(registrar).get("fn") if registrar else None
    events = _events(payload)
    status = sorted({s.strip().lower() for s in as_list(payload.get("status")) if isinstance(s, str) and s.strip()})
    nameservers = sorted({h for ns in as_list(payload.get("nameservers"))
                          if (h := hostname(as_dict(ns).get("ldhName")))})[:32]
    queried = str(payload.get("ldhName") or "").lower()
    # Asked about a subdomain: the answer is its parent's. Its dates would be wrong for this name
    # (`evil.workers.dev` is not as old as `workers.dev`), so they stay evidence; no facts, no edges.
    own = queried == indicator.value

    summary = f"Registered {_day(events.get('registration')) or 'on an unknown date'}"
    summary += f" through {registrar_name}" if registrar_name else ""
    summary += f"; expires {_day(events['expiration'])}." if "expiration" in events else "."
    if words := [STATUS_WORDS[s] for s in status if s in STATUS_WORDS]:
        summary += " Status: " + "; ".join(words) + "."
    if not own:
        summary += f" (This is the registration of {queried or 'the parent domain'}, not of this name.)"

    return validate_observation(SPEC.slug, {
        "status": "ok",
        "verdict": "unknown",           # registration data says who and when, never whether it is bad
        "score": None,
        "summary": summary[:2000],
        "facts": {k: v for k, v in {
            "registrar": registrar_name,
            "registered_at": events.get("registration"),
            "expires_at": events.get("expiration"),
            "nameservers": nameservers,
        }.items() if v} if own else {},
        "evidence": {
            "rdap_server": served_by,
            "registered_domain": queried or None,
            "status": status[:20],
            "events": events,
            "registrar_iana_id": next((str(p.get("identifier")) for p in as_list(as_dict(registrar).get("publicIds"))
                                       if isinstance(p, dict) and p.get("identifier")), None),
            "abuse_email": _abuse_email(entities),
            "dnssec": as_dict(payload.get("secureDNS")).get("delegationSigned"),
        },
        "relations": [
            {"rel_type": RelType.USES_NAMESERVER, "target_value": ns, "target_type": IocType.DOMAIN,
             "confidence": EDGE_CONFIDENCE, "attributes": {"from": "registry delegation (RDAP)"}}
            for ns in nameservers[:MAX_NAMESERVER_EDGES]
        ] if own else [],
        "raw": payload,
        "evidence_url": served_by,
        "is_live": True,
        "latency_ms": latency_ms if latency_ms is not None else 0,
        "http_status": 200,
    }, indicator.type)


def parse_ip(indicator: Indicator, payload: dict[str, Any], *, served_by: str,
             latency_ms: int | None = None) -> Observation:
    """A decoded 200 answer for an address -> a validated `Observation`. Raises on a malformed payload."""
    if as_dict(payload).get("objectClassName") != "ip network":
        raise KeyError("not an RDAP ip network object")
    first = ipaddress.ip_address(str(payload["startAddress"]).strip())
    last = ipaddress.ip_address(str(payload["endAddress"]).strip())
    # The range itself, not `cidr0_cidrs`: registro.br sends that prefix length as a string.
    cidrs = [str(n) for n in ipaddress.summarize_address_range(first, last)][:8]
    entities = _entities(payload)
    registrants = _with_role(entities, "registrant")
    holder = next((v["fn"] for e in registrants if (v := _vcard(e)).get("kind") == "org" and "fn" in v),
                  next((v["fn"] for e in registrants if "fn" in (v := _vcard(e))), None))
    name = str(payload.get("name") or "").strip()[:200] or None
    events = _events(payload)
    rir = RIR_HOSTS.get(urlsplit(served_by).hostname or "")

    summary = f"In {', '.join(cidrs[:3])}" + (f" ({name})" if name else "")
    summary += f", held by {holder}" if holder else ""
    summary += f", registered {_day(events['registration'])}" if "registration" in events else ""
    summary += f" at {rir}." if rir else "."
    if abuse := _abuse_email(entities):
        summary += f" Abuse contact: {abuse}."

    return validate_observation(SPEC.slug, {
        "status": "ok",
        "verdict": "unknown",
        "score": None,
        "summary": summary[:2000],
        "facts": {},                    # see the module docstring: evidence only
        "evidence": {
            "rdap_server": served_by,
            "handle": str(payload.get("handle") or "")[:100] or None,
            "range": f"{first} - {last}",
            "cidrs": cidrs,
            "name": name,
            "type": str(payload.get("type") or "")[:100] or None,
            "holder": holder,
            "holder_country": str(payload.get("country") or "")[:2].upper() or None,  # postal, not geolocation
            "abuse_email": abuse,
            "rir": rir,
            "parent": str(payload.get("parentHandle") or "")[:100] or None,
            "events": events,
        },
        "raw": payload,
        "evidence_url": served_by,
        "is_live": True,
        "latency_ms": latency_ms if latency_ms is not None else 0,
        "http_status": 200,
    }, indicator.type)


# ------------------------------------------------------------------ adapter
class RDAPAdapter:
    """Fetch + parse for RDAP. Safe to share across threads; holds no key and no database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None and server_url(indicator) is not None

    def fetch(self, indicator: Indicator, *, api_key: str | None = None) -> Observation:
        """One request (up to two more for registry redirects). Never raises."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        url = server_url(indicator)
        if url is None:
            where = f".{indicator.value.rsplit('.', 1)[-1]}" if indicator.type is IocType.DOMAIN else "this address"
            return non_answer(SPEC, "unsupported", f"No RDAP server is published for {where} (IANA bootstrap); "
                                                   "registration data is not available here.")
        reply: Reply | Observation = fetch_json(SPEC, self._client, url, headers={"Accept": ACCEPT})
        for _ in range(MAX_REDIRECTS):
            if isinstance(reply, Observation) or reply.status not in (301, 302, 303, 307, 308):
                break
            target = _safe_redirect(url, reply.headers.get("location"))
            if target is None:
                return non_answer(SPEC, "error", f"RDAP redirected {indicator.value} somewhere we do not follow "
                                                 "(not https to a public host name).",
                                  http_status=reply.status, latency_ms=reply.latency_ms, is_live=True)
            url = target
            reply = fetch_json(SPEC, self._client, url, headers={"Accept": ACCEPT})
        if isinstance(reply, Observation):
            return reply
        if reply.status == 404:
            what = registrable_domain(indicator.value) if indicator.type is IocType.DOMAIN else indicator.value
            nobody = "no registration for" if indicator.type is IocType.DOMAIN else "no record of"
            return Observation(source=SPEC.slug, status="not_found",
                               summary=f"The registry has {nobody} {what}.", http_status=404,
                               latency_ms=reply.latency_ms, is_live=True,
                               raw=reply.body if isinstance(reply.body, dict) else None)
        if reply.status != 200:
            return map_status(SPEC, reply, what=indicator.value,
                              error_of=lambda body: ("", str(as_dict(body).get("title") or "")))
        parse = parse_domain if indicator.type is IocType.DOMAIN else parse_ip
        try:
            return parse(indicator, reply.body, served_by=url, latency_ms=reply.latency_ms)
        except Exception as exc:
            return non_answer(
                SPEC, "error",
                f"RDAP answered but the response could not be understood: {type(exc).__name__}: {str(exc)[:300]}",
                http_status=200, latency_ms=reply.latency_ms, is_live=True,
                raw=reply.body if isinstance(reply.body, dict) else None,
            )


__all__ = ["SPEC", "SUPPORTED", "RDAPAdapter", "parse_domain", "parse_ip", "registrable_domain", "server_url"]
