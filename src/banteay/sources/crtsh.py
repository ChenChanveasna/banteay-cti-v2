"""crt.sh adapter: the names under a domain that public certificates were issued for. No key. ADR 0035.

Every publicly trusted TLS certificate is written to Certificate Transparency logs, and crt.sh
(Sectigo) searches them. One GET (`https://crt.sh/?q=<domain>&output=json&deduplicate=Y`) returns every
certificate for the domain AND its subdomains, each with its names (`name_value`), issuer and validity.
A certificate for `vpn-login.example.com` means a certificate authority checked that the name was under
the domain's control on that date, so it is a record of infrastructure an attacker or a defender may
not have announced anywhere else: `dev-claims-audit.astranahealth.com`, `webmail.daralteb.com`.

**Expansion only, never part of a lookup.** Measured 2026-10-12 on 16 requests: 12 answered, in
0.8-52 s (the lookup gives up at 45 s), the rest were an instant 502, a 404 HTML page for a query that
answered 200 a minute earlier, or a connection dropped at 30 s. Every domain lookup would wait for
that. So `supports()` is False: the lookup never asks crt.sh, and an analyst asks for one group,
`subdomains`, from the graph (`banteay expand <domain> crt-sh subdomains`), like
VirusTotal's communicating files (ADR 0016).

What a page holds: edges `subdomain --subdomain-of--> domain`, one per distinct name, newest
certificate first, each with its first and newest certificate date, certificate count and newest
issuer. A wildcard (`*.example.com`) is a name for the domain itself and makes no edge. Names on the
same certificate that are NOT under the domain (`cons.daralteb.com.kalemaegypt.com`) are only counted
in the summary: a shared certificate links two domains, but turning that into edges needs its own
rule (a CDN certificate names hundreds of unrelated customers).

crt.sh answers everything at once, so "load more" asks again and the cursor is an offset into the
sorted names. A page is at least 50 names (one slow request should not show 10).
"""

from __future__ import annotations

import datetime as dt
from typing import Any
from urllib.parse import quote

import httpx

from ..indicators import Indicator, IocType, RelType, detect
from ..validation.contracts import Observation, Relation, RelationPage
from .base import SourceSpec, fetch_json, map_status, non_answer, precheck
from .parsing import to_datetime

BASE_URL = "https://crt.sh/"

SPEC = SourceSpec(
    slug="crt-sh",
    name="crt.sh",
    category="reputation",
    homepage="https://crt.sh",
    description=(
        "Certificate Transparency search: the subdomains public TLS certificates were issued for, with "
        "first and newest certificate dates. No key. Expansion only (slow): never part of a lookup."
    ),
    requires_api_key=False,
    api_key_env=None,
    # Grade B: CT logs are signed, but crt.sh is one mirror of them and is sometimes behind or down.
    reliability_grade="B",
    weight=0.5,                  # unused: it never gives an opinion
    rate_limit_per_min=10,       # [assumed] crt.sh publishes no limit; it is a shared free service
    rate_limit_per_day=None,
    cache_ttl_seconds=86_400,
    timeout_seconds=60,          # 52 s measured for one answer; expansion has no 45 s lookup budget
)

SUPPORTED: frozenset[IocType] = frozenset({IocType.DOMAIN})
GROUP = "subdomains"
MIN_PAGE, MAX_PAGE = 50, 100
MAX_ROWS = 10_000                # certificates read from one answer
EDGE_CONFIDENCE = 90             # a CA validated control of the name when it issued the certificate


def _issuer(value: Any) -> str | None:
    """`C=US, O=Let's Encrypt, CN=R10` -> `R10`; the whole string when it has no CN."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value.rsplit("CN=", 1)[-1].strip()[:200]


def parse_certificates(indicator: Indicator, rows: Any) -> tuple[list[dict[str, Any]], int, int, dict[str, Any]]:
    """The answer -> (names under the domain, newest certificate first; certificates read; names on the
    same certificates that are not under it; date range). Raises if the answer is not a list."""
    if not isinstance(rows, list):
        raise TypeError("crt.sh answered something other than a list of certificates")
    suffix = "." + indicator.value
    names: dict[str, dict[str, Any]] = {}
    outside: set[str] = set()
    certs = 0
    first: dt.datetime | None = None
    newest: dt.datetime | None = None
    for row in rows[:MAX_ROWS]:
        if not isinstance(row, dict) or not isinstance(row.get("name_value"), str):
            continue
        issued = to_datetime(row.get("not_before"))
        if issued is None:
            continue
        certs += 1
        first, newest = min(first or issued, issued), max(newest or issued, issued)
        for raw in row["name_value"].split("\n")[:1000]:
            name = raw.strip().lower().rstrip(".")
            name = name[2:] if name.startswith("*.") else name
            if name == indicator.value or not name:
                continue
            if not name.endswith(suffix):
                if "@" not in name and " " not in name:
                    outside.add(name)
                continue
            seen = names.get(name)
            if seen is None:
                found = detect(name)
                if found.type is not IocType.DOMAIN or found.value != name:
                    continue
                names[name] = seen = {"name": name, "first": issued, "newest": issued, "certificates": 0,
                                      "issuer": _issuer(row.get("issuer_name"))}
            seen["certificates"] += 1
            seen["first"] = min(seen["first"], issued)
            if issued > seen["newest"]:
                seen["newest"], seen["issuer"] = issued, _issuer(row.get("issuer_name"))
    ordered = sorted(names.values(), key=lambda n: (-n["newest"].timestamp(), n["name"]))
    return ordered, certs, len(outside), {"first": first, "newest": newest}


class CrtShAdapter:
    """Fetch + parse for crt.sh. Safe to share across threads; holds no key and no database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._base = base_url

    def supports(self, indicator: Indicator) -> bool:
        """False for everything: a lookup never asks crt.sh (too slow, see the module docstring).
        Only `fetch_relations` uses it, when an analyst expands a domain."""
        return False

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    def fetch(self, indicator: Indicator, *, api_key: str | None = None) -> Observation:
        return non_answer(SPEC, "unsupported", "crt.sh is not asked during a lookup; expand the domain's "
                                               "'subdomains' group instead.")

    def relation_groups(self, indicator: Indicator) -> tuple[str, ...]:
        return (GROUP,) if self.will_request(indicator) else ()

    def fetch_relations(self, indicator: Indicator, group: str, *, api_key: str | None = None,
                        cursor: str | None = None, limit: int = 10) -> RelationPage:
        """One page of the names under a domain. One request; never raises."""
        def page(status: str, summary: str, **kw: Any) -> RelationPage:
            return RelationPage(source=SPEC.slug, group=group, status=status,  # type: ignore[arg-type]
                                summary=summary[:2000], **kw)

        if group != GROUP or indicator.type not in SUPPORTED:
            return page("unsupported", f"crt.sh has no '{group}' group for {indicator.type.value} indicators.")
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return page(blocked.status, blocked.summary)

        url = f"{self._base}?q={quote(indicator.value, safe='')}&output=json&deduplicate=Y"
        reply = fetch_json(SPEC, self._client, url, headers={"Accept": "application/json"})
        if isinstance(reply, Observation):
            return page(reply.status, reply.summary, is_live=reply.is_live, latency_ms=reply.latency_ms,
                        http_status=reply.http_status)
        live = {"is_live": True, "latency_ms": reply.latency_ms, "http_status": reply.status}
        if reply.status == 404:
            # Not "no certificates" (that is 200 []): a 404 HTML page came back for a query that had
            # answered 200 a minute earlier [measured]. A failure to retry, never an answer.
            return page("error", "crt.sh answered 404, which it does intermittently for valid queries; "
                                 "try again in a minute.", **live)
        if reply.status != 200:
            mapped = map_status(SPEC, reply, what=indicator.value)
            if reply.status in (502, 503, 504):
                mapped = mapped.model_copy(update={"summary": f"crt.sh is overloaded (HTTP {reply.status}), "
                                                              "which happens often; try again in a minute."})
            return page(mapped.status, mapped.summary, **live)
        try:
            names, certs, outside, span = parse_certificates(indicator, reply.body)
        except Exception as exc:
            return page("error", f"crt.sh answered but the response could not be understood: "
                                 f"{type(exc).__name__}: {str(exc)[:300]}", **live)

        start = int(cursor) if cursor and cursor.isdigit() else 0
        size = max(MIN_PAGE, min(int(limit), MAX_PAGE))
        shown = names[start:start + size]
        if not certs:
            summary = (f"No certificate for {indicator.value} or any name under it in the Certificate "
                       "Transparency logs crt.sh searches (it may never have used HTTPS).")
        else:
            summary = (f"{len(names)} name{'s' if len(names) != 1 else ''} under {indicator.value} in {certs} "
                       f"certificate{'s' if certs != 1 else ''} (first {span['first']:%Y-%m-%d}, newest "
                       f"{span['newest']:%Y-%m-%d}).")
            if shown:
                summary += f" Showing {start + 1}-{start + len(shown)}, newest certificate first."
            if outside:
                summary += (f" The same certificates also name {outside} other domain{'s' if outside != 1 else ''}"
                            " (not linked).")
        relations = [Relation(
            rel_type=RelType.SUBDOMAIN_OF, target_value=n["name"], target_type=IocType.DOMAIN, direction="in",
            confidence=EDGE_CONFIDENCE,
            attributes={"first_certificate": n["first"].isoformat(), "newest_certificate": n["newest"].isoformat(),
                        "certificates": n["certificates"], "issuer": n["issuer"]},
        ) for n in shown]
        more = start + len(shown) < len(names)
        return page("ok", summary, total=len(names), next_cursor=str(start + len(shown)) if more else None,
                    relations=relations, **live)


__all__ = ["GROUP", "SPEC", "SUPPORTED", "CrtShAdapter", "parse_certificates"]
