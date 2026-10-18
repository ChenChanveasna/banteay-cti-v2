"""urlscan.io: what a page looked like when a sandboxed browser opened it - context only (ADR 0043).

urlscan.io opens URLs in a browser and keeps a public archive of the scans: the final page, the server
(IP, ASN), the TLS certificate, the files a page made the browser download, and a screenshot. Searching
that archive sends nothing new to the page and submits nothing; this adapter never submits a scan (a
public scan publishes the URL to everyone, ADR 0004).

Measured 2026-10-18, with no key (recorded under tests/fixtures/golden/urlscan_*):

* search works anonymously: 30 searches a minute per IP address (`x-rate-limit-*` headers), scans of
  the last 30 days only (`search_date_limit_days: 30`);
* the verdict fields cannot be used without a plan: searching `verdicts.malicious` is 403 "Your current
  plan does not allow you to search field", and a scan's full result (`/api/v1/result/{uuid}/`) is 403;
* `facaai3.com` and the fresh ThreatFox domains had no scans; `gitlab.com` had URLhaus' own scans of the
  malware it hosts (urlscan scans every URLhaus URL: `task.source: urlhaus`).

So urlscan.io is **context only**, like Shodan InternetDB and RDAP (ADR 0032, 0034): it never votes. It
says how often and how recently the page was scanned, by whom it is served, what it downloaded, and
where the screenshot is. A key (`URLSCAN_API_KEY`, optional) is sent when present; it raises the
limits, it does not change what is read.

Searches: a domain `page.domain:"x"`, a URL `page.url:"x"`, an address `page.ip:"x"` - the scans whose
PAGE is it, not every scan that merely loaded something from it.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from ..indicators import Indicator, IocType, RelType, detect
from ..validation.contracts import Observation, Relation, validate_observation
from .base import SourceSpec, fetch_json, map_status, non_answer, precheck
from .parsing import as_dict, as_list, non_negative_int, to_iso

BASE_URL = "https://urlscan.io/api/v1"

SPEC = SourceSpec(
    slug="urlscan",
    name="urlscan.io",
    category="reputation",
    homepage="https://urlscan.io",
    description=("Public archive of sandboxed browser scans: final page, server, certificate, downloaded "
                 "files and a screenshot. Context only; never submits a scan."),
    requires_api_key=False,
    api_key_env="URLSCAN_API_KEY",
    reliability_grade="B",
    weight=0.0,                 # context only: never counted in the aggregate
    rate_limit_per_min=30,      # [measured] anonymous search, per IP address
    rate_limit_per_day=1000,    # [assumed]
)

SUPPORTED: frozenset[IocType] = frozenset({IocType.DOMAIN, IocType.URL, IocType.IPV4, IocType.IPV6})
SCANS = 10                      # newest scans read per search
_FIELD = {IocType.DOMAIN: "page.domain", IocType.URL: "page.url", IocType.IPV4: "page.ip", IocType.IPV6: "page.ip"}


def query_for(indicator: Indicator) -> str:
    """The search, the value quoted (Elasticsearch query syntax: `\\` and `"` escaped)."""
    value = indicator.value.replace("\\", "\\\\").replace('"', '\\"')
    return f'{_FIELD[indicator.type]}:"{value}"'


def _scan(x: dict[str, Any]) -> dict[str, Any]:
    task, page = as_dict(x.get("task")), as_dict(x.get("page"))
    uuid = str(x.get("_id") or task.get("uuid") or "")
    return {"time": to_iso(task.get("time")), "url": task.get("url"), "page_url": page.get("url"),
            "domain": page.get("domain"), "ip": page.get("ip"), "asn": page.get("asn"), "asn_name": page.get("asnname"),
            "server": page.get("server"), "status": page.get("status"), "tls_issuer": page.get("tlsIssuer"),
            "domain_age_days": non_negative_int(page.get("domainAgeDays"), maximum=100_000),
            "submitted_by": task.get("source") or task.get("method"), "visibility": task.get("visibility"),
            "result": f"https://urlscan.io/result/{uuid}/" if uuid.replace("-", "").isalnum() and uuid else None,
            "screenshot": x.get("screenshot") if str(x.get("screenshot") or "").startswith("https://urlscan.io/") else None,
            "files": [{"sha256": f.get("sha256"), "filename": f.get("filename"), "type": f.get("mimeDescription")}
                      for f in as_list(x.get("files")) if isinstance(f, dict)][:10]}


def parse_search(indicator: Indicator, payload: dict[str, Any], *, latency_ms: int | None = None) -> Observation:
    """A decoded 200 search answer -> a validated `Observation`. Raises on a malformed payload."""
    results = payload["results"]
    if not isinstance(results, list):
        raise TypeError("results is not a list")
    scans = [_scan(x) for x in results if isinstance(x, dict)][:SCANS]
    total = non_negative_int(payload.get("total"), maximum=10**9) or len(scans)
    days = non_negative_int(payload.get("search_date_limit_days"), maximum=100_000)
    window = f" in the last {days} days" if days else ""
    if not scans:
        return Observation(source=SPEC.slug, status="not_found", is_live=True, latency_ms=latency_ms or 0, http_status=200,
                           summary=f"urlscan.io has no public scan of {indicator.value}{window}.", raw=payload)
    new = scans[0]
    files = list({f["sha256"]: f for s in scans for f in s["files"] if f["sha256"]}.values())   # one per file, not per scan
    summary = (f"urlscan.io: {total}{'+' if payload.get('has_more') else ''} public scan{'s' if total != 1 else ''}{window}, "
               f"newest {str(new['time'])[:10]}" + (f" (submitted by {new['submitted_by']})" if new["submitted_by"] else "")
               + (f": served from {new['ip']}" + (f" ({new['asn_name']})" if new["asn_name"] else "") if new["ip"] else "")
               + (f"; the page made the browser download {len(files)} file{'s' if len(files) != 1 else ''}" if files else "")
               + ".")
    relations: list[Relation] = []
    if indicator.type in (IocType.DOMAIN, IocType.URL):
        rel = RelType.RESOLVES_TO if indicator.type is IocType.DOMAIN else RelType.HOSTED_ON
        for ip in dict.fromkeys(s["ip"] for s in scans if isinstance(s["ip"], str)):
            if detect(ip).type in (IocType.IPV4, IocType.IPV6):
                relations.append(Relation(rel_type=rel, target_value=ip, confidence=60,
                                          attributes={"observed": next(s["time"] for s in scans if s["ip"] == ip),
                                                      "seen_by": "urlscan.io scan"}))
    if indicator.type is IocType.URL:
        for sha in (f["sha256"] for f in files if isinstance(f["sha256"], str)):
            if detect(sha).type is IocType.SHA256:
                relations.append(Relation(rel_type=RelType.DOWNLOADS_FROM, target_value=sha, target_type=IocType.SHA256,
                                          direction="in", confidence=70, attributes={"seen_by": "urlscan.io scan"}))
    return validate_observation(SPEC.slug, {
        "status": "ok", "verdict": "unknown", "score": None, "summary": summary[:2000], "facts": {},
        "evidence": {"total": total, "scans": scans, "search_date_limit_days": days, "query": query_for(indicator)},
        "raw": payload, "relations": [r.model_dump() for r in relations[:SCANS]],
        "evidence_url": new["result"] or f"https://urlscan.io/search/#{quote(query_for(indicator))}",
        "is_live": True, "latency_ms": latency_ms or 0, "http_status": 200,
    }, indicator.type)


def _error_of(body: Any) -> tuple[str, str]:
    """urlscan.io: `{"message": ..., "status": 403, "errors": [{"title", "detail"}]}`."""
    return str(as_dict(body).get("status") or ""), str(as_dict(body).get("message") or "")


class URLScanAdapter:
    """Fetch + parse for urlscan.io search. Safe to share across threads; holds no key and no database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._base = base_url.rstrip("/")

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    def fetch(self, indicator: Indicator, *, api_key: str | None = None) -> Observation:
        """One search. Never raises; never submits a scan."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        headers = {"Accept": "application/json", **({"API-Key": api_key.strip()} if api_key and api_key.strip() else {})}
        reply = fetch_json(SPEC, self._client, f"{self._base}/search/", headers=headers,
                           params={"q": query_for(indicator), "size": SCANS})
        if isinstance(reply, Observation):
            return reply
        if reply.status != 200:
            return map_status(SPEC, reply, what=indicator.value, error_of=_error_of)
        try:
            return parse_search(indicator, reply.body, latency_ms=reply.latency_ms)
        except Exception as exc:
            return non_answer(SPEC, "error", f"urlscan.io answered but the response could not be understood: "
                              f"{type(exc).__name__}: {str(exc)[:300]}", http_status=200, latency_ms=reply.latency_ms,
                              is_live=True, raw=reply.body if isinstance(reply.body, dict) else None)


__all__ = ["SPEC", "SUPPORTED", "URLScanAdapter", "parse_search", "query_for"]
