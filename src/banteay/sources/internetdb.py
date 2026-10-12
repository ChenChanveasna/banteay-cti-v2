"""Shodan InternetDB adapter: what Shodan's internet-wide scans saw on one IP address.

One keyless GET (`https://internetdb.shodan.io/{ip}`) answers with six lists: open ports, CPEs
(the software behind them), tags, hostnames and the CVEs Shodan associates with that software.
It works in zero-key mode (ADR 0003) and is the first source that says what an address EXPOSES.

What it is NOT: a reputation source. Measured on real answers (ADR 0032):

    Exposure is not malice.

`103.160.59.97` has two CVEs and an end-of-life product; that makes it a likely VICTIM, not an
attacker. Our malicious test address `154.23.182.117` is simply unknown to InternetDB (404). So this
source never gives a verdict or score (always `unknown`): it is listed in the case file and never
averaged into the aggregate. What it adds:

* **context in words** - `scanner` (Shodan saw it scanning the internet: the "mass scanner" label
  GreyNoise used to give), `cloud` / `cdn`, `eol-product`;
* **one fact** - `is_hosting`, asserted only as True for the `cloud` and `cdn` tags (the rest of a
  host's facts come from better-graded sources);
* **edges** - ip `has-vulnerability` -> CVE, at most 25 per answer (newest first), confidence 30:
  Shodan infers a CVE from a version banner, it does not test it. One host had 232; the full list
  stays in `evidence`.

Hostnames are evidence only, never facts or edges: they mix reverse DNS, certificate names and
forward DNS with no dates (`8.8.8.8` lists `www.limberupphysio.pthealth.ca`), so a `resolves-to`
edge built from them would be wrong as often as right.

IP addresses only (v4 and v6). Unknown address and malformed input both answer
404 `{"detail": "No information available"}` [measured]; we only ever send valid public addresses.
No rate-limit headers are returned; answers are cached by Cloudflare for 5 days [measured].
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import httpx

from ..indicators import Indicator, IocType, RelType
from ..validation.contracts import Observation, validate_observation
from .base import SourceSpec, fetch_json, map_status, non_answer, precheck
from .parsing import as_dict, as_list, hostname

BASE_URL = "https://internetdb.shodan.io"

SPEC = SourceSpec(
    slug="shodan-internetdb",
    name="Shodan InternetDB",
    category="reputation",
    homepage="https://internetdb.shodan.io",
    description=(
        "Open ports, software, tags (scanner, cloud, cdn, end-of-life) and inferred CVEs for an IP "
        "address, from Shodan's internet-wide scans. No key. Context only: never a verdict."
    ),
    requires_api_key=False,
    api_key_env=None,
    # Grade B: Shodan scans directly, but CVEs are inferred from banners and data can be weeks old.
    reliability_grade="B",
    weight=0.5,                 # unused while it gives no opinion; kept below the reputation sources
    rate_limit_per_min=60,      # [assumed] no limit is published and no rate-limit header is sent
    rate_limit_per_day=None,
    cache_ttl_seconds=604_800,  # data is refreshed by Shodan's weekly-ish scans; Cloudflare caches 5 days
)

SUPPORTED: frozenset[IocType] = frozenset({IocType.IPV4, IocType.IPV6})

# ------------------------------------------------------------------ policy
#: Tags that say the address belongs to a hosting / CDN provider (the only fact asserted).
HOSTING_TAGS = frozenset({"cloud", "cdn"})
#: What each recorded tag means, for the summary. Unknown tags are shown as they are.
TAG_WORDS = {
    "scanner": "seen scanning the internet (mass-scanner noise, rarely a targeted attack)",
    "cloud": "a cloud provider's address",
    "cdn": "a content delivery network",
    "eol-product": "runs end-of-life software",
}
MAX_CVE_EDGES = 25
EDGE_CONFIDENCE = 30
#: Caps on what is kept in evidence (a host had 232 CVEs).
MAX_KEPT = 500
_CVE = re.compile(r"CVE-(\d{4})-(\d{4,7})")


def _cves(values: Any) -> list[str]:
    """Valid CVE ids, de-duplicated, newest first (year, then number)."""
    found = {m.group(0): (int(m.group(1)), int(m.group(2)))
             for v in as_list(values) if isinstance(v, str) and (m := _CVE.fullmatch(v.strip().upper()))}
    return sorted(found, key=lambda c: found[c], reverse=True)


def parse_host(indicator: Indicator, payload: dict[str, Any], *, latency_ms: int | None = None) -> Observation:
    """A decoded 200 answer -> a validated `Observation`. Raises on a malformed payload, which the
    adapter turns into an `error` that keeps the raw body."""
    if not isinstance(payload, dict) or not isinstance(payload.get("ports"), list):
        raise KeyError("no 'ports' list in the answer")
    ports = sorted({p for p in payload["ports"] if type(p) is int and 0 <= p <= 65535})
    tags = sorted({t.strip().lower()[:40] for t in as_list(payload.get("tags")) if isinstance(t, str) and t.strip()})
    cpes = sorted({c.strip()[:200] for c in as_list(payload.get("cpes")) if isinstance(c, str) and c.startswith("cpe:")})
    hosts = sorted({h for x in as_list(payload.get("hostnames")) if (h := hostname(x))})
    cves = _cves(payload.get("vulns"))

    summary = (f"Shodan saw {len(ports)} open port{'s' if len(ports) != 1 else ''}"
               + (f" ({', '.join(map(str, ports[:12]))}{', ...' if len(ports) > 12 else ''})" if ports else "") + ".")
    if tags:
        summary += " Tagged " + "; ".join(f"{t}: {TAG_WORDS[t]}" if t in TAG_WORDS else t for t in tags) + "."
    if cves:
        summary += (f" {len(cves)} CVE{'s' if len(cves) != 1 else ''} inferred from software versions"
                    " (not tested; this says the host may be vulnerable, not that it is malicious).")

    return validate_observation(SPEC.slug, {
        "status": "ok",
        "verdict": "unknown",           # exposure is not malice: never an opinion
        "score": None,
        "summary": summary[:2000],
        "facts": {"is_hosting": True} if HOSTING_TAGS & set(tags) else {},
        "evidence": {
            "ports": ports[:MAX_KEPT],
            "tags": tags[:50],
            "cpes": cpes[:MAX_KEPT],
            "hostnames": hosts[:50],
            "vulns": cves[:MAX_KEPT],
            "vuln_count": len(cves),
        },
        "relations": [
            {"rel_type": RelType.HAS_VULNERABILITY, "target_value": cve, "target_type": IocType.CVE,
             "confidence": EDGE_CONFIDENCE, "attributes": {"inferred_from": "software version banner"}}
            for cve in cves[:MAX_CVE_EDGES]
        ],
        "raw": payload,
        "evidence_url": f"https://www.shodan.io/host/{quote(indicator.value, safe=':')}",
        "is_live": True,
        "latency_ms": latency_ms if latency_ms is not None else 0,
        "http_status": 200,
    }, indicator.type)


class InternetDBAdapter:
    """Fetch + parse for Shodan InternetDB. Safe to share across threads; holds no key and no
    database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._base = base_url.rstrip("/")

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    def fetch(self, indicator: Indicator, *, api_key: str | None = None) -> Observation:
        """One request. Never raises."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        reply = fetch_json(SPEC, self._client, f"{self._base}/{quote(indicator.value, safe=':')}",
                           headers={"Accept": "application/json"})
        if isinstance(reply, Observation):
            return reply
        if reply.status != 200:
            # 404 = Shodan has no scan data for it: an answer (`not_found`), never "clean".
            return map_status(SPEC, reply, what=indicator.value,
                              error_of=lambda body: ("", str(as_dict(body).get("detail") or "")))
        try:
            return parse_host(indicator, reply.body, latency_ms=reply.latency_ms)
        except Exception as exc:
            return non_answer(
                SPEC, "error",
                f"Shodan InternetDB answered but the response could not be understood: "
                f"{type(exc).__name__}: {str(exc)[:300]}",
                http_status=200, latency_ms=reply.latency_ms, is_live=True,
                raw=reply.body if isinstance(reply.body, dict) else None,
            )


__all__ = ["SPEC", "SUPPORTED", "InternetDBAdapter", "parse_host"]
