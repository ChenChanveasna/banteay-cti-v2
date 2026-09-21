"""AbuseIPDB adapter (API v2 `check`, free tier).

The second adapter, and the one that decided what `base.py` should hold: the timed
HTTP call, status mapping and safe-access helpers are shared with VirusTotal, while
the response shape, the error shape and - most of all - the *meaning* of the numbers
are this file's own.

What AbuseIPDB is, and is not. It is a crowd-sourced database of abuse REPORTS
against IP addresses (SSH brute force, spam, scanning). It answers "has anyone
complained about this address, and how confident is the service that the
complaints are real?". It does not analyse files or domains, has no engines, and
knows nothing about infrastructure that has not been complained about. That drives
the one policy decision that matters here:

    Silence is not innocence.

`154.23.182.117` scores 0 with 0 reports - while VirusTotal flags it and the domain
pointing at it as malicious. Malware C2 and phishing hosting attract few abuse
reports. So an address with no reports is `unknown`, NOT `benign`; only an explicit
whitelist entry, or reports the service itself scores as low-confidence, count as
evidence of good behaviour. Otherwise this source would drag every aggregate
towards "clean" exactly when it has nothing to say.

IP addresses only (v4 and v6). No relationship edges: AbuseIPDB asserts none.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from ..indicators import Indicator, IocType
from ..validation.contracts import Observation, validate_observation
from .base import Reply, SourceSpec, fetch_json, map_status, non_answer, precheck
from .parsing import as_dict, as_list, dig, hostname, non_negative_int, to_iso

BASE_URL = "https://api.abuseipdb.com/api/v2"

SPEC = SourceSpec(
    slug="abuseipdb",
    name="AbuseIPDB",
    category="reputation",
    homepage="https://www.abuseipdb.com",
    description=(
        "Crowd-sourced abuse reports for IP addresses: a confidence score, report "
        "counts, ISP, usage type, Tor and whitelist flags."
    ),
    requires_api_key=True,
    api_key_env="ABUSEIPDB_API_KEY",
    # Grade B: usually reliable, but crowd-sourced (false reports happen and
    # shared hosting punishes innocent neighbours). Below VirusTotal on every fact
    # they both know, so VT decides ties on country and ISP.
    reliability_grade="B",
    weight=1.0,
    rate_limit_per_min=60,     # [assumed] AbuseIPDB publishes a daily limit only
    rate_limit_per_day=1000,   # [measured] x-ratelimit-limit on the free tier
)

#: AbuseIPDB answers for addresses only.
SUPPORTED: frozenset[IocType] = frozenset({IocType.IPV4, IocType.IPV6})

# ------------------------------------------------------------------ policy
# What AbuseIPDB's numbers MEAN, in one place. This source's verdict only.
#: AbuseIPDB's own "abuse confidence" (0-100). At or above this the service is
#: itself confident the address is abusive.
MALICIOUS_AT = 75
SUSPICIOUS_AT = 25
#: An address that is whitelisted (Google DNS, big CDNs) is benign whatever the
#: report count says - 8.8.8.8 has 203 reports and a score of 0.
WHITELISTED_SCORE_CAP = 10
#: The lookback window sent with every request. Reports older than this stop
#: counting towards `abuseConfidenceScore`.
DEFAULT_MAX_AGE_DAYS = 90
MAX_COUNT = 10_000_000


def assess(score: int | None, reports: int, *, whitelisted: bool) -> tuple[str, int | None]:
    """`(verdict, score)`.

    Order matters: whitelist first, then silence, then the service's own score.
    """
    score = max(0, min(100, score)) if isinstance(score, int) else None
    if whitelisted:
        return "benign", min(score or 0, WHITELISTED_SCORE_CAP)
    if reports == 0 or score is None:
        return "unknown", None          # silence is not innocence
    if score >= MALICIOUS_AT:
        return "malicious", score
    if score >= SUSPICIOUS_AT:
        return "suspicious", score
    return "benign", score              # reported, but the service itself doubts the reports


# -------------------------------------------------------------------- parse
def _data(payload: Any) -> dict[str, Any]:
    """The `data` object. Raises KeyError/TypeError on a malformed payload, which the
    adapter turns into an `error` observation that keeps the raw body."""
    data = payload["data"]
    if not isinstance(data, dict) or ("abuseConfidenceScore" not in data and "ipAddress" not in data):
        raise KeyError("data has neither ipAddress nor abuseConfidenceScore")
    return data


def ip_facts(d: dict[str, Any]) -> dict[str, Any]:
    country = d.get("countryCode")
    usage = d.get("usageType") if isinstance(d.get("usageType"), str) else None
    facts: dict[str, Any] = {
        "country": country.upper() if isinstance(country, str) and len(country) == 2 else None,
        "isp": d.get("isp") if isinstance(d.get("isp"), str) else None,
        "usage_type": usage[:64] if usage else None,
        "hostnames": [h for x in as_list(d.get("hostnames")) if (h := hostname(x))],
        "is_tor_exit": d.get("isTor") if isinstance(d.get("isTor"), bool) else None,
        # Only ever assert True: any other usage type is simply "not known to be hosting".
        "is_hosting": True if usage and "data center" in usage.lower() else None,
        "abuse_reports": non_negative_int(d.get("totalReports"), maximum=MAX_COUNT),
    }
    return {k: v for k, v in facts.items() if v not in (None, "", [], {})}


def _summary(d: dict[str, Any], verdict: str, score: int | None, reports: int, users: int | None,
             whitelisted: bool, max_age: int) -> str:
    isp = d.get("isp") if isinstance(d.get("isp"), str) else None
    if whitelisted:
        text = f"Whitelisted by AbuseIPDB ({reports} reports on file are discounted)."
    elif reports == 0:
        text = (f"No abuse reports in the last {max_age} days. AbuseIPDB only knows about reported abuse, "
                f"so this is silence, not proof the address is clean.")
    else:
        text = f"Abuse confidence {d.get('abuseConfidenceScore')}% from {reports} report{'s' if reports != 1 else ''}"
        text += f" by {users} distinct user{'s' if users != 1 else ''}" if users else ""
        last = to_iso(d.get("lastReportedAt"))
        text += f", most recently {last[:10]}." if last else "."
    if d.get("isTor") is True:
        text += " This is a Tor exit node: abuse reports against it reflect the traffic it relays."
    if isp:
        usage = d.get("usageType")
        text += f" ISP: {isp}" + (f" ({usage})." if isinstance(usage, str) and usage else ".")
    return text[:2000]


def parse_check(indicator: Indicator, payload: dict[str, Any], *, latency_ms: int | None = None,
                rate_limit: dict[str, str] | None = None, max_age_days: int = DEFAULT_MAX_AGE_DAYS) -> Observation:
    """A decoded 200 `check` response -> a validated `Observation`. Raises on a
    malformed payload; `AbuseIPDBAdapter.fetch` turns that into an `error`."""
    d = _data(payload)
    reports = non_negative_int(d.get("totalReports"), maximum=MAX_COUNT) or 0
    users = non_negative_int(d.get("numDistinctUsers"), maximum=MAX_COUNT)
    whitelisted = d.get("isWhitelisted") is True
    raw_score = d.get("abuseConfidenceScore")
    verdict, score = assess(raw_score if isinstance(raw_score, int) and not isinstance(raw_score, bool) else None,
                            reports, whitelisted=whitelisted)
    address = str(d.get("ipAddress") or indicator.value)

    return validate_observation(SPEC.slug, {
        "status": "ok",
        "verdict": verdict,
        "score": score,
        "summary": _summary(d, verdict, score, reports, users, whitelisted, max_age_days),
        "facts": ip_facts(d),
        "evidence": {
            "abuse_confidence_score": raw_score if isinstance(raw_score, int) and not isinstance(raw_score, bool) else None,
            "total_reports": reports,
            "distinct_users": users,
            "last_reported_at": to_iso(d.get("lastReportedAt")),
            "max_age_days": max_age_days,
            "is_whitelisted": whitelisted,
            "is_tor": d.get("isTor") if isinstance(d.get("isTor"), bool) else None,
            "usage_type": d.get("usageType"),
            "isp": d.get("isp"),
            # The ISP's own domain (e.g. google.com for 8.8.8.8), NOT a domain this
            # address serves - so it is evidence, never a graph edge.
            "isp_domain": d.get("domain"),
            "country_name": d.get("countryName"),
            "ip_version": d.get("ipVersion") if isinstance(d.get("ipVersion"), int) else None,
            # Stored, but excluded from the content hash: what is left of today's
            # quota changes on every call without the answer changing. The pipeline
            # reads it to keep `source_quota_usage` honest.
            "volatile": {"rate_limit": dict(rate_limit or {})},
        },
        "raw": payload,
        "evidence_url": f"https://www.abuseipdb.com/check/{quote(address, safe=':')}",
        "is_live": True,
        "latency_ms": latency_ms if latency_ms is not None else 0,
        "http_status": 200,
    }, indicator.type)


def _error_of(body: Any) -> tuple[str, str]:
    """AbuseIPDB lists errors: `{"errors": [{"detail": ..., "status": ...}]}`."""
    first = as_dict(dig(body, "errors", 0))
    return str(first.get("status") or ""), str(first.get("detail") or "")


# ------------------------------------------------------------------ adapter
class AbuseIPDBAdapter:
    """Fetch + parse for AbuseIPDB. Safe to share across threads; holds no key and
    no database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL,
                 max_age_days: int = DEFAULT_MAX_AGE_DAYS) -> None:
        self._client = client
        self._base = base_url.rstrip("/")
        self._max_age = max(1, min(int(max_age_days), 365))

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    def fetch(self, indicator: Indicator, *, api_key: str | None) -> Observation:
        """One request. Never raises."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        reply = fetch_json(
            SPEC, self._client, f"{self._base}/check",
            headers={"Key": api_key or "", "Accept": "application/json"},
            params={"ipAddress": indicator.value, "maxAgeInDays": self._max_age},
        )
        if isinstance(reply, Observation):
            return reply
        if reply.status != 200:
            return self._map_status(reply, what=indicator.value)
        try:
            return parse_check(indicator, reply.body, latency_ms=reply.latency_ms,
                               rate_limit=_rate_limit(reply), max_age_days=self._max_age)
        except Exception as exc:
            return non_answer(
                SPEC, "error",
                f"AbuseIPDB answered but the response could not be understood: {type(exc).__name__}: {str(exc)[:300]}",
                http_status=200, latency_ms=reply.latency_ms, is_live=True,
                raw=reply.body if isinstance(reply.body, dict) else None,
            )

    def _map_status(self, reply: Reply, *, what: str) -> Observation:
        # 422 = "not a valid IP". We only send validated addresses, so seeing it means
        # our own canonicalisation disagrees with AbuseIPDB's: worth an error, not a shrug.
        return map_status(SPEC, reply, what=what, error_of=_error_of)


def _rate_limit(reply: Reply) -> dict[str, str]:
    """`{"limit", "remaining", "reset"}` from the response headers, when present."""
    h = reply.headers
    return {k: h[f"x-ratelimit-{k}"] for k in ("limit", "remaining", "reset") if f"x-ratelimit-{k}" in h}


__all__ = ["SPEC", "SUPPORTED", "AbuseIPDBAdapter", "assess", "ip_facts", "parse_check"]
