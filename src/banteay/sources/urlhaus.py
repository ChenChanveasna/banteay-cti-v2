"""URLhaus (abuse.ch): URLs that serve malware, whether they still do, and what they served (ADR 0042).

Three lookups, one request each, chosen by the indicator's type:

* a **URL** (`/v1/url/`): is it a malware-download URL, is it `online` / `offline` / `unknown` now,
  which blocklists list its host, and the payloads (files) it served;
* a **domain or address** (`/v1/host/`): how many malware URLs it has hosted, how many are online,
  and the newest ones;
* a **file hash** (`/v1/payload/`, MD5 or SHA-256): the URLs that served this file.

What it adds here: URL lookups had VirusTotal's engine count only, and URLhaus says whether a URL is
**still online** (v1's lesson: never call something active unless the source says so). The payload
lists join URLs to files: `file --downloads-from--> url` ("this file was downloaded from this URL").

Measured 2026-10-18 (recorded fixtures):

* `gitlab.com` has hosted 1,050 malware URLs (100 returned). A shared platform hosts other people's
  uploads: its host lookup gives no verdict (the `DOMAIN_STOPLIST` / `PLATFORM_DOMAINS` names), and
  the summary sends the analyst to the URL itself;
* blocklist status is returned for an IPv4 host too (the documentation says it is not).

Verdicts. A listed URL is `malicious` whatever its status (it delivered malware; the score says how
current: online 95, unknown 85, offline 70). A file it lists is `malicious` (85). A host: on a
blocklist (Spamhaus DBL, SURBL) or an address with an online malware URL -> `malicious`; a domain with
an online malware URL -> `suspicious` (often a compromised site); only offline URLs -> `suspicious`
with a low score.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..indicators import Indicator, IocType, RelType, detect
from ..indicators.patterns import DOMAIN_STOPLIST, PLATFORM_DOMAINS
from ..validation.contracts import EntityMention, Observation, Relation, validate_observation
from .abusech import KEY_ENV, family, non_ok, post
from .base import SourceSpec, non_answer, precheck
from .parsing import as_dict, as_list, non_negative_int, to_iso

BASE_URL = "https://urlhaus-api.abuse.ch/v1"

SPEC = SourceSpec(
    slug="urlhaus",
    name="URLhaus",
    category="reputation",
    homepage="https://urlhaus.abuse.ch",
    description=("abuse.ch's database of malware-distribution URLs: online/offline status, blocklist "
                 "listings, the payloads each URL served, and every malware URL on a host."),
    requires_api_key=True,
    api_key_env=KEY_ENV,
    reliability_grade="B",
    weight=1.0,
    rate_limit_per_min=30,     # [assumed] abuse.ch publishes no number, only "fair use"
    rate_limit_per_day=2000,   # [assumed]
)

SUPPORTED: frozenset[IocType] = frozenset({IocType.URL, IocType.DOMAIN, IocType.IPV4, IocType.MD5, IocType.SHA256})
URL_SCORE = {"online": 95, "unknown": 85, "offline": 70}
EDGES = 10          # URLs or payloads turned into edges from one answer


def _listed(blacklists: Any) -> list[str]:
    """The blocklists that list the host: `{"spamhaus_dbl": "abused_legit_malware", "surbl": "listed"}`."""
    return sorted(k for k, v in as_dict(blacklists).items() if isinstance(v, str) and v not in ("not listed", ""))


def _payload_relation(p: dict[str, Any]) -> Relation | None:
    """A payload a URL served -> `file --downloads-from--> url`, with what URLhaus knows of the file."""
    sha = p.get("response_sha256")
    if not isinstance(sha, str) or detect(sha).type is not IocType.SHA256:
        return None
    facts = {"sha256": sha, "md5": p.get("response_md5"), "file_type": p.get("file_type"),
             "size_bytes": non_negative_int(int(p["response_size"]) if str(p.get("response_size", "")).isdigit() else None,
                                            maximum=10**12),
             "names": [p["filename"]] if isinstance(p.get("filename"), str) and p["filename"] else [],
             "malware_families": [n] if (n := family(p.get("signature"))) else [], "ssdeep": p.get("ssdeep")}
    return Relation(rel_type=RelType.DOWNLOADS_FROM, target_value=sha, direction="in", confidence=85,
                    attributes={"firstseen": p.get("firstseen"), "virustotal": p.get("virustotal")},
                    target_facts={k: v for k, v in facts.items() if v not in (None, "", [])})


def parse_answer(indicator: Indicator, payload: dict[str, Any], *, latency_ms: int | None = None) -> Observation:
    """A decoded `ok` answer -> a validated `Observation`. Raises on a malformed payload."""
    t = indicator.type
    relations: list[Relation] = []
    names: set[str] = set()
    facts: dict[str, Any] = {}
    if t is IocType.URL:
        status = str(payload.get("url_status") or "unknown")
        verdict, score = "malicious", URL_SCORE.get(status, 85)
        payloads = [p for p in as_list(payload.get("payloads")) if isinstance(p, dict)]
        listed = _listed(payload.get("blacklists"))
        summary = (f"URLhaus lists it as a malware-download URL, now {status}; added {str(payload.get('date_added'))[:10]}"
                   f"{', ' + str(len(payloads)) + ' payload(s) seen' if payloads else ''}"
                   f"{'; host on ' + ', '.join(listed) if listed else ''}.")
        relations = [r for p in payloads[:EDGES] if (r := _payload_relation(p))]
        names = {n for p in payloads if (n := family(p.get("signature")))}
        if isinstance(payload.get("host"), str) and detect(payload["host"]).type is not IocType.KEYWORD:
            relations.append(Relation(rel_type=RelType.HOSTED_ON, target_value=payload["host"], confidence=90))
        evidence = {"url_status": status, "threat": payload.get("threat"), "date_added": to_iso(payload.get("date_added")),
                    "blacklists": as_dict(payload.get("blacklists")), "tags": as_list(payload.get("tags"))[:20],
                    "reporter": payload.get("reporter"), "payload_count": len(payloads),
                    "takedown_time_seconds": payload.get("takedown_time_seconds"),
                    "volatile": {"last_online": payload.get("last_online")}}
    elif t in (IocType.DOMAIN, IocType.IPV4):
        urls = [u for u in as_list(payload.get("urls")) if isinstance(u, dict) and isinstance(u.get("url"), str)]
        online = [u for u in urls if u.get("url_status") == "online"]
        count = int(payload["url_count"]) if str(payload.get("url_count", "")).isdigit() else len(urls)
        listed = _listed(payload.get("blacklists"))
        platform = indicator.value in DOMAIN_STOPLIST or indicator.value in PLATFORM_DOMAINS
        if platform:
            verdict, score = "unknown", None
        elif listed or (online and t is IocType.IPV4):
            verdict, score = "malicious", 90 if listed else 85
        else:
            verdict, score = "suspicious", 60 if online else 30
        summary = (f"URLhaus has seen {count} malware URL{'s' if count != 1 else ''} on it"
                   f" ({len(online)} of the {len(urls)} returned still online), first {str(payload.get('firstseen'))[:10]}"
                   f"{'; on ' + ', '.join(listed) if listed else ''}.")
        if platform:
            summary += (" It is a shared platform: these are other people's uploads, not the platform's own. "
                        "Look up the URL itself.")
        relations = [Relation(rel_type=RelType.HOSTED_ON, target_value=u["url"], direction="in", confidence=90,
                              attributes={"url_status": u.get("url_status"), "threat": u.get("threat"),
                                          "date_added": to_iso(u.get("date_added")), "tags": as_list(u.get("tags"))[:10]})
                     for u in (online + [u for u in urls if u not in online])[:EDGES]
                     if detect(u["url"]).type is IocType.URL]
        evidence = {"url_count": count, "online": len(online), "returned": len(urls), "blacklists": as_dict(payload.get("blacklists")),
                    "firstseen": to_iso(payload.get("firstseen")), "shared_platform": platform}
    else:   # a payload
        urls = [u for u in as_list(payload.get("urls")) if isinstance(u, dict) and isinstance(u.get("url"), str)]
        verdict, score = "malicious", 85
        name = family(payload.get("signature"))
        names = {name} if name else set()
        summary = (f"URLhaus has seen this file served by {len(urls)} malware URL{'s' if len(urls) != 1 else ''}"
                   f"{' (' + name + ')' if name else ''}, first {str(payload.get('firstseen'))[:10]}.")
        relations = [Relation(rel_type=RelType.DOWNLOADS_FROM, target_value=u["url"], confidence=85,
                              attributes={"url_status": u.get("url_status"), "firstseen": u.get("firstseen"),
                                          "filename": u.get("filename")})
                     for u in urls[:EDGES] if detect(u["url"]).type is IocType.URL]
        facts = {"md5": payload.get("md5_hash"), "sha256": payload.get("sha256_hash"), "file_type": payload.get("file_type"),
                 "size_bytes": int(payload["file_size"]) if str(payload.get("file_size", "")).isdigit() else None,
                 "malware_families": sorted(names), "ssdeep": payload.get("ssdeep")}
        evidence = {"url_count": len(urls), "firstseen": to_iso(payload.get("firstseen")), "lastseen": to_iso(payload.get("lastseen")),
                    "virustotal": payload.get("virustotal"), "imphash": payload.get("imphash"), "tlsh": payload.get("tlsh"),
                    "magika": payload.get("magika")}
    mentions = [EntityMention(kind="malware_family", name=n, rel_type=RelType.INDICATES, confidence=70)  # type: ignore[arg-type]
                for n in sorted(names)]
    ref = payload.get("urlhaus_reference")
    return validate_observation(SPEC.slug, {
        "status": "ok", "verdict": verdict, "score": score, "summary": summary[:2000],
        "facts": {k: v for k, v in facts.items() if v not in (None, "", [])},
        "evidence": evidence, "raw": payload,
        "entities": [m.model_dump() for m in mentions],
        "relations": [r.model_dump() for r in relations],
        "evidence_url": ref if isinstance(ref, str) and ref.startswith("https://urlhaus.abuse.ch/") else None,
        "is_live": True, "latency_ms": latency_ms or 0, "http_status": 200,
    }, indicator.type)


class URLhausAdapter:
    """Fetch + parse for URLhaus. Safe to share across threads; holds no key and no database handle."""

    spec = SPEC

    def __init__(self, client: httpx.Client | None = None, *, base_url: str = BASE_URL) -> None:
        self._client = client
        self._base = base_url.rstrip("/")

    def supports(self, indicator: Indicator) -> bool:
        return indicator.type in SUPPORTED

    def will_request(self, indicator: Indicator, *, api_key: str | None = None) -> bool:
        return precheck(SPEC, indicator, api_key, SUPPORTED) is None

    def fetch(self, indicator: Indicator, *, api_key: str | None) -> Observation:
        """One request (url, host or payload). Never raises."""
        blocked = precheck(SPEC, indicator, api_key, SUPPORTED)
        if blocked is not None:
            return blocked
        t, v = indicator.type, indicator.value
        path, form = (("url", {"url": v}) if t is IocType.URL else ("payload", {"md5_hash": v}) if t is IocType.MD5
                      else ("payload", {"sha256_hash": v}) if t is IocType.SHA256 else ("host", {"host": v}))
        reply = post(SPEC, self._client, f"{self._base}/{path}/", api_key or "", form=form)
        if isinstance(reply, Observation):
            return reply
        if (refused := non_ok(SPEC, reply, what=v)) is not None:
            return refused
        try:
            return parse_answer(indicator, reply.body, latency_ms=reply.latency_ms)
        except Exception as exc:
            return non_answer(SPEC, "error", f"URLhaus answered but the response could not be understood: "
                              f"{type(exc).__name__}: {str(exc)[:300]}", http_status=200, latency_ms=reply.latency_ms,
                              is_live=True, raw=reply.body if isinstance(reply.body, dict) else None)


__all__ = ["SPEC", "SUPPORTED", "URLhausAdapter", "parse_answer"]
