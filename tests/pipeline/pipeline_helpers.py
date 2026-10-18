"""Helpers for pipeline tests: a fake network that answers from the recorded responses.

One `httpx.Client` whose transport routes by host and path to the real recordings in
tests/fixtures/golden/, so the WHOLE pipeline (planning, quota, fan-out, adapters, contracts,
persistence, aggregation) runs offline against real data. The router also counts requests per
host, which is how the tests prove "no API call was made".
"""

from __future__ import annotations

import json
import threading
from collections import Counter
from pathlib import Path
from typing import Any

import httpx

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "golden"
SHA = "00ef65d6480a793cfcd2a357edd2b738e3c4fe8b5d44b53effc2888b890ea965"


def golden(name: str) -> Any:
    data = json.loads((GOLDEN / name).read_text(encoding="utf-8"))
    data.pop("_meta", None)
    return data["_list"] if set(data) == {"_list"} else data   # a list answer (crt.sh), as sent


#: (host, path-suffix) -> fixture. First match wins.
ROUTES: list[tuple[str, str, str]] = [
    ("virustotal.com", "/ip_addresses/154.23.182.117/resolutions", "virustotal_ip_resolutions_154.23.182.117.json"),
    ("virustotal.com", "/domains/facaai3.com/resolutions", "virustotal_domain_resolutions_facaai3.com.json"),
    ("virustotal.com", "/domains/facaai3.com/communicating_files", "virustotal_domain_communicating_files_facaai3.com.json"),
    ("virustotal.com", f"/files/{SHA}/behaviour_mitre_trees", f"virustotal_file_behaviour_mitre_{SHA}.json"),
    ("virustotal.com", f"/files/{SHA}/contacted_domains", f"virustotal_file_contacted_domains_{SHA}.json"),
    ("virustotal.com", f"/files/{SHA}/contacted_ips", f"virustotal_file_contacted_ips_{SHA}.json"),
    ("virustotal.com", f"/files/{SHA}/contacted_urls", f"virustotal_file_contacted_urls_{SHA}.json"),
    ("virustotal.com", f"/files/{SHA}/dropped_files", f"virustotal_file_dropped_files_{SHA}.json"),
    ("virustotal.com", "/ip_addresses/154.23.182.117", "virustotal_ip_154.23.182.117.json"),
    ("virustotal.com", "/ip_addresses/8.8.8.8", "virustotal_ip_8.8.8.8.json"),
    ("virustotal.com", "/domains/facaai3.com", "virustotal_domain_facaai3.com.json"),
    ("virustotal.com", "/domains/google.com", "virustotal_domain_google.com.json"),
    ("virustotal.com", f"/files/{SHA}", f"virustotal_file_{SHA}.json"),
    ("abuseipdb.com", "/check", "@abuseipdb"),
    ("services.nvd.nist.gov", "@nvd", "@nvd"),
    ("otx.alienvault.com", "/domain/facaai3.com/passive_dns", "otx_domain_passive_dns_facaai3.com.json"),
    ("otx.alienvault.com", "/IPv4/154.23.182.117/general", "otx_ip_154.23.182.117.json"),
    ("otx.alienvault.com", "/IPv4/8.8.8.8/general", "otx_ip_8.8.8.8.json"),
    ("otx.alienvault.com", "/domain/facaai3.com/general", "otx_domain_facaai3.com.json"),
    ("otx.alienvault.com", "/domain/google.com/general", "otx_domain_google.com.json"),
    ("otx.alienvault.com", f"/file/{SHA}/general", f"otx_file_{SHA}.json"),
    # Shodan InternetDB (keyless). An address with no recording gets the fall-through 404, which is
    # also what the real service says for an address it has no data on (154.23.182.117).
    ("internetdb.shodan.io", "/8.8.8.8", "shodan-internetdb_ip_8.8.8.8.json"),
    ("internetdb.shodan.io", "/185.220.101.34", "shodan-internetdb_ip_185.220.101.34.json"),
    ("internetdb.shodan.io", "/66.240.205.34", "shodan-internetdb_ip_66.240.205.34.json"),
    ("internetdb.shodan.io", "/103.160.59.97", "shodan-internetdb_ip_103.160.59.97.json"),
    # RDAP (keyless), at the servers the bundled IANA bootstrap names. 154.23.182.117 is asked at
    # AFRINIC first, which redirects to ARIN (see RDAP_REDIRECTS), like the real one does.
    ("rdap.verisign.com", "/domain/facaai3.com", "rdap_domain_facaai3.com.json"),
    ("rdap.verisign.com", "/domain/google.com", "rdap_domain_google.com.json"),
    ("rdap.arin.net", "/ip/8.8.8.8", "rdap_ip_8.8.8.8.json"),
    ("rdap.arin.net", "/ip/154.23.182.117", "rdap_ip_154.23.182.117.json"),
    ("rdap.db.ripe.net", "/ip/185.220.101.34", "rdap_ip_185.220.101.34.json"),
]
#: (host, path suffix) -> where the registry sends us [measured 2026-10-12: AFRINIC 301 for this address]
RDAP_REDIRECTS = {("rdap.afrinic.net", "/ip/154.23.182.117"): "https://rdap.arin.net/registry/ip/154.23.182.117"}
ABUSE = {"154.23.182.117": "abuseipdb_ip_154.23.182.117.json", "8.8.8.8": "abuseipdb_ip_8.8.8.8.json",
         "185.220.101.34": "abuseipdb_ip_185.220.101.34.json"}


class FakeNetwork:
    """Routes requests to recorded responses; `fail` overrides a host with an HTTP status."""

    def __init__(self, *, fail: dict[str, int] | None = None, delay: dict[str, float] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.threads: set[str] = set()
        self.fail = dict(fail or {})
        self.delay = dict(delay or {})
        self._lock = threading.Lock()
        self.client = httpx.Client(transport=httpx.MockTransport(self._handle))

    def _handle(self, request: httpx.Request) -> httpx.Response:
        with self._lock:
            self.requests.append(request)
            self.threads.add(threading.current_thread().name)
        host = request.url.host
        wait = next((s for h, s in self.delay.items() if h in host), 0)
        if wait:
            import time
            time.sleep(wait)
        status = next((s for h, s in self.fail.items() if h in host), None)
        if status:
            return httpx.Response(status, json={"error": {"message": "injected failure"}, "errors": [{"detail": "injected"}]},
                                  headers={"retry-after": "30"} if status == 429 else {})
        path = request.url.path
        if host.endswith("abuse.ch"):
            return _abusech(request)
        if host == "urlscan.io":
            field, _, value = request.url.params.get("q", "").partition(":")
            kind = {"page.domain": "domain", "page.url": "url", "page.ip": "ip"}.get(field, "?")
            safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in value.strip('"'))[:80]
            fixture = GOLDEN / f"urlscan_{kind}_{safe}.json"
            return httpx.Response(200, json=golden(fixture.name) if fixture.is_file() else
                                  {"results": [], "total": 0, "took": 1, "has_more": False, "search_date_limit_days": 30})
        if request.url.path.endswith(".xml") or "rss" in request.url.path:
            xml = {"ransomware.live": "ransomware-live_rss_feed.xml", "ransomlook.io": "ransomlook_rss_feed.xml",
                   "talosintelligence.com": "cisco-talos_rss_feed.xml",
                   "cisa.gov": "cisa-advisories_rss_all.xml"}
            for h, fixture in xml.items():
                if h in host:
                    return httpx.Response(200, content=(GOLDEN / fixture).read_bytes(),
                                          headers={"content-type": "application/rss+xml; charset=utf-8"})
        if "cisa.gov" in host and path.endswith("known_exploited_vulnerabilities.json"):
            return httpx.Response(200, json=golden("cisa-kev_feed_catalog.json"))
        if "api.first.org" in host and path.endswith("/epss"):
            # EPSS: the recorded rows for the CVEs asked about, cut at `limit` (default 100) like the real API
            asked = set(filter(None, request.url.params.get("cve", "").split(",")))
            rows = [r for r in golden("epss_scores_kev4_xz_unknown.json")["data"] if r["cve"] in asked]
            limit = int(request.url.params.get("limit", "100"))
            return httpx.Response(200, json={"status": "OK", "status-code": 200, "version": "1.0", "access": "public",
                                             "total": len(rows), "offset": 0, "limit": limit, "data": rows[:limit]})
        if host == "crt.sh":
            # crt.sh: one URL, the domain in `q`. A domain with no recording has no certificates (200 []),
            # which is what the real service said for facaai3.com.
            fixture = GOLDEN / f"crt-sh_domain_{request.url.params.get('q', '')}.json"
            return httpx.Response(200, json=golden(fixture.name) if fixture.is_file() else [])
        if "nvd.nist.gov" in host:
            cve = request.url.params.get("cveId", "")
            name = {"CVE-2021-44228": "nvd_cve_CVE-2021-44228.json", "CVE-2099-99999": "nvd_cve_CVE-2099-99999.json"}.get(cve)
            if name is None and ("lastModStartDate" in request.url.params or request.url.params.get("resultsPerPage") == "3"):
                name = "nvd_page_first3.json"
            if name:
                return httpx.Response(200, json=golden(name))
            return httpx.Response(200, json={"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []})
        for (route_host, suffix), location in RDAP_REDIRECTS.items():
            if route_host in host and path.endswith(suffix):
                return httpx.Response(301, headers={"location": location})
        for route_host, suffix, fixture in ROUTES:
            if route_host in host and path.endswith(suffix):
                if fixture == "@abuseipdb":
                    name = ABUSE.get(request.url.params.get("ipAddress", ""))
                    if name:
                        return httpx.Response(200, json=golden(name), headers={
                            "x-ratelimit-limit": "1000", "x-ratelimit-remaining": "997", "x-ratelimit-reset": "1789948800"})
                    continue
                return httpx.Response(200, json=golden(fixture))
        return httpx.Response(404, json={"error": {"code": "NotFoundError", "message": "no recorded response"},
                                         "detail": "not found"})

    @property
    def counts(self) -> Counter[str]:
        return Counter(r.url.host for r in self.requests)

    def hosts(self) -> set[str]:
        return set(self.counts)


def _abusech(request: httpx.Request) -> httpx.Response:
    """ThreatFox, URLhaus, MalwareBazaar: one URL each, the question in the POST body. A value with no
    recording gets the real "nothing found" answer (HTTP 200), as the live services do."""
    import urllib.parse

    host, path = request.url.host, request.url.path
    if host.startswith("threatfox"):
        body = json.loads(request.content or b"{}")
        kind = "ioc_wildcard" if body.get("query") == "search_ioc" and body.get("exact_match") is False else \
               "ioc" if body.get("query") == "search_ioc" else "hash"
        value, missing = body.get("search_term") or body.get("hash") or "", {"query_status": "no_result", "data": "Your search did not yield any results"}
        name = f"threatfox_{kind}_{value}"
    else:
        form = dict(urllib.parse.parse_qsl(request.content.decode()))
        if host.startswith("mb-api"):
            value, missing, name = form.get("hash", ""), {"query_status": "hash_not_found"}, f"malwarebazaar_file_{form.get('hash', '')}"
        else:
            kind = path.strip("/").split("/")[-1]
            value = form.get("url") or form.get("host") or form.get("sha256_hash") or form.get("md5_hash") or ""
            missing, name = {"query_status": "no_results"}, f"urlhaus_{kind}_{value}"
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)[:200]
    fixture = GOLDEN / f"{safe}.json"
    return httpx.Response(200, json=golden(fixture.name) if fixture.is_file() else missing)


def keys(**present: str):
    """A `key_for` that returns the given keys by env var name and '' for the rest."""
    table = {"VIRUSTOTAL_API_KEY": present.get("vt", ""), "ABUSEIPDB_API_KEY": present.get("abuse", ""),
             "OTX_API_KEY": present.get("otx", ""), "ABUSECH_API_KEY": present.get("abusech", "")}
    return lambda env: table.get(env, "")


ALL_KEYS = keys(vt="k-vt", abuse="k-abuse", otx="k-otx")
#: Every key, abuse.ch's too (ThreatFox, URLhaus, MalwareBazaar).
EVERY_KEY = keys(vt="k-vt", abuse="k-abuse", otx="k-otx", abusech="k-abusech")
