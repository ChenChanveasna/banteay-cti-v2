"""Record a real source response as a golden file.

    python scripts/record_golden.py virustotal ip 8.8.8.8
    python scripts/record_golden.py virustotal url http://facaai3.com/
    python scripts/record_golden.py cisa-kev feed catalog

Why this exists: a constructed fixture encodes the assumption you already
have, so it can only ever confirm it. A recorded one is evidence of what the
API really returns. In the previous build a fix was verified against a
synthetic sample built to match the hypothesis, shipped, and failed
identically on the next live run.

Key handling: the API key is removed from the saved text by exact match, and the
script refuses to write a file that still contains it. (An earlier version also
erased "anything that looks like a key" - any 40-64 character hex string. That
is also what a file's sha256 looks like, so it destroyed the very data a VT file
fixture exists to record.) Responses can still echo request headers, so review a
fixture before committing it.

Keyless sources (NVD, CISA KEV) are supported. Oversized feeds are trimmed by a
per-source TRIMMER and the file says so in `_meta.trimmed`.

VirusTotal's free tier allows 4 requests/minute: space calls at least 16 s apart.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import httpx

from banteay.config import secret
from banteay.sources.rss import RSS_FEEDS

GOLDEN = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "golden"

VT = "https://www.virustotal.com/api/v3"
OTX = "https://otx.alienvault.com/api/v1/indicators"
TF = "https://threatfox-api.abuse.ch/api/v1/"
UH = "https://urlhaus-api.abuse.ch/v1"
MB = "https://mb-api.abuse.ch/api/v1/"

#: (source, kind) -> (url template, key env var or None, auth header or None)
ENDPOINTS: dict[tuple[str, str], tuple[str, str | None, str | None]] = {
    # --- VirusTotal: the object itself
    ("virustotal", "ip"): (f"{VT}/ip_addresses/{{value}}", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "domain"): (f"{VT}/domains/{{value}}", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "file"): (f"{VT}/files/{{value}}", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "url"): (f"{VT}/urls/{{value}}", "VIRUSTOTAL_API_KEY", "x-apikey"),
    # --- VirusTotal: relationships (tier 2 in CLAUDE.md). limit=3 on purpose: a
    # 10-item communicating_files page is ~247 KB.
    ("virustotal", "domain_resolutions"): (f"{VT}/domains/{{value}}/resolutions?limit=10", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "ip_resolutions"): (f"{VT}/ip_addresses/{{value}}/resolutions?limit=10", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "domain_communicating_files"): (f"{VT}/domains/{{value}}/communicating_files?limit=3", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "file_behaviour_mitre"): (f"{VT}/files/{{value}}/behaviour_mitre_trees", "VIRUSTOTAL_API_KEY", "x-apikey"),
    # a file's sandbox relations (ADR 0041); the related objects come whole, so they are trimmed
    ("virustotal", "file_contacted_domains"): (f"{VT}/files/{{value}}/contacted_domains?limit=10", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "file_contacted_ips"): (f"{VT}/files/{{value}}/contacted_ips?limit=10", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "file_contacted_urls"): (f"{VT}/files/{{value}}/contacted_urls?limit=10", "VIRUSTOTAL_API_KEY", "x-apikey"),
    ("virustotal", "file_dropped_files"): (f"{VT}/files/{{value}}/dropped_files?limit=10", "VIRUSTOTAL_API_KEY", "x-apikey"),
    # --- AbuseIPDB
    ("abuseipdb", "ip"): ("https://api.abuseipdb.com/api/v2/check?ipAddress={value}&maxAgeInDays=90", "ABUSEIPDB_API_KEY", "Key"),
    # --- OTX
    ("otx", "domain"): (f"{OTX}/domain/{{value}}/general", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "ip"): (f"{OTX}/IPv4/{{value}}/general", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "file"): (f"{OTX}/file/{{value}}/general", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "domain_passive_dns"): (f"{OTX}/domain/{{value}}/passive_dns", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "url"): (f"{OTX}/url/{{value}}/general", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "ip_passive_dns"): (f"{OTX}/IPv4/{{value}}/passive_dns", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "domain_url_list"): (f"{OTX}/domain/{{value}}/url_list?limit=10&page=1", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "domain_malware"): (f"{OTX}/domain/{{value}}/malware", "OTX_API_KEY", "X-OTX-API-KEY"),
    ("otx", "ip_malware"): (f"{OTX}/IPv4/{{value}}/malware", "OTX_API_KEY", "X-OTX-API-KEY"),
    # --- keyless
    ("nvd", "cve"): ("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={value}", None, None),
    ("nvd", "page"): ("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=3&startIndex=0", None, None),
    # --- RSS (XML): every registered feed, added below from RSS_FEEDS; trimmed to a handful of items
    ("cisa-kev", "feed"): ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", None, None),
    # value is a comma-separated CVE list; limit must be sent (the default 100 silently cuts a longer list)
    ("epss", "scores"): ("https://api.first.org/data/v1/epss?limit=100&cve={value}", None, None),
    # Shodan InternetDB: open ports, CPEs, tags and CVEs per IP from Shodan's weekly scans; no key
    ("shodan-internetdb", "ip"): ("https://internetdb.shodan.io/{value}", None, None),
    # RDAP (registration data), no key. rdap.org redirects to the registry / RIR that holds the record;
    # the adapter itself goes there directly through the bundled IANA bootstrap (data/rdap/).
    ("rdap", "domain"): ("https://rdap.org/domain/{value}", None, None),
    ("rdap", "ip"): ("https://rdap.org/ip/{value}", None, None),
    # crt.sh (Certificate Transparency search), no key. Answers a JSON LIST, saved as {"_list": [...]};
    # deduplicate=Y merges each precertificate with its certificate (231 -> 148 rows for one domain)
    ("crt-sh", "domain"): ("https://crt.sh/?q={value}&output=json&deduplicate=Y", None, None),
    # urlscan.io search, anonymous (ADR 0043): the scans whose PAGE is the value; never a scan submission
    ("urlscan", "domain"): ("https://urlscan.io/api/v1/search/?q=page.domain:%22{value}%22&size=10", None, None),
    ("urlscan", "url"): ("https://urlscan.io/api/v1/search/?q=page.url:%22{value}%22&size=10", None, None),
    ("urlscan", "ip"): ("https://urlscan.io/api/v1/search/?q=page.ip:%22{value}%22&size=10", None, None),
    # abuse.ch (one Auth-Key for all three). Lookups are POSTs: the body is in POSTS below.
    ("threatfox", "ioc"): (TF, "ABUSECH_API_KEY", "Auth-Key"),
    ("threatfox", "hash"): (TF, "ABUSECH_API_KEY", "Auth-Key"),
    ("threatfox", "ioc_wildcard"): (TF, "ABUSECH_API_KEY", "Auth-Key"),
    ("urlhaus", "url"): (f"{UH}/url/", "ABUSECH_API_KEY", "Auth-Key"),
    ("urlhaus", "host"): (f"{UH}/host/", "ABUSECH_API_KEY", "Auth-Key"),
    ("urlhaus", "payload"): (f"{UH}/payload/", "ABUSECH_API_KEY", "Auth-Key"),
    ("malwarebazaar", "file"): (MB, "ABUSECH_API_KEY", "Auth-Key"),
}
#: (source, kind) -> ("json" | "form", body). "{value}" in a string is replaced by the value asked for.
POSTS: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {
    ("threatfox", "ioc"): ("json", {"query": "search_ioc", "search_term": "{value}", "exact_match": True}),
    ("threatfox", "hash"): ("json", {"query": "search_hash", "hash": "{value}"}),
    ("threatfox", "ioc_wildcard"): ("json", {"query": "search_ioc", "search_term": "{value}", "exact_match": False}),
    ("urlhaus", "url"): ("form", {"url": "{value}"}),
    ("urlhaus", "host"): ("form", {"host": "{value}"}),
    ("urlhaus", "payload"): ("form", {"sha256_hash": "{value}"}),
    ("malwarebazaar", "file"): ("form", {"query": "get_info", "hash": "{value}"}),
}
ENDPOINTS.update({(slug, "rss"): (str(spec.config["url"]), None, None) for slug, spec in RSS_FEEDS.items()})


# ----------------------------------------------------- value transforms
def _vt_url_id(url: str) -> str:
    """VirusTotal identifies a URL by its unpadded url-safe base64."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


TRANSFORMS: dict[tuple[str, str], Callable[[str], str]] = {
    ("virustotal", "url"): _vt_url_id,
}


# ------------------------------------------------------------- trimmers
def _trim_kev(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """The full catalogue is ~1.7 MB. Keep the header, the first three entries and
    Log4Shell (a known-ransomware entry, so both flag values are covered)."""
    vulns = payload.get("vulnerabilities", [])
    keep = vulns[:3] + [v for v in vulns if v.get("cveID") == "CVE-2021-44228"]
    trimmed = dict(payload, vulnerabilities=keep)
    return trimmed, f"kept {len(keep)} of {len(vulns)} vulnerabilities"


def _trim_passive_dns(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """OTX returns up to 500 records for a busy address (169 KB for 8.8.8.8). Keep the
    header (`count` stays the real total) and the first 40, spread across record types."""
    records = payload.get("passive_dns", [])
    by_type: dict[str, list[Any]] = {}
    for r in records:
        by_type.setdefault(r.get("record_type", "?"), []).append(r)
    keep = [r for group in by_type.values() for r in group[:14]][:40]
    return dict(payload, passive_dns=keep), f"kept {len(keep)} of {len(records)} records"


def _trim_crtsh(payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """A busy domain has hundreds of certificates (254 KB). Keep the 120 newest."""
    rows = sorted(payload["_list"], key=lambda r: str(r.get("not_before")), reverse=True)
    return dict(payload, _list=rows[:120]), f"kept the 120 newest of {len(rows)} certificates" if len(rows) > 120 else None


def _trim_related_objects(payload: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """A related object comes whole: 10 contacted IPs were 461 KB, mostly per-engine results and
    RDAP/WHOIS/certificate blobs. Drop those from each; the parser reads the stats."""
    heavy = ("last_analysis_results", "rdap", "whois", "last_https_certificate", "pe_info")
    dropped = sum((item.get("attributes") or {}).pop(k, None) is not None
                  for item in payload.get("data") or [] for k in heavy)
    return payload, (f"dropped {', '.join(heavy)} from each related object ({dropped} fields): per-engine results "
                     "and registration/certificate blobs; the parser reads the stats") if dropped else None


def _trim_urlhaus_host(payload: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """A busy host lists 100 URLs (gitlab.com: 59 KB). Keep the first 20; `url_count` stays the real total."""
    urls = payload.get("urls") or []
    return dict(payload, urls=urls[:20]), f"kept the first 20 of {len(urls)} urls (url_count stays the real total)" if len(urls) > 20 else None


TRIMMERS: dict[tuple[str, str], Callable[[dict[str, Any]], tuple[dict[str, Any], str | None]]] = {
    ("urlhaus", "host"): _trim_urlhaus_host,
    **{("virustotal", f"file_{g}"): _trim_related_objects
       for g in ("contacted_domains", "contacted_ips", "contacted_urls", "dropped_files")},
    ("cisa-kev", "feed"): _trim_kev,
    ("otx", "ip_passive_dns"): _trim_passive_dns,
    ("crt-sh", "domain"): _trim_crtsh,
}


XML_KINDS = frozenset({"rss"})


def _trim_xml(text: str, keep: int = 6) -> tuple[str, str]:
    """Keep the feed header, the first `keep` <item>/<entry> elements and the footer. Regex, not a
    parser: this is a recorder for fixtures, and the whole point is to keep the bytes as sent."""
    import re

    tag = "item" if re.search(r"<item[\s>]", text) else "entry"
    items = list(re.finditer(rf"<{tag}[\s>].*?</{tag}>", text, re.S))
    if len(items) <= keep:
        return text, f"kept all {len(items)} <{tag}>"
    head, tail = text[: items[0].start()], text[items[-1].end():]
    body = "".join(text[m.start(): m.end()] + "\n" for m in items[:keep])
    return head + body + tail, f"kept {keep} of {len(items)} <{tag}>"


def scrub(text: str, key: str) -> str:
    """Remove the key itself, by exact match. Nothing else: see the module docstring."""
    return text.replace(key, "<SCRUBBED>") if key else text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source")
    parser.add_argument("kind", help="e.g. ip | domain | file | url | domain_resolutions ...")
    parser.add_argument("value")
    parser.add_argument("--bad-key", action="store_true",
                        help="send a deliberately wrong key to record the real 401/403 error shape "
                             "(costs no quota; saved with a _badkey suffix)")
    parser.add_argument("--no-key", action="store_true",
                        help="send no key at all, to record what anonymous access returns "
                             "(saved with a _nokey suffix)")
    args = parser.parse_args()

    spec = ENDPOINTS.get((args.source, args.kind))
    if spec is None:
        known = ", ".join(f"{s}/{k}" for s, k in sorted(ENDPOINTS))
        print(f"no endpoint registered for {args.source}/{args.kind}. known: {known}", file=sys.stderr)
        return 2

    url_template, key_env, header = spec
    key = secret(key_env) if key_env else ""
    if args.bad_key:
        if not key_env:
            print("--bad-key only makes sense for a source that uses a key", file=sys.stderr)
            return 2
        key = "0" * 64   # never a real key, so there is nothing to scrub
    if args.no_key:
        key = ""
    elif key_env and not key:
        print(f"{key_env} is not set - cannot record a real response", file=sys.stderr)
        return 1

    lookup_value = TRANSFORMS.get((args.source, args.kind), lambda v: v)(args.value)
    # RDAP: LACNIC answers 406 unless the RDAP media type is asked for, and rdap.org 400s an IPv6 with %3A
    rdap = args.source == "rdap"
    url = url_template.format(value=quote(lookup_value, safe=":" if rdap else ""))
    accept = "application/rdap+json, application/json" if rdap else "application/json"
    headers = {"Accept": accept, "User-Agent": "banteay-cti-record-golden/2"}
    if header and key:
        headers[header] = key

    post = POSTS.get((args.source, args.kind))
    if post is None:
        response = httpx.get(url, headers=headers, timeout=60.0, follow_redirects=True)
    else:
        how, fields = post
        body = {k: v.format(value=lookup_value) if isinstance(v, str) else v for k, v in fields.items()}
        response = httpx.post(url, headers=headers, timeout=60.0, **({"json": body} if how == "json" else {"data": body}))
    print(f"HTTP {response.status_code} from {args.source} ({len(response.content)} bytes)")

    text = scrub(response.text, key)
    if key and key in text:  # cannot happen after scrub(); belt and braces
        print("refusing to write: the key survived scrubbing", file=sys.stderr)
        return 3
    if args.kind in XML_KINDS:
        trimmed_text, note = _trim_xml(text)
        stamp = (f"<!-- recorded from {url} on {dt.date.today().isoformat()} (HTTP {response.status_code}); "
                 f"{note}; review before committing -->\n")
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in args.value)[:80]
        path = GOLDEN / f"{args.source}_{args.kind}_{safe}.xml"
        # keep any XML declaration first: a comment before it makes the file invalid
        decl = trimmed_text.lstrip().startswith("<?xml")
        if decl:
            first, _, rest = trimmed_text.lstrip().partition("?>")
            trimmed_text = first + "?>\n" + stamp + rest.lstrip()
        else:
            trimmed_text = stamp + trimmed_text
        path.write_text(trimmed_text, encoding="utf-8")
        print(f"wrote {os.path.relpath(path)}  ({path.stat().st_size} bytes; {note})")
        return 0
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        print(f"response is not JSON: {text[:200]!r}", file=sys.stderr)
        return 4
    if isinstance(payload, list):   # crt.sh: the tests' golden() unwraps it again
        payload = {"_list": payload}

    trimmed_note = None
    trimmer = TRIMMERS.get((args.source, args.kind))
    if trimmer and isinstance(payload, dict):
        payload, trimmed_note = trimmer(payload)

    payload["_meta"] = {
        "kind": "recorded",
        "source": args.source,
        "endpoint": url_template + (f" POST {post[0]} {json.dumps(post[1])}" if post else ""),
        "ioc_type": args.kind,
        "queried": args.value,
        "deliberately_wrong_key": args.bad_key,
        "deliberately_no_key": args.no_key,
        "http_status": response.status_code,
        # after redirects (rdap.org -> the registry): the server that really answered
        "served_by": str(response.url) if str(response.url) != url else None,
        "recorded_on": dt.date.today().isoformat(),
        "trimmed": trimmed_note,
        "note": "Recorded from the live API. API key scrubbed by exact match. Review before committing.",
    }

    safe_value = "".join(c if c.isalnum() or c in "._-" else "_" for c in args.value)[:80]
    suffix = "_badkey" if args.bad_key else "_nokey" if args.no_key else ""
    path = GOLDEN / f"{args.source}_{args.kind}_{safe_value}{suffix}.json"
    path.write_text(json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {os.path.relpath(path)}  ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
