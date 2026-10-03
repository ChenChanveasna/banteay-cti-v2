"""Rebuild the shipped warninglist extract from MISP's warninglists repository.

    git clone --depth 1 https://github.com/MISP/misp-warninglists.git /tmp/mw
    .venv/bin/python scripts/build_warninglists.py /tmp/mw

The output is data/warninglists/warninglists.json.gz, written deterministically (sorted keys,
gzip mtime 0): rebuilding from the same commit gives the same bytes. The commit hash is recorded
inside the extract. The lists are CC0 (public domain); see NOTICE.md.

Only the lists named in LISTS are kept, each with a KIND (docs/adr/0024):

* benign  - known, widely used infrastructure or a known false positive. Counts as the
            "known benign infrastructure" counterweight (shown, never changes the score).
* scanner - an internet-wide research scanner (Shodan, Censys...). Also a counterweight:
            traffic from it is background noise, not a targeted attack.
* context - says WHERE something lives (cloud hosting, dynamic DNS, a URL shortener). Shown
            only: attackers rent these too, so it neither clears nor implicates anything.

Matching rule for host names (applied by banteay.pipeline.warninglists):
* a benign list matches the EXACT name only. MISP's leading dot (".azure.com" = the name and
  every name under it) is ignored, because those namespaces include customer-chosen names
  (`evil.azureedge.net`, `org.visualstudio.com`, `tenant.sharepointonline.com`);
* a context list matches the name and every name under it: `evil.duckdns.org` IS on a
  dynamic-DNS provider, and saying so clears nothing.
An entry INSIDE a shared platform where anyone can get a name (`x.blogspot.com`,
`1.2.3.4.bc.googleusercontent.com`) is dropped from benign lists; the platform's apex is kept.
CIDR lists are collapsed (adjacent ranges merged) so matching is a short search.
"""

from __future__ import annotations

import argparse
import contextlib
import gzip
import io
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

from banteay.indicators.patterns import PLATFORM_DOMAINS

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "warninglists" / "warninglists.json.gz"

#: Shared platforms on top of the extractor's list: names under them belong to their users.
SHARED_PLATFORMS = PLATFORM_DOMAINS | {
    "googleusercontent.com", "sharepoint.com", "onmicrosoft.com", "cloudapp.net", "cloudapp.azure.com",
    "windows.net", "firebaseio.com", "duckdns.org", "no-ip.com", "ddns.net", "000webhostapp.com",
}

CLOUD = "Cloud or hosting provider: anyone can rent an address here, so this neither clears nor implicates it."
CDN = "Content-delivery or security-proxy edge: it serves many unrelated sites, so blocking it blocks them all."
SCAN = "Internet-wide research scanner: its traffic reaches every address and is not a targeted attack."

#: name -> (kind, note shown with a match)
LISTS: dict[str, tuple[str, str]] = {
    # --- benign: CDN and security-proxy edges (IPs)
    **{n: ("benign", CDN) for n in ("akamai", "bunny-net", "cachefly", "cdn77", "cloudflare", "fastly", "gcore",
                                     "imperva", "sucuri", "zscaler")},
    # --- benign: vendor service addresses
    "microsoft-office365-ip": ("benign", "Microsoft 365 service address."),
    "microsoft-office365-cn": ("benign", "Microsoft 365 (China) service address."),
    "google-gmail-sending-ips": ("benign", "Gmail outbound mail server: spam from it means a compromised account."),
    "googlebot": ("benign", "Google's web crawler."),
    "apple-ipv4": ("benign", "Apple service address."),
    "apple-ipv6": ("benign", "Apple service address."),
    "crl-ip": ("benign", "Certificate revocation (CRL/OCSP) server: every TLS client contacts these."),
    "smtp-sending-ips": ("benign", "Large mail provider's outbound server: spam from it means a compromised account."),
    "smtp-receiving-ips": ("benign", "Large mail provider's inbound server."),
    "sinkholes": ("benign", "Sinkhole run by researchers: traffic to it means a past infection, not a live server."),
    "umbrella-blockpage-v4": ("benign", "Cisco Umbrella block page."),
    "umbrella-blockpage-v6": ("benign", "Cisco Umbrella block page."),
    # --- benign: domains
    "tranco10k": ("benign", "One of the 10,000 most visited sites (Tranco)."),
    "google": ("benign", "Google-owned domain."),
    "microsoft": ("benign", "Microsoft-owned domain."),
    "microsoft-office365": ("benign", "Microsoft 365 service domain."),
    "microsoft-win10-connection-endpoints": ("benign", "Domain Windows 10 contacts by itself."),
    "microsoft-win11-connection-endpoints": ("benign", "Domain Windows 11 contacts by itself."),
    "apple-domains": ("benign", "Apple-owned domain."),
    "crl-hostname": ("benign", "Certificate revocation (CRL/OCSP) host: every TLS client contacts these."),
    "security-provider-blogpost": ("benign", "Security vendor's blog: reports link to it, it is not an indicator."),
    "whats-my-ip": ("benign", "'What is my IP' service: malware uses it, but the service is not malicious."),
    "captive-portals": ("benign", "Captive-portal check host contacted by operating systems."),
    "umbrella-blockpage-hostname": ("benign", "Cisco Umbrella block page."),
    # --- benign: file hashes
    "empty-hashes": ("benign", "Hash of an empty file: matches anything with no content."),
    "common-ioc-false-positive": ("benign", "Hash that often appears in IOC lists by mistake."),
    "ti-falsepositives": ("benign", "Hash that often appears in IOC lists by mistake."),
    # --- scanner (all small CIDR lists)
    "shadowserver": ("scanner", SCAN), "onyphe-scanner": ("scanner", SCAN), "modat-scanner": ("scanner", SCAN),
    "internetcleanup-scanner": ("scanner", SCAN), "driftnet": ("scanner", SCAN), "check-host-net": ("scanner", SCAN),
    "umich-cse-connection-attempts": ("scanner", SCAN), "palo-alto-networks-cortex-xpanse": ("scanner", SCAN),
    "tenable-cloud-ipv4": ("scanner", SCAN), "tenable-cloud-ipv6": ("scanner", SCAN),
    # (every `*-scanning` list is added in main())
    # --- context: hosting
    **{n: ("context", CLOUD) for n in (
        "amazon-aws", "microsoft-azure", "microsoft-azure-china", "microsoft-azure-germany", "microsoft-azure-us-gov",
        "google-gcp", "digitalocean", "linode", "vultr", "oracle-oci", "alibaba-cloud", "tencent-cloud",
        "huawei-cloud", "ibm-cloud", "ovh-cluster", "leaseweb", "scaleway", "rackspace", "godaddy", "coreweave")},
    # (not hetzner: 167,000 ranges even after merging, more than all other lists together)
    # --- context: other
    "public-dns-v4": ("context", "Open DNS resolver: many are home routers, so this is not a sign it is safe."),
    "public-dns-v6": ("context", "Open DNS resolver: many are home routers, so this is not a sign it is safe."),
    "public-dns-hostname": ("context", "Public DNS resolver host name."),
    "dynamic-dns": ("context", "Dynamic-DNS provider: anyone can create a name under it, and malware often does."),
    "url-shortener": ("context", "URL shortener: the real destination is hidden behind it."),
    "parking-domain": ("context", "Domain-parking address: the domain is parked, not necessarily abandoned."),
    "parking-domain-ns": ("context", "Domain-parking name server: the domain is parked, not necessarily abandoned."),
    "public-ipfs-gateways": ("context", "Public IPFS gateway: it serves anyone's content, phishing included."),
    "link-in-bio": ("context", "Link-in-bio service: anyone can publish a page under it."),
    "lots-project": ("context", "Trusted site that attackers are known to abuse (LOTS project)."),
    "eicar.com": ("context", "EICAR anti-virus test file: detected on purpose, harmless."),
}

_HEX = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9a-f]{128}$")


def _on_platform(host: str) -> bool:
    """`host` is a name INSIDE a shared platform (not the platform's own apex)."""
    return any(host.endswith("." + p) for p in SHARED_PLATFORMS) or bool(re.search(r"\.blogspot\.[a-z.]+$", host))


def build_list(name: str, raw: dict, kind: str, note: str) -> dict:
    misp_type = raw.get("type", "string")
    entries = [str(e).strip() for e in raw.get("list", []) if str(e).strip()]
    if misp_type == "cidr":
        nets = []
        for e in entries:
            with contextlib.suppress(ValueError):          # a malformed entry is skipped, not fatal
                nets.append(ipaddress.ip_network(e, strict=False))
        values = [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(x for x in nets if x.version == v)]
        match = "ip"
    elif {"md5", "sha1", "sha256"} & set(raw.get("matching_attributes", [])):
        values = sorted({e.lower() for e in entries if _HEX.match(e.lower())})
        match = "hash"
    else:
        values = set()
        for e in entries:
            e = e.lower().strip(".")       # MISP's leading dot ("and every name under it") is dropped:
            if "/" in e or " " in e or "*" in e or not e:   # see the matching rule in the docstring
                continue
            if kind == "benign" and _on_platform(e):
                continue
            values.add(e)
        values = sorted(values)
        match = "host"
    return {"name": name, "title": raw.get("name", name).strip(), "kind": kind, "note": note,
            "match": match, "version": raw.get("version"), "entries": values}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo", help="a clone of github.com/MISP/misp-warninglists")
    parser.add_argument("--out", default=str(OUT))
    args = parser.parse_args(argv)
    lists_dir = Path(args.repo) / "lists"
    commit = subprocess.run(["git", "-C", args.repo, "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=True).stdout.strip()
    wanted = dict(LISTS)
    for d in sorted(lists_dir.iterdir()):
        if d.name.endswith("-scanning"):
            wanted.setdefault(d.name, ("scanner", SCAN))

    lists, missing = [], []
    for name, (kind, note) in sorted(wanted.items()):
        path = lists_dir / name / "list.json"
        if not path.exists():
            missing.append(name)
            continue
        built = build_list(name, json.loads(path.read_text()), kind, note)
        if built["entries"]:
            lists.append(built)
    doc = {"source": "https://github.com/MISP/misp-warninglists", "commit": commit, "licence": "CC0-1.0",
           "lists": lists}

    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode())
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_bytes(buf.getvalue())

    for lst in lists:
        print(f"{lst['kind']:8} {lst['match']:4} {len(lst['entries']):7}  {lst['name']}")
    print(f"{len(lists)} lists, {sum(len(x['entries']) for x in lists)} entries, "
          f"{len(buf.getvalue()) // 1024} KB -> {args.out}  (MISP commit {commit[:12]})")
    if missing:
        print("not in this checkout:", ", ".join(missing), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
