"""Rebuild the shipped RDAP extract: which server to ask for a domain or an IP address.

    .venv/bin/python scripts/build_rdap.py

Downloads IANA's RDAP bootstrap files (RFC 9224: dns.json, ipv4.json, ipv6.json) and the ICANN
section of the Public Suffix List, and writes data/rdap/rdap.json.gz deterministically (sorted keys,
gzip mtime 0). The adapter reads only this file, so a lookup never needs a bootstrap request and the
tests never touch the network.

Why the suffix list: a registry knows `bbc.co.uk`, not `www.bbc.co.uk` (404 [measured]), so a name
is cut down to its registrable domain before it is sent. Only the rules for TLDs that have an RDAP
server are kept. IDN suffixes are stored in punycode, the form our domain nodes use.

Sources: IANA bootstrap (public registry data); Public Suffix List, Mozilla Public License 2.0
(https://publicsuffix.org) - see NOTICE.md.
"""

from __future__ import annotations

import gzip
import io
import json
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "rdap" / "rdap.json.gz"
IANA = "https://data.iana.org/rdap/{}.json"
PSL = "https://publicsuffix.org/list/public_suffix_list.dat"


def _https_first(urls: list[str]) -> str:
    return next((u for u in urls if u.startswith("https://")), urls[0]).rstrip("/") + "/"


def _punycode(rule: str) -> str | None:
    """A PSL rule in the ASCII form of our domain nodes. Keeps `*.` and `!` prefixes."""
    prefix = "!" if rule.startswith("!") else ""
    try:
        return prefix + ".".join(
            label if label == "*" else label.encode("idna").decode("ascii") for label in rule.lstrip("!").split(".")
        ).lower()
    except UnicodeError:
        return None


def main() -> int:
    with httpx.Client(timeout=60.0, follow_redirects=True) as client:
        boot = {name: client.get(IANA.format(name)).raise_for_status().json() for name in ("dns", "ipv4", "ipv6")}
        psl = client.get(PSL).raise_for_status().text

    dns = {tld.lower(): _https_first(urls) for tlds, urls in boot["dns"]["services"] for tld in tlds}
    nets = {kind: sorted([cidr, _https_first(urls)] for cidrs, urls in boot[kind]["services"] for cidr in cidrs)
            for kind in ("ipv4", "ipv6")}

    icann = psl.split("// ===BEGIN ICANN DOMAINS===")[1].split("// ===END ICANN DOMAINS===")[0]
    rules = {r for raw in icann.splitlines()
             if (line := raw.strip()) and not line.startswith("//") and (r := _punycode(line))}
    suffixes = sorted(r for r in rules if r.rsplit(".", 1)[-1] in dns)

    extract = {
        "publication": boot["dns"].get("publication"),
        "dns": dict(sorted(dns.items())),
        **nets,
        "suffixes": suffixes,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as gz:
        gz.write(json.dumps(extract, sort_keys=True, separators=(",", ":")).encode())
    OUT.write_bytes(buffer.getvalue())
    print(f"wrote {OUT.relative_to(ROOT)}: {len(dns)} TLDs, {len(nets['ipv4'])} IPv4 and {len(nets['ipv6'])} IPv6 "
          f"blocks, {len(suffixes)} suffix rules ({OUT.stat().st_size:,} bytes; IANA publication "
          f"{extract['publication']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
