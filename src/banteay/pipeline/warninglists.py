"""Warninglists: is this a known, ordinary thing? (docs/adr/0024)

MISP's public warninglists (CC0), shipped as `data/warninglists/warninglists.json.gz` and built
by `scripts/build_warninglists.py`. Matching is local and offline: nothing is sent anywhere, so
it works in zero-key mode and for values that never leave the platform.

Each list has a kind, and the kind decides what a match means:

* `benign`  - known infrastructure or a known false positive (a CDN edge, a top-10k site, the
              hash of an empty file). Counts towards the aggregate's "known benign
              infrastructure" counterweight. Matches the EXACT name only.
* `scanner` - an internet-wide research scanner (Shodan, Censys...). Also a counterweight.
* `context` - where something lives (cloud hosting, dynamic DNS, a URL shortener). Shown, never
              counted: attackers rent these too. Matches the name and every name under it.

A match never changes a score or a verdict; it is evidence the analyst sees next to them. A URL
is matched through its host, and those matches are never a counterweight for the URL (a phishing
page on a popular site is still a phishing page).
"""

from __future__ import annotations

import bisect
import gzip
import ipaddress
import json
from functools import lru_cache
from typing import Any

from ..config import REPO_ROOT
from ..indicators import Indicator, IocType
from ..indicators.normalise import url_host

DATA_FILE = REPO_ROOT / "data" / "warninglists" / "warninglists.json.gz"
#: Kinds that weigh against blocking (the aggregate's `benign_context`).
COUNTERWEIGHT_KINDS = ("benign", "scanner")
_KIND_ORDER = {"benign": 0, "scanner": 1, "context": 2}
_HASH_TYPES = (IocType.MD5, IocType.SHA1, IocType.SHA256, IocType.SHA512)


@lru_cache(maxsize=1)
def _index() -> dict[str, Any]:
    """The lists, indexed for matching. Loaded once per process (~1 s, then microseconds per lookup)."""
    doc = json.loads(gzip.decompress(DATA_FILE.read_bytes()))
    hosts: dict[str, list[dict]] = {}
    hashes: dict[str, list[dict]] = {}
    ranges: list[tuple[dict, dict[int, tuple[list[int], list[int], list[str]]]]] = []
    for lst in doc["lists"]:
        info = {k: lst[k] for k in ("name", "title", "kind", "note")}
        if lst["match"] == "ip":
            # collapsed by the build, so the ranges of one list never overlap: a bisect finds the only candidate
            by_version: dict[int, tuple[list[int], list[int], list[str]]] = {4: ([], [], []), 6: ([], [], [])}
            for net in sorted((ipaddress.ip_network(e) for e in lst["entries"]), key=lambda n: (n.version, n)):
                starts, ends, names = by_version[net.version]
                starts.append(int(net.network_address))
                ends.append(int(net.broadcast_address))
                names.append(str(net))
            ranges.append((info, by_version))
        else:
            for e in lst["entries"]:
                (hosts if lst["match"] == "host" else hashes).setdefault(e, []).append(info)
    return {"hosts": hosts, "hashes": hashes, "ranges": ranges, "commit": doc["commit"]}


def _ip_hits(value: str) -> list[tuple[dict, str]]:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return []
    out = []
    for info, by_version in _index()["ranges"]:
        starts, ends, names = by_version[ip.version]
        i = bisect.bisect_right(starts, int(ip)) - 1
        if i >= 0 and int(ip) <= ends[i]:
            out.append((info, names[i]))
    return out


def _host_hits(host: str) -> list[tuple[dict, str]]:
    hosts, out = _index()["hosts"], []
    labels = host.split(".")
    for i in range(len(labels) - 1):          # the name itself, then each parent (never a bare TLD)
        name = ".".join(labels[i:])
        out += [(info, name) for info in hosts.get(name, ()) if i == 0 or info["kind"] == "context"]
    return out


def listings(indicator: Indicator) -> list[dict[str, Any]]:
    """Every warninglist entry this indicator matches, benign first.

    Each item: list `name`, `title`, `kind`, `note`, the `matched` entry (the range or name as
    listed), and `via_host` (True when a URL matched through its host)."""
    t, value = indicator.type, indicator.value
    if t in _HASH_TYPES:
        hits = [(info, value) for info in _index()["hashes"].get(value.lower(), ())]
    elif t in (IocType.IPV4, IocType.IPV6):
        hits = _ip_hits(value)
    elif t is IocType.DOMAIN:
        hits = _host_hits(value.lower())
    elif t is IocType.URL:
        host = url_host(value) or ""
        hits = _ip_hits(host) or _host_hits(host)
    else:
        hits = []
    via_host = t is IocType.URL
    return sorted(({**info, "matched": matched, "via_host": via_host} for info, matched in hits),
                  key=lambda h: (_KIND_ORDER[h["kind"]], h["name"]))


def is_counterweight(listing: dict[str, Any]) -> bool:
    """Does this match weigh against blocking? Never for a URL matched through its host."""
    return listing["kind"] in COUNTERWEIGHT_KINDS and not listing["via_host"]


def data_version() -> str:
    """The MISP commit the shipped extract was built from."""
    return str(_index()["commit"])
