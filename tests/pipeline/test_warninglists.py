"""Warninglists (ADR 0024), matched against the SHIPPED extract (real MISP data, no network).

The decisions under test: a benign list clears only the exact name it lists, never a name an
attacker can register under it; hosting, dynamic DNS and open resolvers are context, never a
counterweight; a URL is matched through its host but never cleared by it; a match is evidence
beside the verdict and never moves the score.
"""

from __future__ import annotations

import gzip
import importlib.util
import ipaddress
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from banteay.config import REPO_ROOT
from banteay.indicators import detect
from banteay.pipeline.aggregate import Opinion, aggregate
from banteay.pipeline.warninglists import DATA_FILE, is_counterweight, listings

pytestmark = pytest.mark.unit


def hits(value: str) -> dict[str, tuple[str, bool]]:
    """list name -> (kind, counts as a counterweight)"""
    return {h["name"]: (h["kind"], is_counterweight(h)) for h in listings(detect(value))}


def weighs(value: str) -> bool:
    return any(is_counterweight(h) for h in listings(detect(value)))


# ------------------------------------------------------------------ what each kind means
def test_a_cdn_edge_is_benign_and_weighs_against_blocking():
    assert hits("104.16.1.1") == {"cloudflare": ("benign", True)}
    assert hits("2606:4700:4700::1111")["cloudflare"] == ("benign", True)


def test_a_research_scanner_is_a_counterweight_of_its_own_kind():
    assert hits("162.142.125.10") == {"censys-scanning": ("scanner", True)}


def test_cloud_hosting_is_context_only_because_attackers_rent_it():
    assert hits("52.95.110.1") == {"amazon-aws": ("context", False)}


def test_an_open_resolver_is_context_not_a_clean_bill_of_health():
    """public-dns-v4 is 61,000 open resolvers, many of them home routers."""
    assert hits("8.8.8.8") == {"public-dns-v4": ("context", False)}


def test_the_case_study_indicators_are_on_no_list():
    for value in ("facaai3.com", "154.23.182.117", "10.0.0.5", "CVE-2021-44228", "APT29"):
        assert listings(detect(value)) == [], value


# ------------------------------------------------------------------ host names
def test_a_benign_list_clears_the_exact_name_only():
    assert hits("google.com")["google"] == ("benign", True)
    assert hits("login.microsoftonline.com") == {"microsoft-office365": ("benign", True)}
    # MISP lists ".azureedge.net" and ".visualstudio.com" as "and every name under it";
    # customers choose those names, so a benign list never matches below what it lists
    assert not weighs("evil.azureedge.net") and not weighs("org.visualstudio.com")
    assert not weighs("phish.login.microsoftonline.com")


def test_names_inside_a_shared_platform_are_dropped_from_benign_lists():
    """Google's list names GCP VM reverse names and blog hosts; anyone can rent those."""
    assert not weighs("186.194.186.35.bc.googleusercontent.com")
    assert not weighs("1.bp.blogspot.com") and not weighs("attacker.blogspot.com")
    assert weighs("blogspot.com"), "the platform's own apex stays"


def test_a_context_list_matches_every_name_under_it():
    assert hits("evil.duckdns.org")["dynamic-dns"] == ("context", False)
    assert not weighs("evil.duckdns.org")
    assert hits("x.y.bit.ly")["url-shortener"] == ("context", False)


def test_a_bare_tld_never_matches():
    assert listings(detect("something.com")) == []


# ------------------------------------------------------------------ URLs, hashes
def test_a_url_is_matched_through_its_host_but_never_cleared_by_it():
    found = listings(detect("https://docs.google.com/forms/d/x"))
    assert {h["name"] for h in found} >= {"google"}
    assert all(h["via_host"] and not is_counterweight(h) for h in found)
    ip_host = listings(detect("http://104.16.1.1/login"))
    assert [(h["name"], h["matched"], is_counterweight(h)) for h in ip_host] == [("cloudflare", "104.16.0.0/13", False)]


def test_known_false_positive_hashes():
    assert hits("d41d8cd98f00b204e9800998ecf8427e")["empty-hashes"] == ("benign", True)        # md5 of nothing
    assert weighs("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")         # sha256, any case
    assert hits("44d88612fea8a8f36de82e1278abb02f") == {"eicar.com": ("context", False)}       # detected on purpose


def test_matches_are_sorted_benign_then_scanner_then_context():
    kinds = [h["kind"] for h in listings(detect("duckdns.org"))]
    assert kinds == sorted(kinds, key=["benign", "scanner", "context"].index) and kinds[0] == "benign"


# ------------------------------------------------------------------ the range search is exact
def _all_networks():
    doc = json.loads(gzip.decompress(DATA_FILE.read_bytes()))
    return [(lst["name"], ipaddress.ip_network(e)) for lst in doc["lists"] if lst["match"] == "ip" for e in lst["entries"]]


NETWORKS = _all_networks()
EDGES = [str(a) for _, n in NETWORKS[::50] for a in (n.network_address, n.broadcast_address,
                                                      n.network_address - 1, n.broadcast_address + 1)
         if 0 < int(a) < (1 << n.max_prefixlen) - 1]


@settings(max_examples=300, deadline=None)
@given(st.one_of(st.sampled_from(EDGES), st.ip_addresses().map(str)))
def test_the_bisect_agrees_with_checking_every_network(value):
    """Including the first and last address of a range, and one past either end."""
    ind = detect(value)
    if ind.type.value not in ("ipv4", "ipv6"):
        return
    ip = ipaddress.ip_address(ind.value)            # detect() may canonicalise (e.g. an IPv4-mapped IPv6)
    expected = {name for name, net in NETWORKS if net.version == ip.version and ip in net}
    assert {h["name"] for h in listings(ind)} == expected


# ------------------------------------------------------------------ aggregate rule 7
VT = ("virustotal", "VirusTotal", "A", 1.5)
CLOUDFLARE = {"name": "cloudflare", "title": "List of known Cloudflare IP ranges", "kind": "benign"}
CENSYS = {"name": "censys-scanning", "title": "Censys scanning", "kind": "scanner"}


def test_a_listing_is_evidence_and_never_moves_the_score():
    flagged = [Opinion(*VT, "ok", "malicious", 100)]
    plain, listed = aggregate(flagged), aggregate(flagged, None, [CLOUDFLARE])
    assert (listed.verdict, listed.score, listed.confidence) == (plain.verdict, plain.score, plain.confidence)
    assert listed.benign_context and not plain.benign_context
    assert any("known benign: List of known Cloudflare IP ranges" in line for line in listed.rationale)


def test_a_listing_counts_with_no_source_at_all():
    """Zero-key mode: no opinion, still 'unknown' - and the listing is said."""
    a = aggregate([], None, [CENSYS])
    assert (a.verdict, a.score, a.benign_context) == ("unknown", None, True)
    assert any("a known internet scanner: Censys scanning" in line for line in a.rationale)


# ------------------------------------------------------------------ the build script's rules
def _build():
    spec = importlib.util.spec_from_file_location("build_warninglists", REPO_ROOT / "scripts" / "build_warninglists.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_build_drops_platform_names_from_benign_lists_and_merges_ranges():
    build = _build()
    hosts = {"type": "hostname", "list": [".Example.COM.", "x.blogspot.com", "blogspot.com", "a/b", "*.w.com"]}
    assert build.build_list("t", hosts, "benign", "")["entries"] == ["blogspot.com", "example.com"]
    assert build.build_list("t", hosts, "context", "")["entries"] == ["blogspot.com", "example.com", "x.blogspot.com"]
    nets = {"type": "cidr", "list": ["10.0.0.0/25", "10.0.0.128/25", "10.0.0.5", "bad", "2001:db8::/33", "2001:db8:8000::/33"]}
    assert build.build_list("t", nets, "context", "")["entries"] == ["10.0.0.0/24", "2001:db8::/32"]
    hashes = {"type": "string", "matching_attributes": ["md5"], "list": ["D41D8CD98F00B204E9800998ECF8427E", "3::"]}
    assert build.build_list("t", hashes, "benign", "")["entries"] == ["d41d8cd98f00b204e9800998ecf8427e"]


def test_the_shipped_extract_records_where_it_came_from():
    doc = json.loads(gzip.decompress(DATA_FILE.read_bytes()))
    assert doc["source"] == "https://github.com/MISP/misp-warninglists" and len(doc["commit"]) == 40
    assert doc["licence"] == "CC0-1.0"
    assert {lst["kind"] for lst in doc["lists"]} == {"benign", "scanner", "context"}
