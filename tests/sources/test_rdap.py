"""RDAP: bootstrap, parsing, policy, redirects and never-raises fuzz - offline, against real recordings
(2026-10-12: five domains at four registries; addresses at ARIN, RIPE NCC and registro.br, one of them
reached through AFRINIC's real redirect). The decisions under test (ADR 0034): registration data is
context, never a verdict; a name is cut to its registrable domain and a subdomain gets no facts; only
https redirects to a public host name are followed; a TLD with no RDAP server is never sent."""

from __future__ import annotations

import datetime as dt

import httpx
import pytest
from adapter_helpers import Recorder, assert_well_formed, corrupt, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import IocType, RelType, detect
from banteay.repository.observations import content_hash
from banteay.sources import RDAPAdapter
from banteay.sources.rdap import (
    EDGE_CONFIDENCE,
    SPEC,
    parse_domain,
    parse_ip,
    registrable_domain,
    server_url,
)

pytestmark = pytest.mark.contract

DOMAINS = ["facaai3.com", "google.com", "wikipedia.org", "abc.xyz", "bbc.co.uk"]
IPS = ["8.8.8.8", "154.23.182.117", "185.220.101.34", "103.160.59.97", "200.160.2.3", "2606:4700:4700::1111"]


def name(kind: str, value: str) -> str:
    return f"rdap_{kind}_" + "".join(c if c.isalnum() or c in "._-" else "_" for c in value) + ".json"


def domain(value: str, asked: str | None = None):
    return parse_domain(detect(asked or value), golden(name("domain", value)), served_by="https://registry.example/")


def ip(value: str):
    import json

    from adapter_helpers import GOLDEN
    served = json.loads((GOLDEN / name("ip", value)).read_text())["_meta"]["served_by"]
    return parse_ip(detect(value), golden(name("ip", value)), served_by=served)


def fetch(value: str, rec: Recorder):
    return RDAPAdapter(rec.client).fetch(detect(value))


# ------------------------------------------------------------ bootstrap + suffixes
@pytest.mark.parametrize("value, registrable", [
    ("facaai3.com", "facaai3.com"), ("www.google.com", "google.com"), ("a.b.c.google.com", "google.com"),
    ("www.bbc.co.uk", "bbc.co.uk"), ("co.uk", None), ("uk", None),
    ("a.b.sch.uk", "a.b.sch.uk"),            # wildcard rule *.sch.uk
    ("evil.workers.dev", "workers.dev"),     # ICANN section only: a private platform is its own apex here
    ("WWW.Example.COM.", "example.com"),
])
def test_a_name_is_cut_to_its_registrable_domain(value, registrable):
    """A registry 404s a subdomain (www.google.com) and PIR 400s one [measured]."""
    assert registrable_domain(value) == registrable


@pytest.mark.parametrize("value, url", [
    ("www.google.com", "https://rdap.verisign.com/com/v1/domain/google.com"),
    ("bbc.co.uk", "https://rdap.nominet.uk/uk/domain/bbc.co.uk"),
    ("abc.xyz", "https://rdap.centralnic.com/xyz/domain/abc.xyz"),
    ("8.8.8.8", "https://rdap.arin.net/registry/ip/8.8.8.8"),
    ("154.23.182.117", "https://rdap.afrinic.net/rdap/ip/154.23.182.117"),   # IANA's block; AFRINIC redirects
    ("2606:4700:4700::1111", "https://rdap.arin.net/registry/ip/2606:4700:4700::1111"),
    ("angkor.kh", None), ("baidu.cn", None), ("heise.de", None), ("github.io", None),   # no RDAP server
])
def test_the_bundled_bootstrap_picks_the_server(value, url):
    assert server_url(detect(value)) == url


# ------------------------------------------------------- the policy, on real answers
@pytest.mark.parametrize("value", DOMAINS)
def test_registration_data_is_never_a_verdict(value):
    o = domain(value)
    assert (o.status, o.verdict, o.score) == ("ok", "unknown", None)


@pytest.mark.parametrize("value", IPS)
def test_an_address_block_is_never_a_verdict(value):
    o = ip(value)
    assert (o.status, o.verdict, o.score) == ("ok", "unknown", None)


def test_facaai3_registration_facts_and_nameserver_edges():
    o = domain("facaai3.com")
    assert o.summary == "Registered 2026-05-22 through NameSilo, LLC; expires 2027-05-22."
    assert o.facts["registrar"] == "NameSilo, LLC"
    assert o.facts["registered_at"] == dt.datetime(2026, 5, 22, 10, 15, 6, tzinfo=dt.UTC)
    assert o.facts["expires_at"] == dt.datetime(2027, 5, 22, 10, 15, 6, tzinfo=dt.UTC)
    assert o.facts["nameservers"] == ["ns1.dnsowl.com", "ns2.dnsowl.com", "ns3.dnsowl.com"]
    assert [(r.rel_type, r.target_value, r.confidence, r.direction) for r in o.relations] == [
        (RelType.USES_NAMESERVER, f"ns{i}.dnsowl.com", EDGE_CONFIDENCE, "out") for i in (1, 2, 3)]
    assert o.evidence["abuse_email"] == "abuse@namesilo.com" and o.evidence["registrar_iana_id"] == "1479"


def test_a_subdomain_gets_its_parents_registration_as_evidence_only():
    """`evil.workers.dev` is not as old as `workers.dev`: the parent's dates must not become this
    name's facts, or the domain-age rule would call a new name established."""
    o = domain("google.com", asked="www.google.com")
    assert o.facts == {} and o.relations == []
    assert "registration of google.com, not of this name" in o.summary
    assert o.evidence["registered_domain"] == "google.com"


def test_trailing_dot_nameservers_are_canonical():
    assert "ddns0.bbc.com" in domain("bbc.co.uk").facts["nameservers"]


def test_held_and_deleting_statuses_are_said_in_words():
    doc = golden(name("domain", "facaai3.com")) | {"status": ["client hold", "server transfer prohibited"]}
    o = parse_domain(detect("facaai3.com"), doc, served_by="https://x/")
    assert "on hold (removed from DNS by the registrar" in o.summary and o.verdict == "unknown"


def test_the_per_call_database_timestamp_never_changes_the_hash():
    """Every answer carries "last update of RDAP database" = now; in the evidence it would append
    a new history row on every refresh (ADR 0005)."""
    a = golden(name("domain", "facaai3.com"))
    b = a | {"events": [*a["events"][:-1], {"eventAction": "last update of RDAP database", "eventDate": "2030-01-01T00:00:00Z"}]}
    one, two = (parse_domain(detect("facaai3.com"), d, served_by="https://x/") for d in (a, b))
    assert content_hash("ok", "unknown", None, one.evidence) == content_hash("ok", "unknown", None, two.evidence)


def test_an_address_names_its_block_holder_registry_and_abuse_contact():
    o = ip("154.23.182.117")
    assert o.summary == ("In 154.23.128.0/17 (STARCLOUD-GLOBAL-CGNT-NET-8), held by STARCLOUD GLOBAL PTE. LTD., "
                         "registered 2023-08-31 at ARIN. Abuse contact: abuse@nebulaglobal.net.")
    assert o.evidence["rir"] == "ARIN"    # VirusTotal says APNIC: the registry of record disagrees
    assert o.facts == {} and o.relations == []


def test_an_address_asserts_no_facts():
    """The allocation (/27) is not the routed prefix other sources mean by `network`; RDAP's country
    is the holder's postal address, not where the address is; and its `rir` would fight VirusTotal's
    at the same grade, so the stored fact would depend on write order."""
    for value in IPS:
        assert ip(value).facts == {}
    o = ip("185.220.101.34")
    assert o.evidence["cidrs"] == ["185.220.101.32/27"] and o.evidence["holder_country"] == "DE"
    assert o.evidence["rir"] == "RIPE NCC"


def test_a_national_registry_names_no_rir_and_its_string_prefix_does_not_matter():
    """registro.br sends `"length": "20"` as a string; the range is used instead."""
    o = ip("200.160.2.3")
    assert o.evidence["cidrs"] == ["200.160.0.0/20"] and o.evidence["rir"] is None


def test_ipv6_block():
    o = ip("2606:4700:4700::1111")
    assert o.evidence["cidrs"] == ["2606:4700::/32"] and o.evidence["holder"] == "Cloudflare, Inc."


# ------------------------------------------------------------------- HTTP behaviour
def test_a_real_answer_round_trips_with_the_rdap_media_type_and_no_key():
    rec = replying(200, golden(name("domain", "facaai3.com")))
    o = fetch("facaai3.com", rec)
    assert o.status == "ok" and o.is_live and o.evidence_url == "https://rdap.verisign.com/com/v1/domain/facaai3.com"
    assert [str(r.url) for r in rec.requests] == ["https://rdap.verisign.com/com/v1/domain/facaai3.com"]
    assert rec.requests[0].headers["accept"].startswith("application/rdap+json")   # LACNIC: 406 otherwise
    assert not any(h.lower() in ("authorization", "key", "x-apikey") for h in rec.requests[0].headers)


def test_a_subdomain_lookup_asks_for_the_registered_domain():
    rec = replying(200, golden(name("domain", "google.com")))
    assert fetch("mail.google.com", rec).status == "ok"
    assert rec.requests[0].url.path == "/com/v1/domain/google.com"


def test_the_real_afrinic_redirect_to_arin_is_followed():
    def registry(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.afrinic.net":
            return httpx.Response(301, headers={"location": "https://rdap.arin.net/registry/ip/154.23.182.117"})
        return httpx.Response(200, json=golden(name("ip", "154.23.182.117")))

    rec = Recorder(registry)
    o = fetch("154.23.182.117", rec)
    assert o.status == "ok" and o.evidence["rir"] == "ARIN"
    assert [r.url.host for r in rec.requests] == ["rdap.afrinic.net", "rdap.arin.net"]
    assert o.evidence_url == "https://rdap.arin.net/registry/ip/154.23.182.117"


@pytest.mark.parametrize("location", [
    "http://rdap.arin.net/registry/ip/154.23.182.117",     # not https
    "https://10.0.0.5/ip/154.23.182.117",                  # an address, internal
    "https://169.254.169.254/latest/meta-data/",           # cloud metadata
    "https://localhost/ip/1",
    "https://dc01.corp.local/ip/1",                        # an internal name
    "file:///etc/passwd",
    None,                                                  # no Location at all
])
def test_a_redirect_is_followed_only_to_a_public_https_name(location):
    def registry(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.afrinic.net":
            return httpx.Response(302, headers={"location": location} if location else {})
        return httpx.Response(200, json=golden(name("ip", "154.23.182.117")))

    rec = Recorder(registry)
    o = fetch("154.23.182.117", rec)
    assert o.status == "error" and "do not follow" in o.summary
    assert [r.url.host for r in rec.requests] == ["rdap.afrinic.net"]


def test_a_redirect_loop_stops():
    rec = replying(307, None, headers={"location": "https://rdap.arin.net/registry/ip/8.8.8.8"})
    o = fetch("8.8.8.8", rec)
    assert o.status == "error" and len(rec.requests) == 3


def test_verisigns_empty_404_means_not_registered_never_clean():
    """The real 404 for an unregistered .com has an empty body [measured]."""
    o = fetch("www.thisdoesnotexist-banteay-xq9.com", replying(404, b""))
    assert (o.status, o.verdict, o.score) == ("not_found", "unknown", None)
    assert o.summary == "The registry has no registration for thisdoesnotexist-banteay-xq9.com."


def test_406_429_and_server_errors_are_non_answers():
    assert fetch("8.8.8.8", replying(406, b"")).status == "error"
    assert fetch("8.8.8.8", replying(429, {"title": "slow down"}, headers={"retry-after": "60"})).status == "rate_limited"
    for status in (500, 502, 503):
        o = fetch("8.8.8.8", replying(status, {"title": "boom"}))
        assert o.status == "error" and o.score is None


def test_timeout_and_connection_failure_were_attempted():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    def refused(request):
        raise httpx.ConnectError("no", request=request)

    for handler, needle in ((slow, "did not answer"), (refused, "ConnectError")):
        o = fetch("8.8.8.8", Recorder(handler))
        assert o.status == "error" and needle in o.summary and o.is_live


@pytest.mark.parametrize("body", ["<html>gateway</html>", b"", "null", "[]", "123",
                                  {"objectClassName": "entity"}, {"objectClassName": "ip network"}])
def test_a_200_that_is_not_the_expected_object_is_an_error(body):
    o = fetch("8.8.8.8", replying(200, body))
    assert o.status == "error" and o.verdict == "unknown" and o.score is None


def test_a_domain_object_for_an_ip_question_is_an_error():
    o = fetch("8.8.8.8", replying(200, golden(name("domain", "google.com"))))
    assert o.status == "error"


# ------------------------------------------------------------ the gate: nothing sent
@pytest.mark.parametrize("value, needle", [
    ("angkor.kh", "No RDAP server is published for .kh"),
    ("co.uk", "No RDAP server"),
    ("http://facaai3.com/", "does not answer for url"),
    ("d41d8cd98f00b204e9800998ecf8427e", "does not answer for md5"),
    ("10.0.0.5", "not a routable address"),
    ("100.64.1.1", "carrier-grade NAT"),
    ("dc01.corp.local", ""),
])
def test_unsupported_and_internal_values_are_never_sent(value, needle):
    rec = replying(200, {})
    o = fetch(value, rec)
    assert o.status == "unsupported" and needle in o.summary and rec.requests == []
    assert not RDAPAdapter().will_request(detect(value))


def test_spec_works_with_zero_keys():
    assert (SPEC.slug, SPEC.requires_api_key, SPEC.api_key_env, SPEC.reliability_grade) == ("rdap", False, None, "A")
    a = RDAPAdapter()
    assert a.will_request(detect("facaai3.com")) and a.will_request(detect("8.8.8.8"))
    assert a.supports(detect("www.google.com")) and not a.supports(detect("http://a.com/"))


# --------------------------------------------------- never raises, whatever it gets
FUZZ = settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(st.sampled_from([("domain", v) for v in DOMAINS] + [("ip", v) for v in IPS]),
       st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_responses_never_raise(case, rnd, n):
    kind, value = case
    o = RDAPAdapter(replying(200, corrupt(golden(name(kind, value)), rnd, n)).client).fetch(detect(value))
    assert_well_formed(o)
    if o.status == "ok":
        assert o.verdict == "unknown" and o.score is None
        assert all(detect(r.target_value).type is IocType.DOMAIN for r in o.relations)


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)


@FUZZ
@given(JSON, st.sampled_from([200, 200, 200, 201, 301, 307, 400, 404, 406, 429, 500]),
       st.sampled_from(["facaai3.com", "8.8.8.8", "2606:4700:4700::1111"]))
def test_arbitrary_json_with_any_status_never_raises(body, status, value):
    assert_well_formed(RDAPAdapter(replying(status, body).client).fetch(detect(value)))
