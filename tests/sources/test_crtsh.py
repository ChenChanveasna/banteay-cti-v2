"""crt.sh: parsing, paging, HTTP behaviour and never-raises fuzz - offline, against real recordings
(2026-10-12: four domains, 45-120 certificates each). The decisions under test (ADR 0035): never part of
a lookup, one `subdomains` group, names under the domain only (wildcards and other domains make no
edge), newest certificate first, and crt.sh's frequent 502 / 404 are failures, never "no certificates"."""

from __future__ import annotations

import httpx
import pytest
from adapter_helpers import Recorder, assert_well_formed, corrupt, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.indicators import IocType, RelType, detect
from banteay.sources import CrtShAdapter
from banteay.sources.crtsh import EDGE_CONFIDENCE, GROUP, MIN_PAGE, SPEC, parse_certificates

pytestmark = pytest.mark.contract

DOMAINS = ["daralteb.com", "example.com", "courtlistener.com", "astranahealth.com"]


def rows(domain: str):
    return golden(f"crt-sh_domain_{domain}.json")


def page(domain: str, rec: Recorder, **kw):
    return CrtShAdapter(rec.client).fetch_relations(detect(domain), GROUP, **kw)


# --------------------------------------------------------------------- parsing
def test_names_under_the_domain_newest_certificate_first():
    names, certs, outside, _span = parse_certificates(detect("daralteb.com"), rows("daralteb.com"))
    assert certs == 120 and len(names) == 17 and outside == 2
    assert names[0]["name"] == "www.daralteb.com"
    newest = [n["newest"] for n in names]
    assert newest == sorted(newest, reverse=True)
    assert all(n["name"].endswith(".daralteb.com") and n["first"] <= n["newest"] for n in names)


def test_wildcards_emails_and_free_text_make_no_edge():
    """example.com's certificates name `*.example.com`, `user@example.com` and
    `as207960 test intermediate - example.com` [measured]."""
    names, *_ = parse_certificates(detect("example.com"), rows("example.com"))
    got = {n["name"] for n in names}
    assert "example.com" not in got and not any("*" in n or "@" in n or " " in n for n in got)
    assert {"www.example.com", "dev.example.com"} <= got


def test_a_name_that_only_ends_like_the_domain_is_not_under_it():
    data = [{"name_value": "evilexample.com\nwww.example.com.attacker.net\nmail.example.com", "not_before": "2026-01-01T00:00:00",
             "issuer_name": "C=US, O=Let's Encrypt, CN=R10"}]
    names, _certs, outside, _ = parse_certificates(detect("example.com"), data)
    assert [n["name"] for n in names] == ["mail.example.com"] and names[0]["issuer"] == "R10" and outside == 2


def test_issuer_is_the_newest_certificates():
    data = [{"name_value": "a.example.com", "not_before": "2020-01-01T00:00:00", "issuer_name": "CN=Old CA"},
            {"name_value": "a.example.com", "not_before": "2026-01-01T00:00:00", "issuer_name": "CN=R10"}]
    (n,), *_ = parse_certificates(detect("example.com"), data)
    assert (n["issuer"], n["certificates"], str(n["first"].date()), str(n["newest"].date())) == ("R10", 2, "2020-01-01", "2026-01-01")


# --------------------------------------------------------------- one page of edges
def test_a_page_is_subdomain_edges_with_their_certificate_history():
    rec = replying(200, rows("courtlistener.com"))
    p = page("courtlistener.com", rec)
    assert p.status == "ok" and p.total == 12 and len(p.relations) == 12 and p.next_cursor is None
    r = p.relations[0]
    assert (r.rel_type, r.direction, r.target_type, r.confidence) == (RelType.SUBDOMAIN_OF, "in", IocType.DOMAIN, EDGE_CONFIDENCE)
    assert set(r.attributes) == {"first_certificate", "newest_certificate", "certificates", "issuer"}
    assert p.summary.startswith("12 names under courtlistener.com in 100 certificates (first 2013-03-23, newest 2026-09-17).")
    assert [str(q.url) for q in rec.requests] == ["https://crt.sh/?q=courtlistener.com&output=json&deduplicate=Y"]


def test_paging_by_offset_never_repeats_or_skips_a_name():
    names = {n["name"] for n in parse_certificates(detect("astranahealth.com"), rows("astranahealth.com"))[0]}
    first = page("astranahealth.com", replying(200, rows("astranahealth.com")), limit=10)
    assert len(first.relations) == MIN_PAGE and first.next_cursor == str(MIN_PAGE), "a slow request shows at least 50"
    rest = page("astranahealth.com", replying(200, rows("astranahealth.com")), cursor=first.next_cursor, limit=100)
    assert rest.next_cursor is None
    got = [r.target_value for r in first.relations + rest.relations]
    assert len(got) == len(set(got)) and set(got) == names and first.total == len(names) == 66


def test_no_certificates_is_an_answer_with_no_edges():
    """facaai3.com: 200 `[]` [measured]; VirusTotal has no HTTPS certificate for it either."""
    p = page("facaai3.com", replying(200, []))
    assert (p.status, p.total, p.relations) == ("ok", 0, []) and "No certificate for facaai3.com" in p.summary


# ------------------------------------------------------------------ HTTP behaviour
def test_crtsh_404_is_a_failure_not_no_certificates():
    """A 404 HTML page came back for a query that answered 200 a minute earlier [measured]."""
    p = page("daralteb.com", replying(404, "<html><title>404 Not Found</title></html>"))
    assert p.status == "error" and "try again" in p.summary and p.relations == []


@pytest.mark.parametrize("status", [502, 503, 504])
def test_overload_is_said_plainly(status):
    p = page("daralteb.com", replying(status, "<html>502 Bad Gateway</html>"))
    assert p.status == "error" and "overloaded" in p.summary


def test_429_is_rate_limited():
    assert page("daralteb.com", replying(429, "slow down", headers={"retry-after": "60"})).status == "rate_limited"


def test_timeout_and_dropped_connection_are_errors():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    def dropped(request):
        raise httpx.RemoteProtocolError("Server disconnected without sending a response.", request=request)

    for handler, needle in ((slow, "did not answer within 60s"), (dropped, "RemoteProtocolError")):
        p = page("daralteb.com", Recorder(handler))
        assert p.status == "error" and needle in p.summary and p.is_live


@pytest.mark.parametrize("body", ["<html>gateway</html>", b"", "null", "{}", '"text"', "123"])
def test_a_200_that_is_not_a_list_is_an_error(body):
    p = page("daralteb.com", replying(200, body))
    assert p.status == "error" and p.relations == []


# ------------------------------------------------------------------- the gates
def test_a_lookup_never_asks_it():
    a = CrtShAdapter()
    assert not a.supports(detect("daralteb.com"))
    assert a.fetch(detect("daralteb.com")).status == "unsupported"


@pytest.mark.parametrize("value, groups", [
    ("daralteb.com", (GROUP,)), ("www.daralteb.com", (GROUP,)),
    ("8.8.8.8", ()), ("http://daralteb.com/", ()), ("dc01.corp.local", ()), ("server.lan", ()),
])
def test_only_public_domains_have_the_group(value, groups):
    assert CrtShAdapter().relation_groups(detect(value)) == groups


@pytest.mark.parametrize("value, group", [("dc01.corp.local", GROUP), ("daralteb.com", "../../etc/passwd"),
                                          ("8.8.8.8", GROUP)])
def test_nothing_is_sent_for_an_internal_name_a_bad_group_or_another_type(value, group):
    rec = replying(200, [])
    p = CrtShAdapter(rec.client).fetch_relations(detect(value), group)
    assert p.status == "unsupported" and rec.requests == []


def test_spec_works_with_zero_keys():
    assert (SPEC.slug, SPEC.requires_api_key, SPEC.api_key_env) == ("crt-sh", False, None)


# ---------------------------------------------------- never raises, whatever it gets
FUZZ = settings(max_examples=300, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))


@FUZZ
@given(st.sampled_from(DOMAINS), st.randoms(use_true_random=False), st.integers(1, 6))
def test_corrupted_answers_never_raise_and_edges_stay_under_the_domain(domain, rnd, n):
    p = page(domain, replying(200, corrupt({"rows": rows(domain)}, rnd, n).get("rows")))
    assert_well_formed(p)
    assert all(r.target_value.endswith("." + domain) and detect(r.target_value).type is IocType.DOMAIN
               for r in p.relations)


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)


@FUZZ
@given(JSON, st.sampled_from([200, 200, 200, 301, 404, 429, 500, 502]))
def test_arbitrary_json_with_any_status_never_raises(body, status):
    assert_well_formed(page("example.com", replying(status, body)))


@FUZZ
@given(st.lists(st.fixed_dictionaries({"name_value": st.text(max_size=80), "not_before": st.sampled_from(
    ["2026-01-01T00:00:00", "garbage", "", "1e308"]), "issuer_name": st.text(max_size=30)}), max_size=20))
def test_any_names_give_only_valid_subdomains(data):
    p = page("example.com", replying(200, data))
    assert p.status == "ok"
    assert all(r.target_value.endswith(".example.com") and detect(r.target_value).value == r.target_value
               for r in p.relations)
