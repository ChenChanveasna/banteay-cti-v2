"""KEV, NVD and RSS adapters: parsing, HTTP behaviour and hostile input - offline, against recordings."""

from __future__ import annotations

import datetime as dt
import json
import random

import httpx
import pytest
from adapter_helpers import GOLDEN, Recorder, golden, replying
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from banteay.sources import CisaKevAdapter, NVDAdapter, RSSAdapter
from banteay.sources.kev import parse_catalog
from banteay.sources.nvd import SPEC as NVD
from banteay.sources.nvd import parse_page
from banteay.sources.rss import (
    CISA_ADVISORIES,
    RANSOMLOOK,
    RANSOMWARE_LIVE,
    RSS_FEEDS,
    html_to_text,
    is_placeholder,
    parse_feed,
)
from banteay.validation.contracts import FeedBatch, FeedItem

pytestmark = pytest.mark.contract


def collect(adapter, **kw) -> list[FeedBatch]:
    return list(adapter.collect(**kw))


def xml(name: str) -> bytes:
    return (GOLDEN / name).read_bytes()


def well_formed(batch: FeedBatch) -> None:
    assert isinstance(batch, FeedBatch)
    if batch.status != "ok":
        assert batch.items == [], "a batch that did not answer must carry nothing"


# ================================================================== CISA KEV
def test_kev_parses_the_real_catalogue_newest_first():
    items, skipped, header = parse_catalog(golden("cisa-kev_feed_catalog.json"))
    assert skipped == 0 and header["count"] == 1716 and header["catalog_version"] == "2026.09.18"
    assert [i.payload["cve_id"] for i in items] == ["CVE-2026-53266", "CVE-2025-39964", "CVE-2025-39682", "CVE-2021-44228"]


def test_kev_supplies_exploitation_facts_and_deliberately_not_the_description():
    log4j = next(i for i in parse_catalog(golden("cisa-kev_feed_catalog.json"))[0] if i.payload["cve_id"] == "CVE-2021-44228")
    f = log4j.payload["facts"]
    assert f["in_kev"] is True and f["kev_ransomware_use"] == "Known"
    assert (f["kev_date_added"], f["kev_due_date"]) == (dt.date(2021, 12, 10), dt.date(2021, 12, 24))
    assert (f["vendor"], f["product"]) == ("Apache", "Log4j2") and "Apply updates" in f["kev_required_action"]
    assert "description" not in f, "NVD owns the description; both are grade A, so the last writer would win"
    assert log4j.summary.startswith("Apache Log4j2 contains a vulnerability") and log4j.title.startswith("Apache Log4j2 Remote Code")


def test_kev_limit_means_the_newest_n():
    items, _, _ = parse_catalog(golden("cisa-kev_feed_catalog.json"), limit=2)
    assert [i.payload["cve_id"] for i in items] == ["CVE-2026-53266", "CVE-2025-39964"]


def test_kev_one_malformed_entry_does_not_lose_the_rest():
    body = golden("cisa-kev_feed_catalog.json")
    body["vulnerabilities"].append({"cveID": "not-a-cve", "dueDate": "2020-01-01", "dateAdded": "2026-09-19"})
    body["vulnerabilities"].append("garbage")
    items, skipped, _ = parse_catalog(body)
    assert len(items) == 4 and skipped == 1


def test_kev_a_due_date_before_the_added_date_is_dropped_not_fatal():
    body = golden("cisa-kev_feed_catalog.json")
    body["vulnerabilities"][0]["dueDate"] = "1999-01-01"
    items, _, _ = parse_catalog(body)
    assert all("kev_due_date" not in i.payload["facts"] or i.payload["cve_id"] != body["vulnerabilities"][0]["cveID"] for i in items)


def test_kev_http_round_trip_and_archive():
    rec = replying(200, golden("cisa-kev_feed_catalog.json"))
    (batch,) = collect(CisaKevAdapter(rec.client), limit=10)
    assert (batch.status, len(batch.items), batch.total) == ("ok", 4, 1716) and batch.is_live and batch.latency_ms is not None
    assert "1,716 entries" in batch.summary and batch.body and batch.body_bytes > 1000 and not batch.body_truncated
    assert rec.requests[0].url.path.endswith("known_exploited_vulnerabilities.json")


@pytest.mark.parametrize("status, expected", [(429, "rate_limited"), (500, "error"), (503, "error"), (403, "error"), (404, "not_found")])
def test_kev_statuses_carry_no_items(status, expected):
    (batch,) = collect(CisaKevAdapter(replying(status, {"message": "x"}).client))
    assert batch.status == expected and batch.items == [] and batch.is_live


def test_kev_timeout_and_connection_failure():
    def slow(request):
        raise httpx.ReadTimeout("slow", request=request)

    (batch,) = collect(CisaKevAdapter(Recorder(slow).client))
    assert batch.status == "error" and "did not answer" in batch.summary and batch.items == []


@pytest.mark.parametrize("body", ["<html>blocked</html>", b"", "null", "[]", "123", '{"vulnerabilities": "no"}'])
def test_kev_non_catalogue_bodies_never_raise(body):
    (batch,) = collect(CisaKevAdapter(replying(200, body).client))
    well_formed(batch)


# ================================================================== NVD
def test_nvd_parses_the_real_log4shell_record_completely():
    (item,), skipped, paging = parse_page(golden("nvd_cve_CVE-2021-44228.json"))
    f = item.payload["facts"]
    assert (skipped, paging["total"]) == (0, 1) and item.payload["cve_id"] == "CVE-2021-44228"
    assert item.title == "Apache Log4j2 Remote Code Execution Vulnerability"
    assert (f["cvss_v31_score"], f["cvss_v31_severity"]) == (10.0, "CRITICAL") and f["cvss_v31_vector"].startswith("CVSS:3.1/AV:N")
    assert f["cvss_v2_score"] == 9.3 and f["cwe_ids"] == ["CWE-20", "CWE-400", "CWE-502", "CWE-917"]
    assert f["vuln_status"] == "Analyzed" and f["reference_count"] == 103
    assert f["published_at"] == dt.datetime(2021, 12, 10, 10, 15, 9, 143000, tzinfo=dt.UTC) and f["modified_at"] > f["published_at"]
    assert f["description"].startswith("Apache Log4j2 2.0-beta9 through 2.15.0") and "es" not in f["description"][:3]


def test_nvd_repeats_cisas_kev_facts_and_only_asserts_true():
    (item,), _, _ = parse_page(golden("nvd_cve_CVE-2021-44228.json"))
    f = item.payload["facts"]
    assert f["in_kev"] is True and (f["kev_date_added"], f["kev_due_date"]) == (dt.date(2021, 12, 10), dt.date(2021, 12, 24))
    items, _, _ = parse_page(golden("nvd_page_first3.json"))
    assert all("in_kev" not in i.payload["facts"] for i in items), "no KEV entry does not prove it is absent from KEV"


def test_nvd_drops_the_cwe_noise():
    body = golden("nvd_cve_CVE-2021-44228.json")
    body["vulnerabilities"][0]["cve"]["weaknesses"] = [{"description": [{"lang": "en", "value": "NVD-CWE-Other"}, {"lang": "en", "value": "NVD-CWE-noinfo"}, {"lang": "en", "value": "CWE-79"}]}]
    assert parse_page(body)[0][0].payload["facts"]["cwe_ids"] == ["CWE-79"]


def test_nvd_prefers_its_own_primary_cvss_over_a_secondary():
    body = golden("nvd_cve_CVE-2021-44228.json")
    metrics = body["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"]
    metrics.reverse()
    metrics[0]["cvssData"]["baseScore"] = 1.0        # a secondary source disagreeing, listed first
    assert parse_page(body)[0][0].payload["facts"]["cvss_v31_score"] == 10.0


def test_nvd_page_shape_and_the_empty_result():
    items, _skipped, paging = parse_page(golden("nvd_page_first3.json"))
    assert [i.payload["cve_id"] for i in items] == ["CVE-1999-0095", "CVE-1999-0082", "CVE-1999-1471"]
    assert paging == {"total": 395601, "start": 0, "size": 3}
    assert parse_page(golden("nvd_cve_CVE-2099-99999.json"))[0] == []


def test_nvd_fetch_cve_ok_and_the_request_shape():
    rec = replying(200, golden("nvd_cve_CVE-2021-44228.json"))
    batch = NVDAdapter(rec.client).fetch_cve("cve-2021-44228", api_key="k")
    assert (batch.status, len(batch.items), batch.total) == ("ok", 1, 1) and batch.body
    (req,) = rec.requests
    assert dict(req.url.params) == {"cveId": "CVE-2021-44228"} and req.headers["apiKey"] == "k"


def test_nvd_key_is_optional_and_not_sent_when_absent():
    rec = replying(200, golden("nvd_cve_CVE-2021-44228.json"))
    NVDAdapter(rec.client).fetch_cve("CVE-2021-44228")
    assert "apikey" not in rec.requests[0].headers and NVD.requires_api_key is False


def test_nvd_an_unknown_cve_is_a_200_with_zero_results_so_not_found():
    batch = NVDAdapter(replying(200, golden("nvd_cve_CVE-2099-99999.json")).client).fetch_cve("CVE-2099-99999")
    assert batch.status == "not_found" and "no record of CVE-2099-99999" in batch.summary and batch.items == []


@pytest.mark.parametrize("value", ["Log4Shell", "1.2.3.4", "", "T1059"])
def test_nvd_a_non_cve_is_refused_without_a_request(value):
    rec = replying(200, {})
    assert NVDAdapter(rec.client).fetch_cve(value).status == "unsupported" and rec.requests == []


@pytest.mark.parametrize("status, expected", [(403, "error"), (429, "rate_limited"), (500, "error"), (503, "error")])
def test_nvd_failures(status, expected):
    batch = NVDAdapter(replying(status, {"message": "slow down"}, headers={"retry-after": "30"}).client).fetch_cve("CVE-2021-44228")
    assert batch.status == expected and batch.items == []
    if status == 429:
        assert "30" in batch.summary


def test_nvd_collect_pages_lazily_and_stops_at_the_limit():
    page = golden("nvd_page_first3.json")
    rec = replying(200, page)
    batches = NVDAdapter(rec.client).collect(limit=5, page_size=3)
    first = next(batches)
    assert len(rec.requests) == 1 and len(first.items) == 3 and first.next_cursor == "3", "one request per page, no eager fetch"
    second = next(batches)
    assert len(rec.requests) == 2 and len(second.items) == 2, "the limit trims the last page"
    assert next(batches, None) is None and len(rec.requests) == 2


def test_nvd_collect_refuses_a_window_over_120_days():
    now = dt.datetime.now(dt.UTC)
    (batch,) = collect(NVDAdapter(replying(200, {}).client), since=now - dt.timedelta(days=200), until=now)
    assert batch.status == "unsupported" and "120 days" in batch.summary


def test_nvd_collect_sends_the_date_window_in_nvds_format():
    rec = replying(200, golden("nvd_cve_CVE-2099-99999.json"))
    now = dt.datetime(2026, 9, 20, 12, 0, tzinfo=dt.UTC)
    collect(NVDAdapter(rec.client), since=now - dt.timedelta(days=1), until=now)
    p = dict(rec.requests[0].url.params)
    assert p["lastModStartDate"] == "2026-09-19T12:00:00.000" and p["lastModEndDate"] == "2026-09-20T12:00:00.000"


def test_nvd_one_bad_entry_is_skipped_not_fatal():
    body = golden("nvd_page_first3.json")
    body["vulnerabilities"][1] = {"cve": {"id": "not-a-cve"}}
    items, skipped, _ = parse_page(body)
    assert len(items) == 2 and skipped == 1


# ================================================================== RSS: the real feeds
def parse(spec, name):
    return parse_feed(xml(name), dict(spec.config), slug=spec.slug)


def test_ransomware_live_is_title_only_by_default():
    items, skipped, info = parse(RANSOMWARE_LIVE, "ransomware-live_rss_feed.xml")
    assert len(items) == 6 and skipped == 0 and info["publisher"] == "Ransomware.live RSS Feed"
    assert all(i.summary == "" and i.body == "" for i in items), "victim contact details must not be stored"
    assert "has just published a new victim" in items[0].title and items[0].payload["categories"] == ["IT"]
    dumped = " ".join(i.model_dump_json() for i in items)
    assert "+39" not in dumped and "Piazza" not in dumped, "the phone number and address in the real description must not survive"


def test_the_same_feed_with_text_switched_on_would_keep_it():
    spec_config = {**RANSOMWARE_LIVE.config, "store_text": True}
    items, _, _ = parse_feed(xml("ransomware-live_rss_feed.xml"), spec_config, slug="x")
    assert "+39 0438 971778" in items[0].summary, "the switch is per feed; this proves what the default protects"


def test_ransomlook_links_are_group_pages_so_the_guid_makes_each_victim_unique():
    items, _, _ = parse(RANSOMLOOK, "ransomlook_rss_feed.xml")
    assert len({i.url for i in items}) == len(items) == 6
    assert all("#" in i.url and i.url.startswith("https://www.ransomlook.io//group/") for i in items)
    naive = parse_feed(xml("ransomlook_rss_feed.xml"), {"store_text": False, "unique_by_guid": False}, slug="x")[0]
    assert len({i.url for i in naive}) == len(naive) == 6, "without the switch, repeated links still get the guid (R5)"


def test_cisa_advisories_parse_with_cve_ids_extractable_despite_non_breaking_hyphens():
    from banteay.indicators import extract_iocs
    items, _, info = parse(CISA_ADVISORIES, "cisa-advisories_rss_all.xml")
    assert len(items) == 6 and info["publisher"] == "All CISA Advisories"
    assert items[0].summary.startswith("CISA has added two new vulnerabilities") and "<p>" not in items[0].summary
    found = {i.value for it in items for i in extract_iocs(it.title + "\n" + it.summary) if i.type.value == "cve"}
    assert {"CVE-2025-39964", "CVE-2026-53266", "CVE-2026-31431"} <= found, "CVE-2026-31431 is written with U+2011 hyphens"


def test_published_dates_are_parsed_from_rfc822_and_are_timezone_aware():
    items, _, _ = parse(RANSOMWARE_LIVE, "ransomware-live_rss_feed.xml")
    assert items[0].published_at == dt.datetime(2026, 9, 20, 9, 35, 30, tzinfo=dt.UTC)
    assert all(i.published_at.tzinfo is not None for i in items)


def test_rss_registry_holds_the_feeds_reachable_from_python():
    assert set(RSS_FEEDS) == {
        "ransomware-live", "ransomlook", "cisa-advisories",
        "cisco-talos", "unit-42", "microsoft-security-blog", "crowdstrike-blog", "abuse-ch-blog",
        "bleepingcomputer", "dark-reading", "the-hacker-news", "the-record", "krebs-on-security"}
    assert "securityweek" not in RSS_FEEDS, "403 to every client, curl included (2026-09-24)"
    assert RSS_FEEDS["the-record"].config["url"].endswith("/feed"), "/feed/ is a 308 and the fetcher does not follow redirects"


#: Feeds whose items carry no description at all (title + link only), measured 2026-09-24.
TITLE_ONLY = {"ransomware-live", "ransomlook", "crowdstrike-blog", "abuse-ch-blog"}


@pytest.mark.parametrize("slug", sorted(RSS_FEEDS))
def test_every_registered_feed_parses_its_recorded_response(slug: str):
    spec = RSS_FEEDS[slug]
    fixture = next(GOLDEN.glob(f"{slug}_rss_*.xml"), None)
    assert fixture is not None, f"record one: scripts/record_golden.py {slug} rss feed"
    items, skipped, info = parse_feed(fixture.read_bytes(), dict(spec.config), slug=slug)
    assert items and skipped <= 1 and info["publisher"]
    assert len({i.url for i in items}) == len(items), "each item must have its own url, or reports overwrite each other"
    assert all(i.title and i.url.startswith("https://") for i in items)
    assert all(i.published_at is None or i.published_at.tzinfo is not None for i in items)
    if slug not in TITLE_ONLY:
        assert any(len(i.summary or "") > 100 for i in items), "a news/research feed with no text gives nothing to extract"
        assert all("<p>" not in (i.summary or "") for i in items)


def test_rss_http_round_trip_with_archive():
    rec = Recorder(lambda r: httpx.Response(200, content=xml("ransomware-live_rss_feed.xml"), headers={"content-type": "application/rss+xml"}))
    (batch,) = collect(RSSAdapter(RANSOMWARE_LIVE, rec.client))
    assert batch.status == "ok" and len(batch.items) == 6 and "6 of 6 items" in batch.summary
    assert batch.body.startswith("<?xml") and batch.content_type == "application/rss+xml" and batch.is_live
    assert "rss" in rec.requests[0].headers["accept"]


def test_rss_limit():
    rec = Recorder(lambda r: httpx.Response(200, content=xml("ransomlook_rss_feed.xml")))
    (batch,) = collect(RSSAdapter(RANSOMLOOK, rec.client), limit=2)
    assert len(batch.items) == 2


# ================================================================== RSS: text handling
@pytest.mark.parametrize("raw, expected", [
    ("&lt;p&gt;Hello &lt;b&gt;world&lt;/b&gt;&lt;/p&gt;", "Hello world"),
    ("Notary&amp;#x27;s office", "Notary's office"),                       # the real double-escaped case
    ("<p>one</p><p>two</p>", "one\ntwo"),
    ("a<script>alert(1)</script>b", "a b"),
    ("<style>p{}</style>text", "text"),
    ("x &amp; y &lt; z", "x & y < z"),
    ("CVE‑2026‑3145 and CVE–2026—4", "CVE-2026-3145 and CVE-2026-4"),  # noqa: RUF001 - Unicode dashes on purpose
    ("", ""), ("   ", ""),
])
def test_html_to_text(raw, expected):
    assert html_to_text(raw) == expected


@pytest.mark.parametrize("text", ["N/A", "n/a", "[AI generated] N/A", "Data is not available now.", "", "  none  ", "No description"])
def test_placeholder_descriptions_are_recognised(text):
    assert is_placeholder(text)


@pytest.mark.parametrize("text", ["N/A is not available in this region", "Data is available", "A real summary"])
def test_prose_that_merely_contains_a_placeholder_is_real(text):
    assert not is_placeholder(text)


def test_a_placeholder_summary_is_blanked_in_a_full_text_feed():
    feed = b'<rss version="2.0"><channel><title>t</title><item><title>x</title><link>https://a.example/1</link><description>Data is not available now.</description></item></channel></rss>'
    (item,), _, _ = parse_feed(feed, {"store_text": True}, slug="x")
    assert item.summary == "" and item.body == ""


def test_atom_feeds_parse_too():
    atom = b'''<feed xmlns="http://www.w3.org/2005/Atom"><title>Blog</title>
      <entry><title>Post</title><link rel="self" href="https://a.example/self"/><link rel="alternate" href="https://a.example/post"/>
      <id>tag:a.example,2026:1</id><updated>2026-09-20T10:00:00Z</updated><summary>&lt;p&gt;Hi&lt;/p&gt;</summary></entry></feed>'''
    (item,), _, info = parse_feed(atom, {}, slug="x")
    assert info["format"] == "feed" and item.url == "https://a.example/post" and item.summary == "Hi"
    assert item.published_at == dt.datetime(2026, 9, 20, 10, 0, tzinfo=dt.UTC)


# ================================================================== RSS: hostile XML
BILLION_LAUGHS = b'''<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;"><!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">]>
<rss version="2.0"><channel><title>&lol5;</title><item><title>&lol5;</title><link>https://a.example/1</link></item></channel></rss>'''
XXE = b'''<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss version="2.0"><channel><title>t</title>
<item><title>&x;</title><link>https://a.example/1</link></item></channel></rss>'''
EXTERNAL_DTD = b'''<?xml version="1.0"?><!DOCTYPE r SYSTEM "http://attacker.example/evil.dtd"><rss version="2.0"><channel><title>t</title></channel></rss>'''
PARAM_ENTITY = b'''<?xml version="1.0"?><!DOCTYPE r [<!ENTITY % p SYSTEM "http://attacker.example/x"> %p;]><rss version="2.0"><channel><title>t</title></channel></rss>'''


@pytest.mark.parametrize("payload, label", [(BILLION_LAUGHS, "billion laughs"), (XXE, "external entity (file read)"),
                                            (EXTERNAL_DTD, "external DTD"), (PARAM_ENTITY, "parameter entity")])
def test_hostile_xml_is_refused_and_nothing_is_read(payload, label):
    import time
    started = time.perf_counter()
    (batch,) = collect(RSSAdapter(RANSOMWARE_LIVE, Recorder(lambda r: httpx.Response(200, content=payload)).client))
    assert batch.status == "error" and batch.items == [] and "refused as unsafe" in batch.summary, label
    assert time.perf_counter() - started < 2, "must be refused, not expanded"
    assert "root:" not in batch.summary


def test_a_huge_body_is_an_error_not_a_memory_problem():
    big = b"<rss><channel>" + b"<item><title>x</title></item>" * 500_000 + b"</channel></rss>"
    (batch,) = collect(RSSAdapter(RANSOMWARE_LIVE, Recorder(lambda r: httpx.Response(200, content=big)).client))
    assert batch.status == "error" and "the limit is" in batch.summary


@pytest.mark.parametrize("body", [b"", b"not xml at all", b"<html><body>Access Denied</body></html>", b"<rss", b"<rss></rss>",
                                  b"\xff\xfe\x00garbage", b"<rss><channel></channel></rss>", b'<?xml version="1.0" encoding="nope"?><rss/>'])
def test_non_feed_bodies_never_raise_and_never_produce_items_from_nothing(body):
    (batch,) = collect(RSSAdapter(RANSOMWARE_LIVE, Recorder(lambda r: httpx.Response(200, content=body)).client))
    well_formed(batch)
    assert batch.items == []


def test_items_that_break_a_contract_are_skipped_and_counted():
    feed = (b'<rss version="2.0"><channel><title>t</title>'
            b'<item><title>ok</title><link>https://a.example/1</link></item>'
            b'<item><title>no link at all</title></item>'
            b'<item><title>future</title><link>https://a.example/3</link><pubDate>Sun, 20 Sep 2099 00:00:00 +0000</pubDate></item></channel></rss>')
    items, skipped, _ = parse_feed(feed, {}, slug="x")
    assert [i.url for i in items] == ["https://a.example/1", "https://a.example/3"] and skipped == 1
    assert items[1].published_at is None, "an impossible date is dropped, the report is kept (R6)"


def test_rss_statuses_carry_no_items():
    for status, expected in [(403, "error"), (429, "rate_limited"), (500, "error"), (404, "not_found")]:
        (batch,) = collect(RSSAdapter(RANSOMWARE_LIVE, replying(status, "denied").client))
        assert batch.status == expected and batch.items == []


# ================================================================== corruption fuzz
FUZZ = settings(max_examples=250, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
JUNK = [None, "", 0, -1, 2**70, 1e308, float("nan"), "x", "\x00", "\ud800", [], {}, [None], "A" * 50_000, True, "9999-99-99", "CVE-1-1", {"a": None}]


def mutate_json(doc, rnd: random.Random, n: int):
    import copy
    doc = copy.deepcopy(doc)

    def paths(node, prefix=()):
        out = [prefix]
        if isinstance(node, dict):
            for k, v in node.items():
                out += paths(v, (*prefix, k))
        elif isinstance(node, list):
            for i, v in enumerate(node[:4]):
                out += paths(v, (*prefix, i))
        return out

    for _ in range(n):
        candidates = [p for p in paths(doc) if p]
        if not candidates:
            break
        path = rnd.choice(candidates)
        parent = doc
        for key in path[:-1]:
            parent = parent[key]
        if rnd.random() < 0.4:
            del parent[path[-1]]
        else:
            parent[path[-1]] = copy.deepcopy(rnd.choice(JUNK))
    return doc


@FUZZ
@given(st.randoms(use_true_random=False), st.integers(1, 8))
def test_corrupted_kev_never_raises(rnd, n):
    body = mutate_json(golden("cisa-kev_feed_catalog.json"), rnd, n)
    well_formed(collect(CisaKevAdapter(replying(200, body).client))[0])


@FUZZ
@given(st.randoms(use_true_random=False), st.integers(1, 8), st.sampled_from(["nvd_cve_CVE-2021-44228.json", "nvd_page_first3.json", "nvd_cve_CVE-2099-99999.json"]))
def test_corrupted_nvd_never_raises(rnd, n, name):
    body = mutate_json(golden(name), rnd, n)
    well_formed(NVDAdapter(replying(200, body).client).fetch_cve("CVE-2021-44228"))
    for batch in NVDAdapter(replying(200, body).client).collect(limit=5):
        well_formed(batch)


@FUZZ
@given(st.randoms(use_true_random=False), st.integers(1, 12), st.sampled_from(sorted(RSS_FEEDS)))
def test_corrupted_rss_never_raises(rnd, n, slug):
    spec = RSS_FEEDS[slug]
    data = bytearray(next(GOLDEN.glob(f"{slug}_rss_*.xml")).read_bytes())
    for _ in range(n):
        op = rnd.choice(["flip", "delete", "insert", "truncate", "dup"])
        pos = rnd.randrange(len(data))
        if op == "flip":
            data[pos] = rnd.randrange(256)
        elif op == "delete":
            del data[pos: pos + rnd.randrange(1, 40)]
        elif op == "insert":
            data[pos:pos] = bytes(rnd.randrange(256) for _ in range(rnd.randrange(1, 20)))
        elif op == "truncate":
            del data[pos:]
        else:
            data[pos:pos] = data[max(0, pos - 30): pos]
        if not data:
            data = bytearray(b"<")
    batch = collect(RSSAdapter(spec, Recorder(lambda r: httpx.Response(200, content=bytes(data))).client))[0]
    well_formed(batch)
    if batch.status == "ok":
        for item in batch.items:
            FeedItem.model_validate(item.model_dump())


JSON = st.recursive(st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=20),
                    lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=8), c, max_size=4), max_leaves=15)


@FUZZ
@given(JSON, st.sampled_from([200, 200, 200, 301, 403, 404, 429, 500]))
def test_arbitrary_json_never_raises_for_kev_and_nvd(body, status):
    well_formed(collect(CisaKevAdapter(replying(status, body).client))[0])
    well_formed(NVDAdapter(replying(status, body).client).fetch_cve("CVE-2021-44228"))


def test_a_huge_cvss_score_or_absurd_dates_do_not_raise():
    body = golden("nvd_cve_CVE-2021-44228.json")
    cve = body["vulnerabilities"][0]["cve"]
    cve["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] = 1e308
    cve["published"] = "9999-12-31T23:59:59"
    cve["lastModified"] = "not a date"
    well_formed(NVDAdapter(replying(200, body).client).fetch_cve("CVE-2021-44228"))


def test_adapter_modules_import_no_database():
    """ADR 0002 for the new adapters, on top of the AST test that covers every file in sources/."""
    import ast
    from pathlib import Path
    for name in ("kev.py", "nvd.py", "rss.py"):
        tree = ast.parse((Path(__file__).resolve().parents[2] / "src/banteay/sources" / name).read_text())
        mods = [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)] + \
               [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        assert not [m for m in mods if "repository" in m or "db" in m.split(".") or m.startswith("sqlalchemy")], name


def test_a_feed_item_is_json_round_trippable():
    items, _, _ = parse_catalog(golden("cisa-kev_feed_catalog.json"))
    for item in items:
        assert FeedItem.model_validate_json(item.model_dump_json()).payload["cve_id"] == item.payload["cve_id"]
    json.dumps(items[0].model_dump(mode="json"))


def test_structure_aware_corruption_keeps_the_item_parser_honest():
    """Byte-level corruption mostly just breaks the XML. This corrupts ELEMENTS - deleted, blanked,
    swapped, re-attributed - so the document stays well-formed and the item code is what gets hit."""
    from xml.etree import ElementTree as ET  # our own trusted fixtures, not network data
    rnd = random.Random(7)
    ok = 0
    for _ in range(600):
        name, spec = rnd.choice([("ransomware-live_rss_feed.xml", RANSOMWARE_LIVE), ("ransomlook_rss_feed.xml", RANSOMLOOK),
                                 ("cisa-advisories_rss_all.xml", CISA_ADVISORIES)])
        root = ET.fromstring(xml(name))
        nodes = list(root.iter())
        for _ in range(rnd.randint(1, 8)):
            node = rnd.choice(nodes)
            op = rnd.choice(["blank", "delete_children", "junk_text", "attr", "swap", "huge"])
            if op == "blank":
                node.text = ""
            elif op == "delete_children":
                for child in list(node)[: rnd.randint(1, 3)]:
                    node.remove(child)
            elif op == "junk_text":
                node.text = rnd.choice(["\x00", "\ud800".encode("utf-8", "replace").decode(), "N/A", "<script>x</script>", "9999-99-99", "\u2011" * 40])
            elif op == "attr":
                node.set("href", rnd.choice(["", "javascript:alert(1)", "http://", "x" * 3000]))
            elif op == "swap" and len(nodes) > 1:
                other = rnd.choice(nodes)
                node.text, other.text = other.text, node.text
            else:
                node.text = "A" * 100_000
        data = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        batch = collect(RSSAdapter(spec, Recorder(lambda r, d=data: httpx.Response(200, content=d)).client))[0]
        well_formed(batch)
        if batch.status == "ok":
            ok += 1
            for item in batch.items:
                FeedItem.model_validate(item.model_dump())
                assert len(item.summary) <= 4000 and len(item.title) <= 500 and len(item.url) <= 2000
    assert ok > 450, f"only {ok}/600 reached the item parser - the mutation is not exercising it"
