"""The news search source (ADR 0052): what may be asked, what is sent, and how the answer is read.

No network: the feed is a recorded-shape RSS document and the HTTP client is a mock transport.
"""

from __future__ import annotations

import httpx
import pytest

from banteay.indicators import detect
from banteay.sources import news

pytestmark = pytest.mark.unit

FEED = b"""<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>
<item><title>A hacker claims payroll and biometric data on 4,534 DOTr employees - Astig.ph</title>
 <link>https://news.google.com/rss/articles/AAA?oc=5</link><pubDate>Tue, 04 Nov 2025 08:00:00 GMT</pubDate>
 <source url="https://astig.ph">Astig.ph</source></item>
<item><title>Older: DOTr HR system exposed - SunStar</title><link>https://news.google.com/rss/articles/BBB</link>
 <pubDate>Mon, 03 Mar 2025 08:00:00 GMT</pubDate><source url="https://sunstar.com.ph">SunStar</source></item>
<item><title>Same link again - SunStar</title><link>https://news.google.com/rss/articles/BBB</link>
 <pubDate>Mon, 03 Mar 2025 08:00:00 GMT</pubDate><source url="https://sunstar.com.ph">SunStar</source></item>
<item><title>Not a web link</title><link>javascript:alert(1)</link></item>
<item><title>No date - Radar</title><link>https://news.google.com/rss/articles/CCC</link><source url="https://radar.ph">Radar</source></item>
</channel></rss>"""


def test_the_feed_is_read_newest_first_without_the_publisher_in_the_title_or_junk_links():
    items = news.parse_feed(FEED)
    assert [i.title for i in items] == ["A hacker claims payroll and biometric data on 4,534 DOTr employees",
                                        "Older: DOTr HR system exposed", "No date"]
    titles = [i.title for i in items]
    assert titles[0].startswith("A hacker claims") and "Astig.ph" not in titles[0]
    assert items[0].publisher == "Astig.ph" and items[0].published_at.year == 2025
    assert len(items) == 3                                   # the duplicate link and the javascript: link are gone
    assert all(i.url.startswith("https://") for i in items) and len({i.key for i in items}) == 3
    assert items[-1].published_at is None                    # an undated item sorts last


def test_hostile_or_broken_xml_is_an_empty_list_not_an_error():
    assert news.parse_feed(b'<!DOCTYPE x [<!ENTITY a "b">]><rss>&a;</rss>') == []      # an entity: defusedxml refuses it
    assert news.parse_feed(b"not xml at all") == [] and news.parse_feed(b"") == []


def test_a_sub_domain_is_searched_as_its_organisation_with_incident_words():
    text = news.search_text(detect("caraga.dotr.gov.ph"))
    assert text.startswith('("dotr.gov.ph" OR dotr) (breach OR hack') and "caraga" not in text
    assert news.search_text(detect("philippines MMM2026")) == "philippines mmm2026"      # a keyword is sent as typed


@pytest.mark.parametrize("value", ["10.0.0.1", "8.8.8.8", "evil@example.com", "d41d8cd98f00b204e9800998ecf8427e",
                                   "https://example.com/x", "internal.corp", "CVE-2024-3400"])
def test_only_keywords_and_public_domains_may_leave(value: str):
    assert news.eligibility(detect(value)) is not None


def test_a_keyword_and_a_public_domain_are_eligible():
    assert news.eligibility(detect("dotr databreach 2026")) is None and news.eligibility(detect("caraga.dotr.gov.ph")) is None


def test_search_asks_the_news_feed_and_reports_what_it_sent():
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=FEED)

    result = news.search(detect("caraga.dotr.gov.ph"), client=httpx.Client(transport=httpx.MockTransport(handle)))
    assert result.status == "ok" and len(result.items) == 3 and result.searched.startswith('("dotr.gov.ph" OR dotr)')
    assert seen[0].url.host == "news.google.com" and seen[0].url.params["q"] == result.searched
    assert seen[0].url.params["hl"] == "en-PH"        # the form Google redirects to; the client never follows a redirect


def test_a_refused_query_sends_nothing_and_a_failure_is_a_status():
    def boom(request: httpx.Request) -> httpx.Response:
        raise AssertionError("must not be called")

    refused = news.search(detect("10.0.0.1"), client=httpx.Client(transport=httpx.MockTransport(boom)))
    assert refused.status == "unsupported" and refused.items == []
    down = news.search(detect("dotr databreach"), client=httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(503))))
    assert down.status == "error" and "503" in down.message
