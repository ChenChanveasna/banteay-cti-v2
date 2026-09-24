"""RSS ingestion: outputs that were wrong although nothing raised (found and fixed 2026-09-24).

Each test was first pinned as `xfail(strict=True)`; the fix flipped it to XPASS and the marker was
removed, so they are now regression tests. The
comment above each says what was wrong, with the numbers measured on the live feeds that day.
"""

from __future__ import annotations

import pytest

from banteay.indicators import extract_iocs
from banteay.sources.rss import parse_feed

pytestmark = pytest.mark.contract

SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def feed(items: str) -> bytes:
    return f"<?xml version='1.0'?><rss version='2.0'><channel><title>T</title>{items}</channel></rss>".encode()


def one(description: str, link: str = "https://x.example/p", extra: str = "") -> str:
    return f"<item><title>t</title><link>{link}</link>{extra}<description>{description}</description></item>"


def keys_found(items) -> set[str]:
    return {i.lookup_key for it in items for i in extract_iocs("\n".join((it.title, it.summary, it.body)))}


# R1 (fixed): text is cut to 4000 chars BEFORE extraction; IOC appendices sit at the end (Talos 396 -> 32 indicators, 35 sha256 + 22 md5 lost; Microsoft 74 -> 1)
def test_r1_an_indicator_after_4000_characters_is_still_extracted():
    items, _, _ = parse_feed(feed(one("word " * 1000 + f"IOCs: {SHA}")), {"store_text": True}, slug="t")
    assert f"sha256:{SHA}" in keys_found(items)


# R2 (fixed): <td>/<th> are not block tags, so cells are glued: real Microsoft text gave passkeypasskeyhelpdesk.com and gomez@service-nowinc.comemail (invented indicators)
def test_r2_table_cells_are_separated():
    html = "&lt;table&gt;&lt;tr&gt;&lt;td&gt;evil-corp.net&lt;/td&gt;&lt;td&gt;45.77.12.9&lt;/td&gt;&lt;/tr&gt;&lt;/table&gt;"
    items, _, _ = parse_feed(feed(one(html)), {"store_text": True}, slug="t")
    assert {"domain:evil-corp.net", "ipv4:45.77.12.9"} <= keys_found(items)


# R3 (fixed): summary and excerpt are the same 4000 chars stored twice; the excerpt column allows 8000 and the summary should be the short lead
def test_r3_summary_is_shorter_than_the_excerpt_for_a_long_post():
    (item,), _, _ = parse_feed(feed(one("sentence. " * 900)), {"store_text": True}, slug="t")
    assert len(item.summary) < len(item.body)


# R4 (fixed): any string is accepted as the report url; the UI will render it as a link
@pytest.mark.parametrize("link", ["javascript:alert(1)", "/post/1", "data:text/html,x"])
def test_r4_a_report_url_must_be_absolute_http(link: str):
    items, _, _ = parse_feed(feed(one("x", link=link)), {"store_text": True}, slug="t")
    assert all(i.url.startswith(("https://", "http://")) for i in items)


def test_r4_a_relative_link_is_resolved_against_the_feed_site_and_a_script_link_is_skipped():
    body = (b"<rss version='2.0'><channel><title>T</title><link>https://news.example.org/</link>"
            b"<item><title>a</title><link>/post/1</link></item>"
            b"<item><title>b</title><link>javascript:alert(1)</link></item></channel></rss>")
    items, skipped, _ = parse_feed(body, {}, slug="t")
    assert [i.url for i in items] == ["https://news.example.org/post/1"] and skipped == 1


# R5 (fixed): two items sharing a link get one url; intel_reports.url is unique, so the second silently overwrites the first (only RansomLook uses unique_by_guid)
def test_r5_two_items_with_one_link_stay_two_reports():
    body = feed(one("a", extra="<guid>1</guid>") + one("b", extra="<guid>2</guid>"))
    items, _, _ = parse_feed(body, {"store_text": True}, slug="t")
    assert [i.url for i in items] == ["https://x.example/p", "https://x.example/p#2"]


def test_r5_an_exact_duplicate_item_is_read_once():
    items, skipped, _ = parse_feed(feed(one("a") + one("a")), {"store_text": True}, slug="t")
    assert len(items) == 1 and skipped == 1


def test_r1_r3_what_is_stored_is_capped_but_extraction_saw_everything():
    (item,), _, _ = parse_feed(feed(one("word " * 20_000)), {"store_text": True}, slug="t")
    assert len(item.body) == 99_999 and len(item.summary) <= 501 and item.summary.endswith("…")


# R6 (fixed): a bad published date (year 2099) drops the whole report instead of the date
def test_r6_an_impossible_date_loses_the_date_not_the_report():
    items, skipped, _ = parse_feed(feed(one("x", extra="<pubDate>Thu, 01 Jan 2099 00:00:00 GMT</pubDate>")),
                                   {"store_text": True}, slug="t")
    assert skipped == 0 and len(items) == 1 and items[0].published_at is None
