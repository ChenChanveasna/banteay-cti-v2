"""RSS 2.0 / Atom feed adapter.

One class, many feeds: a feed is a `SourceSpec` whose `config` carries its URL and two policy
switches. Each item becomes a `report` `FeedItem`; the pipeline stores it in `intel_reports` and
links it to the indicators found in its text, which is what later lets the AI summary retrieve
"reports mentioning this indicator" by an exact join.

Three things about real feeds decided the design (recorded 2026-09-20):

* **Feeds are untrusted XML.** The stdlib parser expands entities (a "billion laughs" file is a few
  KB and gigabytes in memory), so parsing goes through `defusedxml`, which refuses DTDs and entity
  expansion outright. Bytes, not text, are handed to the parser so the document's own declared
  encoding is honoured. Oversized bodies are an error, not a memory problem.
* **Descriptions are escaped HTML** (`&lt;p&gt;...`), sometimes double-escaped
  (`Notary&amp;#x27;s`). They are unescaped, stripped of tags and collapsed to text. Feeds also emit
  placeholder descriptions (`N/A`, `Data is not available now.`) that must not become a report's
  content - v1 stored them as real summaries.
* **A feed's `link` is not always the item.** RansomLook links every victim to its *group page*, so
  many different items share one URL; `intel_reports.url` is the unique key, and keying on `link`
  alone would let each victim silently overwrite the last. `unique_by_guid` keys those feeds on
  `link#guid`.

Victim data. The ransomware trackers list victims with business addresses and phone numbers in the
description. Collecting that is collecting victim data, so those feeds default to
`store_text: False`: title (group, victim organisation, sector) and link only. It is a per-feed
switch, not a global rule.
"""

from __future__ import annotations

import datetime as dt
import html
import re
from collections.abc import Iterator
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit
from xml.etree.ElementTree import Element

import httpx
from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from ..validation.contracts import FeedBatch, FeedItem
from .base import SourceSpec, archive_fields, feed_non_answer, fetch_feed_bytes
from .parsing import to_datetime

UTC = dt.UTC
MAX_ITEMS = 500
MAX_BYTES = 10_000_000
#: Full text kept for extraction. Measured max 41,000 chars (Microsoft); extraction is ~13 us/char at
#: worst, so 100,000 bounds one hostile item near 1.3 s.
MAX_BODY = 100_000
#: The lead shown in lists. The stored excerpt (first 8000 chars of the body) is the long form.
MAX_SUMMARY = 500
#: Descriptions feeds emit when they have nothing. Exact match, case-insensitive: prose that merely
#: contains "N/A" is real prose.
PLACEHOLDERS = frozenset({"", "n/a", "na", "none", "null", "-", "[ai generated] n/a", "data is not available now.",
                          "no description", "no description available", "no summary"})


def feed_spec(slug: str, name: str, url: str, *, homepage: str, description: str, grade: str,
              weight: float = 0.8, store_text: bool = True, unique_by_guid: bool = False,
              every_seconds: int = 3600, own_hosts: tuple[str, ...] = (), names_victims: bool = False) -> SourceSpec:
    """A feed as a `SourceSpec`. `config` carries everything the adapter needs, so adding a feed is
    one call to this function and one line in `RSS_FEEDS`.

    `own_hosts`: the publisher's own domains, never indicators (its homepage's domain is always one).
    `names_victims`: the feed lists ransomware VICTIMS; what it names is linked as a victim, not an IOC."""
    home = re.sub(r"^(www|blog)\.", "", (urlsplit(homepage).hostname or "").lower())
    return SourceSpec(
        slug=slug, name=name, category="rss", homepage=homepage, description=description,
        requires_api_key=False, api_key_env=None, reliability_grade=grade, weight=weight,
        rate_limit_per_min=6, rate_limit_per_day=48,   # [assumed] a courtesy limit for a polled feed
        cache_ttl_seconds=3600,
        # every_seconds: how often the scheduler collects it (pipeline/schedule.py). Hourly: a feed is
        # one request, and news/advisory feeds post a few items an hour at most.
        config={"url": url, "store_text": store_text, "unique_by_guid": unique_by_guid, "every_seconds": every_seconds,
                "own_hosts": sorted({h for h in (home, *own_hosts) if h}), "names_victims": names_victims},
    )


RANSOMWARE_LIVE = feed_spec(
    "ransomware-live", "Ransomware.live", "https://www.ransomware.live/rss.xml",
    homepage="https://www.ransomware.live", grade="C", store_text=False, names_victims=True,
    description="A public tracker of ransomware leak-site postings. Title and link only: victim contact details are not stored.")
RANSOMLOOK = feed_spec(
    "ransomlook", "RansomLook", "https://www.ransomlook.io/rss.xml",
    homepage="https://www.ransomlook.io", grade="C", store_text=False, unique_by_guid=True, names_victims=True,
    description="A public tracker of ransomware group activity. Keyed on the item guid: its links are group pages.")

#: How each tracker writes "group posted victim" in an item title (ADR 0037), measured on 1,331 titles:
#: ransomware.live `🏴‍☠️ Thegentlemen has just published a new victim : Placer AI`, RansomLook
#: `MoneyGram By the gentlemen`. RansomLook splits at the LAST " By ": the victim `Step By Step` was
#: posted by `storm`.
_TRACKER_TITLES = {
    "ransomware-live": re.compile(r"^\W*(?P<group>.+?) has just published a new victim\s*:\s*(?P<victim>.+)$", re.S),
    "ransomlook": re.compile(r"^(?P<victim>.+) By (?P<group>.+)$", re.S),
}


def tracker_title(slug: str, title: str) -> tuple[str, str] | None:
    """`(group, victim)` from a leak-site tracker's item title, as written; None for another feed or
    another shape. The group's identity is `ransomware_group_key(group)`, not this spelling."""
    pattern = _TRACKER_TITLES.get(slug)
    match = pattern.match(title.strip()) if pattern else None
    if not match or not match["group"].strip() or not match["victim"].strip():
        return None
    return match["group"].strip(), match["victim"].strip()
#: CISA blocked every Python request with 403 when first recorded (2026-09-20, TLS-fingerprint based;
#: curl got 200) and answered 200 from the same code on 2026-09-24, so the block depends on the network.
#: A 403 shows up as an `error` batch for this feed only; the other feeds are unaffected.
CISA_ADVISORIES = feed_spec(
    "cisa-advisories", "CISA Advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    homepage="https://www.cisa.gov/news-events/cybersecurity-advisories", grade="A", weight=1.0, own_hosts=("dhs.gov",),
    description="CISA alerts, ICS advisories and analysis reports, often with IOCs and CVEs in the text.")

# Vendor research blogs: first-hand analysis with indicators in the text. Grade B.
CISCO_TALOS = feed_spec(
    "cisco-talos", "Cisco Talos", "https://blog.talosintelligence.com/rss/",
    homepage="https://blog.talosintelligence.com", grade="B", weight=0.9, own_hosts=("cisco.com",),
    description="Cisco Talos threat research: campaigns, malware analysis, vulnerability write-ups.")
UNIT_42 = feed_spec(
    "unit-42", "Unit 42", "https://unit42.paloaltonetworks.com/feed/",
    homepage="https://unit42.paloaltonetworks.com", grade="B", weight=0.9, own_hosts=("paloaltonetworks.com",),
    description="Palo Alto Networks Unit 42 threat research.")
MICROSOFT_SECURITY = feed_spec(
    "microsoft-security-blog", "Microsoft Security Blog", "https://www.microsoft.com/en-us/security/blog/feed/",
    homepage="https://www.microsoft.com/en-us/security/blog", grade="B", weight=0.9,
    description="Microsoft Threat Intelligence and security research posts.")
CROWDSTRIKE = feed_spec(
    "crowdstrike-blog", "CrowdStrike Blog", "https://www.crowdstrike.com/en-us/blog/feed",
    homepage="https://www.crowdstrike.com/en-us/blog", grade="B", weight=0.9,
    description="CrowdStrike blog. The feed carries titles and links only, no summary text.")
ABUSE_CH_BLOG = feed_spec(
    "abuse-ch-blog", "abuse.ch Blog", "https://abuse.ch/rss/",
    homepage="https://abuse.ch/blog/", grade="B", weight=0.9,
    description="abuse.ch (URLhaus, MalwareBazaar, ThreatFox) announcements. Titles and links only.")

# Security news: second-hand reporting. Grade C.
BLEEPINGCOMPUTER = feed_spec(
    "bleepingcomputer", "BleepingComputer", "https://www.bleepingcomputer.com/feed/",
    homepage="https://www.bleepingcomputer.com", grade="C",
    description="Security news: breaches, ransomware, malware campaigns.")
DARK_READING = feed_spec(
    "dark-reading", "Dark Reading", "https://www.darkreading.com/rss.xml",
    homepage="https://www.darkreading.com", grade="C",
    description="Security news and analysis.")
THE_HACKER_NEWS = feed_spec(
    "the-hacker-news", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews",
    homepage="https://thehackernews.com", grade="C",
    description="Security news: vulnerabilities, malware, threat actors.")
THE_RECORD = feed_spec(
    "the-record", "The Record", "https://therecord.media/feed",   # no trailing slash: /feed/ is a 308 redirect
    homepage="https://therecord.media", grade="C", own_hosts=("recordedfuture.com",),
    description="Recorded Future News: cybersecurity journalism.")
KREBS = feed_spec(
    "krebs-on-security", "Krebs on Security", "https://krebsonsecurity.com/feed/",
    homepage="https://krebsonsecurity.com", grade="C",
    description="Investigative security journalism by Brian Krebs.")

#: The feeds registered by default. Checked reachable from Python on 2026-09-24. Left out: SecurityWeek
#: (403 bot filter, curl too) and hnrss.org (connection timed out, curl too).
RSS_FEEDS: dict[str, SourceSpec] = {s.slug: s for s in (
    RANSOMWARE_LIVE, RANSOMLOOK, CISA_ADVISORIES,
    CISCO_TALOS, UNIT_42, MICROSOFT_SECURITY, CROWDSTRIKE, ABUSE_CH_BLOG,
    BLEEPINGCOMPUTER, DARK_READING, THE_HACKER_NEWS, THE_RECORD, KREBS)}


# ------------------------------------------------------------------ text
#: Tags that end a run of text. Table cells matter: IOC tables glued `<td>passkey</td><td>passkeyhelpdesk.com`
#: into the invented domain `passkeypasskeyhelpdesk.com` (Microsoft, 2026-09-24). Inline tags (`code`, `b`)
#: stay out, or `<code>evil</code>.com` would be split.
_BLOCK = re.compile(r"</?(?:p|div|br|li|ul|ol|h[1-6]|tr|td|th|table|thead|tbody|blockquote|pre|dt|dd|dl|"
                    r"section|article|header|footer|figure|figcaption|hr)\b[^>]*>", re.I)
_SCRIPT = re.compile(r"<(script|style)\b.*?</\1\s*>", re.I | re.S)
_TAG = re.compile(r"<[^>]{0,2000}>")


#: Hyphens and dashes that are not ASCII `-`. CISA writes CVE ids with U+2011 (a non-breaking
#: hyphen), which no CVE pattern matches; folded here, for feed text only, so the ids are extractable.
_DASHES = re.compile("[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]")


def html_to_text(value: str) -> str:
    """Escaped/double-escaped HTML -> plain text. Block tags become newlines, everything else is
    dropped, entities are unescaped (twice: XML already did once, and some feeds escape twice)."""
    text = _DASHES.sub("-", html.unescape(html.unescape(value or "")))
    text = _SCRIPT.sub(" ", text)
    text = _BLOCK.sub("\n", text)
    text = _TAG.sub("", text)
    text = html.unescape(text).replace("\r", "")
    return re.sub(r"[ \t\u00a0]+", " ", re.sub(r"\n\s*\n+", "\n", text)).strip()


def is_placeholder(text: str) -> bool:
    return text.strip().lower() in PLACEHOLDERS


def lead(text: str) -> str:
    """The first `MAX_SUMMARY` chars, cut at a word boundary: what a report list shows."""
    if len(text) <= MAX_SUMMARY:
        return text
    cut = text[:MAX_SUMMARY].rsplit(None, 1)[0] if " " in text[:MAX_SUMMARY] else text[:MAX_SUMMARY]
    return cut.rstrip(" ,;:") + "…"


def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def _child(element: Element, *names: str) -> Element | None:
    wanted = set(names)
    return next((c for c in element if _local(c.tag) in wanted), None)


def _text(element: Element, *names: str) -> str:
    child = _child(element, *names)
    return "".join(child.itertext()).strip() if child is not None else ""


def _date(value: str) -> dt.datetime | None:
    value = value.strip()
    if not value:
        return None
    try:
        parsed = parsedate_to_datetime(value)          # RFC 822: "Sun, 20 Sep 2026 09:35:30 +0000"
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except (TypeError, ValueError, IndexError):
        return to_datetime(value)                      # ISO 8601 (Atom, some RSS)


def _link(entry: Element) -> str:
    """RSS puts the URL in the element's text (`<link>https://..</link>`); Atom puts it in an
    `href` attribute and may have several links, of which `rel="alternate"` is the item itself."""
    links = [c for c in entry if _local(c.tag) == "link"]
    with_href = [c for c in links if c.get("href")]
    if with_href:
        chosen = next((c for c in with_href if c.get("rel", "alternate") == "alternate"), with_href[0])
        return (chosen.get("href") or "").strip()
    return "".join(links[0].itertext()).strip() if links else ""


# ------------------------------------------------------------------ parse
def parse_feed(data: bytes, config: dict[str, Any], *, slug: str,
               limit: int | None = None) -> tuple[list[FeedItem], int, dict[str, Any]]:
    """`(items, skipped, feed_info)`. Raises on unparseable or hostile XML (the adapter turns that
    into an `error` batch); an individual bad item is skipped and counted."""
    root = SafeET.fromstring(data, forbid_dtd=True)
    kind = _local(root.tag)
    channel = _child(root, "channel") if kind == "rss" else root
    if channel is None or kind not in ("rss", "feed", "rdf"):
        raise ValueError(f"not an RSS or Atom document (root element <{kind}>)")
    entries = [c for c in (root if kind == "rdf" else channel) if _local(c.tag) in ("item", "entry")]
    publisher = _text(channel, "title")[:200]
    home = _link(channel)                      # base for relative item links
    store_text = bool(config.get("store_text", True))
    unique_by_guid = bool(config.get("unique_by_guid", False))
    items: list[FeedItem] = []
    seen_urls: set[str] = set()
    skipped = 0
    for entry in entries:
        if len(items) >= min(limit if limit is not None else MAX_ITEMS, MAX_ITEMS):
            break
        title = html_to_text(_text(entry, "title"))
        link = _link(entry)
        if link and home and not link.lower().startswith(("http://", "https://", "javascript:", "data:")):
            link = urljoin(home, link)         # `/post/1` -> the feed site's own absolute url
        guid = _text(entry, "guid", "id")
        if unique_by_guid:
            url = f"{link}#{guid}" if link and guid else ""
        else:
            url = link or (guid if guid.startswith(("http://", "https://")) else "")
        if url in seen_urls:
            # intel_reports.url is unique: a second item with the same link would overwrite the first.
            if not guid or unique_by_guid:
                skipped += 1                   # a true duplicate of an item already read
                continue
            url = f"{url}#{guid}"
        raw_text = _text(entry, "encoded") or _text(entry, "description", "summary", "content")
        text = html_to_text(raw_text)[:MAX_BODY] if store_text else ""
        if is_placeholder(text):
            text = ""
        published = _date(_text(entry, "pubdate", "published", "updated", "date"))
        try:
            items.append(FeedItem(
                source=slug, kind="report", title=title[:500] or (url[:200]), url=url[:2000],
                published_at=published, summary=lead(text), body=text,
                payload={"publisher": publisher, "guid": guid[:500],
                         "categories": [html_to_text("".join(c.itertext()))[:80] for c in entry if _local(c.tag) == "category"][:10]},
            ))
            seen_urls.add(items[-1].url)
        except ValueError:
            skipped += 1
    return items, skipped, {"publisher": publisher, "format": kind, "entries": len(entries)}


class RSSAdapter:
    """Fetch + parse for one RSS/Atom feed, described by its `SourceSpec`. Never raises."""

    def __init__(self, spec: SourceSpec, client: httpx.Client | None = None) -> None:
        self.spec = spec
        self._client = client
        self._url = str(spec.config.get("url", ""))

    def will_request(self, *, api_key: str | None = None) -> bool:
        return bool(self._url)

    def collect(self, *, limit: int | None = None, api_key: str | None = None) -> Iterator[FeedBatch]:
        spec = self.spec
        reply, failure = fetch_feed_bytes(
            spec, self._client, self._url, what=f"the {spec.name} feed", max_bytes=MAX_BYTES,
            headers={"Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5"})
        if reply is None:
            assert failure is not None
            yield failure
            return
        try:
            items, skipped, info = parse_feed(reply.body, dict(spec.config), slug=spec.slug, limit=limit)
        except DefusedXmlException as exc:
            yield feed_non_answer(spec, "error", f"{spec.name} sent XML that was refused as unsafe "
                                  f"({type(exc).__name__}); nothing was read.", url=self._url, http_status=200,
                                  latency_ms=reply.latency_ms, is_live=True)
            return
        except Exception as exc:
            yield feed_non_answer(spec, "error", f"{spec.name} answered but the feed could not be understood: "
                                  f"{type(exc).__name__}: {str(exc)[:300]}", url=self._url, http_status=200,
                                  latency_ms=reply.latency_ms, is_live=True)
            return
        yield FeedBatch(
            source=spec.slug, status="ok", items=items, total=info["entries"], url=self._url, is_live=True,
            latency_ms=reply.latency_ms, http_status=200,
            summary=(f"{len(items)} of {info['entries']} items from {info['publisher'] or spec.name} ({info['format']})"
                     + (f"; {skipped} skipped as invalid" if skipped else "") + "."),
            **archive_fields(reply.body, reply.headers.get("content-type", "")))
