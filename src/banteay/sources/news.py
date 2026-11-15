"""News search: headlines that mention a name or a domain, from Google News' public RSS (ADR 0052).

Why this exists: a reputation source answers "is this host bad?"; it does not say that the organisation behind
it was breached last week. The feeds Banteay collects are English security press and miss most national
news. A search of the news fills that gap, the way an analyst would do it by hand.

What it is and is not:

* **Not a source adapter** (like the dark-web search, ADR 0045): a headline says a publisher reported
  something, not that it is true or about this indicator. It is never in `default_adapters()`, never scored,
  never written to the graph or `source_observations`, never in STIX export or the case-file summary. Only
  `POST /news/search` asks it, and what it returns is held in memory for a short time (`pipeline/news.py`).
* **Free, no key.** The query goes to news.google.com, so the admin switch (the `news` row in `sources`)
  decides whether it exists, and what may be asked follows ADR 0004: keywords and public domains only; an IP
  address, hash, URL, e-mail, internal name or private address is refused before any request.
* **It searches for the organisation, not the host.** `caraga.dotr.gov.ph` is searched as
  `("dotr.gov.ph" OR dotr) (breach OR hack OR leak OR ...)`: stories name the department, not one of its
  hosts. The text actually sent is returned (`searched`) and shown to the analyst.
* **Untrusted XML and text.** Parsed with `defusedxml`; a headline is attacker-influenced text like any
  report title and is only ever shown or given to the model as data. Pure parser, tested offline.

Never raises: a failure is a status, like an adapter's non-answer.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import re
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any
from xml.etree.ElementTree import Element

import httpx
from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from ..indicators import (
    Indicator,
    IocType,
    organisation_label,
    parent_domain,
    registrable_domain,
)
from .base import Observation, SourceSpec, fetch_bytes

UTC = dt.UTC
SLUG = "news"
URL = "https://news.google.com/rss/search"
MAX_ITEMS = 15
MAX_BYTES = 2_000_000
MIN_QUERY_CHARS = 3
MAX_QUERY_CHARS = 200
#: What turns "who is dotr" into "was dotr in the news for a security incident".
INCIDENT_TERMS = '(breach OR hack OR hacked OR leak OR "data leak" OR ransomware OR cyberattack OR "cyber attack")'

SPEC = SourceSpec(
    slug=SLUG,
    name="News search (Google News)",
    category="news",
    homepage="https://news.google.com",
    description=("Headlines, publishers and dates that mention a name or a domain (for a domain, its organisation "
                 "and a security-incident wording), from Google News' public RSS. Unverified, never scored, "
                 "never written to the graph. Keywords and public domains only. Switch off in Admin -> Sources."),
    requires_api_key=False,
    api_key_env=None,
    reliability_grade="F",      # a headline says a publisher reported something, not that it is true or about this
    weight=0.0,                 # never in the aggregate
    rate_limit_per_min=10,
    rate_limit_per_day=None,
    cache_ttl_seconds=1_800,
    enabled_by_default=True,    # free, no key, and gated by eligibility; an admin can switch it off
)


@dataclass(frozen=True, slots=True)
class NewsItem:
    key: str                    # stable id of the link: what a citation points at, whatever order the list is in
    title: str
    publisher: str
    published_at: dt.datetime | None
    url: str


@dataclass(slots=True)
class NewsResult:
    """`status`: ok | unsupported | error."""

    status: str
    message: str = ""
    searched: str = ""          # the exact text sent to the news search
    items: list[NewsItem] = field(default_factory=list)


def eligibility(indicator: Indicator) -> str | None:
    """Why this must not be searched in the news, or None if it may (checked before any request)."""
    if indicator.type not in (IocType.DOMAIN, IocType.KEYWORD):
        return f"The news search covers keywords and domains, not {indicator.type.value} indicators."
    if indicator.outbound_block_reason is not None:
        return (f"Not sent to a news search: {indicator.outbound_block_reason}. "
                "Internal and non-public values never leave the building (ADR 0004).")
    text = indicator.value.strip()
    if len(text) < MIN_QUERY_CHARS:
        return f"A news query needs at least {MIN_QUERY_CHARS} characters."
    if len(text) > MAX_QUERY_CHARS:
        return f"A news query can be at most {MAX_QUERY_CHARS} characters."
    return None


def search_text(indicator: Indicator) -> str:
    """What is sent. A domain becomes its organisation plus incident wording; a keyword is sent as typed."""
    if indicator.type is IocType.DOMAIN:
        registrable = parent_domain(indicator.value) or registrable_domain(indicator.value) or indicator.value
        label = organisation_label(registrable)
        names = f'"{registrable}"' if label == registrable else f'("{registrable}" OR {label})'
        return f"{names} {INCIDENT_TERMS}"
    return re.sub(r"\s+", " ", indicator.value).strip()


_TAGS = re.compile(r"<[^>]+>")


def _text(element: Element, name: str) -> str:
    node = element.find(name)
    return html.unescape(_TAGS.sub(" ", node.text or "")).strip() if node is not None else ""


def parse_feed(data: bytes) -> list[NewsItem]:
    """The items of a Google News RSS document, newest first, at most `MAX_ITEMS`. Raises nothing for bad input:
    an unreadable document is an empty list. Google writes the title as `Headline - Publisher` and also gives
    the publisher in `<source>`; the publisher is cut off the title when it ends it."""
    try:
        root = SafeET.fromstring(data)
    except (SafeET.ParseError, DefusedXmlException, ValueError):
        return []
    items: dict[str, NewsItem] = {}
    for node in root.iter("item"):
        url = _text(node, "link")
        title = " ".join(_text(node, "title").split())
        if not title or not url.startswith(("https://", "http://")):
            continue
        publisher = _text(node, "source")
        if publisher and title.endswith(f" - {publisher}"):
            title = title[: -len(publisher) - 3].rstrip()
        when: dt.datetime | None = None
        if raw := _text(node, "pubDate"):
            try:
                when = parsedate_to_datetime(raw)
                when = when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)
            except (TypeError, ValueError):
                when = None
        key = hashlib.sha1(url.encode()).hexdigest()[:10]
        items.setdefault(key, NewsItem(key, title[:300], publisher[:80], when, url))
    ordered = sorted(items.values(), key=lambda i: i.published_at or dt.datetime.min.replace(tzinfo=UTC), reverse=True)
    return ordered[:MAX_ITEMS]


def search(indicator: Indicator, *, client: httpx.Client | None = None, language: str = "en", region: str = "PH") -> NewsResult:
    """Ask the news search about `indicator`; never raises. `region` only steers which national outlets rank. The locale is
    sent in the form Google redirects to (`hl=en-PH`): the shared HTTP client does not follow redirects, on purpose."""
    if (why := eligibility(indicator)) is not None:
        return NewsResult("unsupported", why)
    text = search_text(indicator)
    got: Any = fetch_bytes(SPEC, client, URL, max_bytes=MAX_BYTES,
                           params={"q": text, "hl": f"{language}-{region}", "gl": region, "ceid": f"{region}:{language}"})
    if isinstance(got, Observation):
        return NewsResult("error", got.summary, searched=text)
    if got.status != 200:
        return NewsResult("error", f"The news search answered HTTP {got.status}.", searched=text)
    return NewsResult("ok", searched=text, items=parse_feed(got.body))
