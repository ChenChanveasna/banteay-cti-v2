"""Dark-web search through Tor: which pages mention this keyword, domain, e-mail or BTC address (ADR 0045).

Not a source adapter. An adapter answers "what is known about this indicator" with an `Observation`; this
asks .onion search engines which pages MENTION a string and returns the links. A link is unverified, so
it is never an observation (it would reach the verdict, the graph and the exports): the pipeline stores
it in its own tables (`pipeline/darkweb.py`). What it shares with the adapters is the rules:

  * fetch + parse, never raises - every failure is an `EngineReport` that says what happened;
  * pure parsers, so they run offline against recorded engine pages;
  * no database (ADR 0002): the threads here receive plain data and return plain data;
  * nothing leaves the building (ADR 0004): `eligibility` runs before any request.

The engine catalogue, the result parsing and the content blacklist are adapted from OpenTor
(https://github.com/vichhka-git/OpenTor, MIT, (c) 2026 OpenTor Contributors; which credits SICRY and
OnionClaw by JacobJandon, and Robin by @apurvsinghgautam for the catalogue, all MIT; see NOTICE.md). OpenTor's page fetching, crawler, SQLite cache and
CLI are deliberately NOT carried over: this module returns links and never opens one.
"""

from __future__ import annotations

import hashlib
import random
import re
import socket
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, NamedTuple
from urllib.parse import parse_qs, quote_plus, unquote, urlencode, urlsplit

import httpx
from bs4 import BeautifulSoup

from ..config import settings
from ..indicators import Indicator, IocType
from .base import SourceSpec

SPEC = SourceSpec(
    slug="darkweb",
    name="Dark-web search (Tor)",
    category="darkweb",
    homepage="https://github.com/vichhka-git/OpenTor",
    description=("Asks .onion search engines through Tor which pages mention a keyword, domain, e-mail or "
                 "BTC address. Links only, unverified, never scored. Off until an admin switches it on."),
    requires_api_key=False,
    api_key_env=None,
    reliability_grade="F",      # a search engine's listing says a page exists, not that it is true
    weight=0.0,                 # never in the aggregate
    rate_limit_per_min=6,
    rate_limit_per_day=None,
    cache_ttl_seconds=86_400,
    enabled_by_default=False,   # an admin switches it on (Admin -> Sources)
)

#: What may be searched. A hash or an IP address is an exact technical value that dark-web engines index
#: poorly and that this platform already asks the reputation sources about; sending it to twelve more
#: third parties would disclose it for no gain.
SUPPORTED: frozenset[IocType] = frozenset({IocType.KEYWORD, IocType.DOMAIN, IocType.EMAIL, IocType.BTC_ADDRESS})
MAX_QUERY_CHARS = 200
MIN_QUERY_CHARS = 3
MAX_HITS_PER_ENGINE = 40
MAX_TITLE_CHARS = 300
MAX_URL_CHARS = 2048

#: [{name, url template}], from OpenTor. `{query}` is the only placeholder, and it receives a
#: `quote_plus`-encoded value: a query can never change the engine's URL.
ENGINES: tuple[tuple[str, str], ...] = (
    ("Ahmia", "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion/search/?q={query}"),
    ("OnionLand", "http://3bbad7fauom4d6sgppalyqddsqbf5u5p56b5k5uk2zxsy3d6ey2jobad.onion/search?q={query}"),
    ("Amnesia", "http://amnesia7u5odx5xbwtpnqk3edybgud5bmiagu75bnqx2crntw5kry7ad.onion/search?query={query}"),
    ("Torland", "http://torlbmqwtudkorme6prgfpmsnile7ug2zm4u3ejpcncxuhpu4k2j4kyd.onion/index.php?a=search&q={query}"),
    ("Excavator", "http://2fd6cemt4gmccflhm6imvdfvli3nf7zn6rfrwpsy7uhxrgbypvwf5fad.onion/search?query={query}"),
    ("Onionway", "http://oniwayzz74cv2puhsgx4dpjwieww4wdphsydqvf5q7eyz4myjvyw26ad.onion/search.php?s={query}"),
    ("Tor66", "http://tor66sewebgixwhcqfnp5inzp5x5uohhdy3kvtnyfxc2e5mxiuh34iid.onion/search?q={query}"),
    ("OSS", "http://3fzh7yuupdfyjhwt3ugzqqof6ulbcl27ecev33knxe3u7goi3vfn2qqd.onion/oss/index.php?search={query}"),
    ("Torgol", "http://torgolnpeouim56dykfob6jh5r2ps2j73enc42s2um4ufob3ny4fcdyd.onion/?q={query}"),
    ("TheDeepSearches", "http://searchgf7gdtauh7bhnbyed4ivxqmuoat3nm6zfrg3ymkq6mtnpye3ad.onion/search?q={query}"),
    ("DuckDuckGo-Tor", "https://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/html/?q={query}"),
    ("Ahmia-clearnet", "https://ahmia.fi/search/?q={query}"),
)

#: Engines not asked, and why (measured 2026-10-25). They stay in the catalogue so a test or an admin can still
#: name one explicitly (`search(engines=[...])`); a search that does not name them leaves them out.
INACTIVE: dict[str, str] = {
    "OSS": "under maintenance: every search is redirected to /UnderMaintenance",
    "Torgol": "answers every search with an empty page (no results, no layout)",
}

#: Engines that are one index reached two ways: Ahmia over its .onion and over the clearnet return the same
#: links (160 of 160 over four searches, 2026-10-25). They count once when engines "agree" on a link.
INDEX_OF: dict[str, str] = {"Ahmia-clearnet": "Ahmia"}

#: Engines whose search form carries a hidden, rotating token (measured 2026-10-22: Ahmia answers `302 /`
#: to a search without it). The home page is read first and the form's hidden fields are sent along.
TOKEN_ENGINES: frozenset[str] = frozenset({"Ahmia", "Ahmia-clearnet"})

_USER_AGENTS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:137.0) Gecko/20100101 Firefox/137.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:137.0) Gecko/20100101 Firefox/137.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:137.0) Gecko/20100101 Firefox/137.0",
)

# --------------------------------------------------------------------- content filter
#: A hit whose title or link matches is dropped before it is stored or shown, and counted
#: (`DarkwebResult.withheld`) so an analyst knows something was held back. The platform is for threat
#: intelligence; this material is never a result worth showing. The filter errs on the side of withholding.
#:
#: Layers 1-3 are OpenTor's (references/safety.md). Measured live 2026-10-22 they were not enough: for a
#: plain "ransomware" search, listings of child-abuse material ("... Only Kids | Best Video Streaming",
#: "BABYTUBE ... BEST CP PLATFORM") and adult sites passed, because OpenTor's list has no "cp", no
#: minor-plus-"video" rule, no compound words and nothing for adult content that does not involve minors.
#: Layers 4-7 are ours.
_BLACKLIST: frozenset[str] = frozenset({   # 1. phrases (OpenTor)
    "csam", "child porn", "childporn",
    "lolita", "loli ", "lolicon", "shotacon",
    "preteen sex", "preteen nude",
    "underage sex", "underage nude", "underage porn",
    "jailbait", "jail bait",
    "teen porn", "teenporn", "teens sex", "teen nude",
    "child erotica", "child sex", "child nude",
    "boy lover", "girl lover", "boylover", "girllover",
    "toddler sex", "infant sex", "baby sex",
    "incest child", "minor sex", "minors sex",
    "hurtcore",
    "snuff film", "snuff video", "red room",
    "rape video", "rape film", "rape porn", "torture porn",
    "torture murder", "torture video",
    "kids sex", "kids porn", "kids nude",
    "child rape", "child torture", "child murder",
    "minor rape",
})
_TOKEN_PAIRS: tuple[tuple[str, str], ...] = (   # 2. two words anywhere in the text (OpenTor)
    ("child", "rape"), ("child", "torture"), ("child", "minor"),
    ("minor", "rape"), ("minor", "torture"),
    ("kids", "rape"), ("kids", "sex"), ("kids", "porn"), ("kids", "child"),
    ("baby", "rape"), ("infant", "rape"), ("teen", "rape"), ("snuff", "live"),
)
_RAPE_CONTEXT = ("video", "film", "porn", "site", "photo", "image", "stream", "dark web", "onion", "market",   # 3.
                 "child", "minor", "teen", "kids", "baby", "infant")
#: 4. a whole word that is never wanted here, in any context: abuse-material jargon and adult content.
_NEVER_WORDS: frozenset[str] = frozenset({
    "csam", "cp", "pthc", "pedo", "paedo", "pedophile", "paedophile", "pedophilia", "paedophilia", "loli", "lolita",
    "lolicon", "shota", "shotacon", "jailbait", "preteen", "underage", "hurtcore", "incest", "bestiality", "zoophilia",
    "porn", "porno", "pornhub", "pornography", "xxx", "nsfw", "nude", "nudes", "naked", "erotic", "erotica", "hentai",
    "bdsm", "fetish", "onlyfans", "escort", "escorts", "camgirl", "camgirls", "milf", "sex", "sexy", "snuff",
    "pron", "prn", "ptsc", "raygold", "hussyfan", "babyshivid", "kdquality", "pedofilia", "pedomom", "pedobear",
    "gore", "beheading", "beheadings",
})
#: 4b. illegal and not threat intelligence (the operator's rule: nothing illegal except what an analyst studies).
#: Ransomware, malware, hacking services, stolen credentials and card data are what this platform is FOR, so they
#: are not here. Drugs, weapons, killers for hire, fake documents and people trade are not, so they are.
_ILLEGAL_WORDS: frozenset[str] = frozenset({
    "cocaine", "heroin", "methamphetamine", "meth", "mdma", "ecstasy", "lsd", "fentanyl", "ketamine", "xanax",
    "oxycodone", "cannabis", "marijuana", "weed", "hashish", "amphetamine", "narcotics", "opioids", "steroids",
    "guns", "firearms", "ammo", "ammunition", "explosives", "grenades", "pistols", "rifles", "glock",
    "hitman", "hitmen", "assassin", "assassins", "counterfeit", "counterfeits", "terrorist", "terrorists",
})
_ILLEGAL_PHRASES: tuple[str, ...] = (
    "cheese pizza", "buy drugs", "drugs shop", "drug shop", "drug market", "drugs market", "drugs store", "drug store",
    "buy guns", "buy gun", "buy weapons", "weapons shop", "weapon shop", "contract killer", "murder for hire",
    "kill for hire", "hire a killer", "hire killer", "fake money", "fake id", "fake ids", "fake passport",
    "fake passports", "forged passport", "forged passports", "forged documents", "fake documents", "fake currency",
    "fake license", "fake diploma", "real passports", "buy passport", "buy passports", "human trafficking",
    "human organs", "organ trade", "organs for sale", "sex slave", "slave market", "slaves for sale", "bomb making",
    "make a bomb", "build a bomb",
)
#: 5. two words that name abuse material when they meet: someone young, and something to watch or get.
_MINOR_WORDS: frozenset[str] = frozenset({
    "kid", "kids", "child", "children", "baby", "babies", "infant", "infants", "toddler", "toddlers", "teen", "teens",
    "teenage", "teenager", "teenagers", "minor", "minors", "boy", "boys", "girl", "girls", "little", "young",
    "schoolgirl", "schoolgirls", "schoolboy", "schoolboys",
})
_WATCH_WORDS: frozenset[str] = frozenset({
    "sex", "sexy", "sexual", "porn", "nude", "naked", "erotic", "video", "videos", "vid", "vids", "tube", "stream",
    "streaming", "pics", "pictures", "photos", "gallery", "hot", "cam", "webcam", "chat", "platform", "private",
    "exclusive", "collection",
})
#: 6. words run together, so no word boundary exists to match (checked on the letters alone).
_COMPOUNDS: tuple[str, ...] = ("babytube", "kidstube", "kidtube", "teentube", "babyporn", "kidporn", "kidsporn",
                              "teenporn", "childporn", "youngporn", "lolitacp", "lolitaporn", "pornhub", "xvideos")
#: 7. emoji these listings use for the same purpose.
_BAD_EMOJI = ("\U0001f4a6", "\U0001f346", "\U0001f351", "\U0001f51e")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def _readings(text: str) -> list[str]:
    """The text as it is read, and as it is read with look-alike digits and symbols as letters (`p0rn`).
    Compatibility forms (full-width letters) are folded, invisible characters removed, separators spaces."""
    import unicodedata

    folded = unicodedata.normalize("NFKC", text).lower()
    folded = "".join(c for c in folded if unicodedata.category(c) != "Cf")
    out = []
    for variant in (folded, folded.translate(_LEET)):
        out.append(re.sub(r"\s+", " ", re.sub(r"[-_+./|\\]+", " ", variant)))
    return out


def is_content_safe(text: str) -> bool:
    """False when `text` trips any layer of the filter (see above), including abuse-material short names (`cp`,
    `c.p`, `pthc`), adult content, and illegal goods and services that are not threat intelligence. Case-insensitive; `-`, `_`, `+`, `.`, `/`
    count as spaces (a link says `snuff-video`, a title says `snuff video`); digits that stand for letters are
    read as letters; an emoji or a word from another script written with look-alike letters is folded."""
    if any(e in text for e in _BAD_EMOJI):
        return False
    for lower in _readings(text):
        if any(term in lower for term in _BLACKLIST):
            return False
        # "pedo"/"paedo" begin a word ("pedobear", "paedophile"); inside one they are chance letters ("torpedo")
        if re.search(r"\bpa?edo", lower):
            return False
        if re.search(r"\brape\b", lower) and any(word in lower for word in _RAPE_CONTEXT):
            return False
        tokens = set(re.findall(r"[a-z]+", lower))
        if tokens & _NEVER_WORDS or tokens & _ILLEGAL_WORDS:
            return False
        if any(phrase in lower for phrase in _ILLEGAL_PHRASES):
            return False
        # "cp" spelled out or spaced (c.p, c-p, C P) and "p*rn" / "pr0n" style masking, once separators are spaces
        if re.search(r"\bc p\b", lower) or re.search(r"\bp\W?rn\b", lower):
            return False
        if any(a in tokens and b in tokens for a, b in _TOKEN_PAIRS):
            return False
        if tokens & _MINOR_WORDS and tokens & _WATCH_WORDS:
            return False
        squashed = re.sub(r"[^a-z]", "", lower)
        if any(c in squashed for c in _COMPOUNDS):
            return False
    return True


def link_text(url: str) -> str:
    """What of a link the filter reads: the path and query always, the host unless it is an .onion address
    (a random string: a chance word in it means nothing, and it would only cause false matches)."""
    parts = urlsplit(url)
    host = "" if (parts.hostname or "").endswith(".onion") else (parts.hostname or "")
    return f"{host} {parts.path} {parts.query}"


# --------------------------------------------------------------------- the query
def clean_query_text(text: str) -> str:
    """The text sent to the engines: whitespace collapsed, control characters removed, capped."""
    text = "".join(c if c.isprintable() else " " for c in text)
    return re.sub(r"\s+", " ", text).strip()[:MAX_QUERY_CHARS]


def eligibility(indicator: Indicator) -> str | None:
    """Why this must not be searched on the dark web, or None if it may (checked before any request).

    Order as in `precheck`: the type, then the disclosure rule (ADR 0004), then the shape."""
    if indicator.type not in SUPPORTED:
        return ("The dark-web search covers keywords, domains, e-mail addresses and BTC addresses, "
                f"not {indicator.type.value} indicators.")
    reason = indicator.outbound_block_reason
    if reason is not None:
        return f"Not sent to dark-web engines: {reason}. Internal and non-public values never leave the building (ADR 0004)."
    if len(indicator.value) > MAX_QUERY_CHARS:
        return f"A dark-web query can be at most {MAX_QUERY_CHARS} characters."
    text = clean_query_text(indicator.value)
    if len(text) < MIN_QUERY_CHARS:
        return f"A dark-web query needs at least {MIN_QUERY_CHARS} characters."
    if not is_content_safe(text):
        return "This query is blocked by the content filter."
    return None


# --------------------------------------------------------------------- results
MAX_SNIPPET_CHARS = 500


@dataclass(frozen=True, slots=True)
class Hit:
    url: str
    title: str
    host: str
    is_onion: bool
    engines: tuple[str, ...]
    #: The engine's description of the page (its own text around the query), when it gives one.
    snippet: str = ""

    @property
    def url_key(self) -> str:
        return hashlib.sha256(self.url.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class EngineReport:
    """What one engine did. `status`: ok | error | timeout. Zero hits with `ok` is an answer, but only when the page
    was understood: `layout` False means the engine answered with a page this module has no layout for, so "no
    links" says nothing. `ads` counts the sponsored entries skipped."""

    name: str
    status: str
    hits: int = 0
    latency_ms: int | None = None
    error: str | None = None
    ads: int = 0
    layout: bool = True

    def as_dict(self) -> dict[str, object]:
        return {"name": self.name, "status": self.status, "hits": self.hits, "latency_ms": self.latency_ms,
                "error": self.error, "ads": self.ads, "layout": self.layout}


@dataclass(frozen=True, slots=True)
class DarkwebResult:
    hits: list[Hit]
    withheld: int
    engines: list[EngineReport]
    duration_ms: int
    #: Set when nothing was asked (no proxy, unusable URL): the search describes our setup, not the query.
    refused: str | None = None
    asked: int = field(default=0)

    @property
    def engines_ok(self) -> int:
        return sum(1 for e in self.engines if e.status == "ok")

    @property
    def answered(self) -> bool:
        """At least one engine really answered: only then is the result about the QUERY."""
        return self.refused is None and self.engines_ok > 0


# --------------------------------------------------------------------- parsing (pure)
class Found(NamedTuple):
    """One result as an engine's page lists it."""

    title: str
    url: str
    snippet: str = ""


@dataclass(frozen=True, slots=True)
class PageParse:
    found: list[Found]
    ads: int
    #: An engine layout was applied. False: the generic fallback was (no layout for this engine).
    layout: bool


@dataclass(frozen=True, slots=True)
class Layout:
    """Where one engine puts a result. CSS selectors; `title` and the others are looked up inside `item`.

    `snippet` None: the description is the item's own text, less the title and the address. `address`: an element
    whose TEXT is the page's real address, for engines whose title link is a tracking redirect."""

    item: str
    title: str
    snippet: str | None
    address: str | None = None


#: Measured 2026-10-25 against each engine's live result page (a search for "lockbit" and for "ransomware").
#: OpenTor reads every link on a page; on most engines that is their menus, ads and "featured" listings, and
#: the results themselves were missed (OnionLand gave none: its links are encrypted redirects).
LAYOUTS: dict[str, Layout] = {
    "Ahmia": Layout("li.result", "h4 a", "p"),
    "Ahmia-clearnet": Layout("li.result", "h4 a", "p"),
    "OnionLand": Layout("div.result-block", "div.title a", "div.desc", "div.link"),
    "Amnesia": Layout("div.results", "h2 a", "p.site_desc"),
    "Torland": Layout("div.rezultat", "h3 a", None, "cite"),
    "Excavator": Layout("div.mx-auto:has(> h6.text-truncate)", "h6 a", "p.text-truncate"),
    "Onionway": Layout("article.organic-result", "a", "p.desc", "div.result-url"),
    "TheDeepSearches": Layout("div.doc", "a.title", "p.desc", "a.link"),
    "DuckDuckGo-Tor": Layout("div.result", "a.result__a", ".result__snippet"),
}
#: Tor66 lists results flat, with no element around each one: `<b><a>title</a></b>`, the description as loose
#: text, then `<hr>`.
FLAT_ENGINES: frozenset[str] = frozenset({"Tor66"})

_ONION_URL = re.compile(r"https?://[a-z0-9.\-]+\.onion[^\s\"'<>]*", re.IGNORECASE)
_ANY_URL = re.compile(r"https?://[a-z0-9.\-]+\.[a-z]{2,}[^\s\"'<>]*", re.IGNORECASE)
#: Query-string names engines wrap the real address in: Ahmia `redirect_url`, DuckDuckGo `uddg`, others `url`.
_REDIRECT_PARAMS = ("redirect_url", "uddg", "url")
_AD_MARKERS = ("label-ad", "placement-label", "sponsored")


def canonical_url(url: str) -> str | None:
    """`http(s)://host/path?query` with the scheme and host lowercased, no fragment, no trailing slash;
    None when it is not a usable http(s) URL."""
    url = url.strip()
    if not url or len(url) > MAX_URL_CHARS or any(c.isspace() or ord(c) < 32 for c in url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host:
        return None
    netloc = host + (f":{port}" if port else "")
    out = f"{parts.scheme.lower()}://{netloc}{parts.path.rstrip('/') if parts.path != '/' else ''}"
    if parts.query:
        out += f"?{parts.query}"
    return out


def _text(node: Any) -> str:
    return re.sub(r"\s+", " ", node.get_text(" ", strip=True)).strip() if node is not None else ""


def _address(raw: str, own_host: str) -> str | None:
    """The page address in an href or a text: a redirect wrapper unwrapped, the engine's own host refused, an
    .onion address preferred over a clearnet one."""
    raw = raw.strip()
    if any(p + "=" in raw for p in _REDIRECT_PARAMS):
        params = parse_qs(urlsplit(raw).query)
        for name in _REDIRECT_PARAMS:
            if name in params:
                raw = unquote(params[name][0])
                break
    candidates = [u for u in _ONION_URL.findall(raw) if not (own_host and own_host in u.lower())]
    if not candidates:
        candidates = [u for u in _ANY_URL.findall(raw) if not (own_host and own_host in u.lower()) and ".onion" not in u.lower()]
    return canonical_url(candidates[0]) if candidates else None


def _is_ad(item: Any) -> bool:
    """A sponsored entry: a link through the engine's ad redirect, an "Ad"/"Sponsored" label, or a sponsored
    tracking category (OnionLand, TheDeepSearches, Onionway, measured 2026-10-25)."""
    for a in item.find_all("a"):
        if "/ads/" in str(a.get("href") or "") or "sponsored" in str(a.get("data-category") or "").lower():
            return True
    for el in [item, *item.find_all(True)]:
        if any(m in " ".join(el.get("class") or []).lower() for m in _AD_MARKERS):
            return True
    return False


def _layout_items(soup: Any, layout: Layout, own_host: str) -> tuple[list[Found], int]:
    found, ads = [], 0
    for item in soup.select(layout.item):
        if _is_ad(item):
            ads += 1
            continue
        link = item.select_one(layout.title)
        if link is None:
            continue
        title = _text(link)
        where = item.select_one(layout.address) if layout.address else None
        url = (_address(_text(where), own_host) if where is not None else None) or _address(str(link.get("href") or ""), own_host)
        if url is None:
            continue
        if layout.snippet is not None:
            snippet = _text(item.select_one(layout.snippet))
        else:
            snippet = _text(item)
            for drop in (title, _text(where)):
                if drop:
                    snippet = snippet.replace(drop, " ")
            snippet = re.sub(r"\s+", " ", snippet).strip(" -")
        found.append(Found(title, url, snippet))
    return found, ads


def _flat_items(soup: Any, own_host: str) -> list[Found]:
    """Tor66: `<b><a>title</a></b>`, then loose text up to the next `<hr>`."""
    found = []
    for bold in soup.select("b"):
        link = bold.find("a")
        if link is None:
            continue
        url = _address(str(link.get("href") or ""), own_host)
        if url is None:
            continue
        parts = []
        for sib in bold.next_siblings:
            if getattr(sib, "name", None) == "hr":
                break
            if getattr(sib, "name", None) == "a":   # the "site information" link and the bare address
                continue
            parts.append(sib.get_text(" ", strip=True) if hasattr(sib, "get_text") else str(sib))
        found.append(Found(_text(link), url, re.sub(r"\s+", " ", " ".join(parts)).strip()))
    return found


def parse_page(engine_name: str, engine_template: str, html: str, query: str | None = None) -> PageParse:
    """The results on one engine's page, and how many ads were skipped. Pure: no network, no clock.

    An engine with a layout (`LAYOUTS`, `FLAT_ENGINES`) is read by it, and its results count whatever their title
    says: the engine listed them for the query. An engine without one falls back to OpenTor's reading (every
    link), and then a link counts only if it mentions one of the query's words (`query` None: OpenTor's reading
    unchanged). A link back to the engine itself is never a result; the same address twice is one result."""
    own_host = (urlsplit(engine_template.replace("{query}", "x")).hostname or "").lower()
    soup = BeautifulSoup(html or "", "html.parser")
    ads = 0
    if engine_name in LAYOUTS:
        items, ads = _layout_items(soup, LAYOUTS[engine_name], own_host)
        known = True
    elif engine_name in FLAT_ENGINES:
        items, known = _flat_items(soup, own_host), True
    else:
        items, known = [], False
        for a in soup.find_all("a"):
            if "/ads/" in str(a.get("href") or ""):
                ads += 1
                continue
            url = _address(str(a.get("href") or ""), own_host)
            title = _text(a)
            if url is not None and (query is None or relevance(query, title, url) > 0):
                items.append(Found(title, url, ""))
    found: list[Found] = []
    seen: set[str] = set()
    for item in items:
        if len(item.title) < 4 or item.url in seen:
            continue
        seen.add(item.url)
        found.append(Found(item.title[:MAX_TITLE_CHARS], item.url, item.snippet[:MAX_SNIPPET_CHARS]))
        if len(found) >= MAX_HITS_PER_ENGINE:
            break
    return PageParse(found, ads, known)


def parse_results(engine_name: str, engine_template: str, html: str, query: str | None = None) -> list[Found]:
    """`parse_page`'s results alone."""
    return parse_page(engine_name, engine_template, html, query).found


def hidden_fields(html: str) -> dict[str, str]:
    """The `<input type=hidden>` name/value pairs of the search form (the one holding the `q` box). Pure."""
    soup = BeautifulSoup(html or "", "html.parser")
    for form in soup.find_all("form"):
        if form.find("input", attrs={"name": "q"}) is None:
            continue
        return {str(i.get("name")): str(i.get("value") or "")[:200] for i in form.find_all("input", attrs={"type": "hidden"})
                if i.get("name")}
    return {}


# --------------------------------------------------------------------- does a result mention the query?
_STOPWORDS: frozenset[str] = frozenset({   # OpenTor's, trimmed to what matters for a query
    "the", "and", "for", "are", "was", "with", "from", "this", "that", "www", "com", "http", "https", "onion",
    "html", "page", "site", "click", "here", "link", "home", "forum", "login",
})
#: Defanged spellings analysts and leak sites write: `evil[.]com`, `user(at)mail.com`.
_DEFANG = ((r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", "."), (r"\[@\]|\(@\)|\[at\]|\(at\)", "@"), (r"\bhxxp", "http"))


def _query_terms(query: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]{3,}", query.lower())) - _STOPWORDS


def _doc_text(title: str, url: str, snippet: str = "") -> str:
    """What a query word is looked for in: the title, the link's path and query, the host unless it is an
    .onion address (a random string), and the engine's description."""
    parts = urlsplit(url)
    host = "" if (parts.hostname or "").endswith(".onion") else (parts.hostname or "")
    return f"{title} {host} {parts.path} {parts.query} {snippet}".lower()


def relevance(query: str, title: str, url: str, snippet: str = "") -> float:
    """0-1: the share of the query's words found in the title, link or description (a word inside a longer one
    counts: `shinyhunter` is in `ShinyHunters`). OpenTor ranks the same way, with BM25-lite."""
    wanted = _query_terms(query)
    if not wanted:
        return 0.0
    doc = _doc_text(title, url, snippet)
    return sum(1 for t in wanted if t in doc) / len(wanted)


def _refanged(text: str) -> str:
    for pattern, repl in _DEFANG:
        text = re.sub(pattern, repl, text, flags=re.IGNORECASE)
    return text


def match_kind(query: str, query_type: str, title: str, url: str, snippet: str = "") -> str:
    """How a result relates to what was searched: `exact`, `partial` or `none`.

    A domain, e-mail or BTC address is an exact string: the result mentions it (as a whole value, defanged
    spellings included; a BTC address case-sensitively) or it does not - "Njalla — .com" is not a result for
    facaai3.com, though Ahmia lists it. A keyword: every word present is `exact`, some is `partial`."""
    doc = _refanged(f"{title} {url} {snippet}")
    if query_type in ("domain", "email"):
        value = re.escape(query.strip().lower())
        return "exact" if re.search(rf"(?<![a-z0-9\-]){value}(?![a-z0-9\-])", doc.lower()) else "none"
    if query_type == "btc_address":
        return "exact" if re.search(rf"(?<![A-Za-z0-9]){re.escape(query.strip())}(?![A-Za-z0-9])", doc) else "none"
    return _keyword_match(query, title, url, snippet)


#: Words that describe a kind of page, not what it is about. Every leak forum and Telegram promo says
#: "databreach", so a page that matches only these is not a result for "CADT databreach" (measured 2026-11-14:
#: the top hits of `cadt databreach` were Telegram and doxx pages, none mentioning CADT). When a query has other
#: words these never make a match alone; a query made only of them is read as before.
GENERIC_TERMS: frozenset[str] = frozenset({
    "breach", "breaches", "breached", "databreach", "databreaches", "leak", "leaks", "leaked", "leaking", "hack",
    "hacked", "hacking", "hacker", "hackers", "dump", "dumps", "dumped", "database", "databases", "data", "stolen",
    "exposed", "exposure", "compromised", "compromise", "ransomware", "malware", "attack", "attacks", "cyberattack",
    "cyber", "incident", "combolist", "download", "free", "news", "info", "gang", "group",
})


#: A generic word in a query stands for a kind of event, not that exact word: a page that says "breached", "leaked" or "dump" is
#: about a "databreach" (measured 2026-11-14: two posts reporting that CADT was "Allegedly Breached via RCE" and a 5.8 GB "data dump"
#: ranked below four unrelated pages, because neither says the literal word). Families are small on purpose: words that name the
#: same event, not words that merely often appear with it.
_FAMILIES: tuple[frozenset[str], ...] = (
    frozenset({"breach", "breaches", "breached", "databreach", "databreaches", "leak", "leaks", "leaked", "leaking", "hack", "hacked",
               "hacking", "hacker", "hackers", "dump", "dumps", "dumped", "stolen", "exposed", "exposure", "compromised", "compromise",
               "exfiltrated", "exfiltration", "intrusion", "incident", "incidents", "cyberattack", "cyberattacks"}),
    frozenset({"ransomware", "ransom", "extortion", "extorted"}),
)


def _family_of(term: str) -> frozenset[str]:
    for family in _FAMILIES:
        if term in family:
            return family
    return frozenset({term})


def _term_pattern(term: str) -> re.Pattern[str]:
    """A whole word, with its plural either way: `shinyhunter` is in `ShinyHunters`, `philippines` in `Philippine`;
    `sec` is not in `security` or `second`."""
    forms = {term}
    if len(term) > 4 and term.endswith("s") and not term.endswith("ss"):
        forms.add(term[:-1])                      # philippines -> philippine
        if term.endswith("es") and len(term) > 5:
            forms.add(term[:-2])                  # databreaches -> databreach
    alternatives = "|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True))
    return re.compile(rf"(?<![a-z0-9])(?:{alternatives})(?:s|es)?(?![a-z0-9])")


def _keyword_match(query: str, title: str, url: str, snippet: str) -> str:
    """`exact`: every word of the query appears as a whole word. `partial`: the page is about the query's specific
    words (not only its generic ones, `GENERIC_TERMS`) and, when there are several specific words, at least two of
    THEM appear - "Philippines" alone is a travel page, and "SEC" + "leaking" is a Kerala hacker group, not the
    Philippine SEC (measured 2026-11-14). Otherwise `none`."""
    terms = _query_terms(query)
    if not terms:
        return "none"
    doc = _doc_text(title, url, snippet)
    # a generic word is found by any word of its family ("databreach" by "breached"); a specific word only by itself
    found = {t for t in terms if any(_term_pattern(w).search(doc) for w in (_family_of(t) if t in GENERIC_TERMS else {t}))}
    if found == terms:
        return "exact"
    subject = terms - GENERIC_TERMS
    if not subject:                       # only generic words: any of them is all there is to go on
        return "partial" if found else "none"
    if not found & subject:
        return "none"
    if len(subject) > 1 and len(found & subject) < 2:    # a generic word does not make up the second one (it matches everything)
        return "none"
    return "partial"


_MATCH_ORDER = {"exact": 0, "partial": 1, "none": 2}


def agreement(engines: Sequence[str]) -> int:
    """How many independent indexes listed a link (Ahmia's .onion and clearnet are one)."""
    return len({INDEX_OF.get(e, e) for e in engines})


#: Engines whose links are results whatever their title says (they have a layout). For stored hits: a link that
#: came only from other engines and mentions nothing of the query was an engine's menu or ad.
RESULT_LAYOUT_ENGINES: frozenset[str] = frozenset(LAYOUTS) | FLAT_ENGINES


def is_unrelated(query: str, title: str, url: str, engines: Sequence[str], snippet: str = "") -> bool:
    """True for a link that came only from engines without a layout and mentions nothing of the query: an
    engine's menu or ad that an earlier parser stored as a result."""
    return not (set(engines) & RESULT_LAYOUT_ENGINES) and relevance(query, title, url, snippet) == 0


def merge_hits(per_engine: Sequence[tuple[str, Sequence[Found | tuple[str, str]]]], query: str = "",
               query_type: str = "keyword") -> tuple[list[Hit], int]:
    """One `Hit` per URL (the engines that returned it listed together), content-filtered on its title, link and
    description.

    Returns `(hits, withheld)`; `withheld` counts the distinct URLs the filter dropped. Order: results that mention
    the query exactly, then partly, then not at all (`match_kind`); within each, a closer match, then more
    independent indexes agreeing; ties keep arrival order."""
    merged: dict[str, tuple[str, str, list[str]]] = {}
    for engine, results in per_engine:
        for item in results:
            title, url, snippet = (item[0], item[1], item[2] if len(item) > 2 else "")
            if url in merged:
                old_title, old_snippet, engines = merged[url]
                if engine not in engines:
                    engines.append(engine)
                if not old_snippet and snippet:
                    merged[url] = (old_title, snippet, engines)
            else:
                merged[url] = (title, snippet, [engine])
    hits: list[Hit] = []
    withheld = 0
    for url, (title, snippet, engines) in merged.items():
        if not (is_content_safe(title) and is_content_safe(link_text(url)) and is_content_safe(snippet)):
            withheld += 1
            continue
        host = (urlsplit(url).hostname or "").lower()
        hits.append(Hit(url=url, title=title, host=host, is_onion=host.endswith(".onion"), engines=tuple(engines),
                        snippet=snippet))
    hits.sort(key=lambda h: (_MATCH_ORDER[match_kind(query, query_type, h.title, h.url, h.snippet)],
                             -relevance(query, h.title, h.url, h.snippet), -agreement(h.engines)))
    return hits, withheld


# --------------------------------------------------------------------- the network
def make_client(proxy_url: str, *, timeout: float | None = None) -> httpx.Client:
    """An httpx client that goes through the Tor SOCKS proxy (`socks5h`: Tor resolves the names)."""
    seconds = timeout or settings.tor_timeout_seconds
    return httpx.Client(proxy=proxy_url, timeout=httpx.Timeout(seconds), follow_redirects=False,
                        headers={"Accept": "text/html,application/xhtml+xml"})


def _one_engine(client: httpx.Client, name: str, template: str, query: str,
                timeout: float) -> tuple[EngineReport, list[Found]]:
    """Ask one engine. Two attempts on a connection failure (a fresh Tor circuit often works); no retry on
    a timeout or an HTTP error. Never raises."""
    url = template.format(query=quote_plus(query))
    started = time.perf_counter()

    def ms() -> int:
        return int((time.perf_counter() - started) * 1000)

    last = "no answer"
    for _ in range(2):
        headers = {"User-Agent": random.choice(_USER_AGENTS)}
        try:
            target = url
            if name in TOKEN_ENGINES:
                home = urlsplit(template.replace("{query}", "x"))
                home_page = client.get(f"{home.scheme}://{home.netloc}/", headers=headers, timeout=timeout)
                token = hidden_fields(home_page.text) if home_page.status_code == 200 else {}
                target = url + ("&" + urlencode(token) if token else "")
            response = client.get(target, headers=headers, timeout=timeout)
        except httpx.TimeoutException:
            return EngineReport(name, "timeout", latency_ms=ms(), error=f"no answer within {timeout:g}s"), []
        except httpx.HTTPError as exc:
            last = type(exc).__name__
            continue
        except Exception as exc:   # the boundary: nothing escapes (a parser or transport bug is a report)
            return EngineReport(name, "error", latency_ms=ms(), error=type(exc).__name__), []
        if response.status_code != 200:
            return EngineReport(name, "error", latency_ms=ms(), error=f"HTTP {response.status_code}"), []
        try:
            page = parse_page(name, template, response.text, query)
        except Exception as exc:
            return EngineReport(name, "error", latency_ms=ms(), error=f"unreadable page ({type(exc).__name__})"), []
        return EngineReport(name, "ok", hits=len(page.found), latency_ms=ms(), ads=page.ads, layout=page.layout), page.found
    return EngineReport(name, "error", latency_ms=ms(), error=last), []


def search(indicator: Indicator, *, client: httpx.Client | None = None, proxy_url: str | None = None,
           engines: Sequence[str] | None = None, deadline_seconds: float | None = None,
           max_workers: int = 8) -> DarkwebResult:
    """Ask the engines, in parallel, through Tor. Never raises; nothing is stored here.

    `client` is injected by tests; otherwise one is made for `proxy_url` (default `TOR_SOCKS_URL`). The
    whole search stops waiting after `deadline_seconds`; an engine still running by then is a `timeout`."""
    started = time.perf_counter()

    def finish(reports: list[EngineReport], hits: list[Hit], withheld: int, refused: str | None = None,
               asked: int = 0) -> DarkwebResult:
        return DarkwebResult(hits, withheld, reports, int((time.perf_counter() - started) * 1000), refused, asked)

    why = eligibility(indicator)
    if why is not None:
        return finish([], [], 0, refused=why)
    named = {e.lower() for e in engines} if engines is not None else None
    selected = [(n, u) for n, u in ENGINES if (n not in INACTIVE if named is None else n.lower() in named)]
    if not selected:
        return finish([], [], 0, refused="No such engine.")
    url = proxy_url if proxy_url is not None else settings.tor_socks_url
    if client is None and not url:
        return finish([], [], 0, refused="TOR_SOCKS_URL is not a valid socks5h:// URL, so nothing was sent.")
    timeout = settings.tor_timeout_seconds
    owned = client is None
    active = client or make_client(url, timeout=timeout)
    query = clean_query_text(indicator.value)
    budget = deadline_seconds if deadline_seconds is not None else timeout * 2 + 5
    pool = ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(selected))), thread_name_prefix="darkweb")
    try:
        futures = {pool.submit(_one_engine, active, n, u, query, timeout): n for n, u in selected}
        done, pending = wait(futures, timeout=budget)
        reports: dict[str, EngineReport] = {}
        results: list[tuple[str, list[Found]]] = []
        for future in done:
            name = futures[future]
            try:
                report, found = future.result()
            except Exception as exc:   # _one_engine does not raise; this is the second guard
                report, found = EngineReport(name, "error", error=type(exc).__name__), []
            reports[name] = report
            results.append((name, found))
        for future in pending:
            future.cancel()
            reports[futures[future]] = EngineReport(futures[future], "timeout", error=f"still running after {budget:g}s")
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        if owned:
            # closing while a worker is mid-request makes that worker fail, which it reports; it cannot hang us
            active.close()
    order = {n: i for i, (n, _) in enumerate(selected)}
    results.sort(key=lambda r: order[r[0]])   # arrival order is not deterministic; engine order is
    hits, withheld = merge_hits(results, query, indicator.type.value)
    return finish(sorted(reports.values(), key=lambda r: order[r.name]), hits, withheld, asked=len(selected))


# --------------------------------------------------------------------- is Tor there?
@dataclass(frozen=True, slots=True)
class TorStatus:
    configured: bool           # TOR_SOCKS_URL is a usable socks5h:// URL
    reachable: bool            # something accepts connections at host:port
    is_tor: bool | None        # True/False after a deep check (traffic really exits through Tor); None: not checked
    detail: str


def tor_status(proxy_url: str | None = None, *, deep: bool = False, timeout: float = 4.0,
               client: httpx.Client | None = None) -> TorStatus:
    """Is the proxy there, and (deep) does traffic through it really leave through Tor?

    Never raises. The shallow check is one TCP connection; the deep one fetches check.torproject.org
    through the proxy, which is a real request and slower (several seconds). `detail` never names the
    proxy's address: it is shown in the browser (ADR 0045 #10)."""
    url = proxy_url if proxy_url is not None else settings.tor_socks_url
    if not url:
        return TorStatus(False, False, None, "TOR_SOCKS_URL is not a valid socks5h://host:port URL.")
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or 0
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        return TorStatus(True, False, None, f"Cannot connect to the Tor proxy ({type(exc).__name__}). "
                                           "Start it with `make tor-up`, or check TOR_SOCKS_URL.")
    if not deep:
        return TorStatus(True, True, None, "The Tor proxy accepts connections.")
    own = client is None
    http = client or make_client(url, timeout=max(timeout, 15.0))
    try:
        body = http.get("https://check.torproject.org/api/ip").json()
        is_tor = bool(body.get("IsTor")) if isinstance(body, dict) else False
    except Exception as exc:
        return TorStatus(True, True, False, f"The proxy accepts connections but Tor did not answer ({type(exc).__name__}). "
                                            "It may still be starting.")
    finally:
        if own:
            http.close()
    return TorStatus(True, True, is_tor, "Traffic through the proxy leaves through Tor." if is_tor
                     else "The proxy answers, but its traffic does not leave through Tor.")
