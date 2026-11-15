"""Open-web mentions: where an organisation or a name turns up on GitHub, Telegram, telegra.ph, X, Facebook, and in
Hudson Rock's infostealer data (ADR 0058).

Why this exists: the dark-web search sees what Tor engines index; leaks are announced, discussed and posted in plain
sight too. An analyst would check those places by hand. This does it in one click, per place, and says which places
were asked and which could not be.

What it is and is not (the same rules as the news search, ADR 0052):

* **Not a source adapter.** A post says someone wrote something, not that it is true or about this indicator. It is
  never in `default_adapters()`, never scored, never in the graph, `source_observations`, STIX or the case-file summary;
  held in memory only (`pipeline/mentions.py`).
* **What may be asked** follows ADR 0004: keywords and public domains. Never an IP, hash, URL, e-mail, CVE or internal
  name (that is refused before any request).
* **Each place is its own provider, and each says why it did not answer**: `no_key` (GitHub code search, the web
  search), `not_configured` (no Telegram channels listed), `rate_limited`, `error`. A provider that cannot answer never
  blocks the others, and a failure is never remembered (ADR 0003).
* **Only what the platform's own search showed.** No page is fetched, no profile opened, no account logged in. Telegram,
  telegra.ph, X and Facebook come from a web search's index (`site:` searches: the stack's SearXNG, or Brave with a key); GitHub
  from its search API; optionally
  listed Telegram channels from their public preview (`t.me/s/<channel>`).
* **Hudson Rock is counts only.** Its domain lookup says how many infostealer infections are tied to a domain
  (employees, users, third parties). Credentials, e-mail addresses and passwords in its answer are never read or kept.
* **Untrusted text.** A title or a post is attacker-influenced; it is only shown or given to the model as data, passes
  the dark-web content filter (ADR 0045), and an item that does not mention the search is dropped, so a generic word
  ("databreach") cannot bring in a whole platform's worth of posts (ADR 0049 addendum).

Never raises: a failure is a provider report.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, NamedTuple
from urllib.parse import urlsplit

import httpx
from bs4 import BeautifulSoup

from ..config import secret, settings
from ..indicators import Indicator, IocType
from .base import Observation, SourceSpec, fetch_bytes
from .darkweb import is_content_safe, match_kind

UTC = dt.UTC
SLUG = "mentions"
MIN_QUERY_CHARS = 3
MAX_QUERY_CHARS = 200
MAX_PER_PROVIDER = 10
MAX_BYTES = 3_000_000
MAX_CHANNELS = 10
MAX_TITLE = 200
MAX_SNIPPET = 400
UA = "banteay-cti/open-web-mentions (+https://github.com/ChenChanveasna/banteay-cti-v2)"

SPEC = SourceSpec(
    slug=SLUG,
    name="Open-web mentions (GitHub, Telegram, X, Facebook, Hudson Rock)",
    category="news",
    homepage="https://github.com",
    description=("Where a keyword or a public domain is mentioned on GitHub, in listed public Telegram channels, on "
                 "telegra.ph, X and Facebook (through a web-search API), plus Hudson Rock's infostealer counts for a "
                 "domain. Posts and counts are unverified, never scored, never written to the graph. Each place "
                 "needs its own key or list where it has one (see .env.example); a place with none is skipped. "
                 "Switch off in Admin -> Sources."),
    requires_api_key=False,
    api_key_env=None,
    reliability_grade="F",      # a post says someone wrote something, not that it is true or about this
    weight=0.0,                 # never in the aggregate
    rate_limit_per_min=10,
    rate_limit_per_day=None,
    cache_ttl_seconds=1_800,
    enabled_by_default=True,    # each place is skipped without its key; eligibility gates what may be sent
    timeout_seconds=20.0,
)


SLUG_SEARXNG = "searxng"
SPEC_SEARXNG = SourceSpec(
    slug=SLUG_SEARXNG,
    name="SearXNG (web search for the open-web search)",
    category="news",
    homepage="https://github.com/searxng/searxng",
    description=("The stack's own metasearch engine (docker-compose service `searxng`). The open-web search asks it for public "
                 "Telegram posts, telegra.ph, X and Facebook with `site:` searches when no BRAVE_API_KEY is set. It asks web "
                 "search engines from this machine's address. Switch the whole thing, or one place under it, off here."),
    requires_api_key=False,
    api_key_env=None,
    reliability_grade="F",
    weight=0.0,
    rate_limit_per_min=30,
    rate_limit_per_day=None,
    cache_ttl_seconds=1_800,
    enabled_by_default=True,
)


@dataclass(frozen=True, slots=True)
class MentionItem:
    key: str                    # stable id of the link: what a citation points at, whatever order the list is in
    source: str                 # GitHub | Telegram | telegra.ph | X | Facebook | Hudson Rock
    place: str                  # a finer label: "owner/repo", "@channel", "issue", "code"
    title: str
    url: str
    snippet: str
    published_at: dt.datetime | None
    match: str                  # exact | partial | listed (the platform matched it; its text does not show where)


@dataclass(frozen=True, slots=True)
class ProviderReport:
    """`status`: ok | no_key | not_configured | rate_limited | skipped | error."""

    name: str
    status: str
    count: int = 0
    message: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "count": self.count, "message": self.message}


@dataclass(slots=True)
class MentionsResult:
    """`status`: ok (at least one provider answered) | unsupported | error (none did)."""

    status: str
    message: str = ""
    searched: str = ""
    providers: list[ProviderReport] = field(default_factory=list)
    items: list[MentionItem] = field(default_factory=list)


# ------------------------------------------------------------------ what may be asked
def eligibility(indicator: Indicator) -> str | None:
    """Why this must not be searched on these platforms, or None if it may (checked before any request)."""
    if indicator.type not in (IocType.DOMAIN, IocType.KEYWORD):
        return f"The open-web search covers keywords and domains, not {indicator.type.value} indicators."
    if indicator.outbound_block_reason is not None:
        return (f"Not sent to these platforms: {indicator.outbound_block_reason}. "
                "Internal and non-public values never leave the building (ADR 0004).")
    text = indicator.value.strip()
    if len(text) < MIN_QUERY_CHARS:
        return f"An open-web query needs at least {MIN_QUERY_CHARS} characters."
    if len(text) > MAX_QUERY_CHARS:
        return f"An open-web query can be at most {MAX_QUERY_CHARS} characters."
    return None


def query_text(indicator: Indicator) -> str:
    """What is sent: the search text in lower case (as `detect` reads it) with its spaces collapsed."""
    text = re.sub(r"\s+", " ", indicator.value).strip()
    return text.lower() if indicator.type is IocType.DOMAIN else text


# ------------------------------------------------------------------ small helpers
_TAGS = re.compile(r"<[^>]+>")


def plain(text: Any, limit: int) -> str:
    """Untrusted text as one short plain line: tags and entities removed, whitespace collapsed, clipped."""
    value = html.unescape(_TAGS.sub(" ", str(text or "")))
    value = " ".join(value.split())
    return value if len(value) <= limit else value[: limit - 1].rstrip() + "…"


def _key(url: str) -> str:
    return hashlib.sha1(url.encode()).hexdigest()[:10]


def _when(raw: Any) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        when = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)


def _web_url(url: Any) -> str | None:
    """Only an http(s) link with a host; a `javascript:` or `data:` URL is never kept."""
    if not isinstance(url, str) or len(url) > 2048:
        return None
    parts = urlsplit(url)
    return url if parts.scheme in ("http", "https") and parts.hostname else None


def _item(source: str, place: str, title: str, url: Any, snippet: str, when: Any, query: str, qtype: str,
          *, server_matched: bool = False) -> MentionItem | None:
    """One result, cleaned and checked, or None. An item is kept when it mentions the search (`match_kind`: whole
    words, a generic word alone is not a mention). `server_matched` is for a platform whose search matched the
    page's content, which its title does not show (GitHub code): kept as `listed`."""
    link = _web_url(url)
    title_text = plain(title, MAX_TITLE)
    snippet_text = plain(snippet, MAX_SNIPPET)
    if link is None or not title_text:
        return None
    if not (is_content_safe(title_text) and is_content_safe(snippet_text)):
        return None
    kind = match_kind(query, qtype, title_text, link, snippet_text)
    if kind == "none":
        if not server_matched:
            return None
        kind = "listed"
    return MentionItem(_key(link), source, plain(place, 80), title_text, link, snippet_text, _when(when), kind)


def _get(client: httpx.Client | None, url: str, *, headers: dict[str, str] | None = None,
         params: dict[str, Any] | None = None) -> Any:
    return fetch_bytes(SPEC, client, url, headers={"User-Agent": UA, **(headers or {})}, params=params, max_bytes=MAX_BYTES)


def _json(body: bytes) -> Any:
    import json
    try:
        return json.loads(body)
    except ValueError:
        return None


class Answer(NamedTuple):
    report: ProviderReport
    items: list[MentionItem]


def _failed(name: str, got: Any, what: str) -> Answer | None:
    """The provider's report when `got` is not a usable 200, else None."""
    if isinstance(got, Observation):
        return Answer(ProviderReport(name, "error", message=got.summary.replace(SPEC.name, what)), [])
    if got.status in (401, 403, 429):
        limited = got.status == 429 or (got.headers or {}).get("x-ratelimit-remaining") == "0"
        if limited:
            return Answer(ProviderReport(name, "rate_limited", message=f"{what} is rate limiting this server; try again later."), [])
        return Answer(ProviderReport(name, "error", message=f"{what} refused the request (HTTP {got.status})."), [])
    if got.status != 200:
        return Answer(ProviderReport(name, "error", message=f"{what} answered HTTP {got.status}."), [])
    return None


# ------------------------------------------------------------------ GitHub
GITHUB_API = "https://api.github.com"


def github(client: httpx.Client | None, text: str, qtype: str) -> Answer:
    """Repositories and issues (no key needed), plus code when `GITHUB_TOKEN` is set (GitHub refuses code search
    without one). Code hits carry no text that shows the match, so they are `listed`."""
    token = secret("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    term = f'"{text}"' if qtype == "domain" else text
    items: dict[str, MentionItem] = {}
    notes: list[str] = []
    searches = [("repositories", {"q": term, "per_page": MAX_PER_PROVIDER, "sort": "updated"}),
                ("issues", {"q": f"{term} is:issue in:title,body", "per_page": MAX_PER_PROVIDER, "sort": "created"})]
    if token:
        searches.append(("code", {"q": term, "per_page": MAX_PER_PROVIDER}))
    else:
        notes.append("code search skipped: no GITHUB_TOKEN")
    for kind, params in searches:
        got = _get(client, f"{GITHUB_API}/search/{kind}", headers=headers, params=params)
        if (bad := _failed("GitHub", got, "GitHub")) is not None:
            if not items:
                return bad
            notes.append(f"{kind}: {bad.report.message}")
            continue
        data = _json(got.body)
        for row in (data.get("items") if isinstance(data, dict) else None) or []:
            if not isinstance(row, dict):
                continue
            made: MentionItem | None = None
            if kind == "repositories":
                made = _item("GitHub", "repository", row.get("full_name") or "", row.get("html_url"),
                             row.get("description") or "", row.get("pushed_at"), text, qtype)
            elif kind == "issues":
                repo = urlsplit(str(row.get("html_url") or "")).path.strip("/").split("/issues")[0]
                made = _item("GitHub", f"issue in {repo}", row.get("title") or "", row.get("html_url"),
                             row.get("body") or "", row.get("created_at"), text, qtype)
            else:
                owner = row["repository"] if isinstance(row.get("repository"), dict) else {}
                made = _item("GitHub", f"code in {owner.get('full_name', '')}", f"{owner.get('full_name', '')}: {row.get('path', '')}",
                             row.get("html_url"), owner.get("description") or "", None, text, qtype, server_matched=True)
            if made is not None:
                items.setdefault(made.url, made)
    ordered = list(items.values())
    return Answer(ProviderReport("GitHub", "ok", len(ordered), "; ".join(notes)), ordered)


# ------------------------------------------------------------------ Telegram (public channel previews)
_CHANNEL = re.compile(r"^[A-Za-z0-9_]{4,32}$")


def telegram_channels() -> list[str]:
    """The channels to read, from `BANTEAY_TELEGRAM_CHANNELS` (comma separated, with or without `@` / `t.me/`)."""
    raw = settings.mentions_telegram_channels
    names: list[str] = []
    for part in raw.split(","):
        name = part.strip().rsplit("/", 1)[-1].lstrip("@")
        if _CHANNEL.match(name) and name.lower() not in {n.lower() for n in names}:
            names.append(name)
    return names[:MAX_CHANNELS]


def parse_channel(page: str, channel: str, text: str, qtype: str) -> list[MentionItem]:
    """The messages of a `t.me/s/<channel>?q=` preview page that mention the search. Telegram does the search; a
    page with no match still lists something, so each message is checked again here."""
    soup = BeautifulSoup(page or "", "html.parser")
    out: list[MentionItem] = []
    for wrap in soup.select(".tgme_widget_message_wrap"):
        body = wrap.select_one(".tgme_widget_message_text")
        link = wrap.select_one(".tgme_widget_message_date")
        href = link.get("href") if link is not None else None
        if body is None or not href:
            continue
        message = plain(body.get_text(" "), 2000)
        stamp = wrap.select_one("time")
        made = _item("Telegram", f"@{channel}", plain(message, 140), href, message, stamp.get("datetime") if stamp else None,
                     text, qtype)
        if made is not None and urlsplit(made.url).hostname in ("t.me", "telegram.me"):
            out.append(made)
    return out[:MAX_PER_PROVIDER]


def telegram(client: httpx.Client | None, text: str, qtype: str) -> Answer:
    channels = telegram_channels()
    if not channels:
        return Answer(ProviderReport("Telegram channels", "not_configured",
                                     message="Optional: set BANTEAY_TELEGRAM_CHANNELS to also read specific public channels."), [])
    items: list[MentionItem] = []
    errors: list[str] = []
    answered = 0
    for channel in channels:
        got = _get(client, f"https://t.me/s/{channel}", headers={"Accept": "text/html"}, params={"q": text})
        if isinstance(got, Observation) or got.status != 200:
            errors.append(f"@{channel}: {got.summary.replace(SPEC.name, 'Telegram') if isinstance(got, Observation) else f'HTTP {got.status}'}")
            continue
        answered += 1
        items.extend(parse_channel(got.body.decode("utf-8", "replace"), channel, text, qtype))
    if not answered:
        return Answer(ProviderReport("Telegram channels", "error", message="; ".join(errors)[:300]), [])
    note = f"{answered} of {len(channels)} channels answered" + (f" ({'; '.join(errors)[:200]})" if errors else "")
    return Answer(ProviderReport("Telegram channels", "ok", len(items), note), items)


# ------------------------------------------------------------------ telegra.ph, X, Facebook through a web-search API
BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"
#: (label shown, search operator, hosts a result may be on). One request each, so the report says which place answered.
WEB_GROUPS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("Telegram", "site:t.me", ("t.me", "telegram.me")),          # public channel posts the web search has indexed
    ("telegra.ph", "site:telegra.ph", ("telegra.ph",)),
    ("X", "(site:x.com OR site:twitter.com)", ("x.com", "twitter.com")),
    ("Facebook", "site:facebook.com", ("facebook.com", "fb.com", "fb.watch")),
)


def parse_web(data: Any, label: str, hosts: tuple[str, ...], text: str, qtype: str) -> list[MentionItem]:
    rows = ((data.get("web") or {}).get("results") if isinstance(data, dict) and isinstance(data.get("web"), dict) else None) or []
    out: list[MentionItem] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        host = (urlsplit(str(row.get("url") or "")).hostname or "").lower()
        if not any(host == h or host.endswith("." + h) for h in hosts):
            continue            # the operator is a request, not a promise: keep only the place that was asked about
        made = _item(label, host, row.get("title") or "", row.get("url"), row.get("description") or "",
                     row.get("page_age"), text, qtype)
        if made is not None:
            out.append(made)
    return out[:MAX_PER_PROVIDER]


def _brave(client: httpx.Client | None, text: str, qtype: str, key: str, pause: float,
           groups: tuple[tuple[str, str, tuple[str, ...]], ...] = WEB_GROUPS) -> list[Answer]:
    """One Brave Search request per place (its free plan allowed about one a second)."""
    term = f'"{text}"' if qtype == "domain" else text
    answers: list[Answer] = []
    for i, (label, operator, hosts) in enumerate(groups):
        if i:
            time.sleep(pause)
        got = _get(client, BRAVE_URL, headers={"Accept": "application/json", "X-Subscription-Token": key},
                   params={"q": f"{operator} {term}", "count": MAX_PER_PROVIDER, "safesearch": "strict"})
        if (bad := _failed(label, got, "Brave Search")) is not None:
            answers.append(bad)
            continue
        items = parse_web(_json(got.body), label, hosts, text, qtype)
        answers.append(Answer(ProviderReport(label, "ok", len(items)), items))
    return answers


# SearXNG: a metasearch engine run as a container of this stack (`docker-compose.yml`, service `searxng`, not published). It asks
# Google, Bing, Brave and others on our behalf and returns one JSON list, so there is no key and no per-search fee. The cost is that
# those engines see this server's address and may refuse it: SearXNG says which engines did not answer (`unresponsive_engines`)
# and that is reported as it is, never worked around.
def searxng_url() -> str:
    """Where the stack's SearXNG answers (`BANTEAY_SEARXNG_URL`; the compose file sets it). Empty: not set up."""
    return settings.mentions_searxng_url.strip().rstrip("/")


def parse_searxng(data: Any, label: str, hosts: tuple[str, ...], text: str, qtype: str) -> tuple[list[MentionItem], list[str]]:
    """`(items, unresponsive)`: the results that are on the asked-for host and mention the search, and the engines that failed."""
    if not isinstance(data, dict):
        return [], []
    out: list[MentionItem] = []
    for row in data.get("results") or []:
        if not isinstance(row, dict):
            continue
        host = (urlsplit(str(row.get("url") or "")).hostname or "").lower()
        if not any(host == h or host.endswith("." + h) for h in hosts):
            continue            # the operator is a request, not a promise: keep only the place that was asked about
        made = _item(label, host, row.get("title") or "", row.get("url"), row.get("content") or "",
                     row.get("publishedDate"), text, qtype)
        if made is not None:
            out.append(made)
    failed: list[str] = []
    for entry in data.get("unresponsive_engines") or []:
        if isinstance(entry, (list, tuple)) and entry:
            failed.append(f"{entry[0]} ({entry[1]})" if len(entry) > 1 else str(entry[0]))
    return out[:MAX_PER_PROVIDER], failed


def _searxng(client: httpx.Client | None, text: str, qtype: str, base: str, pause: float,
             groups: tuple[tuple[str, str, tuple[str, ...]], ...] = WEB_GROUPS) -> list[Answer]:
    term = f'"{text}"' if qtype == "domain" else text
    answers: list[Answer] = []
    for i, (label, operator, hosts) in enumerate(groups):
        if i:
            time.sleep(pause)
        got = _get(client, f"{base}/search", headers={"Accept": "application/json"},
                   params={"q": f"{operator} {term}", "format": "json", "language": "en", "safesearch": 2})
        if (bad := _failed(label, got, "SearXNG")) is not None:
            answers.append(bad)
            continue
        items, failed = parse_searxng(_json(got.body), label, hosts, text, qtype)
        note = f"engines that did not answer: {', '.join(failed)[:200]}" if failed else ""
        if not items and failed:
            answers.append(Answer(ProviderReport(label, "error", message=f"SearXNG found nothing and {note}"), []))
        else:
            answers.append(Answer(ProviderReport(label, "ok", len(items), note), items))
    return answers


def web(client: httpx.Client | None, text: str, qtype: str, *, pause: float = 1.0, searxng: bool = True,
        disabled: frozenset[str] = frozenset()) -> list[Answer]:
    """Telegram, telegra.ph, X and Facebook through a web search: Brave when `BRAVE_API_KEY` is set (reliable, metered),
    otherwise the stack's own SearXNG (free) while an admin has it on, otherwise each is reported as not set up.
    `disabled` names places an admin switched off (Administration -> Sources): they are reported as skipped and not asked."""
    off = [Answer(ProviderReport(label, "skipped", message="Switched off by an admin (Administration -> Sources)."), [])
           for label, _, _ in WEB_GROUPS if label in disabled]
    groups = tuple(g for g in WEB_GROUPS if g[0] not in disabled)
    if not groups:
        return off
    if key := secret("BRAVE_API_KEY"):
        return off + _brave(client, text, qtype, key, min(pause, 1.1), groups)
    if searxng and (base := searxng_url()):
        return off + _searxng(client, text, qtype, base, pause, groups)
    why = "SearXNG is switched off and no BRAVE_API_KEY is set." if searxng_url() and not searxng else \
        "No SearXNG is configured and no BRAVE_API_KEY is set."
    return off + [Answer(ProviderReport(label, "no_key", message=why), []) for label, _, _ in groups]


def searxng_engines(client: httpx.Client | None = None) -> tuple[list[dict[str, Any]], str]:
    """`(engines, error)`: the engines this SearXNG has, with whether each is on, read from its own `/config` (nothing is searched).
    Used by the admin tree so it shows what the running service will really ask, not a copy kept in the code."""
    base = searxng_url()
    if not base:
        return [], "No SearXNG is configured (BANTEAY_SEARXNG_URL)."
    got = _get(client, f"{base}/config", headers={"Accept": "application/json"})
    if isinstance(got, Observation):
        return [], got.summary.replace(SPEC.name, "SearXNG")
    if got.status != 200:
        return [], f"SearXNG answered HTTP {got.status}."
    data = _json(got.body)
    rows = data.get("engines") if isinstance(data, dict) else None
    engines = [{"name": str(e.get("name")), "enabled": bool(e.get("enabled")),
                "categories": [str(c) for c in e.get("categories") or []]}
               for e in rows or [] if isinstance(e, dict) and e.get("name")]
    return sorted(engines, key=lambda e: (not e["enabled"], e["name"])), "" if engines else "SearXNG listed no engines."


# ------------------------------------------------------------------ Hudson Rock (counts only)
HUDSON_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain"
HUDSON_PAGE = "https://www.hudsonrock.com/"
#: The counts read from its answer. Anything else in it (credentials, addresses, URLs) is never looked at.
_HUDSON_COUNTS = (("employees", "employees"), ("users", "customers or users"), ("third_parties", "third parties"))


def parse_hudson(data: Any, domain: str) -> tuple[MentionItem | None, str]:
    """`(item, note)`: one item when infostealer infections are recorded for the domain. `note` explains none."""
    if not isinstance(data, dict):
        return None, "unreadable answer"
    counts = {label: data.get(field_) for field_, label in _HUDSON_COUNTS}
    numbers = {label: int(n) for label, n in counts.items() if isinstance(n, (int, float)) and not isinstance(n, bool)}
    total = data.get("total")
    total = int(total) if isinstance(total, (int, float)) and not isinstance(total, bool) else sum(numbers.values()) if numbers else None
    if total is None:
        return None, "answer in an unrecognised format"
    if total <= 0:
        return None, "no infostealer infection recorded"
    parts = [f"{n:,} {label}" for label, n in numbers.items() if n > 0]
    detail = f" ({', '.join(parts)})" if parts else ""
    title = f"Hudson Rock records {total:,} infostealer infection{'s' if total != 1 else ''} tied to {domain}"
    item = _item("Hudson Rock", "infostealer counts", title, HUDSON_PAGE,
                 f"Computers infected by credential-stealing malware where {domain} credentials were saved{detail}. "
                 "Counts only; Banteay reads no credentials.", None, domain, "domain", server_matched=True)
    return item, ""


def hudson_rock(client: httpx.Client | None, text: str, qtype: str) -> Answer:
    if qtype != "domain":
        return Answer(ProviderReport("Hudson Rock", "skipped", message="Hudson Rock is asked about domains only."), [])
    headers = {"Accept": "application/json"}
    if key := secret("HUDSONROCK_API_KEY"):
        headers["api-key"] = key
    got = _get(client, HUDSON_URL, headers=headers, params={"domain": text})
    if (bad := _failed("Hudson Rock", got, "Hudson Rock")) is not None:
        return bad
    item, note = parse_hudson(_json(got.body), text)
    if note == "answer in an unrecognised format" or note == "unreadable answer":
        return Answer(ProviderReport("Hudson Rock", "error", message=f"Hudson Rock sent an {note}."), [])
    return Answer(ProviderReport("Hudson Rock", "ok", 1 if item else 0, note), [item] if item else [])


# ------------------------------------------------------------------ the search
PROVIDER_ORDER = ("GitHub", "Telegram", "Telegram channels", "telegra.ph", "X", "Facebook", "Hudson Rock")


def search(indicator: Indicator, *, client: httpx.Client | None = None, deadline_seconds: float = 60.0,
           searxng: bool = True, disabled_places: frozenset[str] = frozenset()) -> MentionsResult:
    """Ask every provider in parallel; never raises. `client` is injected by tests. `searxng` is the admin's switch for the
    SearXNG source; `disabled_places` the places an admin switched off under it."""
    if (why := eligibility(indicator)) is not None:
        return MentionsResult("unsupported", why)
    text, qtype = query_text(indicator), indicator.type.value
    jobs = {"github": lambda: [github(client, text, qtype)], "telegram": lambda: [telegram(client, text, qtype)],
            "web": lambda: web(client, text, qtype, searxng=searxng, disabled=disabled_places), "hudson": lambda: [hudson_rock(client, text, qtype)]}
    answers: list[Answer] = []
    pool = ThreadPoolExecutor(max_workers=len(jobs), thread_name_prefix="mentions")
    try:
        futures = {pool.submit(job): name for name, job in jobs.items()}
        try:
            for future in as_completed(futures, timeout=deadline_seconds):
                try:
                    answers.extend(future.result())
                except Exception as exc:   # the boundary: a parser bug is a report, never a 500
                    answers.append(Answer(ProviderReport(futures[future], "error", message=type(exc).__name__), []))
        except TimeoutError:
            for future, name in futures.items():
                if not future.done():
                    answers.append(Answer(ProviderReport(name, "error", message=f"no answer within {deadline_seconds:g}s"), []))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    # The channel list is an optional extra: when nobody listed a channel it is not a place that failed, so it is not reported.
    answers = [a for a in answers if not (a.report.name == "Telegram channels" and a.report.status == "not_configured")]
    order = {n: i for i, n in enumerate(PROVIDER_ORDER)}
    answers.sort(key=lambda a: order.get(a.report.name, 99))
    items: dict[str, MentionItem] = {}
    for answer in answers:
        for item in answer.items:
            items.setdefault(item.key, item)
    _rank = {"exact": 0, "partial": 1, "listed": 2}
    ranked = sorted(items.values(), key=lambda i: (_rank[i.match], PROVIDER_ORDER.index(i.source) if i.source in PROVIDER_ORDER else 99))
    reports = [a.report for a in answers]
    answered = any(r.status == "ok" for r in reports)
    return MentionsResult("ok" if answered else "error",
                          "" if answered else "No place answered: " + "; ".join(f"{r.name}: {r.status}" for r in reports),
                          searched=text, providers=reports, items=ranked)
