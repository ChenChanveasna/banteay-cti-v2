"""The minimum every source adapter shares.

Deliberately small. The build order says to write VirusTotal completely BEFORE
any abstraction exists, and to extract the shared base from two working
adapters rather than from imagination. So this file holds only what VirusTotal
already needed and what any second adapter will obviously need too: a
description of the source (`SourceSpec`), the call signature (`SourceAdapter`),
and the gate every adapter runs before spending a request (`precheck`).

What an "adapter" is, since the word is overloaded: it is *fetch + parse*.

  1. fetch  - one HTTP request with the source's key, timing it;
  2. map    - HTTP outcomes to statuses (404 -> not_found, 429 -> rate_limited);
  3. parse  - the response into the platform's own shape (pure functions, no
              network, so they run offline against recorded responses);
  4. return - a validated `Observation`, never an exception.

Two rules from earlier ADRs that make this module look the way it does:

  * ADR 0002 - adapters run on worker threads, so they never import the database
    session or the repository. They receive an already-resolved key string and
    return plain data; the pipeline writes it. A test enforces the import rule.
  * ADR 0004 - nothing leaves the building that should not. `precheck` refuses
    private addresses, internal hostnames and URLs that point at them BEFORE any
    request is made.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from ..config import settings
from ..indicators import Indicator, IocType
from ..validation.contracts import FeedBatch, Observation


@dataclass(frozen=True, slots=True)
class SourceSpec:
    """Everything the `sources` table needs to know about a source.

    Code owns this, not the database: the row is created from it
    (`sources.catalogue.register_sources`) and an admin edit to a tunable
    (weight, TTL) survives because `upsert_source` only overwrites what the spec
    states.
    """

    slug: str
    name: str
    category: str  # reputation | feed | rss | darkweb | reference (loaded from a shipped extract)
    homepage: str
    description: str
    requires_api_key: bool
    api_key_env: str | None
    #: Admiralty reliability A-F. Decides who wins when two sources disagree on a
    #: fact (repository/facts.py), so it is a judgement worth writing down.
    reliability_grade: str
    weight: float
    rate_limit_per_min: int
    rate_limit_per_day: int | None
    cache_ttl_seconds: int = 21_600
    config: dict[str, Any] = field(default_factory=dict)
    #: Per-request timeout for this source, when it needs longer than `BANTEAY_HTTP_TIMEOUT`.
    #: Code-only (not a `sources` column). Keep it under `BANTEAY_LOOKUP_TIMEOUT` (45 s), or the
    #: lookup gives up on the source before the request does.
    timeout_seconds: float | None = None
    #: Whether the row starts switched on. Only used when the row is first created: after that the
    #: admin's switch is theirs, and a re-seed never overwrites it (`upsert_source`).
    enabled_by_default: bool = True

    def as_fields(self) -> dict[str, Any]:
        """The keyword arguments `repository.upsert_source` takes (minus slug/name/category)."""
        return {
            "homepage": self.homepage,
            "description": self.description,
            "requires_api_key": self.requires_api_key,
            "api_key_env": self.api_key_env,
            "reliability_grade": self.reliability_grade,
            "weight": self.weight,
            "rate_limit_per_min": self.rate_limit_per_min,
            "rate_limit_per_day": self.rate_limit_per_day,
            "cache_ttl_seconds": self.cache_ttl_seconds,
            "config": self.config,
            "is_enabled": self.enabled_by_default,
        }


class SourceAdapter(Protocol):
    """What the pipeline calls. Implementations must never raise."""

    spec: SourceSpec

    def supports(self, indicator: Indicator) -> bool: ...

    def will_request(self, indicator: Indicator, *, api_key: str | None) -> bool:
        """Would `fetch` actually send a request? False for an unsupported type, a value
        that must not leave the building, or a missing key. The pipeline asks first so it
        reserves quota only for requests that will really be made."""
        ...

    def fetch(self, indicator: Indicator, *, api_key: str | None) -> Observation: ...


def non_answer(
    spec: SourceSpec,
    status: str,
    summary: str,
    *,
    http_status: int | None = None,
    latency_ms: int | None = None,
    is_live: bool = False,
    raw: dict[str, Any] | None = None,
) -> Observation:
    """An observation that says something about our REQUEST, not the indicator.

    `verdict` stays "unknown" and `score` None - the contract forbids anything
    else, because "we could not check" aggregated as "clean" is how an unchecked
    indicator gets cleared. `is_live` is True only if a request was really made,
    and then `latency_ms` is measured: the previous build's error path always
    reported `live=False, latency=0`, so a real 401 looked like "never tried".
    """
    return Observation(
        source=spec.slug,
        status=status,  # type: ignore[arg-type]
        summary=summary[:2000],
        raw=raw,
        is_live=is_live,
        latency_ms=latency_ms,
        http_status=http_status,
    )


def precheck(
    spec: SourceSpec,
    indicator: Indicator,
    api_key: str | None,
    supported: frozenset[IocType],
) -> Observation | None:
    """Gate run before spending a request. None means "go ahead".

    Order matters. An unsupported TYPE is answered first (it is not a
    configuration problem and no key would help); then the disclosure rule; then
    the missing key. `no_key` describes our setup, not the indicator, so it is
    never stored (ADR 0003) - which is why it must not be reported for something
    that would never have been sent anyway.
    """
    if indicator.type not in supported:
        return non_answer(
            spec, "unsupported",
            f"{spec.name} does not answer for {indicator.type.value} indicators.",
        )
    reason = indicator.outbound_block_reason
    if reason is not None:
        return non_answer(
            spec, "unsupported",
            f"Not sent to {spec.name}: {reason}. Internal and non-public values are "
            f"never transmitted to third parties (ADR 0004).",
        )
    if spec.requires_api_key and not (api_key or "").strip():
        return non_answer(
            spec, "no_key",
            f"No {spec.api_key_env or 'API'} key is configured, so {spec.name} was not queried.",
        )
    return None


# ------------------------------------------------------------------ http
#: The only response headers kept. Everything a caller needs to pace itself; nothing
#: that could echo a credential.
#: `location`: RDAP registries redirect to the one that holds the record (sources/rdap.py).
KEPT_HEADERS = ("retry-after", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "content-type",
                "location")


@dataclass(frozen=True, slots=True)
class Reply:
    """A response that arrived, with everything the caller needs. Immutable and
    returned rather than stored on the adapter: one adapter is shared by many
    worker threads (ADR 0002), so per-request state on `self` would race."""

    status: int
    body: Any
    latency_ms: int
    headers: Mapping[str, str]

    @property
    def retry_after(self) -> str | None:
        return self.headers.get("retry-after")


def _send(
    spec: SourceSpec, client: httpx.Client | None, url: str, *, headers: dict[str, str],
    params: dict[str, Any] | None, json_body: dict[str, Any] | None = None, form: dict[str, str] | None = None,
) -> tuple[httpx.Response, int] | Observation:
    """One timed GET - or a POST, when there is a body (`json_body` or `form`: abuse.ch takes its
    lookups that way). The response and its latency, or a ready-made `error` non-answer when none
    arrived (timeout, connection failure). Never raises and never logs the headers."""
    started = time.perf_counter()
    owned = client is None
    timeout = spec.timeout_seconds or settings.http_timeout_seconds
    active = client or httpx.Client(timeout=timeout)
    try:
        if json_body is None and form is None:
            response = active.get(url, headers=headers, params=params, timeout=timeout)
        else:
            response = active.post(url, headers=headers, params=params, json=json_body, data=form, timeout=timeout)
    except httpx.TimeoutException:
        return non_answer(spec, "error", f"{spec.name} did not answer within {timeout:g}s.",
                          latency_ms=int((time.perf_counter() - started) * 1000), is_live=True)
    except httpx.HTTPError as exc:
        return non_answer(spec, "error", f"Could not reach {spec.name}: {type(exc).__name__}.",
                          latency_ms=int((time.perf_counter() - started) * 1000), is_live=True)
    finally:
        if owned:
            active.close()
    return response, int((time.perf_counter() - started) * 1000)


def _reply(response: httpx.Response, latency: int, body: Any) -> Reply:
    kept = {h: response.headers[h] for h in KEPT_HEADERS if h in response.headers}
    return Reply(response.status_code, body, latency, kept)


def fetch_json(
    spec: SourceSpec,
    client: httpx.Client | None,
    url: str,
    *,
    headers: dict[str, str],
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    form: dict[str, str] | None = None,
) -> Reply | Observation:
    """One GET (a POST when `json_body` or `form` is given), decoded as JSON (`body` is None when it
    is not JSON). A `Reply` for any response that arrived, whatever its status; an `error` non-answer
    when none did."""
    sent = _send(spec, client, url, headers=headers, params=params, json_body=json_body, form=form)
    if isinstance(sent, Observation):
        return sent
    response, latency = sent
    try:
        body = response.json()
    except ValueError:
        body = None
    return _reply(response, latency, body)


def fetch_bytes(
    spec: SourceSpec,
    client: httpx.Client | None,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    max_bytes: int = 15_000_000,
) -> Reply | Observation:
    """One GET, body left as raw BYTES. For XML: the parser must see the undecoded bytes so it can
    honour the document's own declared encoding. A response over `max_bytes` is an error, not a
    memory problem."""
    sent = _send(spec, client, url, headers=headers or {}, params=params)
    if isinstance(sent, Observation):
        return sent
    response, latency = sent
    if len(response.content) > max_bytes:
        return non_answer(spec, "error", f"{spec.name} sent {len(response.content):,} bytes; the limit is {max_bytes:,}.",
                          http_status=response.status_code, latency_ms=latency, is_live=True)
    return _reply(response, latency, response.content)


def map_status(
    spec: SourceSpec,
    reply: Reply,
    *,
    what: str,
    error_of: Callable[[Any], tuple[str, str]] | None = None,
) -> Observation:
    """A non-200 reply as the observation it means.

    `error_of(body) -> (code, message)` is the one source-specific part: VirusTotal
    nests it under `error`, AbuseIPDB in an `errors` list. 404 is an *answer*
    (`not_found`: the source has never seen it) and carries its body; the rest say
    something about our request and carry no verdict.
    """
    body, status = reply.body, reply.status
    code, message = error_of(body) if error_of else ("", "")
    kw: dict[str, Any] = {"http_status": status, "latency_ms": reply.latency_ms, "is_live": True}
    if status == 404:
        return Observation(source=spec.slug, status="not_found", summary=f"{spec.name} has no record of {what}.",
                           raw=body if isinstance(body, dict) else None, **kw)
    if status == 429:
        wait = reply.retry_after
        detail = f": {message[:200]}" if message else ""
        return non_answer(spec, "rate_limited",
                          f"{spec.name} rate limit reached{detail}" + (f" Retry after {wait}s." if wait else ""), **kw)
    if status in (401, 403):
        # 403 is also what premium-only endpoints return.
        why = "the API key was rejected" if status == 401 else "this key is not authorised for that operation"
        return non_answer(spec, "error", f"{spec.name} refused the request: {why}"
                          + (f" ({code})." if code else "."), **kw)
    return non_answer(spec, "error", f"{spec.name} returned HTTP {status}"
                      + (f": {message[:200]}" if message else "."), **kw)


# ------------------------------------------------------------------- feeds
class FeedAdapter(Protocol):
    """A bulk source: it is *collected from*, not asked about one indicator.

    `collect` yields one `FeedBatch` per HTTP request, LAZILY - the request for page N+1 is made
    only when the caller asks for it - so the pipeline can reserve quota before each one. Like every
    adapter it never raises and never touches the database (ADR 0002)."""

    spec: SourceSpec

    def will_request(self, *, api_key: str | None = None) -> bool: ...

    def collect(self, *, limit: int | None = None, api_key: str | None = None) -> Iterator[FeedBatch]: ...


def feed_non_answer(spec: SourceSpec, status: str, summary: str, *, url: str = "", http_status: int | None = None,
                    latency_ms: int | None = None, is_live: bool = False) -> FeedBatch:
    """A batch that says something about our REQUEST, not the feed: it carries no items, so an
    unreachable feed is never stored as "the feed had nothing new"."""
    return FeedBatch(source=spec.slug, status=status, summary=summary[:2000], url=url,  # type: ignore[arg-type]
                     http_status=http_status, latency_ms=latency_ms, is_live=is_live)


def batch_from_status(spec: SourceSpec, reply: Reply, *, what: str, url: str = "",
                      error_of: Callable[[Any], tuple[str, str]] | None = None) -> FeedBatch:
    """A non-200 reply as a `FeedBatch` (same mapping as `map_status`)."""
    mapped = map_status(spec, reply, what=what, error_of=error_of)
    return FeedBatch(source=spec.slug, status=mapped.status, summary=mapped.summary, url=url,
                     is_live=True, latency_ms=reply.latency_ms, http_status=reply.status)


def archive_fields(body: bytes | str, content_type: str = "") -> dict[str, Any]:
    """The capped response body for `fetch_archive`, so a parser bug is reproducible later."""
    raw = body if isinstance(body, bytes) else body.encode("utf-8", "replace")
    text = raw.decode("utf-8", "replace")
    limit = settings.max_raw_bytes
    return {"body": text[:limit], "body_truncated": len(text) > limit, "body_bytes": len(raw),
            "content_type": content_type[:200]}


def fetch_feed_bytes(
    spec: SourceSpec, client: httpx.Client | None, url: str, *, what: str,
    headers: dict[str, str] | None = None, params: dict[str, Any] | None = None,
    error_of: Callable[[Any], tuple[str, str]] | None = None, max_bytes: int = 15_000_000,
) -> tuple[Reply | None, FeedBatch | None]:
    """`(reply, None)` for a 200, or `(None, failure_batch)` for anything else - a transport
    failure, an oversized body, or any non-200 status. Every feed adapter starts with this, so the
    failure handling (and its guarantee that a failure carries no items) exists once."""
    got = fetch_bytes(spec, client, url, headers=headers, params=params, max_bytes=max_bytes)
    if isinstance(got, Observation):
        return None, FeedBatch(source=spec.slug, status=got.status, summary=got.summary, url=url,
                               is_live=got.is_live, latency_ms=got.latency_ms, http_status=got.http_status)
    if got.status != 200:
        return None, batch_from_status(spec, got, what=what, url=url, error_of=error_of)
    return got, None
