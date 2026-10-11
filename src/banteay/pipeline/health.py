"""Source health: is each source answering, how often does it fail or time out, how slow is it?

A failing source is otherwise invisible: its old answers keep being served from the database
(ADR 0012), and a failed Refresh keeps the previous row (ADR 0005), so nothing on the lookup page
says "OTX has timed out on every request since Tuesday". Before the per-source timeout fix
(ADR 0023) OTX did exactly that at 15 s. This reads the job log (`repository/health.py`) and says,
per source, over a window:

    requests      requests really sent (not: switched off, no key, unsupported value, quota refused)
    answered      ok + not_found
    failures      errors (timeouts counted apart) + rate-limited BY THE PROVIDER
    quota_refused requests our own budget stopped before they were sent (not the source's fault)
    latency       p50 / p95 of the requests sent, against the source's own timeout
    streak        failures in a row at the end of the window
    status        ok | degraded | failing | idle | off | no_key, with the reason in words

`assess()` holds the rules and is pure; the knobs are at the top of this file.
"""

from __future__ import annotations

import datetime as dt
import math
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from ..config import secret, settings
from ..repository.health import source_events
from ..repository.sources import source_map
from .feeds import KeyFor

UTC = dt.UTC

# ---------------------------------------------------------------- the knobs
DEFAULT_DAYS = 7
MIN_REQUESTS = 5               # below this, a failure rate says nothing; only a streak can alarm
DEGRADED_FAILURE_RATE = 0.20   # 1 in 5 requests failing
FAILING_STREAK = 3             # this many failures in a row, and nothing since: failing
SLOW_SHARE_OF_TIMEOUT = 0.80   # p95 above 80% of the source's timeout: about to start timing out
RECENT = 20                    # attempts listed for the "last requests" strip

ANSWERED = frozenset({"ok", "not_found"})
REQUEST_STATUSES = ANSWERED | {"error", "rate_limited"}
_TIMEOUT_WORDS = ("did not answer within", "did not finish within")


@dataclass(slots=True)
class Attempt:
    at: dt.datetime
    status: str                    # ok | not_found | error | rate_limited
    latency_ms: int | None
    timeout: bool
    message: str
    kind: str                      # the job kind: lookup | feed | ...


@dataclass(slots=True)
class SourceHealth:
    slug: str
    name: str
    category: str
    enabled: bool
    key_missing: bool
    timeout_seconds: float
    requests: int = 0
    answered: int = 0
    errors: int = 0
    timeouts: int = 0
    throttled: int = 0
    quota_refused: int = 0
    p50_ms: int | None = None
    p95_ms: int | None = None
    last_ok_at: dt.datetime | None = None
    last_failure_at: dt.datetime | None = None
    last_failure: str | None = None
    streak: int = 0
    recent: list[dict[str, Any]] = field(default_factory=list)
    status: str = "idle"
    reason: str = ""

    @property
    def failures(self) -> int:
        return self.errors + self.throttled

    @property
    def success_rate(self) -> float | None:
        return self.answered / self.requests if self.requests else None

    def as_dict(self) -> dict[str, Any]:
        return {**asdict(self), "failures": self.failures, "success_rate": self.success_rate}


def classify(event: Mapping[str, Any]) -> Attempt | str | None:
    """An event -> an Attempt (a request was sent), "quota" (our budget refused it), or None
    (not a request: switched off, no key, unsupported value, a note)."""
    raw = event.get("detail")
    detail: dict[str, Any] = raw if isinstance(raw, dict) else {}
    status = detail.get("status")
    if not isinstance(status, str | None):              # a malformed event is ignored, never fatal
        return None
    if status is None and "group" in detail:          # expansions logged before they carried a status
        status = "error" if event.get("level") == "error" else "ok"
    if status not in REQUEST_STATUSES:
        return None
    live = detail.get("live", True)                    # feed batches are always requests
    if status == "rate_limited" and live is False:
        return "quota"
    if live is False:
        return None
    message = str(event.get("message") or "")
    latency = detail.get("latency_ms")
    ok_latency = isinstance(latency, int) and not isinstance(latency, bool) and latency >= 0
    return Attempt(at=event["at"], status=status, latency_ms=latency if ok_latency else None,
                   timeout=status == "error" and any(w in message for w in _TIMEOUT_WORDS),
                   message=message[:300], kind=str(event.get("kind") or ""))


def _percentile(values: list[int], q: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    # nearest rank: the ceil(q*n)-th smallest (not round(): Python rounds 95.5 to 96)
    return ordered[min(len(ordered) - 1, max(0, math.ceil(round(q * len(ordered), 9)) - 1))]


def summarise(h: SourceHealth, attempts: list[Attempt], quota_refused: int) -> SourceHealth:
    h.requests = len(attempts)
    h.answered = sum(a.status in ANSWERED for a in attempts)
    h.errors = sum(a.status == "error" for a in attempts)
    h.timeouts = sum(a.timeout for a in attempts)
    h.throttled = sum(a.status == "rate_limited" for a in attempts)
    h.quota_refused = quota_refused
    latencies = [a.latency_ms for a in attempts if a.latency_ms is not None]
    h.p50_ms, h.p95_ms = _percentile(latencies, 0.50), _percentile(latencies, 0.95)
    ok = [a for a in attempts if a.status in ANSWERED]
    bad = [a for a in attempts if a.status not in ANSWERED]
    h.last_ok_at = ok[-1].at if ok else None
    h.last_failure_at = bad[-1].at if bad else None
    h.last_failure = bad[-1].message if bad else None
    h.streak = 0
    for a in reversed(attempts):
        if a.status in ANSWERED:
            break
        h.streak += 1
    h.recent = [{"at": a.at, "status": "timeout" if a.timeout else a.status, "latency_ms": a.latency_ms}
                for a in attempts[-RECENT:]]
    h.status, h.reason = assess(h)
    return h


def assess(h: SourceHealth, *, days: int = DEFAULT_DAYS) -> tuple[str, str]:
    """(status, reason in words). The first rule that matches wins."""
    if not h.enabled:
        return "off", "Switched off by an admin: nothing asks it."
    if h.key_missing:
        return "no_key", "Needs an API key, and none is set: it is never asked."
    if h.requests == 0:
        why = f" ({h.quota_refused} stopped by our own request budget)" if h.quota_refused else ""
        return "idle", f"No request sent in the last {days} days{why}."
    if h.streak >= FAILING_STREAK:
        return "failing", f"The last {h.streak} requests failed. Latest: {h.last_failure}"
    rate = h.failures / h.requests
    if h.requests >= MIN_REQUESTS and rate >= DEGRADED_FAILURE_RATE:
        timeouts = f", {h.timeouts} of them timeouts" if h.timeouts else ""
        return "degraded", f"{h.failures} of {h.requests} requests failed ({rate:.0%}{timeouts})."
    limit_ms = h.timeout_seconds * 1000
    if h.requests >= MIN_REQUESTS and h.p95_ms is not None and h.p95_ms >= SLOW_SHARE_OF_TIMEOUT * limit_ms:
        where = ("beyond" if h.p95_ms > limit_ms else "close to")
        extra = (" (the timeout limits each network read, not the whole request)" if h.p95_ms > limit_ms else "")
        return "degraded", (f"Slow: 95% of answers within {h.p95_ms / 1000:.1f} s, {where} its "
                            f"{h.timeout_seconds:g} s timeout{extra}.")
    answered = f"{h.answered / h.requests:.0%}" if h.requests else "-"
    speed = f", typically {h.p50_ms / 1000:.1f} s" if h.p50_ms is not None else ""
    return "ok", f"{h.requests} request{'s' if h.requests != 1 else ''}, {answered} answered{speed}."


def source_health(session: Session, *, days: int = DEFAULT_DAYS, now: dt.datetime | None = None,
                  key_for: KeyFor = secret,
                  adapters: Callable[[], list[Any]] | None = None,
                  feed_adapters: Callable[[], Mapping[str, Any]] | None = None) -> list[SourceHealth]:
    """Every source with its health over the last `days`, worst first."""
    from .registry import default_adapters, default_feed_adapters

    now = now or dt.datetime.now(UTC)
    specs = {a.spec.slug: a.spec for a in (adapters or default_adapters)()}
    specs.update({slug: a.spec for slug, a in (feed_adapters or default_feed_adapters)().items()})
    attempts: dict[str, list[Attempt]] = {}
    refused: dict[str, int] = {}
    for ev in source_events(session, since=now - dt.timedelta(days=days)):
        got = classify(ev)
        if got == "quota":
            refused[ev["source"]] = refused.get(ev["source"], 0) + 1
        elif isinstance(got, Attempt):
            attempts.setdefault(ev["source"], []).append(got)
    out = []
    for slug, row in source_map(session).items():
        spec = specs.get(slug)
        timeout = float(getattr(spec, "timeout_seconds", None) or settings.http_timeout_seconds)
        h = SourceHealth(slug=slug, name=row.name, category=row.category, enabled=row.is_enabled,
                         key_missing=bool(row.requires_api_key and not (row.api_key_env and key_for(row.api_key_env))),
                         timeout_seconds=timeout)
        out.append(summarise(h, attempts.get(slug, []), refused.get(slug, 0)))
        h.status, h.reason = assess(h, days=days)
    order = {"failing": 0, "degraded": 1, "no_key": 2, "ok": 3, "idle": 4, "off": 5}
    return sorted(out, key=lambda h: (order.get(h.status, 9), h.category != "reputation", h.slug))
