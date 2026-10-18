"""What ThreatFox, URLhaus and MalwareBazaar share (ADR 0042): one abuse.ch Auth-Key, lookups sent
as POSTs, and an answer whose meaning is in `query_status`, not the HTTP status.

Measured 2026-10-18 on the real APIs (tests/fixtures/golden/{threatfox,urlhaus,malwarebazaar}_*):

* a lookup that finds nothing is **HTTP 200** with `query_status` `no_result` (ThreatFox),
  `no_results` (URLhaus) or `hash_not_found` (MalwareBazaar): an answer, `not_found`;
* a wrong key is **HTTP 403** with `{"query_status": "unknown_auth_key"}` on all three;
* anything else in `query_status` (`illegal_hash`, `invalid_url`, `http_post_expected`...) is a
  request we should not have sent: an `error` that says which.

The key is `ABUSECH_API_KEY`, read through `config.secret()` by the pipeline and handed to the
adapter as a plain string (ADR 0002); it goes in the `Auth-Key` header and nowhere else.
"""

from __future__ import annotations

from typing import Any

import httpx

from ..validation.contracts import Observation
from .base import Reply, SourceSpec, fetch_json, map_status, non_answer
from .parsing import as_dict

KEY_ENV = "ABUSECH_API_KEY"
#: `query_status` values that mean "the source has no record of it".
NOT_FOUND = frozenset({"no_result", "no_results", "hash_not_found"})
#: How many records of one answer become evidence, edges or entities.
MAX_RECORDS = 25


def post(spec: SourceSpec, client: httpx.Client | None, url: str, api_key: str, *,
         json_body: dict[str, Any] | None = None, form: dict[str, str] | None = None) -> Reply | Observation:
    return fetch_json(spec, client, url, headers={"Auth-Key": api_key, "Accept": "application/json"},
                      json_body=json_body, form=form)


def non_ok(spec: SourceSpec, reply: Reply, *, what: str) -> Observation | None:
    """The observation a reply means when it is not a usable `ok` answer; None when it is one."""
    body = as_dict(reply.body)
    status = str(body.get("query_status") or "")
    kw: dict[str, Any] = {"http_status": reply.status, "latency_ms": reply.latency_ms, "is_live": True}
    if status == "unknown_auth_key":
        return non_answer(spec, "error", f"{spec.name} rejected the key (unknown_auth_key): check {KEY_ENV}.", **kw)
    if reply.status != 200:
        return map_status(spec, reply, what=what, error_of=lambda b: (str(as_dict(b).get("query_status") or ""), ""))
    if status in NOT_FOUND:
        return Observation(source=spec.slug, status="not_found", summary=f"{spec.name} has no record of {what}.",
                           raw=body or None, **kw)
    if status != "ok":
        return non_answer(spec, "error", f"{spec.name} refused the query: {status[:80] or 'no query_status'}.",
                          raw=body or None, **kw)
    return None


def family(name: Any) -> str | None:
    """A malware family name worth an entity, or None ("Unknown malware" is ThreatFox's placeholder)."""
    if not isinstance(name, str):
        return None
    name = name.strip()
    return name if name and name.lower() not in ("unknown malware", "unknown", "none", "n/a") and len(name) <= 200 else None
