"""Helpers for adapter tests: recorded responses, and an HTTP client that never
touches the network.

(Named `adapter_helpers`, not `conftest`: there are two conftest files in the tree
and `from conftest import ...` would resolve to whichever pytest put first.)"""

from __future__ import annotations

import copy
import json
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx

from banteay.validation.contracts import Observation, RelationPage

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "golden"
SHA = "00ef65d6480a793cfcd2a357edd2b738e3c4fe8b5d44b53effc2888b890ea965"
UNKNOWN_SHA = "891ad66ebd28bae531499b9d90f150f23bc96b82b326f67582d463652316fec6"
FAKE_KEY = "test-key-0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab"


def golden(name: str) -> Any:
    """A recorded response WITHOUT the `_meta` block the recorder adds - what the
    API itself would have sent."""
    data = json.loads((GOLDEN / name).read_text(encoding="utf-8"))
    data.pop("_meta", None)
    return data["_list"] if set(data) == {"_list"} else data   # a list answer (crt.sh), as sent


class Recorder:
    """An httpx client whose transport is a function, plus a log of what it saw."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.requests: list[httpx.Request] = []

        def wrapped(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return handler(request)

        self.client = httpx.Client(transport=httpx.MockTransport(wrapped))


def replying(status: int = 200, body: Any = None, headers: dict[str, str] | None = None) -> Recorder:
    def handler(_: httpx.Request) -> httpx.Response:
        if isinstance(body, str | bytes):
            return httpx.Response(status, content=body, headers=headers)
        # json.dumps, not httpx's `json=`: httpx refuses to encode NaN/Infinity, but
        # a real server can send them and the adapter must survive that.
        payload = json.dumps(body, default=str).encode()
        return httpx.Response(status, content=payload, headers={"content-type": "application/json", **(headers or {})})

    return Recorder(handler)


# ---------------------------------------------- shared corruption fuzzing
JUNK = [None, "", 0, -1, 2**70, 1e308, float("nan"), "x", " ", "\x00", "\ud800", [], {}, [None], {"a": None},
        "A" * 100_000, True, False, [[[[]]]], {"rank": "high"}, -5, "1.2.3.4", "not-a-domain", "9999-99-99"]


def _paths(node: Any, prefix: tuple = ()) -> list[tuple]:
    out = [prefix]
    if isinstance(node, dict):
        for k, v in node.items():
            out += _paths(v, (*prefix, k))
    elif isinstance(node, list):
        for i, v in enumerate(node[:5]):
            out += _paths(v, (*prefix, i))
    return out


def corrupt(doc: dict, rnd: random.Random, n: int) -> dict:
    doc = copy.deepcopy(doc)
    for _ in range(n):
        paths = [p for p in _paths(doc) if p]
        if not paths:
            break
        path = rnd.choice(paths)
        parent = doc
        for key in path[:-1]:
            parent = parent[key]
        last = path[-1]
        if rnd.random() < 0.4:
            del parent[last]
        else:
            parent[last] = copy.deepcopy(rnd.choice(JUNK))  # a copy: shared objects made cycles
    return doc


def assert_well_formed(result) -> None:  # Observation | RelationPage
    assert isinstance(result, Observation | RelationPage)
    if result.status in ("error", "no_key", "unsupported", "rate_limited"):
        assert result.relations == []
        if isinstance(result, Observation):
            assert result.verdict == "unknown" and result.score is None
    if result.status == "ok" and isinstance(result, Observation):
        assert result.summary
        Observation.model_validate(result.model_dump())  # round-trips through its own contract


