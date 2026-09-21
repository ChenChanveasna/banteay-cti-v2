"""Pure helpers for reading untrusted API responses.

Extracted from the VirusTotal adapter once a second adapter (AbuseIPDB) needed
exactly the same handful. Every function is total: it returns a neutral value
instead of raising, because the input is whatever a remote service (or a
corrupted proxy) sent.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

UTC = dt.UTC


def dig(obj: Any, *path: str | int, default: Any = None) -> Any:
    """`obj[a][b][c]` that returns `default` instead of raising."""
    for key in path:
        try:
            obj = obj[key]
        except (KeyError, IndexError, TypeError):
            return default
    return obj


def as_dict(value: Any) -> dict[str, Any]:
    """`value` if it is a dict, else an empty one - so `.get` is always safe."""
    return value if isinstance(value, dict) else {}


def as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def to_datetime(value: Any) -> dt.datetime | None:
    """Epoch seconds, ISO-8601 or 'YYYY-MM-DD HH:MM:SS' -> aware UTC datetime, else None."""
    try:
        if isinstance(value, bool) or value in (None, "", 0):
            return None
        if isinstance(value, int | float):
            return dt.datetime.fromtimestamp(value, UTC)
        if isinstance(value, str):
            parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except (ValueError, OverflowError, OSError):
        return None
    return None


def to_iso(value: Any) -> str | None:
    parsed = to_datetime(value)
    return parsed.isoformat() if parsed else None


def hostname(value: Any) -> str | None:
    """A DNS name: stripped, lowercased, without the root dot."""
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().rstrip(".").lower()


def non_negative_int(value: Any, *, maximum: int) -> int | None:
    """A whole number in 0..maximum, else None (bools, NaN, inf, strings, negatives)."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= maximum else None
