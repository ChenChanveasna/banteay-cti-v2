"""Make arbitrary Python data safe to store in PostgreSQL text and jsonb.

Why this exists: source responses are untrusted. Fuzzing showed four ways a
perfectly well-formed API answer crashes a write, none of them caught by the
contracts:

  * a NUL byte (`\\x00`) in any string: `psycopg2` raises ValueError for a text
    column and PostgreSQL raises `unsupported Unicode escape sequence` for jsonb
    - VirusTotal file names and exif fields can carry one;
  * `NaN` / `Infinity`: not valid JSON, so jsonb rejects them;
  * a lone UTF-16 surrogate: not encodable, jsonb rejects the escape;
  * a `datetime`, `set`, `Decimal` or `bytes`: not JSON serialisable at all.

The rule is *repair, never drop the whole answer*: one bad character in one
file name must not cost the analyst the verdict that came with it.

Lives in layer 1 (`banteay.db`) so both the repository and the validation
contracts can import it without breaking the layering rule.
"""

from __future__ import annotations

import datetime as dt
import math
from decimal import Decimal
from typing import Any

_MAX_DEPTH = 40


def clean_text(value: str) -> str:
    """Remove NUL and replace unencodable (lone surrogate) characters."""
    if "\x00" in value:
        value = value.replace("\x00", "")
    return value.encode("utf-8", "replace").decode("utf-8")


def json_safe(value: Any, _depth: int = 0) -> Any:
    """A JSON-serialisable, NUL-free, NaN-free copy of `value`."""
    if _depth > _MAX_DEPTH:
        return clean_text(str(value))
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return clean_text(value)
    if isinstance(value, bytes | bytearray):
        return clean_text(bytes(value).decode("utf-8", "replace"))
    if isinstance(value, dt.datetime | dt.date):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value) if value.is_finite() else None
    if isinstance(value, dict):
        return {clean_text(str(k)): json_safe(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, set | frozenset):
        return [json_safe(v, _depth + 1) for v in sorted(value, key=str)]
    if isinstance(value, list | tuple):
        return [json_safe(v, _depth + 1) for v in value]
    return clean_text(str(value))
