"""Configuration, read once at import from the environment.

Deliberately a plain dataclass rather than pydantic-settings. The previous
build used the latter and hit a subtle trap: pydantic-settings reads `.env`
into the Settings object but does *not* populate `os.environ`, so any code
that reached for `os.environ.get("SOME_KEY")` saw nothing even though the
key was configured. One accessor, one source of truth, avoids the whole
class of problem - see `secret()` below.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: `KEY=value` lines into os.environ.

    Existing environment variables always win, so a real export or a
    container's `env_file` is never overridden by a stale local file.
    """
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


_load_dotenv(REPO_ROOT / ".env")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True, slots=True)
class Settings:
    dsn: str = field(
        default_factory=lambda: os.environ.get(
            "BANTEAY_DSN",
            "postgresql+psycopg2://banteay:banteay-dev@127.0.0.1:5433/banteay",
        )
    )
    test_dsn: str = field(
        default_factory=lambda: os.environ.get(
            "BANTEAY_TEST_DSN",
            "postgresql+psycopg2://banteay:banteay-dev@127.0.0.1:5433/banteay_test",
        )
    )
    sql_echo: bool = field(
        default_factory=lambda: os.environ.get("BANTEAY_SQL_ECHO", "").lower()
        in ("1", "true", "yes")
    )

    #: How long a source answer stays current before it is re-fetched.
    #: Per-source `cache_ttl_seconds` overrides this.
    default_ttl_seconds: int = field(default_factory=lambda: _int("BANTEAY_TTL_SECONDS", 21600))

    #: Per-request timeout for any outbound HTTP call.
    http_timeout_seconds: float = field(
        default_factory=lambda: float(os.environ.get("BANTEAY_HTTP_TIMEOUT", "15"))
    )

    #: After a lookup that sent requests, how long before the same indicator may be
    #: fetched again (the Refresh button). Enforced server-side, measured from the last
    #: *attempt*, not the last success, so a failing source cannot be hammered.
    refresh_cooldown_seconds: int = field(default_factory=lambda: _int("BANTEAY_REFRESH_COOLDOWN_SECONDS", 300))

    #: Wall-clock limit for the whole fan-out of one lookup.
    lookup_timeout_seconds: float = field(
        default_factory=lambda: float(os.environ.get("BANTEAY_LOOKUP_TIMEOUT", "45"))
    )

    #: Most indicators one batch may hold. A batch over the cap is refused whole (never
    #: silently truncated): VirusTotal's free tier is 500 requests a day.
    batch_max_targets: int = field(default_factory=lambda: _int("BANTEAY_BATCH_MAX_TARGETS", 1000))

    #: The ATT&CK extract `banteay attack seed` loads (built by scripts/build_attack.py).
    attack_file: str = field(default_factory=lambda: os.environ.get(
        "BANTEAY_ATTACK_FILE",
        str(Path(__file__).resolve().parents[2] / "data" / "attack" / "enterprise-attack-19.2.min.json.gz")))

    #: Cap on a stored raw body. Enough to re-run a parser against; not a
    #: web archive.
    max_raw_bytes: int = field(default_factory=lambda: _int("BANTEAY_MAX_RAW_BYTES", 262_144))


settings = Settings()


def secret(name: str) -> str:
    """The one and only way to read an API key.

    Every adapter calls this; none reads `os.environ` directly. Today it
    resolves from the environment, but when database-managed keys are added
    (layer 3) only this function changes, and every adapter picks it up.
    """
    return os.environ.get(name, "").strip()
