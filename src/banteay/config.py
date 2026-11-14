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


def _public_url(value: str) -> str:
    """A plain http(s) URL or "" (fuzz finding F5: control characters were accepted). It goes into
    an <a href> in Telegram alerts, so quotes, angle brackets and spaces are refused too."""
    import unicodedata
    from urllib.parse import urlsplit

    value = value.strip().rstrip("/")
    if not value.lower().startswith(("http://", "https://")):
        return ""
    if any(c in "\"'<>`\\" or c.isspace() or unicodedata.category(c) in ("Cc", "Cf") for c in value):
        return ""
    try:
        return value if urlsplit(value).hostname else ""
    except ValueError:
        return ""


DEFAULT_TOR_SOCKS_URL = "socks5h://127.0.0.1:9055"   # the compose `tor` service (ADR 0045)


def _tor_url(value: str) -> str:
    """The Tor SOCKS proxy URL, as `socks5h://host:port`, or "" when it is not usable.

    Only `socks5` / `socks5h` are accepted. `socks5` is upgraded to `socks5h`: the host name must be
    resolved BY Tor, or an .onion address cannot be reached and every look-up leaks to the local DNS.
    Unset gives the compose default; a value that is set but wrong gives "" (dark-web search reports
    "TOR_SOCKS_URL is not valid") rather than quietly falling back to a proxy nobody chose."""
    from urllib.parse import urlsplit

    value = value.strip()
    if not value:
        return DEFAULT_TOR_SOCKS_URL
    if any(c.isspace() or ord(c) < 32 for c in value):
        return ""
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("socks5", "socks5h") or not parts.hostname or port is None:
        return ""
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return ""
    userinfo = f"{parts.netloc.rpartition('@')[0]}@" if "@" in parts.netloc else ""
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"socks5h://{userinfo}{host}:{port}"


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

    # ------------------------------------------------------------ API (Step 5, ADR 0017)
    #: Signs access tokens. Unset: a random key per process (every restart logs everyone out),
    #: with a warning. Set it in .env for anything that lives longer than a demo.
    secret_key: str = field(default_factory=lambda: os.environ.get("BANTEAY_SECRET_KEY", "").strip())

    #: How long an access token is valid. There is no refresh token: log in again.
    access_token_minutes: int = field(default_factory=lambda: _int("BANTEAY_ACCESS_TOKEN_MINUTES", 480))

    #: Browser origins allowed to call the API (the UI's dev server). Comma-separated.
    cors_origins: tuple[str, ...] = field(default_factory=lambda: tuple(
        o.strip() for o in os.environ.get(
            "BANTEAY_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()))

    #: Wrong passwords in a row before an account is locked, and for how long.
    login_max_failures: int = field(default_factory=lambda: _int("BANTEAY_LOGIN_MAX_FAILURES", 5))
    login_lock_seconds: int = field(default_factory=lambda: _int("BANTEAY_LOGIN_LOCK_SECONDS", 900))

    # ------------------------------------------------------------ alerts (ADR 0028)
    #: Where people open Banteay (the UI), for the "Open this run" link in a Telegram alert, e.g.
    #: https://banteay.example.org. Unset or not http(s): messages carry no link.
    public_url: str = field(default_factory=lambda: _public_url(os.environ.get("BANTEAY_PUBLIC_URL", "")))

    # ------------------------------------------------------------ dark-web search (ADR 0045)
    #: The Tor SOCKS proxy. Env only, never editable from the UI. May point at another machine (a Tor
    #: at home, reached over Tailscale); never expose Tor's SOCKS port to the internet.
    tor_socks_url: str = field(default_factory=lambda: _tor_url(os.environ.get("TOR_SOCKS_URL", "")))

    #: Per-request timeout through Tor (a hidden service is slow: 5-30 s is normal).
    tor_timeout_seconds: float = field(default_factory=lambda: float(os.environ.get("BANTEAY_TOR_TIMEOUT", "40")))

    #: How long stored dark-web hits count as current before a new search asks Tor again.
    darkweb_cache_seconds: int = field(default_factory=lambda: _int("BANTEAY_DARKWEB_CACHE_SECONDS", 86400))

    #: Least time between two Tor searches for the same query, "Search again" included.
    darkweb_cooldown_seconds: int = field(default_factory=lambda: _int("BANTEAY_DARKWEB_COOLDOWN_SECONDS", 120))

    #: What the container start does when the existing schema does not match this code (ADR 0053):
    #: `fail` stops with the reasons and touches nothing; `reset` drops everything and rebuilds from the migrations.
    db_on_mismatch: str = field(default_factory=lambda: os.environ.get("BANTEAY_DB_ON_MISMATCH", "fail").strip().lower())

    # ------------------------------------------------------------ geolocation of resolved IPs (ADR 0057)
    #: After an interactive lookup of a domain, how many of the addresses it resolves to (with no country yet) are looked
    #: up for their country, so the graph shows flags without a search per IP. 0 turns it off. Each address can cost one
    #: request to OTX (then AbuseIPDB), within those sources' own quotas.
    geolocate_resolved_limit: int = field(default_factory=lambda: max(0, _int("BANTEAY_GEOLOCATE_RESOLVED", 5)))

    # ------------------------------------------------------------ open-web mentions (ADR 0058)
    #: Public Telegram channels the open-web search reads (names, comma separated; `@` or `t.me/` allowed). Empty: Telegram is
    #: skipped. Telegram has no global search, so these are the places an analyst has decided are worth watching.
    mentions_telegram_channels: str = field(default_factory=lambda: os.environ.get("BANTEAY_TELEGRAM_CHANNELS", "").strip())

    #: The stack's own SearXNG (ADR 0058), asked for telegra.ph / Telegram / X / Facebook when there is no Brave key. The compose file
    #: sets it for the api container; empty means "not set up" (a local `make serve` has none).
    mentions_searxng_url: str = field(default_factory=lambda: os.environ.get("BANTEAY_SEARXNG_URL", "").strip())

    # ------------------------------------------------------------ demo instance (ADR 0055)
    #: `off` stops the screens drawing the synthetic markers (the DEMO chip, the dashed graph border). The rows keep
    #: `is_synthetic` and `provenance`, the API and the STIX/Markdown exports still carry the label: only what is
    #: drawn on screen changes. For a separate demo database (`banteay seed showcase`); never for one holding real intelligence.
    show_synthetic_markers: bool = field(
        default_factory=lambda: os.environ.get("BANTEAY_SHOW_SYNTHETIC_MARKERS", "on").strip().lower()
        not in ("off", "false", "0", "no"))


settings = Settings()


def secret(name: str) -> str:
    """The one and only way to read an API key.

    Every adapter calls this; none reads `os.environ` directly. Today it
    resolves from the environment, but when database-managed keys are added
    (layer 3) only this function changes, and every adapter picks it up.
    """
    return os.environ.get(name, "").strip()
