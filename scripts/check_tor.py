"""Is the Tor proxy at TOR_SOCKS_URL there, and does its traffic really leave through Tor? (ADR 0045)

    python scripts/check_tor.py          # exits 0 when Tor works, 1 when it does not
"""

from __future__ import annotations

import sys

sys.path.insert(0, "src")

from banteay.config import settings
from banteay.sources.darkweb import tor_status


def main() -> int:
    status = tor_status(deep=True, timeout=5.0)
    print(("ok   " if status.is_tor else "FAIL ") + status.detail)
    if not status.configured:
        print(f"     TOR_SOCKS_URL is unset or not a socks5h://host:port URL (default {settings.tor_socks_url or 'none'}).")
    return 0 if status.is_tor else 1


if __name__ == "__main__":
    sys.exit(main())
