"""Block until PostgreSQL accepts connections, then exit 0."""

from __future__ import annotations

import sys
import time

sys.path.insert(0, "src")

from sqlalchemy import create_engine, text

from banteay.config import settings

DEADLINE_SECONDS = 60


def main() -> int:
    engine = create_engine(settings.dsn, future=True)
    started = time.monotonic()
    while time.monotonic() - started < DEADLINE_SECONDS:
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            print(f"  database ready after {time.monotonic() - started:.1f}s")
            return 0
        except Exception:
            time.sleep(1)
    print(f"database not reachable after {DEADLINE_SECONDS}s: {settings.dsn}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
