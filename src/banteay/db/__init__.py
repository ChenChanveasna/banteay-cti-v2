"""Layer 1 - schema and sessions.

The SQL files in db/migrations are the canonical schema. `models.py` is a
typed access layer that mirrors them; it never creates anything.
"""

from .session import get_session, make_engine, session_scope

__all__ = ["get_session", "make_engine", "session_scope"]
