"""Layer 5: the HTTP API. `create_app()` builds it; `banteay serve` runs it (ADR 0017)."""

from .app import create_app

__all__ = ["create_app"]
