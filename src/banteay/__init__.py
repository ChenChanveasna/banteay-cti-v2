"""Banteay CTI - on-demand threat-intelligence aggregation and analysis.

Layering (each layer may import the ones above it, never the ones below):

    0  banteay.indicators   identity: what is this string, canonically?
    1  banteay.db           schema and session management
    2  banteay.repository   the only code that writes to the database
    3  banteay.sources      one adapter per external source
    4  banteay.pipeline     orchestration: jobs, fan-out, aggregation
    5  banteay.api          HTTP surface (FastAPI; ADR 0017)

`banteay.validation` is orthogonal and may be imported from anywhere: it
holds the contracts that describe what data is allowed to look like.
"""

__version__ = "0.1.0"
