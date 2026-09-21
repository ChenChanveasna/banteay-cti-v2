"""Layer 4: orchestration. One lookup end to end, and the pieces it is made of.

    lookup()          serve from the database, or fetch -> persist -> aggregate -> serve
    expand()          one on-demand page of a relationship group (tier 2)
    build_casefile()  everything known about an indicator, from the database only
    aggregate()       several sources' opinions -> one verdict, with its reasons
    reserve()         spend from a source's request budget before making the request

Layer 4 may import layers 0-3. The threading rule (ADR 0002) is what shapes it: adapters run
on worker threads and see only plain data; every database write happens on the calling thread.
"""

from .aggregate import Aggregate, Opinion, aggregate
from .casefile import CaseFile, RefreshState, build_casefile, refresh_state
from .feeds import FeedRunResult, FeedStats, cve_severity, ensure_source, run_feed, sync_cve
from .lookup import ExpandResult, LookupResult, ensure_sources, expand, lookup
from .quota import QuotaDecision, refund, reserve, usage
from .registry import default_adapters, default_feed_adapters

__all__ = [
    "Aggregate",
    "CaseFile",
    "ExpandResult",
    "FeedRunResult",
    "FeedStats",
    "LookupResult",
    "Opinion",
    "QuotaDecision",
    "RefreshState",
    "aggregate",
    "build_casefile",
    "cve_severity",
    "default_adapters",
    "default_feed_adapters",
    "ensure_source",
    "ensure_sources",
    "expand",
    "lookup",
    "refresh_state",
    "refund",
    "reserve",
    "run_feed",
    "sync_cve",
    "usage",
]
