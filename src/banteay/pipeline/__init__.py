"""Layer 4: orchestration. One lookup end to end, and the pieces it is made of.

    lookup()          serve from the database, or fetch -> persist -> aggregate -> serve
    seed_attack()     load the MITRE ATT&CK reference data; resolve_attack_id() maps revoked ids
    expand()          one on-demand page of a relationship group (tier 2)
    create_batch()    many indicators as one queued job; run_batch() looks them up, resumably
    hunt()            match the indicators in a pasted log against the database; sends nothing
    build_casefile()  everything known about an indicator, from the database only
    aggregate()       several sources' opinions -> one verdict, with its reasons
    reserve()         spend from a source's request budget before making the request
    run_due_feeds()   one scheduler tick: collect every feed whose interval has passed (FeedScheduler loops it)
    run_schedule()    one run of a scheduled search, diffed against the previous run (run_due_schedules() ticks)
    alerts.*          Telegram alerts after a scheduled run, and discovery of the team chat (ADR 0028)

Layer 4 may import layers 0-3. The threading rule (ADR 0002) is what shapes it: adapters run
on worker threads and see only plain data; every database write happens on the calling thread.
"""

from .aggregate import Aggregate, Opinion, aggregate
from .attack import (
    AttackFileError,
    AttackSeedResult,
    attack_status,
    load_attack_file,
    resolve_attack_id,
    seed_attack,
)
from .batch import (
    BatchCreated,
    BatchInputError,
    BatchReport,
    BatchRunResult,
    batch_report,
    cancel_batch,
    create_batch,
    list_batches,
    parse_batch_input,
    run_batch,
)
from .casefile import CaseFile, RefreshState, build_casefile, refresh_state
from .feeds import FeedRunResult, FeedStats, cve_severity, ensure_source, run_feed, sync_cve
from .hunt import HuntInputError, hunt, hunt_report, list_hunts
from .lookup import (
    ExpandResult,
    LookupResult,
    SourceSelectionError,
    ensure_sources,
    expand,
    lookup,
    planned_requests,
)
from .quota import QuotaDecision, peek, refund, reserve, usage
from .registry import default_adapters, default_feed_adapters
from .schedule import FeedSchedule, FeedScheduler, feed_schedule, run_due_feeds
from .scheduled import assess as assess_schedule_run
from .scheduled import run_due_schedules, run_schedule

__all__ = [
    "Aggregate",
    "AttackFileError",
    "AttackSeedResult",
    "BatchCreated",
    "BatchInputError",
    "BatchReport",
    "BatchRunResult",
    "CaseFile",
    "ExpandResult",
    "FeedRunResult",
    "FeedSchedule",
    "FeedScheduler",
    "FeedStats",
    "HuntInputError",
    "LookupResult",
    "Opinion",
    "QuotaDecision",
    "RefreshState",
    "SourceSelectionError",
    "aggregate",
    "assess_schedule_run",
    "attack_status",
    "batch_report",
    "build_casefile",
    "cancel_batch",
    "create_batch",
    "cve_severity",
    "default_adapters",
    "default_feed_adapters",
    "ensure_source",
    "ensure_sources",
    "expand",
    "feed_schedule",
    "hunt",
    "hunt_report",
    "list_batches",
    "list_hunts",
    "load_attack_file",
    "lookup",
    "parse_batch_input",
    "peek",
    "planned_requests",
    "refresh_state",
    "refund",
    "reserve",
    "resolve_attack_id",
    "run_batch",
    "run_due_feeds",
    "run_due_schedules",
    "run_feed",
    "run_schedule",
    "seed_attack",
    "sync_cve",
    "usage",
]
