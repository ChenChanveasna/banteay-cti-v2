"""Layer 2 - the only code in the system that writes to the database.

Everything above calls these functions; nothing above issues its own INSERT
or UPDATE against a graph table. That rule is what makes `nodes.lookup_key`
a real deduplication guarantee rather than an aspiration - see
docs/adr/0001-single-write-path.md.

Function naming says what the write does:
    upsert_*  - create or refresh, idempotent, returns (id, created)
    record_*  - append a new historical fact, never overwriting one
    merge_*   - fold new information into an existing row, field by field
"""

from .darkweb import all_hits, delete_hits, hits_of, latest_search, record_search
from .facts import merge_facts
from .graph import (
    upsert_entity,
    upsert_node,
    upsert_observable,
    upsert_relationship,
    upsert_relationships,
)
from .jobs import add_job_target, add_job_targets, finish_job, log_event, start_job
from .observations import current_observation, observation_history, record_observation
from .reports import (
    link_report_node,
    prune_unlinked_feed_nodes,
    record_fetch,
    record_sighting,
    upsert_report,
)
from .sources import get_source, source_by_slug, source_map, upsert_source

__all__ = [
    "add_job_target",
    "add_job_targets",
    "all_hits",
    "current_observation",
    "delete_hits",
    "finish_job",
    "get_source",
    "hits_of",
    "latest_search",
    "link_report_node",
    "log_event",
    "merge_facts",
    "observation_history",
    "prune_unlinked_feed_nodes",
    "record_fetch",
    "record_observation",
    "record_search",
    "record_sighting",
    "source_by_slug",
    "source_map",
    "start_job",
    "upsert_entity",
    "upsert_node",
    "upsert_observable",
    "upsert_relationship",
    "upsert_relationships",
    "upsert_report",
    "upsert_source",
]
