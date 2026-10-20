"""The graph around what an analyst typed: an indicator, an ATT&CK id (old or current) or a name.

`graph_for(session, "facaai3.com", depth=2)` resolves the query exactly the way `lookup()` does -
`detect()`, a revoked ATT&CK id to its replacement, free text to the one entity it names exactly -
and returns the bounded sub-graph around that node (`repository.neighbourhood`). Database only:
drawing the graph never calls a source. Fetching MORE edges from a source is `expand()`, a separate,
quota-spending action the analyst asks for.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.orm import Session

from ..db.jsonsafe import json_safe
from ..indicators import IocType
from ..repository.graph import node_id_for
from ..repository.neighbourhood import Subgraph, neighbourhood
from ..repository.search import search_entities
from ..sources import SourceAdapter
from .attack import resolve_attack_id
from .lookup import expansions_for, resolve_query


@dataclass(slots=True)
class GraphResult:
    """status: `ok` - `subgraph` is set
               `not_found` - the indicator is valid but the graph has never seen it (look it up first)
               `ambiguous` - free text naming several entities, or none exactly; `matches` lists them
    """

    status: str
    subgraph: Subgraph | None = None
    message: str = ""
    matches: list[dict[str, Any]] = field(default_factory=list)
    #: The root's relationship groups and where each stands ("10 of 66 - load more"), for the
    #: expand menu. Database only; empty for entities and never-sendable values.
    expansions: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return json_safe({"status": self.status, "message": self.message, "matches": self.matches,
                          "expansions": self.expansions,
                          "graph": self.subgraph.as_dict() if self.subgraph is not None else None})


def graph_for(session: Session, query: str, *, adapters: Sequence[SourceAdapter] | None = None,
              **limits: Any) -> GraphResult:
    """The graph around `query`. `limits` go to `neighbourhood` (depth, max_nodes, per_node, filters);
    a bad one raises `GraphQueryError` with the reason."""
    indicator = resolve_query(session, query)
    note: str | None = None
    if indicator.type is IocType.KEYWORD:
        matches = search_entities(session, query)
        exact = {m["node_id"]: m for m in matches if m["match"] in ("id", "name", "alias")}
        if len(exact) != 1:
            return GraphResult("ambiguous", matches=matches, message=(
                f"{len(exact)} entities are named {query.strip()[:80]!r}; pick one." if exact else
                f"Nothing is named exactly {query.strip()[:80]!r}." + (" Similar: see matches." if matches else "")))
        node_id: int | None = next(iter(exact))
    else:
        node_id = node_id_for(session, indicator)
        if node_id is None:
            replacement, note = resolve_attack_id(session, indicator)
            node_id = node_id_for(session, replacement) if note else None
    if node_id is None:
        return GraphResult("not_found", message=f"{indicator.value} is not in the graph yet. Look it up first.")
    subgraph = neighbourhood(session, node_id, **limits)
    assert subgraph is not None   # the node exists: resolved just above, in this transaction
    menu = expansions_for(session, indicator, adapters=adapters) if indicator.type is not IocType.KEYWORD else []
    return GraphResult("ok", subgraph, message=note or "", expansions=menu)
