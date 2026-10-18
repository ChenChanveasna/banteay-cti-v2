"""The graph around a node: what the relationship explorer draws. Read-only.

`neighbourhood(session, root_id, depth=2)` walks outward from one node, one query per hop (depth is at
most 3, so at most 3 round trips plus 3 for node details, degrees and the final edge set), and returns
a bounded, connected sub-graph.

The rules, each one a lesson from the previous build's explorer or from the real ATT&CK graph:

* **Bounded twice.** `per_node` caps how many edges any single node contributes to the walk. Without
  it one hub decides the whole picture: T1059 is used by several hundred groups and software, so
  "150 nodes around APT29" came back as 150 things that use PowerShell. `max_nodes` caps the total.
* **Ranked, deterministic, shared between groups.** A node's edges fall into groups - same relation,
  same direction, same type at the other end ("files that communicate with it", "techniques it
  uses"). The `per_node` places are dealt out in turns: the strongest edge of every group, then the
  second of every group, and so on; within a group, and between groups in one turn, strongest
  first: confidence, then most recently seen, then id. Strongest-first alone let one group take
  every place: APT28's 29 software filled all 25 and none of its 93 techniques was drawn (all ATT&CK
  edges are confidence 90). New nodes are admitted in the order they were reached (frontier order,
  then that rank). The same database always gives the same answer.
* **Filters apply DURING the walk**, never after it: an edge or node that is filtered out is not
  walked through. Filtering after the limit (the previous build) returned far fewer nodes than asked
  for, and left nodes whose only path ran through a removed node floating, disconnected.
* **Connected by construction.** The edge that first reached each node (its "tree edge") is always
  returned, before any other edge competes for `max_edges` (which never cuts below that tree), so
  every node has a path to the root.
* **Honest about what is hidden.** Every node carries `degree` (all its edges, unfiltered) and
  `hidden` (edges not in this picture), so the UI can offer "+480 more"; a node the walk went
  through (hop < depth: the only ones with children in the picture) also carries `groups`, its
  `degree` split by group (relation, direction, other end's type), so the UI can say which kind is
  hidden ("12 techniques drawn, 93 in total"). Counted for those nodes only: the outer ring of ATT&CK
  nodes has thousands of edges, and counting them tripled the time of a one-hop picture. `truncated`
  says which limit cut the result. The previous build's `truncated = rows >= limit` said yes when the
  result was exactly full.
* **Direction is preserved** (`source` -> `target` as stored); the walk itself follows edges both ways.
* **Every source** that asserted an edge is listed (ADR 0009), not only the first.

The root always comes back, whatever the filters, and is never dropped by `max_nodes`.
Co-hosted domains are not stored as edges (O(n^2)); they are this function with
`rel_types=["resolves-to"], depth=2`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db.jsonsafe import json_safe
from ..indicators import EntityType, IocType, normalise_rel_type

MAX_DEPTH = 3
LIMITS = {"max_nodes": (1, 500), "per_node": (1, 200), "max_edges": (1, 5000), "min_confidence": (0, 100)}
NODE_TYPES = frozenset({t.value for t in IocType if t is not IocType.KEYWORD} | {t.value for t in EntityType})


class GraphQueryError(ValueError):
    """The request cannot be answered as asked (bad limit, unknown type or source). Says why."""


@dataclass(slots=True)
class Subgraph:
    root_id: int
    depth: int
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    truncated: dict[str, bool]
    limits: dict[str, Any]
    filters: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return json_safe({"root_id": self.root_id, "depth": self.depth, "nodes": self.nodes, "edges": self.edges,
                          "truncated": self.truncated, "limits": self.limits, "filters": self.filters,
                          "counts": {"nodes": len(self.nodes), "edges": len(self.edges)}})


def _edge_filter_sql(alias: str = "r") -> str:
    return (f" AND {alias}.confidence >= :min_conf"
            f" AND (CAST(:rel_types AS text[]) IS NULL OR {alias}.rel_type = ANY(CAST(:rel_types AS text[])))"
            f" AND (:include_inferred OR NOT {alias}.is_inferred)"
            f" AND (CAST(:source_ids AS int[]) IS NULL OR EXISTS (SELECT 1 FROM relationship_sources rs"
            f"      WHERE rs.relationship_id = {alias}.id AND rs.source_id = ANY(CAST(:source_ids AS int[]))))")


_NODE_FILTER = " AND (CAST(:node_types AS text[]) IS NULL OR o.node_type = ANY(CAST(:node_types AS text[])))"

# One hop: every filtered edge of every frontier node, ranked per frontier node: first by its rank in
# its group (relation, direction, other end's type), so the places are dealt out a turn per group.
# Two branches (edge starts / ends at the frontier node) so each can use its index; a self-edge
# cannot exist (CHECK).
_HOP = text(
    f"""
    WITH frontier AS (SELECT unnest(CAST(:ids AS bigint[])) AS nid),
    cand AS (
        SELECT f.nid AS from_id, r.id, r.target_node_id AS other, r.confidence, r.last_seen,
               r.rel_type, true AS outgoing, o.node_type
        FROM frontier f JOIN relationships r ON r.source_node_id = f.nid
        JOIN nodes o ON o.id = r.target_node_id
        WHERE true {_edge_filter_sql()} {_NODE_FILTER}
        UNION ALL
        SELECT f.nid, r.id, r.source_node_id, r.confidence, r.last_seen, r.rel_type, false, o.node_type
        FROM frontier f JOIN relationships r ON r.target_node_id = f.nid
        JOIN nodes o ON o.id = r.source_node_id
        WHERE true {_edge_filter_sql()} {_NODE_FILTER}
    ),
    grouped AS (
        SELECT *, row_number() OVER (PARTITION BY from_id, rel_type, outgoing, node_type
                                     ORDER BY confidence DESC, last_seen DESC, id) AS turn
        FROM cand
    ),
    ranked AS (
        SELECT *, row_number() OVER (PARTITION BY from_id ORDER BY turn, confidence DESC, last_seen DESC, id) AS rn,
                  count(*) OVER (PARTITION BY from_id) AS matching
        FROM grouped
    )
    SELECT from_id, id, other, rn, matching FROM ranked WHERE rn <= :per_node
    """
)
# Every edge of the given nodes, unfiltered (like `degree`), counted by group.
_GROUPS = text(
    """
    SELECT n.id AS node_id, r.rel_type, true AS outgoing, o.node_type, count(*) AS total
    FROM unnest(CAST(:ids AS bigint[])) AS n(id) JOIN relationships r ON r.source_node_id = n.id
    JOIN nodes o ON o.id = r.target_node_id GROUP BY 1, 2, 3, 4
    UNION ALL
    SELECT n.id, r.rel_type, false, o.node_type, count(*)
    FROM unnest(CAST(:ids AS bigint[])) AS n(id) JOIN relationships r ON r.target_node_id = n.id
    JOIN nodes o ON o.id = r.source_node_id GROUP BY 1, 2, 3, 4
    ORDER BY 1, 2, 3 DESC, 4
    """
)
_NODES = text(
    """
    SELECT n.id, n.lookup_key, n.kind, n.node_type, n.display_name,
           o.verdict, o.threat_score, o.confidence AS verdict_confidence, o.assessed_at,
           e.external_id, e.severity, left(e.description, 200) AS description,
           COALESCE(o.is_synthetic, e.is_synthetic, false) AS is_synthetic,
           (SELECT count(*) FROM relationships r WHERE r.source_node_id = n.id OR r.target_node_id = n.id) AS degree,
           ipf.country, ff.file_type, ff.names[1] AS file_name
    FROM nodes n LEFT JOIN observables o ON o.node_id = n.id LEFT JOIN entities e ON e.node_id = n.id
         LEFT JOIN ip_facts ipf ON ipf.node_id = n.id LEFT JOIN file_facts ff ON ff.node_id = n.id
    WHERE n.id = ANY(CAST(:ids AS bigint[]))
    """
)
_EDGES = text(
    f"""
    SELECT r.id, r.source_node_id, r.target_node_id, r.rel_type, r.confidence, r.is_inferred,
           r.first_seen, r.last_seen, r.attributes,
           COALESCE((SELECT array_agg(s.slug ORDER BY s.slug) FROM relationship_sources rs
                     JOIN sources s ON s.id = rs.source_id WHERE rs.relationship_id = r.id), '{{}}') AS sources
    FROM relationships r
    WHERE r.source_node_id = ANY(CAST(:ids AS bigint[])) AND r.target_node_id = ANY(CAST(:ids AS bigint[]))
      {_edge_filter_sql()}
    ORDER BY (r.id = ANY(CAST(:tree AS bigint[]))) DESC, r.confidence DESC, r.last_seen DESC, r.id
    LIMIT :max_edges_plus_one
    """
)


def _check_int(name: str, value: Any) -> int:
    lo, hi = LIMITS[name]
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise GraphQueryError(f"{name} must be an integer from {lo} to {hi}, not {value!r}")
    return value


def neighbourhood(
    session: Session,
    root_id: int,
    *,
    depth: int = 1,
    max_nodes: int = 150,
    per_node: int = 25,
    max_edges: int = 1000,
    rel_types: list[str] | None = None,
    node_types: list[str] | None = None,
    sources: list[str] | None = None,
    min_confidence: int = 0,
    include_inferred: bool = True,
) -> Subgraph | None:
    """The sub-graph around `root_id` (see the module docstring), or None if the node does not exist.
    Raises GraphQueryError for a request outside the limits or naming an unknown type or source."""
    if isinstance(depth, bool) or not isinstance(depth, int) or not 0 <= depth <= MAX_DEPTH:
        raise GraphQueryError(f"depth must be an integer from 0 to {MAX_DEPTH}, not {depth!r}")
    max_nodes, per_node = _check_int("max_nodes", max_nodes), _check_int("per_node", per_node)
    max_edges, min_confidence = _check_int("max_edges", max_edges), _check_int("min_confidence", min_confidence)
    try:
        rels = sorted({normalise_rel_type(r).value for r in rel_types}) if rel_types is not None else None
    except (ValueError, AttributeError, TypeError) as exc:
        raise GraphQueryError(f"bad rel_types: {exc}") from None
    types = None
    if node_types is not None:
        unknown = sorted({str(t) for t in node_types} - NODE_TYPES)
        if unknown:
            raise GraphQueryError(f"unknown node type(s) {unknown}; expected some of {sorted(NODE_TYPES)}")
        types = sorted(set(node_types))
    source_ids = None
    if sources is not None:
        found: dict[str, int] = {str(slug): int(sid) for slug, sid in session.execute(
            text("SELECT slug, id FROM sources WHERE slug = ANY(:s)"), {"s": [str(x) for x in sources]}).all()}
        unknown = sorted(set(sources) - set(found))
        if unknown:
            raise GraphQueryError(f"unknown source(s) {unknown}")
        source_ids = sorted(found.values())
    if session.execute(text("SELECT 1 FROM nodes WHERE id = :n"), {"n": root_id}).first() is None:
        return None

    params = {"rel_types": rels, "node_types": types, "source_ids": source_ids, "min_conf": min_confidence,
              "include_inferred": include_inferred, "per_node": per_node}
    hop_of: dict[int, int] = {root_id: 0}
    order: list[int] = [root_id]
    tree_edges: list[int] = []
    truncated = {"max_nodes": False, "per_node": False, "max_edges": False}
    frontier = [root_id]
    for hop in range(1, depth + 1):
        if not frontier:
            break
        rows = session.execute(_HOP, {**params, "ids": frontier}).all()
        position = {nid: i for i, nid in enumerate(frontier)}
        new: list[int] = []
        for _from_id, edge_id, other, _rn, matching in sorted(rows, key=lambda r: (position[r[0]], r[3])):
            if matching > per_node:
                truncated["per_node"] = True
            if other in hop_of:
                continue
            if len(order) >= max_nodes:
                truncated["max_nodes"] = True
                continue
            hop_of[other] = hop
            order.append(other)
            new.append(other)
            tree_edges.append(edge_id)
        frontier = new

    details = {r.id: r for r in session.execute(_NODES, {"ids": order}).all()}
    groups: dict[int, list[dict[str, Any]]] = {nid: [] for nid in order}
    walked = [nid for nid in order if hop_of[nid] < depth]
    for g in session.execute(_GROUPS, {"ids": walked}).all() if walked else []:
        groups[g.node_id].append({"rel_type": g.rel_type, "direction": "out" if g.outgoing else "in",
                                  "node_type": g.node_type, "total": int(g.total)})
    # Tree edges sort first and are never cut: `max_edges` bounds the total but never below the tree,
    # or a small cap would disconnect nodes from the root.
    edge_cap = max(max_edges, len(tree_edges))
    edge_rows = session.execute(_EDGES, {**params, "ids": order, "tree": tree_edges,
                                         "max_edges_plus_one": edge_cap + 1}).mappings().all()
    if len(edge_rows) > edge_cap:
        truncated["max_edges"] = True
        edge_rows = edge_rows[:edge_cap]
    tree_set = set(tree_edges)
    edges = [{"id": e["id"], "source": e["source_node_id"], "target": e["target_node_id"], "rel_type": e["rel_type"],
              "confidence": e["confidence"], "is_inferred": e["is_inferred"], "first_seen": e["first_seen"],
              "last_seen": e["last_seen"], "sources": list(e["sources"]), "attributes": e["attributes"],
              "tree": e["id"] in tree_set} for e in edge_rows]
    shown: dict[int, int] = {}
    for e in edges:
        shown[e["source"]] = shown.get(e["source"], 0) + 1
        shown[e["target"]] = shown.get(e["target"], 0) + 1

    nodes = []
    for nid in order:
        d = details[nid]
        scored = d.verdict not in (None, "unknown") and d.assessed_at is not None
        degree = int(d.degree)
        nodes.append({
            "id": nid, "lookup_key": d.lookup_key, "kind": d.kind, "type": d.node_type, "label": d.display_name,
            "hop": hop_of[nid], "is_root": nid == root_id,
            "verdict": d.verdict if d.kind == "observable" else None,
            "score": d.threat_score if scored else None,
            "external_id": d.external_id, "severity": d.severity, "description": d.description or "",
            "is_synthetic": bool(d.is_synthetic), "degree": degree, "hidden": degree - shown.get(nid, 0),
            "groups": groups[nid],
            # what the UI draws the node with, VirusTotal-style (ADR 0021): an IP as its country's flag,
            # a file as its type icon and name. None when no source has said.
            "country": d.country, "file_type": d.file_type, "file_name": d.file_name,
        })
    return Subgraph(root_id, depth, nodes, edges, truncated,
                    {"max_nodes": max_nodes, "per_node": per_node, "max_edges": max_edges},
                    {"rel_types": rels, "node_types": types, "sources": sorted(sources) if sources is not None else None,
                     "min_confidence": min_confidence, "include_inferred": include_inferred})
