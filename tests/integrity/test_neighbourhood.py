"""The graph read layer (`repository.neighbourhood`), tested against a reference implementation.

The oracle below is a plain Python breadth-first walk that applies the documented rules (filters
during the walk, per-node cap ranked by confidence / recency / id, admission in frontier order, tree
edges first, `max_edges` never below the tree). The property test builds random graphs in the real
database - random node types, edge types, confidences, inferred flags and asserting sources - and
requires the SQL implementation to return EXACTLY what the oracle computes from the same rows: the
same nodes in the same order with the same hops, the same edges in the same order, the same hidden
counts and the same truncation flags. Then the invariants that make the picture trustworthy are
checked on their own (root present, connected, bounded, filters honoured, JSON-safe, deterministic).
"""

from __future__ import annotations

import json
from collections import deque

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import RelType, detect
from banteay.repository import upsert_relationship
from banteay.repository.graph import upsert_indicator
from banteay.repository.neighbourhood import GraphQueryError, Subgraph, neighbourhood

pytestmark = [pytest.mark.db, pytest.mark.integrity]

RELS = [RelType.RESOLVES_TO, RelType.COMMUNICATES_WITH, RelType.USES, RelType.HOSTED_ON, RelType.ALIAS_OF]
SOURCE_SLUGS = ["src-a", "src-b", "src-c"]


def _value(i: int) -> str:
    """Node i's indicator; four node types so the type filter has something to do."""
    return [f"198.51.100.{i + 1}", f"n{i}.example.com", f"{i:064x}", f"CVE-2021-{1000 + i}"][i % 4]


def _sources(db: Session) -> dict[str, int]:
    for slug in SOURCE_SLUGS:
        db.execute(text("INSERT INTO sources (slug, name, category) VALUES (:s, :s, 'feed') ON CONFLICT (slug) DO NOTHING"),
                   {"s": slug})
    return dict(db.execute(text("SELECT slug, id FROM sources WHERE slug = ANY(:s)"), {"s": SOURCE_SLUGS}).all())


def build(db: Session, n: int, edges: list[tuple[int, int, int, int, bool, list[int]]]) -> list[int]:
    """n nodes, then each edge (a, b, rel index, confidence, inferred, asserting source indexes)."""
    src = _sources(db)
    ids = [upsert_indicator(db, detect(_value(i)), provenance="derived")[0] for i in range(n)]
    for a, b, rel, conf, inferred, asserted in edges:
        if a == b:
            continue
        for k in asserted or [None]:
            upsert_relationship(db, source_node_id=ids[a], target_node_id=ids[b], rel_type=RELS[rel], confidence=conf,
                                is_inferred=inferred, source_id=src[SOURCE_SLUGS[k]] if k is not None else None)
    return ids


# ------------------------------------------------------------------------------ the oracle
def oracle(db: Session, root: int, *, depth=1, max_nodes=150, per_node=25, max_edges=1000, rel_types=None,
           node_types=None, sources=None, min_confidence=0, include_inferred=True) -> dict:
    edges = [dict(r) for r in db.execute(text(
        "SELECT r.id, r.source_node_id AS s, r.target_node_id AS t, r.rel_type, r.confidence, r.is_inferred, r.last_seen, "
        "COALESCE((SELECT array_agg(x.slug) FROM relationship_sources rs JOIN sources x ON x.id = rs.source_id "
        "WHERE rs.relationship_id = r.id), '{}') AS srcs FROM relationships r")).mappings()]
    ntype = dict(db.execute(text("SELECT id, node_type FROM nodes")).all())
    degree: dict[int, int] = {}
    for e in edges:
        degree[e["s"]] = degree.get(e["s"], 0) + 1
        degree[e["t"]] = degree.get(e["t"], 0) + 1

    def passes(e):
        return (e["confidence"] >= min_confidence and (rel_types is None or e["rel_type"] in rel_types)
                and (include_inferred or not e["is_inferred"]) and (sources is None or set(e["srcs"]) & set(sources)))

    def key(e):
        return (-e["confidence"], -e["last_seen"].timestamp(), e["id"])

    def group(e, n):   # relation, direction, the other end's type
        return (e["rel_type"], e["s"] == n, ntype[e["t"] if e["s"] == n else e["s"]])

    def in_turns(cand, f):
        """Strongest of every group first, then the second of every group...; strongest first within a turn."""
        turn: dict[tuple, int] = {}
        dealt = []
        for e in sorted(cand, key=key):
            turn[group(e, f)] = turn.get(group(e, f), 0) + 1
            dealt.append((turn[group(e, f)], key(e), e))
        return [e for *_, e in sorted(dealt, key=lambda x: x[:2])]

    hop, order, tree = {root: 0}, [root], []
    trunc = {"max_nodes": False, "per_node": False, "max_edges": False}
    frontier = [root]
    for h in range(1, depth + 1):
        new = []
        for f in frontier:
            cand = in_turns([e for e in edges if passes(e) and f in (e["s"], e["t"])
                             and (node_types is None or ntype[e["t"] if e["s"] == f else e["s"]] in node_types)], f)
            if len(cand) > per_node:
                trunc["per_node"] = True
            for e in cand[:per_node]:
                other = e["t"] if e["s"] == f else e["s"]
                if other in hop:
                    continue
                if len(order) >= max_nodes:
                    trunc["max_nodes"] = True
                    continue
                hop[other] = h
                order.append(other)
                new.append(other)
                tree.append(e["id"])
        frontier = new
    kept = set(order)
    chosen = sorted((e for e in edges if passes(e) and e["s"] in kept and e["t"] in kept),
                    key=lambda e: (e["id"] not in tree, *key(e)))
    cap = max(max_edges, len(tree))
    if len(chosen) > cap:
        trunc["max_edges"] = True
        chosen = chosen[:cap]
    shown: dict[int, int] = {}
    for e in chosen:
        shown[e["s"]] = shown.get(e["s"], 0) + 1
        shown[e["t"]] = shown.get(e["t"], 0) + 1
    totals: dict[int, dict[tuple, int]] = {n: {} for n in order}
    for e in edges:   # unfiltered, like degree
        for n in {e["s"], e["t"]} & kept:
            totals[n][group(e, n)] = totals[n].get(group(e, n), 0) + 1
    return {"order": order, "hop": hop, "edges": [e["id"] for e in chosen], "truncated": trunc,
            "hidden": {n: degree.get(n, 0) - shown.get(n, 0) for n in order},
            "sources": {e["id"]: sorted(e["srcs"]) for e in chosen},
            "groups": {n: sorted(((r, "out" if out else "in", t), c) for (r, out, t), c in totals[n].items())
                       if hop[n] < depth else [] for n in order}}   # only nodes the walk went through


def assert_invariants(g: Subgraph, root: int, *, depth: int, max_nodes: int) -> None:
    ids = [n["id"] for n in g.nodes]
    assert ids[0] == root and g.nodes[0]["is_root"] and g.nodes[0]["hop"] == 0, "the root comes first, always"
    assert len(ids) == len(set(ids)) and len(ids) <= max_nodes
    assert len({e["id"] for e in g.edges}) == len(g.edges)
    by_id = {n["id"]: n for n in g.nodes}
    assert all(e["source"] in by_id and e["target"] in by_id and e["source"] != e["target"] for e in g.edges)
    assert all(0 <= n["hop"] <= depth for n in g.nodes)
    # connected: BFS over the returned edges reaches every node, at exactly its reported hop
    adj: dict[int, list[int]] = {}
    for e in g.edges:
        adj.setdefault(e["source"], []).append(e["target"])
        adj.setdefault(e["target"], []).append(e["source"])
    tree_adj: dict[int, list[int]] = {}
    for e in (e for e in g.edges if e["tree"]):
        tree_adj.setdefault(e["source"], []).append(e["target"])
        tree_adj.setdefault(e["target"], []).append(e["source"])
    seen, queue = {root: 0}, deque([root])
    while queue:
        cur = queue.popleft()
        for nxt in tree_adj.get(cur, []):
            if nxt not in seen:
                seen[nxt] = seen[cur] + 1
                queue.append(nxt)
    assert set(seen) == set(by_id), "a node is not connected to the root by the returned tree edges"
    assert all(seen[n] == by_id[n]["hop"] for n in seen), "hop != distance along the tree"
    assert sum(e["tree"] for e in g.edges) == len(g.nodes) - 1
    assert all(n["hidden"] >= 0 and n["degree"] >= n["hidden"] for n in g.nodes)
    json.dumps(g.as_dict())


# ------------------------------------------------------------------------------ the property test
GRAPHS = st.integers(2, 22).flatmap(lambda n: st.tuples(
    st.just(n),
    st.lists(st.tuples(st.integers(0, n - 1), st.integers(0, n - 1), st.integers(0, len(RELS) - 1),
                       st.sampled_from([10, 50, 80, 80, 90, 100]), st.booleans(),
                       st.lists(st.integers(0, 2), max_size=3, unique=True)), max_size=70),
    st.integers(0, n - 1)))
QUERIES = st.fixed_dictionaries({}, optional={
    "depth": st.integers(0, 3), "max_nodes": st.integers(1, 30), "per_node": st.integers(1, 8),
    "max_edges": st.integers(1, 40), "min_confidence": st.sampled_from([0, 50, 81, 100]),
    "include_inferred": st.booleans(),
    "rel_types": st.lists(st.sampled_from([r.value for r in RELS]), min_size=1, max_size=3, unique=True),
    "node_types": st.lists(st.sampled_from(["ipv4", "domain", "sha256", "cve"]), min_size=1, max_size=3, unique=True),
    "sources": st.lists(st.sampled_from(SOURCE_SLUGS), min_size=1, max_size=2, unique=True),
})


@pytest.mark.fuzz
@settings(max_examples=250, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(GRAPHS, QUERIES)
def test_the_sql_walk_returns_exactly_what_the_reference_walk_computes(db: Session, graph, query):
    n, edges, root_index = graph
    nested = db.begin_nested()
    try:
        ids = build(db, n, edges)
        root = ids[root_index]
        g = neighbourhood(db, root, **query)
        want = oracle(db, root, **{k: (set(v) if isinstance(v, list) else v) for k, v in query.items()})
        assert [x["id"] for x in g.nodes] == want["order"]
        assert {x["id"]: x["hop"] for x in g.nodes} == want["hop"]
        assert [e["id"] for e in g.edges] == want["edges"]
        assert g.truncated == want["truncated"]
        assert {x["id"]: x["hidden"] for x in g.nodes} == want["hidden"]
        assert {e["id"]: e["sources"] for e in g.edges} == want["sources"], "every asserting source (ADR 0009)"
        assert {x["id"]: sorted(((k["rel_type"], k["direction"], k["node_type"]), k["total"]) for k in x["groups"])
                for x in g.nodes} == want["groups"]
        assert all(x["degree"] == sum(k["total"] for k in x["groups"]) for x in g.nodes if x["hop"] < g.depth)
        assert_invariants(g, root, depth=query.get("depth", 1), max_nodes=query.get("max_nodes", 150))
        filt = g.filters
        for e in g.edges:   # filters honoured on every edge returned
            assert e["confidence"] >= filt["min_confidence"]
            assert filt["rel_types"] is None or e["rel_type"] in filt["rel_types"]
            assert filt["include_inferred"] or not e["is_inferred"]
            assert filt["sources"] is None or set(e["sources"]) & set(filt["sources"])
        for x in g.nodes[1:]:
            assert filt["node_types"] is None or x["type"] in filt["node_types"]
        assert neighbourhood(db, root, **query).as_dict() == g.as_dict(), "deterministic"
    finally:
        if nested.is_active:
            nested.rollback()


# One hub with many edges in few groups (2 relations x 4 node types), so groups collide and the turns
# decide what is drawn. In GRAPHS most groups hold one edge, and a walk that ignored the turns passed.
HUBS = st.integers(6, 30).flatmap(lambda n: st.tuples(
    st.just(n),
    st.lists(st.tuples(st.just(0), st.integers(1, n - 1), st.integers(0, 1), st.sampled_from([10, 50, 80, 90, 100]),
                       st.just(False), st.just([0])), min_size=5, max_size=40)))


@pytest.mark.fuzz
@settings(max_examples=80, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(HUBS, st.integers(1, 8))
def test_a_hub_deals_its_places_out_exactly_as_the_reference_walk_does(db: Session, graph, per_node):
    n, edges = graph
    nested = db.begin_nested()
    try:
        ids = build(db, n, edges)
        g = neighbourhood(db, ids[0], per_node=per_node)
        want = oracle(db, ids[0], per_node=per_node)
        assert [x["id"] for x in g.nodes] == want["order"] and [e["id"] for e in g.edges] == want["edges"]
    finally:
        if nested.is_active:
            nested.rollback()


@pytest.mark.fuzz
@settings(max_examples=60, deadline=None, derandomize=True, suppress_health_check=list(HealthCheck))
@given(GRAPHS)
def test_without_limits_depth_only_ever_adds_nodes_and_the_oracle_is_plain_bfs(db: Session, graph):
    n, edges, root_index = graph
    nested = db.begin_nested()
    try:
        ids = build(db, n, edges)
        root = ids[root_index]
        big = {"max_nodes": 500, "per_node": 200, "max_edges": 5000}
        previous: set[int] = set()
        for depth in range(4):
            g = neighbourhood(db, root, depth=depth, **big)
            got = {x["id"] for x in g.nodes}
            assert previous <= got and not any(g.truncated.values())
            previous = got
        # plain undirected BFS over every edge, no ranking at all
        adj: dict[int, set[int]] = {}
        for s, t in db.execute(text("SELECT source_node_id, target_node_id FROM relationships")).all():
            adj.setdefault(s, set()).add(t)
            adj.setdefault(t, set()).add(s)
        dist, queue = {root: 0}, deque([root])
        while queue:
            cur = queue.popleft()
            if dist[cur] == 3:
                continue
            for nxt in adj.get(cur, ()):
                if nxt not in dist:
                    dist[nxt] = dist[cur] + 1
                    queue.append(nxt)
        g = neighbourhood(db, root, depth=3, **big)
        assert {x["id"]: x["hop"] for x in g.nodes} == dist, "unlimited, the walk is exact shortest-path BFS"
        assert all(x["hidden"] == 0 or dist[x["id"]] == 3 for x in g.nodes), "only the edge of the picture hides edges"
    finally:
        if nested.is_active:
            nested.rollback()


# ------------------------------------------------------------------------------ named shapes
def test_a_cycle_terminates_and_hops_are_shortest(db: Session):
    ids = build(db, 6, [(i, (i + 1) % 6, 0, 80, False, [0]) for i in range(6)])   # a ring of six
    g = neighbourhood(db, ids[0], depth=3)
    assert {x["id"]: x["hop"] for x in g.nodes} == {ids[0]: 0, ids[1]: 1, ids[5]: 1, ids[2]: 2, ids[4]: 2, ids[3]: 3}
    assert len(g.edges) == 6, "the ring's closing edges are shown, not only the tree"


def test_a_hub_is_capped_ranked_and_reports_what_it_hides(db: Session):
    ids = build(db, 60, [(0, i, 1, 50 + (i % 50), False, [0]) for i in range(1, 60)])
    g = neighbourhood(db, ids[0], depth=1, per_node=10)
    assert len(g.nodes) == 11 and g.truncated["per_node"] and not g.truncated["max_nodes"]
    assert [e["confidence"] for e in g.edges] == sorted((e["confidence"] for e in g.edges), reverse=True)
    assert min(e["confidence"] for e in g.edges) >= 90, "the strongest ten were kept"
    assert g.nodes[0]["degree"] == 59 and g.nodes[0]["hidden"] == 49


def test_every_group_gets_a_turn_so_a_strong_group_cannot_take_every_place(db: Session):
    """APT28 drew 25 of its 29 software and none of its 93 techniques: every ATT&CK edge is 90, and
    strongest-first let one group take all 25 places. Here 30 strong edges to files and 4 weak ones
    to CVEs, `per_node` 10: the 4 CVEs are drawn, and each group says how many it has in total."""
    files = [(0, 4 * k + 2, 2, 100, False, [0]) for k in range(30)]   # 2 -> sha256 (see _value)
    cves = [(0, 4 * k + 3, 2, 20, False, [0]) for k in range(4)]      # 3 -> CVE
    ids = build(db, 124, files + cves)
    g = neighbourhood(db, ids[0], depth=1, per_node=10)
    drawn = [x["type"] for x in g.nodes[1:]]
    assert drawn.count("cve") == 4 and drawn.count("sha256") == 6, drawn
    assert drawn[:2] == ["sha256", "cve"], "turn by turn: the strongest of each group first"
    assert sorted((k["node_type"], k["total"]) for k in g.nodes[0]["groups"]) == [("cve", 4), ("sha256", 30)]
    assert g.nodes[0]["degree"] == 34 and g.nodes[0]["hidden"] == 24


def test_a_node_reachable_only_through_a_filtered_node_is_not_shown_floating(db: Session):
    """0 -resolves-to-> 1 (domain) -uses-> 2. Filtering out domains must not show 2 alone."""
    ids = build(db, 3, [(0, 1, 0, 80, False, [0]), (1, 2, 2, 80, False, [0])])
    g = neighbourhood(db, ids[0], depth=2, node_types=["ipv4", "sha256"])
    assert [x["id"] for x in g.nodes] == [ids[0]]


def test_the_root_is_kept_whatever_the_filters(db: Session):
    ids = build(db, 2, [(0, 1, 0, 30, True, [1])])
    for kw in ({"node_types": ["cve"]}, {"min_confidence": 100}, {"rel_types": ["uses"]}, {"sources": ["src-a"]},
               {"include_inferred": False}, {"depth": 0}, {"max_nodes": 1}):
        g = neighbourhood(db, ids[0], **kw)
        assert [x["id"] for x in g.nodes] == [ids[0]] and g.edges == [], kw


def test_max_nodes_exactly_full_is_not_reported_as_truncated(db: Session):
    """The previous build said `truncated` whenever rows == limit."""
    ids = build(db, 4, [(0, 1, 0, 80, False, [0]), (0, 2, 0, 80, False, [0]), (0, 3, 0, 80, False, [0])])
    g = neighbourhood(db, ids[0], max_nodes=4)
    assert len(g.nodes) == 4 and not any(g.truncated.values())
    g = neighbourhood(db, ids[0], max_nodes=3)
    assert len(g.nodes) == 3 and g.truncated["max_nodes"]


def test_a_tiny_edge_cap_never_disconnects_the_picture(db: Session):
    ids = build(db, 5, [(a, b, 0, 80, False, [0]) for a in range(5) for b in range(a + 1, 5)])   # complete graph
    g = neighbourhood(db, ids[0], depth=2, max_edges=1)
    assert len(g.nodes) == 5 and len(g.edges) == 4 and all(e["tree"] for e in g.edges) and g.truncated["max_edges"]


def test_direction_is_kept_and_edges_list_every_source(db: Session):
    ids = build(db, 2, [(1, 0, 0, 80, False, [0, 2])])
    g = neighbourhood(db, ids[0])
    (edge,) = g.edges
    assert (edge["source"], edge["target"]) == (ids[1], ids[0]) and edge["sources"] == ["src-a", "src-c"]


def test_an_unknown_node_is_none_not_an_error(db: Session):
    assert neighbourhood(db, 10**12) is None


@pytest.mark.parametrize("kwargs, needle", [
    ({"depth": -1}, "depth"), ({"depth": 4}, "depth"), ({"depth": 1.5}, "depth"), ({"depth": True}, "depth"),
    ({"depth": "2"}, "depth"), ({"max_nodes": 0}, "max_nodes"), ({"max_nodes": 501}, "max_nodes"),
    ({"per_node": 0}, "per_node"), ({"max_edges": 10**9}, "max_edges"), ({"min_confidence": 101}, "min_confidence"),
    ({"min_confidence": -5}, "min_confidence"), ({"rel_types": ["not-a-relation"]}, "relationship"),
    ({"rel_types": [123]}, "bad rel_types"), ({"node_types": ["keyword"]}, "node type"), ({"node_types": ["IPV4"]}, "node type"),
    ({"sources": ["no-such-source"]}, "source"), ({"sources": [""]}, "source"),
])
def test_a_bad_request_is_refused_with_the_reason(db: Session, kwargs, needle):
    (root,) = build(db, 1, [])
    with pytest.raises(GraphQueryError, match=needle):
        neighbourhood(db, root, **kwargs)


def test_relation_spellings_are_one_type(db: Session):
    ids = build(db, 2, [(0, 1, 0, 80, False, [0])])
    for spelling in ("resolves-to", "Resolves_To", " RESOLVES-TO "):
        assert len(neighbourhood(db, ids[0], rel_types=[spelling]).edges) == 1


def test_nodes_carry_what_the_graph_draws_them_with(db: Session):
    """VirusTotal-style drawing (ADR 0021): an IP is its country's flag, a file is its type icon and
    name. Those come from the fact tables; a node with no facts gets None, never a guess."""
    ids = build(db, 4, [(0, 1, 0, 80, False, [0]), (0, 2, 1, 80, False, [0]), (0, 3, 1, 80, False, [0])])
    # ids[0] an IP with a known country, ids[1] a domain, ids[2] a file (sha256) with facts, ids[3] a CVE
    db.execute(text("INSERT INTO ip_facts (node_id, country) VALUES (:n, 'HK')"), {"n": ids[0]})
    db.execute(text("INSERT INTO file_facts (node_id, file_type, names) VALUES (:n, 'Win32 EXE', '{a.exe,b.exe}')"),
               {"n": ids[2]})
    got = {x["id"]: x for x in neighbourhood(db, ids[0], depth=1).nodes}
    assert (got[ids[0]]["country"], got[ids[0]]["file_type"]) == ("HK", None)
    assert (got[ids[1]]["country"], got[ids[1]]["file_type"], got[ids[1]]["file_name"]) == (None, None, None)
    assert (got[ids[2]]["file_type"], got[ids[2]]["file_name"]) == ("Win32 EXE", "a.exe")
    assert (got[ids[3]]["file_type"], got[ids[3]]["file_name"]) == (None, None)
