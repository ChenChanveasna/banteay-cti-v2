"""The graph on real recorded data: what an analyst actually pivots through.

facaai3.com -> its A record 154.23.182.117 -> the other domains VirusTotal saw on that IP (co-hosting,
the campaign-cluster pivot); an edge two sources asserted; a revoked ATT&CK id and a name as the
starting point; the real ATT&CK graph, whose hubs are what the per-node cap exists for.
"""

from __future__ import annotations

import json
import time

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork, golden
from sqlalchemy.orm import Session

from banteay.pipeline import default_adapters, expand, lookup
from banteay.pipeline.attack import load_attack_file, seed_attack
from banteay.pipeline.graph import graph_for
from banteay.repository.neighbourhood import GraphQueryError
from banteay.sources.attack import AttackCatalogue

pytestmark = [pytest.mark.db, pytest.mark.integrity]


def cohosting_world(db: Session) -> FakeNetwork:
    net = FakeNetwork()
    for query in ("facaai3.com", "154.23.182.117"):
        lookup(db, query, adapters=default_adapters(net.client), key_for=ALL_KEYS, cooldown_seconds=300)
    for query, source, group in (("154.23.182.117", "virustotal", "resolutions"), ("facaai3.com", "otx", "passive_dns")):
        page = expand(db, query, source=source, group=group, adapters=default_adapters(net.client), key_for=ALL_KEYS)
        assert page.page.status == "ok", (source, group, page.page.summary)
    return net


def test_co_hosted_domains_are_a_two_hop_pivot_over_resolves_to(db: Session):
    cohosting_world(db)
    recorded = {x["attributes"]["host_name"] for x in golden("virustotal_ip_resolutions_154.23.182.117.json")["data"]}
    r = graph_for(db, "facaai3.com", depth=2, rel_types=["resolves-to"], per_node=100)
    assert r.status == "ok"
    hops = {n["label"]: n["hop"] for n in r.subgraph.nodes}
    assert hops["154.23.182.117"] == 1
    cohosted = {label for label, hop in hops.items() if hop == 2}
    assert cohosted == recorded - {"facaai3.com"}, "every other domain VirusTotal saw on the IP, and nothing else"
    assert {e["rel_type"] for e in r.subgraph.edges} == {"resolves-to"}


def test_an_edge_asserted_by_two_sources_lists_both(db: Session):
    """VirusTotal (A record, IP resolutions) and OTX (passive DNS) both assert facaai3.com -> the IP."""
    cohosting_world(db)
    r = graph_for(db, "facaai3.com", depth=1)
    ip = next(n["id"] for n in r.subgraph.nodes if n["label"] == "154.23.182.117")
    edge = next(e for e in r.subgraph.edges if e["rel_type"] == "resolves-to" and e["target"] == ip)
    assert edge["sources"] == ["otx", "virustotal"]
    assert graph_for(db, "facaai3.com", sources=["otx"], rel_types=["resolves-to"]).subgraph.edges[0]["id"] == edge["id"]


def test_drawing_the_graph_never_calls_a_source(db: Session):
    net = cohosting_world(db)
    before = len(net.requests)
    for query in ("facaai3.com", "154.23.182.117", "xm377.cn"):
        assert graph_for(db, query, depth=3).status == "ok"
    assert len(net.requests) == before


def test_an_unknown_indicator_says_to_look_it_up_first(db: Session):
    r = graph_for(db, "never-looked-up.example.org")
    assert r.status == "not_found" and "Look it up first" in r.message and r.subgraph is None


# ------------------------------------------------------------------------ ATT&CK: names, revoked ids, hubs
@pytest.fixture(scope="module")
def full() -> AttackCatalogue:
    return load_attack_file()


def test_a_name_and_a_revoked_id_start_the_graph_at_the_right_node(db: Session, full: AttackCatalogue):
    keep = {"G0016", "T1685", "T1059", "T1059.001", "S0002"}
    seed_attack(db, AttackCatalogue(full.version, [o for o in full.objects if o.external_id in keep],
                                    [u for u in full.uses if u[0] in keep and u[1] in keep],
                                    {k: v for k, v in full.revoked_map.items() if v in keep}))
    by_name = graph_for(db, "Cozy Bear")
    assert by_name.status == "ok" and by_name.subgraph.nodes[0]["external_id"] == "G0016"
    revoked = graph_for(db, "T1562")
    assert revoked.status == "ok" and revoked.subgraph.nodes[0]["external_id"] == "T1685"
    assert "revoked" in revoked.message
    vague = graph_for(db, "bear")
    assert vague.status == "ambiguous" and vague.subgraph is None and vague.matches


def test_the_real_attack_graph_stays_bounded_and_fast(db: Session, full: AttackCatalogue):
    """APT29 uses ~100 techniques; T1059 is used by hundreds of groups and tools. Unbounded, depth 2
    from APT29 is most of ATT&CK."""
    seed_attack(db, full)
    timings = {}
    for depth in (1, 2, 3):
        started = time.perf_counter()
        r = graph_for(db, "G0016", depth=depth)
        timings[depth] = time.perf_counter() - started
        g = r.subgraph
        assert len(g.nodes) <= 150 and g.nodes[0]["label"] == "APT29"
        assert all(n["hidden"] >= 0 for n in g.nodes)
        json.dumps(g.as_dict())
    assert g.truncated["per_node"] and g.truncated["max_nodes"], "at depth 3 both caps must bite on ATT&CK"
    hub = max(g.nodes, key=lambda n: n["degree"])
    assert hub["degree"] > 100 and hub["hidden"] > 0, "the biggest hub says how much it is not showing"
    touching = sum(n["degree"] for n in g.nodes) - len(g.edges)   # a drawn edge is counted at both its ends
    assert len(g.edges) < touching / 5, "the picture is a small, chosen part of what exists"
    assert max(timings.values()) < 2.0, f"graph reads took {timings}"


@pytest.mark.parametrize("limits", [{"depth": 9}, {"max_nodes": 10_000}, {"rel_types": ["nope"]}, {"sources": ["nope"]}])
def test_bad_limits_are_refused_through_the_pipeline_too(db: Session, limits):
    cohosting_world(db)
    with pytest.raises(GraphQueryError):
        graph_for(db, "facaai3.com", **limits)
