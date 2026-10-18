"""A file's sandbox relations from VirusTotal, through the real pipeline (ADR 0041): expanding
"Contacted domains" or "Dropped files" on a file writes typed edges the graph groups draw as
"Contacted domains / IPs / URLs" (C2 candidates) and "Dropped files" (ADR 0038).

Offline: the fake network answers from the responses recorded on 2026-10-18 for the Silver Fox
sample that talks to facaai3.com.
"""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, SHA, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import detect
from banteay.pipeline import default_adapters, expand, lookup
from banteay.pipeline.graph import graph_for
from banteay.pipeline.lookup import expansions_for
from banteay.sources import NVDAdapter

pytestmark = [pytest.mark.db, pytest.mark.integrity]
NOW = dt.datetime.now(dt.UTC)


def edges_from(db: Session, key: str) -> dict[tuple[str, str], dict]:
    rows = db.execute(text(
        "SELECT r.rel_type, b.lookup_key, r.confidence, r.attributes FROM relationships r "
        "JOIN nodes a ON a.id = r.source_node_id JOIN nodes b ON b.id = r.target_node_id WHERE a.lookup_key = :k"),
        {"k": key}).mappings()
    return {(r["rel_type"], r["lookup_key"]): dict(r) for r in rows}


@pytest.fixture
def looked_up(db: Session):
    net = FakeNetwork()
    adapters = default_adapters(net.client)
    lookup(db, SHA, adapters=adapters, key_for=ALL_KEYS, now=NOW, nvd_adapter=NVDAdapter(net.client))
    return net, adapters


def test_a_file_offers_its_sandbox_groups_to_expand(db: Session, looked_up):
    _, adapters = looked_up
    groups = [(e["source"], e["group"]) for e in expansions_for(db, detect(SHA), adapters=adapters)]
    assert [g for s, g in groups if s == "virustotal"] == ["mitre", "contacted_domains", "contacted_ips",
                                                           "contacted_urls", "dropped_files"]


def test_contacted_domains_link_the_file_to_its_c2_and_meet_the_domains_own_view(db: Session, looked_up):
    _, adapters = looked_up
    r = expand(db, SHA, source="virustotal", group="contacted_domains", adapters=adapters, key_for=ALL_KEYS, now=NOW)
    assert (r.page.status, r.page.total, len(r.page.relations)) == ("ok", 7, 7)
    edges = edges_from(db, f"sha256:{SHA}")
    c2 = edges[("communicates-with", "domain:facaai3.com")]
    assert c2["attributes"]["vt_last_analysis_stats"]["malicious"] == 14
    # the same edge the domain's "communicating files" page asserts (file -> domain): one edge, not two
    expand(db, "facaai3.com", source="virustotal", group="communicating_files", adapters=adapters, key_for=ALL_KEYS, now=NOW)
    n = db.execute(text("SELECT count(*) FROM relationships r JOIN nodes a ON a.id = r.source_node_id "
                        "JOIN nodes b ON b.id = r.target_node_id WHERE a.lookup_key = :f AND b.lookup_key = 'domain:facaai3.com'"),
                   {"f": f"sha256:{SHA}"}).scalar()
    assert n == 1


def test_dropped_files_become_drops_edges_with_their_facts(db: Session, looked_up):
    _, adapters = looked_up
    r = expand(db, SHA, source="virustotal", group="dropped_files", adapters=adapters, key_for=ALL_KEYS, now=NOW)
    assert (r.page.status, r.page.total, r.nodes_created) == ("ok", 6, 6)
    drops = {k: v for k, v in edges_from(db, f"sha256:{SHA}").items() if k[0] == "drops"}
    assert len(drops) == 6
    facts = db.execute(text("SELECT f.detection_ratio, f.names FROM file_facts f JOIN nodes n ON n.id = f.node_id "
                            "WHERE n.lookup_key = :k"),
                       {"k": "sha256:4a759b3b2dc5eadf704e70cf0ef1b133b77b630ae88180ab622d37e4d6fe4550"}).one()
    assert facts.detection_ratio == "41/68" and "WIWTeFCoxpS.exe" in facts.names
    verdicts = db.execute(text("SELECT DISTINCT o.verdict::text FROM observables o JOIN nodes n ON n.id = o.node_id "
                               "WHERE n.lookup_key = ANY(:keys)"), {"keys": [k[1] for k in drops]}).scalars().all()
    assert verdicts == ["unknown"], "a listed file is not analysed by us: never shown as cleared"


def test_the_graph_draws_them_in_their_groups(db: Session, looked_up):
    _, adapters = looked_up
    for group in ("contacted_domains", "contacted_ips", "dropped_files"):
        expand(db, SHA, source="virustotal", group=group, adapters=adapters, key_for=ALL_KEYS, now=NOW)
    g = graph_for(db, SHA, adapters=adapters, depth=1, per_node=50, max_nodes=200).as_dict()["graph"]
    root = next(n for n in g["nodes"] if n["is_root"])
    totals = {(x["rel_type"], x["direction"], x["node_type"]): x["total"] for x in root["groups"]}
    assert totals[("communicates-with", "out", "domain")] == 7
    assert totals[("communicates-with", "out", "ipv4")] == 10
    assert totals[("drops", "out", "sha256")] == 6
