"""crt.sh through the pipeline (ADR 0035), offline against the recordings: a lookup never asks it; an
analyst's expansion writes subdomain nodes and `subdomain-of` edges, remembers "50 of 66", and loads
the rest."""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.indicators import detect
from banteay.pipeline import default_adapters, expand, lookup
from banteay.pipeline.lookup import expansions_for

pytestmark = [pytest.mark.db, pytest.mark.integrity]
NOW = dt.datetime(2026, 10, 12, 9, 0, tzinfo=dt.UTC)


def looked_up(db: Session, domain: str, net: FakeNetwork):
    return lookup(db, domain, adapters=default_adapters(net.client), key_for=keys(), now=NOW)


def grow(db: Session, domain: str, net: FakeNetwork, **kw):
    return expand(db, domain, source="crt-sh", group="subdomains", adapters=default_adapters(net.client),
                  key_for=keys(), now=NOW, **kw)


def test_a_lookup_never_asks_crtsh(db: Session):
    net = FakeNetwork()
    r = looked_up(db, "daralteb.com", net)
    assert "crt.sh" not in net.hosts() and "crt-sh" not in r.plan
    assert "crt-sh" not in {s["source"] for s in r.casefile.sources}


def test_the_expand_menu_offers_subdomains_for_a_domain_only(db: Session):
    net = FakeNetwork()
    looked_up(db, "daralteb.com", net)
    looked_up(db, "8.8.8.8", net)
    domain = {(g["source"], g["group"]) for g in expansions_for(db, detect("daralteb.com"), adapters=default_adapters())}
    ip = {(g["source"], g["group"]) for g in expansions_for(db, detect("8.8.8.8"), adapters=default_adapters())}
    assert ("crt-sh", "subdomains") in domain and not any(s == "crt-sh" for s, _ in ip)


def test_expanding_writes_subdomain_nodes_and_edges_never_prejudged(db: Session):
    net = FakeNetwork()
    looked_up(db, "daralteb.com", net)
    r = grow(db, "daralteb.com", net)
    assert r.page.status == "ok" and r.page.total == 17 and len(r.page.relations) == 17
    assert net.counts["crt.sh"] == 1
    edges = db.execute(text(
        "SELECT s.lookup_key, r.rel_type, r.confidence FROM relationships r JOIN nodes s ON s.id = r.source_node_id "
        "JOIN nodes t ON t.id = r.target_node_id WHERE t.lookup_key = 'domain:daralteb.com' AND r.rel_type = 'subdomain-of'"
    )).all()
    assert len(edges) == 17 and ("domain:www.daralteb.com", "subdomain-of", 90) in [tuple(e) for e in edges]
    verdicts = db.execute(text("SELECT DISTINCT o.verdict FROM observables o JOIN nodes n ON n.id = o.node_id "
                               "WHERE n.lookup_key LIKE 'domain:%.daralteb.com'")).scalars().all()
    assert verdicts == ["unknown"], "a name on a certificate is not cleared or flagged by being listed"


def test_load_more_continues_where_the_first_page_stopped(db: Session):
    net = FakeNetwork()
    looked_up(db, "astranahealth.com", net)
    first = grow(db, "astranahealth.com", net)
    assert (first.page.total, len(first.page.relations)) == (66, 50)
    rest = grow(db, "astranahealth.com", net, more=True)
    assert len(rest.page.relations) == 16 and rest.page.next_cursor is None
    count = db.execute(text("SELECT count(*) FROM relationships WHERE rel_type = 'subdomain-of'")).scalar()
    assert count == 66
    again = grow(db, "astranahealth.com", net, more=True)
    assert net.counts["crt.sh"] == 2 and "already loaded" in again.page.summary


def test_a_failed_expansion_writes_nothing_and_can_be_retried(db: Session):
    looked_up(db, "daralteb.com", FakeNetwork())
    failed = grow(db, "daralteb.com", FakeNetwork(fail={"crt.sh": 502}))
    assert failed.page.status == "error" and "overloaded" in failed.page.summary
    assert db.execute(text("SELECT count(*) FROM relationships WHERE rel_type = 'subdomain-of'")).scalar() == 0
    assert grow(db, "daralteb.com", FakeNetwork()).page.status == "ok"
