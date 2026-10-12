"""Shodan InternetDB through the whole lookup pipeline (ADR 0032), offline against the recordings:
what an IP exposes reaches the case file and the graph, and never the verdict."""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork, keys
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.pipeline import default_adapters, lookup
from banteay.pipeline.analysis import assess

pytestmark = [pytest.mark.db, pytest.mark.integrity]
NOW = dt.datetime(2026, 10, 12, 9, 0, tzinfo=dt.UTC)


def run(db: Session, query: str, *, key_for=ALL_KEYS):
    return lookup(db, query, adapters=default_adapters(FakeNetwork().client), key_for=key_for, now=NOW)


def line(r, slug="shodan-internetdb"):
    return next(x for x in r.casefile.sources if x["source"] == slug)


def test_cves_become_edges_to_cve_nodes_and_never_move_the_verdict(db: Session):
    r = run(db, "103.160.59.97")
    assert line(r)["status"] == "ok" and "2 CVEs inferred" in line(r)["summary"]
    edges = db.execute(text(
        "SELECT t.lookup_key, r.rel_type, r.confidence FROM relationships r JOIN nodes s ON s.id = r.source_node_id "
        "JOIN nodes t ON t.id = r.target_node_id WHERE s.lookup_key = 'ipv4:103.160.59.97' ORDER BY 1")).all()
    assert [tuple(e) for e in edges] == [("cve:CVE-2023-44487", "has-vulnerability", 30),
                                         ("cve:CVE-2025-23419", "has-vulnerability", 30)]
    agg = r.casefile.aggregate
    assert "shodan-internetdb" not in {o.source for o in agg.opinions + agg.silent}
    assert agg.verdict == "unknown", "no reputation source knows it; its exposure alone must not flag it"


def test_the_assessment_does_not_count_it_as_a_source(db: Session):
    r = run(db, "154.23.182.117")
    summary = assess(r.casefile.as_dict()).summary
    assert "2 of 3 sources flag it" in summary


def test_a_scanner_says_so_on_its_line(db: Session):
    r = run(db, "66.240.205.34")
    assert "scanner" in line(r)["summary"] and r.casefile.aggregate.verdict != "malicious"


def test_zero_key_mode_gets_shodan_for_ips(db: Session):
    """No keys at all: an IP still gets two answers (OTX and InternetDB) instead of one."""
    r = run(db, "8.8.8.8", key_for=keys())
    assert line(r)["status"] == "ok" and line(r, "otx")["status"] == "ok"
    assert "virustotal" not in {x["source"] for x in r.casefile.sources}, "no_key is never stored (invariant 7)"


def test_a_domain_is_never_sent_to_it(db: Session):
    net = FakeNetwork()
    lookup(db, "facaai3.com", adapters=default_adapters(net.client), key_for=ALL_KEYS, now=NOW)
    assert "internetdb.shodan.io" not in net.hosts()


def test_a_failed_fetch_is_not_named_in_the_assessment(db: Session):
    """It never votes, so it failing weakens nothing: the analysis must not list it as 'could not be asked'."""
    r = lookup(db, "8.8.8.8", adapters=default_adapters(FakeNetwork(fail={"internetdb": 500}).client),
               key_for=keys(), now=NOW)
    assert any(e.get("source") == "shodan-internetdb" and e.get("status") == "error"
               for e in r.casefile.as_dict()["last_job"]["events"])
    a = assess(r.casefile.as_dict())
    assert "shodan" not in str(a.as_dict()).lower()
