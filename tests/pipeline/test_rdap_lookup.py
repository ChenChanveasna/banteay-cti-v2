"""RDAP through the whole lookup pipeline (ADR 0034), offline against the recordings: registration
data reaches the facts, the graph and the domain-age finding - with zero keys - and never the verdict."""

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


def run(db: Session, query: str, *, key_for=ALL_KEYS, net: FakeNetwork | None = None):
    return lookup(db, query, adapters=default_adapters((net or FakeNetwork()).client), key_for=key_for, now=NOW)


def line(r, slug="rdap"):
    return next(x for x in r.casefile.sources if x["source"] == slug)


def test_zero_key_mode_now_knows_a_domains_age(db: Session):
    """Before RDAP only VirusTotal (a key) supplied `registered_at`, so with no keys the domain-age
    finding could never fire."""
    r = run(db, "facaai3.com", key_for=keys())
    facts = r.casefile.facts
    assert facts["registrar"] == "NameSilo, LLC"
    assert facts["field_sources"]["registered_at"]["source"] == "rdap"
    a = assess(r.casefile.as_dict())
    assert any("Registered 2026-05-22 through NameSilo, LLC" in f.text and "source:rdap" in f.evidence
               for f in a.findings)


def test_it_is_listed_but_never_counted(db: Session):
    r = run(db, "facaai3.com")
    assert line(r)["status"] == "ok" and line(r)["context_only"] is True
    agg = r.casefile.aggregate
    assert "rdap" not in {o.source for o in agg.opinions + agg.silent}
    assert agg.verdict == "malicious"


def test_nameserver_edges_merge_with_virustotals(db: Session):
    """VT (DNS) and RDAP (the registry's delegation) assert the same three NS edges: three edges in the
    graph, each naming both, not six."""
    run(db, "facaai3.com")
    rows = db.execute(text(
        "SELECT t.lookup_key, array_agg(s2.slug ORDER BY s2.slug) FROM relationships r "
        "JOIN nodes s ON s.id = r.source_node_id JOIN nodes t ON t.id = r.target_node_id "
        "JOIN relationship_sources rs ON rs.relationship_id = r.id JOIN sources s2 ON s2.id = rs.source_id "
        "WHERE s.lookup_key = 'domain:facaai3.com' AND r.rel_type = 'uses-nameserver' GROUP BY 1 ORDER BY 1")).all()
    assert [r[0] for r in rows] == [f"domain:ns{i}.dnsowl.com" for i in (1, 2, 3)]
    assert all({"rdap", "virustotal"} <= set(r[1]) for r in rows)


def test_an_address_follows_afrinics_redirect_and_names_the_registry(db: Session):
    net = FakeNetwork()
    r = run(db, "154.23.182.117", key_for=keys(), net=net)
    assert "ARIN" in line(r)["summary"] and "STARCLOUD GLOBAL" in line(r)["summary"]
    assert net.counts["rdap.afrinic.net"] == 1 and net.counts["rdap.arin.net"] == 1
    assert (r.casefile.facts or {}).get("rir") is None, \
        "RDAP asserts no address facts: its ARIN would fight VirusTotal's APNIC on write order"


def test_a_subdomain_gets_no_registration_facts(db: Session):
    net = FakeNetwork()
    r = run(db, "mail.google.com", key_for=keys(), net=net)
    assert "registration of google.com, not of this name" in line(r)["summary"]
    assert (r.casefile.facts or {}).get("registered_at") is None
    assert any(req.url.path == "/com/v1/domain/google.com" for req in net.requests)


def test_a_tld_without_rdap_sends_nothing(db: Session):
    net = FakeNetwork()
    run(db, "angkor.kh", net=net)
    assert not any("rdap" in h for h in net.hosts())


def test_a_failed_fetch_is_not_named_in_the_assessment(db: Session):
    r = lookup(db, "facaai3.com", adapters=default_adapters(FakeNetwork(fail={"rdap.": 500}).client),
               key_for=keys(), now=NOW)
    assert any(e.get("source") == "rdap" and e.get("status") == "error"
               for e in r.casefile.as_dict()["last_job"]["events"])
    assert "rdap" not in str(assess(r.casefile.as_dict()).as_dict()).lower()
