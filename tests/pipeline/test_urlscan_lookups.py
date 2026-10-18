"""urlscan.io through the real lookup pipeline (ADR 0043): asked keyless in every domain, URL and
address lookup; context only (never in the aggregate, never enough to be "served"); its server and
download edges written like any source's."""

from __future__ import annotations

import datetime as dt

import pytest
from pipeline_helpers import ALL_KEYS, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.pipeline import default_adapters, lookup
from banteay.sources import NVDAdapter

pytestmark = [pytest.mark.db, pytest.mark.integrity]
NOW = dt.datetime.now(dt.UTC)
URL = "https://gitlab.com/brisslands/decode/-/raw/main/ZPHX0SR08XD4.exe"


def run(db: Session, query: str, net: FakeNetwork, *, now=NOW, refresh=False):
    return lookup(db, query, adapters=default_adapters(net.client), key_for=ALL_KEYS, now=now, refresh=refresh,
                  nvd_adapter=NVDAdapter(net.client), cooldown_seconds=300)


def test_a_url_lookup_gets_its_scans_as_context_and_its_download_as_an_edge(db: Session):
    net = FakeNetwork()
    r = run(db, URL, net)
    assert r.plan["urlscan"] == "requested" and "urlscan.io" in net.hosts()
    line = next(s for s in r.casefile.sources if s["source"] == "urlscan")
    assert line["status"] == "ok" and line["context_only"] is True
    assert "urlscan" not in {o.source for o in r.casefile.aggregate.opinions}, "context never votes"
    edge = db.execute(text(
        "SELECT r.rel_type FROM relationships r JOIN nodes a ON a.id = r.source_node_id JOIN nodes b ON b.id = r.target_node_id "
        "WHERE a.lookup_key = :f AND b.lookup_key = :u"),
        {"f": "sha256:e1deea1ed7bb74a68f6fefedc1859ee7aeb8f5a0565bd6b749fe06f1f4bf8be8", "u": f"url:{URL}"}).scalar()
    assert edge == "downloads-from"


def test_an_answer_from_urlscan_alone_is_not_enough_to_serve_from_the_database(db: Session):
    """VirusTotal and OTX fail; urlscan.io answers. The next lookup must ask again, not serve context only."""
    net = FakeNetwork(fail={"virustotal.com": 500, "alienvault.com": 500, "verisign.com": 500})
    first = run(db, "gitlab.com", net)
    assert {s["source"] for s in first.casefile.sources if s["status"] == "ok"} == {"urlscan"}
    net.fail.clear()
    again = run(db, "gitlab.com", net, now=NOW + dt.timedelta(seconds=301))
    assert again.status == "fetched", "a context-only answer does not count as served (ADR 0034)"
