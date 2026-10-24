"""ThreatFox, URLhaus and MalwareBazaar through the real lookup pipeline (ADR 0042).

Offline: the fake network answers abuse.ch's POSTs from the responses recorded on 2026-10-18 and
gives the real "nothing found" answer for anything else. The decisions under test: each source is
asked once, in the same fan-out as the others; its verdict joins the aggregate; families become
entities, payloads and URLs become edges with their facts; ThreatFox's linked C2s are an expansion;
without the key nothing is sent and nothing is stored.
"""

from __future__ import annotations

import datetime as dt
import json

import pytest
from pipeline_helpers import ALL_KEYS, EVERY_KEY, FakeNetwork
from sqlalchemy import text
from sqlalchemy.orm import Session

from banteay.db.models import SourceObservation
from banteay.pipeline import default_adapters, expand, lookup
from banteay.pipeline.llm import redact
from banteay.sources import NVDAdapter

pytestmark = [pytest.mark.db, pytest.mark.integrity]
NOW = dt.datetime.now(dt.UTC)
RUSTY = "83da0e8a179cf390198e2576f2c2a0046367e8f5b5bfa02835ba9cdaca50be97"
VALLEY_MD5 = "019a454a178d7c22cb9770d5722c1873"


def run(db: Session, query: str, net: FakeNetwork, key_for=EVERY_KEY):
    adapters = default_adapters(net.client)
    return lookup(db, query, adapters=adapters, key_for=key_for, now=NOW, nvd_adapter=NVDAdapter(net.client)), adapters


def answers(r) -> dict[str, str]:
    return {s["source"]: s["status"] for s in r.casefile.sources}


def edges_of(db: Session, key: str) -> set[tuple[str, str, str]]:
    rows = db.execute(text(
        "SELECT r.rel_type, a.lookup_key, b.lookup_key FROM relationships r JOIN nodes a ON a.id = r.source_node_id "
        "JOIN nodes b ON b.id = r.target_node_id WHERE a.lookup_key = :k OR b.lookup_key = :k"), {"k": key}).all()
    return {tuple(r) for r in rows}


def test_a_cobalt_strike_c2_is_named_by_threatfox_when_nobody_else_knows_it(db: Session):
    net = FakeNetwork()
    r, _ = run(db, "8.212.181.6", net)
    assert {"threatfox-api.abuse.ch", "urlhaus-api.abuse.ch"} <= net.hosts()
    assert "mb-api.abuse.ch" not in net.hosts(), "MalwareBazaar answers for files only"
    assert r.plan["threatfox"] == "requested" and answers(r)["threatfox"] == "ok" and answers(r)["urlhaus"] == "not_found"
    agg = r.casefile.aggregate
    assert agg.verdict == "malicious" and [o.source for o in agg.opinions] == ["threatfox"]
    assert ("Cobalt Strike", "malware_family") in {(e["name"], e["type"]) for e in r.casefile.entities}


def test_a_malware_url_brings_its_host_and_its_payload_with_facts(db: Session):
    url = "http://45.153.34.235:8765/bins/dlr.mpsl"
    r, _ = run(db, url, FakeNetwork())
    assert answers(r)["urlhaus"] == "ok" and r.casefile.aggregate.verdict == "malicious"
    sha = "fa1da8069e6822835ba9e1d41a642db3aaa2f48d91fbda951ce8d0844c6ddbe2"
    assert edges_of(db, f"url:{url}") >= {("hosted-on", f"url:{url}", "ipv4:45.153.34.235"),
                                          ("downloads-from", f"sha256:{sha}", f"url:{url}")}
    facts = db.execute(text("SELECT f.file_type, f.names FROM file_facts f JOIN nodes n ON n.id = f.node_id "
                            "WHERE n.lookup_key = :k"), {"k": f"sha256:{sha}"}).one()
    assert facts.file_type == "elf" and facts.names == ["dlr.mpsl"]


def test_a_sample_gets_its_family_and_yara_rules_from_malwarebazaar(db: Session):
    r, _ = run(db, RUSTY, FakeNetwork())
    assert answers(r)["malwarebazaar"] == "ok" and r.casefile.aggregate.verdict == "malicious"
    assert r.casefile.facts["malware_families"] == ["RustyStealer"] and len(r.casefile.facts["yara_rules"]) == 11
    assert r.casefile.facts["field_sources"]["yara_rules"]["source"] == "malwarebazaar"
    assert "RustyStealer" in {e["name"] for e in r.casefile.entities}


def test_the_case_file_carries_malwarebazaars_sample_record_for_the_ui(db: Session):
    # the "Sample details" panel: each vendor's own verdict, tags, ClamAV, origin; stored as evidence
    # since ADR 0042 but shown only as a summary sentence, which names at most six vendors
    r, _ = run(db, RUSTY, FakeNetwork())
    lines = {s["source"]: s for s in r.casefile.as_dict()["sources"]}
    sample = lines["malwarebazaar"]["sample"]
    assert [s for s, line in lines.items() if line.get("sample")] == ["malwarebazaar"]
    assert (sample["signature"], sample["origin_country"], sample["delivery_method"]) == ("RustyStealer", "US", "web_download")
    assert len(sample["vendors"]) == 7 and sample["vendors"]["ANY.RUN"]["family"] == "tinynuke"
    assert sample["tags"] == ["exe", "RustyStealer"] and "volatile" not in sample
    # the AI summary's prompt is built from an allowlist: none of this reaches the model
    assert "tria.ge" not in json.dumps(redact(r.casefile.as_dict()))


def test_a_samples_c2_comes_from_the_threatfox_expansion(db: Session):
    r, adapters = run(db, VALLEY_MD5, FakeNetwork())
    assert answers(r)["threatfox"] == "ok" and "ValleyRAT" in {e["name"] for e in r.casefile.entities}
    page = expand(db, VALLEY_MD5, source="threatfox", group="related_iocs", adapters=adapters, key_for=EVERY_KEY, now=NOW).page
    assert (page.status, page.total) == ("ok", 1)
    assert ("communicates-with", f"md5:{VALLEY_MD5}", "ipv4:47.76.205.190") in edges_of(db, f"md5:{VALLEY_MD5}")


def test_without_the_key_nothing_goes_to_abuse_ch_and_nothing_is_stored(db: Session):
    net = FakeNetwork()
    r, _ = run(db, "8.212.181.6", net, key_for=ALL_KEYS)
    assert not any(h.endswith("abuse.ch") for h in net.hosts())
    assert r.plan["threatfox"] == "no_key" and r.plan["urlhaus"] == "no_key"
    stored = {s for (s,) in db.query(SourceObservation.source_id).all()}
    slugs = set(db.execute(text("SELECT slug FROM sources WHERE id = ANY(:ids)"), {"ids": list(stored)}).scalars())
    assert not slugs & {"threatfox", "urlhaus", "malwarebazaar"}, "no_key is never stored (ADR 0003)"
